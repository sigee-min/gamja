#![allow(dead_code)]

use contracts::{
    slab::SlabPort,
    sqs::{
        ChangeMessageVisibilityReq, CreateQueueReq, CreateQueueResp, DeleteMessageReq,
        GetQueueAttributesReq, ReceiveMessageReq, SendMessageReq, SqsMessage, SqsPort, SqsResult,
    },
    storage::{KvBatchOp, KvDurabilityPort, NoopKvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    table::{KeyScalar, PlatformTableEnsurePort, TablePort},
    test_support::{ContentSlab, HookedTable, LocalDurability},
};
use model::{
    Error, Result,
    time::{Clock, ManualClock},
};
use parking_lot::Mutex;
use sqs::{
    SqsConfig, SqsEngine, SqsStoreRouter,
    catalog::QueueRecord,
    cell::{QueueRuntime, codec::StoredMessageRecord, store::CellDurableStore, wheel::TimingWheel},
};
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use table::engine::TableEngine;
use tokio::sync::Notify;
use volume::{KvGuard, KvOp, Limits, Store, device::Group};

pub const VIS_SECS: u32 = 30;
pub const BODY_BYTES: usize = 5 * 1024;

pub fn fast_config() -> SqsConfig {
    SqsConfig {
        purge_cooldown_secs: 0,
        ..SqsConfig::default()
    }
}

pub fn open_store(path: &Path, size_bytes: u64, limits: Limits) -> Arc<Store> {
    let group = if path.exists() {
        Group::open(&[path.to_path_buf()]).unwrap()
    } else {
        Group::create_image(path, size_bytes).unwrap()
    };
    Arc::new(Store::new(group, limits).unwrap())
}

pub fn create_store(dir: &Path, name: &str, size_mib: u64) -> Arc<Store> {
    open_store(&dir.join(name), size_mib << 20, Limits::default())
}

pub fn apply_tkv1(store: &Store, encoded_ops: &[u8]) -> Result<bool> {
    let decoded = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
    let (mut guards, mut ops) = (Vec::new(), Vec::new());
    for op in &decoded {
        match op {
            KvBatchOp::Put(k, v) => ops.push(KvOp::Put(k, v)),
            KvBatchOp::Delete(k) => ops.push(KvOp::Delete(k)),
            KvBatchOp::AssertAbsent(k) => guards.push(KvGuard::Absent(k)),
            KvBatchOp::AssertEq(k, v) => guards.push(KvGuard::Equal(k, v)),
        }
    }
    store.commit_kv_ops_checked(&guards, &ops, Duration::from_secs(5))
}

pub fn count_sqs_kv_keys(store: &Store) -> usize {
    store
        .snapshot()
        .unwrap()
        .scan_prefix(contracts::storage::SQS_CELL_PREFIX, None, 128)
        .unwrap()
        .entries
        .len()
}

pub fn open_engine(
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    table: Arc<TableEngine>,
    config: SqsConfig,
) -> Arc<SqsEngine> {
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    SqsEngine::open(store, slab, table, ensure, config)
}

pub fn open_engine_with_router(
    router: Arc<dyn SqsStoreRouter>,
    slab: Arc<dyn SlabPort>,
    table: Arc<TableEngine>,
    config: SqsConfig,
) -> Arc<SqsEngine> {
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    SqsEngine::open_with_router(router, slab, table, ensure, config)
}

pub async fn create_q(
    engine: &SqsEngine,
    name: &str,
    attributes: BTreeMap<String, String>,
) -> CreateQueueResp {
    engine
        .create_queue(&CreateQueueReq {
            namespace: "root".into(),
            queue_name: name.into(),
            attributes,
            ..Default::default()
        })
        .await
        .unwrap()
}

pub async fn send_msg(engine: &SqsEngine, url: &str, body: impl Into<String>) -> String {
    engine
        .send_message(&SendMessageReq {
            queue_url: url.into(),
            message_body: body.into(),
            ..Default::default()
        })
        .await
        .unwrap()
        .message_id
}

pub async fn send_fifo(
    engine: &SqsEngine,
    url: &str,
    group: &str,
    dedup: Option<&str>,
    body: &str,
) -> contracts::sqs::SendMessageResp {
    engine
        .send_message(&SendMessageReq {
            queue_url: url.into(),
            message_body: body.into(),
            message_group_id: Some(group.into()),
            message_deduplication_id: dedup.map(str::to_owned),
            ..Default::default()
        })
        .await
        .unwrap()
}

pub async fn recv_msgs(
    engine: &SqsEngine,
    url: &str,
    max: u32,
    vis: Option<u32>,
    attempt_id: Option<&str>,
) -> Vec<SqsMessage> {
    engine
        .receive_message(&ReceiveMessageReq {
            queue_url: url.into(),
            attribute_names: vec!["All".into()],
            message_attribute_names: vec!["All".into()],
            max_number_of_messages: Some(max),
            visibility_timeout: vis,
            wait_time_seconds: Some(0),
            receive_request_attempt_id: attempt_id.map(str::to_owned),
            ..Default::default()
        })
        .await
        .unwrap()
        .messages
}

pub async fn del_msg(engine: &SqsEngine, url: &str, receipt: &str) {
    engine
        .delete_message(&DeleteMessageReq {
            queue_url: url.into(),
            receipt_handle: receipt.into(),
        })
        .await
        .unwrap();
}

pub async fn set_vis(engine: &SqsEngine, url: &str, receipt: &str, vis: u32) {
    engine
        .change_message_visibility(&ChangeMessageVisibilityReq {
            execution: None,
            queue_url: url.into(),
            receipt_handle: receipt.into(),
            visibility_timeout: vis,
        })
        .await
        .unwrap();
}

pub async fn q_attrs(engine: &SqsEngine, url: &str) -> BTreeMap<String, String> {
    engine
        .get_queue_attributes(&GetQueueAttributesReq {
            queue_url: url.into(),
            attribute_names: vec!["All".into()],
        })
        .await
        .unwrap()
        .attributes
}

pub fn redrive_attrs(dlq_arn: &str, max_receive: u32, fifo: bool) -> BTreeMap<String, String> {
    let mut m = BTreeMap::from([(
        "RedrivePolicy".into(),
        serde_json::json!({ "deadLetterTargetArn": dlq_arn, "maxReceiveCount": max_receive })
            .to_string(),
    )]);
    if fifo {
        m.insert("FifoQueue".into(), "true".into());
    }
    m
}

pub struct StaticRouter {
    pub store: Arc<Store>,
    pub durability: Arc<dyn KvDurabilityPort>,
}

impl SqsStoreRouter for StaticRouter {
    fn open_queue_handles(&self, _key: &[u8]) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        Ok((Arc::clone(&self.store), Arc::clone(&self.durability)))
    }
}

pub struct CatalogFaultTable {
    pub inner: Arc<TableEngine>,
    fail_by_queue: Mutex<HashMap<String, usize>>,
    injected_failures: AtomicUsize,
}

impl CatalogFaultTable {
    pub fn new(inner: Arc<TableEngine>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_by_queue: Mutex::new(HashMap::new()),
            injected_failures: AtomicUsize::new(0),
        })
    }

    pub fn fail_next_get_for(&self, queue_name: &str, count: usize) {
        self.fail_by_queue
            .lock()
            .insert(queue_name.to_owned(), count);
    }

    pub fn clear_failures(&self) {
        self.fail_by_queue.lock().clear();
    }

    pub fn injected_count(&self) -> usize {
        self.injected_failures.load(Ordering::SeqCst)
    }

    pub fn table_port(self: &Arc<Self>) -> Arc<dyn TablePort> {
        let s = Arc::clone(self);
        Arc::new(
            HookedTable::new(self.inner.clone()).on_get_settled(move |port, req| {
                if let Some(KeyScalar::String(ref sk)) = req.key.sk {
                    let mut map = s.fail_by_queue.lock();
                    if let Some(rem) = map.get_mut(sk)
                        && *rem > 0
                    {
                        *rem -= 1;
                        if *rem == 0 {
                            map.remove(sk);
                        }
                        s.injected_failures.fetch_add(1, Ordering::SeqCst);
                        return Err(Error::Io(std::io::Error::other("injected catalog failure")));
                    }
                }
                port.get_settled_item(req)
            }),
        )
    }
}

pub struct OverrideStoreRouter {
    default_store: Arc<Store>,
    overrides: Mutex<HashMap<String, Arc<Store>>>,
}

impl OverrideStoreRouter {
    pub fn new(default_store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            default_store,
            overrides: Mutex::new(HashMap::new()),
        })
    }

    pub fn route_queue_prefix(&self, queue_name: &str, store: Arc<Store>) {
        self.overrides.lock().insert(queue_name.to_owned(), store);
    }
}

impl SqsStoreRouter for OverrideStoreRouter {
    fn open_queue_handles(&self, key: &[u8]) -> Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        let s = std::str::from_utf8(key).unwrap_or("");
        let store = self
            .overrides
            .lock()
            .iter()
            .find(|(name, _)| s.contains(name.as_str()))
            .map(|(_, st)| Arc::clone(st))
            .unwrap_or_else(|| Arc::clone(&self.default_store));
        Ok((store, Arc::new(NoopKvDurabilityPort)))
    }
}

pub struct ClockEngineHarness {
    dir: tempfile::TempDir,
    pub cell_store: Arc<Store>,
    pub slab: Arc<dyn SlabPort>,
    pub table: Arc<CatalogFaultTable>,
    pub router: Arc<OverrideStoreRouter>,
    pub clock: Arc<ManualClock>,
    pub engine: Arc<SqsEngine>,
}

impl ClockEngineHarness {
    pub async fn new(start_ms: u64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let table_store = create_store(dir.path(), "catalog.img", 32);
        let cell_store = create_store(dir.path(), "cells.img", 32);
        let slab: Arc<dyn SlabPort> = Arc::new(ContentSlab::default());
        let table =
            CatalogFaultTable::new(Arc::new(TableEngine::new(table_store, Arc::clone(&slab))));
        let router = OverrideStoreRouter::new(Arc::clone(&cell_store));
        let clock = ManualClock::arc(start_ms);
        let engine = SqsEngine::open_with_router_and_clock(
            router.clone(),
            Arc::clone(&slab),
            table.table_port(),
            table.inner.clone(),
            fast_config(),
            clock.clone(),
        );
        engine.shutdown().await;
        Self {
            dir,
            cell_store,
            slab,
            table,
            router,
            clock,
            engine,
        }
    }

    pub async fn reopen_engine(&self) -> Arc<SqsEngine> {
        let engine = SqsEngine::open_with_clock(
            Arc::clone(&self.cell_store),
            Arc::clone(&self.slab),
            self.table.table_port(),
            self.table.inner.clone(),
            fast_config(),
            self.clock.clone(),
        );
        engine.shutdown().await;
        engine
    }

    pub fn extra_store(&self, file_name: &str, limits: Limits) -> Arc<Store> {
        open_store(&self.dir.path().join(file_name), 16 << 20, limits)
    }

    pub async fn create_fifo(&self, name: &str) -> String {
        create_q(
            &self.engine,
            name,
            BTreeMap::from([("FifoQueue".into(), "true".into())]),
        )
        .await
        .queue_url
    }

    pub async fn send_fifo(&self, url: &str, group: &str, dedup: &str, body: &str) -> String {
        send_fifo(&self.engine, url, group, Some(dedup), body)
            .await
            .message_id
    }

    pub fn tick(&self, delta_ms: u64) {
        self.clock.advance_ms(delta_ms);
        self.engine.drive_wheel_once();
    }
}

pub fn make_queue(name: &str, fifo: bool, retention_secs: u32, now_ms: u64) -> QueueRecord {
    QueueRecord {
        storage_key: format!("root/{name}"),
        pk: format!("root/{name}"),
        namespace: "root".into(),
        queue_name: name.into(),
        queue_arn: format!("arn:aws:sqs:us-east-1:000000000000:{name}"),
        queue_url: format!("https://sqs.us-east-1.gamja.local/root/{name}"),
        fifo,
        content_based_dedup: fifo,
        dedup_scope: "queue".into(),
        fifo_throughput_limit: "perQueue".into(),
        delay_seconds: 0,
        max_message_size: 262_144,
        message_retention_period: retention_secs,
        receive_wait_time_seconds: 0,
        visibility_timeout: VIS_SECS,
        policy: None,
        redrive_policy: None,
        redrive_allow_policy: None,
        tags: BTreeMap::new(),
        created_ts: now_ms / 1000,
        last_modified_ts: now_ms / 1000,
        last_purge_ms: 0,
        deleting: false,
        generation: 1,
        revision: 1,
    }
}

pub fn body(tag: char) -> String {
    std::iter::repeat_n(tag, BODY_BYTES).collect()
}

pub struct CellHarness {
    _dir: tempfile::TempDir,
    pub store: Arc<Store>,
    pub slab: Arc<ContentSlab>,
    pub durability: Arc<LocalDurability>,
    pub clock: Arc<ManualClock>,
    pub queue: QueueRecord,
}

impl CellHarness {
    pub fn new(name: &str, fifo: bool, store_mib: u64, redrive_policy: Option<&str>) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = create_store(dir.path(), "sqs.img", store_mib);
        let now = 1_000_000;
        let mut queue = make_queue(name, fifo, 345_600, now);
        queue.content_based_dedup = false;
        queue.redrive_policy = redrive_policy
            .map(contracts::sqs::RedrivePolicy::parse_canonical)
            .transpose()
            .unwrap();
        Self {
            _dir: dir,
            store,
            slab: Arc::new(ContentSlab::tracking_attempts()),
            durability: Arc::new(LocalDurability::default()),
            clock: ManualClock::arc(now),
            queue,
        }
    }

    pub fn open(&self) -> (Arc<QueueRuntime>, Arc<Mutex<TimingWheel>>) {
        let wheel = Arc::new(Mutex::new(TimingWheel::new(self.clock.now_ms())));
        let durable = CellDurableStore::with_durability(
            Arc::clone(&self.store),
            self.slab.clone(),
            self.durability.clone(),
        );
        let rt = QueueRuntime::open(
            &self.queue,
            durable,
            Arc::clone(&wheel),
            Arc::new(Notify::new()),
            self.clock.clone() as Arc<dyn Clock>,
        )
        .unwrap();
        (Arc::new(rt), wheel)
    }

    pub fn durable(&self) -> CellDurableStore {
        CellDurableStore::new(Arc::clone(&self.store), self.slab.clone())
    }

    pub fn send(&self, rt: &QueueRuntime, body: &str, group: Option<&str>) {
        rt.send_message(
            &self.queue,
            &SendMessageReq {
                queue_url: self.queue.queue_url.clone(),
                message_body: body.to_owned(),
                message_group_id: group.map(str::to_owned),
                message_deduplication_id: group.map(|_| body[..8].to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
    }

    pub fn receive(&self, rt: &QueueRuntime, max: u32) -> SqsResult<Vec<SqsMessage>> {
        rt.try_receive(
            &self.queue,
            &ReceiveMessageReq {
                queue_url: self.queue.queue_url.clone(),
                max_number_of_messages: Some(max),
                visibility_timeout: Some(VIS_SECS),
                attribute_names: vec!["ApproximateReceiveCount".into()],
                ..Default::default()
            },
        )
    }

    pub fn advance_secs(&self, secs: u64) {
        self.clock.advance_secs(secs);
    }

    pub fn fire_due(&self, rt: &QueueRuntime, wheel: &Mutex<TimingWheel>) -> usize {
        let due = wheel.lock().advance(self.clock.now_ms());
        for entry in &due {
            rt.handle_timer_event(&self.queue, entry).unwrap();
        }
        due.len()
    }

    pub fn all_durable_messages(&self, rt: &QueueRuntime) -> Vec<StoredMessageRecord> {
        let mut out = Vec::new();
        self.durable()
            .visit_queue_messages(&rt.qhash, |m| {
                out.push(m);
                Ok(())
            })
            .unwrap();
        out
    }
}
