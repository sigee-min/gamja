use contracts::{
    slab::SlabPort,
    sqs::{
        CreateQueueReq, CreateQueueResp, DeleteMessageReq, GetQueueAttributesReq,
        ReceiveMessageReq, SendMessageReq, SqsMessage, SqsPort, SqsResult,
    },
    table::PlatformTableEnsurePort,
};
use contracts_test_support::{ContentSlab, LocalDurability};
use model::time::{Clock, ManualClock};
use parking_lot::Mutex;
use sqs::{
    SqsConfig, SqsEngine,
    catalog::QueueRecord,
    cell::{QueueRuntime, store::CellDurableStore, wheel::TimingWheel},
};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use table::engine::TableEngine;
use tokio::sync::Notify;
use volume::{Limits, Store, device::Group};

pub const VIS_SECS: u32 = 30;
pub const BODY_BYTES: usize = 5 * 1024;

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

pub fn open_engine(
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    table: Arc<TableEngine>,
    config: SqsConfig,
) -> Arc<SqsEngine> {
    let ensure: Arc<dyn PlatformTableEnsurePort> = table.clone();
    SqsEngine::open(store, slab, table, ensure, config)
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
    pub _dir: tempfile::TempDir,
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
}
