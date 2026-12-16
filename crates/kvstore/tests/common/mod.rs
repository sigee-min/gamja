//! Deterministic mock `Clock` and fault-injecting wrapper over the real `table::TableEngine`
//! for `crates/kvstore` tests.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetResp, BatchGetTableItems, BatchWriteReq, BatchWriteResp,
    BatchWriteTableOps, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, Item, KeyCondition,
    KeyScalar, MAX_QUERY_LIMIT, PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues,
    ScanReq, TableId, TableKey, TablePort, TableRpcRequest, TableScanPort, TransactWriteAction,
    TransactWriteReq, TransactWriteResp, encode_rpc_request, platform_specs::kvstore_data_spec,
};
use contracts::test_support::{MemSlab, TestTablePort, impl_table_port};
use kvstore::{KvEngine, PubSubBroker, PubSubScope, RespValue, SessionState};
use model::time::Clock;
use model::{Error, Result};
use parking_lot::Mutex;
use table::engine::TableEngine;
use volume::{Limits, Store, device::Group};

#[allow(dead_code)]
pub async fn publish_on_test_worker(
    broker: &PubSubBroker,
    scope: &PubSubScope,
    channel: &[u8],
    payload: &[u8],
) -> std::result::Result<i64, RespValue> {
    let persist = broker.prepare_publish(scope, channel, payload).await?;
    tokio::task::spawn_blocking(persist)
        .await
        .map_err(|err| RespValue::error(format!("test publish worker failed: {err}")))?
}

/// Deterministic test clock with millisecond precision (zero sleeps).
pub struct MockClock {
    now_ms: AtomicU64,
}

impl MockClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(initial_ms),
        }
    }

    pub fn advance_ms(&self, delta: u64) {
        self.now_ms.fetch_add(delta, Ordering::SeqCst);
    }

    #[allow(dead_code)]
    pub fn set_ms(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

type PrepareHook = Box<dyn FnMut(usize, usize) -> Result<()> + Send>;
type WriteHook = Box<dyn FnOnce() + Send>;
type ReadObserver = Box<dyn FnMut(Option<&str>, &[Item]) + Send>;
type QueryObserver = Box<dyn FnMut(usize, &QueryReq) + Send>;
type QueryPageHook = Box<dyn Fn(&QueryReq, &mut QueryResp) -> Result<()> + Send>;

/// Thin fault-injection and observation wrapper over the real `table::TableEngine`.
pub struct RealKvTable {
    _dir: tempfile::TempDir,
    engine: TableEngine,
    created: Mutex<BTreeSet<TableId>>,
    pub read_observer: Mutex<Option<ReadObserver>>,
    pub before_batch_get_hook: Mutex<Option<WriteHook>>,
    pub batch_get_calls: AtomicUsize,
    pub batch_write_calls: AtomicUsize,
    pub on_prepare: Mutex<Option<PrepareHook>>,
    pub lose_commit_reply: AtomicBool,
    pub ambiguous_request: Mutex<Option<TransactWriteReq>>,
    pub transact_write_calls: AtomicUsize,
    pub query_calls: AtomicUsize,
    pub put_calls: AtomicUsize,
    pub unprocessed_get_remaining: AtomicUsize,
    pub unprocessed_write_remaining: AtomicUsize,
    pub always_unprocessed_get: AtomicBool,
    pub always_unprocessed_write: AtomicBool,
    pub fail_batch_write_on_call: AtomicUsize,
    before_write_hook: Mutex<Option<WriteHook>>,
    before_query_hook: Mutex<Option<WriteHook>>,
    query_observer: Mutex<Option<QueryObserver>>,
    pub query_page: Mutex<Option<QueryPageHook>>,
}

impl Default for RealKvTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RealKvTable {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("create kvstore test dir");
        let group =
            Group::create_image(dir.path().join("kv.img"), 32 << 20).expect("create kv image");
        let store = Arc::new(Store::new(group, Limits::default()).expect("open kv store"));
        let engine = TableEngine::new(store, Arc::new(MemSlab::default()));
        Self {
            _dir: dir,
            engine,
            created: Mutex::new(BTreeSet::new()),
            read_observer: Mutex::new(None),
            before_batch_get_hook: Mutex::new(None),
            batch_get_calls: AtomicUsize::new(0),
            batch_write_calls: AtomicUsize::new(0),
            on_prepare: Mutex::new(None),
            lose_commit_reply: AtomicBool::new(false),
            ambiguous_request: Mutex::new(None),
            transact_write_calls: AtomicUsize::new(0),
            query_calls: AtomicUsize::new(0),
            put_calls: AtomicUsize::new(0),
            unprocessed_get_remaining: AtomicUsize::new(0),
            unprocessed_write_remaining: AtomicUsize::new(0),
            always_unprocessed_get: AtomicBool::new(false),
            always_unprocessed_write: AtomicBool::new(false),
            fail_batch_write_on_call: AtomicUsize::new(0),
            before_write_hook: Mutex::new(None),
            before_query_hook: Mutex::new(None),
            query_observer: Mutex::new(None),
            query_page: Mutex::new(None),
        }
    }

    fn ensure_table(&self, id: TableId) -> Result<()> {
        let mut created = self.created.lock();
        if created.contains(&id) {
            return Ok(());
        }
        let mut schema = kvstore_data_spec().to_table_schema(id, 0)?;
        schema.name = format!("_gamja.kvstore.t{}", id.get());
        self.engine.create_table(&schema)?;
        created.insert(id);
        Ok(())
    }

    fn scan_all(&self, id: TableId) -> Vec<Item> {
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let resp = self
                .engine
                .scan(&ScanReq {
                    table_id: id,
                    index_name: None,
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: true,
                    limit: MAX_QUERY_LIMIT,
                    segment: 0,
                    total_segments: 1,
                    exclusive_start_key: cursor,
                })
                .expect("scan real kv table");
            out.extend(resp.items);
            cursor = resp.last_evaluated_key;
            if cursor.is_none() {
                break;
            }
        }
        out
    }

    #[allow(dead_code)]
    pub fn row_count(&self) -> usize {
        let ids: Vec<TableId> = self.created.lock().iter().copied().collect();
        ids.into_iter().map(|id| self.scan_all(id).len()).sum()
    }

    #[allow(dead_code)]
    pub fn get_raw_row(&self, pk: &str, sk: &str) -> Option<Item> {
        let ids: Vec<TableId> = self.created.lock().iter().copied().collect();
        let key = TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::String(sk.to_owned())),
        };
        for id in ids {
            if let Ok(resp) = self.engine.get_item(&GetItemReq {
                table_id: id,
                key: key.clone(),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            }) && let Some(item) = resp.item
            {
                return Some(item);
            }
        }
        None
    }

    #[allow(dead_code)]
    pub fn delete_raw_row(&self, pk: &str, sk: &str) -> bool {
        let ids: Vec<TableId> = self.created.lock().iter().copied().collect();
        let key = TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::String(sk.to_owned())),
        };
        for id in ids {
            if let Ok(resp) = self.engine.delete_item(&DeleteItemReq {
                table_id: id,
                key: key.clone(),
                condition: None,
                return_values: ReturnValues::AllOld,
            }) && resp.attributes.is_some()
            {
                return true;
            }
        }
        false
    }

    #[allow(dead_code)]
    pub fn rows_for_pk(&self, pk: &str) -> Vec<(String, Item)> {
        let ids: Vec<TableId> = self.created.lock().iter().copied().collect();
        let mut out = Vec::new();
        for id in ids {
            let mut cursor = None;
            loop {
                let resp = self
                    .engine
                    .query(&QueryReq {
                        table_id: id,
                        index_name: None,
                        key_condition: KeyCondition {
                            expression: "pk = :pk".into(),
                            expr_attr_names: BTreeMap::new(),
                            expr_attr_values: BTreeMap::from([(
                                ":pk".into(),
                                AttributeValue::S(pk.to_owned()),
                            )]),
                        },
                        filter: None,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                        scan_index_forward: true,
                        consistent_read: true,
                        limit: MAX_QUERY_LIMIT,
                        exclusive_start_key: cursor,
                    })
                    .expect("query rows_for_pk");
                for item in resp.items {
                    if let Some(AttributeValue::S(sk)) = item.get("sk") {
                        out.push((sk.clone(), item));
                    }
                }
                cursor = resp.last_evaluated_key;
                if cursor.is_none() {
                    break;
                }
            }
        }
        out
    }

    /// Reap items whose `ttl_secs <= now_secs` on the real table engine.
    #[allow(dead_code)]
    pub fn reap_expired_ttl_secs(&self, now_secs: u64) -> usize {
        let ids: Vec<TableId> = self.created.lock().iter().copied().collect();
        let mut reaped = 0usize;
        for id in ids {
            for item in self.scan_all(id) {
                let expired = match item.get("ttl_secs") {
                    Some(AttributeValue::N(s)) => s.parse::<u64>().is_ok_and(|ttl| ttl <= now_secs),
                    _ => false,
                };
                if expired
                    && let (Some(AttributeValue::S(pk)), Some(AttributeValue::S(sk))) =
                        (item.get("pk"), item.get("sk"))
                {
                    let _ = self.engine.delete_item(&DeleteItemReq {
                        table_id: id,
                        key: TableKey {
                            pk: KeyScalar::String(pk.clone()),
                            sk: Some(KeyScalar::String(sk.clone())),
                        },
                        condition: None,
                        return_values: ReturnValues::None,
                    });
                    reaped += 1;
                }
            }
        }
        reaped
    }

    #[allow(dead_code)]
    pub fn set_before_write_hook(&self, hook: WriteHook) {
        *self.before_write_hook.lock() = Some(hook);
    }

    #[allow(dead_code)]
    pub fn set_before_query_hook(&self, hook: WriteHook) {
        *self.before_query_hook.lock() = Some(hook);
    }

    #[allow(dead_code)]
    pub fn set_query_observer(&self, observer: QueryObserver) {
        *self.query_observer.lock() = Some(observer);
    }

    fn run_before_write_hook(&self) {
        let hook = self.before_write_hook.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn run_before_query_hook(&self) {
        let hook = self.before_query_hook.lock().take();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn run_query_observer(&self, call: usize, req: &QueryReq) {
        let mut obs = self.query_observer.lock().take();
        if let Some(ref mut f) = obs {
            f(call, req);
            let mut slot = self.query_observer.lock();
            if slot.is_none() {
                *slot = obs;
            }
        }
    }
}

impl TestTablePort for RealKvTable {
    fn delegate(&self) -> Option<&dyn TablePort> {
        Some(&self.engine)
    }

    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.ensure_table(req.table_id)?;
        self.run_before_write_hook();
        self.put_calls.fetch_add(1, Ordering::SeqCst);
        encode_rpc_request(&TableRpcRequest::PutItem(req.clone()))?;
        self.engine.put_item(req)
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.ensure_table(req.table_id)?;
        let resp = self.engine.get_item(req)?;
        if let Some(observe) = self.read_observer.lock().as_mut() {
            observe(req.projection_expr.as_deref(), resp.item.as_slice());
        }
        Ok(resp)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.ensure_table(req.table_id)?;
        self.engine.delete_item(req)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.ensure_table(req.table_id)?;
        self.run_before_query_hook();
        let call = self.query_calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.run_query_observer(call, req);
        let mut page = self.engine.query(req)?;
        if let Some(hook) = self.query_page.lock().as_ref() {
            hook(req, &mut page)?;
        }
        Ok(page)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let hook = self.before_batch_get_hook.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        self.batch_get_calls.fetch_add(1, Ordering::SeqCst);
        for t in &req.tables {
            self.ensure_table(t.table_id)?;
        }
        let force_all = self.always_unprocessed_get.load(Ordering::SeqCst);
        let partial_once = self
            .unprocessed_get_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            .is_ok();
        if !force_all && !partial_once {
            let resp = self.engine.batch_get(req)?;
            if let Some(observe) = self.read_observer.lock().as_mut() {
                for (req_t, resp_t) in req.tables.iter().zip(&resp.tables) {
                    observe(req_t.projection_expr.as_deref(), &resp_t.items);
                }
            }
            return Ok(resp);
        }
        let mut tables = Vec::with_capacity(req.tables.len());
        for t in &req.tables {
            if force_all {
                tables.push(BatchGetTableItems {
                    table_id: t.table_id,
                    items: Vec::new(),
                    unprocessed_keys: t.keys.clone(),
                });
                continue;
            }
            let split_at = if t.keys.len() > 1 {
                t.keys.len() / 2
            } else {
                t.keys.len()
            };
            let mut sub = t.clone();
            sub.keys.truncate(split_at);
            let mut resp = self.engine.batch_get(&BatchGetReq {
                tables: vec![sub],
                page_bytes: req.page_bytes,
            })?;
            let mut part = resp.tables.remove(0);
            if let Some(observe) = self.read_observer.lock().as_mut() {
                observe(t.projection_expr.as_deref(), &part.items);
            }
            part.unprocessed_keys.extend_from_slice(&t.keys[split_at..]);
            tables.push(part);
        }
        Ok(BatchGetResp { tables })
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let call_no = self.batch_write_calls.fetch_add(1, Ordering::SeqCst) + 1;
        let fail_on = self.fail_batch_write_on_call.load(Ordering::SeqCst);
        if fail_on > 0 && call_no == fail_on {
            return Err(Error::resource_exhausted(format!(
                "injected failure on batch_write call #{call_no}"
            )));
        }
        encode_rpc_request(&TableRpcRequest::BatchWrite(req.clone()))?;
        for t in &req.tables {
            self.ensure_table(t.table_id)?;
        }
        let force_all = self.always_unprocessed_write.load(Ordering::SeqCst);
        let partial_once = self
            .unprocessed_write_remaining
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1))
            .is_ok();
        if !force_all && !partial_once {
            return self.engine.batch_write(req);
        }
        let mut unprocessed = Vec::new();
        for t in &req.tables {
            if force_all {
                unprocessed.push(t.clone());
                continue;
            }
            let split_at = if t.ops.len() > 1 {
                t.ops.len() / 2
            } else {
                t.ops.len()
            };
            let mut sub = t.clone();
            sub.ops.truncate(split_at);
            let resp = self
                .engine
                .batch_write(&BatchWriteReq { tables: vec![sub] })?;
            unprocessed.extend(resp.unprocessed);
            if split_at < t.ops.len() {
                unprocessed.push(BatchWriteTableOps {
                    table_id: t.table_id,
                    ops: t.ops[split_at..].to_vec(),
                });
            }
        }
        Ok(BatchWriteResp { unprocessed })
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.run_before_write_hook();
        self.transact_write_calls.fetch_add(1, Ordering::SeqCst);
        encode_rpc_request(&TableRpcRequest::TransactWrite(req.clone()))?;
        for action in &req.items {
            let table_id = match action.as_ref() {
                TransactWriteAction::Put { table_id, .. }
                | TransactWriteAction::Delete { table_id, .. }
                | TransactWriteAction::ConditionCheck { table_id, .. }
                | TransactWriteAction::Update { table_id, .. } => *table_id,
            };
            self.ensure_table(table_id)?;
        }
        if let Some(hook) = self.on_prepare.lock().as_mut() {
            for (index, action) in req.items.iter().enumerate() {
                let pk_bytes = match action.as_ref() {
                    TransactWriteAction::Put { item, .. } => match item.get("pk") {
                        Some(AttributeValue::S(s)) => s.as_bytes(),
                        _ => &[],
                    },
                    TransactWriteAction::Delete { key, .. }
                    | TransactWriteAction::ConditionCheck { key, .. }
                    | TransactWriteAction::Update { key, .. } => match &key.pk {
                        KeyScalar::String(s) => s.as_bytes(),
                        _ => &[],
                    },
                };
                let shard = usize::from(kvstore::engine::schema::key_stripe(pk_bytes)) % 4;
                hook(index, shard)?;
            }
        }
        let resp = self.engine.transact_write(req)?;
        if self.lose_commit_reply.swap(false, Ordering::SeqCst) {
            *self.ambiguous_request.lock() = Some(req.clone());
            return Err(Error::OutcomeUnknown("lost commit reply".into()));
        }
        Ok(resp)
    }
}
impl_table_port!(RealKvTable);

/// Execute a string-slice command against `KvEngine`.
#[allow(dead_code)]
pub fn exec(engine: &KvEngine, session: &mut SessionState, parts: &[&str]) -> RespValue {
    let args: Vec<Bytes> = parts
        .iter()
        .map(|s| Bytes::copy_from_slice(s.as_bytes()))
        .collect();
    engine.execute(session, &args)
}
