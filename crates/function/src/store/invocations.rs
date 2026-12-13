//! `_gamja.function.invocations` TTL table persistence over `PlatformTableClient`.
#![forbid(unsafe_code)]

mod history;
use crate::history::{
    GetInvocationRequest, InvocationSummary, ListInvocationsRequest, ListInvocationsResponse,
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use async_trait::async_trait;
use contracts::table::{
    AttributeValue, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS,
    QueryReq, TableKey, TransactWriteAction, TransactWriteReq,
    platform_specs::FUNCTION_INVOCATIONS_TTL_ATTR,
};
use parking_lot::{Condvar, Mutex};
use tokio::{
    sync::{Notify, oneshot},
    task::AbortHandle,
};

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::{not_found, retry_item_lock},
    service_error,
};
use crate::{
    FunctionResult,
    invocations::{InvocationRecordStore, PendingInvocationWrite},
    ports::Page,
    record::{InvocationRecord, InvocationSource, InvocationStatus},
};

const PK_ATTR: &str = "pk";
const SK_ATTR: &str = "sk";
const STATUS_ATTR: &str = "status";
const ATTEMPTS_ATTR: &str = "attempts";
const DURATION_MS_ATTR: &str = "duration_ms";
const SOURCE_ATTR: &str = "source";
const ERROR_TYPE_ATTR: &str = "error_type";
const PAYLOAD_DIGEST_ATTR: &str = "payload_digest";
pub(super) const FUNCTION_INSTANCE_ID_ATTR: &str = "instance_id";
/// Maximum single-table delete batches per `purge_invocation_partition` pass (`10 * 100 = 1_000` rows).
const MAX_PURGE_BATCHES_PER_PASS: usize = 10;

struct PendingBlockingWrite {
    store: PlatformFunctionMetadataStore,
    record: InvocationRecord,
    tx: oneshot::Sender<FunctionResult<()>>,
}

#[derive(Default)]
struct GateState {
    next_id: u64,
    queued: HashMap<u64, PendingBlockingWrite>,
    running: usize,
}

/// Tracks queued and running `tokio::task::spawn_blocking` invocation persistence calls.
///
/// Queued payloads live inside `state.queued` rather than in the `spawn_blocking` closure so
/// synchronous cancellation (including from `Drop` on a saturated single-thread blocking pool) can
/// drop the cloned store handle immediately without waiting for a blocking thread to dequeue the
/// task, while `wait_blocking` / `wait_async` wait solely for already-running worker threads.
#[derive(Default)]
pub(super) struct InFlightBlockingGate {
    state: Mutex<GateState>,
    cv: Condvar,
    notify: Notify,
}

struct RunningGuard {
    gate: Arc<InFlightBlockingGate>,
}

impl Drop for RunningGuard {
    fn drop(&mut self) {
        let mut state = self.gate.state.lock();
        state.running = state.running.saturating_sub(1);
        if state.running == 0 {
            self.gate.cv.notify_all();
            self.gate.notify.notify_waiters();
        }
    }
}

struct QueuedCancelGuard {
    gate: Arc<InFlightBlockingGate>,
    abort: AbortHandle,
    id: u64,
}

impl Drop for QueuedCancelGuard {
    fn drop(&mut self) {
        self.abort.abort();
        self.gate.cancel_queued(self.id);
    }
}

impl InFlightBlockingGate {
    fn enqueue(&self, pending: PendingBlockingWrite) -> u64 {
        let mut state = self.state.lock();
        let id = state.next_id;
        state.next_id = id.wrapping_add(1);
        state.queued.insert(id, pending);
        id
    }

    fn cancel_queued(&self, id: u64) {
        let removed = self.state.lock().queued.remove(&id);
        drop(removed);
    }

    fn run_queued(self: Arc<Self>, id: u64) {
        let pending = {
            let mut state = self.state.lock();
            let Some(pending) = state.queued.remove(&id) else {
                return;
            };
            state.running += 1;
            pending
        };
        // `_running` is declared before `store` so even on unwind, `store` drops first.
        let _running = RunningGuard {
            gate: Arc::clone(&self),
        };
        let PendingBlockingWrite { store, record, tx } = pending;
        let result = store.put_invocation_record_sync(record);
        drop(store);
        let _ = tx.send(result);
    }

    pub(super) fn wait_blocking(&self) {
        let mut state = self.state.lock();
        while state.running > 0 {
            self.cv.wait(&mut state);
        }
    }

    pub(super) async fn wait_async(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.state.lock().running == 0 {
                return;
            }
            notified.await;
        }
    }
}

pub(super) fn invocation_pk(namespace: &str, function_name: &str, instance_id: &str) -> String {
    format!("{namespace}/{function_name}/{instance_id}")
}

pub(super) fn invocation_sk(started_ms: u64, request_id: &str) -> String {
    format!("{started_ms:013}#{request_id}")
}

fn encode_record(record: &InvocationRecord) -> Item {
    let mut item: Item = BTreeMap::new();
    item.insert(
        PK_ATTR.into(),
        AttributeValue::S(invocation_pk(
            &record.namespace,
            &record.function_name,
            &record.function_instance_id,
        )),
    );
    item.insert(
        SK_ATTR.into(),
        AttributeValue::S(invocation_sk(record.started_ms, &record.request_id)),
    );
    item.insert(
        STATUS_ATTR.into(),
        AttributeValue::S(record.status.as_str().into()),
    );
    item.insert(
        ATTEMPTS_ATTR.into(),
        AttributeValue::N(record.attempts.to_string()),
    );
    item.insert(
        DURATION_MS_ATTR.into(),
        AttributeValue::N(record.duration_ms.to_string()),
    );
    item.insert(
        SOURCE_ATTR.into(),
        AttributeValue::S(record.source.encode_attr()),
    );
    if let Some(err_type) = &record.error_type {
        item.insert(ERROR_TYPE_ATTR.into(), AttributeValue::S(err_type.clone()));
    }
    item.insert(
        PAYLOAD_DIGEST_ATTR.into(),
        AttributeValue::S(record.payload_digest.clone()),
    );
    item.insert(
        FUNCTION_INVOCATIONS_TTL_ATTR.into(),
        AttributeValue::N(record.ttl.to_string()),
    );
    item
}

fn decode_record(item: &Item) -> FunctionResult<InvocationRecord> {
    let get_s = |k: &str| -> FunctionResult<&str> {
        match item.get(k) {
            Some(AttributeValue::S(s)) => Ok(s.as_str()),
            _ => Err(service_error(format!("missing string attribute '{k}'"))),
        }
    };
    let get_u64 = |k: &str| -> FunctionResult<u64> {
        match item.get(k) {
            Some(AttributeValue::N(n)) => n
                .parse::<u64>()
                .map_err(|e| service_error(format!("invalid numeric attribute '{k}': {e}"))),
            _ => Err(service_error(format!("missing numeric attribute '{k}'"))),
        }
    };
    let pk = get_s(PK_ATTR)?;
    let mut parts = pk.splitn(3, '/');
    let (Some(namespace), Some(function_name), Some(function_instance_id)) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(service_error("malformed invocation pk"));
    };
    let sk = get_s(SK_ATTR)?;
    let (started_raw, request_id) = sk
        .split_once('#')
        .ok_or_else(|| service_error("malformed invocation sk"))?;
    let started_ms = started_raw
        .parse::<u64>()
        .map_err(|e| service_error(format!("invalid invocation started_ms: {e}")))?;
    let status = InvocationStatus::parse(get_s(STATUS_ATTR)?)
        .ok_or_else(|| service_error("unknown invocation status"))?;
    let attempts = get_u64(ATTEMPTS_ATTR)? as u32;
    let duration_ms = get_u64(DURATION_MS_ATTR)?;
    let source = InvocationSource::decode_attr(get_s(SOURCE_ATTR)?)
        .ok_or_else(|| service_error("unknown invocation source"))?;
    let error_type = match item.get(ERROR_TYPE_ATTR) {
        Some(AttributeValue::S(s)) => Some(s.clone()),
        _ => None,
    };
    let payload_digest = get_s(PAYLOAD_DIGEST_ATTR)?.to_owned();
    let ttl = get_u64(FUNCTION_INVOCATIONS_TTL_ATTR)?;
    Ok(InvocationRecord {
        namespace: namespace.to_owned(),
        function_name: function_name.to_owned(),
        function_instance_id: function_instance_id.to_owned(),
        started_ms,
        request_id: request_id.to_owned(),
        status,
        attempts,
        duration_ms,
        source,
        error_type,
        payload_digest,
        ttl,
    })
}

impl PlatformFunctionMetadataStore {
    pub(super) fn page_invocation_keys(
        &self,
        pk: &str,
        max_items: usize,
    ) -> FunctionResult<Page<TableKey>> {
        let mut query = QueryReq {
            table_id: self.invocations.id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "#pk = :pk".into(),
                expr_attr_names: [("#pk".into(), PK_ATTR.into())].into(),
                expr_attr_values: [(":pk".into(), AttributeValue::S(pk.to_owned()))].into(),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            scan_index_forward: true,
            limit: max_items.saturating_add(1).clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
            consistent_read: true,
        };
        let mut items = Vec::new();
        loop {
            let page = self.client.tables().query(&query).map_err(service_error)?;
            for item in page.items {
                let Some(AttributeValue::S(sk)) = item.get(SK_ATTR) else {
                    return Err(service_error("missing invocation sort key"));
                };
                if items.len() == max_items {
                    return Ok(Page {
                        items,
                        has_more: true,
                    });
                }
                items.push(TableKey {
                    pk: KeyScalar::String(pk.to_owned()),
                    sk: Some(KeyScalar::String(sk.clone())),
                });
            }
            match page.last_evaluated_key {
                Some(last_key) => query.exclusive_start_key = Some(last_key),
                None => {
                    return Ok(Page {
                        items,
                        has_more: false,
                    });
                }
            }
        }
    }

    pub(super) fn put_invocation_record_sync(
        &self,
        record: InvocationRecord,
    ) -> FunctionResult<()> {
        if self.write_invocation(&record, None)? {
            Ok(())
        } else {
            Err(not_found("Function", &record.function_name))
        }
    }

    fn write_invocation(
        &self,
        record: &InvocationRecord,
        condition: Option<contracts::table::ConditionExpr>,
    ) -> FunctionResult<bool> {
        if record.function_instance_id.is_empty() {
            return Err(not_found("Function", &record.function_name));
        }
        let key = FunctionKey::new(&record.namespace, &record.function_name);
        let item = encode_record(record);
        self.transact(
            vec![TransactWriteAction::Put {
                table_id: self.invocations.id,
                item,
                condition,
            }],
            self.functions.check_attr_eq(
                key.parent(self),
                FUNCTION_INSTANCE_ID_ATTR,
                &record.function_instance_id,
            ),
        )
    }

    /// Delete up to `MAX_PURGE_BATCHES_PER_PASS * MAX_TRANSACT_WRITE_ITEMS` invocation rows in
    /// `partition` via single-table transactions. Returns `Ok(true)` if more rows remain.
    pub(super) fn purge_invocation_partition_sync(&self, partition: &str) -> FunctionResult<bool> {
        for _ in 0..MAX_PURGE_BATCHES_PER_PASS {
            let page = self.page_invocation_keys(partition, MAX_TRANSACT_WRITE_ITEMS)?;
            if page.items.is_empty() {
                return Ok(false);
            }
            let items: Vec<TransactWriteAction> = page
                .items
                .into_iter()
                .map(|key| TransactWriteAction::Delete {
                    table_id: self.invocations.id,
                    key,
                    condition: None,
                })
                .collect();
            let req = TransactWriteReq {
                client_request_token: None,
                items,
            };
            retry_item_lock(|| self.client.tables().transact_write(&req))?;
            if !page.has_more {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn spawn_put_invocation_record(&self, record: InvocationRecord) -> PendingInvocationWrite {
        let gate = Arc::clone(&self.invocation_write_gate);
        let (tx, rx) = oneshot::channel();
        let id = gate.enqueue(PendingBlockingWrite {
            store: self.clone(),
            record,
            tx,
        });
        let run_gate = Arc::clone(&gate);
        let handle = tokio::task::spawn_blocking(move || run_gate.run_queued(id));
        let abort = handle.abort_handle();
        let cancel_gate = Arc::clone(&gate);
        let cancel_abort = abort.clone();
        let cancel = Box::new(move || {
            cancel_abort.abort();
            cancel_gate.cancel_queued(id);
        });
        let fut = async move {
            let _cancel_guard = QueuedCancelGuard { gate, abort, id };
            match rx.await {
                Ok(result) => result,
                Err(_) => Err(service_error("invocation record write cancelled")),
            }
        };
        PendingInvocationWrite::new(Box::pin(fut), Some(cancel))
    }
}

#[async_trait]
impl InvocationRecordStore for PlatformFunctionMetadataStore {
    async fn insert_missing_invocation(&self, record: InvocationRecord) -> FunctionResult<bool> {
        self.blocking(move |store| {
            store.write_invocation(&record, Some(store.invocations.existence(false)))
        })
        .await
    }

    async fn put_invocation_record(&self, record: InvocationRecord) -> FunctionResult<()> {
        let (fut, _cancel) = self.spawn_put_invocation_record(record).into_parts();
        fut.await
    }

    fn begin_put_invocation_record(
        self: Arc<Self>,
        record: InvocationRecord,
    ) -> PendingInvocationWrite {
        let pending = self.spawn_put_invocation_record(record);
        drop(self);
        pending
    }

    async fn list_invocations(
        &self,
        namespace: &str,
        request: ListInvocationsRequest,
    ) -> FunctionResult<ListInvocationsResponse> {
        let ns = namespace.to_owned();
        self.blocking(move |store| store.list_invocations_blocking(&ns, request))
            .await
    }
    async fn get_invocation(
        &self,
        namespace: &str,
        request: GetInvocationRequest,
    ) -> FunctionResult<InvocationSummary> {
        let ns = namespace.to_owned();
        self.blocking(move |store| store.get_invocation_blocking(&ns, request))
            .await
    }
    async fn wait_in_flight(&self) {
        self.invocation_write_gate.wait_async().await;
    }

    fn wait_in_flight_blocking(&self) {
        self.invocation_write_gate.wait_blocking();
    }
}
