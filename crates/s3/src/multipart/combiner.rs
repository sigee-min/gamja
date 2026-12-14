//! Bounded flat-combining coordinator for `CreateMultipartUpload` metadata & quota CAS commits.
//!
//! Eliminates global async lock serialization across concurrent `CreateMultipartUpload` requests:
//! - Uncontended callers acquire leadership via `try_acquire` and run inline with zero queue or
//!   channel hops.
//! - Contended callers enqueue into a bounded waiter queue (`MAX_QUEUED_CREATES = 16`), and the
//!   active leader coalesces up to `MAX_BATCH_CREATES` (`7`, bounded by `MAX_STATE_MUTATIONS = 32`)
//!   requests into a single `quota::charge(state, K, K * SESSION_CHARGE, all_changes)` CAS call.
//! - Every caller uses an RAII [`QuotaGuard`] so any validation, CAS, cancellation, or quota-limit
//!   failure restores `state.quota` exactly.

use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use contracts::table::TransactWriteAction;
use model::DatasetId;
use parking_lot::Mutex;
use s3s::{S3ErrorCode, S3Result, dto::ChecksumAlgorithm};
use tokio::sync::{Semaphore, oneshot};

use super::{
    Phase, RETRIES, RefundProgress, SESSION_CHARGE, Upload,
    common::{NewSessionParams, new_session},
    quota,
    records::{MP_PK_TTL, build_multipart_item, build_upload_item, missing_cond, upload_ttl_secs},
    ttl_sk,
};
use crate::{
    Gateway,
    object::now,
    server::{Quota, State, random_id},
};

const MAX_QUEUED_CREATES: usize = 16;
const MUTATIONS_PER_CREATE: usize = 2;
const MAX_BATCH_CREATES: usize = 7;

type CreateResult = (String, String, String);

pub(crate) struct CreateParams {
    pub(crate) bucket: String,
    pub(crate) key: String,
    pub(crate) principal: String,
    pub(crate) dataset: DatasetId,
    pub(crate) web: Option<super::web::Metadata>,
    pub(crate) content_type: Option<String>,
    pub(crate) content_encoding: Option<String>,
    pub(crate) metadata: BTreeMap<String, String>,
    pub(crate) checksum_algorithm: Option<ChecksumAlgorithm>,
    pub(crate) branch: Option<contracts::branch::BranchSelector>,
}

struct QuotaGuard {
    quota: Arc<Quota>,
    bytes: u64,
    armed: bool,
}

impl QuotaGuard {
    fn reserve(quota: &Arc<Quota>, bytes: u64) -> S3Result<Self> {
        quota.reserve(bytes)?;
        Ok(Self {
            quota: Arc::clone(quota),
            bytes,
            armed: true,
        })
    }

    fn commit(&mut self) {
        if self.armed {
            self.armed = false;
            self.quota.commit_durable(self.bytes, self.bytes);
        }
    }
}

impl Drop for QuotaGuard {
    fn drop(&mut self) {
        if self.armed {
            self.quota.release(self.bytes);
        }
    }
}

struct PendingItem {
    params: CreateParams,
    quota_guard: QuotaGuard,
    _request_lease: Option<Arc<dyn Send + Sync>>,
}

struct PendingCreate {
    id: u64,
    item: PendingItem,
    reply: oneshot::Sender<S3Result<CreateResult>>,
}

struct PeerReplies {
    peers: Vec<PendingCreate>,
}

impl PeerReplies {
    fn new(peers: Vec<PendingCreate>) -> Self {
        Self { peers }
    }

    fn take(&mut self) -> Vec<PendingCreate> {
        std::mem::take(&mut self.peers)
    }
}

impl Drop for PeerReplies {
    fn drop(&mut self) {
        for peer in self.peers.drain(..) {
            let _ = peer.reply.send(Err(s3s::s3_error!(ServiceUnavailable)));
        }
    }
}

struct QueueCancelGuard<'a> {
    combiner: &'a MultipartCreateCombiner,
    id: Option<u64>,
}

impl QueueCancelGuard<'_> {
    fn disarm(&mut self) {
        self.id = None;
    }
}

impl Drop for QueueCancelGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let mut queue = self.combiner.queue.lock();
            if let Some(pos) = queue.iter().position(|entry| entry.id == id) {
                queue.remove(pos);
            }
        }
    }
}

/// Bounded flat-combining coordinator for `CreateMultipartUpload` requests.
pub(crate) struct MultipartCreateCombiner {
    leader_sem: Semaphore,
    queue_slots: Semaphore,
    next_id: AtomicU64,
    queue: Mutex<VecDeque<PendingCreate>>,
}

impl Default for MultipartCreateCombiner {
    fn default() -> Self {
        Self::new()
    }
}

impl MultipartCreateCombiner {
    pub(crate) fn new() -> Self {
        Self {
            leader_sem: Semaphore::new(1),
            queue_slots: Semaphore::new(MAX_QUEUED_CREATES),
            next_id: AtomicU64::new(1),
            queue: Mutex::new(VecDeque::new()),
        }
    }

    /// Execute a `CreateMultipartUpload` metadata + quota commit, coalescing with concurrent
    /// callers when contended and running inline without queue hops when idle.
    pub(crate) async fn execute(
        &self,
        gateway: &Gateway,
        params: CreateParams,
        request_lease: Option<Arc<dyn Send + Sync>>,
    ) -> S3Result<CreateResult> {
        let quota_guard = QuotaGuard::reserve(&gateway.state.quota, SESSION_CHARGE)?;

        if let Ok(_leader_permit) = self.leader_sem.try_acquire() {
            return self
                .run_single(gateway, params, quota_guard, request_lease)
                .await;
        }

        let _slot_permit = self
            .queue_slots
            .acquire()
            .await
            .map_err(|_| s3s::s3_error!(ServiceUnavailable))?;

        if let Ok(_leader_permit) = self.leader_sem.try_acquire() {
            drop(_slot_permit);
            return self
                .run_single(gateway, params, quota_guard, request_lease)
                .await;
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = oneshot::channel();
        {
            let mut queue = self.queue.lock();
            queue.push_back(PendingCreate {
                id,
                item: PendingItem {
                    params,
                    quota_guard,
                    _request_lease: request_lease,
                },
                reply: tx,
            });
        }
        let mut cancel_guard = QueueCancelGuard {
            combiner: self,
            id: Some(id),
        };

        let leader_permit = tokio::select! {
            res = &mut rx => {
                cancel_guard.disarm();
                return res.map_err(|_| s3s::s3_error!(OperationAborted))?;
            }
            permit = self.leader_sem.acquire() => {
                permit.map_err(|_| s3s::s3_error!(ServiceUnavailable))?
            }
        };

        match rx.try_recv() {
            Ok(res) => {
                cancel_guard.disarm();
                drop(leader_permit);
                return res;
            }
            Err(oneshot::error::TryRecvError::Closed) => {
                cancel_guard.disarm();
                drop(leader_permit);
                return Err(s3s::s3_error!(OperationAborted));
            }
            Err(oneshot::error::TryRecvError::Empty) => {}
        }

        cancel_guard.disarm();
        let (own_item, peers) = self.pop_batch(id);
        let Some(own_item) = own_item else {
            drop(leader_permit);
            return Err(s3s::s3_error!(OperationAborted));
        };

        if peers.is_empty() {
            let state = gateway.state.clone();
            let res = gateway
                .blocking(move || execute_single(&state, own_item))
                .await;
            drop(leader_permit);
            return res;
        }

        let state = gateway.state.clone();
        let mut peer_replies = PeerReplies::new(peers);
        let res = gateway
            .blocking(move || {
                let peers = peer_replies.take();
                execute_batch(&state, own_item, peers)
            })
            .await;
        drop(leader_permit);
        res
    }

    async fn run_single(
        &self,
        gateway: &Gateway,
        params: CreateParams,
        quota_guard: QuotaGuard,
        request_lease: Option<Arc<dyn Send + Sync>>,
    ) -> S3Result<CreateResult> {
        let state = gateway.state.clone();
        let item = PendingItem {
            params,
            quota_guard,
            _request_lease: request_lease,
        };
        gateway.blocking(move || execute_single(&state, item)).await
    }

    fn pop_batch(&self, self_id: u64) -> (Option<PendingItem>, Vec<PendingCreate>) {
        let mut queue = self.queue.lock();
        let mut own = None;
        let mut peers = Vec::with_capacity(MAX_BATCH_CREATES.saturating_sub(1));
        let mut remaining = VecDeque::with_capacity(queue.len());
        while let Some(entry) = queue.pop_front() {
            if entry.id == self_id {
                own = Some(entry.item);
            } else if entry.reply.is_closed() {
                // Cancelled waiter: drop entry and its QuotaGuard immediately.
            } else if peers.len() < MAX_BATCH_CREATES - 1 {
                peers.push(entry);
            } else {
                remaining.push_back(entry);
            }
        }
        *queue = remaining;
        (own, peers)
    }
}

struct PreparedCreate {
    result: CreateResult,
    quota_guard: QuotaGuard,
    _request_lease: Option<Arc<dyn Send + Sync>>,
    reply: Option<oneshot::Sender<S3Result<CreateResult>>>,
}

fn prepare_create(
    state: &State,
    item: PendingItem,
    mutations: &mut Vec<TransactWriteAction>,
) -> S3Result<PreparedCreate> {
    let PendingItem {
        params,
        quota_guard,
        _request_lease,
    } = item;
    let id = random_id()?;
    let session = new_session(NewSessionParams {
        bucket: params.bucket.clone(),
        key: params.key.clone(),
        owner: params.principal,
        created: now(),
        content_type: params.content_type,
        content_encoding: params.content_encoding,
        metadata: params.metadata,
        checksum_algorithm: params.checksum_algorithm,
        branch: params.branch,
    });
    let upload = Upload {
        id: id.clone(),
        web: params.web,
        dataset: params.dataset.0,
        sequence: 0,
        session,
        phase: Phase::Open,
        inflight: None,
        refunded: RefundProgress::default(),
    };
    let ttl = upload_ttl_secs(&upload, state);
    let (upload_item, _) = build_upload_item(&upload, ttl)?;
    let (ttl_item, _) =
        build_multipart_item(MP_PK_TTL, &ttl_sk(&upload), id.as_bytes(), Some(ttl))?;
    mutations.push(TransactWriteAction::Put {
        table_id: state.s3_tables.uploads,
        item: upload_item,
        condition: Some(missing_cond("upload_id")),
    });
    mutations.push(TransactWriteAction::Put {
        table_id: state.s3_tables.multipart,
        item: ttl_item,
        condition: None,
    });
    Ok(PreparedCreate {
        result: (params.bucket, params.key, id),
        quota_guard,
        _request_lease,
        reply: None,
    })
}

fn execute_single(state: &State, item: PendingItem) -> S3Result<CreateResult> {
    let mut mutations = Vec::with_capacity(MUTATIONS_PER_CREATE);
    let mut prepared = prepare_create(state, item, &mut mutations)?;
    let _durable_op = state.quota.begin_durable_op();
    quota::charge(state, 1, SESSION_CHARGE, mutations)?;
    prepared.quota_guard.commit();
    Ok(prepared.result)
}

fn execute_batch(
    state: &State,
    own_item: PendingItem,
    peers: Vec<PendingCreate>,
) -> S3Result<CreateResult> {
    let total = 1 + peers.len();
    let mut mutations = Vec::with_capacity(total * MUTATIONS_PER_CREATE);
    let mut prepared = Vec::with_capacity(total);
    let mut own_err = None;
    let mut own_index = None;

    match prepare_create(state, own_item, &mut mutations) {
        Ok(entry) => {
            own_index = Some(prepared.len());
            prepared.push(entry);
        }
        Err(err) => {
            own_err = Some(err);
        }
    }

    for peer in peers {
        let mut peer_mutations = Vec::with_capacity(MUTATIONS_PER_CREATE);
        match prepare_create(state, peer.item, &mut peer_mutations) {
            Ok(mut entry) => {
                entry.reply = Some(peer.reply);
                mutations.extend(peer_mutations);
                prepared.push(entry);
            }
            Err(err) => {
                let _ = peer.reply.send(Err(err));
            }
        }
    }

    let own_outcome = commit_prepared(state, prepared, mutations, own_index);
    match own_err {
        Some(err) => Err(err),
        None => own_outcome,
    }
}

fn commit_prepared(
    state: &State,
    prepared: Vec<PreparedCreate>,
    mutations: Vec<TransactWriteAction>,
    own_index: Option<usize>,
) -> S3Result<CreateResult> {
    let k = prepared.len();
    if k == 0 {
        return Err(s3s::s3_error!(InternalError));
    }
    let _durable_op = state.quota.begin_durable_op();
    match quota::charge(
        state,
        k as u64,
        (k as u64) * SESSION_CHARGE,
        mutations.clone(),
    ) {
        Ok(()) => deliver_outcomes(prepared, k, None, own_index),
        Err(err) if err.code() == &S3ErrorCode::SlowDown => {
            match commit_partial_fit(state, &mutations, k) {
                Ok(fit) => deliver_outcomes(prepared, fit, None, own_index),
                Err(failure) => deliver_outcomes(prepared, 0, Some(&failure), own_index),
            }
        }
        Err(err) => deliver_outcomes(prepared, 0, Some(&err), own_index),
    }
}

fn commit_partial_fit(
    state: &State,
    mutations: &[TransactWriteAction],
    max_items: usize,
) -> S3Result<usize> {
    for _ in 0..RETRIES {
        let fit = quota::available_creates(state)?.min(max_items);
        if fit == 0 {
            return Ok(0);
        }
        match quota::charge(
            state,
            fit as u64,
            (fit as u64) * SESSION_CHARGE,
            mutations[..fit * MUTATIONS_PER_CREATE].to_vec(),
        ) {
            Ok(()) => return Ok(fit),
            Err(err) if err.code() == &S3ErrorCode::SlowDown => continue,
            Err(err) => return Err(err),
        }
    }
    Err(s3s::s3_error!(
        OperationAborted,
        "Native multipart quota changed concurrently"
    ))
}

fn deliver_outcomes(
    prepared: Vec<PreparedCreate>,
    admitted: usize,
    shared_err: Option<&s3s::S3Error>,
    own_index: Option<usize>,
) -> S3Result<CreateResult> {
    let mut own_outcome = None;
    for (idx, mut entry) in prepared.into_iter().enumerate() {
        let outcome = if idx < admitted {
            entry.quota_guard.commit();
            Ok(entry.result)
        } else if let Some(err) = shared_err {
            Err(clone_s3_error(err))
        } else {
            Err(s3s::s3_error!(SlowDown, "Native multipart quota exceeded"))
        };
        if Some(idx) == own_index {
            own_outcome = Some(outcome);
        } else if let Some(reply) = entry.reply.take() {
            let _ = reply.send(outcome);
        }
    }
    own_outcome.unwrap_or_else(|| Err(s3s::s3_error!(InternalError)))
}

fn clone_s3_error(err: &s3s::S3Error) -> s3s::S3Error {
    let code = err.code().clone();
    match err.message() {
        Some(msg) => s3s::S3Error::with_message(code, msg.to_owned()),
        None => s3s::S3Error::new(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, multipart::records::read_quota};
    use contracts::{
        table::{
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, PartitionDirectoryPort,
            PartitionDirectorySnapshot, PartitionRange, PlatformTableClient,
            PlatformTableEnsurePort, TableId, TableName, TablePort, TableSchema, TransactWriteReq,
            TransactWriteResp,
        },
        test_support::MemTable,
    };
    use std::{
        collections::HashSet,
        sync::atomic::{AtomicUsize, Ordering as AtomicOrdering},
    };
    use tokio::{sync::Notify, task::JoinSet};

    struct CountingTablePort {
        inner: MemTable,
        apply_calls: AtomicUsize,
        max_apply_len: AtomicUsize,
        gate: Mutex<Option<Arc<Notify>>>,
    }

    impl CountingTablePort {
        fn new() -> Self {
            Self {
                inner: MemTable::new(),
                apply_calls: AtomicUsize::new(0),
                max_apply_len: AtomicUsize::new(0),
                gate: Mutex::new(None),
            }
        }

        fn set_first_apply_gate(&self, notify: Arc<Notify>) {
            *self.gate.lock() = Some(notify);
        }

        fn reset_counts(&self) {
            self.apply_calls.store(0, AtomicOrdering::SeqCst);
            self.max_apply_len.store(0, AtomicOrdering::SeqCst);
        }
    }

    impl contracts::test_support::TestTablePort for CountingTablePort {
        fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
            Some(&self.inner)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> model::Result<TransactWriteResp> {
            if let Some(gate) = self.gate.lock().take() {
                let rt = tokio::runtime::Handle::current();
                rt.block_on(gate.notified());
            }
            self.apply_calls.fetch_add(1, AtomicOrdering::SeqCst);
            self.max_apply_len
                .fetch_max(req.items.len(), AtomicOrdering::SeqCst);
            self.inner.transact_write(req)
        }
    }
    contracts::test_support::impl_table_port!(CountingTablePort);

    impl PartitionDirectoryPort for CountingTablePort {
        fn get_table_schema(&self, table_id: TableId) -> model::Result<TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> model::Result<TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(&self, table_id: TableId) -> model::Result<PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> model::Result<PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }

    impl PlatformTableEnsurePort for CountingTablePort {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> model::Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    fn test_gateway(
        max_uploads: usize,
        max_spool_bytes: u64,
    ) -> (tempfile::TempDir, Gateway, Arc<CountingTablePort>) {
        let dir = tempfile::tempdir().unwrap();
        let base = crate::test_support::in_memory_persistent_state();
        let counting = Arc::new(CountingTablePort::new());
        let persistent = crate::PersistentState {
            tables: PlatformTableClient::from_unified(counting.clone()),
            parts: base.parts.clone(),
        };
        let mut cfg = Config::new(
            persistent,
            crate::test_support::StaticBucketDirectory::empty(),
        );
        cfg.multipart.max_multipart_uploads = max_uploads;
        cfg.limits.max_object_bytes = 1024;
        cfg.limits.max_spool_bytes = max_spool_bytes;
        cfg.limits.storage_workers = 4;
        let gw = Gateway::build(base.parts, cfg, true).unwrap();
        counting.reset_counts();
        (dir, gw, counting)
    }

    fn assert_quota_used_exact(gw: &Gateway, expected_used: u64) {
        let remaining = gw
            .state
            .config
            .limits
            .max_spool_bytes
            .checked_sub(expected_used)
            .expect("expected_used exceeds max_spool_bytes");
        if remaining > 0 {
            gw.state
                .quota
                .reserve(remaining)
                .expect("expected exact remaining quota bytes to be available");
        }
        assert_eq!(
            gw.state.quota.reserve(1).unwrap_err().code(),
            &S3ErrorCode::SlowDown,
            "quota had more remaining bytes than expected (expected used={expected_used})"
        );
        if remaining > 0 {
            gw.state.quota.release(remaining);
        }
    }

    fn sample_params(idx: usize) -> CreateParams {
        CreateParams {
            bucket: "bucket-a".to_owned(),
            key: format!("obj-{idx}"),
            principal: "owner".to_owned(),
            dataset: DatasetId(1),
            web: None,
            content_type: None,
            content_encoding: None,
            metadata: BTreeMap::new(),
            checksum_algorithm: None,
            branch: None,
        }
    }

    #[tokio::test]
    async fn uncontended_fast_path_commits_single_create_and_charges_quota() {
        let (_dir, gw, store) = test_gateway(64, 16 * 1024 * 1024);
        let (bucket, key, id) = gw
            .state
            .create_combiner
            .execute(&gw, sample_params(1), None)
            .await
            .unwrap();
        assert_eq!((bucket.as_str(), key.as_str()), ("bucket-a", "obj-1"));
        assert!(!id.is_empty());
        assert_eq!(store.apply_calls.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(store.max_apply_len.load(AtomicOrdering::SeqCst), 3);
        let (slots, bytes) = read_quota(&gw.state.s3_tables).unwrap();
        assert_eq!((slots, bytes), (1, SESSION_CHARGE));
        assert_quota_used_exact(&gw, SESSION_CHARGE);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sixteen_way_concurrent_creates_coalesce_into_fewer_apply_calls() {
        let (_dir, gw, store) = test_gateway(128, 16 * 1024 * 1024);
        let gate = Arc::new(Notify::new());
        store.set_first_apply_gate(Arc::clone(&gate));

        let mut join = JoinSet::new();
        for idx in 0..16usize {
            let g = gw.clone();
            join.spawn(async move {
                g.state
                    .create_combiner
                    .execute(&g, sample_params(idx), None)
                    .await
                    .unwrap()
            });
        }

        // Wait deterministically until the remaining 15 callers are queued behind the active leader.
        while gw.state.create_combiner.queue.lock().len() < 15 {
            tokio::task::yield_now().await;
        }
        gate.notify_one();

        let mut ids = HashSet::new();
        while let Some(res) = join.join_next().await {
            let (_b, _k, id) = res.unwrap();
            assert!(ids.insert(id));
        }
        assert_eq!(ids.len(), 16);

        let calls = store.apply_calls.load(AtomicOrdering::SeqCst);
        let max_len = store.max_apply_len.load(AtomicOrdering::SeqCst);
        // 1 uncontended fast-path leader (1 create) + 15 coalesced in batches of <=7 (7 + 7 + 1) = 4 calls.
        assert!(
            calls <= 4,
            "expected <=4 coalesced CAS apply calls for 16 creates, got {calls}"
        );
        assert!(
            max_len > 3 && max_len <= MAX_BATCH_CREATES + MAX_BATCH_CREATES * MUTATIONS_PER_CREATE,
            "expected batched apply length in (3..=21], got {max_len}"
        );

        let (slots, bytes) = read_quota(&gw.state.s3_tables).unwrap();
        assert_eq!(slots, 16);
        assert_eq!(bytes, 16 * SESSION_CHARGE);
        assert_quota_used_exact(&gw, 16 * SESSION_CHARGE);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn quota_limit_rollback_restores_exact_quota_on_partial_and_full_rejection() {
        // Test 1: max_multipart_uploads = 5 (byte spool limit is large, so partial batch hits slot cap).
        let (_dir, gw, store) = test_gateway(5, 16 * 1024 * 1024);
        let gate = Arc::new(Notify::new());
        store.set_first_apply_gate(Arc::clone(&gate));

        let mut join = JoinSet::new();
        for idx in 0..16usize {
            let g = gw.clone();
            join.spawn(async move {
                g.state
                    .create_combiner
                    .execute(&g, sample_params(idx), None)
                    .await
            });
        }
        while gw.state.create_combiner.queue.lock().len() < 15 {
            tokio::task::yield_now().await;
        }
        gate.notify_one();

        let mut ok = 0usize;
        let mut slow_down = 0usize;
        while let Some(res) = join.join_next().await {
            match res.unwrap() {
                Ok(_) => ok += 1,
                Err(err) => {
                    assert_eq!(err.code(), &S3ErrorCode::SlowDown);
                    slow_down += 1;
                }
            }
        }
        assert_eq!(ok, 5);
        assert_eq!(slow_down, 11);
        let (slots, bytes) = read_quota(&gw.state.s3_tables).unwrap();
        assert_eq!(slots, 5);
        assert_eq!(bytes, 5 * SESSION_CHARGE);
        assert_quota_used_exact(&gw, 5 * SESSION_CHARGE);

        // Full rejection when already at max_multipart_uploads leaves quota untouched.
        let err = gw
            .state
            .create_combiner
            .execute(&gw, sample_params(99), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), &S3ErrorCode::SlowDown);
        assert_quota_used_exact(&gw, 5 * SESSION_CHARGE);

        // Test 2: max_spool_bytes tightly caps total byte reservation across concurrent callers.
        let (_dir2, gw2, _store2) = test_gateway(64, 3 * SESSION_CHARGE);
        let mut join2 = JoinSet::new();
        for idx in 0..8usize {
            let g = gw2.clone();
            join2.spawn(async move {
                g.state
                    .create_combiner
                    .execute(&g, sample_params(idx), None)
                    .await
            });
        }
        let mut ok2 = 0usize;
        let mut rejected2 = 0usize;
        while let Some(res) = join2.join_next().await {
            match res.unwrap() {
                Ok(_) => ok2 += 1,
                Err(err) => {
                    assert_eq!(err.code(), &S3ErrorCode::SlowDown);
                    rejected2 += 1;
                }
            }
        }
        assert_eq!((ok2, rejected2), (3, 5));
        let (slots2, bytes2) = read_quota(&gw2.state.s3_tables).unwrap();
        assert_eq!(slots2, 3);
        assert_eq!(bytes2, 3 * SESSION_CHARGE);
        assert_quota_used_exact(&gw2, 3 * SESSION_CHARGE);
    }

    #[tokio::test]
    async fn cancelled_waiter_releases_quota_and_does_not_stall_peers() {
        let (_dir, gw, store) = test_gateway(64, 16 * 1024 * 1024);
        let gate = Arc::new(Notify::new());
        store.set_first_apply_gate(Arc::clone(&gate));

        let g1 = gw.clone();
        let h1 = tokio::spawn(async move {
            g1.state
                .create_combiner
                .execute(&g1, sample_params(1), None)
                .await
        });
        let g_cancel = gw.clone();
        let h_cancel = tokio::spawn(async move {
            g_cancel
                .state
                .create_combiner
                .execute(&g_cancel, sample_params(2), None)
                .await
        });
        let g3 = gw.clone();
        let h3 = tokio::spawn(async move {
            g3.state
                .create_combiner
                .execute(&g3, sample_params(3), None)
                .await
        });

        while gw.state.create_combiner.queue.lock().len() < 2 {
            tokio::task::yield_now().await;
        }
        // Cancel the middle waiter before releasing the leader gate.
        h_cancel.abort();
        let _ = h_cancel.await;
        gate.notify_one();

        assert!(h1.await.unwrap().is_ok());
        assert!(h3.await.unwrap().is_ok());
        let (slots, bytes) = read_quota(&gw.state.s3_tables).unwrap();
        assert_eq!(slots, 2);
        assert_eq!(bytes, 2 * SESSION_CHARGE);
        assert_quota_used_exact(&gw, 2 * SESSION_CHARGE);
    }
}
