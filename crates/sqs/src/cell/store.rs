//! Durable KV + `SlabPort` persistence adapter over `volume::Store::commit_kv_ops` and
//! `volume::Snapshot::get_with` for sharded SQS queue cells.

mod generation;
pub use generation::LiveGeneration;

use super::codec::{
    CellKvRecord, CellKvRecordRef, PayloadStorage, StoredDedupRecord, StoredDedupRecordRef,
    StoredMessageRecord, StoredMessageRecordRef, decode_cell_record, encode_cell_record_ref,
};
use super::fifo_order::GroupHeadCas;
use crate::extended::SLAB_SPILL_THRESHOLD_BYTES;
use contracts::{
    slab::{
        CommitGuards, ExtentRootDomain, ExtentRootSink, ExtentRootVisitor, SlabPort, StagedExtents,
        TracedExtentRoot,
    },
    sqs::{SqsError, SqsResult},
    storage::{
        KvBatchOp, KvCommitStatus, KvDurabilityPort, NoopKvDurabilityPort,
        SQS_CELL_PREFIX as SQS_KEY_PREFIX, encode_tkv1_ops,
    },
};
use std::{sync::Arc, time::Duration};
use volume::{KvGuard, KvOp, KvWrite, Snapshot, Store, tree::MAX_SCAN};

const SQS_MSG_GLOBAL_PREFIX: &[u8] = b"SQS1\0m\0";
const KV_COMMIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Compute deterministic 8-byte queue hash used as the prefix for all KV entries of `queue_pk`.
pub fn queue_hash(queue_pk: &str) -> [u8; 8] {
    let digest = blake3::hash(queue_pk.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_bytes()[..8]);
    out
}

fn qkey(tag: &[u8; 2], qhash: &[u8; 8], tail: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8 + tail.len());
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(tag);
    k.extend_from_slice(qhash);
    k.extend_from_slice(tail);
    k
}

pub fn msg_prefix(qhash: &[u8; 8]) -> Vec<u8> {
    qkey(b"m\0", qhash, &[])
}

pub fn cell_prefix(qhash: &[u8; 8], cell: u16) -> Vec<u8> {
    qkey(b"m\0", qhash, &cell.to_be_bytes())
}

pub fn msg_key(qhash: &[u8; 8], cell: u16, seq: u64) -> Vec<u8> {
    let mut tail = [0u8; 10];
    tail[..2].copy_from_slice(&cell.to_be_bytes());
    tail[2..].copy_from_slice(&seq.to_be_bytes());
    qkey(b"m\0", qhash, &tail)
}

pub fn dedup_prefix(qhash: &[u8; 8]) -> Vec<u8> {
    qkey(b"d\0", qhash, &[])
}

pub fn dedup_key(qhash: &[u8; 8], scope_key: &str, dedup_id: &str) -> Vec<u8> {
    let scope_hash = blake3::hash(scope_key.as_bytes());
    let dedup_hash = blake3::hash(dedup_id.as_bytes());
    let mut tail = [0u8; 32];
    tail[..16].copy_from_slice(&scope_hash.as_bytes()[..16]);
    tail[16..].copy_from_slice(&dedup_hash.as_bytes()[..16]);
    qkey(b"d\0", qhash, &tail)
}

pub(super) fn transfer_key(qhash: &[u8; 8], transfer_id: &str) -> Vec<u8> {
    let mut key = dedup_prefix(qhash);
    // FIFO keys have a 32-byte suffix. A longer suffix reserves a separate keyspace
    // while keeping transfer markers in the existing expiry and queue purge scans.
    key.push(b't');
    key.extend_from_slice(blake3::hash(transfer_id.as_bytes()).as_bytes());
    key
}

/// Pluggable multi-disk store router for SQS queue cell durability (mirroring `RdbStoreRouter`).
pub trait SqsStoreRouter: Send + Sync {
    /// Atomically resolve and pin both the durable [`volume::Store`] and its shard-scoped
    /// [`KvDurabilityPort`] for the SQS queue identified by `shard_key` in a single lookup.
    fn open_queue_handles(
        &self,
        shard_key: &[u8],
    ) -> model::Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)>;

    /// Reclaim any durable route pin once the queue's persisted records have been purged.
    fn unpin_queue(&self, _shard_key: &[u8]) -> model::Result<()> {
        Ok(())
    }
}

/// Single-store [`SqsStoreRouter`] adapter for standalone tests and single-store callers.
pub struct SingleSqsStoreRouter {
    store: Arc<Store>,
}

impl SingleSqsStoreRouter {
    pub fn new(store: Arc<Store>) -> Self {
        Self { store }
    }
}

impl SqsStoreRouter for SingleSqsStoreRouter {
    fn open_queue_handles(
        &self,
        _shard_key: &[u8],
    ) -> model::Result<(Arc<Store>, Arc<dyn KvDurabilityPort>)> {
        Ok((Arc::clone(&self.store), Arc::new(NoopKvDurabilityPort)))
    }
}

/// Durable KV + `SlabPort` backend shared across all sharded SQS queue cells on an agent.
#[derive(Clone)]
pub struct CellDurableStore {
    pub(super) store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
    durability: Arc<dyn KvDurabilityPort>,
}

pub(super) struct MessageDelete {
    pub cell_idx: usize,
    pub seq: u64,
    key: Vec<u8>,
    slab: Option<PayloadStorage>,
    pub delayed: bool,
}

impl MessageDelete {
    pub fn new(qhash: &[u8; 8], msg: StoredMessageRecord, recovered_at_ms: u64) -> Self {
        Self {
            cell_idx: usize::from(msg.cell) % super::NUM_CELLS,
            seq: msg.seq,
            key: msg_key(qhash, msg.cell, msg.seq),
            delayed: super::refill::spill_is_delayed(&(&msg).into(), recovered_at_ms),
            slab: match msg.payload {
                PayloadStorage::Inline(_) => None,
                payload => Some(payload),
            },
        }
    }
}

impl CellDurableStore {
    pub fn new(store: Arc<Store>, slab: Arc<dyn SlabPort>) -> Self {
        Self::with_durability(store, slab, Arc::new(NoopKvDurabilityPort))
    }

    pub fn with_durability(
        store: Arc<Store>,
        slab: Arc<dyn SlabPort>,
        durability: Arc<dyn KvDurabilityPort>,
    ) -> Self {
        Self {
            store,
            slab,
            durability,
        }
    }

    fn commit_durable_kv_ops(&self, scope_id: u64, ops: &[KvOp<'_>]) -> SqsResult<()> {
        if ops.is_empty() {
            return Ok(());
        }
        self.durability
            .before_write(scope_id)
            .map_err(SqsError::from_model_error)?;
        self.apply_ops(scope_id, ops)
            .map_err(SqsError::from_model_error)?;
        self.finish_commit(scope_id)
    }

    fn apply_ops(&self, scope_id: u64, ops: &[KvOp<'_>]) -> model::Result<()> {
        let encoded = encode_tkv1_ops(
            ops.iter().map(|op| match *op {
                KvOp::Put(k, v) => KvBatchOp::Put(k, v),
                KvOp::Delete(k) => KvBatchOp::Delete(k),
            }),
            ops.len() * 64,
        )?;
        let replicated = self.durability.commit_kv_ops(
            scope_id,
            &encoded,
            &mut contracts::slab::CommitGuards::new(),
        )?;
        if !replicated {
            self.store.commit_kv_ops(ops, KV_COMMIT_TIMEOUT)?;
        }
        Ok(())
    }

    fn finish_commit(&self, scope_id: u64) -> SqsResult<()> {
        let gen_num = self
            .store
            .generation()
            .map_err(SqsError::from_model_error)?;
        self.durability
            .after_commit(scope_id, gen_num)
            .map_err(SqsError::from_model_error)
    }

    /// Store `body` inline or spilled to `SlabPort`. The returned guards release the extent
    /// unless the send that names it takes them over at its durable border.
    pub fn store_payload_staged(&self, body: &str) -> SqsResult<(PayloadStorage, CommitGuards)> {
        let bytes = body.as_bytes();
        let mut held = CommitGuards::new();
        let payload = if bytes.len() < SLAB_SPILL_THRESHOLD_BYTES {
            PayloadStorage::Inline(bytes.to_vec())
        } else {
            let mut guard = StagedExtents::new(self.slab.clone());
            let ptr = guard.put(bytes).map_err(SqsError::from_model_error)?;
            held.push(Box::new(guard));
            PayloadStorage::Slab(ptr)
        };
        Ok((payload, held))
    }

    pub fn load_payload(&self, storage: &PayloadStorage) -> SqsResult<String> {
        match storage {
            PayloadStorage::Inline(bytes) => String::from_utf8(bytes.clone())
                .map_err(|_| SqsError::internal("corrupt UTF-8 inline SQS payload")),
            PayloadStorage::Slab(ptr) => {
                let bytes = self.slab.get(ptr).map_err(SqsError::from_model_error)?;
                String::from_utf8(bytes.to_vec())
                    .map_err(|_| SqsError::internal("corrupt UTF-8 SlabPort SQS payload"))
            }
        }
    }

    pub fn release_payload(&self, storage: &PayloadStorage) {
        if let PayloadStorage::Slab(ptr) = storage {
            let _ = self.slab.release(ptr);
        }
    }

    /// Zero-clone persistence of a borrowed SQS message record.
    pub fn put_message_ref(
        &self,
        live: &LiveGeneration,
        msg: &StoredMessageRecordRef<'_>,
        held: CommitGuards,
    ) -> SqsResult<()> {
        let qhash = &live.qhash;
        let mkey = msg_key(qhash, msg.cell, msg.seq);
        let mval = encode_cell_record_ref(&CellKvRecordRef::Message(msg))
            .map_err(SqsError::from_model_error)?;
        self.commit_send(live, held, &[], &[KvOp::Put(&mkey, &mval)])?;
        Ok(())
    }

    /// Zero-clone conditional commit of borrowed message and dedup records, with optional FIFO
    /// group head CAS.
    ///
    /// Both standalone (`Store::commit_kv_ops_checked`) and replicated
    /// (`KvDurabilityPort::commit_conditional_kv_ops`) paths evaluate the exact same preconditions
    /// in commit order. Returns `Ok(true)` when committed, or `Ok(false)` when a precondition failed.
    pub fn put_message_with_dedup_ref(
        &self,
        live: &LiveGeneration,
        (msg, held): (&StoredMessageRecordRef<'_>, CommitGuards),
        dkey: &[u8],
        drec: &StoredDedupRecordRef<'_>,
        expected_dedup_raw: Option<&[u8]>,
        head: Option<&GroupHeadCas<'_>>,
    ) -> SqsResult<bool> {
        let qhash = &live.qhash;
        let mkey = msg_key(qhash, msg.cell, msg.seq);
        let mval = encode_cell_record_ref(&CellKvRecordRef::Message(msg))
            .map_err(SqsError::from_model_error)?;
        let dval = encode_cell_record_ref(&CellKvRecordRef::Dedup(drec))
            .map_err(SqsError::from_model_error)?;
        if let Some(head) = head {
            let hval = encode_cell_record_ref(&CellKvRecordRef::GroupHead(&head.next))
                .map_err(SqsError::from_model_error)?;
            self.commit_send(
                live,
                held,
                &[
                    (&mkey, None),
                    (dkey, expected_dedup_raw),
                    (head.key, head.expected_raw),
                ],
                &[
                    KvOp::Put(&mkey, &mval),
                    KvOp::Put(dkey, &dval),
                    KvOp::Put(head.key, &hval),
                ],
            )
        } else {
            self.commit_send(
                live,
                held,
                &[(&mkey, None), (dkey, expected_dedup_raw)],
                &[KvOp::Put(&mkey, &mval), KvOp::Put(dkey, &dval)],
            )
        }
    }

    /// Every conditional batch has at least one guard. Iterate the leading
    /// predicate and any additional checks identically for both writers.
    fn commit_guarded_kv_ops<'a>(
        &self,
        scope_id: u64,
        first: (&[u8], Option<&[u8]>),
        rest: &[(&[u8], Option<&[u8]>)],
        write: impl Into<KvWrite<'a>>,
    ) -> SqsResult<bool> {
        let committed = self.apply_guarded(scope_id, first, rest, write.into())?;
        if committed {
            self.finish_commit(scope_id)?;
        }
        Ok(committed)
    }

    fn apply_guarded(
        &self,
        scope_id: u64,
        first: (&[u8], Option<&[u8]>),
        rest: &[(&[u8], Option<&[u8]>)],
        mut write: KvWrite<'_>,
    ) -> SqsResult<bool> {
        let ops = write.ops;
        let guards = std::iter::once(first).chain(rest.iter().copied());
        let mut batch = Vec::with_capacity(1 + rest.len() + ops.len());
        let mut size_hint = 32 * (1 + rest.len() + ops.len());
        for (key, expected) in guards.clone() {
            size_hint += key.len() + expected.map_or(0, <[u8]>::len);
            batch.push(match expected {
                Some(raw) => KvBatchOp::AssertEq(key, raw),
                None => KvBatchOp::AssertAbsent(key),
            });
        }
        for op in ops {
            batch.push(match *op {
                KvOp::Put(k, v) => {
                    size_hint += k.len() + v.len();
                    KvBatchOp::Put(k, v)
                }
                KvOp::Delete(k) => {
                    size_hint += k.len();
                    KvBatchOp::Delete(k)
                }
            });
        }
        let encoded = encode_tkv1_ops(batch, size_hint).map_err(SqsError::from_model_error)?;

        self.durability
            .before_write(scope_id)
            .map_err(SqsError::from_model_error)?;
        let committed = match self
            .durability
            .commit_conditional_kv_ops(scope_id, &encoded, &mut write.held)
            .map_err(SqsError::from_model_error)?
        {
            KvCommitStatus::Committed => true,
            KvCommitStatus::ConditionFailed => false,
            KvCommitStatus::Unbridged => {
                let kv_guards: Vec<KvGuard<'_>> = guards
                    .map(|(key, expected)| match expected {
                        Some(raw) => KvGuard::Equal(key, raw),
                        None => KvGuard::Absent(key),
                    })
                    .collect();
                self.store
                    .commit_kv_ops_checked(&kv_guards, write, KV_COMMIT_TIMEOUT)
                    .map_err(SqsError::from_model_error)?
            }
        };
        Ok(committed)
    }

    /// Replace a message record only if it still equals `expected_raw` (from
    /// [`Self::get_message_raw`]); `false` means a concurrent writer changed or removed it.
    pub fn update_message_if_eq(
        &self,
        qhash: &[u8; 8],
        msg: &StoredMessageRecord,
        expected_raw: &[u8],
    ) -> SqsResult<bool> {
        let mkey = msg_key(qhash, msg.cell, msg.seq);
        let mval = encode_cell_record_ref(&CellKvRecordRef::Message(
            &StoredMessageRecordRef::from(msg),
        ))
        .map_err(SqsError::from_model_error)?;
        self.commit_guarded_kv_ops(
            u64::from_be_bytes(*qhash),
            (&mkey, Some(expected_raw)),
            &[],
            &[KvOp::Put(&mkey, &mval)],
        )
    }

    /// Delete a message record only if it still equals `expected_raw`, so exactly one
    /// concurrent deleter wins and owns releasing the payload.
    pub fn delete_message_if_eq(
        &self,
        qhash: &[u8; 8],
        cell: u16,
        seq: u64,
        expected_raw: &[u8],
    ) -> SqsResult<bool> {
        let mkey = msg_key(qhash, cell, seq);
        self.commit_guarded_kv_ops(
            u64::from_be_bytes(*qhash),
            (&mkey, Some(expected_raw)),
            &[],
            &[KvOp::Delete(&mkey)],
        )
    }

    pub(crate) fn get_record_raw<T>(
        &self,
        key: &[u8],
        err_msg: &'static str,
        extract: impl FnOnce(CellKvRecord) -> Option<T>,
    ) -> SqsResult<Option<(T, Vec<u8>)>> {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        snap.get_with(key, |slice| {
            let rec = decode_cell_record(slice)?;
            extract(rec)
                .map(|val| (val, slice.to_vec()))
                .ok_or_else(|| model::Error::corruption(err_msg))
        })
        .map_err(SqsError::from_model_error)
    }

    /// Read a message record together with its encoded bytes for a guarded rewrite/delete.
    pub fn get_message_raw(
        &self,
        qhash: &[u8; 8],
        cell: u16,
        seq: u64,
    ) -> SqsResult<Option<(StoredMessageRecord, Vec<u8>)>> {
        self.get_record_raw(
            &msg_key(qhash, cell, seq),
            "expected SQS message record",
            |rec| match rec {
                CellKvRecord::Message(m) => Some(*m),
                _ => None,
            },
        )
    }

    pub fn get_dedup(&self, dkey: &[u8]) -> SqsResult<Option<StoredDedupRecord>> {
        Ok(self.get_dedup_raw(dkey)?.map(|(d, _)| d))
    }

    pub fn get_dedup_raw(&self, dkey: &[u8]) -> SqsResult<Option<(StoredDedupRecord, Vec<u8>)>> {
        self.get_record_raw(dkey, "expected SQS dedup record", |rec| match rec {
            CellKvRecord::Dedup(d) => Some(d),
            _ => None,
        })
    }

    /// Scan durable messages for `qhash` and return `(max_seq, max_fifo_seq)`.
    pub fn max_queue_sequences(&self, qhash: &[u8; 8]) -> SqsResult<(u64, u64)> {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let mut max_seq = 0u64;
        let mut max_fifo_seq = 0u64;
        let mpref = msg_prefix(qhash);
        snap.scan_prefix_iter(&mpref, 128)
            .visit(|_, value| {
                if let CellKvRecord::Message(m) = decode_cell_record(value)? {
                    max_seq = max_seq.max(m.seq);
                    if let Some(ref seq_str) = m.sequence_number
                        && let Ok(n) = seq_str.parse::<u64>()
                    {
                        max_fifo_seq = max_fifo_seq.max(n);
                    }
                }
                Ok(())
            })
            .map_err(SqsError::from_model_error)?;
        Ok((max_seq, max_fifo_seq))
    }

    pub fn delete_keys_batch(&self, keys: &[Vec<u8>]) -> SqsResult<()> {
        self.delete_keys(keys, Vec::as_slice, |_| {})
    }

    // The scan window bounds memory only. Reserve the replicated projection cursor
    // and charge the encoded delete keys before admitting a transaction.
    pub(super) fn delete_keys<T>(
        &self,
        mut rows: &[T],
        key: impl Fn(&T) -> &[u8],
        mut confirmed: impl FnMut(&T),
    ) -> SqsResult<()> {
        use volume::{
            AppendedPageBudgetExceeded, PAGE_BYTES,
            budget::{MAX_WRITE_BYTES, WriteCost},
            journal::approval::ProjectionOrigin,
            tree::max_appended_pages,
        };
        let limits = self.store.limits();
        let transfer = self
            .durability
            .tkv1_transfer_limit()
            .unwrap_or(limits.max_transfer_bytes)
            .min(limits.max_transfer_bytes);
        let mut ops = Vec::new();
        while !rows.is_empty() {
            let mut cost = ProjectionOrigin::WRITE_COST;
            let mut pages = ProjectionOrigin::max_pages();
            let mut frame = contracts::storage::TKV1_MAGIC.len() + size_of::<u32>();
            for k in rows.iter().map(&key) {
                cost = cost
                    + WriteCost {
                        operations: 1,
                        bytes: k.len(),
                    };
                pages += max_appended_pages([(k.len(), None)]);
                frame += size_of::<u8>() + size_of::<u32>() + k.len();
                if !ops.is_empty()
                    && (!cost.fits(limits.write_limit())
                        || pages > MAX_WRITE_BYTES / PAGE_BYTES
                        || frame > transfer)
                {
                    break;
                }
                ops.push(KvOp::Delete(k));
            }
            loop {
                self.durability
                    .before_write(0)
                    .map_err(SqsError::from_model_error)?;
                match self.apply_ops(0, &ops) {
                    Ok(()) => break,
                    Err(e)
                        if ops.len() > 1
                            && AppendedPageBudgetExceeded::from_error(&e).is_some() =>
                    {
                        ops.truncate(ops.len() / 2)
                    }
                    Err(e) => return Err(SqsError::from_model_error(e)),
                }
            }
            let (done, rest) = rows.split_at(ops.len());
            done.iter().for_each(&mut confirmed);
            self.finish_commit(0)?;
            rows = rest;
            ops.clear();
        }
        Ok(())
    }

    pub(super) fn delete_messages(
        &self,
        qhash: &[u8; 8],
        pending: &mut Vec<MessageDelete>,
        mut confirmed: impl FnMut(&MessageDelete),
    ) -> SqsResult<()> {
        // A slab key is its own conditional transaction. Drain only the
        // confirmed prefix, even when the post-commit notification fails.
        let mut done = 0;
        let mut publish = |row: &MessageDelete| {
            confirmed(row);
            done += 1;
        };
        let result = pending
            .chunk_by(|a, b| a.slab.is_none() && b.slab.is_none())
            .try_for_each(|run| {
                let first = &run[0];
                let Some(payload) = &first.slab else {
                    return self.delete_keys(run, |r| &r.key, &mut publish);
                };
                let scope = u64::from_be_bytes(*qhash);
                let Some((current, raw)) =
                    self.get_message_raw(qhash, first.cell_idx as u16, first.seq)?
                else {
                    publish(first);
                    return Ok(());
                };
                let key = first.key.as_slice();
                if current.payload != *payload
                    || !self.apply_guarded(
                        scope,
                        (key, Some(&raw)),
                        &[],
                        (&[KvOp::Delete(key)]).into(),
                    )?
                {
                    return Err(SqsError::internal("message changed during cleanup"));
                }
                self.release_payload(payload);
                publish(first);
                self.finish_commit(scope)
            });
        pending.drain(..done);
        result
    }
}

/// Unified [`ExtentRootVisitor`] tracing all live `SlabPort` payload extents referenced by
/// SQS queue cell message records (`SQS1\0m\0*`).
pub struct SqsExtentRootVisitor {
    stores: Vec<Arc<Store>>,
}

impl SqsExtentRootVisitor {
    pub fn new(stores: Vec<Arc<Store>>) -> Self {
        Self { stores }
    }

    pub fn for_store(store: Arc<Store>) -> Self {
        Self {
            stores: vec![store],
        }
    }
}

impl ExtentRootVisitor for SqsExtentRootVisitor {
    fn domain(&self) -> ExtentRootDomain {
        ExtentRootDomain::Sqs
    }

    fn visit_extent_roots(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> model::Result<()> {
        for store in &self.stores {
            if store_id.is_some_and(|wanted| store.id() != wanted) {
                continue;
            }
            let snap = store.snapshot()?;
            visit_sqs_snapshot_extents(&snap, sink)?;
        }
        Ok(())
    }
}

/// Trace every live `SlabPort` [`ExtentPtr`] referenced by SQS messages in `snap`.
pub fn visit_sqs_snapshot_extents(
    snap: &Snapshot,
    sink: &mut dyn ExtentRootSink,
) -> model::Result<()> {
    if !snap.may_contain_prefix(SQS_MSG_GLOBAL_PREFIX) {
        return Ok(());
    }
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(SQS_MSG_GLOBAL_PREFIX, after.as_deref(), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        let len = page.entries.len();
        after = page.entries.last().map(|(k, _)| k.clone());
        for (_, val) in &page.entries {
            if let CellKvRecord::Message(msg) = decode_cell_record(val)?
                && let PayloadStorage::Slab(ptr) = msg.payload
            {
                sink.visit_extent(TracedExtentRoot {
                    domain: ExtentRootDomain::Sqs,
                    ptr,
                })?;
            }
        }
        if len < MAX_SCAN {
            break;
        }
    }
    Ok(())
}
