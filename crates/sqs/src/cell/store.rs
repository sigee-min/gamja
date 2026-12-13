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
        ExtentRootDomain, ExtentRootSink, ExtentRootVisitor, ScopedSlabWrite, SlabPort,
        TracedExtentRoot,
    },
    sqs::{SqsError, SqsResult},
    storage::{
        KvBatchOp, KvCommitStatus, KvDurabilityPort, NoopKvDurabilityPort,
        SQS_CELL_PREFIX as SQS_KEY_PREFIX, encode_tkv1_ops,
    },
};
use std::{sync::Arc, time::Duration};
use volume::{KvGuard, KvOp, Snapshot, Store, tree::MAX_SCAN};

const SQS_MSG_GLOBAL_PREFIX: &[u8] = b"SQS1\0m\0";
const KV_COMMIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Compute deterministic 8-byte queue hash used as the prefix for all KV entries of `queue_pk`.
pub fn queue_hash(queue_pk: &str) -> [u8; 8] {
    let digest = blake3::hash(queue_pk.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest.as_bytes()[..8]);
    out
}

pub fn msg_prefix(qhash: &[u8; 8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"m\0");
    k.extend_from_slice(qhash);
    k
}

pub fn cell_prefix(qhash: &[u8; 8], cell: u16) -> Vec<u8> {
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8 + 2);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"m\0");
    k.extend_from_slice(qhash);
    k.extend_from_slice(&cell.to_be_bytes());
    k
}

pub fn msg_key(qhash: &[u8; 8], cell: u16, seq: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8 + 2 + 8);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"m\0");
    k.extend_from_slice(qhash);
    k.extend_from_slice(&cell.to_be_bytes());
    k.extend_from_slice(&seq.to_be_bytes());
    k
}

pub fn dedup_prefix(qhash: &[u8; 8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"d\0");
    k.extend_from_slice(qhash);
    k
}

pub fn dedup_key(qhash: &[u8; 8], scope_key: &str, dedup_id: &str) -> Vec<u8> {
    let scope_hash = blake3::hash(scope_key.as_bytes());
    let dedup_hash = blake3::hash(dedup_id.as_bytes());
    let mut k = Vec::with_capacity(SQS_KEY_PREFIX.len() + 2 + 8 + 32);
    k.extend_from_slice(SQS_KEY_PREFIX);
    k.extend_from_slice(b"d\0");
    k.extend_from_slice(qhash);
    k.extend_from_slice(&scope_hash.as_bytes()[..16]);
    k.extend_from_slice(&dedup_hash.as_bytes()[..16]);
    k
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
        let encoded = encode_tkv1_ops(
            ops.iter().map(|op| match *op {
                KvOp::Put(k, v) => KvBatchOp::Put(k, v),
                KvOp::Delete(k) => KvBatchOp::Delete(k),
            }),
            ops.len() * 64,
        )
        .map_err(SqsError::from_model_error)?;
        let replicated = self
            .durability
            .commit_kv_ops(scope_id, &encoded)
            .map_err(SqsError::from_model_error)?;
        if !replicated {
            self.store
                .commit_kv_ops(ops, KV_COMMIT_TIMEOUT)
                .map_err(SqsError::from_model_error)?;
        }
        let gen_num = self
            .store
            .generation()
            .map_err(SqsError::from_model_error)?;
        self.durability
            .after_commit(scope_id, gen_num)
            .map_err(SqsError::from_model_error)
    }

    /// Store `body` inline or spilled to `SlabPort` wrapped in a [`ScopedSlabWrite`] RAII
    /// rollback guard so any subsequent `commit_kv_ops` failure releases the extent automatically.
    pub fn store_payload_staged(
        &self,
        body: &str,
    ) -> SqsResult<(PayloadStorage, ScopedSlabWrite<'_>)> {
        let bytes = body.as_bytes();
        if bytes.len() < SLAB_SPILL_THRESHOLD_BYTES {
            Ok((
                PayloadStorage::Inline(bytes.to_vec()),
                ScopedSlabWrite::new(self.slab.as_ref()),
            ))
        } else {
            let (ptr, guard) = ScopedSlabWrite::put_staged(self.slab.as_ref(), bytes)
                .map_err(SqsError::from_model_error)?;
            Ok((PayloadStorage::Slab(ptr), guard))
        }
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

    /// Persist a non-deduplicated SQS message record (Standard queue send or message metadata update).
    pub fn put_message(&self, live: &LiveGeneration, msg: &StoredMessageRecord) -> SqsResult<()> {
        self.put_message_ref(live, &StoredMessageRecordRef::from(msg))
    }

    /// Zero-clone persistence of a borrowed SQS message record.
    pub fn put_message_ref(
        &self,
        live: &LiveGeneration,
        msg: &StoredMessageRecordRef<'_>,
    ) -> SqsResult<()> {
        let qhash = &live.qhash;
        let mkey = msg_key(qhash, msg.cell, msg.seq);
        let mval = encode_cell_record_ref(&CellKvRecordRef::Message(msg))
            .map_err(SqsError::from_model_error)?;
        self.commit_send(live, &[], &[KvOp::Put(&mkey, &mval)])?;
        Ok(())
    }

    /// Atomically commit `msg`, its FIFO deduplication record `drec` under `dkey`, and the
    /// advanced FIFO group head `head` if and only if `msg_key` does not already exist, `dkey`
    /// matches `expected_dedup_raw` (`None` = key must be absent, `Some(raw)` = exact CAS match
    /// against an expired dedup record), and the group head still matches `head.expected_raw`.
    /// The group head CAS makes durable commit order equal SequenceNumber order per group.
    ///
    /// Both standalone (`Store::commit_kv_ops_checked`) and replicated
    /// (`KvDurabilityPort::commit_conditional_kv_ops`) paths evaluate the exact same preconditions
    /// in commit order.
    ///
    /// Returns `Ok(true)` when committed, or `Ok(false)` when either precondition failed
    /// (leaving durable state completely unmodified).
    pub fn put_message_with_dedup(
        &self,
        live: &LiveGeneration,
        msg: &StoredMessageRecord,
        dkey: &[u8],
        drec: &StoredDedupRecord,
        expected_dedup_raw: Option<&[u8]>,
        head: &GroupHeadCas<'_>,
    ) -> SqsResult<bool> {
        self.put_message_with_dedup_ref(
            live,
            &StoredMessageRecordRef::from(msg),
            dkey,
            &StoredDedupRecordRef::from(drec),
            expected_dedup_raw,
            Some(head),
        )
    }

    /// Zero-clone conditional commit of borrowed message and dedup records, with optional FIFO
    /// group head CAS.
    pub fn put_message_with_dedup_ref(
        &self,
        live: &LiveGeneration,
        msg: &StoredMessageRecordRef<'_>,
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
                &[(&mkey, None), (dkey, expected_dedup_raw)],
                &[KvOp::Put(&mkey, &mval), KvOp::Put(dkey, &dval)],
            )
        }
    }

    /// Every conditional batch has at least one guard. Iterate the leading
    /// predicate and any additional checks identically for both writers.
    fn commit_guarded_kv_ops(
        &self,
        scope_id: u64,
        first: (&[u8], Option<&[u8]>),
        rest: &[(&[u8], Option<&[u8]>)],
        ops: &[KvOp<'_>],
    ) -> SqsResult<bool> {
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
            .commit_conditional_kv_ops(scope_id, &encoded)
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
                    .commit_kv_ops_checked(&kv_guards, ops, KV_COMMIT_TIMEOUT)
                    .map_err(SqsError::from_model_error)?
            }
        };
        if !committed {
            return Ok(false);
        }
        let gen_num = self
            .store
            .generation()
            .map_err(SqsError::from_model_error)?;
        self.durability
            .after_commit(scope_id, gen_num)
            .map_err(SqsError::from_model_error)?;
        Ok(true)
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

    pub fn get_message(
        &self,
        qhash: &[u8; 8],
        cell: u16,
        seq: u64,
    ) -> SqsResult<Option<StoredMessageRecord>> {
        let mkey = msg_key(qhash, cell, seq);
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let out = snap
            .get_with(&mkey, |slice| match decode_cell_record(slice)? {
                CellKvRecord::Message(m) => Ok(*m),
                CellKvRecord::Dedup(_) | CellKvRecord::GroupHead(_) => {
                    Err(model::Error::corruption("expected SQS message record"))
                }
            })
            .map_err(SqsError::from_model_error)?;
        Ok(out)
    }

    /// Read a message record together with its encoded bytes for a guarded rewrite/delete.
    pub fn get_message_raw(
        &self,
        qhash: &[u8; 8],
        cell: u16,
        seq: u64,
    ) -> SqsResult<Option<(StoredMessageRecord, Vec<u8>)>> {
        let mkey = msg_key(qhash, cell, seq);
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        snap.get_with(&mkey, |slice| match decode_cell_record(slice)? {
            CellKvRecord::Message(m) => Ok((*m, slice.to_vec())),
            CellKvRecord::Dedup(_) | CellKvRecord::GroupHead(_) => {
                Err(model::Error::corruption("expected SQS message record"))
            }
        })
        .map_err(SqsError::from_model_error)
    }

    pub fn get_dedup(&self, dkey: &[u8]) -> SqsResult<Option<StoredDedupRecord>> {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let out = snap
            .get_with(dkey, |slice| match decode_cell_record(slice)? {
                CellKvRecord::Dedup(d) => Ok(d),
                CellKvRecord::Message(_) | CellKvRecord::GroupHead(_) => {
                    Err(model::Error::corruption("expected SQS dedup record"))
                }
            })
            .map_err(SqsError::from_model_error)?;
        Ok(out)
    }

    pub fn get_dedup_raw(&self, dkey: &[u8]) -> SqsResult<Option<(StoredDedupRecord, Vec<u8>)>> {
        let snap = self.store.snapshot().map_err(SqsError::from_model_error)?;
        let out = snap
            .get_with(dkey, |slice| match decode_cell_record(slice)? {
                CellKvRecord::Dedup(d) => Ok((d, slice.to_vec())),
                CellKvRecord::Message(_) | CellKvRecord::GroupHead(_) => {
                    Err(model::Error::corruption("expected SQS dedup record"))
                }
            })
            .map_err(SqsError::from_model_error)?;
        Ok(out)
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
        if keys.is_empty() {
            return Ok(());
        }
        for chunk in keys.chunks(256) {
            let ops: Vec<KvOp<'_>> = chunk.iter().map(|k| KvOp::Delete(k.as_slice())).collect();
            self.commit_durable_kv_ops(0, &ops)?;
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use contracts::slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId};
    use model::cdc::Sketch;
    use parking_lot::Mutex;
    use std::{
        collections::{BTreeMap, BTreeSet},
        io::Read,
    };
    use volume::{Limits, device::Group};

    #[derive(Default)]
    struct CountingSlab {
        live: Mutex<BTreeMap<u32, (Bytes, usize)>>,
        next_off: Mutex<u32>,
    }

    impl CountingSlab {
        fn live_refs(&self) -> usize {
            self.live.lock().values().map(|(_, rc)| *rc).sum()
        }
        fn live_offsets(&self) -> BTreeSet<u32> {
            self.live.lock().keys().copied().collect()
        }
    }

    impl SlabPort for CountingSlab {
        fn put(&self, raw: &[u8]) -> model::Result<ExtentPtr> {
            let mut off = self.next_off.lock();
            let cur = *off;
            *off = cur.saturating_add(raw.len() as u32 + 32);
            self.live
                .lock()
                .insert(cur, (Bytes::copy_from_slice(raw), 1));
            Ok(ExtentPtr {
                content_id: ContentId::from_bytes(raw),
                slab_id: SlabId(7),
                byte_offset: cur,
                stored_len: raw.len() as u32,
                raw_len: raw.len() as u32,
                codec: Codec::Raw,
                delta_base: None,
            })
        }
        fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> model::Result<Vec<ExtentPtr>> {
            chunks.iter().map(|(raw, _)| self.put(raw)).collect()
        }
        fn put_stream(&self, _input: &mut dyn Read) -> model::Result<Vec<ExtentPtr>> {
            Ok(Vec::new())
        }
        fn put_aligned(&self, raw: &[u8], _frame: usize) -> model::Result<Vec<ExtentPtr>> {
            Ok(vec![self.put(raw)?])
        }
        fn pin(&self, ptr: &ExtentPtr) -> model::Result<ExtentPtr> {
            if let Some((_, rc)) = self.live.lock().get_mut(&ptr.byte_offset) {
                *rc += 1;
            }
            Ok(*ptr)
        }
        fn get(&self, ptr: &ExtentPtr) -> model::Result<Bytes> {
            self.live
                .lock()
                .get(&ptr.byte_offset)
                .map(|(b, _)| b.clone())
                .ok_or(model::Error::NotFound)
        }
        fn get_batch(&self, ptrs: &[ExtentPtr]) -> model::Result<Vec<Bytes>> {
            ptrs.iter().map(|p| self.get(p)).collect()
        }
        fn release(&self, ptr: &ExtentPtr) -> model::Result<()> {
            let mut map = self.live.lock();
            if let Some((_, rc)) = map.get_mut(&ptr.byte_offset) {
                *rc = rc.saturating_sub(1);
                if *rc == 0 {
                    map.remove(&ptr.byte_offset);
                }
            }
            Ok(())
        }
        fn compact(&self) -> model::Result<CompactReport> {
            Ok(CompactReport::default())
        }
    }

    #[test]
    fn scoped_slab_write_rolls_back_on_error_and_visitor_traces_spilled_messages() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("sqs-store.img");
        let group = Group::create_image(&img, 16 << 20).unwrap();
        let store = Arc::new(Store::new(group, Limits::default()).unwrap());
        let slab = Arc::new(CountingSlab::default());
        let cell_store =
            CellDurableStore::new(Arc::clone(&store), Arc::clone(&slab) as Arc<dyn SlabPort>);

        // 1. Error-path rollback: dropping `ScopedSlabWrite` without `disarm_after_kv_commit`
        //    automatically releases the spilled slab extent (0 leaked extents).
        let big_body = "x".repeat(SLAB_SPILL_THRESHOLD_BYTES + 1024);
        {
            let (storage, _guard) = cell_store.store_payload_staged(&big_body).unwrap();
            assert!(matches!(storage, PayloadStorage::Slab(_)));
            assert_eq!(slab.live_refs(), 1);
            // Simulate KV commit error -> `_guard` drops armed!
        }
        assert_eq!(
            slab.live_refs(),
            0,
            "ScopedSlabWrite drop must release staged SQS extent on KV commit error"
        );

        // 2. Committed spilled message + inline message: `SqsExtentRootVisitor` must trace 100%
        //    of slab-backed SQS extents and ignore inline messages.
        let (spilled_storage, spilled_guard) = cell_store.store_payload_staged(&big_body).unwrap();
        let qhash = queue_hash("default/orders");
        let live = cell_store.open_generation(qhash).unwrap();
        let msg = StoredMessageRecord {
            seq: 1,
            cell: 0,
            message_id: "m-1".into(),
            sent_ts_ms: 100,
            visible_at_ms: 100,
            receive_count: 0,
            first_receive_ts_ms: None,
            last_receive_ts_ms: None,
            receipt_gen: 1,
            move_claim: crate::cell::codec::MoveClaim::None,
            execution: None,
            group_id: None,
            dedup_id: None,
            sequence_number: None,
            md5_of_body: "0".repeat(32),
            md5_of_attributes: None,
            md5_of_system_attributes: None,
            message_attributes: BTreeMap::new(),
            message_system_attributes: BTreeMap::new(),
            payload: spilled_storage,
        };
        cell_store.put_message(&live, &msg).unwrap();
        spilled_guard.disarm_after_kv_commit();

        let (inline_storage, inline_guard) = cell_store.store_payload_staged("small").unwrap();
        let inline_msg = StoredMessageRecord {
            seq: 2,
            message_id: "m-2".into(),
            payload: inline_storage,
            ..msg
        };
        cell_store.put_message(&live, &inline_msg).unwrap();
        inline_guard.disarm_after_kv_commit();

        let visitor = SqsExtentRootVisitor::for_store(Arc::clone(&store));
        assert_eq!(visitor.domain(), ExtentRootDomain::Sqs);
        let mut traced = BTreeSet::new();
        visitor
            .visit_extent_roots(Some(store.id()), &mut |root: TracedExtentRoot| {
                assert_eq!(root.domain, ExtentRootDomain::Sqs);
                traced.insert(root.ptr.byte_offset);
                Ok(())
            })
            .unwrap();
        assert_eq!(traced, slab.live_offsets());
        assert_eq!(traced.len(), 1);
    }

    #[test]
    fn put_message_with_dedup_enforces_expiry_boundary_and_multi_writer_atomicity() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("sqs-dedup-cas.img");
        let group = Group::create_image(&img, 16 << 20).unwrap();
        let store = Arc::new(Store::new(group, Limits::default()).unwrap());
        let slab = Arc::new(CountingSlab::default());
        let cell_store =
            CellDurableStore::new(Arc::clone(&store), Arc::clone(&slab) as Arc<dyn SlabPort>);
        let qhash = queue_hash("root/boundary.fifo");
        let live = cell_store.open_generation(qhash).unwrap();
        let dkey = dedup_key(&qhash, "", "dup-boundary");

        let mk_msg = |seq: u64, id: &str| StoredMessageRecord {
            seq,
            cell: 0,
            message_id: id.into(),
            sent_ts_ms: 1_000,
            visible_at_ms: 1_000,
            receive_count: 0,
            first_receive_ts_ms: None,
            last_receive_ts_ms: None,
            receipt_gen: 1,
            move_claim: crate::cell::codec::MoveClaim::None,
            execution: None,
            group_id: Some("g1".into()),
            dedup_id: Some("dup-boundary".into()),
            sequence_number: Some(format!("{seq:020}")),
            md5_of_body: "0".repeat(32),
            md5_of_attributes: None,
            md5_of_system_attributes: None,
            message_attributes: BTreeMap::new(),
            message_system_attributes: BTreeMap::new(),
            payload: PayloadStorage::Inline(b"body".to_vec()),
        };
        let mk_dedup = |exp: u64, id: &str, seq: u64| StoredDedupRecord {
            expires_at_ms: exp,
            message_id: id.into(),
            sequence_number: Some(format!("{seq:020}")),
            md5_of_body: "0".repeat(32),
            md5_of_attributes: None,
            md5_of_system_attributes: None,
        };

        fn head_cas(key: &[u8], seq: u64) -> GroupHeadCas<'_> {
            GroupHeadCas {
                key,
                expected_raw: None,
                next: crate::cell::codec::StoredGroupHeadRecord {
                    last_seq: seq,
                    writer_id: 1,
                },
            }
        }
        let head_key = |g: &str| crate::cell::fifo_order::group_head_key(&qhash, g);

        // Initial claim succeeds when key is absent.
        assert!(
            cell_store
                .put_message_with_dedup(
                    &live,
                    &mk_msg(1, "m-1"),
                    &dkey,
                    &mk_dedup(2_000, "m-1", 1),
                    None,
                    &head_cas(&head_key("g-1"), 1),
                )
                .unwrap()
        );
        // Absent-guard is rejected when dedup key is already populated, without writing m-2.
        assert!(
            !cell_store
                .put_message_with_dedup(
                    &live,
                    &mk_msg(2, "m-2"),
                    &dkey,
                    &mk_dedup(3_000, "m-2", 2),
                    None,
                    &head_cas(&head_key("g-2"), 2),
                )
                .unwrap()
        );
        assert!(cell_store.get_message(&qhash, 0, 2).unwrap().is_none());

        // Message-key collision with a DIFFERENT dedup key is also rejected atomically (no overwrite).
        let other_dkey = dedup_key(&qhash, "", "dup-other");
        assert!(
            !cell_store
                .put_message_with_dedup(
                    &live,
                    &mk_msg(1, "m-collide"),
                    &other_dkey,
                    &mk_dedup(3_000, "m-collide", 1),
                    None,
                    &head_cas(&head_key("g-collide"), 1),
                )
                .unwrap()
        );
        assert_eq!(
            cell_store
                .get_message(&qhash, 0, 1)
                .unwrap()
                .unwrap()
                .message_id,
            "m-1"
        );
        assert!(cell_store.get_dedup(&other_dkey).unwrap().is_none());

        // Racing writers attempting CAS replacement against the exact observed expired bytes
        // serialize atomically so exactly one wins.
        let (_, expired_raw) = cell_store.get_dedup_raw(&dkey).unwrap().unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(6));
        let mut handles = Vec::new();
        for idx in 0..6u64 {
            let cs =
                CellDurableStore::new(Arc::clone(&store), Arc::clone(&slab) as Arc<dyn SlabPort>);
            let dk = dkey.clone();
            let raw = expired_raw.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let seq = 10 + idx;
                let id = format!("m-race-{idx}");
                let msg = mk_msg(seq, &id);
                let rec = mk_dedup(5_000, &id, seq);
                let hk = crate::cell::fifo_order::group_head_key(&qhash, &id);
                b.wait();
                let committed = cs
                    .put_message_with_dedup(&live, &msg, &dk, &rec, Some(&raw), &head_cas(&hk, seq))
                    .unwrap();
                (seq, id, committed)
            }));
        }
        let outcomes: Vec<(u64, String, bool)> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<&(u64, String, bool)> = outcomes.iter().filter(|(_, _, ok)| *ok).collect();
        assert_eq!(winners.len(), 1, "exactly one writer must win expiry race");
        let (win_seq, win_id, _) = winners[0];
        let stored_dedup = cell_store.get_dedup(&dkey).unwrap().unwrap();
        assert_eq!(stored_dedup.message_id, *win_id);
        let mut msgs = Vec::new();
        cell_store
            .visit_queue_messages(&qhash, |m| {
                msgs.push(m);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            msgs.len(),
            2,
            "only original m-1 and single winning replacement"
        );
        assert!(
            msgs.iter()
                .any(|m| m.seq == *win_seq && m.message_id == *win_id)
        );
    }
}
