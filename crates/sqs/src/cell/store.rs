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
        SlabPort,
        acquisition::{TableAcquisitions, TableBatch},
        publication::{Journal, Publication},
    },
    sqs::{SqsError, SqsResult},
    storage::{
        KvBatchOp, KvCommitStatus, KvDurabilityPort, NoopKvDurabilityPort,
        SQS_CELL_PREFIX as SQS_KEY_PREFIX, encode_tkv1_ops,
    },
};
use std::{sync::Arc, time::Duration};
use volume::{KvGuard, KvOp, Store};

pub(super) enum Group {
    Inline,
    Primary(Box<dyn TableAcquisitions>),
    Embedded(Publication),
}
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
        let replicated = self.durability.commit_kv_ops(scope_id, &encoded)?;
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

    fn journal(&self, scope: u64) -> Journal<'_> {
        Journal {
            store: self.store.as_ref(),
            durability: self.durability.as_ref(),
            slab: self.slab.as_ref(),
            scope,
        }
    }

    pub(super) fn stage_payload(
        &self,
        live: &LiveGeneration,
        cell: u16,
        seq: u64,
        body: &str,
    ) -> SqsResult<(PayloadStorage, Group)> {
        let bytes = body.as_bytes();
        if bytes.len() < SLAB_SPILL_THRESHOLD_BYTES {
            return Ok((PayloadStorage::Inline(bytes.to_vec()), Group::Inline));
        }
        if let Some(mut group) = self
            .durability
            .clone()
            .table_acquisitions()
            .map_err(SqsError::from_model_error)?
        {
            let ptr = group.put(bytes).map_err(SqsError::from_model_error)?;
            let [(id, bound)] = group.references() else {
                return Err(SqsError::internal("missing message acquisition"));
            };
            if *bound != ptr {
                return Err(SqsError::internal("message acquisition mismatch"));
            }
            return Ok((PayloadStorage::Slab(ptr, id.token()), Group::Primary(group)));
        }
        let journal = self.journal(u64::from_be_bytes(live.qhash));
        let mut publication = journal
            .begin(&msg_key(&live.qhash, cell, seq))
            .map_err(SqsError::from_model_error)?;
        let ptr = publication
            .put_for_owner(&journal, bytes)
            .map_err(SqsError::from_model_error)?;
        let token = publication
            .first_token()
            .map_err(SqsError::from_model_error)?;
        Ok((
            PayloadStorage::Slab(ptr, token),
            Group::Embedded(publication),
        ))
    }

    fn drain_embedded(&self, qhash: &[u8; 8]) -> model::Result<()> {
        let prefix = qkey(b"r\0", qhash, &[]);
        while let Some((key, value)) = self.store.scan_prefix(&prefix, None, 1)?.entries.first() {
            self.journal(u64::from_be_bytes(*qhash))
                .retire_intent(key, value)?;
        }
        Ok(())
    }

    pub fn load_payload(&self, storage: &PayloadStorage) -> SqsResult<String> {
        match storage {
            PayloadStorage::Inline(bytes) => String::from_utf8(bytes.clone())
                .map_err(|_| SqsError::internal("corrupt UTF-8 inline SQS payload")),
            PayloadStorage::Slab(ptr, _) => {
                let bytes = self.slab.get(ptr).map_err(SqsError::from_model_error)?;
                String::from_utf8(bytes.to_vec())
                    .map_err(|_| SqsError::internal("corrupt UTF-8 SlabPort SQS payload"))
            }
        }
    }

    /// Zero-clone persistence of a borrowed SQS message record.
    pub(super) fn put_message_ref(
        &self,
        live: &LiveGeneration,
        group: Group,
        msg: &StoredMessageRecordRef<'_>,
    ) -> SqsResult<()> {
        let qhash = &live.qhash;
        let mkey = msg_key(qhash, msg.cell, msg.seq);
        let mval = encode_cell_record_ref(&CellKvRecordRef::Message(msg))
            .map_err(SqsError::from_model_error)?;
        self.commit_send(live, group, &[], &[KvOp::Put(&mkey, &mval)])?;
        Ok(())
    }

    /// Zero-clone conditional commit of borrowed message and dedup records, with optional FIFO
    /// group head CAS.
    ///
    /// Both standalone (`Store::commit_kv_ops_checked`) and replicated
    /// (`KvDurabilityPort::commit_conditional_kv_ops`) paths evaluate the exact same preconditions
    /// in commit order. Returns `Ok(true)` when committed, or `Ok(false)` when a precondition failed.
    pub(super) fn put_message_with_dedup_ref(
        &self,
        live: &LiveGeneration,
        group: Group,
        msg: &StoredMessageRecordRef<'_>,
        dedup: (&[u8], &StoredDedupRecordRef<'_>, Option<&[u8]>),
        head: Option<&GroupHeadCas<'_>>,
    ) -> SqsResult<bool> {
        let (dkey, drec, expected_dedup_raw) = dedup;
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
                group,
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
                group,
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
        let committed = self.apply_guarded(scope_id, first, rest, ops, Group::Inline)?;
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
        ops: &[KvOp<'_>],
        mut group: Group,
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
        let admitted = self.durability.before_write(scope_id);
        if let Group::Embedded(publication) = group {
            let journal = self.journal(scope_id);
            match admitted.and_then(|()| publication.publish(&journal, &batch)) {
                Ok(_) => return Ok(true),
                Err(err) => {
                    publication
                        .abandon(&journal)
                        .map_err(SqsError::from_model_error)?;
                    return match err {
                        model::Error::Conflict(_) => Ok(false),
                        _ => Err(SqsError::from_model_error(err)),
                    };
                }
            }
        }
        admitted.map_err(SqsError::from_model_error)?;
        let mut local_release = None;
        if let ([KvOp::Delete(key)], (guard, Some(raw))) = (ops, first)
            && *key == guard
            && let CellKvRecord::Message(msg) =
                decode_cell_record(raw).map_err(SqsError::from_model_error)?
            && let PayloadStorage::Slab(ptr, token) = msg.payload
        {
            if let Some(mut g) = self
                .durability
                .clone()
                .table_acquisitions()
                .map_err(SqsError::from_model_error)?
            {
                g.retire(&[(token, ptr)])
                    .map_err(SqsError::from_model_error)?;
                group = Group::Primary(g);
            } else {
                let (suffix, value) = contracts::slab::release_intent::build_release_intent_entry(
                    b"sqs-message",
                    key,
                    &[ptr],
                )
                .map_err(SqsError::from_model_error)?
                .ok_or_else(|| SqsError::internal("missing message release"))?;
                let intent = qkey(
                    b"r\0",
                    &scope_id.to_be_bytes(),
                    &[suffix.as_slice(), &token].concat(),
                );
                local_release = Some((intent, value));
            }
        }
        if let Some((intent, value)) = &local_release {
            batch.push(KvBatchOp::Put(intent, value));
        }
        let encoded = encode_tkv1_ops(batch, size_hint).map_err(SqsError::from_model_error)?;
        if let Group::Primary(mut g) = group {
            return g
                .publish(scope_id, TableBatch::Owner(&encoded), None, &mut [])
                .map(|v| v.is_some())
                .map_err(SqsError::from_model_error);
        }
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
                let mut edits = ops.to_vec();
                if let Some((intent, value)) = &local_release {
                    edits.push(KvOp::Put(intent, value));
                }
                self.store
                    .commit_kv_ops_checked(&kv_guards, &edits, KV_COMMIT_TIMEOUT)
                    .map_err(SqsError::from_model_error)?
            }
        };
        if committed && let Some((intent, value)) = local_release {
            self.journal(scope_id)
                .retire_intent(&intent, &value)
                .map_err(SqsError::from_model_error)?;
        }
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
                        &[KvOp::Delete(key)],
                        Group::Inline,
                    )?
                {
                    return Err(SqsError::internal("message changed during cleanup"));
                }
                publish(first);
                self.finish_commit(scope)
            });
        pending.drain(..done);
        result
    }
}
