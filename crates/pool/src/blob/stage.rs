use super::{
    MAX_SMALL_BYTES, NativeBlob, StreamChunkBatcher, WRITER_WAIT,
    batch::write_manifest,
    format::{Block, ManifestId, SharedManifest, Stage, StageKind},
    keys, read, stream_fastcdc_with_sketch,
};
use contracts::{
    BlobPort, PreparedBlob,
    slab::{ExtentPtr, release_intent::build_release_intent_entry},
};
use model::{ChunkId, DatasetId, Error, OperationDecision, OperationId, PreparedReceipt, Result};
use std::io::{Read, Write};
use volume::Snapshot;

/// Upper bound on manifest blocks one aborted-cleanup transaction may delete.
pub(super) const MAX_CLEANUP_BLOCKS: usize = 16;

/// Durable release-intent domain for extents referenced by aborted native manifests.
const ABORT_RELEASE_DOMAIN: &[u8] = b"pool-blob-abort-cleanup";

pub struct Cleanup {
    pub removed_blocks: usize,
    pub more: bool,
}

pub(crate) fn transaction_stage(
    tx: &mut dyn volume::kv::RawKv,
    dataset: DatasetId,
    operation: OperationId,
) -> Result<Option<Stage>> {
    tx.get(&keys::stage(dataset, operation))?
        .map(|value| Stage::decode(value.as_ref()))
        .transpose()
}

impl NativeBlob {
    pub(super) fn claim(&self, dataset: DatasetId, operation: OperationId) -> Result<Stage> {
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let mut stage = match transaction_stage(&mut tx, dataset, operation)? {
            Some(stage) => stage,
            None => Stage::pending(1),
        };
        if stage.kind == StageKind::Pending
            && let Some(header) = tx.get(&keys::shared_manifest(dataset, operation.into()))?
        {
            SharedManifest::decode(&header)?;
            return Err(Error::Conflict(
                "operation ID owns a shared Manifest body".into(),
            ));
        }
        match stage.kind {
            StageKind::Aborted => {
                return Err(Error::Conflict("native operation was aborted".into()));
            }
            StageKind::Prepared | StageKind::Committed => {
                tx.abort()?;
                return Ok(stage);
            }
            StageKind::Pending => {
                stage.epoch = stage.epoch.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("native operation epoch exhausted".into())
                })?;
            }
        }
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        tx.commit()?;
        Ok(stage)
    }

    pub(super) fn flush_batch(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        expected: &mut Stage,
        ptrs: &[ExtentPtr],
        final_hash: Option<ChunkId>,
    ) -> Result<u64> {
        if ptrs.is_empty() {
            return Ok(0);
        }
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let current = transaction_stage(&mut tx, dataset, operation)?
            .ok_or_else(|| Error::corruption("native pending stage disappeared"))?;
        if current.kind != StageKind::Pending
            || current.epoch != expected.epoch
            || current.logical != expected.logical
            || current.chunks != expected.chunks
        {
            return Err(Error::Conflict(
                "native stage changed while streaming".into(),
            ));
        }
        write_manifest(&mut tx, dataset, operation, expected.logical, ptrs)?;
        expected.logical = expected
            .logical
            .checked_add(ptrs.iter().map(|p| u64::from(p.raw_len)).sum::<u64>())
            .ok_or(Error::InvalidArgument(
                "native stream length overflow".into(),
            ))?;
        expected.chunks = expected
            .chunks
            .checked_add(ptrs.len() as u64)
            .ok_or(Error::InvalidArgument("native chunk count overflow".into()))?;
        if let Some(hash) = final_hash {
            expected.kind = StageKind::Prepared;
            expected.hash = hash;
        }
        tx.put(&keys::stage(dataset, operation), &expected.encode())?;
        tx.commit()?;
        Ok(super::stored_bytes(ptrs))
    }

    fn finish(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        expected: &Stage,
        hash: ChunkId,
    ) -> Result<PreparedReceipt> {
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let mut stage = transaction_stage(&mut tx, dataset, operation)?
            .ok_or_else(|| Error::corruption("native stage disappeared before preparation"))?;
        if stage.kind != StageKind::Pending
            || stage.epoch != expected.epoch
            || stage.logical != expected.logical
            || stage.chunks != expected.chunks
        {
            return Err(Error::Conflict(
                "native stage changed before preparation".into(),
            ));
        }
        stage.kind = StageKind::Prepared;
        stage.hash = hash;
        let receipt = stage.receipt(dataset, operation)?;
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        tx.commit()?;
        Ok(receipt)
    }

    pub fn cleanup_aborted(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        limit: usize,
    ) -> Result<Cleanup> {
        let _active = self.enter()?;
        let _stripe = self.stripe(dataset, operation)?;
        self.cleanup(dataset, operation, limit)
    }

    /// Delete one bounded batch of aborted manifest blocks.
    ///
    /// The extent references those blocks held are persisted as a durable slab release intent in
    /// the same transaction that deletes them, then every pending intent is replayed through
    /// `SlabPort::release_idempotent_batch` before its key is deleted. A crash or slab failure
    /// after the commit therefore leaves the intent behind for the next replay instead of leaking
    /// references, and replaying an intent never double-releases a shared extent.
    fn cleanup(&self, dataset: DatasetId, operation: OperationId, limit: usize) -> Result<Cleanup> {
        if limit == 0 || limit > MAX_CLEANUP_BLOCKS {
            return Err(Error::InvalidArgument(
                "native cleanup limit must contain 1..=16 blocks".into(),
            ));
        }
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let stage = transaction_stage(&mut tx, dataset, operation)?.ok_or(Error::NotFound)?;
        if stage.kind != StageKind::Aborted {
            return Err(Error::Conflict(
                "only aborted native manifests may be cleaned".into(),
            ));
        }
        let canonical = stage.manifest_id(operation);
        if let Some(header) = tx.get(&keys::shared_manifest(dataset, canonical))? {
            SharedManifest::decode(&header)?.check_stage(&stage)?;
            tx.abort()?;
            return Ok(Cleanup {
                removed_blocks: 0,
                more: false,
            });
        }
        if stage.shared.is_some() {
            return Err(Error::corruption("shared Manifest header missing"));
        }
        let prefix = keys::manifest_prefix(dataset, operation);
        let page = tx.scan(Some(&prefix), limit + 1)?;
        let mut keys = Vec::with_capacity(limit);
        let mut released_ptrs = Vec::new();
        let mut more = false;
        for (key, value) in &page.entries {
            if !key.starts_with(&prefix) {
                break;
            }
            if keys.len() == limit {
                more = true;
                break;
            }
            let block = Block::decode(value)?;
            released_ptrs.extend(block.ptrs);
            keys.push(key.clone());
        }
        drop(page);
        if keys.is_empty() {
            tx.abort()?;
        } else {
            for key in &keys {
                tx.delete(key)?;
            }
            if let Some((intent_key, intent_value)) =
                build_release_intent_entry(ABORT_RELEASE_DOMAIN, &keys[0], &released_ptrs)?
            {
                tx.put(&intent_key, &intent_value)?;
            }
            tx.commit()?;
        }
        // Also replays intents a previous interrupted batch committed but never released.
        crate::gc::drain_slab_release_intents(&self.inner.store, self.inner.slab.as_ref())?;
        Ok(Cleanup {
            removed_blocks: keys.len(),
            more,
        })
    }

    pub(super) fn finalize_pending_stream(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        state: &mut Stage,
        ptrs: &[ExtentPtr],
        position: u64,
        hash: ChunkId,
    ) -> Result<PreparedBlob> {
        let tail_bytes = ptrs.iter().map(|ptr| u64::from(ptr.raw_len)).sum::<u64>();
        if state.logical.checked_add(tail_bytes) != Some(position) {
            return Err(Error::corruption(
                "native stream progress does not match input",
            ));
        }
        if ptrs.is_empty() {
            Ok(PreparedBlob {
                receipt: self.finish(dataset, operation, state, hash)?,
                stored_bytes: 0,
            })
        } else {
            // Only clean EOF permits the final payload/Manifest and PREPARED proof in one root.
            let stored_bytes = self.flush_batch(dataset, operation, state, ptrs, Some(hash))?;
            Ok(PreparedBlob {
                receipt: state.receipt(dataset, operation)?,
                stored_bytes,
            })
        }
    }

    fn prepare_resume_path(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<PreparedBlob> {
        let mut state = self.claim(dataset, operation)?;
        let snapshot = self.inner.store.snapshot()?;
        if super::gc::retired(&snapshot, dataset, operation)?.is_some() {
            return Err(Error::Conflict(
                "operation body was garbage collected".into(),
            ));
        }
        let body = read::manifest_id(&snapshot, dataset, operation, &state)?;
        let terminal = matches!(state.kind, StageKind::Prepared | StageKind::Committed);
        let resume_bytes = state.logical;
        let resume_chunks = state.chunks;
        let mut position = 0u64;
        let mut verified = 0u64;
        let mut stored_bytes = 0u64;
        let mut hasher = blake3::Hasher::new();
        let mut batcher = StreamChunkBatcher::new();
        stream_fastcdc_with_sketch(input, |raw, sketch| {
            hasher.update(raw);
            if position < resume_bytes || terminal {
                if position
                    .checked_add(raw.len() as u64)
                    .is_none_or(|end| end > resume_bytes)
                {
                    return Err(Error::Conflict(
                        "operation ID reused with different content".into(),
                    ));
                }
                stored_bytes += self.compare_prefix(&snapshot, dataset, body, position, raw)?;
                verified += 1;
            } else {
                if batcher.should_flush_before(raw.len()) {
                    let guard = batcher.flush_into_scoped(self.inner.slab.as_ref())?;
                    stored_bytes +=
                        self.flush_batch(dataset, operation, &mut state, guard.extents(), None)?;
                    let _ = guard.disarm_after_kv_commit();
                }
                batcher.push(raw, sketch);
            }
            position = position
                .checked_add(raw.len() as u64)
                .ok_or(Error::InvalidArgument(
                    "native input length overflow".into(),
                ))?;
            Ok(())
        })?;
        if position < resume_bytes || verified != resume_chunks {
            return Err(Error::Conflict(
                "operation retry is shorter or differently chunked".into(),
            ));
        }
        if terminal {
            let receipt = state.receipt(dataset, operation)?;
            if position != receipt.logical_bytes
                || *hasher.finalize().as_bytes() != receipt.content_hash.0
            {
                return Err(Error::Conflict(
                    "operation ID reused with different content".into(),
                ));
            }
            let current = read::stage(&self.inner.store.snapshot()?, dataset, operation)?;
            if current.receipt(dataset, operation)? != receipt {
                return Err(Error::Conflict(
                    "native operation changed during retry".into(),
                ));
            }
            return Ok(PreparedBlob {
                receipt,
                stored_bytes,
            });
        }
        drop(snapshot);
        let guard = batcher.flush_into_scoped(self.inner.slab.as_ref())?;
        let hash = ChunkId(*hasher.finalize().as_bytes());
        let mut prepared = self.finalize_pending_stream(
            dataset,
            operation,
            &mut state,
            guard.extents(),
            position,
            hash,
        )?;
        let _ = guard.disarm_after_kv_commit();
        prepared.stored_bytes += stored_bytes;
        Ok(prepared)
    }

    fn apply_committed(&self, object: &model::CommittedObject) -> Result<()> {
        let dataset = object.receipt.dataset_id;
        let operation = object.receipt.operation_id;
        if object.dataset_id != dataset || object.generation == 0 {
            return Err(Error::InvalidArgument(
                "invalid native commit identity".into(),
            ));
        }
        let snapshot = self.inner.store.snapshot()?;
        let Some(mut stage) = snapshot.get_with(&keys::stage(dataset, operation), Stage::decode)?
        else {
            return Err(Error::NotFound);
        };
        validate_commit_stage(&stage, &object.receipt)?;
        if stage.kind == StageKind::Committed {
            return Ok(());
        }
        if super::gc::retired(&snapshot, dataset, operation)?.is_some() {
            return Err(Error::NotFound);
        }
        read::manifest_id(&snapshot, dataset, operation, &stage)?;
        drop(snapshot);
        stage.kind = StageKind::Committed;
        let stage_key = keys::stage(dataset, operation);
        let encoded = stage.encode();
        self.inner
            .store
            .commit_kv_ops(&[volume::KvOp::Put(&stage_key, &encoded)], WRITER_WAIT)
    }

    fn apply_aborted(&self, dataset: DatasetId, operation: OperationId) -> Result<()> {
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        let mut stage =
            transaction_stage(&mut tx, dataset, operation)?.unwrap_or_else(|| Stage::pending(1));
        if stage.kind == StageKind::Committed {
            return Err(Error::Conflict(
                "cannot abort committed native operation".into(),
            ));
        }
        if stage.kind != StageKind::Aborted {
            stage.kind = StageKind::Aborted;
            tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        }
        tx.commit()?;
        while self.cleanup(dataset, operation, MAX_CLEANUP_BLOCKS)?.more {}
        Ok(())
    }

    fn compare_prefix(
        &self,
        snapshot: &Snapshot,
        dataset: DatasetId,
        operation: ManifestId,
        offset: u64,
        raw: &[u8],
    ) -> Result<u64> {
        let prefix = keys::manifest_prefix(dataset, operation);
        let before = keys::manifest_key_inclusive(dataset, operation, offset);
        let page = snapshot.scan_reverse(Some(&before), 1)?;
        let row = page
            .entries
            .first()
            .filter(|row| row.0.starts_with(&prefix))
            .ok_or_else(|| Error::corruption("native retry Manifest prefix is missing"))?;
        let mut at = keys::offset(&row.0, &prefix)?;
        let block = Block::decode(&row.1)?;
        for ptr in &block.ptrs {
            if at == offset {
                if ptr.raw_len as usize != raw.len() {
                    return Err(Error::Conflict("retry chunk boundaries differ".into()));
                }
                if !model::crypto::ct_eq(&ptr.content_id.0, &model::ChunkId::from_bytes(raw).0) {
                    return Err(Error::Conflict(
                        "operation ID reused with different content".into(),
                    ));
                }
                return Ok(super::stored_bytes(std::slice::from_ref(ptr)));
            }
            at = at
                .checked_add(u64::from(ptr.raw_len))
                .ok_or_else(|| Error::corruption("retry Manifest offset overflow"))?;
        }
        Err(Error::Conflict(
            "retry chunk does not match durable prefix".into(),
        ))
    }
}

impl contracts::storage::ImmutableReferences for NativeBlob {
    fn cancel(
        &self,
        tx: &dyn contracts::storage::Transaction,
        dataset: DatasetId,
        operation: OperationId,
    ) -> Result<()> {
        if tx.participant()? != self.inner.store.id() {
            return Err(Error::Unauthorized);
        }
        let key = keys::stage(dataset, operation);
        let prior = tx.read_guarded(&key)?;
        let mut stage = prior
            .as_deref()
            .map(Stage::decode)
            .transpose()?
            .unwrap_or_else(|| Stage::pending(1));
        match stage.kind {
            StageKind::Committed => {
                return Err(Error::conflict("cannot cancel a published reference"));
            }
            StageKind::Aborted => return Ok(()),
            _ => stage.kind = StageKind::Aborted,
        }
        tx.replace_guarded(&key, prior.as_deref(), Some(&stage.encode()))
    }

    fn publish(
        &self,
        tx: &dyn contracts::storage::Transaction,
        receipt: &PreparedReceipt,
    ) -> Result<()> {
        if tx.participant()? != self.inner.store.id() {
            return Err(Error::Unauthorized);
        }
        let (dataset, operation) = (receipt.dataset_id, receipt.operation_id);
        if tx
            .read_guarded(&super::gc::retired_key(dataset, operation))?
            .is_some()
        {
            return Err(Error::NotFound);
        }
        let key = keys::stage(dataset, operation);
        let prior = tx.read_guarded(&key)?.ok_or(Error::NotFound)?;
        let mut stage = Stage::decode(&prior)?;
        validate_commit_stage(&stage, receipt)?;
        if let Some(id) = stage.shared {
            let raw = tx
                .read_guarded(&keys::shared_manifest(dataset, id))?
                .ok_or_else(|| Error::corruption("missing shared body"))?;
            SharedManifest::decode(&raw)?.check_stage(&stage)?;
        }
        if stage.kind == StageKind::Committed {
            stage.republish()?;
        }
        stage.kind = StageKind::Committed;
        tx.replace_guarded(&key, Some(&prior), Some(&stage.encode()))
    }
}

impl BlobPort for NativeBlob {
    fn supports_coalesced_reads(&self) -> bool {
        true
    }

    fn verified_frames(&self) -> Option<&dyn contracts::frames::VerifiedBlobSource> {
        (self.inner.store.limits().max_read_views >= 2).then_some(self)
    }

    fn prepare_with_size(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn Read,
    ) -> Result<contracts::PreparedBlob> {
        let _active = self.enter()?;
        let _prepare = self.enter_prepare()?;
        let _stripe = self.stripe(dataset, operation)?;
        let mut _work = self
            .inner
            .store
            .reserve_memory(MAX_SMALL_BYTES + volume::tree::WORKING_BYTES)?;
        _work.resize(MAX_SMALL_BYTES)?;
        let snapshot = self.inner.store.snapshot()?;
        if super::gc::retired(&snapshot, dataset, operation)?.is_some() {
            return Err(Error::Conflict(
                "operation body was garbage collected".into(),
            ));
        }
        let has_stage = snapshot
            .get_with(&keys::stage(dataset, operation), |_| Ok(()))?
            .is_some();
        let has_shared = snapshot
            .get_with(
                &keys::shared_manifest(dataset, operation.into()),
                |_| Ok(()),
            )?
            .is_some();
        if !has_stage && !has_shared {
            return self.prepare_fast_path(dataset, operation, snapshot, input);
        }
        drop(snapshot);
        self.prepare_resume_path(dataset, operation, input)
    }

    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.range(receipt, offset, length, output)
    }

    fn apply_decision(&self, decision: &OperationDecision) -> Result<()> {
        if matches!(decision, OperationDecision::Pending(_)) {
            return Ok(());
        }
        let _active = self.enter()?;
        let (dataset, operation) = match decision {
            OperationDecision::Committed(object) => {
                (object.receipt.dataset_id, object.receipt.operation_id)
            }
            OperationDecision::Aborted(request) => (request.dataset_id, request.operation_id),
            OperationDecision::Pending(_) => unreachable!(),
        };
        let _stripe = self.stripe(dataset, operation)?;
        match decision {
            OperationDecision::Committed(object) => self.apply_committed(object),
            OperationDecision::Aborted(_) => self.apply_aborted(dataset, operation),
            OperationDecision::Pending(_) => Ok(()),
        }
    }

    fn reclaim_receipt(&self, receipt: &PreparedReceipt) -> Result<()> {
        self.reclaim_receipt_inner(receipt)
    }
}

fn validate_commit_stage(stage: &Stage, receipt: &PreparedReceipt) -> Result<()> {
    if matches!(stage.kind, StageKind::Pending | StageKind::Aborted) {
        return Err(Error::Conflict(
            "cannot commit an unprepared or aborted native operation".into(),
        ));
    }
    if stage.receipt(receipt.dataset_id, receipt.operation_id)? != *receipt {
        return Err(Error::Conflict("native committed receipt differs".into()));
    }
    Ok(())
}
