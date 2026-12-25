use super::{
    NativeBlob, StreamChunkBatcher, WRITER_WAIT,
    batch::write_manifest,
    format::{SharedManifest, Stage, StageKind},
    keys,
    stage::transaction_stage,
    stream_fastcdc_with_sketch,
};
use contracts::{PreparedBlob, slab::StagedExtents};
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use std::io::Read;
use volume::Snapshot;

impl NativeBlob {
    /// Streams a brand-new operation without an upfront `claim()` transaction.
    ///
    /// Uses single-pass `FastCDC` + `Sketch` (`StreamChunkBatcher`) and [`contracts::slab::ScopedSlabWrite`]
    /// RAII rollback guards so any error before KV commit releases staged extents automatically.
    pub(super) fn prepare_fast_path(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        _snapshot: Snapshot,
        input: &mut dyn Read,
    ) -> Result<PreparedBlob> {
        let mut state: Option<Stage> = None;
        let mut position = 0u64;
        let mut stored_bytes = 0u64;
        let mut hasher = blake3::Hasher::new();
        let mut batcher = StreamChunkBatcher::new();
        stream_fastcdc_with_sketch(input, |raw, sketch| {
            hasher.update(raw);
            if batcher.should_flush_before(raw.len()) {
                let claimed = match &mut state {
                    Some(claimed) => claimed,
                    None => {
                        let claimed = self.claim(dataset, operation)?;
                        if claimed.kind != StageKind::Pending
                            || claimed.logical != 0
                            || claimed.chunks != 0
                        {
                            return Err(Error::Conflict(
                                "native stage changed while streaming".into(),
                            ));
                        }
                        state.insert(claimed)
                    }
                };
                let held = self.hold(batcher.flush_into_scoped(self.inner.slab.as_ref())?);
                stored_bytes += self.flush_batch(dataset, operation, claimed, held, None)?;
            }
            batcher.push(raw, sketch);
            position = position
                .checked_add(raw.len() as u64)
                .ok_or(Error::InvalidArgument(
                    "native input length overflow".into(),
                ))?;
            Ok(())
        })?;
        let held = self.hold(batcher.flush_into_scoped(self.inner.slab.as_ref())?);
        let hash = ChunkId(*hasher.finalize().as_bytes());
        if let Some(mut claimed) = state {
            let mut prepared = self.finalize_pending_stream(
                dataset,
                operation,
                &mut claimed,
                held,
                position,
                hash,
            )?;
            prepared.stored_bytes += stored_bytes;
            return Ok(prepared);
        }
        let tail_bytes = held
            .extents()
            .iter()
            .map(|ptr| u64::from(ptr.raw_len))
            .sum::<u64>();
        if tail_bytes != position {
            return Err(Error::corruption(
                "native stream progress does not match input",
            ));
        }
        self.oneshot_prepare(dataset, operation, held, position, hash)
    }

    fn oneshot_prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        held: StagedExtents,
        logical: u64,
        hash: ChunkId,
    ) -> Result<PreparedBlob> {
        let mut tx = self.inner.store.begin_write_wait(WRITER_WAIT)?;
        if transaction_stage(&mut tx, dataset, operation)?.is_some() {
            return Err(Error::Conflict("native stage appeared concurrently".into()));
        }
        if let Some(retired) = tx.get(&super::gc::retired_key(dataset, operation))? {
            super::gc::decode_retired(dataset, operation, &retired)?;
            return Err(Error::Conflict(
                "operation body was garbage collected".into(),
            ));
        }
        if let Some(header) = tx.get(&keys::shared_manifest(dataset, operation.into()))? {
            SharedManifest::decode(&header)?;
            return Err(Error::Conflict(
                "operation ID owns a shared Manifest body".into(),
            ));
        }
        let ptrs = held.extents();
        let stage = Stage {
            kind: StageKind::Prepared,
            merkle_digest: false,
            // This one commit takes every extent over before it can become durable.
            held_batches: true,
            epoch: 2,
            logical,
            chunks: ptrs.len() as u64,
            hash,
            shared: None,
        };
        let receipt = stage.receipt(dataset, operation)?;
        if !ptrs.is_empty() {
            write_manifest(&mut tx, dataset, operation, 0, ptrs)?;
        }
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        let stored_bytes = super::stored_bytes(ptrs);
        tx.attach_commit_guard(Box::new(held));
        tx.commit()?;
        Ok(PreparedBlob {
            receipt,
            stored_bytes,
        })
    }
}
