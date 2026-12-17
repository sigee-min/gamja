use super::{
    MAX_ATOMIC_BLOBS, MAX_ATOMIC_BYTES, MAX_SMALL_BYTES, NativeBlob,
    batch::{materialize_and_store_extents, release_extents, write_manifest},
    encoded::{Chunk, Payload, RawInput},
    format::{Stage, StageKind},
    keys,
};
use bytes::Bytes;
use contracts::slab::{ContentId, ExtentPtr, SlabPort, StagedExtents};
use model::{
    ChunkId, DatasetId, Error, PreparedReceipt, Result,
    cdc::{FastCdcParams, Sketch, slice_with_super_features},
};
use std::{
    mem::size_of,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use volume::{Transaction, budget::MemoryLease};

#[cfg(test)]
mod tests;

enum SmallInput<'a> {
    Borrowed(&'a [u8]),
    Frozen(&'a Bytes),
}

pub struct EncodedBlob {
    pub(crate) store_id: [u8; 16],
    pub(crate) dataset: DatasetId,
    pub(crate) hash: ChunkId,
    pub(crate) logical: u64,
    pub(crate) chunks: Vec<Chunk>,
    pub(super) body_backing: Option<bytes::Bytes>,
    pub(super) _memory: MemoryLease,
}

impl EncodedBlob {
    pub fn dataset(&self) -> DatasetId {
        self.dataset
    }
    pub fn content_hash(&self) -> ChunkId {
        self.hash
    }
    pub fn logical_bytes(&self) -> u64 {
        self.logical
    }

    pub(super) fn resize_payload_memory(&mut self) -> Result<()> {
        let retained = self.chunks.capacity() * size_of::<Chunk>()
            + size_of::<Self>()
            + 512
            + self
                .chunks
                .iter()
                .filter_map(|chunk| chunk.payload.as_ref())
                .map(Payload::owned_capacity)
                .sum::<usize>();
        self._memory.resize(retained)
    }

    /// Reclaim the owned raw block buffer and its memory lease after staging a checkpoint block.
    pub(crate) fn reclaim_checkpoint_block(mut self) -> Option<(Vec<u8>, MemoryLease)> {
        if self.chunks.len() == 1
            && let Some(Payload::Owned(bytes)) = self.chunks[0].payload.take()
        {
            return Some((bytes, self._memory));
        }
        None
    }
}

/// Transaction-bound adapter that keeps `StagedExtents` armed until KV commit succeeds.
struct StagedExtentsCommitGuard(StagedExtents);

impl volume::CommitGuard for StagedExtentsCommitGuard {
    fn disarm(&mut self) {
        let _ = self.0.disarm_after_kv_commit();
    }
}

/// RAII rollback guard for bulk `SlabFabric` extents staged before acquiring a Store write lock.
pub(crate) struct MaterializedGuard {
    slab: Arc<dyn SlabPort>,
    ptrs: Vec<ExtentPtr>,
    armed: AtomicBool,
}

impl MaterializedGuard {
    pub(crate) fn new(slab: Arc<dyn SlabPort>, ptrs: Vec<ExtentPtr>) -> Self {
        Self {
            slab,
            ptrs,
            armed: AtomicBool::new(true),
        }
    }

    pub(crate) fn ptrs(&self) -> &[ExtentPtr] {
        &self.ptrs
    }

    pub(crate) fn disarm(&self) {
        self.armed.store(false, Ordering::Release);
    }
}

impl Drop for MaterializedGuard {
    fn drop(&mut self) {
        if self.armed.load(Ordering::Acquire) {
            release_extents(self.slab.as_ref(), &self.ptrs);
        }
    }
}

impl NativeBlob {
    pub(crate) fn encode_checkpoint_block(
        &self,
        dataset: DatasetId,
        bytes: Vec<u8>,
        mut memory: MemoryLease,
    ) -> Result<EncodedBlob> {
        let logical = filesystem::BLOCK_BYTES;
        if bytes.len() != logical {
            return Err(Error::InvalidArgument(
                "invalid materialized Files block".into(),
            ));
        }
        memory.resize(bytes.capacity() + size_of::<EncodedBlob>() + size_of::<Chunk>() + 512)?;
        let hash = ChunkId::from_bytes(&bytes);
        let sketch = model::cdc::GearTable::DEFAULT.sketch(&bytes);
        Ok(EncodedBlob {
            store_id: self.store().id(),
            dataset,
            hash,
            logical: logical as u64,
            chunks: vec![Chunk {
                hash,
                sketch,
                logical: logical as u32,
                payload: Some(Payload::Owned(bytes)),
                verified: None,
                staged: None,
            }],
            body_backing: None,
            _memory: memory,
        })
    }

    /// Encode trusted small data before acquiring the Store writer. Retained payload remains budget-leased.
    pub fn encode_small(&self, dataset: DatasetId, bytes: &[u8]) -> Result<EncodedBlob> {
        self.encode_small_inner(dataset, SmallInput::Borrowed(bytes))
    }

    pub(crate) fn encode_frozen_small(
        &self,
        dataset: DatasetId,
        bytes: &Bytes,
    ) -> Result<EncodedBlob> {
        self.encode_small_inner(dataset, SmallInput::Frozen(bytes))
    }

    /// Encode multiple small blobs under a single request batch.
    pub(crate) fn encode_many_small(
        &self,
        dataset: DatasetId,
        blocks: &[&[u8]],
    ) -> Result<Vec<EncodedBlob>> {
        if blocks.is_empty()
            || blocks.len() > MAX_ATOMIC_BLOBS
            || blocks
                .iter()
                .try_fold(0usize, |sum, block| sum.checked_add(block.len()))
                .is_none_or(|sum| sum > MAX_ATOMIC_BYTES)
        {
            return Err(Error::ResourceExhausted(
                "native atomic Blob batch exceeds limits".into(),
            ));
        }
        if blocks.iter().any(|block| block.len() > MAX_SMALL_BYTES) {
            return Err(Error::InvalidArgument(
                "atomic native input exceeds 1 MiB".into(),
            ));
        }
        let mut encoded = Vec::with_capacity(blocks.len());
        for block in blocks {
            encoded.push(self.encode_small_inner(dataset, SmallInput::Borrowed(block))?);
        }
        Ok(encoded)
    }

    fn encode_small_inner(&self, dataset: DatasetId, input: SmallInput<'_>) -> Result<EncodedBlob> {
        let logical = match &input {
            SmallInput::Borrowed(bytes) => bytes.len(),
            SmallInput::Frozen(bytes) => bytes.len(),
        };
        if logical > MAX_SMALL_BYTES {
            return Err(Error::InvalidArgument(
                "atomic native input exceeds 1 MiB".into(),
            ));
        }
        let _active = self.enter()?;
        let (borrowed, mut body_backing, memory) = match input {
            SmallInput::Borrowed(bytes) => (
                bytes,
                None,
                self.inner.store.reserve_memory(bytes.len() + 4096)?,
            ),
            SmallInput::Frozen(body) => (
                &[][..],
                Some(body.clone()),
                self.inner.store.reserve_memory(4096)?,
            ),
        };
        let bytes = body_backing.as_deref().unwrap_or(borrowed);
        let fabric = self.inner.fabric.as_deref();
        let mut chunks = Vec::new();
        let mut position = 0;
        slice_with_super_features(bytes, FastCdcParams::DEFAULT, |raw, sketch| {
            let source = match &body_backing {
                Some(body) => {
                    let start = position;
                    position += raw.len();
                    RawInput::Frozen(body, start..position)
                }
                None => RawInput::Borrowed(raw),
            };
            chunks.push(Chunk::encode_input(fabric, source, sketch)?);
            Ok(())
        })?;
        let hash = match chunks.as_slice() {
            [chunk] if chunk.logical as usize == logical => chunk.hash,
            _ => ChunkId::from_bytes(bytes),
        };
        if body_backing.is_some()
            && !chunks
                .iter()
                .any(|chunk| matches!(chunk.payload, Some(Payload::SharedRaw(_))))
        {
            body_backing = None;
        }
        let mut encoded = EncodedBlob {
            store_id: self.inner.store.id(),
            dataset,
            hash,
            logical: logical as u64,
            chunks,
            body_backing,
            _memory: memory,
        };
        encoded.resize_payload_memory()?;
        Ok(encoded)
    }

    /// Materialize and pin all chunks of `encoded` on `SlabFabric` outside `volume::Store` write locks.
    pub(crate) fn materialize_encoded(
        &self,
        encoded: &mut EncodedBlob,
    ) -> Result<MaterializedGuard> {
        let mut guard = MaterializedGuard::new(
            Arc::clone(&self.inner.slab),
            Vec::with_capacity(encoded.chunks.len()),
        );
        let mut payload_indices = Vec::new();
        let mut verified_indices = Vec::new();
        for (idx, chunk) in encoded.chunks.iter().enumerate() {
            if chunk.staged.is_some() {
                continue;
            }
            if chunk.verified.is_some() {
                verified_indices.push(idx);
            } else if chunk.payload.is_some() {
                payload_indices.push(idx);
            }
        }
        if !verified_indices.is_empty() {
            let verified_ptrs: Vec<ExtentPtr> = verified_indices
                .iter()
                .filter_map(|&idx| encoded.chunks[idx].verified)
                .collect();
            let pinned = self
                .inner
                .slab
                .pin_batch(&verified_ptrs)
                .map_err(|err| match err {
                    Error::NotFound => Error::from(super::gc::ChunkRetired::EncodeAgain),
                    other => other,
                })?;
            for (idx, ptr) in verified_indices.into_iter().zip(pinned) {
                guard.ptrs.push(ptr);
                encoded.chunks[idx].staged = Some(ptr);
            }
        }
        if !payload_indices.is_empty() {
            let batch: Vec<(&[u8], Sketch)> = payload_indices
                .iter()
                .map(|&idx| {
                    let chunk = &encoded.chunks[idx];
                    let raw = chunk.payload.as_ref().map(Payload::as_slice).unwrap_or(&[]);
                    (raw, chunk.sketch)
                })
                .collect();
            let ptrs = self.inner.slab.put_batch(&batch)?;
            for (idx, ptr) in payload_indices.into_iter().zip(ptrs) {
                guard.ptrs.push(ptr);
                let chunk = &mut encoded.chunks[idx];
                chunk.staged = Some(ptr);
                chunk.payload = None;
            }
            encoded.body_backing = None;
            encoded.resize_payload_memory()?;
        }
        Ok(guard)
    }

    pub(crate) fn refresh_encoded(&self, encoded: &mut [EncodedBlob]) -> Result<()> {
        let _active = self.enter()?;
        for blob in encoded {
            self.refresh_blob(blob)?;
        }
        Ok(())
    }

    fn refresh_blob(&self, blob: &mut EncodedBlob) -> Result<()> {
        if blob.store_id != self.inner.store.id() {
            return Err(Error::InvalidArgument(
                "encoded data belongs to another pool".into(),
            ));
        }
        let _ = self.inner.store.snapshot()?.get(&keys::schema())?;
        for chunk in &mut blob.chunks {
            let live_ptr = self
                .inner
                .fabric
                .as_ref()
                .and_then(|f| f.cas_index().lookup_live_ptr(ContentId(chunk.hash.0)));
            refresh_chunk(chunk, live_ptr)?;
        }
        Ok(())
    }

    /// Receipt is not externally valid until the caller commits the authoritative transaction.
    pub fn prepare_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &EncodedBlob,
    ) -> Result<PreparedReceipt> {
        self.prepare_encoded_kv(tx, encoded)
    }

    pub fn prepare_encoded_kv(
        &self,
        tx: &mut dyn volume::kv::RawKv,
        encoded: &EncodedBlob,
    ) -> Result<PreparedReceipt> {
        let mut receipts = self.prepare_encoded_batch(tx, &[encoded], None)?;
        Ok(receipts.remove(0))
    }

    /// Store all encoded payload chunks on `SlabFabric`, then write compact Manifest/Stage rows.
    pub fn prepare_many_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
    ) -> Result<Vec<PreparedReceipt>> {
        self.prepare_named_encoded_in(tx, encoded, None)
    }

    pub(crate) fn check_named_operation(
        tx: &mut dyn volume::kv::RawKv,
        dataset: model::DatasetId,
        operation: model::OperationId,
    ) -> Result<()> {
        if tx.get(&keys::stage(dataset, operation))?.is_some()
            || tx
                .get(&keys::shared_manifest(dataset, operation.into()))?
                .is_some()
            || tx
                .get(&super::gc::retired_key(dataset, operation))?
                .is_some()
        {
            return Err(Error::Corruption(
                "journal Blob operation identity is occupied".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn prepare_named_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: Option<&[model::OperationId]>,
    ) -> Result<Vec<PreparedReceipt>> {
        self.prepare_encoded_batch(tx, encoded, names)
    }

    pub(crate) fn prepare_files_encoded_in(
        &self,
        tx: &mut Transaction<'_>,
        encoded: &[&EncodedBlob],
        names: &[model::OperationId],
    ) -> Result<Vec<PreparedReceipt>> {
        self.prepare_encoded_batch(tx, encoded, Some(names))
    }

    fn prepare_encoded_batch(
        &self,
        tx: &mut dyn volume::kv::RawKv,
        encoded: &[&EncodedBlob],
        names: Option<&[model::OperationId]>,
    ) -> Result<Vec<PreparedReceipt>> {
        let _active = self.enter()?;
        let _memory = self.inner.store.reserve_memory(256 * 1024)?;
        let store_id = tx.store_id();
        if store_id != self.inner.store.id() || encoded.iter().any(|blob| blob.store_id != store_id)
        {
            return Err(Error::InvalidArgument(
                "encoded data and transaction belong to different native pools".into(),
            ));
        }
        let materializes_payload = encoded
            .iter()
            .any(|blob| blob.chunks.iter().any(|chunk| chunk.payload.is_some()));
        if encoded.is_empty()
            || encoded.len() > MAX_ATOMIC_BLOBS
            || ((names.is_none() || materializes_payload)
                && encoded
                    .iter()
                    .try_fold(0u64, |sum, blob| sum.checked_add(blob.logical))
                    .is_none_or(|sum| sum > MAX_ATOMIC_BYTES as u64))
            || encoded.iter().map(|blob| blob.chunks.len()).sum::<usize>()
                > super::MAX_ATOMIC_CHUNKS
        {
            return Err(Error::ResourceExhausted(
                "native atomic Blob batch exceeds limits".into(),
            ));
        }
        let mut next = if names.is_none() {
            super::identity::counter(tx)?
        } else {
            0
        };
        let mut operations = Vec::with_capacity(encoded.len());
        if let Some(names) = names {
            if names.len() != encoded.len() {
                return Err(Error::InvalidArgument("named receipt count differs".into()));
            }
            for (blob, &operation) in encoded.iter().zip(names) {
                if operations.contains(&operation) {
                    return Err(Error::Corruption(
                        "journal Blob operation identity is occupied".into(),
                    ));
                }
                Self::check_named_operation(tx, blob.dataset, operation)?;
                operations.push(operation);
            }
        } else {
            for blob in encoded {
                operations.push(super::identity::choose(tx, blob.dataset, &mut next)?);
            }
        }
        let sources: Vec<_> = encoded.iter().map(|blob| blob.chunks.as_slice()).collect();
        let (stored_ptrs, guard) = materialize_and_store_extents(self, &sources)?;
        let mut receipts = Vec::with_capacity(encoded.len());
        for ((blob, operation), ptrs) in encoded.iter().zip(operations).zip(&stored_ptrs) {
            write_manifest(tx, blob.dataset, operation, 0, ptrs)?;
            let stage = Stage {
                kind: StageKind::Committed,
                merkle_digest: false,
                epoch: 1,
                logical: blob.logical,
                chunks: blob.chunks.len() as u64,
                hash: blob.hash,
                shared: None,
            };
            tx.put(&keys::stage(blob.dataset, operation), &stage.encode())?;
            receipts.push(stage.receipt(blob.dataset, operation)?);
        }
        if names.is_none() {
            tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
        }
        if !guard.is_empty() {
            tx.attach_commit_guard(Box::new(StagedExtentsCommitGuard(guard)));
        }
        Ok(receipts)
    }
}

fn refresh_chunk(chunk: &mut Chunk, live_ptr: Option<ExtentPtr>) -> Result<()> {
    match live_ptr {
        Some(ptr) => {
            if ptr.raw_len != chunk.logical {
                return Err(Error::corruption(
                    "concurrent native deduplication candidate differs",
                ));
            }
            if let Some(payload) = &chunk.payload
                && ChunkId::from_bytes(payload.as_slice()) != chunk.hash
            {
                return Err(Error::corruption(
                    "hash collision on concurrent native insertion",
                ));
            }
            if chunk.verified != Some(ptr) {
                chunk.mark_verified(ptr);
            }
            Ok(())
        }
        None if chunk.verified.is_some() => Err(super::gc::ChunkRetired::PrepareAgain.into()),
        None => Ok(()),
    }
}
