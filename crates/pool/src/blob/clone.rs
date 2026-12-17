//! Validate source manifests completely, then share large immutable bodies in the caller's root.
use super::{
    NativeBlob,
    atomic::EncodedBlob,
    batch::{release_extents, write_manifest},
    encoded::Chunk,
    format::{Block, ManifestId, SharedManifest, Stage, StageKind, merkle_digest_for_chunks},
    gc, identity, keys,
    stage::transaction_stage,
};
use contracts::slab::ExtentPtr;
use model::{ChunkId, Error, PreparedReceipt, Result, cdc::Sketch};
use volume::{Transaction, budget::MemoryLease};

const COMPOSE_SCRATCH_BYTES: usize = 4096;

/// Owns the [`ExtentPtr`] batch pinned by [`NativeBlob::compose_receipts_kv`] together with the
/// [`MemoryLease`] covering its backing allocation until namespace publication commits or rolls
/// back.
#[derive(Default)]
pub struct ComposedPins {
    // Field order is load-bearing: `ptrs` is dropped before `_memory` so the backing heap buffer
    // is freed before its `MemoryLease` is returned to the store's `MemoryBudget`.
    ptrs: Vec<ExtentPtr>,
    _memory: Option<MemoryLease>,
}

impl ComposedPins {
    pub fn is_empty(&self) -> bool {
        self.ptrs.is_empty()
    }

    pub fn ptrs(&self) -> &[ExtentPtr] {
        &self.ptrs
    }

    pub fn leased_bytes(&self) -> usize {
        self._memory.as_ref().map_or(0, MemoryLease::bytes)
    }

    fn install(&mut self, ptrs: Vec<ExtentPtr>, memory: MemoryLease) {
        self.ptrs = ptrs;
        self._memory = Some(memory);
    }

    fn resize_lease(&mut self, bytes: usize) -> Result<()> {
        if let Some(memory) = self._memory.as_mut() {
            memory.resize(bytes)?;
        }
        Ok(())
    }
}

fn extent_budget_bytes(count: usize, scratch_bytes: usize) -> Result<usize> {
    count
        .checked_mul(std::mem::size_of::<ExtentPtr>())
        .and_then(|bytes| bytes.checked_add(scratch_bytes))
        .ok_or_else(|| Error::ResourceExhausted("compose extent buffer size overflow".into()))
}

fn reserve_extent_vec(
    ptrs: &mut Vec<ExtentPtr>,
    needed: usize,
    memory: &mut MemoryLease,
    scratch_bytes: usize,
) -> Result<()> {
    if needed <= ptrs.capacity() {
        return Ok(());
    }
    let doubled = ptrs.capacity().saturating_mul(2).max(needed);
    let target_cap =
        match extent_budget_bytes(doubled, scratch_bytes).and_then(|bytes| memory.resize(bytes)) {
            Ok(()) => doubled,
            Err(Error::ResourceExhausted(_)) if doubled > needed => {
                let exact = extent_budget_bytes(needed, scratch_bytes)?;
                memory.resize(exact)?;
                needed
            }
            Err(error) => return Err(error),
        };
    ptrs.try_reserve_exact(target_cap - ptrs.len())
        .map_err(|_| {
            Error::ResourceExhausted("compose manifest buffer allocation failed".into())
        })?;
    let actual_bytes = extent_budget_bytes(ptrs.capacity(), scratch_bytes)?;
    if actual_bytes > memory.bytes() {
        memory.resize(actual_bytes)?;
    }
    Ok(())
}

enum ClonePlan {
    Inline(Vec<ExtentPtr>),
    Shared {
        canonical: ManifestId,
        has_header: bool,
    },
}

impl NativeBlob {
    pub fn clone_receipt_in(
        &self,
        tx: &mut Transaction<'_>,
        source: &PreparedReceipt,
    ) -> Result<PreparedReceipt> {
        self.clone_receipt_kv(tx, source)
    }

    pub fn clone_receipt_kv(
        &self,
        tx: &mut dyn volume::kv::RawKv,
        source: &PreparedReceipt,
    ) -> Result<PreparedReceipt> {
        let stage = self.validate_clone_source(tx, source)?;
        let share = stage.shared.is_some() || stage.merkle_digest || stage.chunks >= 5;
        let _active = if share { Some(self.enter()?) } else { None };
        let memory = self.reserve_clone_memory(&stage, share)?;
        let plan = collect_clone_plan(tx, source, &stage, share)?;
        match plan {
            ClonePlan::Inline(ptrs) => {
                let chunks: Vec<Chunk> = ptrs
                    .into_iter()
                    .map(|ptr| Chunk {
                        hash: ChunkId(ptr.content_id.0),
                        sketch: Sketch::ZERO,
                        logical: ptr.raw_len,
                        payload: None,
                        verified: Some(ptr),
                        staged: None,
                    })
                    .collect();
                self.prepare_encoded_kv(
                    tx,
                    &EncodedBlob {
                        store_id: self.store().id(),
                        dataset: source.dataset_id,
                        hash: source.content_hash,
                        logical: source.logical_bytes,
                        chunks,
                        body_backing: None,
                        _memory: memory,
                    },
                )
            }
            ClonePlan::Shared {
                canonical,
                has_header,
            } => commit_shared_clone(tx, source, &stage, canonical, has_header),
        }
    }

    pub fn release_extents(&self, ptrs: &[ExtentPtr]) {
        release_extents(self.inner.slab.as_ref(), ptrs);
    }

    /// Concatenate verified [`PreparedReceipt`] manifests in order via `pin_batch` +
    /// `write_manifest` without reading or recompressing any payload bytes (`SF-51` / `SF-64`).
    ///
    /// Transfers ownership of the `pin_batch` output and its backing [`MemoryLease`] into
    /// `pinned_out` so callers keep the pins and their memory reservation alive through namespace
    /// publication commit or rollback without copying into a second array.
    pub fn compose_receipts_kv(
        &self,
        tx: &mut dyn volume::kv::RawKv,
        receipts: &[PreparedReceipt],
        pinned_out: &mut ComposedPins,
    ) -> Result<PreparedReceipt> {
        if !pinned_out.is_empty() {
            return Err(Error::InvalidArgument(
                "compose rollback slot must be empty".into(),
            ));
        }
        if receipts.is_empty() {
            return Err(Error::InvalidArgument(
                "compose requires at least one source receipt".into(),
            ));
        }
        if receipts.len() == 1 {
            return self.clone_receipt_kv(tx, &receipts[0]);
        }
        let dataset = receipts[0].dataset_id;
        let _active = self.enter()?;
        let mut total_logical = 0u64;
        let mut ptrs = Vec::new();
        let mut memory = self.store().reserve_memory(COMPOSE_SCRATCH_BYTES)?;
        for source in receipts {
            if source.dataset_id != dataset {
                return Err(Error::InvalidArgument(
                    "compose sources must share one dataset".into(),
                ));
            }
            let stage = self.validate_clone_source(tx, source)?;
            total_logical = total_logical
                .checked_add(source.logical_bytes)
                .ok_or_else(|| Error::InvalidArgument("composed object size overflow".into()))?;
            if stage.chunks == 0 {
                continue;
            }
            let chunks = usize::try_from(stage.chunks).map_err(|_| {
                Error::ResourceExhausted("compose manifest chunk count overflow".into())
            })?;
            let needed = ptrs.len().checked_add(chunks).ok_or_else(|| {
                Error::ResourceExhausted("compose manifest chunk count overflow".into())
            })?;
            reserve_extent_vec(&mut ptrs, needed, &mut memory, COMPOSE_SCRATCH_BYTES)?;
            collect_manifest_ptrs(tx, source, &stage, &mut ptrs)?;
        }
        if ptrs.is_empty() {
            return self.prepare_encoded_kv(
                tx,
                &EncodedBlob {
                    store_id: self.store().id(),
                    dataset,
                    hash: ChunkId::from_bytes(&[]),
                    logical: 0,
                    chunks: Vec::new(),
                    body_backing: None,
                    _memory: memory,
                },
            );
        }
        // Admit both the live `ptrs` capacity and the `pin_batch` output buffer before calling
        // `pin_batch` so the concurrent peak of both extent vectors is budgeted up front.
        let peak_elems = ptrs
            .capacity()
            .checked_add(ptrs.len())
            .ok_or_else(|| Error::ResourceExhausted("compose pin buffer size overflow".into()))?;
        memory.resize(extent_budget_bytes(peak_elems, COMPOSE_SCRATCH_BYTES)?)?;

        let pinned = self.inner.slab.pin_batch(&ptrs)?;
        drop(ptrs);
        // Transfer ownership directly into the caller's rollback slot before any fallible step so
        // any subsequent failure releases the pinned extents while their lease is still alive.
        let pinned_cap = pinned.capacity();
        pinned_out.install(pinned, memory);
        // Release the freed `ptrs` slice of the lease immediately, keeping `pinned`'s actual
        // capacity plus manifest-write scratch budgeted while writing the manifest.
        pinned_out.resize_lease(extent_budget_bytes(pinned_cap, COMPOSE_SCRATCH_BYTES)?)?;

        let mut next = identity::counter(tx)?;
        let operation = identity::choose(tx, dataset, &mut next)?;
        write_manifest(tx, dataset, operation, 0, pinned_out.ptrs())?;
        let hash = merkle_digest_for_chunks(
            pinned_out
                .ptrs()
                .iter()
                .map(|p| (ChunkId(p.content_id.0), p.raw_len)),
        );
        let stage = Stage {
            kind: StageKind::Committed,
            merkle_digest: true,
            epoch: 2,
            logical: total_logical,
            chunks: pinned_out.ptrs().len() as u64,
            hash,
            shared: None,
        };
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
        let receipt = stage.receipt(dataset, operation)?;
        // Manifest-write scratch is no longer needed; keep `pinned`'s live capacity leased
        // through namespace publication commit or rollback.
        pinned_out.resize_lease(extent_budget_bytes(pinned_cap, 0)?)?;
        Ok(receipt)
    }

    fn validate_clone_source(
        &self,
        tx: &mut dyn volume::kv::RawKv,
        source: &PreparedReceipt,
    ) -> Result<Stage> {
        if tx.store_id() != self.store().id() {
            return Err(Error::InvalidArgument("native clone domain differs".into()));
        }
        let stage = transaction_stage(tx, source.dataset_id, source.operation_id)?
            .ok_or(Error::NotFound)?;
        if stage.receipt(source.dataset_id, source.operation_id)? != *source
            || tx
                .get(&gc::retired_key(source.dataset_id, source.operation_id))?
                .is_some()
        {
            return Err(Error::Conflict(
                "native clone source is not readable".into(),
            ));
        }
        Ok(stage)
    }

    fn reserve_clone_memory(&self, stage: &Stage, share: bool) -> Result<MemoryLease> {
        self.store().reserve_memory(if share {
            4096
        } else {
            stage.chunks as usize * std::mem::size_of::<ExtentPtr>() + 4096
        })
    }
}

fn collect_clone_plan(
    tx: &mut dyn volume::kv::RawKv,
    source: &PreparedReceipt,
    stage: &Stage,
    share: bool,
) -> Result<ClonePlan> {
    let canonical = stage.manifest_id(source.operation_id);
    let header_key = keys::shared_manifest(source.dataset_id, canonical);
    let existing = tx.get(&header_key)?;
    if let Some(bytes) = &existing {
        SharedManifest::decode(bytes)?.check_stage(stage)?;
    } else if stage.shared.is_some() {
        return Err(Error::corruption("shared Manifest header missing"));
    }
    let has_header = existing.is_some();
    drop(existing);

    // `Shared` clones bind to the canonical `SharedManifest` directly in O(1)
    // without re-scanning potentially hundreds of thousands of manifest blocks.
    if share {
        return Ok(ClonePlan::Shared {
            canonical,
            has_header,
        });
    }

    let mut ptrs = Vec::with_capacity(stage.chunks as usize);
    collect_manifest_ptrs(tx, source, stage, &mut ptrs)?;
    Ok(ClonePlan::Inline(ptrs))
}

fn collect_manifest_ptrs(
    tx: &mut dyn volume::kv::RawKv,
    source: &PreparedReceipt,
    stage: &Stage,
    ptrs: &mut Vec<ExtentPtr>,
) -> Result<()> {
    let canonical = stage.manifest_id(source.operation_id);
    let prefix = keys::manifest_prefix(source.dataset_id, canonical);
    let mut after_buf = [0u8; keys::MANIFEST_KEY_BYTES];
    let mut after_len = prefix.len();
    after_buf[..after_len].copy_from_slice(&prefix);
    let (mut position, mut count) = (0u64, 0u64);

    loop {
        let page = tx.scan_raw(Some(&after_buf[..after_len]), 16)?;
        let mut last_key: Option<&[u8]> = None;
        for (key, value) in &page.entries {
            if !key.starts_with(&prefix) {
                break;
            }
            if keys::offset(key, &prefix)? != position {
                return Err(Error::corruption("native clone manifest gap"));
            }
            let block = Block::decode(value)?;
            if block.ptrs.is_empty() {
                return Err(Error::corruption("native clone manifest lacks ExtentPtrs"));
            }
            for ptr in &block.ptrs {
                if count >= stage.chunks {
                    return Err(Error::corruption("native clone manifest has extra chunks"));
                }
                ptr.validate()?;
                position = position
                    .checked_add(u64::from(ptr.raw_len))
                    .filter(|end| *end <= source.logical_bytes)
                    .ok_or_else(|| Error::corruption("native clone manifest exceeds receipt"))?;
                count += 1;
                ptrs.push(*ptr);
            }
            last_key = Some(key.as_slice());
        }
        let Some(last) = last_key else {
            break;
        };
        after_buf[..last.len()].copy_from_slice(last);
        after_len = last.len();
    }
    if position != source.logical_bytes || count != stage.chunks {
        return Err(Error::corruption("native clone manifest is truncated"));
    }
    Ok(())
}

fn commit_shared_clone(
    tx: &mut dyn volume::kv::RawKv,
    source: &PreparedReceipt,
    stage: &Stage,
    canonical: ManifestId,
    has_header: bool,
) -> Result<PreparedReceipt> {
    if !has_header {
        let header_key = keys::shared_manifest(source.dataset_id, canonical);
        tx.put(&header_key, &SharedManifest::from_stage(stage).encode())?;
    }
    let mut next = identity::counter(tx)?;
    let operation = identity::choose(tx, source.dataset_id, &mut next)?;
    let cloned = Stage {
        kind: StageKind::Committed,
        merkle_digest: stage.merkle_digest,
        epoch: 1,
        logical: stage.logical,
        chunks: stage.chunks,
        hash: stage.hash,
        shared: Some(canonical),
    };
    tx.put(&keys::stage(source.dataset_id, operation), &cloned.encode())?;
    tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
    cloned.receipt(source.dataset_id, operation)
}

#[cfg(test)]
mod cache_tests;
#[cfg(test)]
mod compose_budget_tests;
