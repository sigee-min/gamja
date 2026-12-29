//! Lock-free Stage A/B/C batch deduplication & parallel pre-encoding + `< 200 ns` Stage D1
//! stripe packing and lock-free Stage D2 write/WAL commit for [`SlabFabric`].
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    cas_pins::SlabWritePinGuard,
    codec::{DeltaIndex, EncodedChunk, encode_chunk, is_all_zero},
    format::SLAB_STRIPE_ALIGN_BYTES,
    packer::{PackedStripe, StagedChunk},
    store::{SLAB_STREAM_WINDOW_BYTES, SLAB_STREAM_WINDOW_CHUNKS, SlabFabric},
};
use bytes::Bytes;
use contracts::slab::{Codec, ContentId, ExtentPtr, MAX_CHUNK_BYTES, SlabPort};
use model::{Error, Result, cdc::Sketch, exec::global_fanout_pool};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

mod acquisition;

struct UniqueBatchChunk<'a> {
    raw: &'a [u8],
    sketch: Sketch,
    cid: ContentId,
    ref_delta: u32,
}

enum OrderSlot {
    Zero(ExtentPtr),
    Unique(usize),
}

struct PreEncodedChunk {
    unique_idx: usize,
    encoded: EncodedChunk,
}

struct MissArenaJob {
    arena: Bytes,
    offset: usize,
    len: usize,
    unique_idx: usize,
    sketch: Sketch,
}

struct StagedBatch {
    stripes: Vec<PackedStripe>,
    base_candidates: Vec<usize>,
    delta_bases: HashSet<ContentId>,
}

impl SlabFabric {
    pub(super) fn put_chunks_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        if chunks.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(scope) = super::profile_write::active_profile_write_scope() {
            return self.put_chunks_for_profile(chunks, &scope);
        }

        // Stage A/B (`C-1`): Single fused pass: bounds -> `is_all_zero` (0 BLAKE3) ->
        // `ContentId::from_bytes` -> intra-batch dedup -> `cas.pin_n`.
        let mut unique_items: Vec<UniqueBatchChunk<'_>> = Vec::with_capacity(chunks.len());
        let mut seen: HashMap<ContentId, usize> = HashMap::with_capacity(chunks.len());
        let mut order: Vec<OrderSlot> = Vec::with_capacity(chunks.len());
        let mut resolved: Vec<Option<ExtentPtr>> = Vec::with_capacity(chunks.len());
        let mut hit_indices: Vec<usize> = Vec::new();
        let mut miss_indices: Vec<usize> = Vec::new();

        for &(raw, sketch) in chunks {
            if raw.is_empty() || raw.len() > MAX_CHUNK_BYTES as usize {
                return Err(Error::InvalidArgument(
                    "chunk length must be 1..=MAX_CHUNK_BYTES".into(),
                ));
            }
            if is_all_zero(raw) {
                self.record_zero_extent();
                order.push(OrderSlot::Zero(ExtentPtr::zero(raw.len() as u32)));
                continue;
            }
            let cid = ContentId::from_bytes(raw);
            if let Some(&u_idx) = seen.get(&cid) {
                unique_items[u_idx].ref_delta = unique_items[u_idx].ref_delta.saturating_add(1);
                order.push(OrderSlot::Unique(u_idx));
                continue;
            }
            let u_idx = unique_items.len();
            seen.insert(cid, u_idx);
            resolved.push(None);
            if let Some(hit) = self.cas.lookup_live_ptr(cid) {
                self.writable(hit.slab_id)?;
                hit_indices.push(u_idx);
            } else {
                self.settled(cid)?;
                miss_indices.push(u_idx);
            }
            unique_items.push(UniqueBatchChunk {
                raw,
                sketch,
                cid,
                ref_delta: 1,
            });
            order.push(OrderSlot::Unique(u_idx));
        }

        let mut committed_hit_rollback: Vec<ExtentPtr> = Vec::new();
        if !hit_indices.is_empty() {
            let reqs: Vec<(usize, ContentId, u64)> = hit_indices
                .iter()
                .map(|&u_idx| {
                    (
                        u_idx,
                        unique_items[u_idx].cid,
                        u64::from(unique_items[u_idx].ref_delta),
                    )
                })
                .collect();
            let (pinned, vanished) = if let Some(wal) = &self.wal {
                self.checkpoint_wal_if_needed()?;
                let res = wal.apply_pin_hits(&self.cas, &reqs)?;
                self.checkpoint_wal_if_needed()?;
                res
            } else {
                let mut pinned = Vec::with_capacity(reqs.len());
                let mut vanished = Vec::new();
                for (u_idx, cid, count) in reqs {
                    if let Some(ptr) = self.cas.pin_n(cid, count) {
                        pinned.push((u_idx, ptr, count));
                    } else {
                        vanished.push(u_idx);
                    }
                }
                (pinned, vanished)
            };
            for (u_idx, ptr, count) in pinned {
                resolved[u_idx] = Some(ptr);
                for _ in 0..count {
                    committed_hit_rollback.push(ptr);
                }
            }
            for &u_idx in &vanished {
                if let Err(err) = self.settled(unique_items[u_idx].cid) {
                    let _ = self.release_batch(&committed_hit_rollback);
                    return Err(err);
                }
            }
            miss_indices.extend(vanished);
        }

        if miss_indices.is_empty() {
            return collect_order_results(order, &resolved);
        }

        let max_slab_bytes = self.effective_max_slab_bytes();
        let epoch_at_probe = self.cas.epoch();
        // Target-slab write pins are taken under `packer` as each stripe is packed and held
        // through `MetaWal` publication, so compaction can never drain or retire them in between.
        let mut slab_pins = self.cas.slab_write_pins();
        let staged = match self.stage_batch_misses(
            &unique_items,
            &miss_indices,
            max_slab_bytes,
            (&mut resolved, &mut slab_pins),
            true,
        ) {
            Ok(staged) => staged,
            Err(err) => {
                drop(slab_pins);
                if !committed_hit_rollback.is_empty() {
                    let _ = self.release_batch(&committed_hit_rollback);
                }
                return Err(err);
            }
        };

        // Atomically re-validate and pin every staged delta base in memory before appending
        // any shards to peers. The pin blocks concurrent releases/compaction without mutating
        // durable WAL refcounts until `MetaWal` publication completes; if a base was already
        // lost between encoding windows, drop the stale stripes and re-stage standalone chunks.
        // A base in a closed slab is as lost as a released one.
        let open = staged.delta_bases.iter().all(|&base| {
            let held = self.cas.entry_ptr(base);
            held.is_some_and(|held| self.writable(held.slab_id).is_ok())
        });
        let pinned = open.then(|| self.cas.try_pin_live_bases(&staged.delta_bases));
        let (staged, base_pin_guard) = match pinned.flatten() {
            Some(guard) => (staged, Some(guard)),
            None => {
                drop(staged);
                for &idx in &miss_indices {
                    resolved[idx] = None;
                }
                match self.stage_batch_misses(
                    &unique_items,
                    &miss_indices,
                    max_slab_bytes,
                    (&mut resolved, &mut slab_pins),
                    false,
                ) {
                    Ok(restaged) => (restaged, None),
                    Err(err) => {
                        drop(slab_pins);
                        if !committed_hit_rollback.is_empty() {
                            let _ = self.release_batch(&committed_hit_rollback);
                        }
                        return Err(err);
                    }
                }
            }
        };

        // Stage D2: Parallel EC + per-peer `append_batch` + single `MetaWal` commit.
        let mut committed_ptrs: Vec<(ExtentPtr, u64)> = Vec::new();
        let commit_res = self.commit_packed_stripes_batch(
            staged.stripes,
            &[],
            epoch_at_probe,
            max_slab_bytes,
            (&mut resolved, &mut committed_ptrs),
            &mut slab_pins,
        );
        // Release in-memory base pins BEFORE error-path rollback releases so a same-batch
        // CAS hit rollback can never wait on its own staged delta base pin.
        drop(base_pin_guard);
        drop(slab_pins);
        if let Err(err) = commit_res {
            if !committed_hit_rollback.is_empty() {
                let _ = contracts::slab::SlabPort::release_batch(self, &committed_hit_rollback);
            }
            self.rollback_pinned(&committed_ptrs);
            return Err(err);
        }

        for unique_idx in staged.base_candidates {
            if let Some(base_ptr) = resolved[unique_idx].and_then(|ptr| ptr.as_base()) {
                let item = &unique_items[unique_idx];
                self.delta_index.insert_base(
                    item.sketch,
                    base_ptr,
                    Bytes::copy_from_slice(item.raw),
                );
            }
        }

        collect_order_results(order, &resolved)
    }

    fn stage_batch_misses(
        &self,
        unique_items: &[UniqueBatchChunk<'_>],
        mut misses: &[usize],
        max_slab_bytes: Option<u64>,
        (resolved, slab_pins): (&mut [Option<ExtentPtr>], &mut SlabWritePinGuard<'_>),
        allow_delta: bool,
    ) -> Result<StagedBatch> {
        let mut staged = StagedBatch {
            stripes: Vec::new(),
            base_candidates: Vec::new(),
            delta_bases: HashSet::new(),
        };
        let mut total_payload = 0u64;
        // Carry at most one short stripe across encoding windows. This keeps
        // compressible chunks densely packed without exposing pending data
        // to another writer through the shared packer.
        let mut pending = Vec::new();
        let mut pending_bytes = 0;
        while !misses.is_empty() {
            let (count, raw_bytes) = miss_window_size(unique_items, misses);
            let (window, rest) = misses.split_at(count);
            misses = rest;
            let encoded = self.pre_encode_window(unique_items, window, raw_bytes, allow_delta)?;
            let mut ready = 0;
            for item in encoded {
                if let EncodedChunk::Payload { stored_bytes, .. } = &item.encoded {
                    total_payload = total_payload.saturating_add(stored_bytes.len() as u64);
                    pending_bytes += stored_bytes.len();
                }
                pending.push(item);
                if pending_bytes >= SLAB_STRIPE_ALIGN_BYTES {
                    ready = pending.len();
                    pending_bytes = 0;
                }
            }
            self.enforce_slab_capacity(max_slab_bytes, total_payload)?;
            if ready != 0 {
                let window = pending.drain(..ready);
                self.pack_misses(unique_items, window, (resolved, slab_pins), &mut staged)?;
            }
        }
        if !pending.is_empty() {
            self.pack_misses(unique_items, pending, (resolved, slab_pins), &mut staged)?;
        }
        Ok(staged)
    }

    fn pack_misses(
        &self,
        unique_items: &[UniqueBatchChunk<'_>],
        encoded: impl IntoIterator<Item = PreEncodedChunk>,
        (resolved, slab_pins): (&mut [Option<ExtentPtr>], &mut SlabWritePinGuard<'_>),
        staged: &mut StagedBatch,
    ) -> Result<()> {
        let mut packer = self.packer.lock();
        self.ensure_open_packer_slab(&mut packer);
        let result = (|| -> Result<()> {
            for item in encoded {
                let unique = &unique_items[item.unique_idx];
                match item.encoded {
                    EncodedChunk::Zero { raw_len } => {
                        resolved[item.unique_idx] = Some(ExtentPtr::zero(raw_len));
                    }
                    EncodedChunk::Payload {
                        codec,
                        stored_bytes,
                        raw_len,
                        delta_base,
                    } => {
                        if let Some(base) = delta_base {
                            staged.delta_bases.insert(base.content_id);
                        }
                        if codec == Codec::Zstd
                            && delta_base.is_none()
                            && raw_len >= 4096
                            && unique.sketch != Sketch::ZERO
                        {
                            staged.base_candidates.push(item.unique_idx);
                        }
                        let chunk = StagedChunk {
                            content_id: unique.cid,
                            codec,
                            raw_len,
                            stored_len: stored_bytes.len() as u32,
                            delta_base,
                            stored_bytes,
                            unique_idx: item.unique_idx as u32,
                            refs: unique.ref_delta,
                        };
                        let plan = self.ensure_plan_for_slab(packer.active_slab_id())?;
                        if let Some(packed) = packer.push_chunk(chunk, plan.profile)? {
                            slab_pins.pin(packed.header.slab_id)?;
                            staged.stripes.push(packed);
                        }
                    }
                }
            }
            // A rotation can leave a tail even after staging a full-stripe prefix.
            // Flush it privately before releasing the shared packer.
            if let Some(packed) = self.take_packer_flush(&mut packer, slab_pins)? {
                staged.stripes.push(packed);
            }
            Ok(())
        })();
        if result.is_err() {
            packer.discard_pending();
        }
        result
    }

    fn pre_encode_window(
        &self,
        unique_items: &[UniqueBatchChunk<'_>],
        miss_indices: &[usize],
        raw_bytes: usize,
        allow_delta: bool,
    ) -> Result<Vec<PreEncodedChunk>> {
        if let [unique_idx] = *miss_indices {
            let item = &unique_items[unique_idx];
            return Ok(vec![encode_for_batch(
                item.raw,
                unique_idx,
                item.sketch,
                &self.delta_index,
                &self.cas,
                allow_delta,
            )?]);
        }

        let mut buf = Vec::with_capacity(raw_bytes);
        for &unique_idx in miss_indices {
            buf.extend_from_slice(unique_items[unique_idx].raw);
        }
        let arena = Bytes::from(buf);
        let mut offset = 0;
        let jobs = miss_indices
            .iter()
            .map(|&unique_idx| {
                let item = &unique_items[unique_idx];
                let job = MissArenaJob {
                    arena: arena.clone(),
                    offset,
                    len: item.raw.len(),
                    unique_idx,
                    sketch: item.sketch,
                };
                offset += job.len;
                job
            })
            .collect();
        drop(arena);

        let delta_index = Arc::clone(&self.delta_index);
        let cas = Arc::clone(&self.cas);
        let results = global_fanout_pool().map(jobs, move |job: MissArenaJob| {
            let raw = &job.arena[job.offset..job.offset + job.len];
            encode_for_batch(
                raw,
                job.unique_idx,
                job.sketch,
                &delta_index,
                &cas,
                allow_delta,
            )
        })?;
        results.into_iter().collect()
    }

    fn rollback_pinned(&self, ptrs: &[(ExtentPtr, u64)]) {
        if ptrs.is_empty() {
            return;
        }
        let mut flat = Vec::new();
        for &(ptr, refs) in ptrs {
            for _ in 0..refs {
                flat.push(ptr);
            }
        }
        if !flat.is_empty() {
            let _ = self.release_batch(&flat);
        }
    }
}

// Reuse the stream ingestion window limits for direct batch pre-encoding.
fn miss_window_size(unique_items: &[UniqueBatchChunk<'_>], misses: &[usize]) -> (usize, usize) {
    let mut count = 0;
    let mut raw_bytes = 0;
    const { assert!(MAX_CHUNK_BYTES as usize <= SLAB_STREAM_WINDOW_BYTES) };
    for &idx in misses.iter().take(SLAB_STREAM_WINDOW_CHUNKS) {
        let len = unique_items[idx].raw.len();
        if raw_bytes + len > SLAB_STREAM_WINDOW_BYTES {
            break;
        }
        count += 1;
        raw_bytes += len;
    }
    (count, raw_bytes)
}

fn collect_order_results(
    order: Vec<OrderSlot>,
    resolved: &[Option<ExtentPtr>],
) -> Result<Vec<ExtentPtr>> {
    let mut out = Vec::with_capacity(order.len());
    for slot in order {
        let ptr = match slot {
            OrderSlot::Zero(p) => p,
            OrderSlot::Unique(idx) => resolved[idx].ok_or_else(|| {
                Error::backend_message("missing ExtentPtr after SlabFabric stripe flush")
            })?,
        };
        out.push(ptr);
    }
    Ok(out)
}

fn encode_for_batch(
    raw: &[u8],
    unique_idx: usize,
    sketch: Sketch,
    delta_index: &DeltaIndex,
    cas: &CasIndex,
    allow_delta: bool,
) -> Result<PreEncodedChunk> {
    let encoded = encode_chunk(raw, sketch, delta_index, |base_ptr| {
        allow_delta && cas.is_live_base(base_ptr.content_id)
    })?;
    Ok(PreEncodedChunk {
        unique_idx,
        encoded,
    })
}
