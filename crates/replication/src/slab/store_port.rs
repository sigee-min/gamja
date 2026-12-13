//! `contracts::slab::SlabPort` implementation for [`SlabFabric`].
#![forbid(unsafe_code)]

use super::{
    reader::ReadOpts,
    slicer::slice_aligned_frames,
    store::{SLAB_STREAM_WINDOW_BYTES, SLAB_STREAM_WINDOW_CHUNKS, SlabFabric},
};
use bytes::Bytes;
use contracts::slab::{
    Codec, CompactReport, ExtentPtr, MAX_CHUNK_BYTES, SlabId, SlabLoc, SlabPort,
};
use model::{
    Error, Result,
    cdc::{GearTable, Sketch, chunk_with_super_features},
};
use std::io::Read;

impl SlabPort for SlabFabric {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        if raw.is_empty() || raw.len() > MAX_CHUNK_BYTES as usize {
            return Err(Error::InvalidArgument(
                "chunk length must be 1..=MAX_CHUNK_BYTES".into(),
            ));
        }
        let sketch = GearTable::DEFAULT.sketch(raw);
        let mut ptrs = self.put_chunks_batch(&[(raw, sketch)])?;
        ptrs.pop()
            .ok_or_else(|| Error::backend_message("put returned empty result"))
    }

    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.put_chunks_batch(chunks)
    }

    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let params = self.config.read().fastcdc_params;
        let mut all_ptrs = Vec::new();
        // `C-7`: Reuse one 1 MiB contiguous buffer + `(offset, len, Sketch)` descriptors across windows.
        let mut buf: Vec<u8> = Vec::with_capacity(SLAB_STREAM_WINDOW_BYTES);
        let mut spans: Vec<(usize, usize, Sketch)> = Vec::with_capacity(SLAB_STREAM_WINDOW_CHUNKS);

        let flush_res: Result<()> = (|| {
            chunk_with_super_features(input, params, |slice, sketch| {
                if !spans.is_empty()
                    && (spans.len() >= SLAB_STREAM_WINDOW_CHUNKS
                        || buf.len().saturating_add(slice.len()) > SLAB_STREAM_WINDOW_BYTES)
                {
                    let refs: Vec<(&[u8], Sketch)> = spans
                        .iter()
                        .map(|&(off, len, sk)| (&buf[off..off + len], sk))
                        .collect();
                    all_ptrs.extend(self.put_chunks_batch(&refs)?);
                    spans.clear();
                    buf.clear();
                }
                let off = buf.len();
                buf.extend_from_slice(slice);
                spans.push((off, slice.len(), sketch));
                Ok(())
            })?;
            if !spans.is_empty() {
                let refs: Vec<(&[u8], Sketch)> = spans
                    .iter()
                    .map(|&(off, len, sk)| (&buf[off..off + len], sk))
                    .collect();
                all_ptrs.extend(self.put_chunks_batch(&refs)?);
            }
            Ok(())
        })();

        if let Err(err) = flush_res {
            if !all_ptrs.is_empty() {
                let _ = self.release_batch(&all_ptrs);
            }
            return Err(err);
        }
        if all_ptrs.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        Ok(all_ptrs)
    }

    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        if raw.is_empty() {
            return Ok(vec![ExtentPtr::ZERO_EXTENT]);
        }
        let mut frames: Vec<(&[u8], Sketch)> = Vec::new();
        slice_aligned_frames(raw, frame_bytes, |frame, sketch| {
            frames.push((frame, sketch));
            Ok(())
        })?;
        self.put_chunks_batch(&frames)
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let mut pinned = self.pin_batch(std::slice::from_ref(ptr))?;
        pinned
            .pop()
            .ok_or_else(|| Error::backend_message("pin returned empty result"))
    }

    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        if ptrs.is_empty() {
            return Ok(Vec::new());
        }
        let multi_target = self.config.read().targets.len() > 1;
        for ptr in ptrs {
            ptr.validate()?;
            if ptr.codec != Codec::Zero
                && multi_target
                && self.directory.locate(ptr.slab_id).is_none()
            {
                self.reader.discover_slab_directory(ptr.slab_id)?;
            }
        }
        if let Some(wal) = &self.wal {
            self.checkpoint_wal_if_needed()?;
            let out = wal.apply_pins(&self.cas, ptrs, multi_target)?;
            self.checkpoint_wal_if_needed()?;
            return Ok(out);
        }
        let mut out = Vec::with_capacity(ptrs.len());
        let mut rollback: Vec<ExtentPtr> = Vec::new();
        let res: Result<()> = (|| {
            for ptr in ptrs {
                if ptr.codec == Codec::Zero {
                    out.push(*ptr);
                    continue;
                }
                let pinned = match self.cas.pin(ptr.content_id) {
                    Some(existing) => existing,
                    None => {
                        if !multi_target {
                            return Err(Error::NotFound);
                        }
                        self.cas.insert_live(*ptr, None, 1)?
                    }
                };
                rollback.push(pinned);
                if pinned.raw_len != ptr.raw_len {
                    return Err(Error::Corruption(
                        "CAS pinned extent raw_len disagrees with request".into(),
                    ));
                }
                out.push(pinned);
            }
            Ok(())
        })();
        if let Err(err) = res {
            if !rollback.is_empty() {
                let _release_guard = self.cas.begin_release(&rollback);
                let _ = self.cas.release_batch(&rollback);
            }
            return Err(err);
        }
        Ok(out)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.reader.get(
            ptr,
            ReadOpts {
                bypass_cache: false,
            },
        )
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.reader.get_batch(
            ptrs,
            ReadOpts {
                bypass_cache: false,
            },
        )
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.release_batch(std::slice::from_ref(ptr))
    }

    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        if ptrs.is_empty() {
            return Ok(());
        }
        if let Some(wal) = &self.wal {
            self.checkpoint_wal_if_needed()?;
            let _release_guard = self.cas.begin_release(ptrs);
            wal.apply_releases(&self.cas, ptrs)?;
            drop(_release_guard);
            self.checkpoint_wal_if_needed()?;
            return Ok(());
        }
        let _release_guard = self.cas.begin_release(ptrs);
        self.cas.release_batch(ptrs)
    }

    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        if items.is_empty() {
            return Ok(());
        }
        for (_, ptr) in items {
            ptr.validate()?;
        }
        if let Some(wal) = &self.wal {
            // Reclaim bounded RingWal space before and after idempotent release so a long
            // release-only migration drain (or retry after a full ring) always progresses
            // while preserving the canonical `wal.state -> cas.release_tokens` lock order.
            self.checkpoint_wal_if_needed()?;
            let _release_guard = self.cas.begin_release_idempotent(items);
            wal.apply_idempotent_releases(&self.cas, items)?;
            drop(_release_guard);
            self.checkpoint_wal_if_needed()?;
            return Ok(());
        }
        let _release_guard = self.cas.begin_release_idempotent(items);
        let mut applied = self.cas.release_tokens.lock();
        let mut batch_seen = std::collections::HashSet::with_capacity(items.len());
        let mut to_apply: Vec<([u8; 32], ExtentPtr)> = Vec::with_capacity(items.len());
        for &(token, ptr) in items {
            if !applied.contains(&token) && batch_seen.insert(token) {
                to_apply.push((token, ptr));
            }
        }
        if to_apply.is_empty() {
            return Ok(());
        }
        let ptrs: Vec<ExtentPtr> = to_apply.iter().map(|(_, p)| *p).collect();
        self.cas.release_batch(&ptrs)?;
        for (token, _) in to_apply {
            applied.insert(token);
        }
        Ok(())
    }

    fn release_owned_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        // A promoted replica may hold independent pins on identical content.
        // Only the original allocator owns this logical decrement.
        let local: Vec<_> = items
            .iter()
            .copied()
            .filter(|(_, ptr)| ptr.slab_id.0 >> 32 == u64::from(self.replica_prefix()))
            .collect();
        self.release_idempotent_batch(&local)
    }

    fn compact(&self) -> Result<CompactReport> {
        self.compact_slabs_inner()
    }

    fn locate(&self, slab_id: SlabId) -> Option<SlabLoc> {
        self.directory.locate(slab_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_only_idempotent_drain_checkpoints_bounded_ring_and_stays_replay_safe() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("bounded-ring-idempotent-drain.img");
        let payload = vec![0x5Au8; 8192];
        // ~126 4KiB pages in the embedded RingWal; 180 release-only batches exceed ring capacity
        // without any other slab writes or separate checkpoint thread.
        let rounds = 180u64;

        let ptr = {
            let fabric = SlabFabric::open_embedded_image(&img, 32 << 20, None).unwrap();
            let ptr = fabric.put(&payload).unwrap();
            for _ in 0..rounds {
                fabric.pin(&ptr).unwrap();
            }
            fabric.seal_active_slab().unwrap();
            let ckpt_before = fabric.meta_wal_checkpoint_seq();

            for i in 0..rounds {
                let tok = *blake3::hash(&i.to_be_bytes()).as_bytes();
                fabric.release_idempotent_batch(&[(tok, ptr)]).unwrap();
                // Immediate duplicate replay must be a no-op.
                fabric.release_idempotent_batch(&[(tok, ptr)]).unwrap();
            }

            assert!(
                fabric.meta_wal_checkpoint_seq() > ckpt_before,
                "release-only idempotent drain must advance RingWal checkpoint_seq"
            );
            assert!(
                fabric.meta_wal_used_bytes().saturating_mul(2) <= fabric.meta_wal_capacity_bytes(),
                "bounded RingWal must remain at or below 50% watermark after drain"
            );
            assert_eq!(fabric.get(&ptr).unwrap().as_ref(), payload.as_slice());
            let rc = fabric
                .cas
                .snapshot_for_checkpoint()
                .1
                .into_iter()
                .find(|(p, _)| p.content_id == ptr.content_id)
                .map(|(_, rc)| rc);
            assert_eq!(rc, Some(1));
            ptr
        };

        // Reopen from disk and replay every already-applied token: shared extent must remain
        // intact with exact refcount == 1 (neither leaked nor double-released).
        let reopened = SlabFabric::open_embedded_image(&img, 32 << 20, None).unwrap();
        for i in 0..rounds {
            let tok = *blake3::hash(&i.to_be_bytes()).as_bytes();
            reopened.release_idempotent_batch(&[(tok, ptr)]).unwrap();
        }
        assert_eq!(reopened.get(&ptr).unwrap().as_ref(), payload.as_slice());
        let rc_after_replay = reopened
            .cas
            .snapshot_for_checkpoint()
            .1
            .into_iter()
            .find(|(p, _)| p.content_id == ptr.content_id)
            .map(|(_, rc)| rc);
        assert_eq!(rc_after_replay, Some(1));

        // Releasing the final live reference under a new token drops refcount cleanly to 0.
        let final_tok = *blake3::hash(b"final-release-token").as_bytes();
        reopened
            .release_idempotent_batch(&[(final_tok, ptr)])
            .unwrap();
        let rc_final = reopened
            .cas
            .snapshot_for_checkpoint()
            .1
            .into_iter()
            .find(|(p, _)| p.content_id == ptr.content_id)
            .map(|(_, rc)| rc);
        assert_eq!(rc_final, None);
    }
}
