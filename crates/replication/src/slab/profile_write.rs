#![forbid(unsafe_code)]
//! Profile-isolated physical slab placement, writes, and verified reads.
//!
//! Prevents cross-profile slab packing and cross-profile CAS deduplication so every admitted
//! object version (and every physical ILM transition) lands exclusively on disks matching its
//! resolved [`contracts::ops::StorageProfile`] with its exact coding scheme and write quorum.
//!
//! All object writes route through [`with_profile_write_scope`] so `NativeBlob` writes each
//! object version physically ONCE directly into the profile-selected slab, returning normal
//! [`ExtentPtr`]s that `ObjectService::open_read` / `get_range`, snapshots, branches, overwrites,
//! deletes, and GC reference-count and reclaim through the single canonical storage path. The
//! packer of a scope opens its slabs bound to the profile; every holder keeps that binding.

use super::{
    codec::is_all_zero,
    format::SlabBinding,
    packer::{StagedChunk, StripePacker},
    store::SlabFabric,
    topology::PlacementPlan,
};
use contracts::{
    ops::StorageProfile,
    slab::{Codec, ContentId, ExtentPtr, MAX_CHUNK_BYTES, SlabId, SlabRef},
};
use model::{ChunkId, Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{
    cell::RefCell,
    sync::{Arc, atomic::Ordering},
};

struct ProfileWriteState {
    packer: StripePacker,
    written_placements: Vec<(SlabRef, Arc<PlacementPlan>)>,
    fail_after_verify: bool,
}

/// Scoped profile write session routing every `SlabPort` chunk write on the current thread
/// into isolated slab segment(s) governed strictly by `profile`.
#[derive(Clone)]
pub struct ProfileWriteScope {
    profile: StorageProfile,
    initial: (SlabRef, Arc<PlacementPlan>),
    verify_after_write: bool,
    state: Arc<Mutex<ProfileWriteState>>,
}

impl ProfileWriteScope {
    /// Target [`StorageProfile`] enforced by this scope.
    pub fn profile(&self) -> &StorageProfile {
        &self.profile
    }

    /// Pre-allocated initial [`SlabRef`] verified against live cluster inventory.
    pub fn initial_slab_id(&self) -> SlabRef {
        self.initial.0
    }

    /// Verified [`PlacementPlan`] for the initial slab segment.
    pub fn initial_plan(&self) -> Arc<PlacementPlan> {
        Arc::clone(&self.initial.1)
    }

    /// Every committed [`SlabRef`] paired with the actual verified [`PlacementPlan`] used to
    /// write it, in commit order across any slab rotations.
    pub fn written_placements(&self) -> Vec<(SlabRef, Arc<PlacementPlan>)> {
        self.state.lock().written_placements.clone()
    }

    /// Enable uncached readback verification of every committed stripe before returning
    /// (used by physical ILM transitions so destination corruption fails before publication).
    pub fn with_verify_after_write(mut self, verify: bool) -> Self {
        self.verify_after_write = verify;
        self
    }

    /// Deterministically inject an interruption right after uncached readback verification
    /// and before object namespace publication (used by ILM crash-safety tests).
    pub fn with_fail_after_verify(self, fail: bool) -> Self {
        self.state.lock().fail_after_verify = fail;
        self
    }

    fn take_fail_after_verify(&self) -> bool {
        let mut st = self.state.lock();
        std::mem::replace(&mut st.fail_after_verify, false)
    }
}

thread_local! {
    static ACTIVE_PROFILE_WRITE: RefCell<Option<ProfileWriteScope>> = const { RefCell::new(None) };
}

struct ResetProfileScope(Option<ProfileWriteScope>);

impl Drop for ResetProfileScope {
    fn drop(&mut self) {
        ACTIVE_PROFILE_WRITE.with(|slot| {
            *slot.borrow_mut() = self.0.take();
        });
    }
}

/// Execute `f` with `scope` active on the current thread so every synchronous `SlabPort`
/// write inside `f` routes exclusively into `scope`'s profile-isolated slab segment(s).
pub fn with_profile_write_scope<R>(scope: ProfileWriteScope, f: impl FnOnce() -> R) -> R {
    let prev = ACTIVE_PROFILE_WRITE.with(|slot| slot.borrow_mut().replace(scope));
    let _reset = ResetProfileScope(prev);
    f()
}

/// Return the currently active thread-local [`ProfileWriteScope`], if any.
pub fn active_profile_write_scope() -> Option<ProfileWriteScope> {
    ACTIVE_PROFILE_WRITE.with(|slot| slot.borrow().clone())
}

/// Receipt proving a payload was physically written, quorum-ACKed, and digest-sealed under one
/// explicit [`StorageProfile`] on its own dedicated slab segment.
#[derive(Clone, Debug)]
pub struct ProfileWriteReceipt {
    pub slab_id: SlabRef,
    pub extents: Vec<ExtentPtr>,
    pub plan: Arc<PlacementPlan>,
    pub verified_checksum: String,
    pub stored_bytes: u64,
}

impl SlabFabric {
    /// Pre-allocate a fresh [`SlabRef`] and fail-closed verify live placement for
    /// `storage_profile` before entering `ObjectService` streaming writes.
    pub fn prepare_profile_write_scope(
        &self,
        storage_profile: &StorageProfile,
    ) -> Result<ProfileWriteScope> {
        storage_profile.validate()?;
        let seq = self.next_local_seq.fetch_add(1, Ordering::Relaxed).max(1);
        let slab_id = self.slab_ref(SlabId(
            (u64::from(self.replica_prefix) << 32) | u64::from(seq),
        ));
        let binding = Arc::new(SlabBinding::Profile(storage_profile.clone()));
        let plan = self.ensure_plan_for_slab(slab_id, &binding)?;
        let next_seq = Arc::clone(&self.next_local_seq);
        let packer = StripePacker::with_initial_slab(slab_id, next_seq, binding);
        Ok(ProfileWriteScope {
            profile: storage_profile.clone(),
            initial: (slab_id, plan),
            verify_after_write: false,
            state: Arc::new(Mutex::new(ProfileWriteState {
                packer,
                written_placements: Vec::new(),
                fail_after_verify: false,
            })),
        })
    }

    /// Write `chunks` exclusively into `scope`'s own slabs through the one append and
    /// publication path. No chunk of a bound slab is shared with another write.
    pub(super) fn put_chunks_for_profile(
        &self,
        chunks: &[(&[u8], Sketch)],
        scope: &ProfileWriteScope,
    ) -> Result<Vec<ExtentPtr>> {
        let mut resolved: Vec<Option<ExtentPtr>> = Vec::with_capacity(chunks.len());
        let mut staged = Vec::new();
        for &(raw, _sketch) in chunks {
            if raw.is_empty() || raw.len() > MAX_CHUNK_BYTES as usize {
                return Err(Error::InvalidArgument(
                    "chunk length must be 1..=MAX_CHUNK_BYTES".into(),
                ));
            }
            if is_all_zero(raw) {
                self.record_zero_extent();
                resolved.push(Some(ExtentPtr::zero(raw.len() as u32)));
                continue;
            }
            staged.push(StagedChunk {
                content_id: ContentId::from_bytes(raw),
                codec: Codec::Raw,
                raw_len: raw.len() as u32,
                stored_len: raw.len() as u32,
                delta_base: None,
                stored_bytes: raw.to_vec(),
                unique_idx: resolved.len() as u32,
                refs: 1,
            });
            resolved.push(None);
        }

        let mut committed = Vec::new();
        if !staged.is_empty() {
            let epoch = self.cas.epoch();
            let mut slab_pins = self.cas.slab_write_pins();
            let stripes =
                self.pack_chunks(&mut scope.state.lock().packer, staged, &mut slab_pins)?;
            self.checkpoint_wal_if_needed()?;
            let limit = self.effective_max_slab_bytes();
            let ready = self.append_staged_stripes(stripes, epoch, limit, &mut slab_pins)?;
            let plans: Vec<_> = ready
                .iter()
                .map(|staged| Arc::clone(&staged.plan))
                .collect();
            self.publish_ready(ready, epoch, &mut resolved, &mut committed)?;
            let placements = &mut scope.state.lock().written_placements;
            for plan in plans {
                let slab = plan.location.slab_id;
                if !placements.iter().any(|(id, _)| *id == slab) {
                    placements.push((slab, plan));
                }
            }
        }
        if scope.verify_after_write
            && let Err(err) = self.verify_profile_write(&committed, scope)
        {
            let ptrs: Vec<ExtentPtr> = committed.iter().map(|&(ptr, _)| ptr).collect();
            let _ = contracts::slab::SlabPort::release_batch(self, &ptrs);
            return Err(err);
        }
        let missing = || Error::Corruption("profile write missing committed extent".into());
        resolved
            .into_iter()
            .map(|ptr| ptr.ok_or_else(missing))
            .collect()
    }

    fn verify_profile_write(
        &self,
        committed: &[(ExtentPtr, u64)],
        scope: &ProfileWriteScope,
    ) -> Result<()> {
        for (ptr, _) in committed {
            let placed = self.directory.locate_arc(ptr.slab_id);
            if placed.is_none_or(|loc| loc.shards.len() < scope.profile.required_distinct_nodes()) {
                return Err(Error::Corruption(
                    "profile write verification failed distinct-node check".into(),
                ));
            }
            let bytes = self.get_extent_bypass_cache(ptr)?;
            if bytes.len() != ptr.raw_len as usize
                || ContentId::from_bytes(&bytes) != ptr.content_id
            {
                return Err(Error::Corruption(
                    "profile write readback checksum verification failed".into(),
                ));
            }
        }
        if scope.take_fail_after_verify() {
            return Err(Error::OutcomeUnknown(
                "injected interruption after ILM transition verification".into(),
            ));
        }
        Ok(())
    }

    /// Physically write `payload` into a fresh dedicated slab segment selected strictly by
    /// `storage_profile`, bypassing shared foreground packing and cross-profile CAS dedup.
    pub fn write_bytes_for_profile(
        &self,
        payload: &[u8],
        storage_profile: &StorageProfile,
    ) -> Result<ProfileWriteReceipt> {
        let scope = self.prepare_profile_write_scope(storage_profile)?;
        let verified_checksum = model::hex::encode(&ChunkId::from_bytes(payload).0);
        let chunk_max = MAX_CHUNK_BYTES as usize;
        let mut extents = Vec::new();
        let mut stored_bytes = 0u64;
        if !payload.is_empty() {
            let chunks: Vec<(&[u8], Sketch)> = payload
                .chunks(chunk_max)
                .map(|s| (s, Sketch::ZERO))
                .collect();
            extents = self.put_chunks_for_profile(&chunks, &scope)?;
            for ext in &extents {
                stored_bytes = stored_bytes.saturating_add(u64::from(ext.stored_len));
            }
        }
        let written = scope.written_placements().into_iter().next();
        let (slab_id, plan) = written.unwrap_or_else(|| scope.initial.clone());
        Ok(ProfileWriteReceipt {
            slab_id,
            extents,
            plan,
            verified_checksum,
            stored_bytes,
        })
    }

    /// Read back every extent bypassing cache (forcing real shard reads & digest verification),
    /// and verify the reconstructed plaintext BLAKE3 digest against `expected_checksum`.
    pub fn read_verified_profile_bytes(
        &self,
        ptrs: &[ExtentPtr],
        expected_checksum: Option<&str>,
    ) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for ptr in ptrs {
            let chunk = self.get_extent_bypass_cache(ptr)?;
            out.extend_from_slice(&chunk);
        }
        if let Some(expected) = expected_checksum {
            let actual = model::hex::encode(&ChunkId::from_bytes(&out).0);
            if actual != expected {
                return Err(Error::Corruption(
                    format!("profile payload checksum mismatch: expected {expected}, got {actual}")
                        .into(),
                ));
            }
        }
        Ok(out)
    }

    /// The [`StorageProfile`] revision `slab_id` was opened for, if any.
    pub fn slab_storage_profile(&self, slab_id: SlabRef) -> Option<StorageProfile> {
        match &*self.directory.binding(slab_id)? {
            SlabBinding::General => None,
            SlabBinding::Profile(profile) => Some(profile.clone()),
        }
    }
}
