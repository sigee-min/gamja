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
//! deletes, and GC reference-count and reclaim through the single canonical storage path.

use super::{
    codec::is_all_zero,
    packer::{StagedChunk, StripePacker},
    store::SlabFabric,
    topology::{PlacementPlan, plan_placement_for_storage_profile},
    writer::{StripeRecord, write_packed_stripe_inner},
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
    slab_id: SlabRef,
    plan: Arc<PlacementPlan>,
    packer: StripePacker,
    written_placements: Vec<(SlabRef, Arc<PlacementPlan>)>,
    fail_after_verify: bool,
}

/// Scoped profile write session routing every `SlabPort` chunk write on the current thread
/// into isolated slab segment(s) governed strictly by `profile`.
#[derive(Clone)]
pub struct ProfileWriteScope {
    profile: StorageProfile,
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
        self.state.lock().slab_id
    }

    /// Verified [`PlacementPlan`] for the initial slab segment.
    pub fn initial_plan(&self) -> Arc<PlacementPlan> {
        Arc::clone(&self.state.lock().plan)
    }

    /// Every [`SlabRef`] that actually received a committed stripe during this scope.
    pub fn written_slab_ids(&self) -> Vec<SlabRef> {
        self.state
            .lock()
            .written_placements
            .iter()
            .map(|(sid, _)| *sid)
            .collect()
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
    /// Re-verify live cluster eligibility, distinct hosts, and capacity for `storage_profile`
    /// through the single canonical placement path (`plan_placement_for_storage_profile`).
    pub fn plan_for_storage_profile(
        &self,
        slab_id: SlabRef,
        storage_profile: &StorageProfile,
    ) -> Result<Arc<PlacementPlan>> {
        let admission = self.admitted_placement()?;
        let cfg = self.config.read();
        let (targets, map) = super::store::placement_view(
            &admission.excluded,
            &cfg.targets,
            cfg.cluster_map.as_ref(),
        )?;
        let plan = plan_placement_for_storage_profile(
            slab_id,
            &targets,
            map.as_deref(),
            cfg.primary_hint,
            cfg.fault_tolerance,
            storage_profile,
        )?;
        Ok(Arc::new(plan))
    }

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
        let plan = self.plan_for_storage_profile(slab_id, storage_profile)?;
        let packer = StripePacker::with_initial_slab(slab_id, Arc::clone(&self.next_local_seq));
        Ok(ProfileWriteScope {
            profile: storage_profile.clone(),
            verify_after_write: false,
            state: Arc::new(Mutex::new(ProfileWriteState {
                slab_id,
                plan,
                packer,
                written_placements: Vec::new(),
                fail_after_verify: false,
            })),
        })
    }

    /// Write `chunks` exclusively into `scope`'s isolated slab segment(s), bypassing shared
    /// foreground packing and cross-profile CAS deduplication.
    ///
    /// Commits `OP_BIND_SLAB_PROFILE`, `OP_STRIPE`, and `OP_COMMIT_LIVE` atomically to `MetaWal`
    /// and registers every extent in the profile-isolated slab table so `SlabPort::pin`,
    /// `SlabPort::release`, snapshots, branches, GC, and compaction honor exact profile isolation
    /// across restarts.
    pub(super) fn put_chunks_for_profile(
        &self,
        chunks: &[(&[u8], Sketch)],
        scope: &ProfileWriteScope,
    ) -> Result<Vec<ExtentPtr>> {
        if chunks.is_empty() {
            return Ok(Vec::new());
        }
        let profile = &scope.profile;
        let epoch = self.cas.epoch().max(1);

        let mut order: Vec<Option<ExtentPtr>> = Vec::with_capacity(chunks.len());
        let mut records: Vec<Arc<StripeRecord>> = Vec::new();
        let mut stripe_plans: Vec<Arc<PlacementPlan>> = Vec::new();
        let mut all_extents: Vec<ExtentPtr> = Vec::new();

        {
            let mut st = scope.state.lock();
            for (idx, &(raw, _sketch)) in chunks.iter().enumerate() {
                if raw.is_empty() || raw.len() > MAX_CHUNK_BYTES as usize {
                    st.packer.discard_pending();
                    return Err(Error::InvalidArgument(
                        "chunk length must be 1..=MAX_CHUNK_BYTES".into(),
                    ));
                }
                if is_all_zero(raw) {
                    self.record_zero_extent();
                    order.push(Some(ExtentPtr::zero(raw.len() as u32)));
                    continue;
                }
                order.push(None);
                let active_id = st.packer.active_slab_id();
                if active_id != st.slab_id {
                    st.plan = self.plan_for_storage_profile(active_id, profile)?;
                    st.slab_id = active_id;
                }
                let plan = Arc::clone(&st.plan);
                let staged = StagedChunk {
                    content_id: ContentId::from_bytes(raw),
                    codec: Codec::Raw,
                    raw_len: raw.len() as u32,
                    stored_len: raw.len() as u32,
                    delta_base: None,
                    stored_bytes: raw.to_vec(),
                    unique_idx: idx as u32,
                    refs: 1,
                };
                if let Some(packed) = st.packer.push_chunk(staged, plan.profile)? {
                    let stripe_plan = if packed.header.slab_id == st.slab_id {
                        Arc::clone(&st.plan)
                    } else {
                        self.plan_for_storage_profile(packed.header.slab_id, profile)?
                    };
                    let (record, stripe_extents, _) =
                        write_packed_stripe_inner(packed, &stripe_plan, epoch, &self.transport)
                            .map_err(|f| f.error)?;
                    all_extents.extend(stripe_extents);
                    records.push(record);
                    stripe_plans.push(stripe_plan);
                }
            }
            if st.packer.has_pending() {
                let active_id = st.packer.active_slab_id();
                if active_id != st.slab_id {
                    st.plan = self.plan_for_storage_profile(active_id, profile)?;
                    st.slab_id = active_id;
                }
                let plan = Arc::clone(&st.plan);
                if let Some(packed) = st.packer.flush_with_profile(plan.profile)? {
                    let (record, stripe_extents, _) =
                        write_packed_stripe_inner(packed, &plan, epoch, &self.transport)
                            .map_err(|f| f.error)?;
                    all_extents.extend(stripe_extents);
                    records.push(record);
                    stripe_plans.push(plan);
                }
            }
        }

        if !records.is_empty() {
            // Group by slab_id (normally exactly one slab per call) so MetaWal emits
            // OP_BIND_SLAB_PROFILE before the first OP_STRIPE + OP_COMMIT_LIVE of each slab.
            let committed_entries: Vec<(ExtentPtr, u64)> =
                all_extents.iter().copied().map(|p| (p, 1u64)).collect();
            let first_slab = records[0].header.slab_id;
            let publish = || -> Result<()> {
                let dir = &self.directory;
                let cas = &self.cas;
                for rec in &records {
                    dir.insert_arc(Arc::clone(rec));
                    cas.register_slab_bytes(
                        rec.header.slab_id,
                        u64::from(rec.header.payload_bytes),
                    );
                }
                for &(ptr, refs) in &committed_entries {
                    cas.insert_profile_live(ptr, refs)?;
                }
                let mut profiles = self.slab_profiles.lock();
                let mut plans = self.slab_plans.lock();
                let mut st = scope.state.lock();
                for (rec, plan) in records.iter().zip(stripe_plans.iter()) {
                    let sid = rec.header.slab_id;
                    profiles.insert(sid, profile.clone());
                    plans.insert(sid, Arc::clone(plan));
                    if !st.written_placements.iter().any(|(id, _)| *id == sid) {
                        st.written_placements.push((sid, Arc::clone(plan)));
                    }
                }
                Ok(())
            };
            let _published = self
                .publication(records.iter().map(|record| &*record.location))
                .inspect_err(|_| {
                    self.record_abandoned_records(records.iter().map(Arc::as_ref));
                })?;
            if let Some(wal) = &self.wal {
                // Single-slab fast path (common case); split frames only on 64 MiB rotation.
                let mut idx = 0usize;
                while idx < records.len() {
                    let sid = records[idx].header.slab_id;
                    let end = records[idx..]
                        .iter()
                        .position(|r| r.header.slab_id != sid)
                        .map_or(records.len(), |off| idx + off);
                    let rec_slice = records[idx..end].to_vec();
                    let ext_slice: Vec<(ExtentPtr, u64)> = committed_entries
                        .iter()
                        .copied()
                        .filter(|(p, _)| p.slab_id == sid)
                        .collect();
                    let plan_slice = stripe_plans[idx].clone();
                    let dir = Arc::clone(&self.directory);
                    let cas = Arc::clone(&self.cas);
                    wal.apply_committed_stripes_for_profile(
                        Some((sid, profile)),
                        || Ok((rec_slice.clone(), rec_slice, ext_slice.clone(), Vec::new())),
                        |recs| {
                            for rec in &recs {
                                dir.insert_arc(Arc::clone(rec));
                                cas.register_slab_bytes(
                                    rec.header.slab_id,
                                    u64::from(rec.header.payload_bytes),
                                );
                            }
                            for &(ptr, refs) in &ext_slice {
                                cas.insert_profile_live(ptr, refs)?;
                            }
                            self.slab_profiles.lock().insert(sid, profile.clone());
                            self.slab_plans.lock().insert(sid, Arc::clone(&plan_slice));
                            let mut st = scope.state.lock();
                            if !st.written_placements.iter().any(|(id, _)| *id == sid) {
                                st.written_placements.push((sid, plan_slice));
                            }
                            Ok(())
                        },
                    )?;
                    idx = end;
                }
                let _ = first_slab;
            } else {
                publish()?;
            }
        }

        // Map non-zero slots back to their exact committed ExtentPtrs in caller order.
        let mut ext_iter = all_extents.iter().copied();
        let mut out = Vec::with_capacity(order.len());
        for slot in order {
            match slot {
                Some(zero) => out.push(zero),
                None => {
                    let ptr = ext_iter.next().ok_or_else(|| {
                        Error::Corruption("profile write missing committed extent".into())
                    })?;
                    out.push(ptr);
                }
            }
        }

        if scope.verify_after_write {
            for ptr in &all_extents {
                let plan_opt = self.slab_plans.lock().get(&ptr.slab_id).cloned();
                let plan_ok = plan_opt
                    .as_ref()
                    .is_some_and(|p| p.targets.len() >= profile.required_distinct_nodes());
                if !plan_ok {
                    let _ = contracts::slab::SlabPort::release_batch(self, &all_extents);
                    return Err(Error::Corruption(
                        "profile write verification failed distinct-node check".into(),
                    ));
                }
                let bytes = match self.get_extent_bypass_cache(ptr) {
                    Ok(b) => b,
                    Err(err) => {
                        let _ = contracts::slab::SlabPort::release_batch(self, &all_extents);
                        return Err(err);
                    }
                };
                if bytes.len() != ptr.raw_len as usize
                    || ContentId::from_bytes(&bytes) != ptr.content_id
                {
                    let _ = contracts::slab::SlabPort::release_batch(self, &all_extents);
                    return Err(Error::Corruption(
                        "profile write readback checksum verification failed".into(),
                    ));
                }
            }
            if scope.take_fail_after_verify() {
                let _ = contracts::slab::SlabPort::release_batch(self, &all_extents);
                return Err(Error::OutcomeUnknown(
                    "injected interruption after ILM transition verification".into(),
                ));
            }
        }

        Ok(out)
    }

    /// Physically write `payload` into a fresh dedicated slab segment selected strictly by
    /// `storage_profile`, bypassing shared foreground packing and cross-profile CAS dedup.
    pub fn write_bytes_for_profile(
        &self,
        payload: &[u8],
        storage_profile: &StorageProfile,
    ) -> Result<ProfileWriteReceipt> {
        let scope = self.prepare_profile_write_scope(storage_profile)?;
        let slab_id = scope.initial_slab_id();
        let plan = scope.initial_plan();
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

    /// Return the bound [`StorageProfile`] recorded for `slab_id`, if any.
    pub fn slab_storage_profile(&self, slab_id: SlabRef) -> Option<StorageProfile> {
        self.slab_profiles.lock().get(&slab_id).cloned()
    }
}
