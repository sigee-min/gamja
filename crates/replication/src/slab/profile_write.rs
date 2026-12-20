#![forbid(unsafe_code)]
//! Profile-isolated physical slab placement, writes, and verified reads.
//!
//! Prevents cross-profile slab packing and cross-profile CAS deduplication so every admitted
//! object version (and every physical ILM transition) lands exclusively on disks matching its
//! resolved [`contracts::ops::StorageProfile`] with its exact coding scheme and write quorum.

use super::{
    packer::{StagedChunk, StripePacker},
    store::SlabFabric,
    topology::{PlacementPlan, plan_placement_for_storage_profile},
    writer::{StripeRecord, write_packed_stripe_inner},
};
use contracts::{
    ops::StorageProfile,
    replication::ReplicaId,
    slab::{Codec, ContentId, ExtentPtr, MAX_CHUNK_BYTES, SlabId},
};
use model::{ChunkId, Error, Result};
use std::sync::{Arc, atomic::Ordering};

/// Receipt proving a payload was physically written, quorum-ACKed, and digest-sealed under one
/// explicit [`StorageProfile`] on its own dedicated slab segment.
#[derive(Clone, Debug)]
pub struct ProfileWriteReceipt {
    pub slab_id: SlabId,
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
        slab_id: SlabId,
        storage_profile: &StorageProfile,
    ) -> Result<Arc<PlacementPlan>> {
        let _admission = self.admitted_placement()?;
        let cfg = self.config.read();
        let plan = plan_placement_for_storage_profile(
            slab_id,
            &cfg.targets,
            cfg.cluster_map.as_ref(),
            cfg.primary_hint,
            cfg.fault_tolerance,
            storage_profile,
        )?;
        Ok(Arc::new(plan))
    }

    /// Physically write `payload` into a fresh dedicated slab segment selected strictly by
    /// `storage_profile`, bypassing shared foreground packing and cross-profile CAS dedup.
    pub fn write_bytes_for_profile(
        &self,
        payload: &[u8],
        storage_profile: &StorageProfile,
    ) -> Result<ProfileWriteReceipt> {
        storage_profile.validate()?;
        let seq = self.next_local_seq.fetch_add(1, Ordering::Relaxed).max(1);
        let slab_id = SlabId(((self.replica_prefix as u64) << 32) | u64::from(seq));
        let plan = self.plan_for_storage_profile(slab_id, storage_profile)?;
        let verified_checksum = model::hex::encode(&ChunkId::from_bytes(payload).0);

        let mut packer = StripePacker::new(slab_id.0);
        let mut extents = Vec::new();
        let mut records: Vec<Arc<StripeRecord>> = Vec::new();
        let mut stored_bytes = 0u64;
        let epoch = self.cas.epoch().max(1);
        let chunk_max = MAX_CHUNK_BYTES as usize;

        if !payload.is_empty() {
            for (idx, slice) in payload.chunks(chunk_max).enumerate() {
                let staged = StagedChunk {
                    content_id: ContentId::from_bytes(slice),
                    codec: Codec::Raw,
                    raw_len: slice.len() as u32,
                    stored_len: slice.len() as u32,
                    delta_base: None,
                    stored_bytes: slice.to_vec(),
                    unique_idx: idx as u32,
                    refs: 1,
                };
                if let Some(packed) = packer.push_chunk(staged, plan.profile)? {
                    let (record, stripe_extents, _) =
                        write_packed_stripe_inner(packed, &plan, epoch, &self.transport)
                            .map_err(|f| f.error)?;
                    for ext in &stripe_extents {
                        stored_bytes = stored_bytes.saturating_add(u64::from(ext.stored_len));
                    }
                    extents.extend(stripe_extents);
                    records.push(record);
                }
            }
            if let Some(packed) = packer.flush_with_profile(plan.profile)? {
                let (record, stripe_extents, _) =
                    write_packed_stripe_inner(packed, &plan, epoch, &self.transport)
                        .map_err(|f| f.error)?;
                for ext in &stripe_extents {
                    stored_bytes = stored_bytes.saturating_add(u64::from(ext.stored_len));
                }
                extents.extend(stripe_extents);
                records.push(record);
            }
        }

        // Persist directory records and MetaWal atomically before returning the receipt.
        let committed_entries: Vec<(ExtentPtr, u64)> =
            extents.iter().copied().map(|p| (p, 1u64)).collect();
        if let Some(wal) = &self.wal {
            let wal_records = records.clone();
            let dir = Arc::clone(&self.directory);
            wal.apply_committed_stripes(
                || Ok((wal_records, records, committed_entries, Vec::new())),
                |recs| {
                    for rec in recs {
                        dir.insert_arc(rec);
                    }
                    Ok(())
                },
            )?;
        } else {
            for rec in records {
                self.directory.insert_arc(rec);
            }
        }

        self.slab_profiles
            .lock()
            .insert(slab_id, storage_profile.clone());
        self.slab_plans.lock().insert(slab_id, Arc::clone(&plan));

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
    pub fn slab_storage_profile(&self, slab_id: SlabId) -> Option<StorageProfile> {
        self.slab_profiles.lock().get(&slab_id).cloned()
    }

    /// Release all physical shards of a profile-isolated slab segment (idempotent).
    /// Used only after atomic publication/reference checks succeed or to reclaim failed staging.
    pub fn delete_profile_slab_shards(&self, slab_id: SlabId) -> Result<()> {
        let Some(loc) = self.directory.remove_slab(slab_id) else {
            self.slab_profiles.lock().remove(&slab_id);
            self.slab_plans.lock().remove(&slab_id);
            return Ok(());
        };
        self.slab_profiles.lock().remove(&slab_id);
        self.slab_plans.lock().remove(&slab_id);
        for shard in &loc.shards {
            let _ = self
                .transport
                .delete_shard(ReplicaId(shard.replica), slab_id, shard.index);
        }
        Ok(())
    }
}
