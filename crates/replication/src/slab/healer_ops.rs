//! `SlabFabric` verification, RS/LRC reconstruction, healed-slab WAL commits, and GC helpers
//! consumed by `BitRotScrubber` and `SelfHealer`.
#![forbid(unsafe_code)]

use super::{
    format::{ErasureProfile, SegmentHeader, SlabBinding, SlabShardStripeFrame},
    store::SlabFabric,
    writer::{StripeRecord, get_lrc_codec, get_rs_codec},
};
use contracts::{
    replication::ReplicaId,
    slab::{SlabId, SlabLoc, SlabRef},
};
use erasure::ErasureCodec;
use model::{ChunkId, Error, Result, crypto::ct_eq, exec::global_fanout_pool, io, time::now_ms};
use placement::ClusterMap;
use std::sync::{Arc, atomic::Ordering};

/// Per-shard integrity outcome recorded by [`SlabFabric::probe_stripe_shards`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShardProbeState {
    Healthy,
    Corrupt,
    Unavailable,
}

enum ProbedShardSlot {
    Verified(Vec<u8>),
    HintSkipped,
    Missing,
}

/// Verified shard inputs and per-shard probe outcomes for a single [`StripeRecord`].
///
/// Constructed exclusively by [`SlabFabric::probe_stripe_shards`], guaranteeing that every
/// retained buffer has exact `shard_bytes` length and matched `record.shard_digests` via
/// constant-time BLAKE3 verification, and binding the probe to the exact verified [`StripeRecord`]
/// metadata (header, erasure profile, locations, offsets, and shard digests).
pub struct ProbedStripe {
    record: StripeRecord,
    states: Vec<ShardProbeState>,
    slots: Vec<ProbedShardSlot>,
}

impl ProbedStripe {
    /// Per-shard probe outcomes in canonical shard-index order (`0..total_shards`).
    pub fn states(&self) -> &[ShardProbeState] {
        &self.states
    }
}

/// Output of [`SlabFabric::reconstruct_stripe_shards`] and [`SlabFabric::reconstruct_probed_stripe`]
/// for scrubbers and self-healers.
pub struct ReconstructedStripe {
    /// Complete digest-verified shard buffers `0..total_shards`.
    pub shards: Vec<Vec<u8>>,
    /// Per-shard integrity prior to reconstruction (`false` for missing/corrupt/skipped).
    pub originally_valid: Vec<bool>,
}

impl ErasureProfile {
    /// Return whether `present` satisfies RS data threshold or an exact LRC decode plan.
    pub fn is_recoverable(self, present: &[bool]) -> Result<bool> {
        let total = self.total_shards();
        if present.len() != total {
            return Err(Error::InvalidArgument(
                "present shard bitmap length disagrees with erasure profile".into(),
            ));
        }
        match self {
            Self::Single => Ok(present[0]),
            Self::Rs { data_shards, .. } => {
                Ok(present.iter().filter(|&&ok| ok).count() >= usize::from(data_shards))
            }
            Self::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                let lrc = get_lrc_codec(data_shards, local_parities, global_parities)?;
                Ok(lrc.plan_reconstruct(present).is_ok())
            }
        }
    }
}

impl SlabFabric {
    /// Capture the control-plane topology revision under one config read as a [`ClusterMap`]
    /// whose targets are exactly the configured targets, stamped with the cached map's epoch
    /// and overrides (its provenance). A cached map whose precomputed target state disagrees
    /// with the configured targets is rebuilt rather than trusted.
    pub fn topology_snapshot(&self) -> Result<ClusterMap> {
        let cfg = self.config.read();
        match &cfg.cluster_map {
            Some(map) if map.targets() == cfg.targets.as_slice() => Ok(map.clone()),
            Some(map) => {
                ClusterMap::build(map.epoch(), cfg.targets.clone(), map.overrides().clone())
            }
            None => ClusterMap::build(1, cfg.targets.clone(), Default::default()),
        }
    }

    /// Return the active [`ErasureProfile`] for the current cluster topology and [`PlacementPolicy`].
    pub fn current_profile(&self) -> Result<super::format::ErasureProfile> {
        let _admission = self.admitted_placement()?;
        let cfg = self.config.read();
        let policy = cfg.placement_policy.load();
        let plan = super::topology::plan_placement_with_policy(
            self.slab_ref(SlabId(1)),
            &cfg.targets,
            cfg.cluster_map.as_ref(),
            cfg.primary_hint,
            cfg.fault_tolerance,
            &policy,
        )?;
        Ok(plan.profile)
    }

    /// Atomically persist repaired shard locations, offsets, and digests into `StripeDir` and `MetaWal`.
    pub fn commit_healed_slab(
        &self,
        slab_id: SlabRef,
        new_location: Arc<SlabLoc>,
        new_stripes: Vec<Arc<StripeRecord>>,
    ) -> Result<bool> {
        // Only the holders that the repair moved a fragment to are new.
        let mut moved = (*new_location).clone();
        if let Some(held) = self.directory.locate_arc(slab_id) {
            moved.shards.retain(|shard| !held.shards.contains(shard));
        }
        let published = self.publication(std::iter::once(&moved))?;
        self.delta_index.invalidate_slab(slab_id);
        let superseded = moved.shards.len() as u64;
        let updated = if let Some(wal) = &self.wal {
            let updated =
                wal.apply_healed_slab(&self.directory, slab_id, new_location, new_stripes)?;
            if updated {
                self.slab_plans.lock().remove(&slab_id);
                drop(published);
                self.checkpoint_wal_if_needed()?;
            }
            updated
        } else {
            let updated = self
                .directory
                .replace_slab_records(slab_id, new_location, new_stripes);
            if updated {
                self.slab_plans.lock().remove(&slab_id);
            }
            updated
        };
        if updated {
            self.superseded_shards
                .fetch_add(superseded, Ordering::Relaxed);
        }
        Ok(updated)
    }

    /// Probe and BLAKE3-verify every shard of `record` once, retaining verified shard payloads
    /// so subsequent repair reconstruction can reuse them without re-fetching or re-hashing.
    pub fn probe_stripe_shards(&self, record: &StripeRecord) -> Result<ProbedStripe> {
        let shards = record.validated_shards()?;
        let slab_id = record.header.slab_id;
        let shard_len = record.header.shard_bytes as usize;
        let tr = Arc::clone(&self.transport);
        let jobs: Vec<_> = shards
            .map(|(loc, offset, digest)| (loc.index, ReplicaId(loc.replica), offset, digest))
            .collect();
        let io_class = io::current();
        let results = global_fanout_pool().map(jobs, move |(shard_idx, rep, off, expected)| {
            io::with_class(io_class, || {
                let Some(offset) = off else {
                    return (ShardProbeState::Unavailable, ProbedShardSlot::Missing);
                };
                if !tr.is_healthy(rep) {
                    return (ShardProbeState::Unavailable, ProbedShardSlot::HintSkipped);
                }
                match tr.read_range(rep, slab_id, shard_idx, offset, shard_len) {
                    Ok(buf)
                        if buf.len() == shard_len
                            && ct_eq(&ChunkId::from_bytes(&buf).0, &expected.0) =>
                    {
                        (ShardProbeState::Healthy, ProbedShardSlot::Verified(buf))
                    }
                    Ok(_) | Err(Error::Corruption(_)) => {
                        (ShardProbeState::Corrupt, ProbedShardSlot::Missing)
                    }
                    Err(_) => (ShardProbeState::Unavailable, ProbedShardSlot::Missing),
                }
            })
        })?;
        let mut states = Vec::with_capacity(results.len());
        let mut slots = Vec::with_capacity(results.len());
        for (state, slot) in results {
            states.push(state);
            slots.push(slot);
        }
        Ok(ProbedStripe {
            record: record.clone(),
            states,
            slots,
        })
    }

    /// Reconstruct missing/corrupt shards of `record` from a [`ProbedStripe`] returned by
    /// [`Self::probe_stripe_shards`] without re-fetching or re-hashing verified candidate shards.
    ///
    /// If the already-verified shards are insufficient to satisfy the erasure recovery threshold,
    /// performs a first verified read of any shards that were skipped during probing solely due to
    /// a cached transport health hint (`!is_healthy`), without re-fetching verified inputs.
    pub fn reconstruct_probed_stripe(
        &self,
        record: &StripeRecord,
        probed: ProbedStripe,
    ) -> Result<ReconstructedStripe> {
        let total = record.validated_shards()?.len();
        if probed.record != *record || probed.states.len() != total || probed.slots.len() != total {
            return Err(Error::InvalidArgument(
                "probed stripe does not match target stripe record".into(),
            ));
        }
        let mut shards = Vec::with_capacity(total);
        let mut valid = Vec::with_capacity(total);
        let mut hint_skipped_indices = Vec::new();
        for (idx, slot) in probed.slots.into_iter().enumerate() {
            match slot {
                ProbedShardSlot::Verified(buf) => {
                    shards.push(buf);
                    valid.push(true);
                }
                ProbedShardSlot::HintSkipped => {
                    shards.push(Vec::new());
                    valid.push(false);
                    hint_skipped_indices.push(idx);
                }
                ProbedShardSlot::Missing => {
                    shards.push(Vec::new());
                    valid.push(false);
                }
            }
        }
        if !hint_skipped_indices.is_empty() && !record.header.profile.is_recoverable(&valid)? {
            let slab_id = record.header.slab_id;
            let shard_len = record.header.shard_bytes as usize;
            let tr = Arc::clone(&self.transport);
            let jobs: Vec<_> = hint_skipped_indices
                .into_iter()
                .filter_map(|idx| {
                    let off = record.shard_disk_offsets[idx]?;
                    let loc = &record.location.shards[idx];
                    Some((
                        idx,
                        loc.index,
                        ReplicaId(loc.replica),
                        off,
                        record.shard_digests[idx],
                    ))
                })
                .collect();
            if !jobs.is_empty() {
                let io_class = io::current();
                let fetched = global_fanout_pool().map(
                    jobs,
                    move |(idx, shard_idx, rep, off, expected)| {
                        io::with_class(io_class, || {
                            match tr.read_range(rep, slab_id, shard_idx, off, shard_len) {
                                Ok(buf)
                                    if buf.len() == shard_len
                                        && ct_eq(&ChunkId::from_bytes(&buf).0, &expected.0) =>
                                {
                                    (idx, Some(buf))
                                }
                                _ => (idx, None),
                            }
                        })
                    },
                )?;
                for (idx, maybe_buf) in fetched {
                    if let Some(buf) = maybe_buf {
                        shards[idx] = buf;
                        valid[idx] = true;
                    }
                }
            }
        }
        reconstruct_from_verified_shards(record, shards, valid)
    }

    /// Read all shards of `record` (skipping `skip_indices`), verify every shard against
    /// `record.shard_digests` via `model::crypto::ct_eq`, and reconstruct missing/corrupt
    /// shards using `crates/erasure`.
    pub fn reconstruct_stripe_shards(
        &self,
        record: &StripeRecord,
        skip_indices: &[usize],
    ) -> Result<ReconstructedStripe> {
        let total = validate_stripe_record(record)?;
        let shard_len = record.header.shard_bytes as usize;

        let slab_id = record.header.slab_id;
        let mut jobs = Vec::with_capacity(total);
        for s in 0..total {
            let offset = if skip_indices.contains(&s) {
                None
            } else {
                record.shard_disk_offsets[s]
            };
            let replica = ReplicaId(record.location.shards[s].replica);
            let transport = Arc::clone(&self.transport);
            jobs.push((s, offset, replica, transport));
        }

        let io_class = io::current();
        let fetched =
            global_fanout_pool().map(jobs, move |(s, maybe_off, replica, transport)| {
                io::with_class(io_class, || {
                    let Some(off) = maybe_off else {
                        return (s, None);
                    };
                    match transport.read_range(replica, slab_id, s as u8, off, shard_len) {
                        Ok(buf) if buf.len() == shard_len => (s, Some(buf)),
                        _ => (s, None),
                    }
                })
            })?;

        let mut shards: Vec<Vec<u8>> = (0..total).map(|_| Vec::new()).collect();
        let mut valid = vec![false; total];
        for (s, maybe_buf) in fetched {
            if let Some(buf) = maybe_buf {
                let actual = ChunkId::from_bytes(&buf);
                if ct_eq(&actual.0, &record.shard_digests[s].0) {
                    shards[s] = buf;
                    valid[s] = true;
                }
            }
        }
        reconstruct_from_verified_shards(record, shards, valid)
    }

    /// Encode an on-disk [`SegmentHeader`] for appending repaired shards onto replacement nodes.
    pub fn encode_segment_header(
        slab_id: SlabRef,
        shard_index: u8,
        profile: ErasureProfile,
        epoch: u64,
        location: &SlabLoc,
        binding: &SlabBinding,
    ) -> Result<Vec<u8>> {
        SegmentHeader {
            version: SegmentHeader::VERSION,
            slab_id,
            shard_index,
            profile,
            epoch,
            created_at_ms: now_ms(),
            location: location.clone(),
            binding: binding.clone(),
        }
        .encode()
    }

    /// Encode an on-disk [`SlabShardStripeFrame`] matching an existing [`StripeRecord`].
    pub fn encode_stripe_frame(record: &StripeRecord) -> Result<Vec<u8>> {
        SlabShardStripeFrame {
            header: record.header,
            shard_digests: record.shard_digests.iter().map(|c| c.0).collect(),
        }
        .encode()
    }
}

fn validate_stripe_record(record: &StripeRecord) -> Result<usize> {
    record.header.validate()?;
    let total = record.header.profile.total_shards();
    if record.location.shards.len() != total
        || record.shard_disk_offsets.len() != total
        || record.shard_digests.len() != total
    {
        return Err(Error::Corruption(
            "slab stripe metadata length disagrees with profile total shards".into(),
        ));
    }
    Ok(total)
}

fn reconstruct_from_verified_shards(
    record: &StripeRecord,
    mut shards: Vec<Vec<u8>>,
    valid: Vec<bool>,
) -> Result<ReconstructedStripe> {
    if valid.iter().all(|&ok| ok) {
        return Ok(ReconstructedStripe {
            shards,
            originally_valid: valid,
        });
    }

    let shard_len = record.header.shard_bytes as usize;
    for (idx, shard) in shards.iter_mut().enumerate() {
        if !valid[idx] {
            shard.resize(shard_len, 0);
        }
    }

    match record.header.profile {
        ErasureProfile::Single => {
            return Err(Error::Corruption(
                "single-replica slab shard failed verification; unrecoverable".into(),
            ));
        }
        ErasureProfile::Rs {
            data_shards,
            parity_shards,
        } => {
            let rs = get_rs_codec(data_shards, parity_shards)?;
            reconstruct_missing_and_verify(
                rs.as_ref(),
                &mut shards,
                &valid,
                &record.shard_digests,
            )?;
        }
        ErasureProfile::Lrc {
            data_shards,
            local_parities,
            global_parities,
        } => {
            let lrc = get_lrc_codec(data_shards, local_parities, global_parities)?;
            reconstruct_missing_and_verify(
                lrc.as_ref(),
                &mut shards,
                &valid,
                &record.shard_digests,
            )?;
        }
    }

    Ok(ReconstructedStripe {
        shards,
        originally_valid: valid,
    })
}

fn reconstruct_missing_and_verify<C: ErasureCodec>(
    codec: &C,
    shards: &mut [Vec<u8>],
    present: &[bool],
    expected_digests: &[ChunkId],
) -> Result<()> {
    let plan = codec.plan_reconstruct(present)?;
    codec.reconstruct_with_plan(&plan, shards)?;
    for (idx, &is_present) in present.iter().enumerate() {
        if !is_present {
            let actual = ChunkId::from_bytes(&shards[idx]);
            if !ct_eq(&actual.0, &expected_digests[idx].0) {
                return Err(Error::Corruption(
                    format!("reconstructed shard {idx} failed BLAKE3 verification").into(),
                ));
            }
        }
    }
    Ok(())
}
