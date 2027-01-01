//! Replacement planning via `ClusterMap::plan_replacement`, EC reconstruction via
//! `SlabFabric::reconstruct_stripe_shards`, and verified shard repair/relocation.

use super::{probe::SlabProbe, snapshot::SweepSnapshot};
use crate::slab::{Answer, SlabFabric, StripeRecord};
use contracts::{
    replication::{BrakeReason, ReplicaId},
    slab::{ShardLoc, SlabLoc, SlabRef},
};
use model::{ChunkId, Error, Result, crypto::ct_eq};
use placement::PlacementPolicy;
use std::{collections::BTreeSet, sync::Arc};

pub(super) struct HealAssignment {
    pub(super) shard_idx: u8,
    pub(super) replica: ReplicaId,
    pub(super) node: String,
    pub(super) was_corrupt: bool,
    pub(super) in_place_overwrite: bool,
}

pub(super) struct PushedSlab {
    pub(super) new_location: Arc<SlabLoc>,
    pub(super) new_stripes: Vec<Arc<StripeRecord>>,
    pub(super) repaired_shards: u64,
    pub(super) corrupt_healed: u64,
    pub(super) repaired_bytes: u64,
}

pub(super) struct PlanSlabInput<'a> {
    pub(super) snapshot: &'a SweepSnapshot,
    pub(super) policy: &'a PlacementPolicy,
    pub(super) location: &'a SlabLoc,
    pub(super) shard_bytes: u64,
    pub(super) epoch: u64,
    pub(super) probe: &'a SlabProbe,
    pub(super) eligible_missing: &'a [u8],
    pub(super) excluded: &'a BTreeSet<ReplicaId>,
}

pub(super) fn plan_slab_assignments(
    input: &PlanSlabInput<'_>,
) -> Result<std::result::Result<Vec<HealAssignment>, BrakeReason>> {
    let PlanSlabInput {
        snapshot,
        policy,
        location,
        shard_bytes,
        epoch,
        probe,
        eligible_missing,
        excluded,
    } = *input;
    let mut assignments = Vec::new();
    let mut need_relocation = Vec::new();
    let healthy_online = |rep: ReplicaId| snapshot.is_eligible(rep);

    for &idx in &probe.corrupt_online {
        let Some(shard) = location.shards.get(usize::from(idx)) else {
            continue;
        };
        let rep = ReplicaId(shard.replica);
        if healthy_online(rep) {
            assignments.push(HealAssignment {
                shard_idx: idx,
                replica: rep,
                node: shard.node.clone(),
                was_corrupt: true,
                in_place_overwrite: true,
            });
        } else {
            need_relocation.push(idx);
        }
    }
    need_relocation.extend_from_slice(eligible_missing);

    if need_relocation.is_empty() {
        return Ok(Ok(assignments));
    }

    let mut exclude: BTreeSet<ReplicaId> = need_relocation
        .iter()
        .filter_map(|&idx| {
            location
                .shards
                .get(usize::from(idx))
                .map(|s| ReplicaId(s.replica))
        })
        .collect();
    exclude.extend(excluded);
    match snapshot.cluster_map().plan_replacement(
        location,
        shard_bytes.max(1),
        epoch.max(1),
        &need_relocation,
        policy,
        &exclude,
    ) {
        Ok(planned) => {
            // Acceptance reads the same snapshot the plan was drawn from.
            let all_eligible = planned
                .iter()
                .all(|p| snapshot.is_eligible(p.target.replica));
            if !all_eligible {
                return Ok(Err(BrakeReason::InsufficientHealthyTargets));
            }
            for p in planned {
                assignments.push(HealAssignment {
                    shard_idx: p.shard_index,
                    replica: p.target.replica,
                    node: p.target.node,
                    was_corrupt: probe.corrupt_online.contains(&p.shard_index),
                    in_place_overwrite: false,
                });
            }
            Ok(Ok(assignments))
        }
        Err(Error::ResourceExhausted(_)) => {
            // If zero disjoint spare nodes exist, allow in-place rebuild ONLY if every
            // missing target is healthy, non-draining, and online (File NotFound).
            let all_online_inplace = need_relocation.iter().all(|&idx| {
                location
                    .shards
                    .get(usize::from(idx))
                    .is_some_and(|s| healthy_online(ReplicaId(s.replica)))
                    && probe.not_found_online.contains(&idx)
            });
            if !all_online_inplace {
                return Ok(Err(BrakeReason::InsufficientHealthyTargets));
            }
            for idx in need_relocation {
                let shard = &location.shards[usize::from(idx)];
                assignments.push(HealAssignment {
                    shard_idx: idx,
                    replica: ReplicaId(shard.replica),
                    node: shard.node.clone(),
                    was_corrupt: probe.corrupt_online.contains(&idx),
                    in_place_overwrite: false,
                });
            }
            Ok(Ok(assignments))
        }
        Err(error) => Err(error),
    }
}

pub(super) fn reconstruct_and_push_slab(
    fabric: &SlabFabric,
    slab_id: SlabRef,
    stripes: &[Arc<StripeRecord>],
    probe: &SlabProbe,
    assignments: &[HealAssignment],
    mut charge_write_attempt: impl FnMut(u64),
) -> Result<Option<PushedSlab>> {
    let Some(first) = stripes.first().filter(|_| !assignments.is_empty()) else {
        return Ok(None);
    };
    let mut updated_loc = (*first.location).clone();
    for assignment in assignments {
        let idx = usize::from(assignment.shard_idx);
        updated_loc.shards[idx] = ShardLoc {
            index: assignment.shard_idx,
            replica: assignment.replica.0,
            node: assignment.node.clone(),
        };
        if idx == 0 {
            updated_loc.primary_node = assignment.node.clone();
            updated_loc.primary_replica = assignment.replica.0;
        }
    }
    let new_location = Arc::new(updated_loc);

    let skip: Vec<usize> = probe
        .corrupt_online
        .iter()
        .chain(probe.missing_or_unreachable.iter())
        .map(|&idx| usize::from(idx))
        .collect();

    let transport = fabric.transport();
    let epoch = fabric.cas_index().epoch().max(1);
    let mut targets = Vec::with_capacity(assignments.len());
    for assignment in assignments {
        let idx = usize::from(assignment.shard_idx);
        let in_place = assignment.in_place_overwrite
            && stripes
                .iter()
                .all(|s| s.shard_disk_offsets.get(idx).copied().flatten().is_some());
        let segment_header = if in_place {
            None
        } else {
            Some(SlabFabric::encode_segment_header(
                slab_id,
                assignment.shard_idx,
                first.header.profile,
                epoch,
                &new_location,
                &first.binding,
            )?)
        };
        // What a target already holds of this shard, from an earlier attempt or
        // placement, is written over where it lies: only a retirement removes it.
        let held = if in_place {
            None
        } else {
            // A busy or silent target is tried again by a later sweep.
            let Ok(Answer::Held(survey)) = transport.survey_slab(assignment.replica, slab_id)
            else {
                return Ok(None);
            };
            survey.found
        };
        targets.push((assignment, segment_header, held));
    }
    let has_append_targets = targets.iter().any(|(_, header, _)| header.is_some());
    let mut updated_offsets = Vec::with_capacity(stripes.len());
    let mut repaired_bytes = 0u64;

    // The reconstruction window is one stripe. Retain only verified offsets across
    // iterations, and hand them to the publisher only after every target is complete.
    for rec in stripes {
        let Ok(recon) = fabric.reconstruct_stripe_shards(rec, &skip) else {
            return Ok(None);
        };
        let frame = if has_append_targets {
            SlabFabric::encode_stripe_frame(rec)?
        } else {
            Vec::new()
        };
        let mut offsets = rec.shard_disk_offsets.clone();

        for (assignment, segment_header, held) in &targets {
            let idx = usize::from(assignment.shard_idx);
            let shard_data = &recon.shards[idx];
            let at = if segment_header.is_some() {
                held.iter()
                    .flat_map(|held| &held.stripes)
                    .find(|s| s.shard_index == assignment.shard_idx && s.frame.header == rec.header)
                    .map(|s| s.disk_offset)
            } else {
                let Some(off) = offsets[idx] else {
                    return Ok(None);
                };
                Some(off)
            };
            charge_write_attempt(shard_data.len() as u64);
            let disk_off = if let Some(off) = at {
                if transport
                    .repair_range(
                        assignment.replica,
                        slab_id,
                        assignment.shard_idx,
                        off,
                        shard_data,
                    )
                    .is_err()
                {
                    return Ok(None);
                }
                off
            } else {
                // The disk keeps a segment header it already has.
                let Ok(off) = transport.copy_stripe(
                    assignment.replica,
                    slab_id,
                    assignment.shard_idx,
                    segment_header.as_deref().unwrap_or_default(),
                    &frame,
                    shard_data,
                ) else {
                    return Ok(None);
                };
                off
            };

            let Ok(verified) = transport.read_range(
                assignment.replica,
                slab_id,
                assignment.shard_idx,
                disk_off,
                shard_data.len(),
            ) else {
                return Ok(None);
            };
            if verified.len() != shard_data.len()
                || !ct_eq(&ChunkId::from_bytes(&verified).0, &rec.shard_digests[idx].0)
            {
                return Ok(None);
            }
            offsets[idx] = Some(disk_off);
            repaired_bytes = repaired_bytes.saturating_add(shard_data.len() as u64);
        }
        updated_offsets.push(offsets);
    }

    let new_stripes: Vec<Arc<StripeRecord>> = stripes
        .iter()
        .zip(updated_offsets)
        .map(|(old_rec, offsets)| {
            Arc::new(StripeRecord {
                header: old_rec.header,
                location: Arc::clone(&new_location),
                binding: Arc::clone(&old_rec.binding),
                shard_disk_offsets: offsets,
                shard_digests: old_rec.shard_digests.clone(),
            })
        })
        .collect();

    Ok(Some(PushedSlab {
        new_location,
        new_stripes,
        repaired_shards: assignments.len() as u64,
        corrupt_healed: assignments.iter().filter(|a| a.was_corrupt).count() as u64,
        repaired_bytes,
    }))
}
