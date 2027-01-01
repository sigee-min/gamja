//! Shard health probing and cluster node counting for `SlabFabric` self-healing.

use super::snapshot::SweepSnapshot;
use crate::slab::{Answer, ShardTransport, SlabFabric, StripeRecord};
use contracts::{replication::ReplicaId, slab::SlabRef};
use model::{ChunkId, Error, Result, crypto::ct_eq, exec::global_fanout_pool};
use placement::replication::ReplicaTarget;
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
};

pub(super) struct SlabProbe {
    pub(super) present: Vec<bool>,
    pub(super) corrupt_online: Vec<u8>,
    pub(super) missing_or_unreachable: Vec<u8>,
    pub(super) not_found_online: BTreeSet<u8>,
}

pub(super) fn probe_slab(
    fabric: &SlabFabric,
    slab_id: SlabRef,
    stripes: &[Arc<StripeRecord>],
    snapshot: &SweepSnapshot,
    verify_checksums: bool,
) -> Result<SlabProbe> {
    let Some(first) = stripes.first() else {
        return Ok(SlabProbe {
            present: Vec::new(),
            corrupt_online: Vec::new(),
            missing_or_unreachable: Vec::new(),
            not_found_online: BTreeSet::new(),
        });
    };
    let shards = &first.location.shards;
    let total = shards.len();
    let transport = Arc::clone(fabric.transport());

    let mut jobs = Vec::new();
    let mut present = vec![false; total];
    let mut corrupt_online = Vec::new();
    let mut missing_or_unreachable = Vec::new();
    let mut not_found_online = BTreeSet::new();

    for (idx, shard) in shards.iter().enumerate() {
        let rep = ReplicaId(shard.replica);
        if !snapshot.is_reachable(rep) {
            missing_or_unreachable.push(idx as u8);
            continue;
        }
        let all_offsets = stripes
            .iter()
            .all(|s| s.shard_disk_offsets.get(idx).copied().flatten().is_some());
        if !all_offsets {
            not_found_online.insert(idx as u8);
            missing_or_unreachable.push(idx as u8);
            continue;
        }
        jobs.push((idx, rep));
    }

    let stripes = stripes.to_vec();
    let outcomes = global_fanout_pool().map(jobs, move |(idx, rep)| {
        let status = probe_shard(
            transport.as_ref(),
            slab_id,
            &stripes,
            idx,
            rep,
            verify_checksums,
        );
        (idx, status)
    })?;
    // A node that is busy says nothing about its disk: skip the slab for now.
    if outcomes.iter().any(|(_, s)| matches!(s, ProbeStatus::Busy)) {
        return Ok(SlabProbe {
            present: vec![true; total],
            corrupt_online: Vec::new(),
            missing_or_unreachable: Vec::new(),
            not_found_online: BTreeSet::new(),
        });
    }

    for (idx, status) in outcomes {
        match status {
            ProbeStatus::Healthy => present[idx] = true,
            ProbeStatus::CorruptOnline => corrupt_online.push(idx as u8),
            ProbeStatus::NotFoundOnline => {
                not_found_online.insert(idx as u8);
                missing_or_unreachable.push(idx as u8);
            }
            ProbeStatus::Unreachable => missing_or_unreachable.push(idx as u8),
            ProbeStatus::Busy => {}
        }
    }

    corrupt_online.sort_unstable();
    missing_or_unreachable.sort_unstable();
    Ok(SlabProbe {
        present,
        corrupt_online,
        missing_or_unreachable,
        not_found_online,
    })
}

fn probe_shard(
    transport: &dyn ShardTransport,
    slab_id: SlabRef,
    stripes: &[Arc<StripeRecord>],
    idx: usize,
    rep: ReplicaId,
    verify_checksums: bool,
) -> ProbeStatus {
    if !verify_checksums {
        let found = match transport.survey_slab(rep, slab_id) {
            Ok(Answer::Busy) => return ProbeStatus::Busy,
            Ok(Answer::Held(survey)) => Ok(survey.found),
            Err(error) => Err(error),
        };
        return match found {
            Ok(Some(payload)) => {
                let stripe_offsets: HashSet<_> = payload
                    .stripes
                    .iter()
                    .filter(|s| usize::from(s.shard_index) == idx)
                    .map(|s| (s.frame.header.logical_offset, s.disk_offset))
                    .collect();
                let ok = stripes.iter().all(|s| {
                    s.shard_disk_offsets[idx].is_some_and(|disk_offset| {
                        stripe_offsets.contains(&(s.header.logical_offset, disk_offset))
                    })
                });
                if ok {
                    ProbeStatus::Healthy
                } else {
                    ProbeStatus::NotFoundOnline
                }
            }
            Ok(None) => ProbeStatus::NotFoundOnline,
            Err(_) => ProbeStatus::Unreachable,
        };
    }

    for s in stripes {
        let Some(off) = s.shard_disk_offsets[idx] else {
            return ProbeStatus::NotFoundOnline;
        };
        let len = s.header.shard_bytes as usize;
        match transport.read_range(rep, slab_id, idx as u8, off, len) {
            Ok(buf) => {
                if buf.len() != len || !ct_eq(&ChunkId::from_bytes(&buf).0, &s.shard_digests[idx].0)
                {
                    return ProbeStatus::CorruptOnline;
                }
            }
            Err(Error::NotFound) => return ProbeStatus::NotFoundOnline,
            Err(Error::Corruption(_)) => return ProbeStatus::CorruptOnline,
            Err(_) => return ProbeStatus::Unreachable,
        }
    }
    ProbeStatus::Healthy
}

enum ProbeStatus {
    Healthy,
    CorruptOnline,
    NotFoundOnline,
    Unreachable,
    Busy,
}

pub(super) fn count_cluster_nodes(targets: &[ReplicaTarget]) -> (usize, usize) {
    let mut nodes = BTreeMap::<&str, bool>::new();
    for target in targets {
        let entry = nodes.entry(target.node.as_str()).or_insert(false);
        if target.unhealthy {
            *entry = true;
        }
    }
    let total = nodes.len();
    let unhealthy = nodes.values().filter(|&&bad| bad).count();
    (unhealthy, total)
}
