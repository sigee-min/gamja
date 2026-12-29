#![forbid(unsafe_code)]
//! Multi-shard Tier 1 Raft consensus lane addressing and `QuorumReplica` RPC demultiplexer.
//!
//! Every `MicroStoreShard` (`0..K-1`) owns its own independent Raft consensus lane identified
//! by [`derive_shard_group_id(base_group, shard_id)`]:
//! - Shard `0` always maps identically to `base_group`, for controller `PromoteTerm` / `StepDown` group addressing.
//! - Secondary shards (`shard_id > 0`) derive deterministic, collision-free BLAKE3 group IDs.
//! - [`MultiShardQuorumReplica`] dispatches incoming `:7000` `QuorumReplica` RPCs in `O(1)`
//!   directly to the target shard's [`ReplicaApplier`].

use crate::ReplicaApplier;
use arc_swap::ArcSwap;
use contracts::{
    replication::{Ballot, BallotReply},
    replication::{
        FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest,
        ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch,
    },
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{collections::HashMap, sync::Arc};

const SHARD_GROUP_DOMAIN: &[u8] = b"gamja/replication/shard-group/v1";

/// Deterministically derive the per-shard [`ReplicaGroupId`] for `(base_group, shard_id)`.
///
/// Shard `0` always equals `base_group`; secondary shards (`shard_id > 0`) derive a
/// domain-separated BLAKE3 128-bit group ID guaranteed never to be all-zero or equal to `base_group`.
pub fn derive_shard_group_id(base_group: ReplicaGroupId, shard_id: u32) -> ReplicaGroupId {
    if shard_id == 0 {
        return base_group;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(SHARD_GROUP_DOMAIN);
    hasher.update(&base_group.0);
    hasher.update(&shard_id.to_be_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest.as_bytes()[..16]);
    if out == [0u8; 16] || out == base_group.0 {
        out[0] ^= 0x80;
    }
    if out == [0u8; 16] || out == base_group.0 {
        out[0] ^= 0x40;
    }
    ReplicaGroupId(out)
}

/// Wait-free `O(1)` [`QuorumReplica`] demultiplexer routing each incoming Raft RPC by
/// `ReplicaGroupId` to the owning shard's [`ReplicaApplier`].
pub struct MultiShardQuorumReplica {
    replica: ReplicaId,
    owners: HashMap<ReplicaId, String>,
    lanes: ArcSwap<HashMap<ReplicaGroupId, Arc<ReplicaApplier>>>,
    write_lock: Mutex<()>,
}

impl MultiShardQuorumReplica {
    pub fn new(
        replica: ReplicaId,
        owners: impl IntoIterator<Item = (ReplicaId, String)>,
        initial_lanes: impl IntoIterator<Item = (ReplicaGroupId, Arc<ReplicaApplier>)>,
    ) -> Result<Self> {
        replica.validate()?;
        let mut map = HashMap::new();
        for (group, applier) in initial_lanes {
            Self::validate_lane(replica, group, &applier)?;
            if map.insert(group, applier).is_some() {
                return Err(Error::InvalidArgument(
                    "duplicate ReplicaGroupId in MultiShardQuorumReplica".into(),
                ));
            }
        }
        if map.is_empty() {
            return Err(Error::InvalidArgument(
                "MultiShardQuorumReplica requires at least one shard lane".into(),
            ));
        }
        Ok(Self {
            replica,
            owners: owners.into_iter().collect(),
            lanes: ArcSwap::from_pointee(map),
            write_lock: Mutex::new(()),
        })
    }

    /// Dynamically register an additional shard consensus lane (e.g. after live hot-disk addition).
    pub fn register_lane(&self, group: ReplicaGroupId, applier: Arc<ReplicaApplier>) -> Result<()> {
        Self::validate_lane(self.replica, group, &applier)?;
        let _guard = self.write_lock.lock();
        let current = self.lanes.load();
        if current.contains_key(&group) {
            return Err(Error::Conflict(
                "ReplicaGroupId already registered in MultiShardQuorumReplica".into(),
            ));
        }
        let mut next = (**current).clone();
        next.insert(group, applier);
        self.lanes.store(Arc::new(next));
        Ok(())
    }

    /// Return the number of registered shard consensus lanes.
    pub fn lane_count(&self) -> usize {
        self.lanes.load().len()
    }

    fn validate_lane(
        replica: ReplicaId,
        group: ReplicaGroupId,
        applier: &ReplicaApplier,
    ) -> Result<()> {
        group.validate()?;
        if applier.group() != group {
            return Err(Error::InvalidArgument(
                "MultiShardQuorumReplica lane group_id disagrees with ReplicaApplier".into(),
            ));
        }
        if applier.replica_id() != replica {
            return Err(Error::InvalidArgument(
                "MultiShardQuorumReplica lane replica_id disagrees with ReplicaApplier".into(),
            ));
        }
        Ok(())
    }

    fn applier_for(&self, group: ReplicaGroupId) -> Result<Arc<ReplicaApplier>> {
        self.lanes
            .load()
            .get(&group)
            .cloned()
            .ok_or_else(|| Error::InvalidArgument("unknown shard replica group".into()))
    }
}

impl QuorumReplica for MultiShardQuorumReplica {
    fn owner(&self, replica: ReplicaId) -> Option<&str> {
        self.owners.get(&replica).map(String::as_str)
    }
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        self.applier_for(batch.group)?.replicate_batch(batch)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.applier_for(request.group)?.read_fence(request)
    }

    fn ballot(&self, request: Ballot) -> Result<BallotReply> {
        self.applier_for(request.group())?.ballot(request)
    }

    fn checkpoint_page(
        &self,
        request: contracts::replication::CheckpointRequest,
    ) -> Result<contracts::replication::CheckpointPage> {
        self.applier_for(request.group)?.checkpoint_page(request)
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        self.applier_for(request.group)?.fetch_log(request)
    }
}
