//! Pluggable shard transport ([`ShardTransport`]) for embedded `BlockContainer` and cluster peers.
#![forbid(unsafe_code)]

use super::format::SlabDescribePayload;
use contracts::{
    replication::{Disks, ReplicaId},
    slab::{SlabRef, SlabShardIo},
};
use model::Result;
use std::{collections::BTreeMap, path::PathBuf};

pub use contracts::slab::SlabAppendItem as ShardAppendItem;

/// Physical shard segment discovered on local block storage by [`ShardTransport::list_local_shards`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSlabShard {
    pub replica: ReplicaId,
    pub slab_id: SlabRef,
    pub shard_index: u8,
    pub path: PathBuf,
    pub size_bytes: u64,
}

/// Transport abstraction for appending and `1-hop` range-reading slab shards.
///
/// Implemented locally by [`super::BlockTransport`] over Region 4 `BlockSlabRegion`s and
/// adaptable to `transport::DirectPeerPool` in cluster agents.
pub trait ShardTransport: SlabShardIo {
    /// Bind local writes to the same projected allocation state as retirement.
    fn bind_allocations(&self, _cas: std::sync::Arc<super::CasIndex>) {}

    /// Drop a fragment on a disk of this node. No message asks another node to.
    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabRef, shard_index: u8) -> Result<u64>;

    /// The members' disks as the ordered membership lists them: a disk of a
    /// member is reached at that member's address.
    fn name_disks(&self, _disks: &BTreeMap<ReplicaId, Disks>) {}

    /// Whether `replica` names a disk of this node.
    fn is_local_disk(&self, replica: ReplicaId) -> bool {
        let _ = replica;
        false
    }

    /// Reconstruct `SlabLoc` + committed stripe offsets directly from shard segments
    /// held by `replica` for cold `StripeDir` failover recovery (`SF-27`).
    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
    ) -> Result<Option<SlabDescribePayload>> {
        let _ = (replica, slab_id);
        Ok(None)
    }

    /// The slabs `replica` holds a fragment of, above `after` in ascending order, at
    /// most one page. It finds candidates: what it does not name may still be there.
    fn list_slabs(&self, replica: ReplicaId, after: SlabRef) -> Result<Vec<SlabRef>> {
        let _ = (replica, after);
        Ok(Vec::new())
    }

    /// Fast health hint so readers can bypass known-unhealthy peers without waiting for timeout.
    fn is_healthy(&self, replica: ReplicaId) -> bool {
        let _ = replica;
        true
    }

    /// Enumerate local physical slab shards for scrubbing and status telemetry.
    fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        Ok(Vec::new())
    }
}
