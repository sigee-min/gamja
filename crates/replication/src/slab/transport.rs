//! Pluggable shard transport ([`ShardTransport`]) for embedded `BlockContainer` and cluster peers.
#![forbid(unsafe_code)]

use super::format::{SegmentHeader, SlabDescribePayload};
use contracts::{
    replication::ReplicaId,
    slab::{SlabId, SlabShardIo},
};
use model::{Error, Result};
use std::path::PathBuf;

pub use contracts::slab::SlabAppendItem as ShardAppendItem;

/// Physical shard segment discovered on local block storage by [`ShardTransport::list_local_shards`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSlabShard {
    pub replica: ReplicaId,
    pub slab_id: SlabId,
    pub shard_index: u8,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub modified_ms: u64,
}

/// Transport abstraction for appending and `1-hop` range-reading slab shards.
///
/// Implemented locally by [`super::BlockTransport`] over Region 4 `BlockSlabRegion`s and
/// adaptable to `transport::DirectPeerPool` in cluster agents.
pub trait ShardTransport: SlabShardIo {
    /// Reconstruct `SlabLoc` + committed stripe offsets directly from shard segments
    /// held by `replica` for cold `StripeDir` failover recovery (`SF-27`).
    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        let _ = (replica, slab_id);
        Ok(None)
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

    /// Read and decode the leading [`SegmentHeader`] from a local shard.
    fn read_local_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<SegmentHeader> {
        let _ = (replica, slab_id, shard_index);
        Err(Error::NotFound)
    }
}
