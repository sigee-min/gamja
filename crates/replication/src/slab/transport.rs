//! Pluggable shard transport ([`ShardTransport`]) for embedded `BlockContainer` and cluster peers.
#![forbid(unsafe_code)]

use super::format::{SegmentHeader, SlabDescribePayload};
use contracts::{
    replication::ReplicaId,
    slab::{SlabAppendItem, SlabId},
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
pub trait ShardTransport: Send + Sync {
    /// Atomically initialize [`SegmentHeader`] on first write (when slot len == 0) and
    /// append self-describing `stripe_header` + `data`, returning the byte offset where `data` begins.
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64>;

    /// Coalesced batch append of shard stripes, returning `data` byte offsets in input order.
    fn append_batch(&self, items: &[SlabAppendItem<'_>]) -> Result<Vec<u64>> {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(self.append_stripe(
                item.replica,
                item.slab_id,
                item.shard_index,
                item.segment_header,
                item.stripe_header,
                item.data,
            )?);
        }
        Ok(out)
    }

    /// Direct `1-hop` exact byte-range read from `(replica, slab_id, shard_index)`.
    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>>;

    /// Overwrite damaged shard bytes in-place at `offset` (`sync_data()`) after EC verification.
    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()>;

    /// Delete a retired slab shard segment (idempotent).
    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()>;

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
