//! Server-side `/v1/slab/*` handler backed by embedded [`replication::slab::BlockTransport`].

use contracts::{
    replication::ReplicaId,
    slab::{SlabAppendItem, SlabId, SlabShardIo},
};
use model::Result;
use replication::slab::ShardTransport;
use std::sync::Arc;
use transport::SlabRpcHandler;

/// Server-side `/v1/slab/*` handler backed by local shard transports.
pub struct SlabRpcService {
    local: Arc<dyn ShardTransport>,
}

impl SlabRpcService {
    pub fn new(local: Arc<dyn ShardTransport>) -> Self {
        Self { local }
    }
}

impl SlabShardIo for SlabRpcService {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        self.local.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )
    }

    fn append_batch(&self, items: &[SlabAppendItem<'_>]) -> Result<Vec<u64>> {
        self.local.append_batch(items)
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.local
            .read_range(replica, slab_id, shard_index, offset, len)
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.local
            .repair_range(replica, slab_id, shard_index, offset, data)
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.local.delete_shard(replica, slab_id, shard_index)
    }
}

impl SlabRpcHandler for SlabRpcService {
    fn describe_slab(&self, replica: ReplicaId, slab_id: SlabId) -> Result<Vec<u8>> {
        match self.local.describe_slab(replica, slab_id)? {
            Some(payload) => payload.encode(),
            None => Ok(Vec::new()),
        }
    }
}
