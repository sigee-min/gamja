//! Pluggable shard transport ([`ShardTransport`]) for embedded `BlockContainer` and cluster peers.
#![forbid(unsafe_code)]

use super::format::SlabDescribePayload;
use contracts::{
    replication::{Disks, ReplicaId},
    slab::{SlabRef, SlabShardIo},
};
use model::{Error, Result};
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

/// What one disk says about a slab to a background asker.
#[derive(Clone, Debug)]
pub struct Survey {
    /// The node has projected the seal: no stripe can be added on it any more.
    pub sealed: bool,
    pub found: Option<SlabDescribePayload>,
}

#[derive(Clone, Debug)]
#[expect(clippy::large_enum_variant, reason = "a reply, moved once")]
pub enum Answer {
    /// The node serves as many background describes as it takes at once. It
    /// says nothing about the disk or the slab.
    Busy,
    Held(Survey),
}

impl Answer {
    /// The wire reply: one state byte, then the description if there is one.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let Self::Held(survey) = self else {
            return Ok(vec![0]);
        };
        let mut out = vec![1 + u8::from(survey.sealed)];
        if let Some(found) = &survey.found {
            out.extend(found.encode()?);
        }
        Ok(out)
    }

    pub fn decode(raw: &[u8]) -> Result<Self> {
        let bad = || Error::corruption("bad slab survey reply");
        let (&state, rest) = raw.split_first().ok_or_else(bad)?;
        let sealed = match state {
            0 if rest.is_empty() => return Ok(Self::Busy),
            1 => false,
            2 => true,
            _ => return Err(bad()),
        };
        let found = (!rest.is_empty())
            .then(|| SlabDescribePayload::decode(rest))
            .transpose()?;
        Ok(Self::Held(Survey { sealed, found }))
    }
}

/// A member proof that met a busy node: it is tried again, not refused.
pub(super) const BUSY: &str = "a holder is busy; retry";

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

    /// [`Self::describe_slab`] for background work, which a busy node turns away
    /// and which also learns whether the slab is sealed there. A transport that
    /// cannot tell answers unsealed.
    fn survey_slab(&self, replica: ReplicaId, slab_id: SlabRef) -> Result<Answer> {
        let found = self.describe_slab(replica, slab_id)?;
        let sealed = false;
        Ok(Answer::Held(Survey { sealed, found }))
    }

    /// What `replica` holds of the slab, asked by the background route when
    /// `background` is set: a busy node is then an error to retry.
    fn described(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
        background: bool,
    ) -> Result<Option<SlabDescribePayload>> {
        if !background {
            return self.describe_slab(replica, slab_id);
        }
        match self.survey_slab(replica, slab_id)? {
            Answer::Held(survey) => Ok(survey.found),
            Answer::Busy => Err(Error::Conflict(BUSY.into())),
        }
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
