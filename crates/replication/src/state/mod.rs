//! Durable Tier 1 replication metadata (`\x80repl/meta/v1`) and pending slab shard
//! deletions (`\x80repl/pending-shard-delete/v1/`) persisted inside `volume::Store`.
//!
//! All keys live under `b"\x80repl/"`, which is preserved untouched by logical GC
//! rewrites (`crates/pool/src/gc/rewrite.rs`).

mod codec;
mod pending_delete;
mod store;

#[cfg(test)]
mod tests;

pub use store::ReplState;

use contracts::{
    replication::{AuthorityTerm, MAX_SHARDS_PER_STRIPE, ReplicaGroupId, ReplicaId},
    slab::SlabId,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

pub const META_KEY: &[u8] = b"\x80repl/meta/v1";
pub const PENDING_SHARD_DELETE_PREFIX: &[u8] = contracts::storage::PENDING_SHARD_DELETE_KEY_PREFIX;
pub const PENDING_SHARD_DELETE_COUNT_KEY: &[u8] =
    contracts::storage::PENDING_SHARD_DELETE_COUNT_KEY;
/// Exclusive upper bound for [`PENDING_SHARD_DELETE_PREFIX`] (`b'/' + 1 == b'0'`).
pub(super) const PENDING_SHARD_DELETE_PREFIX_END: &[u8] = b"\x80repl/pending-shard-delete/v10";

const _: () = {
    assert!(PENDING_SHARD_DELETE_PREFIX.len() == PENDING_SHARD_DELETE_PREFIX_END.len());
    let last = PENDING_SHARD_DELETE_PREFIX.len() - 1;
    let mut i = 0;
    while i < last {
        assert!(PENDING_SHARD_DELETE_PREFIX[i] == PENDING_SHARD_DELETE_PREFIX_END[i]);
        i += 1;
    }
    assert!(PENDING_SHARD_DELETE_PREFIX[last] + 1 == PENDING_SHARD_DELETE_PREFIX_END[last]);
};
pub const META_CODEC_MAGIC: &[u8; 4] = &model::binary::Magic::ReplicationMeta.as_4();
pub const META_BINARY_BYTES: usize =
    4 + 2 + 16 + 16 + 8 + 8 + 8 + 16 + model::binary::BLAKE3_TRAILER_LEN;
pub const PENDING_DELETE_CODEC_MAGIC: &[u8; 4] =
    &model::binary::Magic::ReplicationPendingDelete.as_4();
pub const PENDING_DELETE_BINARY_BYTES: usize =
    4 + 2 + 8 + 1 + 16 + 8 + 8 + 1 + 8 + model::binary::BLAKE3_TRAILER_LEN;
pub const MAX_PENDING_DELETE_BYTES: usize = 4 * 1024;
pub const MAX_PENDING_DELETE_SCAN_LIMIT: usize = 4096;

pub(super) const PENDING_DELETE_CODEC_VERSION: u16 = 2;
pub(super) const PENDING_DELETE_KEY_BYTES: usize =
    contracts::storage::PENDING_SHARD_DELETE_KEY_BYTES;

/// Reason an obsolete Tier 2 slab shard was queued for grace-windowed deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanReason {
    /// `SelfHealer` relocated the shard to a replacement failure-domain target.
    HealerRelocated,
    /// Online GC or an operator retired the parent slab.
    StripeRetired,
    /// A newer healed location superseded this shard placement.
    ManifestSuperseded,
    /// Local reverse-scrub detected an aged unreferenced shard.
    ReverseScrub,
}

/// Durable entry in `\x80repl/pending-shard-delete/v1/` deferring `delete_shard`
/// until `grace_until_ms` so in-flight readers referencing prior slab locations complete cleanly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingShardDelete {
    pub slab_id: SlabId,
    pub shard_index: u8,
    pub target_replica: ReplicaId,
    pub enqueued_at_ms: u64,
    pub grace_until_ms: u64,
    pub reason: OrphanReason,
}

impl PendingShardDelete {
    pub fn validate(&self) -> Result<()> {
        if self.slab_id.0 == 0 {
            return Err(Error::InvalidArgument(
                "pending shard delete slab_id must be nonzero".into(),
            ));
        }
        if usize::from(self.shard_index) >= MAX_SHARDS_PER_STRIPE {
            return Err(Error::InvalidArgument(
                "pending shard delete shard_index exceeds stripe limit".into(),
            ));
        }
        self.target_replica.validate()?;
        if self.grace_until_ms < self.enqueued_at_ms {
            return Err(Error::InvalidArgument(
                "pending shard delete grace_until_ms precedes enqueued_at_ms".into(),
            ));
        }
        Ok(())
    }
}

/// Canonical lexicographic key for `\x80repl/pending-shard-delete/v1/` entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingShardDeleteKey {
    pub(crate) slab_id: SlabId,
    pub(crate) shard_index: u8,
    pub(crate) target_replica: ReplicaId,
}

impl PendingShardDeleteKey {
    fn sort_tuple(self) -> (u64, u8, [u8; 16]) {
        (self.slab_id.0, self.shard_index, self.target_replica.0)
    }
}

impl Ord for PendingShardDeleteKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.sort_tuple().cmp(&other.sort_tuple())
    }
}

impl PartialOrd for PendingShardDeleteKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl From<PendingShardDelete> for PendingShardDeleteKey {
    fn from(entry: PendingShardDelete) -> Self {
        Self {
            slab_id: entry.slab_id,
            shard_index: entry.shard_index,
            target_replica: entry.target_replica,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct StoredPendingShardDelete {
    pub(super) entry: PendingShardDelete,
    pub(super) shard_bytes: u64,
}

/// Durable Tier 1 replica authority and commit cursor stored at [`META_KEY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplMeta {
    pub version: u16,
    pub group: ReplicaGroupId,
    pub replica: ReplicaId,
    /// Strictly monotonic fsynced authority fencing term (`0` only before first term).
    pub current_term: AuthorityTerm,
    /// Highest quorum-committed approval order persisted in `Store` metadata.
    pub committed_order: u64,
    /// Authority term of `committed_order` (`ZERO` iff `committed_order == 0`).
    pub committed_term: AuthorityTerm,
    /// The single candidate this replica granted leadership of `current_term` to (itself when it
    /// claimed the term). Cleared whenever `current_term` advances; never reassigned within a term,
    /// so at most one candidate can gather a quorum of grants per term.
    pub voted_for: Option<ReplicaId>,
}

impl ReplMeta {
    pub const VERSION: u16 = 2;

    /// Advance `current_term` to `term` if strictly higher, clearing the per-term vote.
    /// Returns whether the term changed.
    pub(crate) fn observe_term(&mut self, term: AuthorityTerm) -> bool {
        if term > self.current_term {
            self.current_term = term;
            self.voted_for = None;
            true
        } else {
            false
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != Self::VERSION {
            return Err(Error::Corruption(
                "unsupported replication metadata version".into(),
            ));
        }
        self.group.validate()?;
        self.replica.validate()?;
        if let Some(candidate) = self.voted_for {
            candidate.validate()?;
        }
        if (self.voted_for.is_some() && self.current_term == AuthorityTerm::ZERO)
            || (self.committed_order == 0) != (self.committed_term == AuthorityTerm::ZERO)
            || self.committed_term > self.current_term
        {
            return Err(Error::Corruption(
                "inconsistent replication metadata term or commit cursor".into(),
            ));
        }
        Ok(())
    }
}
