//! Durable Tier 1 replication metadata (`\x80repl/meta/v1`) persisted inside `volume::Store`.
//!
//! All keys live under `b"\x80repl/"`, which is preserved untouched by logical GC
//! rewrites (`crates/pool/src/gc/rewrite.rs`).

mod codec;
mod store;

#[cfg(test)]
mod tests;

pub(crate) use store::Installed;
pub use store::ReplState;

use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

pub const META_KEY: &[u8] = b"\x80repl/meta/v1";
pub const META_CODEC_MAGIC: &[u8; 4] = &model::binary::Magic::ReplicationMeta.as_4();
pub const META_BINARY_BYTES: usize =
    4 + 2 + 16 + 16 + 8 + 8 + 8 + 16 + 16 + model::binary::BLAKE3_TRAILER_LEN;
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
    /// A vote may go to a losing candidate. Only the elected sender binds the log.
    pub leader: Option<ReplicaId>,
}

impl ReplMeta {
    pub const VERSION: u16 = 3;

    /// Advance `current_term` to `term` if strictly higher, clearing the per-term vote.
    /// Returns whether the term changed.
    pub(crate) fn observe_term(&mut self, term: AuthorityTerm) -> bool {
        if term > self.current_term {
            self.current_term = term;
            self.voted_for = None;
            self.leader = None;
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
        if let Some(leader) = self.leader {
            leader.validate()?;
        }
        if (self.voted_for.or(self.leader).is_some() && self.current_term == AuthorityTerm::ZERO)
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
