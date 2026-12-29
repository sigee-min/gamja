//! Tier 1 Quorum coordinator with `r - 1` persistent bounded peer-sender threads.
//!
//! Guarantees that a dead or slow minority replica never stalls quorum progress,
//! enforces strict monotonic authority terms on step-down, repairs lagging or divergent peers
//! on `LogGap` from [`super::ReplicatedLog`], and provides quorum `read_fence`.

mod coordinator;
mod dispatch;
mod state;
mod step_down;
mod worker;
#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub trait Timer {
    fn now(&self) -> u64;
    fn run_until(&self, deadline: u64);
}

#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub trait Network: Timer + std::fmt::Debug + Send + Sync {
    fn elected(&self, config: &QuorumConfig, log: &crate::ReplicatedLog);
    fn committed(&self, batch: &contracts::replication::ReplicatedBatch);
    fn send(&self, source: ReplicaId, peer: ReplicaId, deliver: Arc<dyn Fn(bool) + Send + Sync>);
}

pub use coordinator::QuorumCoordinator;
pub use state::BatchGuard;

use contracts::replication::{
    AuthorityTerm, MAX_REPLICAS_PER_GROUP, QuorumReplica, ReplicaGroupId, ReplicaId,
};
use model::{Error, Result};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

pub(super) const MAX_PEER_QUEUE: usize = 64;
pub(super) const MAX_LOG_GAP_BACKFILL_ROUNDS: usize = 64;
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for a Tier 1 Primary [`QuorumCoordinator`].
#[derive(Clone, Debug)]
pub struct QuorumConfig {
    pub group: ReplicaGroupId,
    pub replica: ReplicaId,
    pub(crate) term: AuthorityTerm,
    pub rpc_timeout: Duration,
    /// A named promotion: the preview passes a leader that is still heard.
    pub transfer: bool,
    #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
    pub network: Option<Arc<dyn Network>>,
}

impl QuorumConfig {
    pub fn new(group: ReplicaGroupId, replica: ReplicaId) -> Self {
        Self {
            group,
            replica,
            term: AuthorityTerm::ZERO,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            transfer: false,
            #[cfg(all(debug_assertions, feature = "test-diagnostics"))]
            network: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.replica.validate()?;
        if self.rpc_timeout.is_zero() {
            return Err(Error::InvalidArgument(
                "quorum rpc_timeout must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Canonical Tier 1 membership contract shared by election and [`QuorumCoordinator`]: the
    /// config is valid, there is room for a single additional replacement endpoint, and
    /// every peer is a distinct, valid, non-local replica whose client speaks for that replica.
    ///
    /// Only a member identified in the ordered configuration can count toward a quorum.
    pub fn validate_membership(&self, peers: &[QuorumPeer]) -> Result<()> {
        self.validate()?;
        if peers.len() > MAX_REPLICAS_PER_GROUP {
            return Err(Error::InvalidArgument(
                "too many endpoints for a voter set and its replacement".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        seen.insert(self.replica);
        for peer in peers {
            peer.replica.validate()?;
            if !seen.insert(peer.replica) {
                return Err(Error::InvalidArgument(
                    "duplicate or local replica ID in Tier 1 peer list".into(),
                ));
            }
            if peer.client.replica_id() != peer.replica {
                return Err(Error::InvalidArgument(
                    "QuorumPeer client replica_id disagrees with configured replica".into(),
                ));
            }
        }
        Ok(())
    }
}

/// One remote (or in-process) Tier 1 peer replica managed by [`QuorumCoordinator`].
#[derive(Clone)]
pub struct QuorumPeer {
    pub replica: ReplicaId,
    pub node: String,
    pub client: Arc<dyn QuorumReplica>,
}
