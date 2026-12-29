#![forbid(unsafe_code)]
//! 2-Tier Asymmetric Replication engine:
//!
//! - **Tier 1 (Hot Approval Journal + B+Tree Metadata)**:
//!   - [`ReplState`], [`ReplMeta`] (`\x80repl/` metadata)
//!   - [`ReplicatedLog`] & [`ApprovalApplyPort`] (the approval journal as the single replicated-log
//!     authority; commit, truncation of the uncommitted suffix, and the one shipping read path)
//!   - [`CatchupLog`] (bounded BLAKE3-framed archive of committed entries derived from the journal)
//!   - [`QuorumCoordinator`] (`r - 1` persistent bounded peer-sender threads, quorum-before-visible,
//!     stale-term fencing, `LogGap` backfill, `read_fence`)
//!   - [`ReplicaApplier`] (deterministic follower `QuorumReplica` with Raft log matching, per-term
//!     vote exclusivity, `catch_up_from`, term claim and verified leadership attachment)
//! - **Tier 2 (`SlabFabric` Adaptive `1x / RS / LRC` + Self-Healing)**:
//!   - [`SlabFabric`] (`FastCDC` + `BLAKE3-256` `CAS` + `Zstd` delta + adaptive `RS`/`LRC` stripes)
//!   - [`SelfHealer`] (3 safety brakes: down-node ratio breaker, grace window w/ immediate bit-rot heal,
//!     token-bucket byte-rate throttle)

mod applier;
pub use applier::{CheckpointRows, PROOF_KEY};
mod catchup;
mod election;
#[cfg(feature = "tier2-slab")]
mod healer;
mod leader_match;
mod log;
mod multi_shard;
#[cfg(feature = "tier2-slab")]
mod placement_policy;
mod quorum;
#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub mod simulation;
#[cfg(all(debug_assertions, feature = "test-diagnostics"))]
pub use quorum::{Network, Timer};
#[cfg(feature = "tier2-slab")]
pub mod slab;
mod state;
#[cfg(any(test, feature = "test-diagnostics"))]
mod trace;

#[cfg(test)]
pub(crate) mod test_support;

use std::time::Duration;

/// Canonical writer admission timeout for synchronous metadata transactions inside `replication`.
pub(crate) const WRITE_WAIT: Duration = Duration::from_secs(2);

pub use applier::{CatchupReport, ReplicaApplier, StepDownHook};
pub use catchup::{CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, FetchSlice};
pub use contracts::replication::AutoSealStats;
pub use election::{
    ElectionTimer, LeaderPresence, VoteDecision, VoteTally, VoteTallyOutcome,
    evaluate_vote_request, random_election_timeout,
};
#[cfg(feature = "tier2-slab")]
pub use healer::{Clock, REBALANCE_BYTES_PER_MBPS, RebalanceThrottle, SelfHealer, SystemClock};
pub use log::{ApprovalApplyPort, BodyProof, BodyRefusal, ReplicatedLog, RoutedShardItem};
pub use multi_shard::{MultiShardQuorumReplica, derive_shard_group_id};
#[cfg(feature = "tier2-slab")]
pub use placement_policy::placement_policy_from_record;
pub use quorum::{BatchGuard, QuorumConfig, QuorumCoordinator, QuorumPeer};
#[cfg(feature = "tier2-slab")]
pub use slab::{
    BlockDiskEntry, BlockTransport, DiskFencedHook, ErasureProfile, LocalSlabShard, MemberProof,
    ProbedStripe, ReadCache, ReconstructedStripe, SegmentHeader, ShardAppendItem, ShardProbeState,
    ShardTransport, SlabConfig, SlabFabric, SlabStats, StripeDir, StripeHeader, StripeRecord,
};
pub use state::{META_KEY, ReplMeta, ReplState};
