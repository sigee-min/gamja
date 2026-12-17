//! Controller leader-election timing SSOT (#901).
//!
//! Every timing knob on the controller Raft election path lives here: the heartbeat and
//! randomized election-timeout defaults, the election driver tick, the RequestVote round and
//! per-RPC timeouts, and the deterministic rank-ordered split-vote retry. The leader failover
//! SLO and the worst-case re-election bound derived from those values live here as well, and
//! `ControllerConfig::validate` rejects any configuration whose derived bound exceeds the SLO.
//!
//! Worst case from the instant the leader dies to a new leader being observable:
//!
//! ```text
//! detection    election_timeout_max + ELECTION_TICK   last contact <= death, timer <= max
//! round 1      VOTE_ROUND_TIMEOUT                     may split or be rejected
//! retry        split_vote_retry(group_size - 1)       rank-ordered, distinct per replica
//! retry wake   ELECTION_TICK                          driver tick after the retry expires
//! round 2      VOTE_ROUND_TIMEOUT                     lowest-rank live candidate wins
//! observation  ELECTION_TICK                          one driver/poll tick
//! ```
//!
//! With the defaults this is 2695 ms for 3 replicas and 2935 ms for 7 replicas.
//!
//! The rank-ordered retry replaces a random `[150, 450)` ms backoff: two survivors that split
//! a vote used to pick independent random retries and could split again, adding unbounded
//! extra rounds. Ranks are distinct, so the lowest-rank candidate always retries one slot
//! ahead of every other candidate and its RequestVote lands before the others fire.

use crate::config::ControllerConfig;
use contracts::replication::ReplicaId;
use model::{Error, Result};
use std::time::Duration;

/// Default leader heartbeat period.
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 300;
/// Default lower bound of the randomized follower election timeout (3 heartbeats).
pub const DEFAULT_ELECTION_TIMEOUT_MIN_MS: u64 = 900;
/// Default upper bound of the randomized follower election timeout (5 heartbeats).
pub const DEFAULT_ELECTION_TIMEOUT_MAX_MS: u64 = 1_500;
/// Controller leader failover SLO: leader death to a new observable leader.
pub const FAILOVER_SLO: Duration = Duration::from_secs(3);
/// Election/heartbeat driver polling tick.
pub const ELECTION_TICK: Duration = Duration::from_millis(25);
/// Deadline of one RequestVote fan-out round, measured from its start.
pub const VOTE_ROUND_TIMEOUT: Duration = Duration::from_millis(450);
/// Per-peer RequestVote RPC timeout; always within one vote round.
pub const VOTE_RPC_TIMEOUT: Duration = Duration::from_millis(350);
/// Fixed part of the post-round retry backoff for a candidate that heard from a live peer.
pub const SPLIT_VOTE_RETRY_BASE: Duration = Duration::from_millis(100);
/// Per-rank stagger of the retry backoff; larger than a controller-to-controller RTT.
pub const SPLIT_VOTE_RETRY_SLOT: Duration = Duration::from_millis(60);

const _: () = assert!(VOTE_RPC_TIMEOUT.as_millis() < VOTE_ROUND_TIMEOUT.as_millis());

/// Position of `replica` among all ensemble replica ids in ascending order.
pub fn replica_rank(cfg: &ControllerConfig, replica: ReplicaId) -> usize {
    cfg.peers.iter().filter(|p| p.replica_id < replica).count()
        + usize::from(cfg.replica_id < replica)
}

/// Deterministic backoff before a candidate of `rank` retries a split or rejected round.
pub fn split_vote_retry(rank: usize) -> Duration {
    SPLIT_VOTE_RETRY_BASE.saturating_add(
        SPLIT_VOTE_RETRY_SLOT.saturating_mul(u32::try_from(rank).unwrap_or(u32::MAX)),
    )
}

/// Retry backoff for this controller after a vote round that a live peer answered.
pub fn own_split_vote_retry(cfg: &ControllerConfig) -> Duration {
    split_vote_retry(replica_rank(cfg, cfg.replica_id))
}

/// Worst-case leader re-election time derived from `cfg` (see the module docs).
pub fn worst_case_failover(cfg: &ControllerConfig) -> Duration {
    let highest_rank = cfg.total_replicas().saturating_sub(1);
    Duration::from_millis(cfg.election_timeout_max_ms)
        .saturating_add(ELECTION_TICK)
        .saturating_add(VOTE_ROUND_TIMEOUT)
        .saturating_add(split_vote_retry(highest_rank))
        .saturating_add(ELECTION_TICK)
        .saturating_add(VOTE_ROUND_TIMEOUT)
        .saturating_add(ELECTION_TICK)
}

/// Validate heartbeat/election ordering and that the derived failover bound meets the SLO.
pub fn validate(cfg: &ControllerConfig) -> Result<()> {
    if cfg.heartbeat_interval_ms == 0
        || cfg.election_timeout_min_ms <= cfg.heartbeat_interval_ms
        || cfg.election_timeout_max_ms <= cfg.election_timeout_min_ms
    {
        return Err(Error::InvalidArgument(
            "invalid controller heartbeat/election timeout bounds".into(),
        ));
    }
    if worst_case_failover(cfg) > FAILOVER_SLO {
        return Err(Error::InvalidArgument(
            "controller election timing worst-case failover exceeds the leader failover SLO".into(),
        ));
    }
    Ok(())
}

