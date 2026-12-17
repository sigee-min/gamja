use crate::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Raft-lite leader election vote request (`POST /v1/ctrl/consensus/vote`, `PeerRole::Controller` only).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteRequest {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
    pub candidate: ReplicaId,
    pub last_order: u64,
    pub last_term: AuthorityTerm,
}

impl VoteRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()?;
        self.candidate.validate()?;
        if (self.last_order == 0) != (self.last_term == AuthorityTerm::ZERO)
            || self.last_term > self.term
        {
            return Err(Error::InvalidArgument(
                "invalid consensus vote log cursor or term".into(),
            ));
        }
        Ok(())
    }
}

/// Raft-lite leader election vote reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoteReply {
    pub term: AuthorityTerm,
    pub granted: bool,
}

/// Leader heartbeat & commit notification (`POST /v1/ctrl/consensus/heartbeat`, `PeerRole::Controller` only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusHeartbeat {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
    pub leader: ReplicaId,
    pub leader_commit: u64,
    /// Term of the leader's log entry at `leader_commit`. A follower advances its commit index
    /// only when its own entry at `leader_commit` carries this term (Raft §5.3 Log Matching).
    pub leader_commit_term: AuthorityTerm,
    pub leader_addr: String,
}

impl ConsensusHeartbeat {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()?;
        self.leader.validate()?;
        if (self.leader_commit == 0) != (self.leader_commit_term == AuthorityTerm::ZERO)
            || self.leader_commit_term > self.term
        {
            return Err(Error::InvalidArgument(
                "invalid consensus heartbeat commit cursor".into(),
            ));
        }
        if self.leader_addr.is_empty() || self.leader_addr.len() > 256 {
            return Err(Error::InvalidArgument(
                "invalid consensus heartbeat leader_addr".into(),
            ));
        }
        Ok(())
    }
}

/// Follower acknowledgment to `ConsensusHeartbeat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusHeartbeatReply {
    pub term: AuthorityTerm,
    /// Follower's last durable log cursor; the leader repairs the follower when this cursor is
    /// behind its own log or names an entry whose term disagrees with the leader's log.
    pub durable_order: u64,
    pub durable_term: AuthorityTerm,
}

/// Ask the known leader to confirm a fresh Raft ReadIndex on behalf of a follower.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadIndexRequest {
    pub group: ReplicaGroupId,
    /// Remaining caller budget in milliseconds; capped by the receiver's local read budget.
    pub timeout_ms: u64,
}

impl ReadIndexRequest {
    pub fn validate(&self) -> Result<()> {
        self.group.validate()?;
        if self.timeout_ms == 0 {
            return Err(Error::InvalidArgument(
                "ReadIndex deadline exhausted".into(),
            ));
        }
        Ok(())
    }
}

/// A commit index recorded before a successful same-term heartbeat quorum round.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadIndexReply {
    pub term: AuthorityTerm,
    pub read_index: u64,
}

/// Structured redirect / fail-closed payload returned by non-leader or quorum-less controllers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaderRedirect {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader_id: Option<ReplicaId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader_addr: Option<String>,
    pub term: AuthorityTerm,
    pub message: String,
}

