//! Single pure authority for Tier 1 replica group term and Primary leadership acceptance rules.
//!
//! Shared identically by `/v1/ctrl/heartbeat` admission (`api::heartbeat`) and Raft
//! state-machine apply (`store::apply::agents`) so both paths enforce identical fencing,
//! bootstrap, recovery, and equal-term handoff rules.

use contracts::{
    controller::ReplicaGroupRecord,
    replication::{AuthorityTerm, ReplicaId, ReplicaRole},
};
use std::cmp::Ordering;

/// Pure decision produced when evaluating a replica's reported `(role, term)` against an
/// existing [`ReplicaGroupRecord`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrimaryClaimOutcome {
    /// Reported role is not `ReplicaRole::Primary`; no primary leadership change applies.
    NotPrimary,
    /// Reported `Primary` is the current group leader at the exact current group term.
    AcceptCurrentLeader,
    /// Reported `Primary` at the exact group term may take over leadership because
    /// no promotion occurred yet (`last_promotion_ms == 0`) and the prior leader is now a `Follower`.
    PromoteEqualTermHandoff,
    /// Reported `Primary` at the exact group term is a rival while the current leader remains active.
    DemoteRivalPrimary,
    /// Reported `Primary` carries a stale (`< grp.term`) or rogue higher (`> grp.term`) term
    /// and must be demoted to `Follower` and `NodeState::Fenced`.
    FenceStaleOrRoguePrimary,
}

/// Pure, I/O-free term and primary-claim policy shared between API admission and Raft apply.
pub(crate) struct ReplicaTermPolicy;

impl ReplicaTermPolicy {
    /// Maximum term accepted for a group heartbeat (`existing_group.term`, or `max(cluster_epoch, 1)`
    /// before the group record exists).
    pub(crate) fn authorized_term(
        existing_group: Option<&ReplicaGroupRecord>,
        cluster_epoch: u64,
    ) -> AuthorityTerm {
        existing_group.map_or_else(|| AuthorityTerm(cluster_epoch.max(1)), |g| g.term)
    }

    /// Returns `true` when `reported_term` does not exceed the controller-authorized ceiling.
    pub(crate) fn is_heartbeat_term_authorized(
        existing_group: Option<&ReplicaGroupRecord>,
        cluster_epoch: u64,
        reported_term: AuthorityTerm,
    ) -> bool {
        reported_term <= Self::authorized_term(existing_group, cluster_epoch)
    }

    /// Initial term assigned when a `Primary` bootstraps a previously unknown replica group.
    pub(crate) fn bootstrap_term(reported_term: AuthorityTerm) -> AuthorityTerm {
        if reported_term.0 == 0 {
            AuthorityTerm(1)
        } else {
            reported_term
        }
    }

    /// Returns `true` when a previously `Fenced` replica reporting `Active` may clear its fence.
    pub(crate) fn can_clear_fenced(
        existing_group: Option<&ReplicaGroupRecord>,
        replica_id: ReplicaId,
        reported_role: ReplicaRole,
        reported_term: AuthorityTerm,
    ) -> bool {
        existing_group.is_none_or(|g| {
            reported_term >= g.term
                && (reported_role == ReplicaRole::Follower || replica_id == g.leader_replica)
        })
    }

    /// Evaluate a replica's `(reported_role, reported_term)` claim against `grp`.
    pub(crate) fn evaluate_primary_claim(
        grp: &ReplicaGroupRecord,
        replica_id: ReplicaId,
        reported_role: ReplicaRole,
        reported_term: AuthorityTerm,
        current_leader_is_follower: bool,
    ) -> PrimaryClaimOutcome {
        if reported_role != ReplicaRole::Primary {
            return PrimaryClaimOutcome::NotPrimary;
        }
        match reported_term.cmp(&grp.term) {
            Ordering::Less | Ordering::Greater => PrimaryClaimOutcome::FenceStaleOrRoguePrimary,
            Ordering::Equal => {
                if replica_id == grp.leader_replica {
                    PrimaryClaimOutcome::AcceptCurrentLeader
                } else if grp.last_promotion_ms == 0 && current_leader_is_follower {
                    PrimaryClaimOutcome::PromoteEqualTermHandoff
                } else {
                    PrimaryClaimOutcome::DemoteRivalPrimary
                }
            }
        }
    }

    /// Effective durable role derived from [`Self::evaluate_primary_claim`].
    pub(crate) fn effective_role(
        existing_group: Option<&ReplicaGroupRecord>,
        replica_id: ReplicaId,
        reported_role: ReplicaRole,
        reported_term: AuthorityTerm,
        current_leader_is_follower: bool,
    ) -> ReplicaRole {
        let Some(grp) = existing_group else {
            return reported_role;
        };
        match Self::evaluate_primary_claim(
            grp,
            replica_id,
            reported_role,
            reported_term,
            current_leader_is_follower,
        ) {
            PrimaryClaimOutcome::DemoteRivalPrimary
            | PrimaryClaimOutcome::FenceStaleOrRoguePrimary => ReplicaRole::Follower,
            PrimaryClaimOutcome::NotPrimary
            | PrimaryClaimOutcome::AcceptCurrentLeader
            | PrimaryClaimOutcome::PromoteEqualTermHandoff => reported_role,
        }
    }
}

