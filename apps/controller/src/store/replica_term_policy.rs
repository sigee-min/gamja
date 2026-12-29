//! A controller observes a lane winner. It cannot assign a data term.
use contracts::{
    controller::ReplicaGroupRecord,
    replication::{AuthorityTerm, ElectionReport, ReplicaId, ReplicaRole},
};
pub(crate) struct ReplicaTermPolicy;
impl ReplicaTermPolicy {
    pub(crate) fn accepts(
        group: Option<&ReplicaGroupRecord>,
        leader: ReplicaId,
        term: AuthorityTerm,
    ) -> bool {
        term != AuthorityTerm::ZERO
            && group.is_none_or(|g| term > g.term || (term == g.term && leader == g.leader_replica))
    }
    /// The decided group row refutes this claim: an older term, or a second
    /// leader in the decided term. A claim that is merely newer is not refuted.
    pub(crate) fn superseded(
        group: &ReplicaGroupRecord,
        replica: ReplicaId,
        role: ReplicaRole,
        term: AuthorityTerm,
    ) -> bool {
        term < group.term
            || (role == ReplicaRole::Primary
                && term == group.term
                && replica != group.leader_replica)
    }
    pub(crate) fn confirmed(
        report: &ElectionReport,
        votes: &std::collections::BTreeSet<ReplicaId>,
    ) -> bool {
        let cfg = &report.configuration;
        cfg.validate().is_ok()
            && cfg.is_voter(report.leader)
            && votes.contains(&report.leader)
            && cfg.has_quorum(votes)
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
}
