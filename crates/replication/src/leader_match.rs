use contracts::replication::{AuthorityTerm, ReplicaId};

/// The longest log prefix this replica has proven identical to the leader of `term`.
///
/// A leader's commit index is only safe to adopt within this prefix: below it every entry is the
/// leader's own, so committing there can never make a deposed entry visible.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct LeaderMatch {
    leader: Option<ReplicaId>,
    term: AuthorityTerm,
    order: u64,
}

impl LeaderMatch {
    pub(super) fn record(&mut self, term: AuthorityTerm, leader: ReplicaId, order: u64) {
        if self.term != term || self.leader != Some(leader) {
            *self = Self {
                term,
                leader: Some(leader),
                order,
            };
        } else {
            self.order = self.order.max(order);
        }
    }

    pub(super) fn truncate(&mut self, order: u64) {
        self.order = self.order.min(order);
    }

    pub(super) fn through(
        self,
        term: AuthorityTerm,
        leader: ReplicaId,
        leader_commit: u64,
    ) -> Option<u64> {
        (self.term == term && self.leader == Some(leader)).then(|| leader_commit.min(self.order))
    }
}
