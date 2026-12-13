use contracts::replication::AuthorityTerm;

/// The longest log prefix this replica has proven identical to the leader of `term`.
///
/// A leader's commit index is only safe to adopt within this prefix: below it every entry is the
/// leader's own, so committing there can never make a deposed entry visible.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct LeaderMatch {
    term: AuthorityTerm,
    order: u64,
}

impl LeaderMatch {
    pub(super) fn record(&mut self, term: AuthorityTerm, order: u64) {
        if self.term != term {
            *self = Self { term, order };
        } else {
            self.order = self.order.max(order);
        }
    }

    pub(super) fn through(self, term: AuthorityTerm, leader_commit: u64) -> Option<u64> {
        (self.term == term).then(|| leader_commit.min(self.order))
    }
}
