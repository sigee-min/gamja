//! Test-only bridge from replication identities to the process-local recorder.
use crate::QuorumCoordinator;
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use volume::durability::Scope;
pub(crate) use volume::durability::{
    Context, Failure, Span, Stage, current, report, start, start_for,
};

impl QuorumCoordinator {
    pub(crate) fn trace_round(&self, order: u64, read: bool) -> Scope {
        Context {
            group: self.group().0,
            peer: self.replica().0,
            term: self.term().get(),
            order,
            read,
            round: 0,
        }
        .new_round()
        .enter()
    }
}

pub(crate) struct ApplyProbe {
    scope: Scope,
    waiting: Span,
}

impl ApplyProbe {
    pub(crate) fn wait(
        group: ReplicaGroupId,
        peer: ReplicaId,
        term: AuthorityTerm,
        order: u64,
        read: bool,
    ) -> Self {
        let scope = Context {
            group: group.0,
            peer: peer.0,
            term: term.get(),
            order,
            read,
            round: 0,
        }
        .incoming();
        Self {
            scope,
            waiting: start(Stage::ApplyWait),
        }
    }

    pub(crate) fn acquired(self) -> (Span, Scope) {
        drop(self.waiting);
        (start(Stage::ApplyHold), self.scope)
    }
}
