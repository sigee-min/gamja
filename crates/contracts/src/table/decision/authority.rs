//! Authority tuple shared by transaction decisions and branch placements.
use crate::replication::{AuthorityTerm, ReplicaGroupId};
use model::Result;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionAuthority {
    pub group: ReplicaGroupId,
    pub term: AuthorityTerm,
}

impl DecisionAuthority {
    pub(super) fn validate(self) -> Result<()> {
        self.group.validate()?;
        self.term.validate()
    }
}
