//! Durable container state and side-effect-free lifecycle decisions.
use super::active::ContainerRecord;
use contracts::{
    containers::{BucketLifecycle, Kind},
    table::decision::Outcome,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum ContainerPhase {
    Creating,
    Reserved,
    Active,
    Deleting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RecoveryPass {
    Active,
    Creating,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reservation {
    Create,
    Delete,
    Policy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Publication {
    Bind,
    Restore,
    Discard,
    Retire,
}

impl Reservation {
    pub(super) fn reserve(self, current: Option<ContainerPhase>) -> Option<ContainerPhase> {
        use ContainerPhase::*;
        match (self, current) {
            (Self::Create, None) | (Self::Delete | Self::Policy, Some(Active)) => Some(Reserved),
            (Self::Create, Some(_))
            | (Self::Delete | Self::Policy, None | Some(Creating | Reserved | Deleting)) => None,
        }
    }

    pub(super) fn finish(self, current: ContainerPhase, outcome: Outcome) -> Option<Publication> {
        match current {
            ContainerPhase::Creating | ContainerPhase::Active | ContainerPhase::Deleting => None,
            ContainerPhase::Reserved => Some(match (self, outcome) {
                (Self::Create, Outcome::Commit) => Publication::Bind,
                (Self::Create, Outcome::Abort) => Publication::Discard,
                (Self::Delete, Outcome::Commit) => Publication::Retire,
                // Both policy outcomes restore the same parent after table projection.
                (Self::Delete, Outcome::Abort)
                | (Self::Policy, Outcome::Abort | Outcome::Commit) => Publication::Restore,
            }),
        }
    }
}

impl ContainerPhase {
    // Serde's externally tagged enum also accepts {"active":null}. The
    // durable field has always been a string, so narrow the input first.
    pub(super) fn decode<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Self, D::Error> {
        use serde::de::IntoDeserializer;
        Self::deserialize(<&str>::deserialize(d)?.into_deserializer())
    }

    pub(super) fn recovery_pass(self) -> Result<RecoveryPass> {
        match self {
            Self::Active => Ok(RecoveryPass::Active),
            Self::Creating => Ok(RecoveryPass::Creating),
            Self::Reserved | Self::Deleting => {
                Err(Error::corruption("invalid active container phase"))
            }
        }
    }

    pub(super) fn activate(self) -> Result<Self> {
        match self {
            Self::Creating => Ok(Self::Active),
            Self::Active | Self::Reserved => {
                Err(Error::Conflict("container name is reserved".into()))
            }
            Self::Deleting => Err(Error::Conflict(
                "container is currently retiring; retry after cleanup completes".into(),
            )),
        }
    }

    pub(super) fn delete(self) -> Result<Self> {
        match self {
            Self::Active => Ok(Self::Deleting),
            Self::Creating | Self::Reserved | Self::Deleting => {
                Err(Error::Conflict("retirement incarnation changed".into()))
            }
        }
    }

    pub(super) fn check_branch_create(self) -> Result<()> {
        match self {
            Self::Deleting => Err(Error::DatasetRetiring),
            Self::Active | Self::Creating | Self::Reserved => Ok(()),
        }
    }
}

impl ContainerRecord {
    pub(super) fn matches_identity(&self, kind: Kind, name: &str) -> bool {
        let c = &self.container;
        c.kind == kind && c.name == name && c.id == name
    }

    pub(super) fn bucket_lifecycle(self, name: &str) -> Result<BucketLifecycle> {
        if !self.matches_identity(Kind::Bucket, name) {
            return Err(Error::corruption("invalid bucket lifecycle identity"));
        }
        Ok(match self.phase {
            ContainerPhase::Active => BucketLifecycle::Active(self.container),
            ContainerPhase::Reserved => BucketLifecycle::Reserved(self.container),
            ContainerPhase::Deleting => BucketLifecycle::Absent {
                retired_through: self.container.revision,
            },
            // A pending create can still publish this revision.
            ContainerPhase::Creating => BucketLifecycle::Absent {
                retired_through: self.container.revision.saturating_sub(1),
            },
        })
    }
}
