use crate::write_identity::LogicalDecisionId;
use model::DatasetId;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Scope to which a [`super::QuotaRule`] applies.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum QuotaScope {
    Tenant(String),
    Bucket(String),
    Volume(String),
}

impl QuotaScope {
    pub fn tenant(id: impl Into<String>) -> Self {
        Self::Tenant(id.into())
    }

    pub fn bucket(id: impl Into<String>) -> Self {
        Self::Bucket(id.into())
    }

    pub fn volume(id: impl Into<String>) -> Self {
        Self::Volume(id.into())
    }
}

/// Authenticated attribution for one resource incarnation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnerBinding {
    pub tenant: String,
    pub dataset: DatasetId,
    pub incarnation: u128,
    pub catalog_revision: u64,
    pub owner_generation: u64,
}

/// Authority and policy observed at validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fence {
    pub route_generation: u64,
    pub term: u64,
    pub policy_revision: u64,
}

/// Immutable logical images and the scopes charged for one participant edit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contribution {
    pub decision: LogicalDecisionId,
    pub participant: u32,
    pub ordinal: u32,
    pub owner: OwnerBinding,
    pub scopes: BTreeSet<QuotaScope>,
    pub before: u64,
    pub after: u64,
}
