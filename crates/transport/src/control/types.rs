//! Off-path control DTOs for `gamja-controller:7443`.

use contracts::replication::{
    AuthorityTerm, AutoSchemeResolution, ErasurePolicy, ReplicaGroupId, ReplicaId,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

pub fn read_file(path: &Path, bound: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !path.is_absolute() {
        return Err(Error::InvalidArgument(
            "control configuration paths must be absolute".into(),
        ));
    }
    if !std::fs::metadata(path)?.is_file() {
        return Err(Error::InvalidArgument(
            "control input must be a regular file".into(),
        ));
    }
    let bytes = model::fs::read_bounded(path, bound).map_err(|err| match err {
        Error::ResourceExhausted(_) => {
            Error::InvalidArgument("control file exceeds size limit".into())
        }
        other => other,
    })?;
    Ok(Zeroizing::new(bytes))
}

pub use contracts::controller::LivenessDeltaReply;

/// Per-group RPO=0 self-promotion summary reported by surviving agents after `ClusterMapEpoch` advance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupPromotionResult {
    pub group_id: ReplicaGroupId,
    pub new_leader: ReplicaId,
    pub term: AuthorityTerm,
    pub durable_order: u64,
    #[serde(default)]
    pub surviving_members: Vec<ReplicaId>,
}

impl GroupPromotionResult {
    pub fn validate(&self) -> Result<()> {
        self.group_id.validate()?;
        self.new_leader.validate()?;
        self.term.validate()?;
        for member in &self.surviving_members {
            member.validate()?;
        }
        Ok(())
    }
}

/// Batch promotion audit submission (`POST /v1/ctrl/promotion-audit`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionAuditRequest {
    pub epoch: u64,
    #[serde(default)]
    pub promotions: Vec<GroupPromotionResult>,
    #[serde(default)]
    pub reported_at_ms: u64,
}

impl PromotionAuditRequest {
    pub fn validate(&self) -> Result<()> {
        if self.epoch == 0 {
            return Err(Error::InvalidArgument(
                "promotion audit epoch must be nonzero".into(),
            ));
        }
        if self.promotions.len() > 4096 {
            return Err(Error::InvalidArgument(
                "promotion audit batch exceeds 4096 groups".into(),
            ));
        }
        for promotion in &self.promotions {
            promotion.validate()?;
        }
        Ok(())
    }
}

/// Controller acknowledgment for `POST /v1/ctrl/promotion-audit`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PromotionAuditReply {
    pub revision: u64,
    pub epoch: u64,
    pub recorded_promotions: usize,
    pub audit_seq: u64,
}

/// Zero-knob `ErasurePolicy::Auto` resolution status (`POST /v1/ctrl/erasure-status`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErasureStatusReply {
    pub healthy_nodes: usize,
    pub policy: ErasurePolicy,
    pub resolution: AutoSchemeResolution,
    pub active_policy_id: String,
}

/// Request for `k = 32` deterministic tree position metadata (`POST /v1/ctrl/tree-position`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreePositionRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

/// Diagnostic reply with deterministic `k = 32` tree routing. Agents compute `TreePosition`
/// locally from their incremental `ClusterMapState`, so no full `ClusterMapEpoch` is embedded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreePositionReply {
    pub epoch: u64,
    pub revision: u64,
    pub cluster_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<contracts::controller::TreePosition>,
}

/// Selector for `POST /v1/ctrl/placement-policy/get`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicyGetRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
}
