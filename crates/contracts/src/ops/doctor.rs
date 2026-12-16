#![forbid(unsafe_code)]
//! Doctor/preflight health diagnostics, upgrade gates, and topology planning contracts.

use super::limits::ZeroKnobLimits;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Outcome of a single doctor or preflight diagnostic check.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DoctorCheckStatus {
    #[default]
    Pass,
    Warn,
    Fail,
}

impl DoctorCheckStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

impl fmt::Display for DoctorCheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Individual check item in a [`DoctorReport`] or [`PreflightReport`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorCheckItem {
    pub id: String,
    pub category: String,
    pub status: DoctorCheckStatus,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Aggregated cluster/node health diagnostic report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorReport {
    pub generated_at_ms: u64,
    pub overall: DoctorCheckStatus,
    pub passed: usize,
    pub warned: usize,
    pub failed: usize,
    #[serde(default)]
    pub checks: Vec<DoctorCheckItem>,
}

impl DoctorReport {
    pub fn from_checks(generated_at_ms: u64, checks: Vec<DoctorCheckItem>) -> Self {
        let mut passed = 0usize;
        let mut warned = 0usize;
        let mut failed = 0usize;
        let mut overall = DoctorCheckStatus::Pass;
        for item in &checks {
            match item.status {
                DoctorCheckStatus::Pass => passed += 1,
                DoctorCheckStatus::Warn => {
                    warned += 1;
                    if overall == DoctorCheckStatus::Pass {
                        overall = DoctorCheckStatus::Warn;
                    }
                }
                DoctorCheckStatus::Fail => {
                    failed += 1;
                    overall = DoctorCheckStatus::Fail;
                }
            }
        }
        Self {
            generated_at_ms,
            overall,
            passed,
            warned,
            failed,
            checks,
        }
    }
}

/// Pre-flight environment validation report prior to node startup or upgrade.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreflightReport {
    pub generated_at_ms: u64,
    pub ready: bool,
    #[serde(default)]
    pub checks: Vec<DoctorCheckItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<ZeroKnobLimits>,
}

/// Cluster-wide mixed-version protocol feature gate.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterFeatureGate {
    pub min_node_version: String,
    pub supported_features: Vec<String>,
    pub active_features: Vec<String>,
}

/// Rolling upgrade pre-check and node ordering plan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradePlanReport {
    pub target_version: String,
    pub can_proceed: bool,
    pub current_min_version: String,
    pub feature_gate: ClusterFeatureGate,
    #[serde(default)]
    pub node_order: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub blockers: Vec<String>,
}

/// Post-upgrade verification report across all nodes and feature gates.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeVerifyReport {
    pub target_version: String,
    pub verified: bool,
    pub nodes_at_target: usize,
    pub nodes_remaining: usize,
    pub feature_gate: ClusterFeatureGate,
    #[serde(default)]
    pub issues: Vec<String>,
}

/// Concise summary of a cluster placement policy for topology planning.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicySummary {
    pub policy_id: String,
    pub erasure_policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_media_class: Option<String>,
    pub single_node_disk_ec: bool,
}

/// Cluster topology and placement planner inspection report.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopologyPlanReport {
    pub epoch: u64,
    pub total_nodes: usize,
    pub active_nodes: usize,
    pub total_groups: usize,
    pub under_replicated_groups: usize,
    #[serde(default)]
    pub policies: Vec<PlacementPolicySummary>,
    #[serde(default)]
    pub recommendations: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::ClusterFeatureGate;

    #[test]
    fn cluster_feature_gate_requires_all_keys_and_denies_unknown_fields() {
        for gate in [
            ClusterFeatureGate {
                min_node_version: "0.1.0".into(),
                supported_features: vec!["cluster_map_epoch_v1".into()],
                active_features: vec!["cluster_map_epoch_v1".into()],
            },
            ClusterFeatureGate {
                min_node_version: "0.1.0".into(),
                supported_features: Vec::new(),
                active_features: Vec::new(),
            },
        ] {
            let wire = serde_json::to_string(&gate).unwrap();
            let decoded: ClusterFeatureGate = serde_json::from_str(&wire).unwrap();
            assert_eq!(decoded, gate);
            assert_eq!(serde_json::to_string(&decoded).unwrap(), wire);
        }

        let full = serde_json::json!({
            "min_node_version": "0.1.0",
            "supported_features": [],
            "active_features": []
        });
        assert!(serde_json::from_value::<ClusterFeatureGate>(full.clone()).is_ok());

        for required in ["min_node_version", "supported_features", "active_features"] {
            let mut partial = full.clone();
            partial.as_object_mut().unwrap().remove(required).unwrap();
            let err = serde_json::from_value::<ClusterFeatureGate>(partial).unwrap_err();
            assert!(
                err.to_string().contains(required),
                "omitting {required} produced unexpected error: {err}"
            );
        }

        let mut extra = full;
        extra
            .as_object_mut()
            .unwrap()
            .insert("unknown_flag".into(), serde_json::json!(true));
        assert!(serde_json::from_value::<ClusterFeatureGate>(extra).is_err());
    }
}
