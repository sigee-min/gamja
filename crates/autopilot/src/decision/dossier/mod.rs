//! Ultra-detailed, scrubbed, BLAKE3-hashed Tier-2 evidence dossier for Decision AI review.

mod collector;
pub(crate) use collector::DossierFields;
mod digest;
mod summarizer;

use super::features::ClusterFeatureVector;
use crate::{
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    playbooks::{ClusterBackend, EvidenceBundle},
    policy::Tier2Action,
    scrubber::scrub_json_value,
};
use collector::{MAX_DOSSIER_TEXT_BYTES, collect_evidence, scrub_text_bounded};
use serde::{Deserialize, Serialize};
use summarizer::{
    build_cluster_summary, build_maintenance_status, build_recent_events, build_target_metrics,
};

/// Cluster-wide control-plane summary embedded in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterSummary {
    pub cluster_id: String,
    pub term: u64,
    pub revision: u64,
    pub quorum_size: u64,
    pub total_nodes: u32,
    pub healthy_nodes: u32,
    pub degraded_nodes: u32,
    pub agents_summary: String,
    pub groups_summary: String,
}

/// Target node/group telemetry metrics embedded in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetMetrics {
    pub target_id: String,
    pub disk_pressure_pct: u32,
    pub mem_pressure_pct: u32,
    pub repl_lag: u64,
    pub scrub_pct: u32,
    pub p99_ms: u64,
    pub features: ClusterFeatureVector,
}

/// Scrubbed recent cluster timeline event in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub time_ms: u64,
    pub severity: String,
    pub event_type: String,
    pub subject: String,
    pub summary: String,
}

/// Maintenance window conflict assessment in [`Tier2EvidenceDossier`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceStatus {
    pub in_flight: Vec<String>,
    pub conflict_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_detail: Option<String>,
}

/// Ultra-detailed, scrubbed, BLAKE3-hashed Tier-2 evidence dossier for Decision AI review
/// and operator inspection. Zero secrets, tokens, or raw data payloads are ever included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tier2EvidenceDossier {
    pub cluster_summary: ClusterSummary,
    pub target_metrics: TargetMetrics,
    pub recent_events: Vec<TimelineEvent>,
    pub maintenance: MaintenanceStatus,
    pub blast_radius: String,
    pub preflight_results: Vec<String>,
    pub rollback_plan: String,
    pub evidence_hash: String,
}

/// Inputs bundled to assemble a [`Tier2EvidenceDossier`].
pub struct AssembleInput<'a> {
    pub alert: &'a AlertEvent,
    pub action: &'a Tier2Action,
    pub blast_radius: &'a str,
    pub rollback_plan: &'a str,
    pub features: &'a ClusterFeatureVector,
    pub evidence: Option<&'a EvidenceBundle>,
    pub maintenance: &'a MaintenanceConflictGuard,
    pub backend: &'a dyn ClusterBackend,
}

impl Tier2EvidenceDossier {
    /// Assemble a scrubbed Tier-2 evidence dossier from `ClusterBackend` metadata,
    /// preflight `EvidenceBundle`, `ClusterFeatureVector`, and `MaintenanceConflictGuard`,
    /// then seal it with a canonical BLAKE3 `evidence_hash`.
    pub async fn assemble(input: AssembleInput<'_>) -> Self {
        let marker = input.maintenance.active_for_alert(input.alert);
        Self::assemble_resolved(input, marker).await
    }

    pub(in crate::decision) async fn assemble_resolved(
        input: AssembleInput<'_>,
        marker: Option<&crate::MaintenanceMarker>,
    ) -> Self {
        let collected =
            collect_evidence(input.alert, input.action, input.evidence, input.backend).await;
        let (scrubbed_details, _) = scrub_json_value(&input.alert.details);

        let cluster_summary = build_cluster_summary(
            input.alert,
            input.features,
            collected.health_json.as_ref(),
            collected.metrics_json.as_ref(),
            &scrubbed_details,
        );
        let target_metrics = build_target_metrics(
            &collected.target_id,
            input.features,
            collected.metrics_json.as_ref(),
            collected.scrub_json.as_ref(),
            &scrubbed_details,
        );
        let recent_events = build_recent_events(input.alert, collected.logs_json.as_ref());
        let maintenance =
            build_maintenance_status(marker, input.maintenance, collected.health_json.as_ref());

        let mut dossier = Self {
            cluster_summary,
            target_metrics,
            recent_events,
            maintenance,
            blast_radius: scrub_text_bounded(input.blast_radius, MAX_DOSSIER_TEXT_BYTES),
            preflight_results: collected.preflight_results,
            rollback_plan: scrub_text_bounded(input.rollback_plan, MAX_DOSSIER_TEXT_BYTES),
            evidence_hash: String::new(),
        };
        digest::seal_assembled(&mut dossier);
        dossier
    }

    /// Scrub all fields in a single deterministic pass and compute the canonical BLAKE3
    /// hex digest of the scrubbed dossier JSON (with `evidence_hash` excluded).
    pub fn scrub_and_seal(&mut self) {
        digest::scrub_and_seal(self);
    }

    /// Compute the canonical BLAKE3 hex digest over the dossier JSON with `evidence_hash` empty.
    pub fn compute_evidence_hash(&self) -> String {
        digest::compute_evidence_hash(self)
    }

    /// Verify that `self.evidence_hash` matches the canonical BLAKE3 digest of this dossier.
    pub fn verify_evidence_hash(&self) -> bool {
        digest::verify_evidence_hash(self)
    }

    /// Return a scrubbed `serde_json::Value` representation safe for outbound Decision AI prompts.
    pub fn to_scrubbed_json(&self) -> serde_json::Value {
        digest::to_scrubbed_json(self)
    }
}
