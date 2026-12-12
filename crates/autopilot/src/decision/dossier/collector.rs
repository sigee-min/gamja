//! Parallel Tier-0 evidence collection and single-pass scrubbing for [`super::Tier2EvidenceDossier`].

use crate::{
    coalescer::AlertEvent,
    playbooks::{ClusterBackend, EvidenceBundle, EvidenceItem},
    policy::{Tier0Tool, Tier2Action},
    scrubber::{scrub_json_value, scrub_outbound},
};
use serde_json::Value;
use std::collections::HashSet;

/// Only scrubbed fields consumed by the dossier summarizers. Never serialized
/// with the display bundle or used as input to the rule engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DossierFields(Value);

impl DossierFields {
    pub(crate) fn project(tool: &Tier0Tool, mut value: Value) -> Option<Self> {
        let obj = value.as_object_mut()?;
        let (array, fields): (&str, &[&str]) = match tool {
            Tier0Tool::GetClusterHealth => ("in_flight_maintenance", &["node_id", "node_state"]),
            Tier0Tool::GetNodeMetrics { .. } => (
                "nodes",
                &["node_id", "state", "node_state", "lag_orders", "repl_lag"],
            ),
            Tier0Tool::GetScrubStatus { .. } => ("scrub", &["scrub_lag_pct"]),
            Tier0Tool::ListLogMetadata { .. } => (
                "events",
                &[
                    "type",
                    "event_type",
                    "subject",
                    "time_ms",
                    "severity",
                    "summary",
                ],
            ),
            Tier0Tool::ExplainPlacement { .. } => return None,
        };
        obj.retain(|key, val| {
            if key == array {
                let Some(entries) = val.as_array_mut() else {
                    return false;
                };
                for entry in entries {
                    if let Some(row) = entry.as_object_mut() {
                        row.retain(|k, v| {
                            if array == "in_flight_maintenance" && k == "kinds" {
                                return v
                                    .as_array()
                                    .is_some_and(|kinds| kinds.iter().all(Value::is_string));
                            }
                            fields.contains(&k.as_str()) && (v.is_string() || v.is_u64())
                        });
                    } else if array != "in_flight_maintenance" || !entry.is_string() {
                        *entry = Value::Null;
                    }
                }
                return true;
            }
            matches!(tool, Tier0Tool::GetClusterHealth)
                && match key.as_str() {
                    "cluster_id" => val.is_string(),
                    "term"
                    | "revision"
                    | "quorum_size"
                    | "degraded_nodes"
                    | "offline_nodes"
                    | "agents_count"
                    | "total_nodes"
                    | "replica_groups_count"
                    | "sub_quorum_groups" => val.is_u64(),
                    _ => false,
                }
        });
        let mut budget = [0; crate::playbooks::MAX_EVIDENCE_VALUE_BYTES];
        (!obj.is_empty() && serde_json::to_writer(&mut budget[..], &value).is_ok())
            .then_some(Self(value))
    }
}

pub(super) const MAX_PREFLIGHT_ITEMS_IN_DOSSIER: usize = 16;
pub(super) const MAX_DOSSIER_TEXT_BYTES: usize = 1024;

pub(super) struct CollectedEvidence {
    pub target_id: String,
    pub preflight_results: Vec<String>,
    pub health_json: Option<serde_json::Value>,
    pub metrics_json: Option<serde_json::Value>,
    pub scrub_json: Option<serde_json::Value>,
    pub logs_json: Option<serde_json::Value>,
}

#[derive(Default)]
struct EvidenceAccumulator {
    preflight_results: Vec<String>,
    seen_tools: HashSet<String>,
    health_json: Option<serde_json::Value>,
    metrics_json: Option<serde_json::Value>,
    scrub_json: Option<serde_json::Value>,
    logs_json: Option<serde_json::Value>,
}

impl EvidenceAccumulator {
    fn slot_mut(&mut self, tool_name: &str) -> Option<&mut Option<serde_json::Value>> {
        match tool_name {
            "get_cluster_health" => Some(&mut self.health_json),
            "get_node_metrics" => Some(&mut self.metrics_json),
            "get_scrub_status" => Some(&mut self.scrub_json),
            "list_log_metadata" => Some(&mut self.logs_json),
            _ => None,
        }
    }

    fn ingest_preflight_item(&mut self, item: &EvidenceItem) {
        self.seen_tools.insert(item.tool.clone());
        if let Some(fields) = &item.dossier
            && let Some(slot) = self.slot_mut(&item.tool)
            && slot.is_none()
        {
            *slot = Some(fields.0.clone());
        }
        let clean = scrub_text_bounded(&item.summary, MAX_DOSSIER_TEXT_BYTES);
        if self.preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
            self.preflight_results
                .push(format!("{}: {clean}", item.tool));
        }
    }

    fn record_tier0_outcome(
        &mut self,
        outcome: Option<(&'static str, Result<serde_json::Value, String>)>,
    ) {
        let Some((tool_name, result)) = outcome else {
            return;
        };
        match result {
            Ok(val) => {
                let (scrubbed_val, _) = scrub_json_value(&val);
                if self.preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
                    let bounded = model::text::truncate_utf8_with_suffix(
                        &scrubbed_val.to_string(),
                        MAX_DOSSIER_TEXT_BYTES,
                        "...[truncated]",
                    )
                    .0;
                    self.preflight_results
                        .push(format!("{tool_name}: {bounded}"));
                }
                if let Some(slot) = self.slot_mut(tool_name) {
                    *slot = Some(scrubbed_val);
                }
            }
            Err(err) => {
                if self.preflight_results.len() < MAX_PREFLIGHT_ITEMS_IN_DOSSIER {
                    let clean_err = scrub_text_bounded(&err, 256);
                    self.preflight_results
                        .push(format!("{tool_name}: error: {clean_err}"));
                }
            }
        }
    }
}

pub(super) async fn collect_evidence(
    alert: &AlertEvent,
    action: &Tier2Action,
    evidence: Option<&EvidenceBundle>,
    backend: &dyn ClusterBackend,
) -> CollectedEvidence {
    let target_id = resolve_target_id(alert, action);
    let mut acc = EvidenceAccumulator::default();

    if let Some(bundle) = evidence {
        for item in &bundle.items {
            acc.ingest_preflight_item(item);
        }
    }

    let target_opt = (!target_id.trim().is_empty()).then(|| target_id.clone());
    let health_tool =
        (!acc.seen_tools.contains("get_cluster_health")).then_some(Tier0Tool::GetClusterHealth);
    let metrics_tool =
        (!acc.seen_tools.contains("get_node_metrics")).then(|| Tier0Tool::GetNodeMetrics {
            node_id: target_opt.clone(),
        });
    let scrub_tool = (!acc.seen_tools.contains("get_scrub_status"))
        .then_some(Tier0Tool::GetScrubStatus { target: target_opt });
    let logs_tool =
        (!acc.seen_tools.contains("list_log_metadata")).then_some(Tier0Tool::ListLogMetadata {
            node_id: None,
            limit: Some(12),
        });

    let (health_res, metrics_res, scrub_res, logs_res) = tokio::join!(
        execute_optional_tier0(backend, health_tool.as_ref()),
        execute_optional_tier0(backend, metrics_tool.as_ref()),
        execute_optional_tier0(backend, scrub_tool.as_ref()),
        execute_optional_tier0(backend, logs_tool.as_ref()),
    );

    acc.record_tier0_outcome(health_res);
    acc.record_tier0_outcome(metrics_res);
    acc.record_tier0_outcome(scrub_res);
    acc.record_tier0_outcome(logs_res);

    CollectedEvidence {
        target_id,
        preflight_results: acc.preflight_results,
        health_json: acc.health_json,
        metrics_json: acc.metrics_json,
        scrub_json: acc.scrub_json,
        logs_json: acc.logs_json,
    }
}

async fn execute_optional_tier0(
    backend: &dyn ClusterBackend,
    tool: Option<&Tier0Tool>,
) -> Option<(&'static str, Result<serde_json::Value, String>)> {
    let tool = tool?;
    Some((tool.name(), backend.execute_tier0(tool).await))
}

fn resolve_target_id(alert: &AlertEvent, action: &Tier2Action) -> String {
    action
        .target_id()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "unspecified")
        .map(str::to_owned)
        .unwrap_or_else(|| alert.subject.clone())
}

pub(super) fn scrub_text_bounded(raw: &str, max_bytes: usize) -> String {
    let clean = scrub_outbound(raw).sanitized;
    model::text::truncate_utf8_with_suffix(&clean, max_bytes, "...[truncated]").0
}
