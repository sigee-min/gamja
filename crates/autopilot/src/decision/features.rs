//! Deterministic cluster feature extraction for Plane 1 Decision AI.

mod placement;
use crate::{coalescer::AlertEvent, playbooks::EvidenceBundle};
use contracts::{events::EventSeverity, security_shield::RansomwareAlertPayload};
pub(super) use placement::Placement;
use serde::{Deserialize, Serialize};

/// Deterministic feature vector extracted from alerts, Tier-0 evidence, and optional snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterFeatureVector {
    pub degraded_nodes: u32,
    pub offline_nodes: u32,
    pub max_disk_pressure_pct: u32,
    pub max_mem_pressure_pct: u32,
    pub p99_latency_ms: u64,
    pub credit_stalls: u64,
    pub sub_quorum_groups: u32,
    pub scrub_lag_pct: u32,
    pub subject: String,
    pub severity: EventSeverity,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standby_replica_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket: Option<String>,
    pub observed_ratio_pct: u32,
    pub pre_infection_generation: u64,
    pub burst_ops: u32,
    pub burst_bytes: u64,
    pub overwrite_ops: u32,
    pub delete_ops: u32,
    pub extension_mutated_ops: u32,
    pub ransom_note_detected: bool,
    pub definite_ransomware_signal: bool,
}

/// Ephemeral, typed reduction of successful Tier-0 observations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PreflightFeatures {
    metrics: ClusterFeatureVector,
    placement: Placement,
    has_latency: bool,
}

impl PreflightFeatures {
    pub(crate) fn observe(&mut self, value: &serde_json::Value) {
        self.has_latency |= self.metrics.merge_input(value, &mut self.placement);
        if !self
            .placement
            .bound_preflight(crate::playbooks::MAX_EVIDENCE_VALUE_BYTES)
        {
            self.metrics.group_id = None;
            self.metrics.standby_replica_id = None;
        }
        for id in [
            &mut self.metrics.group_id,
            &mut self.metrics.standby_replica_id,
            &mut self.metrics.principal_id,
            &mut self.metrics.bucket,
        ] {
            if id.as_ref().is_some_and(|s| {
                s.len() > crate::playbooks::MAX_EVIDENCE_VALUE_BYTES || s.contains("[REDACTED:")
            }) {
                *id = None;
            }
        }
    }
}

impl ClusterFeatureVector {
    /// Extract a deterministic feature vector from an alert, optional preflight evidence,
    /// and optional cluster telemetry snapshot JSON.
    pub fn extract(
        alert: &AlertEvent,
        evidence: Option<&EvidenceBundle>,
        snapshot: Option<&serde_json::Value>,
    ) -> Self {
        Self::extract_with_placement(alert, evidence, snapshot).0
    }

    pub(super) fn extract_with_placement(
        alert: &AlertEvent,
        evidence: Option<&EvidenceBundle>,
        snapshot: Option<&serde_json::Value>,
    ) -> (Self, Placement) {
        let PreflightFeatures {
            metrics,
            mut placement,
            mut has_latency,
        } = evidence
            .map(|bundle| bundle.features.as_ref().clone())
            .unwrap_or_default();
        // Metrics accumulate by maximum or logical OR. Alert identifiers
        // take precedence over preflight hints, then snapshot hints.
        let mut features = Self {
            subject: alert.subject.clone(),
            severity: alert.severity,
            kind: normalize_kind(&alert.event_type),
            group_id: None,
            standby_replica_id: None,
            principal_id: None,
            bucket: None,
            ..metrics
        };
        has_latency |= features.merge_input(&alert.details, &mut placement);
        if features.sub_quorum_groups == 0 || !alert.details.is_object() {
            features.group_id = features.group_id.or(metrics.group_id);
            features.standby_replica_id =
                features.standby_replica_id.or(metrics.standby_replica_id);
        }
        features.principal_id = features.principal_id.or(metrics.principal_id);
        features.bucket = features.bucket.or(metrics.bucket);

        if let Some(snap) = snapshot {
            has_latency |= features.merge_input(snap, &mut placement);
        }

        if !has_latency {
            features.p99_latency_ms = parse_latency_hint_ms(&alert.summary).unwrap_or_default();
        }
        features.max_disk_pressure_pct = features.max_disk_pressure_pct.min(100);
        features.max_mem_pressure_pct = features.max_mem_pressure_pct.min(100);
        features.scrub_lag_pct = features.scrub_lag_pct.min(100);
        (features, placement)
    }

    /// Merge numeric telemetry and placement identifiers from an arbitrary JSON object.
    /// Returns whether this input supplied a numeric latency, including zero.
    pub fn merge_json(&mut self, value: &serde_json::Value) -> bool {
        self.merge_input(value, &mut Placement::default())
    }

    fn merge_input(&mut self, value: &serde_json::Value, placement: &mut Placement) -> bool {
        let Some(obj) = value.as_object() else {
            return false;
        };

        if let Some(v) = read_u32(obj, &["degraded_nodes", "degraded_count"]) {
            self.degraded_nodes = self.degraded_nodes.max(v);
        }
        if let Some(v) = read_u32(obj, &["offline_nodes", "offline_count"]) {
            self.offline_nodes = self.offline_nodes.max(v);
        }
        if let Some(v) = read_u32(
            obj,
            &[
                "max_disk_pressure_pct",
                "disk_pressure_pct",
                "disk_usage_pct",
            ],
        ) {
            self.max_disk_pressure_pct = self.max_disk_pressure_pct.max(v.min(100));
        }
        if let Some(v) = read_u32(
            obj,
            &["max_mem_pressure_pct", "mem_pressure_pct", "mem_usage_pct"],
        ) {
            self.max_mem_pressure_pct = self.max_mem_pressure_pct.max(v.min(100));
        }
        let latency = read_u64(
            obj,
            &["p99_latency_ms", "nvme_p99_ms", "latency_p99_ms", "p99_ms"],
        );
        if let Some(v) = latency {
            self.p99_latency_ms = self.p99_latency_ms.max(v);
        }
        if let Some(v) = read_u64(obj, &["credit_stalls", "io_credit_stalls", "stalls"]) {
            self.credit_stalls = self.credit_stalls.max(v);
        }
        if let Some(v) = read_u32(obj, &["scrub_lag_pct", "scrub_behind_pct"]) {
            self.scrub_lag_pct = self.scrub_lag_pct.max(v.min(100));
        }

        placement.observe(obj, self);
        if self.sub_quorum_groups > 0 {
            (self.group_id, self.standby_replica_id) = placement
                .selected(self.sub_quorum_groups, None, None)
                .map(|(id, standby)| (id.to_owned(), standby.to_owned()))
                .unzip();
        } else {
            if self.group_id.is_none() {
                self.group_id = read_str(obj, &["group_id", "replica_group_id"]);
            }
            if self.standby_replica_id.is_none() {
                self.standby_replica_id =
                    read_str(obj, &["standby_replica_id", "target_replica_id"]);
            }
        }
        if self.principal_id.is_none() {
            self.principal_id = read_str(obj, &["principal_id", "principal"]);
        }
        if self.bucket.is_none() {
            self.bucket = read_str(obj, &["bucket", "scope", "target_scope"]);
        }
        if let Some(v) = read_u32(obj, &["observed_ratio_pct"]) {
            self.observed_ratio_pct = self.observed_ratio_pct.max(v.min(100));
        }
        if let Some(v) = read_u64(obj, &["pre_infection_generation", "base_generation"]) {
            self.pre_infection_generation = self.pre_infection_generation.max(v);
        }
        if let Some(v) = read_u32(obj, &["burst_ops"]) {
            self.burst_ops = self.burst_ops.max(v);
        }
        if let Some(v) = read_u64(obj, &["burst_bytes"]) {
            self.burst_bytes = self.burst_bytes.max(v);
        }
        if let Some(v) = read_u32(obj, &["overwrite_ops"]) {
            self.overwrite_ops = self.overwrite_ops.max(v);
        }
        if let Some(v) = read_u32(obj, &["delete_ops"]) {
            self.delete_ops = self.delete_ops.max(v);
        }
        if let Some(v) = read_u32(obj, &["extension_mutated_ops"]) {
            self.extension_mutated_ops = self.extension_mutated_ops.max(v);
        }
        if let Some(flag) = obj.get("ransom_note_detected").and_then(|v| v.as_bool()) {
            self.ransom_note_detected |= flag;
        }
        if obj.contains_key("burst_ops")
            && let Ok(payload) = RansomwareAlertPayload::deserialize(value)
        {
            self.definite_ransomware_signal |= payload.has_ransomware_signal();
        }
        self.definite_ransomware_signal |= self.ransom_note_detected
            || (self.extension_mutated_ops > 0 && (self.overwrite_ops > 0 || self.delete_ops > 0));

        self.merge_disk_and_mem_ratios(obj);
        let node_latency = self.merge_nodes_array(obj.get("nodes").or_else(|| obj.get("agents")));
        self.merge_scrub_array(obj.get("scrub"));
        latency.is_some() || node_latency
    }

    fn merge_disk_and_mem_ratios(&mut self, obj: &serde_json::Map<String, serde_json::Value>) {
        if let (Some(used), Some(cap)) = (
            read_u64(obj, &["committed_bytes", "disk_used_bytes"]),
            read_u64(obj, &["capacity_bytes", "disk_capacity_bytes"]),
        ) {
            let pct = bounded_percent(used, u128::from(cap));
            self.max_disk_pressure_pct = self.max_disk_pressure_pct.max(pct);
        }
        if let (Some(used), Some(budget)) = (
            read_u64(obj, &["mem_used_bytes"]),
            read_u64(obj, &["mem_budget_bytes"]),
        ) {
            let pct = bounded_percent(used, u128::from(budget));
            self.max_mem_pressure_pct = self.max_mem_pressure_pct.max(pct);
        }
    }

    fn merge_nodes_array(&mut self, maybe_arr: Option<&serde_json::Value>) -> bool {
        let Some(arr) = maybe_arr.and_then(|v| v.as_array()) else {
            return false;
        };
        let mut has_latency = false;
        let mut degraded = 0u32;
        let mut offline = 0u32;
        for entry in arr {
            let Some(node) = entry.as_object() else {
                continue;
            };
            self.merge_disk_and_mem_ratios(node);
            if let Some(v) = read_u64(node, &["p99_latency_ms", "nvme_p99_ms"]) {
                has_latency = true;
                self.p99_latency_ms = self.p99_latency_ms.max(v);
            }
            if let Some(v) = read_u64(node, &["credit_stalls", "stalls"]) {
                self.credit_stalls = self.credit_stalls.max(v);
            }
            if let Some(state) = node
                .get("state")
                .or_else(|| node.get("node_state"))
                .and_then(|v| v.as_str())
            {
                let norm = state.trim().to_ascii_lowercase();
                if matches!(norm.as_str(), "degraded" | "suspect") {
                    degraded = degraded.saturating_add(1);
                } else if matches!(norm.as_str(), "offline" | "down" | "dead") {
                    offline = offline.saturating_add(1);
                }
            }
        }
        self.degraded_nodes = self.degraded_nodes.max(degraded);
        self.offline_nodes = self.offline_nodes.max(offline);
        has_latency
    }

    fn merge_scrub_array(&mut self, maybe_arr: Option<&serde_json::Value>) {
        let Some(arr) = maybe_arr.and_then(|v| v.as_array()) else {
            return;
        };
        for entry in arr {
            let Some(item) = entry.as_object() else {
                continue;
            };
            if let Some(v) = read_u32(item, &["scrub_lag_pct", "scrub_behind_pct"]) {
                self.scrub_lag_pct = self.scrub_lag_pct.max(v.min(100));
            }
            let healthy = read_u64(item, &["stripes_healthy"]).unwrap_or(0);
            let degraded = read_u64(item, &["stripes_degraded"]).unwrap_or(0);
            self.scrub_lag_pct = self
                .scrub_lag_pct
                .max(stripe_degradation_pct(healthy, degraded));
        }
    }
}

/// Percentage of degraded stripes, keeping even sub-percent degradation visible.
pub fn stripe_degradation_pct(healthy: u64, degraded: u64) -> u32 {
    let total = u128::from(healthy) + u128::from(degraded);
    bounded_percent(degraded, total).max(u32::from(degraded != 0))
}

// A zero denominator contributes no pressure to the running maximum.
fn bounded_percent(used: u64, total: u128) -> u32 {
    (u128::from(used) * 100)
        .checked_div(total)
        .map_or(0, |pct| pct.min(100) as u32)
}

fn normalize_kind(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn read_str(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(val) = obj
            .get(*key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(val.to_owned());
        }
    }
    None
}

fn read_u64(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u64> {
    for key in keys {
        if let Some(v) = obj.get(*key) {
            if let Some(n) = v.as_u64() {
                return Some(n);
            }
            if let Some(f) = v.as_f64()
                && f.is_finite()
                && f >= 0.0
            {
                return Some(f.round().min(u64::MAX as f64) as u64);
            }
        }
    }
    None
}

fn read_u32(obj: &serde_json::Map<String, serde_json::Value>, keys: &[&str]) -> Option<u32> {
    read_u64(obj, keys).map(|n| u32::try_from(n).unwrap_or(u32::MAX))
}

fn parse_latency_hint_ms(summary: &str) -> Option<u64> {
    // Only a label immediately followed by a duration (e.g. "p99 > 200ms")
    // can supply latency. Any intervening word cancels the pending label.
    let mut labeled = false;
    for token in summary.split(|c: char| c.is_whitespace() || matches!(c, ':' | '=' | '>' | '<')) {
        if token.is_empty() {
            continue;
        }
        if labeled {
            let value = token.trim_end_matches([',', '.', ';', ')', ']']);
            if let Some((digits, unit)) = value.split_at_checked(value.len().saturating_sub(2))
                && unit.eq_ignore_ascii_case("ms")
                && digits.bytes().all(|b| b.is_ascii_digit())
                && let Ok(ms) = digits.parse::<u64>()
            {
                return Some(ms);
            }
        }
        let label = token.trim_start_matches(['(', '[']);
        labeled = label.eq_ignore_ascii_case("p99") || label.eq_ignore_ascii_case("latency");
    }
    None
}
