//! Summarizers transforming scrubbed Tier-0 telemetry into dossier sections.

use super::{
    ClusterSummary, MaintenanceStatus, TargetMetrics, TimelineEvent,
    collector::{MAX_DOSSIER_TEXT_BYTES, scrub_text_bounded},
};
use crate::{
    coalescer::{AlertEvent, MaintenanceConflictGuard},
    decision::features::ClusterFeatureVector,
};

const MAX_NODE_LABELS: usize = 12;
const MAX_TIMELINE_EVENTS: usize = 16;

pub(super) fn build_cluster_summary(
    alert: &AlertEvent,
    features: &ClusterFeatureVector,
    health: Option<&serde_json::Value>,
    metrics: Option<&serde_json::Value>,
    details: &serde_json::Value,
) -> ClusterSummary {
    let cluster_id = health
        .and_then(|v| v.get("cluster_id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(alert.cluster.as_str())
        .to_owned();
    let term = health_or_detail_u64(health, details, "term");
    let revision = health_or_detail_u64(health, details, "revision");
    let quorum_size = health_or_detail_u64(health, details, "quorum_size");

    let (node_labels, arr_total, arr_degraded) = summarize_nodes(metrics, details);
    let health_count = |key: &str| {
        health
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_u64())
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX))
    };
    // Tier-0 reports degraded and fenced agents separately. The three
    // snapshots can overlap, so only add categories within a snapshot.
    let live_degraded = health_count("degraded_nodes")
        .unwrap_or_default()
        .saturating_add(health_count("offline_nodes").unwrap_or_default());
    let degraded_nodes = features
        .degraded_nodes
        .saturating_add(features.offline_nodes)
        .max(live_degraded)
        .max(arr_degraded);
    let health_total = health_count("agents_count")
        .or_else(|| health_count("total_nodes"))
        .unwrap_or_default();
    let total_nodes = health_total.max(arr_total).max(degraded_nodes);
    let healthy_nodes = total_nodes.saturating_sub(degraded_nodes);

    let agents_summary = if node_labels.is_empty() {
        format!("total={total_nodes} healthy={healthy_nodes} degraded={degraded_nodes}")
    } else {
        format!(
            "total={total_nodes} healthy={healthy_nodes} degraded={degraded_nodes} [{}]",
            node_labels.join(", ")
        )
    };

    let total_groups = health
        .and_then(|v| v.get("replica_groups_count"))
        .and_then(|v| v.as_u64())
        .or_else(|| {
            details
                .get("replica_groups")
                .and_then(|v| v.as_array())
                .map(|a| a.len() as u64)
        })
        .unwrap_or(0);
    let sub_quorum = health
        .and_then(|v| v.get("sub_quorum_groups"))
        .and_then(|v| v.as_u64())
        .unwrap_or(u64::from(features.sub_quorum_groups))
        .max(u64::from(features.sub_quorum_groups));

    ClusterSummary {
        cluster_id,
        term,
        revision,
        quorum_size,
        total_nodes,
        healthy_nodes,
        degraded_nodes,
        agents_summary,
        groups_summary: format!("groups={total_groups} sub_quorum={sub_quorum}"),
    }
}

pub(super) fn build_target_metrics(
    target_id: &str,
    features: &ClusterFeatureVector,
    metrics: Option<&serde_json::Value>,
    scrub: Option<&serde_json::Value>,
    details: &serde_json::Value,
) -> TargetMetrics {
    let repl_lag = details
        .get("repl_lag")
        .or_else(|| details.get("lag_orders"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0)
        .max(extract_max_repl_lag(metrics));

    let scrub_from_status = extract_max_scrub_pct(scrub);

    TargetMetrics {
        target_id: target_id.to_owned(),
        disk_pressure_pct: features.max_disk_pressure_pct,
        mem_pressure_pct: features.max_mem_pressure_pct,
        repl_lag,
        scrub_pct: features.scrub_lag_pct.max(scrub_from_status),
        p99_ms: features.p99_latency_ms,
        features: features.clone(),
    }
}

pub(super) fn build_recent_events(
    alert: &AlertEvent,
    logs_json: Option<&serde_json::Value>,
) -> Vec<TimelineEvent> {
    let mut events = vec![TimelineEvent {
        time_ms: alert.timestamp_ms,
        severity: alert.severity.as_str().to_owned(),
        event_type: alert.event_type.clone(),
        subject: alert.subject.clone(),
        summary: scrub_text_bounded(&alert.summary, MAX_DOSSIER_TEXT_BYTES),
    }];

    let Some(arr) = logs_json
        .and_then(|v| v.get("events"))
        .and_then(|v| v.as_array())
    else {
        return events;
    };

    for item in arr {
        if events.len() >= MAX_TIMELINE_EVENTS {
            break;
        }
        events.push(parse_log_event(item));
    }
    events
}

pub(super) fn build_maintenance_status(
    conflict: Option<&crate::MaintenanceMarker>,
    guard: &MaintenanceConflictGuard,
    health: Option<&serde_json::Value>,
) -> MaintenanceStatus {
    let mut in_flight: Vec<String> = guard
        .in_flight_markers()
        .map(|m| {
            let subj = m.subject.as_deref().unwrap_or("*");
            format!("{}:{:?}:{subj}", m.marker_id, m.kind)
        })
        .collect();

    if let Some(arr) = health
        .and_then(|v| v.get("in_flight_maintenance"))
        .and_then(|v| v.as_array())
    {
        for entry in arr {
            let s = entry.to_string();
            if !in_flight.contains(&s) {
                in_flight.push(s);
            }
        }
    }

    MaintenanceStatus {
        in_flight,
        conflict_detected: conflict.is_some(),
        conflict_detail: conflict.map(|m| format!("{} ({:?}): {}", m.marker_id, m.kind, m.reason)),
    }
}

fn health_or_detail_u64(
    health: Option<&serde_json::Value>,
    details: &serde_json::Value,
    field: &str,
) -> u64 {
    health
        .and_then(|v| v.get(field))
        .and_then(|v| v.as_u64())
        .or_else(|| details.get(field).and_then(|v| v.as_u64()))
        .unwrap_or(0)
}

fn summarize_nodes(
    metrics: Option<&serde_json::Value>,
    details: &serde_json::Value,
) -> (Vec<String>, u32, u32) {
    let Some(nodes) = metrics
        .and_then(|v| v.get("nodes"))
        .and_then(|v| v.as_array())
        .or_else(|| details.get("agents").and_then(|v| v.as_array()))
    else {
        return (Vec::new(), 0, 0);
    };

    let arr_total = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
    let mut arr_degraded = 0u32;
    let mut labels = Vec::with_capacity(nodes.len().min(MAX_NODE_LABELS));
    for n in nodes {
        let state = n
            .get("state")
            .or_else(|| n.get("node_state"))
            .and_then(|v| v.as_str())
            .unwrap_or("active");
        if ["degraded", "suspect", "offline", "down", "dead", "fenced"]
            .iter()
            .any(|status| state.eq_ignore_ascii_case(status))
        {
            arr_degraded = arr_degraded.saturating_add(1);
        }
        if labels.len() < MAX_NODE_LABELS {
            let id = n
                .get("node_id")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            labels.push(format!("{id}:{state}"));
        }
    }
    (labels, arr_total, arr_degraded)
}

fn extract_max_repl_lag(metrics: Option<&serde_json::Value>) -> u64 {
    metrics
        .and_then(|v| v.get("nodes"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|n| {
                    n.get("lag_orders")
                        .or_else(|| n.get("repl_lag"))
                        .and_then(|x| x.as_u64())
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

fn extract_max_scrub_pct(scrub: Option<&serde_json::Value>) -> u32 {
    scrub
        .and_then(|v| v.get("scrub"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    item.get("scrub_lag_pct")
                        .and_then(|x| x.as_u64())
                        .map(|n| u32::try_from(n).unwrap_or(u32::MAX).min(100))
                })
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0)
}

fn parse_log_event(item: &serde_json::Value) -> TimelineEvent {
    let event_type = item
        .get("type")
        .or_else(|| item.get("event_type"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_owned();
    let subject = item
        .get("subject")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let time_ms = item.get("time_ms").and_then(|v| v.as_u64()).unwrap_or(0);
    let severity = item
        .get("severity")
        .and_then(|v| v.as_str())
        .unwrap_or("info")
        .to_owned();
    // `logs_json` was already scrubbed once via `scrub_json_value` during collection.
    let summary = item
        .get("summary")
        .and_then(|v| v.as_str())
        .map(|s| {
            model::text::truncate_utf8_with_suffix(s, MAX_DOSSIER_TEXT_BYTES, "...[truncated]").0
        })
        .unwrap_or_else(|| format!("{event_type} on {subject}"));
    TimelineEvent {
        time_ms,
        severity,
        event_type,
        subject,
        summary,
    }
}
