//! Read-only Tier-0 diagnostic tool executors for `ControllerBackend`.

use super::snapshot::collect_in_flight_maintenance;
use autopilot::{Tier0Tool, decision::features::stripe_degradation_pct};
use contracts::{
    agent::NodeState,
    controller::AgentRecord,
    events::{MAX_EVENT_FIELD_BYTES, OutboxEventRecord},
};
use model::text::truncate_utf8;
use transport::ControllerClient;

pub(super) fn execute_tier0_blocking(
    ctrl: &ControllerClient,
    tool: &Tier0Tool,
) -> Result<serde_json::Value, String> {
    match tool {
        Tier0Tool::GetClusterHealth => get_cluster_health(ctrl),
        Tier0Tool::GetNodeMetrics { node_id } => get_node_metrics(ctrl, node_id.as_deref()),
        Tier0Tool::GetScrubStatus { target } => get_scrub_status(ctrl, target.as_deref()),
        Tier0Tool::ExplainPlacement { key_or_group } => explain_placement(ctrl, key_or_group),
        Tier0Tool::ListLogMetadata { node_id, limit } => list_log_metadata(
            |cap| ctrl.list_newest_outbox_events(cap),
            node_id.as_deref(),
            *limit,
        ),
    }
}

fn get_cluster_health(ctrl: &ControllerClient) -> Result<serde_json::Value, String> {
    let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
    let sub_quorum_groups = snap
        .replica_groups
        .iter()
        .filter(|g| g.sub_quorum_fail_closed)
        .count();
    let degraded_nodes = snap
        .agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Degraded))
        .count();
    let offline_nodes = snap
        .agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Fenced))
        .count();
    let maintenance = collect_in_flight_maintenance(&snap);
    let preflight = ctrl.preflight_report().ok();
    let erasure = ctrl.get_erasure_status().ok();
    Ok(serde_json::json!({
        "mode": "cluster",
        "cluster_id": snap.cluster_id,
        "term": snap.term.0,
        "revision": snap.revision,
        "quorum_size": snap.quorum_size,
        "agents_count": snap.agents.len(),
        "degraded_nodes": degraded_nodes,
        "offline_nodes": offline_nodes,
        "replica_groups_count": snap.replica_groups.len(),
        "sub_quorum_groups": sub_quorum_groups,
        "in_flight_maintenance": maintenance,
        "preflight": preflight,
        "erasure_status": erasure,
    }))
}

fn get_node_metrics(
    ctrl: &ControllerClient,
    node_id: Option<&str>,
) -> Result<serde_json::Value, String> {
    let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
    Ok(node_metrics(&snap.agents, node_id))
}

fn node_metrics(agents: &[AgentRecord], node_id: Option<&str>) -> serde_json::Value {
    let nodes: Vec<_> = agents
        .iter()
        .filter(|a| {
            node_id.is_none_or(|id| {
                a.node_id == id
                    || a.rack == id
                    || a.last_status
                        .as_ref()
                        .and_then(|s| s.group_id)
                        .is_some_and(|g| g.to_hex() == id)
            })
        })
        .map(|a| {
            let st = a.last_status.as_ref();
            let cap = st.map(|s| s.disk.capacity_bytes).unwrap_or(0);
            let used = st.map(|s| s.disk.committed_bytes).unwrap_or(0);
            let disk_pct = used.saturating_mul(100).checked_div(cap).unwrap_or(0);
            let mem_budget = st.map(|s| s.memory.budget_bytes).unwrap_or(0);
            let mem_used = st.map(|s| s.memory.used_bytes).unwrap_or(0);
            let mem_pct = mem_used
                .saturating_mul(100)
                .checked_div(mem_budget)
                .unwrap_or(0);
            serde_json::json!({
                "node_id": a.node_id,
                "pool_id": a.pool_id,
                "rack": a.rack,
                "group_id": st.and_then(|s| s.group_id).map(|g| g.to_hex()),
                "state": a.node_state,
                "role": a.role,
                "capacity_bytes": st.map(|s| s.disk.capacity_bytes),
                "committed_bytes": st.map(|s| s.disk.committed_bytes),
                "disk_pressure_pct": disk_pct,
                "reusable_bytes": st.map(|s| s.disk.reusable_bytes),
                "gc_runs_total": st.map(|s| s.disk.gc_runs_total),
                "mem_used_bytes": st.map(|s| s.memory.used_bytes),
                "mem_budget_bytes": st.map(|s| s.memory.budget_bytes),
                "mem_pressure_pct": mem_pct,
                "lag_orders": st.and_then(|s| s.replication.as_ref()).map(|r| r.committed_order.saturating_sub(r.applied_order)),
                "in_flight_maintenance": st.map(|s| &s.in_flight_maintenance),
            })
        })
        .collect();
    serde_json::Value::from_iter([("nodes", serde_json::Value::Array(nodes))])
}

fn get_scrub_status(
    ctrl: &ControllerClient,
    target: Option<&str>,
) -> Result<serde_json::Value, String> {
    let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
    Ok(scrub_status(&snap.agents, target))
}

fn scrub_status(agents: &[AgentRecord], target: Option<&str>) -> serde_json::Value {
    let scrub: Vec<_> = agents
        .iter()
        .filter(|a| target.is_none_or(|t| a.node_id == t || a.pool_id == t || a.rack == t))
        .map(|a| {
            let st = a.last_status.as_ref();
            let rec = st
                .and_then(|s| s.replication.as_ref())
                .and_then(|r| r.last_reconcile.as_ref());
            serde_json::json!({
                "node_id": a.node_id,
                "in_flight_maintenance": st.map(|s| &s.in_flight_maintenance),
                "scrub_lag_pct": rec.map(|r| stripe_degradation_pct(r.stripes_healthy, r.stripes_degraded)),
                "stripes_healthy": rec.map(|r| r.stripes_healthy),
                "stripes_degraded": rec.map(|r| r.stripes_degraded),
                "stripes_repaired": rec.map(|r| r.stripes_repaired),
                "brake_triggered": rec.and_then(|r| r.brake_triggered.as_ref()).map(|b| format!("{b:?}")),
            })
        })
        .collect();
    serde_json::Value::from_iter([("scrub", serde_json::Value::Array(scrub))])
}

fn explain_placement(
    ctrl: &ControllerClient,
    key_or_group: &str,
) -> Result<serde_json::Value, String> {
    let erasure = ctrl.get_erasure_status().ok();
    let snap = ctrl.cluster_snapshot().map_err(|e| e.to_string())?;
    let groups: Vec<_> = snap
        .replica_groups
        .iter()
        .filter(|g| key_or_group.is_empty() || g.group_id.to_string().contains(key_or_group))
        .take(8)
        .map(|g| {
            serde_json::json!({
                "group_id": g.group_id,
                "leader_replica": g.leader_replica,
                "term": g.term.0,
                "members": g.members,
                "erasure": g.erasure,
                "sub_quorum_fail_closed": g.sub_quorum_fail_closed,
            })
        })
        .collect();
    Ok(serde_json::json!({
        "query": key_or_group,
        "erasure_status": erasure,
        "matching_groups": groups,
    }))
}

fn list_log_metadata(
    fetch: impl FnOnce(usize) -> model::Result<Vec<OutboxEventRecord>>,
    node_id: Option<&str>,
    limit: Option<usize>,
) -> Result<serde_json::Value, String> {
    const DEFAULT_LIMIT: usize = 16;
    const MAX_LIMIT: usize = 64;
    let cap = limit.unwrap_or(DEFAULT_LIMIT).min(MAX_LIMIT);
    if cap == 0 {
        return Ok(serde_json::json!({"events":[]}));
    }
    let events = fetch(cap)
        .map_err(|err| format!("read recent outbox events: {err}"))?
        .into_iter()
        .filter(|ev| node_id.is_none_or(|id| ev.event.subject == id))
        .take(cap)
        .map(|ev| {
            // Bound borrowed fields before JSON serialization. Never format arbitrary event data.
            let summary = ev
                .event
                .data
                .get("summary")
                .and_then(|v| v.as_str())
                .unwrap_or(&ev.event.event_type);
            serde_json::json!({
                "seq": ev.seq,
                "id": truncate_utf8(&ev.event.id, MAX_EVENT_FIELD_BYTES),
                "type": truncate_utf8(&ev.event.event_type, MAX_EVENT_FIELD_BYTES),
                "subject": truncate_utf8(&ev.event.subject, MAX_EVENT_FIELD_BYTES),
                "severity": ev.event.severity,
                "time_ms": ev.event.time_ms,
                "summary": truncate_utf8(summary, MAX_EVENT_FIELD_BYTES),
            })
        })
        .collect();
    Ok(serde_json::Value::from_iter([(
        "events",
        serde_json::Value::Array(events),
    )]))
}

#[cfg(test)]
mod tests;
