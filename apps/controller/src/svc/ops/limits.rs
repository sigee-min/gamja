//! Zero-knob resource limit preflight and cluster topology placement planner.

use crate::consensus::ConsensusEngine;
use contracts::{
    agent::NodeState,
    ops::{
        DoctorCheckItem, DoctorCheckStatus, PlacementPolicySummary, PreflightReport,
        TopologyPlanReport, compute_zero_knob_limits,
    },
    replication::resolve_scheme,
};
use model::Result;
use pki::now_ms;
use std::collections::BTreeSet;

pub(crate) fn build_preflight_report(consensus: &ConsensusEngine) -> Result<PreflightReport> {
    let now_ms = now_ms();
    let sys_mem = model::sys_mem::detect();
    let host_ram = sys_mem.host_available_bytes.unwrap_or(0);
    let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let limits = compute_zero_knob_limits(host_ram, cores, 1, sys_mem.cgroup_limit_bytes);

    let quorum_ok = consensus.has_active_quorum();
    let state_ok = consensus.config().state_dir.is_dir();
    let ca_ok = consensus.store().get_ca_root()?.is_some();

    let checks = vec![
        DoctorCheckItem {
            id: "preflight.quorum".into(),
            category: "consensus".into(),
            status: if quorum_ok {
                DoctorCheckStatus::Pass
            } else {
                DoctorCheckStatus::Fail
            },
            summary: format!("controller quorum active={quorum_ok}"),
            remediation: (!quorum_ok)
                .then(|| "Ensure controller ensemble quorum is healthy".into()),
        },
        DoctorCheckItem {
            id: "preflight.state_dir".into(),
            category: "storage".into(),
            status: if state_ok {
                DoctorCheckStatus::Pass
            } else {
                DoctorCheckStatus::Fail
            },
            summary: format!("state_dir={}", consensus.config().state_dir.display()),
            remediation: (!state_ok).then(|| "Ensure state_dir exists and is writable".into()),
        },
        DoctorCheckItem {
            id: "preflight.ca_root".into(),
            category: "security".into(),
            status: if ca_ok {
                DoctorCheckStatus::Pass
            } else {
                DoctorCheckStatus::Fail
            },
            summary: format!("ca_initialized={ca_ok}"),
            remediation: (!ca_ok).then(|| "Initialize Root CA before admitting nodes".into()),
        },
        DoctorCheckItem {
            id: "preflight.zero_knob".into(),
            category: "resources".into(),
            status: DoctorCheckStatus::Pass,
            summary: format!(
                "effective_ram={}B worker_threads={} max_open_files={}",
                limits.effective_ram_bytes, limits.worker_threads, limits.max_open_files
            ),
            remediation: None,
        },
    ];
    let ready = checks.iter().all(|c| c.status != DoctorCheckStatus::Fail);

    Ok(PreflightReport {
        generated_at_ms: now_ms,
        ready,
        checks,
        limits: Some(limits),
    })
}

pub(crate) fn build_topology_plan(consensus: &ConsensusEngine) -> Result<TopologyPlanReport> {
    let store = consensus.store();
    let meta = store.raft_meta();
    let agents = consensus.ephemeral().merge_agents(&store.agents_snapshot());
    let groups = store.list_replica_groups_arc()?;
    let (primary_policy, named) = store.placement_plan_policies();

    let active_set: BTreeSet<_> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.replica_id)
        .collect();
    let active_nodes = active_set.len();

    let under_replicated_groups = groups
        .iter()
        .filter(|g| {
            g.sub_quorum_fail_closed
                || g.members
                    .iter()
                    .filter(|id| active_set.contains(id))
                    .count()
                    < g.members.len()
        })
        .count();

    let policies: Vec<PlacementPolicySummary> = std::iter::once(&primary_policy)
        .chain(&named)
        .map(|p| PlacementPolicySummary {
            policy_id: p.policy_id.clone(),
            erasure_policy: format!("{:?}", p.erasure_policy),
            failure_domain: p.failure_domain.clone(),
            required_zone: p.required_zone.clone(),
            preferred_media_class: p.preferred_media_class.clone(),
            single_node_disk_ec: p.single_node_disk_ec,
        })
        .collect();

    let mut recommendations = Vec::new();
    let distinct_racks: BTreeSet<&str> = agents
        .iter()
        .filter(|a| matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .map(|a| a.rack.as_str())
        .filter(|r| !r.is_empty())
        .collect();
    if active_nodes >= 3 && distinct_racks.len() < 3 {
        recommendations.push(format!(
            "Spread {active_nodes} active nodes across >= 3 distinct racks (currently {}) for quorum and stripe fault-domain safety",
            distinct_racks.len()
        ));
    }
    if active_nodes < 3 {
        recommendations.push(format!(
            "Cluster has {active_nodes} active node(s); >= 3 nodes across disjoint racks required for multi-node quorum & Tier 2 EC"
        ));
    }
    if under_replicated_groups > 0 {
        recommendations.push(format!(
            "{under_replicated_groups} replica group(s) have degraded or missing members; heal or replace replicas"
        ));
    }
    let current_floor = groups
        .iter()
        .filter_map(|g| g.erasure)
        .max_by_key(|s| (s.guaranteed_tolerable_losses(), s.parity_shards()));
    let resolution = resolve_scheme(
        primary_policy.erasure_policy,
        active_nodes,
        usize::from(active_nodes == 1),
        primary_policy.single_node_disk_ec,
        current_floor,
    );
    let tier2_desc = resolution
        .tier2_scheme
        .map_or_else(|| "none".to_owned(), |s| format!("{s:?}"));
    recommendations.push(format!(
        "Recommended placement: tier1_replicas={} tier2_scheme={} ({})",
        resolution.tier1_replicas, tier2_desc, resolution.next_upgrade_hint
    ));

    Ok(TopologyPlanReport {
        epoch: meta.cluster_epoch.max(1),
        total_nodes: agents.len(),
        active_nodes,
        total_groups: groups.len(),
        under_replicated_groups,
        policies,
        recommendations,
    })
}
