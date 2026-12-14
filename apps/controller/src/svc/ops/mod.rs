//! Operability handlers: cluster telemetry summary, doctor, preflight, topology planner,
//! and rolling upgrade `ClusterFeatureGate` planning/verification.

mod lifecycle;
mod limits;

pub(crate) use lifecycle::{build_upgrade_plan, verify_and_activate_upgrade};
pub(crate) use limits::{build_preflight_report, build_topology_plan};

use crate::consensus::ConsensusEngine;
use contracts::{
    agent::NodeState,
    ops::{DoctorCheckItem, DoctorCheckStatus, DoctorReport},
};
use model::Result;
use pki::now_ms;

pub(crate) fn build_doctor_report(consensus: &ConsensusEngine) -> Result<DoctorReport> {
    let now_ms = now_ms();
    let store = consensus.store();
    let meta = store.raft_meta();
    let agents = consensus.ephemeral().merge_agents(&store.agents_snapshot());
    let groups = store.list_replica_groups_arc()?;
    let dlq = store.hook_dlq_count();
    let mut checks = Vec::new();

    let quorum_ok = consensus.has_active_quorum();
    checks.push(DoctorCheckItem {
        id: "controller.quorum".into(),
        category: "consensus".into(),
        status: if quorum_ok {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        summary: format!(
            "quorum_ok={quorum_ok} applied_order={} committed_order={} epoch={}",
            meta.applied_order, meta.committed_order, meta.cluster_epoch
        ),
        remediation: (!quorum_ok)
            .then(|| "Restore majority of gamja-controller replicas".to_owned()),
    });

    let ca_ok = store.get_ca_root()?.is_some();
    checks.push(DoctorCheckItem {
        id: "security.ca_root".into(),
        category: "security".into(),
        status: if ca_ok {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        summary: if ca_ok {
            "Cluster Root CA initialized".into()
        } else {
            "Cluster Root CA missing".into()
        },
        remediation: (!ca_ok).then(|| "Run gamja-controller init".to_owned()),
    });

    match store.verify_full_audit_chain() {
        Ok(entries) => checks.push(DoctorCheckItem {
            id: "security.audit_chain".into(),
            category: "security".into(),
            status: DoctorCheckStatus::Pass,
            summary: format!("Verified {entries} BLAKE3 audit log entries"),
            remediation: None,
        }),
        Err(err) => checks.push(DoctorCheckItem {
            id: "security.audit_chain".into(),
            category: "security".into(),
            status: DoctorCheckStatus::Fail,
            summary: format!("Audit chain verification failed: {err}"),
            remediation: Some("Inspect controller state store for tampering or corruption".into()),
        }),
    }

    let degraded_or_fenced = agents
        .iter()
        .filter(|a| !matches!(a.node_state, NodeState::Active | NodeState::Cordoned))
        .count();
    let agent_status = if agents.is_empty() {
        DoctorCheckStatus::Warn
    } else if degraded_or_fenced == 0 {
        DoctorCheckStatus::Pass
    } else if degraded_or_fenced == agents.len() {
        DoctorCheckStatus::Fail
    } else {
        DoctorCheckStatus::Warn
    };
    checks.push(DoctorCheckItem {
        id: "cluster.agents".into(),
        category: "cluster".into(),
        status: agent_status,
        summary: format!(
            "total={} unhealthy_or_draining={degraded_or_fenced}",
            agents.len()
        ),
        remediation: (degraded_or_fenced > 0)
            .then(|| "Inspect degraded/fenced nodes and restore connectivity".to_owned()),
    });

    let fail_closed = groups.iter().filter(|g| g.sub_quorum_fail_closed).count();
    checks.push(DoctorCheckItem {
        id: "replication.groups".into(),
        category: "replication".into(),
        status: if fail_closed == 0 {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        summary: format!(
            "groups={} sub_quorum_fail_closed={fail_closed}",
            groups.len()
        ),
        remediation: (fail_closed > 0)
            .then(|| "Restore quorum peers or run break-glass force-recover".to_owned()),
    });

    checks.push(DoctorCheckItem {
        id: "events.hook_dlq".into(),
        category: "events".into(),
        status: if dlq == 0 {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Warn
        },
        summary: format!("dlq_entries={}", dlq),
        remediation: (dlq != 0)
            .then(|| "Replay failed webhook deliveries via /v1/ctrl/hooks/dlq/replay".to_owned()),
    });

    Ok(DoctorReport::from_checks(now_ms, checks))
}
