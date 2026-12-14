use crate::store::{PrimaryClaimOutcome, ReplicaTermPolicy};
use contracts::{
    agent::{AgentStatus, MaintenanceKind, NodeState},
    controller::{AgentRecord, HeartbeatItem, NodeDescriptor, ReplicaGroupRecord},
    replication::{
        AuthorityTerm, AutoSealStats, OrphanShardGcStats, ReplicaGroupId, ReplicaId, ReplicaRole,
        ReplicationStatus,
    },
};

pub(super) fn build_agent_status(
    item: &HeartbeatItem,
    descriptor: &NodeDescriptor,
    group_id: Option<ReplicaGroupId>,
    maintenance: &[MaintenanceKind],
    existing_status: Option<&AgentStatus>,
) -> AgentStatus {
    let replication = item.quorum.as_ref().map(|q| ReplicationStatus {
        role: item.role,
        group: group_id.unwrap_or(ReplicaGroupId(item.replica_id.0)),
        replica: item.replica_id,
        term: AuthorityTerm(item.last_term),
        committed_order: item.durable_order,
        applied_order: item.durable_order,
        fenced: q.fenced || item.node_state == NodeState::Fenced,
        peers: q.peers.clone(),
        local_shards: 0,
        local_shard_bytes: 0,
        stripe_manifests: 0,
        last_reconcile: item.reconcile_report.clone(),
        auto_seal: AutoSealStats::default(),
        orphan_gc: OrphanShardGcStats::default(),
    });
    let (mut disk, mut memory, mut activity) =
        existing_status.map_or_else(Default::default, |s| (s.disk, s.memory, s.activity));
    activity.draining = item.quorum.as_ref().is_some_and(|q| q.draining);
    (disk.capacity_bytes, disk.committed_bytes) = (item.capacity_bytes, item.committed_bytes);
    (
        memory.budget_bytes,
        memory.used_bytes,
        memory.s3_fifo_hits_total,
    ) = (
        item.memory_budget_bytes,
        item.memory_used_bytes,
        item.s3_fifo_hits_total,
    );
    (
        activity.transactions,
        activity.read_views,
        activity.write_waiters,
        activity.journal_waiters,
    ) = (
        item.activity_transactions as usize,
        item.activity_read_views as usize,
        item.activity_write_waiters as usize,
        item.activity_journal_waiters as usize,
    );

    AgentStatus {
        replica_id: item.replica_id,
        pool_id: descriptor.pool_id.clone(),
        node_id: descriptor.node_id.clone(),
        rack: descriptor.rack.clone(),
        node_state: item.node_state,
        role: item.role,
        group_id,
        last_term: AuthorityTerm(item.last_term),
        last_order: item.durable_order,
        committed_order: item.durable_order,
        applied_order: item.durable_order,
        generation: existing_status.map_or(0, |s| s.generation),
        uptime_secs: existing_status.map_or(0, |s| s.uptime_secs),
        version: descriptor.version.clone(),
        disk,
        memory,
        replication,
        activity,
        rpc_addr: descriptor.rpc_addr.clone(),
        metrics_addr: descriptor.metrics_addr.clone(),
        in_flight_maintenance: maintenance.to_vec(),
    }
}

pub(super) fn resolve_effective_state(
    gate: &contracts::ops::ClusterFeatureGate,
    desired_state: Option<NodeState>,
    status: &AgentStatus,
    existing_group: Option<&ReplicaGroupRecord>,
    leader_is_follower: bool,
) -> NodeState {
    if crate::store::feature_gate::excludes_reader(gate, &status.version) {
        return NodeState::Fenced;
    }
    if let Some(grp) = existing_group
        && ReplicaTermPolicy::evaluate_primary_claim(
            grp,
            status.replica_id,
            status.role,
            status.last_term,
            leader_is_follower,
        ) == PrimaryClaimOutcome::FenceStaleOrRoguePrimary
    {
        return NodeState::Fenced;
    }
    match (desired_state, status.node_state) {
        (_, NodeState::Fenced) => NodeState::Fenced,
        (Some(NodeState::Fenced), NodeState::Active) => {
            if ReplicaTermPolicy::can_clear_fenced(
                existing_group,
                status.replica_id,
                status.role,
                status.last_term,
            ) {
                NodeState::Active
            } else {
                NodeState::Fenced
            }
        }
        (Some(NodeState::Active), NodeState::Degraded) => NodeState::Degraded,
        (Some(NodeState::Degraded), NodeState::Active) => NodeState::Active,
        (Some(prev), _) => prev,
        (None, reported) => reported,
    }
}

pub(super) fn group_requires_upsert(
    existing_group: Option<&ReplicaGroupRecord>,
    status: &AgentStatus,
    leader_is_follower: bool,
) -> bool {
    match (status.group_id, existing_group) {
        (Some(_), None) => status.role == ReplicaRole::Primary,
        (Some(_), Some(grp)) if status.role != ReplicaRole::Standalone => {
            !grp.members.contains(&status.replica_id)
                || ReplicaTermPolicy::evaluate_primary_claim(
                    grp,
                    status.replica_id,
                    status.role,
                    status.last_term,
                    leader_is_follower,
                ) == PrimaryClaimOutcome::PromoteEqualTermHandoff
        }
        _ => false,
    }
}

// Persist changes to the evidence used by platform placement, without
// proposing a Raft write for every advancement of durable_order.
pub(super) fn quorum_changed(previous: Option<&AgentStatus>, current: &AgentStatus) -> bool {
    let Some(previous) = previous else {
        return current.replication.is_some();
    };
    match (&previous.replication, &current.replication) {
        (None, None) => false,
        (Some(old), Some(new)) => {
            old.group != new.group
                || old.term != new.term
                || old.role != new.role
                || old.fenced != new.fenced
                || previous.activity.draining != current.activity.draining
                || old.peers.len() != new.peers.len()
                || old
                    .peers
                    .iter()
                    .zip(&new.peers)
                    .any(|(a, b)| a.replica != b.replica || a.reachable != b.reachable)
        }
        _ => true,
    }
}

pub(super) fn agent_durable_fields_changed(
    existing: Option<&AgentRecord>,
    replica_id: ReplicaId,
    descriptor: &NodeDescriptor,
    expected_role: ReplicaRole,
    effective_state: NodeState,
) -> bool {
    existing.is_none_or(|ex| {
        ex.replica_id != replica_id
            || ex.pool_id != descriptor.pool_id
            || ex.node_id != descriptor.node_id
            || ex.rack != descriptor.rack
            || ex.rpc_addr != descriptor.rpc_addr
            || ex.metrics_addr != descriptor.metrics_addr
            || ex.role != expected_role
            || ex.node_state != effective_state
            || ex.zone != descriptor.zone
            || ex.media_class != descriptor.media_class
            || ex.tier_role != descriptor.tier_role
            || ex.labels != descriptor.labels
            || ex.primary_affinity != descriptor.primary_affinity
            || ex
                .last_status
                .as_ref()
                .map(|s| s.version.as_str())
                .unwrap_or("")
                != descriptor.version
    })
}

pub(super) fn build_agent_record(
    descriptor: NodeDescriptor,
    status: AgentStatus,
    expected_role: ReplicaRole,
    effective_state: NodeState,
    now_ms: u64,
) -> AgentRecord {
    AgentRecord {
        replica_id: status.replica_id,
        pool_id: descriptor.pool_id,
        node_id: descriptor.node_id,
        rack: descriptor.rack,
        rpc_addr: descriptor.rpc_addr,
        metrics_addr: descriptor.metrics_addr,
        role: expected_role,
        node_state: effective_state,
        last_heartbeat_ms: now_ms,
        last_status: Some(status),
        zone: descriptor.zone,
        media_class: descriptor.media_class,
        tier_role: descriptor.tier_role,
        labels: descriptor.labels,
        primary_affinity: descriptor.primary_affinity,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::replication::ReconcileReport;

    fn test_descriptor() -> NodeDescriptor {
        NodeDescriptor {
            group_id: Some(ReplicaGroupId([7u8; 16])),
            node_id: "node-reconcile-test".into(),
            pool_id: "pool-1".into(),
            rack: "rack-a".into(),
            rpc_addr: "127.0.0.1:28001".into(),
            metrics_addr: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
            version: "0.2.5".into(),
        }
    }

    fn test_item(reconcile_report: Option<ReconcileReport>) -> HeartbeatItem {
        HeartbeatItem {
            replica_id: ReplicaId([3u8; 16]),
            descriptor_hash: 1,
            descriptor: None,
            node_state: NodeState::Active,
            role: ReplicaRole::Primary,
            last_term: 4,
            durable_order: 100,
            in_flight_maintenance: 0,
            capacity_bytes: 1_000,
            committed_bytes: 100,
            memory_used_bytes: 50,
            memory_budget_bytes: 500,
            activity_transactions: 1,
            activity_read_views: 0,
            activity_write_waiters: 0,
            activity_journal_waiters: 0,
            s3_fifo_hits_total: 10,
            quorum: reconcile_report
                .as_ref()
                .map(|_| contracts::controller::HeartbeatQuorum {
                    fenced: false,
                    draining: false,
                    peers: vec![],
                }),
            reconcile_report,
        }
    }

    #[test]
    fn absent_and_zero_count_reconcile_reports_clear_or_replace_stale_stripe_counts() {
        let desc = test_descriptor();
        let group = desc.group_id;

        // Initial heartbeat reports nonzero healthy and degraded stripes.
        let initial_report = ReconcileReport {
            stripes_scanned: 50,
            stripes_healthy: 48,
            stripes_degraded: 2,
            ..ReconcileReport::default()
        };
        let initial_status =
            build_agent_status(&test_item(Some(initial_report)), &desc, group, &[], None);
        let initial_rec = initial_status
            .replication
            .as_ref()
            .and_then(|r| r.last_reconcile.as_ref())
            .expect("initial reconcile report stored");
        assert_eq!(
            (initial_rec.stripes_healthy, initial_rec.stripes_degraded),
            (48, 2)
        );

        // Case 1: Subsequent heartbeat with an absent reconcile report clears stale counts.
        let cleared_status =
            build_agent_status(&test_item(None), &desc, group, &[], Some(&initial_status));
        assert_eq!(
            cleared_status
                .replication
                .as_ref()
                .and_then(|r| r.last_reconcile.as_ref()),
            None,
            "absent reconcile report must clear previous last_reconcile instead of retaining stale stripe counts"
        );

        // Case 2: Subsequent heartbeat with an explicit zero-count reconcile report replaces stale counts.
        let zero_report = ReconcileReport::default();
        let zeroed_status = build_agent_status(
            &test_item(Some(zero_report.clone())),
            &desc,
            group,
            &[],
            Some(&initial_status),
        );
        let zeroed_rec = zeroed_status
            .replication
            .as_ref()
            .and_then(|r| r.last_reconcile.as_ref())
            .expect("explicit zero-count reconcile report must be preserved as Some");
        assert_eq!(zeroed_rec, &zero_report);
        assert_eq!(
            (zeroed_rec.stripes_healthy, zeroed_rec.stripes_degraded),
            (0, 0)
        );

        // Case 3: From no prior replication status, absent -> None while explicit zero-count -> Some(zero).
        let fresh_absent = build_agent_status(&test_item(None), &desc, group, &[], None);
        assert!(fresh_absent.replication.is_none());

        let fresh_zero = build_agent_status(
            &test_item(Some(zero_report.clone())),
            &desc,
            group,
            &[],
            None,
        );
        assert_eq!(
            fresh_zero
                .replication
                .as_ref()
                .and_then(|r| r.last_reconcile.as_ref()),
            Some(&zero_report)
        );
    }
}
