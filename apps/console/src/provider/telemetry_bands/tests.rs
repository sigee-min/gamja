use super::*;
use contracts::{
    agent::{AgentStatus, DeviceTelemetry, MaintenanceKind, NodeState},
    replication::{
        AuthorityTerm, ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole, ReplicationStatus,
    },
};

#[test]
fn micro_stores_use_first_live_match_and_fall_back_for_missing_nodes() {
    let agents = [card("node-z"), card("missing"), card("node-a")];
    let live_io = [
        telemetry("node-a", 18, MaintenanceKind::Rebalance),
        telemetry("node-z", 20, MaintenanceKind::Scrub),
        telemetry("node-z", 24, MaintenanceKind::OnlineGc),
    ];
    let bands = build_bands(&agents, &live_io);

    assert_eq!(
        bands
            .micro_stores
            .iter()
            .map(|cell| cell.id.as_str())
            .collect::<Vec<_>>(),
        ["node-z", "missing", "node-a"]
    );
    let first = &bands.micro_stores[0];
    assert_eq!(
        first.latency_ms,
        latency_percentiles_ms(&live_io[1].io.latency).1
    );
    assert_eq!(first.in_flight_maintenance, ["scrub"]);
    let missing = &bands.micro_stores[1];
    assert_eq!(missing.latency_ms, bands.p99_ms);
    assert!(missing.in_flight_maintenance.is_empty());
    assert_eq!(bands.micro_stores[2].in_flight_maintenance, ["rebalance"]);

    // Both duplicate responses still contribute to cluster-wide counters.
    assert_eq!(bands.latency_histogram[24], 1);
    assert_eq!(bands.read_write_series.m15[0].read_iops, 3.0);
}

#[test]
fn micro_store_cap_preserves_device_order_and_all_cluster_aggregates() {
    let mut agents: Vec<_> = (0..MAX_MICRO_STORE_CELLS - 1)
        .map(|i| card(&format!("node-{i}")))
        .collect();
    let mut boundary = card("boundary");
    boundary.memory.used_bytes = 9;
    boundary.memory.budget_bytes = 12;
    boundary.devices = vec![device(8), device(3)];
    agents.push(boundary);

    let mut tail = card("tail");
    tail.node_state = NodeState::Cordoned;
    tail.memory.used_bytes = 6;
    tail.memory.budget_bytes = 8;
    tail.disk.committed_bytes = 42;
    tail.disk.gc_runs_total = 7;
    tail.replication = Some(ReplicationStatus {
        role: ReplicaRole::Follower,
        group: ReplicaGroupId([1; 16]),
        replica: ReplicaId([2; 16]),
        term: AuthorityTerm(1),
        committed_order: 0,
        applied_order: 0,
        fenced: false,
        peers: Vec::new(),
        local_shards: 0,
        local_shard_bytes: 0,
        stripe_manifests: 0,
        last_reconcile: Some(ReconcileReport {
            stripes_healthy: 3,
            stripes_degraded: 1,
            ..Default::default()
        }),
        auto_seal: Default::default(),
        orphan_gc: Default::default(),
    });
    agents.push(tail);

    let live_io = [
        telemetry("tail", 23, MaintenanceKind::OnlineGc),
        telemetry("boundary", 21, MaintenanceKind::Scrub),
    ];
    let bands = build_bands(&agents, &live_io);

    assert_eq!(bands.micro_stores.len(), MAX_MICRO_STORE_CELLS);
    for (cell, agent) in bands.micro_stores[..MAX_MICRO_STORE_CELLS - 1]
        .iter()
        .zip(&agents)
    {
        assert_eq!(cell.id, agent.node_id);
    }
    let last = &bands.micro_stores[MAX_MICRO_STORE_CELLS - 1];
    assert_eq!(last.id, "boundary:disk-8");
    assert_eq!(last.memory_lease_bytes, 4);
    assert_eq!(last.pressure_pct, 75.0);
    assert_eq!(last.in_flight_maintenance, ["scrub"]);
    assert_eq!(
        last.latency_ms,
        latency_percentiles_ms(&live_io[1].io.latency).1
    );

    assert_eq!(bands.elastic_memory.used, 15);
    assert_eq!(bands.elastic_memory.budget, 20);
    assert_eq!(bands.delta_overlay_pressure_pct, 75.0);
    assert_eq!(bands.capacity_waterfall.physical, 42);
    assert_eq!(bands.scrub_pct, 75.0);
    assert_eq!(bands.qos_pipe.p2, 4);
    assert_eq!(bands.workload_mix.csi, 7);
    assert_eq!(bands.latency_histogram[23], 1);
    assert_eq!(bands.read_write_series.m15[0].read_iops, 2.0);
}

fn build_bands(agents: &[AgentCardView], live_io: &[AgentTelemetry]) -> OverviewTelemetryBands {
    build_overview_telemetry_bands(TelemetryInputs {
        agents,
        live_io,
        analysis: None,
        table_telemetry: None,
        usage: None,
        history_15m: &[],
        history_1h: &[],
        history_6h: &[],
        now_ms: 1234,
    })
}

fn card(node_id: &str) -> AgentCardView {
    AgentCardView {
        replica_id: String::new(),
        group_id: None,
        node_id: node_id.to_owned(),
        pool_id: String::new(),
        rack: String::new(),
        rpc_addr: String::new(),
        metrics_addr: None,
        role: String::new(),
        node_state: NodeState::Degraded,
        generation: 0,
        uptime_secs: 0,
        version: String::new(),
        last_heartbeat_ms: 0,
        snapshot_pin_ttl_secs: 0,
        disk: Default::default(),
        memory: Default::default(),
        replication: None,
        devices: Vec::new(),
    }
}

fn telemetry(node_id: &str, latency_bucket: usize, maintenance: MaintenanceKind) -> AgentTelemetry {
    let mut io = contracts::agent::IoTelemetryCounters {
        reads: 1,
        ..Default::default()
    };
    io.latency[latency_bucket] = 1;
    AgentTelemetry {
        io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
        status: AgentStatus {
            replica_id: ReplicaId([1; 16]),
            pool_id: String::new(),
            node_id: node_id.to_owned(),
            rack: String::new(),
            node_state: NodeState::Active,
            role: ReplicaRole::Standalone,
            group_id: None,
            last_term: AuthorityTerm::ZERO,
            last_order: 0,
            committed_order: 0,
            applied_order: 0,
            generation: 0,
            uptime_secs: 0,
            version: String::new(),
            disk: Default::default(),
            memory: Default::default(),
            replication: None,
            activity: Default::default(),
            rpc_addr: String::new(),
            metrics_addr: None,
            in_flight_maintenance: vec![maintenance],
        },
        io,
        devices: Vec::new(),
        table: None,
    }
}

fn device(id: u32) -> DeviceTelemetry {
    DeviceTelemetry {
        id,
        uuid: String::new(),
        path: None,
        error: None,
        kind: String::new(),
        state: String::new(),
        capacity_bytes: 0,
        observed_capacity_bytes: 0,
        committed_bytes: 0,
        pending_bytes: 0,
        logical_sector_bytes: 0,
        physical_sector_bytes: 0,
    }
}
