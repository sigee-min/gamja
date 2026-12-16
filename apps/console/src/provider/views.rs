//! Cluster observability view models and `ClusterProvider::cluster_view` builders.

use super::{
    ClusterProvider, DEFAULT_SNAPSHOT_PIN_TTL_SECS, map_devices,
    telemetry_bands::{TelemetryInputs, build_overview_telemetry_bands},
    telemetry_cache::parse_agent_addr,
};
use crate::{
    encode_hex,
    table_view::{TableClusterTelemetry, TableOverviewView, collect_table_observability},
};
use contracts::{
    agent::{AgentAdmin, AgentStatus, DeviceTelemetry, DiskGcStats, ElasticMemoryStats, NodeState},
    controller::{AgentRecord, ControllerPeerStatus, JoinTokenSummary, ReplicaGroupRecord},
    ops::OverviewTelemetryBands,
    replication::{ReplicaId, ReplicationStatus, quorum_size},
};
use dashboard::provider::now_ms;
use model::{Result, exec::global_fanout_pool};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr};

/// Per-member Tier 1 replication health and lag view inside [`ReplicaGroupView`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicaMemberView {
    pub replica_id: String,
    pub node_id: String,
    pub role: String,
    pub node_state: NodeState,
    pub reachable: bool,
    pub term: u64,
    pub committed_order: u64,
    pub applied_order: u64,
    pub lag: u64,
}

/// Tier 1 quorum group & auto-failover telemetry view returned by `/console/api/cluster/snapshot`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplicaGroupView {
    pub group_id: String,
    pub leader_replica: String,
    pub leader_node_id: Option<String>,
    pub term: u64,
    pub quorum_size: usize,
    pub members: Vec<ReplicaMemberView>,
    pub erasure: Option<String>,
    pub last_promotion_ms: u64,
    pub sub_quorum_fail_closed: bool,
}

/// Rich cluster observability snapshot returned by `GET /console/api/cluster/snapshot`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClusterView {
    pub mode: String,
    pub cluster_id: String,
    pub revision: u64,
    pub term: u64,
    pub committed_order: u64,
    pub applied_order: u64,
    pub leader_addr: String,
    pub quorum_size: usize,
    pub ca_sha256_pin: String,
    pub active_join_tokens: usize,
    pub issued_certs_count: usize,
    pub audit_head_seq: u64,
    pub audit_head_hash: String,
    pub captured_at_ms: u64,
    pub controllers: Vec<ControllerPeerStatus>,
    pub replica_groups: Vec<ReplicaGroupView>,
    pub join_tokens: Vec<JoinTokenSummary>,
    pub agents: Vec<AgentCardView>,
    #[serde(default)]
    pub tables: Vec<TableOverviewView>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_telemetry: Option<TableClusterTelemetry>,
    #[serde(flatten, default)]
    pub telemetry_bands: OverviewTelemetryBands,
}

/// Per-agent observability card combining Disk/GC, S3-FIFO/Elastic memory, and Replication/EC metrics.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentCardView {
    pub replica_id: String,
    pub group_id: Option<String>,
    pub node_id: String,
    pub pool_id: String,
    pub rack: String,
    pub rpc_addr: String,
    pub metrics_addr: Option<String>,
    pub role: String,
    pub node_state: NodeState,
    pub generation: u64,
    pub uptime_secs: u64,
    pub version: String,
    pub last_heartbeat_ms: u64,
    pub snapshot_pin_ttl_secs: u64,
    pub disk: DiskGcStats,
    pub memory: ElasticMemoryStats,
    pub replication: Option<ReplicationStatus>,
    #[serde(default)]
    pub devices: Vec<DeviceTelemetry>,
}

impl ClusterProvider {
    pub fn cluster_view(&self) -> Result<ClusterView> {
        self.cluster_view_cache
            .get_or_load(|| self.collect_cluster_view())
    }

    fn collect_cluster_view(&self) -> Result<ClusterView> {
        let now = now_ms();
        if let Some(controller) = &self.controller {
            return self.cluster_view_from_controller(controller);
        }
        self.cluster_view_direct(now)
    }

    fn cluster_view_from_controller(
        &self,
        controller: &transport::ControllerClient,
    ) -> Result<ClusterView> {
        let snap = controller.cluster_snapshot()?;
        let join_tokens = controller.list_join_tokens()?;
        let endpoint_addrs: BTreeMap<String, SocketAddr> = self
            .pool
            .endpoints()
            .into_iter()
            .map(|ep| (ep.node_id, ep.address))
            .collect();
        let targets: Vec<(AgentRecord, Option<SocketAddr>)> = snap
            .agents
            .into_iter()
            .map(|rec| {
                let addr = endpoint_addrs.get(&rec.node_id).copied();
                (rec, addr)
            })
            .collect();

        let resolver = self.telemetry_resolver.clone();
        let collected = global_fanout_pool().map(targets, move |(rec, known_addr)| {
            let addr = known_addr.or_else(|| parse_agent_addr(&rec.rpc_addr));
            let live = resolver
                .agent_client_for(&rec.node_id, addr)
                .and_then(|client| client.telemetry().ok());
            (rec, live)
        })?;

        let mut agents = Vec::with_capacity(collected.len());
        let mut live_io = Vec::new();
        let mut by_replica: BTreeMap<ReplicaId, (AgentCardView, bool)> = BTreeMap::new();

        for (rec, live) in collected {
            if let Some(tel) = &live {
                live_io.push(tel.clone());
            }
            let reachable = live.is_some();
            let replica_id = rec.replica_id;
            let card = build_agent_card_from_record(rec, live);
            by_replica.insert(replica_id, (card.clone(), reachable));
            agents.push(card);
        }

        let replica_groups: Vec<ReplicaGroupView> = snap
            .replica_groups
            .into_iter()
            .map(|g| build_replica_group_view(g, &by_replica))
            .collect();

        let (tables, table_telemetry) =
            collect_table_observability(&self.pool, Some(controller), &live_io);
        let analysis_guard = *self.analysis.lock();
        let usage_report = self.cached_usage()?;
        let telemetry_bands = build_overview_telemetry_bands(TelemetryInputs {
            agents: &agents,
            live_io: &live_io,
            analysis: analysis_guard.as_ref(),
            table_telemetry: table_telemetry.as_ref(),
            usage: usage_report.as_ref().map(|u| &u.summary),
            history_15m: &[],
            history_1h: &[],
            history_6h: &[],
            now_ms: snap.captured_at_ms,
        });

        Ok(ClusterView {
            mode: "cluster".to_owned(),
            cluster_id: snap.cluster_id,
            revision: snap.revision,
            term: snap.term.0,
            committed_order: snap.committed_order,
            applied_order: snap.applied_order,
            leader_addr: snap.leader_addr,
            quorum_size: snap.quorum_size,
            ca_sha256_pin: encode_hex(&snap.ca_sha256_pin),
            active_join_tokens: snap.active_join_tokens,
            issued_certs_count: snap.issued_certs_count,
            audit_head_seq: snap.audit_head_seq,
            audit_head_hash: encode_hex(&snap.audit_head_hash),
            captured_at_ms: snap.captured_at_ms,
            controllers: snap.controllers,
            replica_groups,
            join_tokens,
            agents,
            tables,
            table_telemetry,
            telemetry_bands,
        })
    }

    fn cluster_view_direct(&self, now: u64) -> Result<ClusterView> {
        let telemetry = self.telemetry_resolver.primary_telemetry()?;
        let live_io = [telemetry.clone()];
        let s = telemetry.status;
        let replica_groups = s
            .replication
            .as_ref()
            .map(|r| {
                let mut members = vec![ReplicaMemberView {
                    replica_id: r.replica.to_hex(),
                    node_id: s.node_id.clone(),
                    role: format!("{:?}", r.role).to_ascii_lowercase(),
                    node_state: s.node_state,
                    reachable: !r.fenced,
                    term: r.term.0,
                    committed_order: r.committed_order,
                    applied_order: r.applied_order,
                    lag: r.committed_order.saturating_sub(r.applied_order),
                }];
                for p in &r.peers {
                    members.push(ReplicaMemberView {
                        replica_id: p.replica.to_hex(),
                        node_id: p.node.clone(),
                        role: "follower".to_owned(),
                        node_state: if p.reachable {
                            NodeState::Active
                        } else {
                            NodeState::Fenced
                        },
                        reachable: p.reachable,
                        term: r.term.0,
                        committed_order: r.committed_order,
                        applied_order: p.durable_order,
                        lag: r.committed_order.saturating_sub(p.durable_order),
                    });
                }
                let q = quorum_size(members.len());
                let reachable_cnt = members.iter().filter(|m| m.reachable).count();
                vec![ReplicaGroupView {
                    group_id: r.group.to_hex(),
                    leader_replica: r.replica.to_hex(),
                    leader_node_id: Some(s.node_id.clone()),
                    term: r.term.0,
                    quorum_size: q,
                    members,
                    erasure: None,
                    last_promotion_ms: 0,
                    sub_quorum_fail_closed: reachable_cnt < q,
                }]
            })
            .unwrap_or_default();
        let (tables, table_telemetry) = collect_table_observability(&self.pool, None, &live_io);
        let leader_addr = s.rpc_addr.clone();
        let last_term = s.last_term.0;
        let committed_order = s.committed_order;
        let applied_order = s.applied_order;
        let agents = vec![agent_card_from_status(
            s.replica_id,
            format!("{:?}", s.role).to_ascii_lowercase(),
            now,
            s,
            telemetry.devices,
        )];
        let analysis_guard = *self.analysis.lock();
        let usage_report = self.cached_usage()?;
        let telemetry_bands = build_overview_telemetry_bands(TelemetryInputs {
            agents: &agents,
            live_io: &live_io,
            analysis: analysis_guard.as_ref(),
            table_telemetry: table_telemetry.as_ref(),
            usage: usage_report.as_ref().map(|u| &u.summary),
            history_15m: &[],
            history_1h: &[],
            history_6h: &[],
            now_ms: now,
        });
        Ok(ClusterView {
            mode: "direct".to_owned(),
            cluster_id: "direct-agent".to_owned(),
            revision: 0,
            term: last_term,
            committed_order,
            applied_order,
            leader_addr,
            quorum_size: 1,
            ca_sha256_pin: String::new(),
            active_join_tokens: 0,
            issued_certs_count: 0,
            audit_head_seq: 0,
            audit_head_hash: String::new(),
            captured_at_ms: now,
            controllers: Vec::new(),
            replica_groups,
            join_tokens: Vec::new(),
            agents,
            tables,
            table_telemetry,
            telemetry_bands,
        })
    }
}

fn build_agent_card_from_record(
    rec: AgentRecord,
    live: Option<contracts::agent::AgentTelemetry>,
) -> AgentCardView {
    let role = format!("{:?}", rec.role).to_ascii_lowercase();
    if let Some(telemetry) = live {
        let mut card = agent_card_from_status(
            rec.replica_id,
            role,
            rec.last_heartbeat_ms,
            telemetry.status,
            telemetry.devices,
        );
        card.node_state = rec.node_state;
        return card;
    }
    if let Some(status) = rec.last_status {
        let mut card = agent_card_from_status(
            rec.replica_id,
            role,
            rec.last_heartbeat_ms,
            status,
            Vec::new(),
        );
        card.node_state = rec.node_state;
        return card;
    }
    AgentCardView {
        replica_id: rec.replica_id.to_hex(),
        group_id: None,
        node_id: rec.node_id,
        pool_id: rec.pool_id,
        rack: rec.rack,
        rpc_addr: rec.rpc_addr,
        metrics_addr: rec.metrics_addr,
        role,
        node_state: rec.node_state,
        generation: 0,
        uptime_secs: 0,
        version: String::new(),
        last_heartbeat_ms: rec.last_heartbeat_ms,
        snapshot_pin_ttl_secs: DEFAULT_SNAPSHOT_PIN_TTL_SECS,
        disk: DiskGcStats::default(),
        memory: ElasticMemoryStats::default(),
        replication: None,
        devices: Vec::new(),
    }
}

fn agent_card_from_status(
    replica_id: ReplicaId,
    role: String,
    last_heartbeat_ms: u64,
    s: AgentStatus,
    devices: Vec<DeviceTelemetry>,
) -> AgentCardView {
    AgentCardView {
        replica_id: replica_id.to_hex(),
        group_id: s.group_id.map(|g| g.to_hex()),
        node_id: s.node_id,
        pool_id: s.pool_id,
        rack: s.rack,
        rpc_addr: s.rpc_addr,
        metrics_addr: s.metrics_addr,
        role,
        node_state: s.node_state,
        generation: s.generation,
        uptime_secs: s.uptime_secs,
        version: s.version,
        last_heartbeat_ms,
        snapshot_pin_ttl_secs: DEFAULT_SNAPSHOT_PIN_TTL_SECS,
        disk: s.disk,
        memory: s.memory,
        replication: s.replication,
        devices: map_devices(devices),
    }
}

fn build_replica_group_view(
    g: ReplicaGroupRecord,
    by_replica: &BTreeMap<ReplicaId, (AgentCardView, bool)>,
) -> ReplicaGroupView {
    let leader_committed = by_replica
        .get(&g.leader_replica)
        .and_then(|(card, _)| card.replication.as_ref().map(|r| r.committed_order))
        .unwrap_or(0);
    let leader_node_id = by_replica
        .get(&g.leader_replica)
        .map(|(card, _)| card.node_id.clone());
    let mut members = Vec::with_capacity(g.members.len());
    for member_id in &g.members {
        let role = if *member_id == g.leader_replica {
            "primary".to_owned()
        } else {
            "follower".to_owned()
        };
        if let Some((card, live_ok)) = by_replica.get(member_id) {
            let repl = card.replication.as_ref();
            let committed = repl.map_or(0, |r| r.committed_order);
            let applied = repl.map_or(0, |r| r.applied_order);
            let term = repl.map_or(g.term.0, |r| r.term.0);
            let lag = leader_committed.max(committed).saturating_sub(applied);
            members.push(ReplicaMemberView {
                replica_id: member_id.to_hex(),
                node_id: card.node_id.clone(),
                role,
                node_state: card.node_state,
                reachable: *live_ok
                    && !matches!(card.node_state, NodeState::Fenced | NodeState::Maintenance),
                term,
                committed_order: committed,
                applied_order: applied,
                lag,
            });
        } else {
            members.push(ReplicaMemberView {
                replica_id: member_id.to_hex(),
                node_id: member_id.to_hex(),
                role,
                node_state: NodeState::Fenced,
                reachable: false,
                term: g.term.0,
                committed_order: 0,
                applied_order: 0,
                lag: leader_committed,
            });
        }
    }
    ReplicaGroupView {
        group_id: g.group_id.to_hex(),
        leader_replica: g.leader_replica.to_hex(),
        leader_node_id,
        term: g.term.0,
        quorum_size: quorum_size(g.members.len()),
        members,
        erasure: g.erasure.map(|e| format!("{e:?}")),
        last_promotion_ms: g.last_promotion_ms,
        sub_quorum_fail_closed: g.sub_quorum_fail_closed,
    }
}

#[test]
fn join_token_lookup_error_is_not_cached_as_an_empty_list() -> Result<()> {
    use gateway_kit::http::test_support::ClusterTestPki;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use transport::{
        AgentEndpoint, AgentPool, ControllerClient, ControllerHandler, ControllerHttpResponse,
        MultiplexServices, ServerConfig, start_controller_tls,
    };
    let pki = ClusterTestPki::new();
    let (cert, key) = pki.leaf_bytes(pki::PeerRole::Controller, "controller");
    let (client_cert, client_key) = pki.leaf_bytes(pki::PeerRole::Console, "console");
    let ca = pki.ca_pem().as_bytes();
    let calls = Arc::new(AtomicUsize::new(0));
    let observed = calls.clone();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let calls = observed.clone();
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/cluster/snapshot" => {
                    let snapshot = serde_json::json!({
                        "cluster_id": "demo", "revision": 1, "term": 1,
                        "committed_order": 1, "applied_order": 1,
                        "leader_id": ReplicaId([1; 16]), "leader_addr": "https://localhost",
                        "quorum_size": 1, "ca_sha256_pin": "00".repeat(32),
                        "active_join_tokens": 0, "issued_certs_count": 0,
                        "audit_head_seq": 0, "audit_head_hash": "00".repeat(32),
                        "captured_at_ms": 1
                    });
                    ControllerHttpResponse::json(200, snapshot.to_string().into_bytes())
                }
                "/v1/ctrl/tokens/list" => {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        ControllerHttpResponse::json(403, b"{}".to_vec())
                    } else {
                        ControllerHttpResponse::json(200, b"[]".to_vec())
                    }
                }
                _ => ControllerHttpResponse::json(404, b"{}".to_vec()),
            }
        })
    });
    let server = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from(([127, 0, 0, 1], 0))),
        MultiplexServices::default().with_controller_api(handler),
        &cert,
        &key,
        ca,
    )?;
    let controller = ControllerClient::connect_mtls(
        vec![format!("https://{}", server.address())],
        ca,
        &client_cert,
        &client_key,
    )?;
    let pool = AgentPool::direct(
        AgentEndpoint::direct(server.address()),
        crate::test_mtls::get().pool_cfg(),
    )?;
    let provider = ClusterProvider::new(pool, Some(controller));
    assert!(provider.cluster_view().is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(provider.cluster_view()?.join_tokens.is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}
