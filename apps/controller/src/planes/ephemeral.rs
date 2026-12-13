//! Explicit Port/Facade trait and concrete RAM-backed runtime for high-churn ephemeral
//! controller state: agent heartbeats, live controller peer health, volatile `CloudEvent`
//! rings, ephemeral telemetry rollups, topology delta watches, and runtime webhook caches.

use super::DurableControlPlane;
use crate::{
    config::ControllerPeerConfig,
    liveness::LivenessLeaseTable,
    ops_telemetry,
    store::{AgentsSnapshot, ControllerStore},
    svc::hooks::ControllerHooks,
    tree,
};
use contracts::{
    agent::{AgentStatus, MaintenanceKind},
    controller::{AgentRecord, ClusterMapEpoch, ControllerPeerStatus},
    events::{CloudEvent, EventSeverity},
    ops::{ClusterTelemetrySummary, RollupWindow},
    replication::ReplicaId,
};
use model::{Result, cache::ClockCache};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Input describing a triggered gray-failure brake condition for latched event emission.
pub struct GrayFailureBrakeNotice<'a> {
    pub key: &'a str,
    pub fingerprint: &'a str,
    pub source: &'a str,
    pub now_ms: u64,
    pub subject: &'a str,
    pub data: serde_json::Value,
}

/// Snapshot of the local controller replica's identity and Raft cursor passed into
/// [`EphemeralControlPlane::controller_statuses`] to combine with volatile peer health.
#[derive(Clone, Copy, Debug)]
pub struct SelfReplicaView<'a> {
    /// Local controller replica identifier.
    pub replica_id: ReplicaId,
    /// Local controller node ID.
    pub node_id: &'a str,
    /// Local controller advertised address.
    pub addr: &'a str,
    /// Local durable Raft log order.
    pub durable_order: u64,
    /// Whether this local replica is currently the Raft leader.
    pub is_leader: bool,
    /// Currently known leader replica ID, if any.
    pub leader_id: Option<ReplicaId>,
}

/// Volatile replication reachability and durable-order progress of one controller peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerHealth {
    /// Whether the peer responded to the most recent heartbeat or replication RPC.
    pub reachable: bool,
    /// Last durable Raft log order acknowledged by this peer.
    pub durable_order: u64,
}

/// Freshness token stamped on a peer heartbeat or replication probe round when it is
/// queued. Results carry the token of the round that produced them so a delayed result
/// from an older round can never override a newer reachability observation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct PeerProbeEpoch(u64);

/// Per-peer slot: last admitted health plus the probe epoch that produced its reachability.
#[derive(Clone, Copy, Debug, Default)]
struct PeerSlot {
    health: PeerHealth,
    observed: PeerProbeEpoch,
}

impl PeerSlot {
    /// Canonical freshness check: admit a reachability observation only when it comes from
    /// a probe round queued no earlier than the one that produced the current observation.
    fn observe(&mut self, epoch: PeerProbeEpoch, reachable: bool) {
        if epoch >= self.observed {
            self.observed = epoch;
            self.health.reachable = reachable;
        }
    }
}

/// Dedicated lock-isolated volatile peer-health registry, decoupled from the Raft
/// consensus state mutex so heartbeat and replication probes never contend on term/vote state.
pub struct PeerHealthTable {
    entries: RwLock<BTreeMap<ReplicaId, PeerSlot>>,
    next_epoch: AtomicU64,
}

impl Default for PeerHealthTable {
    fn default() -> Self {
        Self::from_peers(&[])
    }
}

impl PeerHealthTable {
    /// Initialize peer-health slots for all configured Raft peers as initially unreachable.
    pub fn from_peers(peers: &[ControllerPeerConfig]) -> Self {
        let map = peers
            .iter()
            .map(|peer| (peer.replica_id, PeerSlot::default()))
            .collect();
        Self {
            entries: RwLock::new(map),
            next_epoch: AtomicU64::new(1),
        }
    }

    /// Stamp a new heartbeat or replication probe round before it is dispatched.
    pub fn begin_probe(&self) -> PeerProbeEpoch {
        PeerProbeEpoch(self.next_epoch.fetch_add(1, Ordering::Relaxed))
    }

    /// Record a successful peer heartbeat or replication ACK at `durable_order` from the
    /// probe round `epoch`. Acknowledged durable progress is monotonic: a delayed ACK can
    /// never lower it, and reachability changes only through [`PeerSlot::observe`].
    pub fn record_reachable(
        &self,
        replica_id: ReplicaId,
        epoch: PeerProbeEpoch,
        durable_order: u64,
    ) {
        let mut guard = self.entries.write();
        let slot = guard.entry(replica_id).or_default();
        slot.health.durable_order = slot.health.durable_order.max(durable_order);
        slot.observe(epoch, true);
    }

    /// Mark a peer unreachable from probe round `epoch` while preserving its last known
    /// `durable_order`; a failure from a round older than the latest observation is ignored.
    pub fn record_unreachable(&self, replica_id: ReplicaId, epoch: PeerProbeEpoch) {
        self.entries
            .write()
            .entry(replica_id)
            .or_default()
            .observe(epoch, false);
    }

    /// Read the current volatile health snapshot for a peer.
    pub fn get(&self, replica_id: ReplicaId) -> PeerHealth {
        self.entries
            .read()
            .get(&replica_id)
            .map(|slot| slot.health)
            .unwrap_or_default()
    }

    /// Assemble sorted [`ControllerPeerStatus`] snapshots for self + all Raft peers.
    pub fn build_statuses(
        &self,
        local: SelfReplicaView<'_>,
        peers: &[Arc<ControllerPeerConfig>],
    ) -> Vec<ControllerPeerStatus> {
        let guard = self.entries.read();
        let mut out = Vec::with_capacity(1 + peers.len());
        out.push(ControllerPeerStatus {
            replica_id: local.replica_id,
            node_id: local.node_id.to_owned(),
            addr: local.addr.to_owned(),
            is_leader: local.is_leader,
            reachable: true,
            durable_order: local.durable_order,
        });
        for peer in peers {
            let health = guard
                .get(&peer.replica_id)
                .map(|slot| slot.health)
                .unwrap_or_default();
            out.push(ControllerPeerStatus {
                replica_id: peer.replica_id,
                node_id: peer.node_id.clone(),
                addr: peer.addr.clone(),
                is_leader: local.leader_id == Some(peer.replica_id),
                reachable: health.reachable,
                durable_order: health.durable_order,
            });
        }
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }
}

/// Explicit Facade/Port trait isolating high-churn ephemeral controller runtime state
/// from durable Raft state ([`DurableControlPlane`]).
///
/// Covers:
/// - Volatile agent heartbeat leases & post-election grace windows (0 Raft WAL fsyncs)
/// - Live Raft peer reachability & durable-order health tracking
/// - Volatile `CloudEvent` ring buffer
/// - Ephemeral topology delta watches & cluster telemetry rollups
/// - Runtime webhook dispatcher & circuit-breaker cache.
pub trait EphemeralControlPlane: Send + Sync {
    /// Reset volatile agent leases and start the post-election `leader_grace_window`.
    fn on_become_leader(&self, now_ms: u64);

    /// Clear volatile leader-local agent leases upon stepping down to Follower/Candidate.
    fn on_step_down(&self);

    /// Configured leader grace window duration in milliseconds.
    fn leader_grace_window_ms(&self) -> u64;

    /// Wall-clock timestamp (`ms`) when leadership was acquired (`0` when not leader).
    fn leader_elected_at_ms(&self) -> u64;

    /// Whether this leader is currently inside its post-election re-heartbeat grace window.
    fn in_leader_grace_window(&self) -> bool;

    /// Deterministic grace-window check evaluated at an explicit `now_ms` timestamp.
    fn in_leader_grace_window_at(&self, now_ms: u64) -> bool;

    /// Absorb a steady-state agent heartbeat strictly in RAM (0 Raft WAL fsyncs, 0 revision bumps).
    fn record_heartbeat(
        &self,
        replica_id: ReplicaId,
        node_id: &str,
        now_ms: u64,
        in_flight_maintenance: Vec<MaintenanceKind>,
        last_status: Option<AgentStatus>,
        reported_degraded: bool,
    );

    /// Refresh volatile liveness for an agent reported alive via upward overlay tree aggregation.
    fn record_alive(&self, replica_id: ReplicaId, node_id: &str, now_ms: u64);

    /// Number of active volatile agent leases currently held in RAM.
    fn lease_count(&self) -> usize;

    /// Effective last-heartbeat timestamp clamped by `leader_elected_at_ms`.
    fn effective_heartbeat_ms(&self, replica_id: ReplicaId, durable_last_heartbeat_ms: u64) -> u64;

    /// Overlay volatile heartbeat timestamps and live agent status onto durable `AgentRecord`s,
    /// sharing unchanged `Arc<AgentRecord>` handles without cloning.
    fn merge_agents(&self, agents: &AgentsSnapshot) -> Vec<Arc<AgentRecord>>;

    /// Overlay volatile heartbeat timestamp and live status onto one durable `AgentRecord`.
    fn merge_agent(&self, agent: AgentRecord) -> AgentRecord;

    /// Stamp a heartbeat or replication probe round with a freshness token before dispatch.
    fn begin_peer_probe(&self) -> PeerProbeEpoch;

    /// Mark a controller Raft peer as reachable at `durable_order` from probe round `epoch`.
    fn record_peer_reachable(
        &self,
        replica_id: ReplicaId,
        epoch: PeerProbeEpoch,
        durable_order: u64,
    );

    /// Mark a controller Raft peer as unreachable from probe round `epoch` while preserving
    /// its last `durable_order`.
    fn record_peer_unreachable(&self, replica_id: ReplicaId, epoch: PeerProbeEpoch);

    /// Snapshot volatile health of one controller Raft peer.
    fn peer_health(&self, replica_id: ReplicaId) -> PeerHealth;

    /// Build sorted [`ControllerPeerStatus`] views for self + configured Raft peers.
    fn controller_statuses(
        &self,
        local: SelfReplicaView<'_>,
        peers: &[Arc<ControllerPeerConfig>],
    ) -> Vec<ControllerPeerStatus>;

    /// Compute an incremental `TopologyDelta` (or full `ClusterMapEpoch` fallback) by combining
    /// durable snapshot state with volatile agent liveness.
    fn watch_topology_delta(
        &self,
        durable: &dyn DurableControlPlane,
        since_revision: u64,
        max_delta_entries: Option<usize>,
    ) -> Result<crate::store::TopologyWatch>;

    /// Build an epoch-stamped `ClusterMapEpoch` combining durable topology with volatile liveness.
    fn cluster_map_epoch(&self, durable: &dyn DurableControlPlane) -> Result<ClusterMapEpoch>;

    /// Build a cluster-wide ephemeral telemetry rollup and 3-band overview summary.
    fn cluster_telemetry(
        &self,
        durable: &dyn DurableControlPlane,
        window: RollupWindow,
    ) -> Result<ClusterTelemetrySummary>;

    /// Access the ephemeral runtime webhook dispatcher & circuit-breaker cache.
    fn hooks(&self) -> &Arc<ControllerHooks>;

    /// Latch a gray-failure brake condition (`key -> fingerprint`). Emits and returns the
    /// `node.gray_failure_brake_triggered` `CloudEvent` only when the brake newly activates
    /// or its state fingerprint changes, preventing per-tick Raft commit storms.
    fn emit_gray_failure_brake(&self, notice: GrayFailureBrakeNotice<'_>) -> Option<CloudEvent> {
        let _ = notice;
        None
    }

    /// Clear any latched gray-failure brake state associated with `replica_id`.
    fn clear_gray_failure_brake(&self, replica_id: ReplicaId) {
        let _ = replica_id;
    }
}

const MAX_GRAY_FAILURE_BRAKE_LATCHES: usize = 4096;

/// Default in-memory implementation of [`EphemeralControlPlane`] hosted by [`crate::ControllerNode`].
pub struct EphemeralRuntime {
    liveness: Arc<LivenessLeaseTable>,
    peer_health: PeerHealthTable,
    hooks: Arc<ControllerHooks>,
    gray_failure_brakes: Mutex<ClockCache<String, String>>,
    brake_event_seq: AtomicU64,
}

impl EphemeralRuntime {
    /// Construct a fresh ephemeral control-plane runtime initialized for `peers` and synced
    /// with persisted webhook configs from `store`.
    pub fn new(
        leader_grace_window_ms: u64,
        peers: &[ControllerPeerConfig],
        store: &ControllerStore,
    ) -> Result<Self> {
        let hooks = Arc::new(ControllerHooks::new_with_loopback(
            store.allow_loopback_hooks(),
        )?);
        hooks.sync_from_store(store)?;
        Ok(Self {
            liveness: Arc::new(LivenessLeaseTable::new(leader_grace_window_ms)),
            peer_health: PeerHealthTable::from_peers(peers),
            hooks,
            gray_failure_brakes: Mutex::new(ClockCache::new(MAX_GRAY_FAILURE_BRAKE_LATCHES)),
            brake_event_seq: AtomicU64::new(1),
        })
    }
}

impl EphemeralControlPlane for EphemeralRuntime {
    fn on_become_leader(&self, now_ms: u64) {
        self.liveness.on_become_leader(now_ms);
        self.gray_failure_brakes.lock().clear();
    }

    fn on_step_down(&self) {
        self.liveness.on_step_down();
        self.gray_failure_brakes.lock().clear();
    }

    fn leader_grace_window_ms(&self) -> u64 {
        self.liveness.leader_grace_window_ms()
    }

    fn leader_elected_at_ms(&self) -> u64 {
        self.liveness.leader_elected_at_ms()
    }

    fn in_leader_grace_window(&self) -> bool {
        self.liveness.in_leader_grace_window()
    }

    fn in_leader_grace_window_at(&self, now_ms: u64) -> bool {
        self.liveness.in_leader_grace_window_at(now_ms)
    }

    fn record_heartbeat(
        &self,
        replica_id: ReplicaId,
        node_id: &str,
        now_ms: u64,
        in_flight_maintenance: Vec<MaintenanceKind>,
        last_status: Option<AgentStatus>,
        reported_degraded: bool,
    ) {
        self.liveness.record_heartbeat(
            replica_id,
            node_id,
            now_ms,
            in_flight_maintenance,
            last_status,
            reported_degraded,
        );
    }

    fn record_alive(&self, replica_id: ReplicaId, node_id: &str, now_ms: u64) {
        self.liveness.record_alive(replica_id, node_id, now_ms);
    }

    fn lease_count(&self) -> usize {
        self.liveness.lease_count()
    }

    fn effective_heartbeat_ms(&self, replica_id: ReplicaId, durable_last_heartbeat_ms: u64) -> u64 {
        self.liveness
            .effective_heartbeat_ms(replica_id, durable_last_heartbeat_ms)
    }

    fn merge_agents(&self, agents: &AgentsSnapshot) -> Vec<Arc<AgentRecord>> {
        self.liveness.merge_agents(agents)
    }

    fn merge_agent(&self, agent: AgentRecord) -> AgentRecord {
        self.liveness.merge_agent(agent)
    }

    fn begin_peer_probe(&self) -> PeerProbeEpoch {
        self.peer_health.begin_probe()
    }

    fn record_peer_reachable(
        &self,
        replica_id: ReplicaId,
        epoch: PeerProbeEpoch,
        durable_order: u64,
    ) {
        self.peer_health
            .record_reachable(replica_id, epoch, durable_order);
    }

    fn record_peer_unreachable(&self, replica_id: ReplicaId, epoch: PeerProbeEpoch) {
        self.peer_health.record_unreachable(replica_id, epoch);
    }

    fn peer_health(&self, replica_id: ReplicaId) -> PeerHealth {
        self.peer_health.get(replica_id)
    }

    fn controller_statuses(
        &self,
        local: SelfReplicaView<'_>,
        peers: &[Arc<ControllerPeerConfig>],
    ) -> Vec<ControllerPeerStatus> {
        self.peer_health.build_statuses(local, peers)
    }

    fn watch_topology_delta(
        &self,
        durable: &dyn DurableControlPlane,
        since_revision: u64,
        max_delta_entries: Option<usize>,
    ) -> Result<crate::store::TopologyWatch> {
        let store = durable.store();
        Ok(
            store.watch_topology_delta(since_revision, max_delta_entries, |durable_agents| {
                self.merge_agents(durable_agents)
            }),
        )
    }

    fn cluster_map_epoch(&self, durable: &dyn DurableControlPlane) -> Result<ClusterMapEpoch> {
        tree::build_cluster_map_epoch_from_planes(durable, self)
    }

    fn cluster_telemetry(
        &self,
        durable: &dyn DurableControlPlane,
        window: RollupWindow,
    ) -> Result<ClusterTelemetrySummary> {
        ops_telemetry::build_cluster_telemetry_from_planes(durable, self, window)
    }

    fn hooks(&self) -> &Arc<ControllerHooks> {
        &self.hooks
    }

    fn emit_gray_failure_brake(&self, notice: GrayFailureBrakeNotice<'_>) -> Option<CloudEvent> {
        let mut cache = self.gray_failure_brakes.lock();
        if cache
            .peek(notice.key)
            .is_some_and(|prev| prev == notice.fingerprint)
        {
            return None;
        }
        cache.insert(notice.key.to_owned(), notice.fingerprint.to_owned());
        drop(cache);
        let id = self.brake_event_seq.fetch_add(1, Ordering::Relaxed);
        let evt = CloudEvent::new(
            format!("brake-{id}"),
            notice.source,
            "node.gray_failure_brake_triggered",
            notice.now_ms,
            notice.subject,
            EventSeverity::Warning,
            notice.data,
        );
        Some(evt)
    }

    fn clear_gray_failure_brake(&self, replica_id: ReplicaId) {
        let hex = replica_id.to_hex();
        let mut cache = self.gray_failure_brakes.lock();
        cache.retain(|key, _| !key.contains(&hex));
    }
}
