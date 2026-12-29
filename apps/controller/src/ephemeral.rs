//! Volatile RAM-backed controller runtime state: agent heartbeat leases, live controller
//! peer health, gray-failure brake latches, and runtime webhook caches.

use crate::{
    config::ControllerPeerConfig,
    liveness::LivenessLeaseTable,
    store::{AgentsSnapshot, ControllerStore},
    svc::hooks::ControllerHooks,
};
use contracts::{
    agent::{AgentStatus, MaintenanceKind},
    controller::{AgentRecord, ControllerPeerStatus},
    events::{CloudEvent, EventSeverity},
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
pub(crate) struct GrayFailureBrakeNotice<'a> {
    pub(crate) key: &'a str,
    pub(crate) fingerprint: &'a str,
    pub(crate) source: &'a str,
    pub(crate) now_ms: u64,
    pub(crate) subject: &'a str,
    pub(crate) data: serde_json::Value,
}

/// Snapshot of the local controller replica's identity and Raft cursor combined with volatile peer health.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SelfReplicaView<'a> {
    pub(crate) replica_id: ReplicaId,
    pub(crate) node_id: &'a str,
    pub(crate) addr: &'a str,
    pub(crate) durable_order: u64,
    pub(crate) is_leader: bool,
    pub(crate) leader_id: Option<ReplicaId>,
}

/// Volatile replication reachability and durable-order progress of one controller peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct PeerHealth {
    reachable: bool,
    durable_order: u64,
}

/// Freshness token stamped on a peer heartbeat or replication probe round when it is
/// queued. Results carry the token of the round that produced them so a delayed result
/// from an older round can never override a newer reachability observation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct PeerProbeEpoch(u64);

#[derive(Clone, Copy, Debug, Default)]
struct PeerSlot {
    health: PeerHealth,
    observed: PeerProbeEpoch,
}

impl PeerSlot {
    fn observe(&mut self, epoch: PeerProbeEpoch, reachable: bool) {
        if epoch >= self.observed {
            self.observed = epoch;
            self.health.reachable = reachable;
        }
    }
}

/// Dedicated lock-isolated volatile peer-health registry, decoupled from the Raft
/// consensus state mutex so heartbeat and replication probes never contend on term/vote state.
struct PeerHealthTable {
    entries: RwLock<BTreeMap<ReplicaId, PeerSlot>>,
    next_epoch: AtomicU64,
}

impl PeerHealthTable {
    fn from_peers(peers: &[ControllerPeerConfig]) -> Self {
        let map = peers
            .iter()
            .map(|peer| (peer.replica_id, PeerSlot::default()))
            .collect();
        Self {
            entries: RwLock::new(map),
            next_epoch: AtomicU64::new(1),
        }
    }

    fn begin_probe(&self) -> PeerProbeEpoch {
        PeerProbeEpoch(self.next_epoch.fetch_add(1, Ordering::Relaxed))
    }

    fn record_reachable(&self, replica_id: ReplicaId, epoch: PeerProbeEpoch, durable_order: u64) {
        let mut guard = self.entries.write();
        let slot = guard.entry(replica_id).or_default();
        slot.health.durable_order = slot.health.durable_order.max(durable_order);
        slot.observe(epoch, true);
    }

    fn record_unreachable(&self, replica_id: ReplicaId, epoch: PeerProbeEpoch) {
        self.entries
            .write()
            .entry(replica_id)
            .or_default()
            .observe(epoch, false);
    }

    fn build_statuses(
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

const MAX_GRAY_FAILURE_BRAKE_LATCHES: usize = 4096;

/// Concrete RAM-backed ephemeral runtime hosted by [`crate::ControllerNode`].
pub struct EphemeralRuntime {
    liveness: LivenessLeaseTable,
    peer_health: PeerHealthTable,
    hooks: Arc<ControllerHooks>,
    gray_failure_brakes: Mutex<ClockCache<String, String>>,
    brake_event_seq: AtomicU64,
}

impl EphemeralRuntime {
    pub(crate) fn new(
        leader_grace_window_ms: u64,
        peers: &[ControllerPeerConfig],
        store: &ControllerStore,
    ) -> Result<Self> {
        let hooks = Arc::new(ControllerHooks::new_with_loopback(
            store.allow_loopback_hooks(),
        )?);
        hooks.sync_from_store(store)?;
        Ok(Self {
            liveness: LivenessLeaseTable::new(leader_grace_window_ms),
            peer_health: PeerHealthTable::from_peers(peers),
            hooks,
            gray_failure_brakes: Mutex::new(ClockCache::new(MAX_GRAY_FAILURE_BRAKE_LATCHES)),
            brake_event_seq: AtomicU64::new(1),
        })
    }

    pub fn on_become_leader(&self, now_ms: u64) {
        self.liveness.on_become_leader(now_ms);
        self.gray_failure_brakes.lock().clear();
    }

    pub(crate) fn on_step_down(&self) {
        self.liveness.on_step_down();
        self.gray_failure_brakes.lock().clear();
    }

    pub fn leader_grace_window_ms(&self) -> u64 {
        self.liveness.leader_grace_window_ms()
    }

    pub fn leader_elected_at_ms(&self) -> u64 {
        self.liveness.leader_elected_at_ms()
    }

    pub fn in_leader_grace_window(&self) -> bool {
        self.liveness.in_leader_grace_window()
    }

    pub(crate) fn in_leader_grace_window_at(&self, now_ms: u64) -> bool {
        self.liveness.in_leader_grace_window_at(now_ms)
    }

    pub(crate) fn record_heartbeat(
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

    pub fn record_alive(&self, replica_id: ReplicaId, node_id: &str, now_ms: u64) {
        self.liveness.record_alive(replica_id, node_id, now_ms);
    }

    pub(crate) fn effective_heartbeat_ms(
        &self,
        replica_id: ReplicaId,
        durable_last_heartbeat_ms: u64,
    ) -> u64 {
        self.liveness
            .effective_heartbeat_ms(replica_id, durable_last_heartbeat_ms)
    }

    pub(crate) fn merge_agents(&self, agents: &AgentsSnapshot) -> Vec<Arc<AgentRecord>> {
        self.liveness.merge_agents(agents)
    }

    pub(crate) fn begin_peer_probe(&self) -> PeerProbeEpoch {
        self.peer_health.begin_probe()
    }

    pub(crate) fn record_peer_reachable(
        &self,
        replica_id: ReplicaId,
        epoch: PeerProbeEpoch,
        durable_order: u64,
    ) {
        self.peer_health
            .record_reachable(replica_id, epoch, durable_order);
    }

    pub(crate) fn record_peer_unreachable(&self, replica_id: ReplicaId, epoch: PeerProbeEpoch) {
        self.peer_health.record_unreachable(replica_id, epoch);
    }

    pub(crate) fn controller_statuses(
        &self,
        local: SelfReplicaView<'_>,
        peers: &[Arc<ControllerPeerConfig>],
    ) -> Vec<ControllerPeerStatus> {
        self.peer_health.build_statuses(local, peers)
    }

    pub(crate) fn hooks(&self) -> &Arc<ControllerHooks> {
        &self.hooks
    }

    pub(crate) fn emit_gray_failure_brake(
        &self,
        notice: GrayFailureBrakeNotice<'_>,
    ) -> Option<CloudEvent> {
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
        Some(CloudEvent::new(
            format!("brake-{id}"),
            notice.source,
            "node.gray_failure_brake_triggered",
            notice.now_ms,
            notice.subject,
            EventSeverity::Warning,
            notice.data,
        ))
    }

    pub(crate) fn clear_gray_failure_brake(&self, replica_id: ReplicaId) {
        let hex = replica_id.to_hex();
        let mut cache = self.gray_failure_brakes.lock();
        cache.retain(|key, _| !key.contains(&hex));
    }
}
