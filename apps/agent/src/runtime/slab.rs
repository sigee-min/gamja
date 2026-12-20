//! Live `gamja-agent` `SlabFabric` wiring: `SlabRpcService` (`/v1/slab/*` server),
//! `PeerTransport` (`1-hop` keep-alive `DirectPeerPool` client + `0-hop` local fast path),
//! and shared `Arc<SlabFabric>` initialization for `Pool` and `TableEngine`.

pub use super::slab_backend::PeerTransport;
use super::{slab_backend::LocalSlabBackend, slab_rpc::SlabRpcService};
use crate::config::{AgentConfig, DiskTopologyMetadata, derive_replica_id, encode_hex};
use arc_swap::ArcSwapOption;
use contracts::{
    controller::{AgentRecord, DISK_CLASS_LABEL_KEY},
    replication::ReplicaId,
};
use model::{Error, Result};
use parking_lot::Mutex;
use placement::{
    MediaClass, TierRole, default_primary_affinity,
    replication::{
        AgentTargetOptions, ReplicaTarget, UNKNOWN_AGENT_CAPACITY_BYTES,
        assign_unique_target_pools, canonical_agent_pool_id, classify_node_state,
        replica_targets_from_agent,
    },
};
use replication::slab::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use transport::{DirectPeerPool, SlabRpcExtension, SlabRpcHandler};
use volume::{Store, block_container::RingLane};

const DEFAULT_SLAB_RPC_TIMEOUT: Duration = Duration::from_secs(5);

struct SyncedTopology {
    peers: HashMap<ReplicaId, SocketAddr>,
    inventory: TargetInventory,
    // Last accepted allocation, used for no-op detection, not as allocator input.
    targets: Vec<ReplicaTarget>,
    last_unavailable: HashSet<ReplicaId>,
    last_revision: u64,
}

#[derive(Default)]
struct TargetInventory {
    canonical: Vec<ReplicaTarget>,
    quarantined: Vec<ReplicaTarget>,
}

impl SyncedTopology {
    fn new(peers: HashMap<ReplicaId, SocketAddr>, targets: Vec<ReplicaTarget>) -> Self {
        Self {
            peers,
            inventory: TargetInventory {
                canonical: targets.clone(),
                quarantined: Vec::new(),
            },
            targets,
            last_unavailable: HashSet::new(),
            last_revision: 0,
        }
    }
}

/// Combined live `SlabFabric` + RPC extension handles owned by `StoragePlane`.
pub(crate) struct SlabPlane {
    pub(crate) fabric: Arc<SlabFabric>,
    pub(crate) local: Arc<LocalSlabBackend>,
    pub(crate) transport: Arc<PeerTransport>,
    pub(crate) rpc_handler: Arc<SlabRpcService>,
    primary_slab_region: std::sync::Weak<volume::block_container::BlockSlabRegion>,
    disk_metadata: BTreeMap<String, DiskTopologyMetadata>,
    local_target: ReplicaTarget,
    extra_local_targets: Mutex<HashMap<ReplicaId, ReplicaTarget>>,
    router_hook: Arc<ArcSwapOption<std::sync::Weak<pool::MicroStoreRouter>>>,
    last_synced: Mutex<SyncedTopology>,
}

impl SlabPlane {
    pub(crate) fn open(
        config: &AgentConfig,
        shard0_store: &Arc<Store>,
        pool_id: [u8; 16],
        peer_pool: Arc<DirectPeerPool>,
        placement_policy: Arc<arc_swap::ArcSwap<placement::PlacementPolicy>>,
    ) -> Result<Self> {
        let local_replica = config
            .replication
            .as_ref()
            .map(|r| r.replica_id)
            .or(config.identity.replica_id)
            .unwrap_or_else(|| derive_replica_id(pool_id, &config.identity.node_id));
        let router_hook: Arc<ArcSwapOption<std::sync::Weak<pool::MicroStoreRouter>>> =
            Arc::new(ArcSwapOption::empty());
        let hook_ref = Arc::clone(&router_hook);
        let on_fenced = Arc::new(move |rep: ReplicaId, reason: &str| {
            if let Some(router) = hook_ref.load().as_ref().and_then(|w| w.upgrade()) {
                router.fence_replica(rep, reason);
            }
            model::log::warn(
                "gamja-agent",
                "local slab disk fenced due to I/O or corruption fault",
                &[
                    model::log::Field::str("replica_id", &rep.to_hex()),
                    model::log::Field::str("reason", reason),
                ],
            );
        });
        let block_transport = Arc::new(BlockTransport::with_on_disk_fenced(on_fenced));
        let container = shard0_store.block_container();
        let primary_slab_region = Arc::clone(container.slab_region());
        block_transport.register_disk(
            local_replica,
            Arc::clone(&primary_slab_region),
            container.disk_id(),
        );
        let meta_ring = Some(Arc::clone(container.ring_wal(RingLane::MetaWal)));
        let local = Arc::new(LocalSlabBackend::from_block(block_transport));

        let store_stats = shard0_store.stats()?;
        let capacity_bytes = store_stats
            .devices
            .iter()
            .map(|d| d.capacity)
            .fold(0u64, u64::saturating_add);
        let pool_hex = encode_hex(&pool_id);
        let disk_metadata = config.storage.disk_metadata_by_id();
        let primary_disk_id = container.disk_id().to_owned();
        let primary_meta = disk_metadata.get(&primary_disk_id).or_else(|| {
            config
                .storage
                .microstore_disks
                .first()
                .and_then(|d| disk_metadata.get(&d.disk_id))
        });
        let (local_media, local_tier, local_class, mut local_labels, local_backing) =
            match primary_meta {
                Some(meta) => (
                    meta.media_class,
                    meta.tier_role.unwrap_or_default(),
                    meta.disk_class.clone(),
                    meta.labels.clone(),
                    meta.backing_devices.clone(),
                ),
                None => (
                    config.storage.media_class,
                    config.storage.tier_role.unwrap_or_default(),
                    None,
                    config.storage.labels.clone(),
                    Vec::new(),
                ),
            };
        if let Some(class) = &local_class {
            local_labels.insert(DISK_CLASS_LABEL_KEY.to_owned(), class.clone());
        }
        let local_target = ReplicaTarget {
            replica: local_replica,
            pool: pool_hex,
            node: config.identity.node_id.clone(),
            zone: config.storage.zone.clone(),
            rack: (!config.identity.rack.is_empty()).then(|| config.identity.rack.clone()),
            backing_devices: local_backing,
            capacity_bytes,
            unavailable_bytes: 0,
            weight: 1,
            media_class: local_media,
            tier_role: local_tier,
            labels: local_labels,
            primary_affinity: config
                .storage
                .primary_affinity
                .unwrap_or_else(default_primary_affinity),
            draining: false,
            unhealthy: false,
            disk_id: Some(primary_meta.map_or(primary_disk_id, |m| m.disk_id.clone())),
            disk_class: local_class,
            inventory_generation: 1,
        };

        let mut peer_addrs = HashMap::new();
        let mut targets = vec![local_target.clone()];
        let mut rpc_timeout = DEFAULT_SLAB_RPC_TIMEOUT;
        if let Some(repl) = &config.replication {
            rpc_timeout = repl.rpc_timeout();
            for peer in &repl.peers {
                peer_addrs.insert(peer.replica_id, peer.address);
                if peer.replica_id != local_replica {
                    // Never substitute local node zone/media/class/labels for an unverified remote peer.
                    targets.push(ReplicaTarget {
                        replica: peer.replica_id,
                        pool: peer.pool_id_hex(),
                        node: peer.node.clone(),
                        zone: None,
                        rack: peer.rack.clone(),
                        backing_devices: peer.backing_devices.clone(),
                        capacity_bytes: peer.capacity_bytes,
                        unavailable_bytes: peer.unavailable_bytes,
                        weight: peer.weight,
                        media_class: MediaClass::default(),
                        tier_role: TierRole::default(),
                        labels: Default::default(),
                        primary_affinity: default_primary_affinity(),
                        draining: peer.draining,
                        unhealthy: peer.unhealthy,
                        disk_id: None,
                        disk_class: None,
                        inventory_generation: 0,
                    });
                }
            }
        }
        targets.sort_by_key(|t| t.replica);

        let transport = Arc::new(PeerTransport::from_backend(
            Arc::clone(&local),
            peer_addrs.clone(),
            peer_pool,
            rpc_timeout,
        ));
        let mut fabric_cfg = SlabConfig::new(targets.clone());
        fabric_cfg.primary_hint = Some(local_replica);
        fabric_cfg.fault_tolerance = usize::from(targets.len() >= 2);
        fabric_cfg.cache_budget_bytes = shard0_store.limits().cache_bytes;
        fabric_cfg.volume_store = Some(Arc::clone(shard0_store));
        fabric_cfg.meta_ring = meta_ring;
        fabric_cfg.placement_policy = placement_policy;
        let fabric = Arc::new(SlabFabric::new(
            fabric_cfg,
            Arc::clone(&transport) as Arc<dyn ShardTransport>,
        )?);
        let rpc_handler = Arc::new(SlabRpcService::new(
            Arc::clone(&local) as Arc<dyn ShardTransport>
        ));
        Ok(Self {
            fabric,
            local,
            transport,
            rpc_handler,
            primary_slab_region: Arc::downgrade(&primary_slab_region),
            disk_metadata,
            local_target,
            extra_local_targets: Mutex::new(HashMap::new()),
            router_hook,
            last_synced: Mutex::new(SyncedTopology::new(peer_addrs, targets)),
        })
    }

    pub(crate) fn local_backend(&self) -> &Arc<LocalSlabBackend> {
        &self.local
    }

    pub(crate) fn attach_microstore_router(&self, router: &Arc<pool::MicroStoreRouter>) {
        self.router_hook
            .store(Some(Arc::new(Arc::downgrade(router))));
    }

    pub(crate) fn local_replica(&self) -> ReplicaId {
        self.local_target.replica
    }

    /// Deterministically register all mounted `MicroStoreShard` Region 4 slab regions and
    /// `ReplicaTarget`s in sorted `(shard_id, replica_id)` order with a single target refresh.
    pub(crate) fn register_microstore_shards(&self, router: &pool::MicroStoreRouter) {
        let mut shards: Vec<Arc<pool::MicroStoreShard>> = router.shards().iter().cloned().collect();
        shards.sort_by_key(|s| (s.shard_id, s.replica_id));
        let mut added_extra = false;
        for shard in &shards {
            if self.register_local_disk_inner(shard) {
                added_extra = true;
            }
        }
        if added_extra {
            self.refresh_local_targets();
        }
    }

    pub(crate) fn register_local_disk(&self, shard: &pool::MicroStoreShard) {
        if self.register_local_disk_inner(shard) {
            self.refresh_local_targets();
        }
    }

    fn register_local_disk_inner(&self, shard: &pool::MicroStoreShard) -> bool {
        if self
            .primary_slab_region
            .upgrade()
            .is_some_and(|primary| Arc::ptr_eq(&shard.slab_region, &primary))
        {
            return false;
        }
        self.local.register_block_disk(
            shard.replica_id,
            Arc::clone(&shard.slab_region),
            &shard.disk_id,
        );
        if shard.replica_id != self.local_target.replica {
            let cap = shard.block_container().superblock().capacity;
            let meta = self.disk_metadata.get(&shard.disk_id);
            let mut labels = meta.map(|m| m.labels.clone()).unwrap_or_default();
            let disk_class = meta.and_then(|m| m.disk_class.clone());
            if let Some(class) = &disk_class {
                labels.insert(DISK_CLASS_LABEL_KEY.to_owned(), class.clone());
            }
            let target = ReplicaTarget {
                replica: shard.replica_id,
                pool: encode_hex(&shard.store_id()),
                node: self.local_target.node.clone(),
                zone: self.local_target.zone.clone(),
                rack: self.local_target.rack.clone(),
                backing_devices: meta.map(|m| m.backing_devices.clone()).unwrap_or_default(),
                capacity_bytes: cap.max(1),
                unavailable_bytes: 0,
                weight: 1,
                media_class: meta.map_or(shard.media_class, |m| m.media_class),
                tier_role: meta.and_then(|m| m.tier_role).unwrap_or_default(),
                labels,
                primary_affinity: self.local_target.primary_affinity,
                draining: false,
                unhealthy: shard.is_fenced() || self.local.is_disk_fenced(shard.replica_id),
                disk_id: Some(shard.disk_id.clone()),
                disk_class,
                inventory_generation: 1,
            };
            self.extra_local_targets
                .lock()
                .insert(shard.replica_id, target);
            return true;
        }
        false
    }

    pub(crate) fn fence_local_disk(&self, replica: ReplicaId, reason: &str) -> bool {
        let changed = self.local.fence_block_disk(replica, reason);
        if changed {
            self.refresh_local_targets();
        }
        changed
    }

    fn refresh_local_targets(&self) {
        let mut last = self.last_synced.lock();
        if self.fabric.is_placement_blocked() {
            // Only a complete, representable controller inventory may recover placement.
            return;
        }
        let targets = match self.allocate_targets(&last.inventory) {
            Ok(targets) => targets,
            Err(err) => {
                self.block_topology(&err);
                return;
            }
        };
        match self.fabric.update_targets(targets.clone(), None) {
            Ok(()) => last.targets = targets,
            Err(err) => self.block_topology(&err),
        }
    }

    fn allocate_targets(&self, inventory: &TargetInventory) -> Result<Vec<ReplicaTarget>> {
        let mut targets = inventory.canonical.clone();
        let mut quarantined = inventory.quarantined.clone();
        self.merge_local_targets(&mut targets, &mut quarantined);
        // Always allocate from unmodified claims: canonical and bootstrap
        // targets have priority over quarantine, including on local mounts.
        targets.extend(quarantined);
        assign_unique_target_pools(&mut targets)?;
        targets.sort_by_key(|t| t.replica);
        Ok(targets)
    }

    fn merge_local_targets(
        &self,
        targets: &mut Vec<ReplicaTarget>,
        quarantined: &mut [ReplicaTarget],
    ) {
        for t in targets.iter_mut().chain(quarantined.iter_mut()) {
            if t.replica == self.local_target.replica && self.local.is_disk_fenced(t.replica) {
                t.unhealthy = true;
            }
        }
        let extra = self.extra_local_targets.lock();
        let registered_count = targets.len();
        for (rep, extra_tgt) in extra.iter() {
            let local_fenced = extra_tgt.unhealthy || self.local.is_disk_fenced(*rep);
            if let Some(target) = targets
                .iter_mut()
                .chain(quarantined.iter_mut())
                .find(|t| t.replica == *rep)
            {
                // Preserve canonical attributes and availability from `AgentRecord`;
                // only OR local disk fencing into `unhealthy`.
                if local_fenced {
                    target.unhealthy = true;
                }
            } else {
                // Bootstrap-only / unregistered local replica not present in `agents`.
                let mut updated = extra_tgt.clone();
                if local_fenced {
                    updated.unhealthy = true;
                }
                targets.push(updated);
            }
        }
        targets[registered_count..].sort_by_key(|t| t.replica);
    }

    fn block_topology(&self, err: &Error) {
        model::log::warn(
            "gamja-agent",
            "blocking slab placement: agent inventory cannot be represented safely",
            &[model::log::Field::str("error", &err.to_string())],
        );
        self.fabric.block_placement();
    }

    pub(crate) fn sync_from_agents(
        &self,
        agents: &[AgentRecord],
        unavailable: Option<&[ReplicaId]>,
        revision: u64,
    ) {
        if agents.is_empty() {
            return;
        }
        let mut last = self.last_synced.lock();
        if revision > 0 && revision < last.last_revision {
            return;
        }
        let prev_revision = last.last_revision;
        last.last_revision = last.last_revision.max(revision);
        if let Some(unavail) = unavailable {
            last.last_unavailable = unavail.iter().copied().collect();
        } else if revision > prev_revision {
            for agent in agents {
                if !classify_node_state(agent.node_state).unhealthy {
                    last.last_unavailable.remove(&agent.replica_id);
                }
            }
        }
        let unavailable_set = &last.last_unavailable;
        if unavailable.is_some() || revision > prev_revision {
            let recovered: Vec<ReplicaId> = agents
                .iter()
                .filter(|a| {
                    a.replica_id != self.local_target.replica
                        && !classify_node_state(a.node_state).unhealthy
                        && !unavailable_set.contains(&a.replica_id)
                })
                .map(|a| a.replica_id)
                .collect();
            self.transport.mark_replicas_healthy(&recovered);
        }

        let mut peers = HashMap::new();
        let mut inventory = TargetInventory::default();
        inventory.canonical.reserve(agents.len());
        let mut saw_local = false;
        for agent in agents {
            let is_local = agent.replica_id == self.local_target.replica;
            if is_local {
                saw_local = true;
            }
            let force_unhealthy = unavailable_set.contains(&agent.replica_id);
            if !is_local && let Ok(addr) = agent.rpc_addr.parse::<SocketAddr>() {
                peers.insert(agent.replica_id, addr);
                for disk in &agent.disks {
                    peers.insert(disk.replica_id, addr);
                }
            }
            match replica_targets_from_agent(agent, AgentTargetOptions { force_unhealthy }) {
                Ok(agent_targets) => inventory.canonical.extend(agent_targets),
                Err(err) => {
                    model::log::warn(
                        "gamja-agent",
                        "quarantining agent record with invalid placement metadata as unhealthy",
                        &[
                            model::log::Field::str("replica_id", &agent.replica_id.to_hex()),
                            model::log::Field::str("node_id", &agent.node_id),
                            model::log::Field::str("error", &err.to_string()),
                        ],
                    );
                    match quarantined_topology_target(agent) {
                        Ok(target) => inventory.quarantined.push(target),
                        Err(err) => {
                            self.block_topology(&err);
                            return;
                        }
                    }
                }
            }
        }
        if !saw_local {
            inventory.canonical.push(self.local_target.clone());
        }
        let targets = match self.allocate_targets(&inventory) {
            Ok(targets) => targets,
            Err(err) => {
                self.block_topology(&err);
                return;
            }
        };

        let expected_unhealthy: HashSet<ReplicaId> = targets
            .iter()
            .filter(|t| t.unhealthy || t.draining)
            .map(|t| t.replica)
            .collect();
        if !self.fabric.is_placement_blocked()
            && last.peers == peers
            && last.targets == targets
            && self.fabric.unhealthy_replicas_snapshot() == expected_unhealthy
        {
            last.inventory = inventory;
            return;
        }
        self.transport.update_peers(peers.clone());
        match self.fabric.update_targets(targets.clone(), None) {
            Ok(()) => {
                last.inventory = inventory;
                last.peers = peers;
                last.targets = targets;
            }
            Err(err) => self.block_topology(&err),
        }
    }

    pub(crate) fn rpc_extension(&self) -> SlabRpcExtension {
        SlabRpcExtension::new(Arc::clone(&self.rpc_handler) as Arc<dyn SlabRpcHandler>)
    }
}

/// Build an unhealthy topology placeholder for an `AgentRecord` whose placement
/// metadata failed canonical validation. Keeping the node in the topology as
/// `unhealthy = true` excludes it from placement without shrinking the cluster
/// target count or disabling multi-node fault-tolerance (`SF-35`) guards.
fn quarantined_topology_target(agent: &AgentRecord) -> Result<ReplicaTarget> {
    let node = if !agent.node_id.is_empty() {
        agent.node_id.clone()
    } else {
        agent.replica_id.to_hex()
    };
    let mut target = ReplicaTarget {
        replica: agent.replica_id,
        pool: canonical_agent_pool_id(agent),
        node,
        zone: None,
        rack: None,
        backing_devices: Vec::new(),
        capacity_bytes: UNKNOWN_AGENT_CAPACITY_BYTES,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::default(),
        tier_role: TierRole::default(),
        labels: Default::default(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: true,
        disk_id: None,
        disk_class: None,
        inventory_generation: 0,
    };
    if target.validate().is_err() {
        target.node = agent.replica_id.to_hex();
    }
    target.validate()?;
    Ok(target)
}
