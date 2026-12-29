use super::{
    ActiveRoleState, ClusterControlState, ClusterMeta, ClusterOpLocks, PeerEndpoint, RepairEngines,
    ReplicationCluster, ReplicationEngines, ReplicationOpenParams, RoleCoordinatorState,
    ShardConsensusLane,
};
use crate::config::{ReplicationConfig, ReplicationRole};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::replication::{AutoSealStats, ReplicaGroupId};
use model::Result;
use parking_lot::Mutex;
use pool::{MicroStoreRouter, approval::Runtime};
use replication::{
    CatchupLog, Clock, MultiShardQuorumReplica, ReplState, ReplicaApplier, SelfHealer, SlabFabric,
    SystemClock, derive_shard_group_id,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU32},
};

struct RepairComponents {
    clock: Arc<dyn Clock>,
    healer: Arc<SelfHealer>,
}

struct PreparedShardLane {
    shard_id: u32,
    group_id: ReplicaGroupId,
    runtime: Arc<Runtime>,
    state: Arc<ReplState>,
    catchup: Arc<CatchupLog>,
}

fn connect_peers(
    config: &ReplicationConfig,
    tls: Option<(&[u8], &[u8], &[u8])>,
) -> Result<Vec<PeerEndpoint>> {
    let mut peers = Vec::with_capacity(config.peers.len());
    for peer_cfg in &config.peers {
        let client = Arc::new(
            peer_cfg.connect(config.rpc_timeout(), tls.ok_or(model::Error::Unauthorized)?)?,
        );
        peers.push(PeerEndpoint {
            config: peer_cfg.clone(),
            client,
        });
    }
    Ok(peers)
}

fn prepare_shard_lanes(
    config: &ReplicationConfig,
    microstore_router: &MicroStoreRouter,
) -> Result<Vec<PreparedShardLane>> {
    let shards = microstore_router.shards();
    let mut prepared = Vec::with_capacity(shards.len());
    for shard in shards.iter() {
        let group_id = derive_shard_group_id(config.group_id, shard.shard_id);
        let runtime = Arc::clone(shard.owner.runtime());
        let state = Arc::new(shard.repl_state());
        let catchup_dir = if shard.shard_id == 0 {
            config.catchup_directory.clone()
        } else {
            config
                .catchup_directory
                .join(format!("shard-{:03}", shard.shard_id))
        };
        let catchup = Arc::new(shard.open_catchup_log(catchup_dir, config.max_catchup_bytes)?);

        prepared.push(PreparedShardLane {
            shard_id: shard.shard_id,
            group_id,
            runtime,
            state,
            catchup,
        });
    }
    Ok(prepared)
}

fn build_repair_components(
    slab_fabric: &Arc<SlabFabric>,
    config: &ReplicationConfig,
    rebalance_throttle_mbps: Arc<AtomicU32>,
) -> Result<RepairComponents> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let healer = Arc::new(
        SelfHealer::new(
            Arc::clone(slab_fabric),
            config.reconcile.clone(),
            Arc::clone(&clock),
        )?
        .with_rebalance_throttle(rebalance_throttle_mbps),
    );
    Ok(RepairComponents { clock, healer })
}

fn install_step_down_hooks(cluster: &Arc<ReplicationCluster>) {
    let clock = Arc::clone(&cluster.engines.clock);
    let presence =
        replication::LeaderPresence::new(cluster.election_timeout(), move || clock.now_ms());
    let _ = cluster.role.presence.set(Arc::clone(&presence));
    // Permanently demote ALL shards to Follower whenever an incoming higher-term ReadFence or
    // ReplicateBatch arrives on ANY shard consensus lane from a newly promoted Primary.
    for lane in &cluster.engines.lanes {
        lane.applier.set_leader_presence(Arc::clone(&presence));
        let weak = Arc::downgrade(cluster);
        lane.applier.set_step_down_hook(Arc::new(move |higher| {
            if let Some(c) = weak.upgrade() {
                c.demote_to_follower_on_higher_term(higher);
            }
        }));
    }
}

impl ReplicationCluster {
    pub fn open(params: ReplicationOpenParams<'_>) -> Result<Arc<Self>> {
        let ReplicationOpenParams {
            node_id,
            config,
            ec,
            microstore_router,
            tls,
            heartbeat_wake,
            rebalance_throttle_mbps,
            slab_fabric,
            local_shards,
        } = params;

        let prepared = prepare_shard_lanes(config, &microstore_router)?;
        let peers = connect_peers(config, tls)?;

        let mut disks = contracts::replication::Disks::new();
        for shard in microstore_router.shards().iter() {
            if disks
                .insert(shard.replica_id, shard.block_container().store_id())
                .is_some()
            {
                return Err(model::Error::conflict("duplicate local slab disk"));
            }
        }
        let mut lanes = Vec::with_capacity(prepared.len());
        for lane in prepared {
            let applier = Arc::new(ReplicaApplier::new(
                lane.group_id,
                config.replica_id,
                lane.runtime.clone(),
                lane.state.clone(),
                lane.catchup,
                std::iter::once(config.replica_id)
                    .chain(
                        peers
                            .iter()
                            .filter(|p| p.config.quorum)
                            .map(|p| p.config.replica_id),
                    )
                    .filter(|id| config.membership.and_then(|m| m.learner()) != Some(*id)),
                disks.clone(),
            )?);
            lanes.push(ShardConsensusLane {
                shard_id: lane.shard_id,
                group_id: lane.group_id,
                runtime: lane.runtime,
                state: lane.state,
                applier,
            });
        }

        let quorum_router = Arc::new(MultiShardQuorumReplica::new(
            config.replica_id,
            config
                .peers
                .iter()
                .filter(|p| p.quorum)
                .map(|p| (p.replica_id, p.node.clone()))
                .chain([(config.replica_id, node_id.to_owned())]),
            lanes
                .iter()
                .map(|lane| (lane.group_id, Arc::clone(&lane.applier))),
        )?);

        let repair = build_repair_components(&slab_fabric, config, rebalance_throttle_mbps)?;
        let cluster = Arc::new(Self {
            meta: ClusterMeta {
                config: config.clone(),
                ec: *ec,
                node_id: node_id.to_owned(),
            },
            engines: ReplicationEngines {
                microstore_router,
                lanes,
                quorum_router,
                clock: repair.clock,
                slab_fabric,
                local_shards,
            },
            repair: RepairEngines {
                healer: repair.healer,
                auto_seal_stats: Mutex::new(AutoSealStats::default()),
            },
            role: RoleCoordinatorState {
                role_state: ArcSwap::from_pointee(ActiveRoleState {
                    role: ReplicationRole::Follower,

                    coordinators: BTreeMap::new(),
                    peers,
                }),
                role_state_lock: Mutex::new(()),
                presence: Default::default(),
                election: Mutex::new(super::ElectionTimer {
                    immediate: config.role == ReplicationRole::Primary,
                    ..Default::default()
                }),
                retired_coordinators: Mutex::new(Vec::new()),
            },
            control: ClusterControlState {
                peer_pool: ArcSwapOption::empty(),
                heartbeat_wake,
                retirement_wake: gateway_kit::ShutdownSignal::new(),
                maintenance: ArcSwapOption::empty(),
                quota: ArcSwapOption::empty(),
                catalog: ArcSwapOption::empty(),
                cluster_map: Default::default(),
            },
            locks: ClusterOpLocks {
                placement: Mutex::default(),
                promote_lock: Mutex::new(()),
                reconcile_lock: Mutex::new(()),
                auto_seal_lock: Mutex::new(()),
                reclaim_lock: Mutex::new(()),
            },
        });

        install_step_down_hooks(&cluster);
        for lane in &cluster.engines.lanes {
            let weak = Arc::downgrade(&cluster);
            lane.runtime.on_membership(Arc::new(move || {
                weak.upgrade()
                    .ok_or_else(|| model::Error::conflict("membership unavailable"))?
                    .refresh_placement()
            }))?;
        }
        cluster.refresh_placement()?;
        Ok(cluster)
    }
}
