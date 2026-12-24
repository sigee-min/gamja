use super::{
    ActiveRoleState, ClusterControlState, ClusterMeta, ClusterOpLocks, PeerEndpoint, PeerTls,
    RepairEngines, ReplicationCluster, ReplicationEngines, ReplicationOpenParams,
    RoleCoordinatorState, ShardConsensusLane,
};
use crate::{
    config::{EcSettings, ReplicationConfig, ReplicationRole},
    lifecycle::promote::probe_higher_peer_term,
};
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::replication::{AuthorityTerm, AutoSealStats, ReplicaGroupId};
use model::Result;
use parking_lot::Mutex;
use pool::{MicroStoreRouter, approval::Runtime};
use replication::{
    ApprovalApplyPort, CatchupLog, Clock, MultiShardQuorumReplica, OrphanShardGc,
    OrphanShardGcConfig, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplMeta, ReplState,
    ReplicaApplier, SelfHealer, SlabFabric, SystemClock, derive_shard_group_id,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU32},
};
use zeroize::Zeroizing;

struct RepairComponents {
    clock: Arc<dyn Clock>,
    healer: Arc<SelfHealer>,
    orphan_gc: Arc<OrphanShardGc>,
}

struct PreparedShardLane {
    shard_id: u32,
    group_id: ReplicaGroupId,
    runtime: Arc<Runtime>,
    state: Arc<ReplState>,
    catchup: Arc<CatchupLog>,
    existing_meta: Option<ReplMeta>,
}

fn connect_peers(
    config: &ReplicationConfig,
    tls: Option<(&[u8], &[u8], &[u8])>,
    bearer: Option<&str>,
) -> Result<Vec<PeerEndpoint>> {
    let mut peers = Vec::with_capacity(config.peers.len());
    for peer_cfg in &config.peers {
        let client = Arc::new(peer_cfg.connect(config.rpc_timeout(), tls, bearer)?);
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
        let existing_meta = state.load_meta()?;
        prepared.push(PreparedShardLane {
            shard_id: shard.shard_id,
            group_id,
            runtime,
            state,
            catchup,
            existing_meta,
        });
    }
    Ok(prepared)
}

/// Determine live initial role safely across ALL shard lanes `0..K-1`:
/// - Follower boots every shard in Follower mode (rejecting direct client writes on all shards).
/// - Primary whose durable `ReplMeta` on ANY shard OR live peers report a strictly higher term,
///   or with a read-only journal, steps down to Follower on all shards before serving.
fn resolve_initial_role(
    config: &ReplicationConfig,
    prepared: &[PreparedShardLane],
    peers: &[PeerEndpoint],
    microstore_router: &MicroStoreRouter,
) -> Result<ReplicationRole> {
    let mut live_role = config.role;
    let configured_term = AuthorityTerm(config.term);
    let mut effective_term = configured_term;

    if live_role == ReplicationRole::Primary {
        let conflict_meta = prepared
            .iter()
            .filter_map(|p| p.existing_meta)
            .find(|meta| {
                meta.current_term > configured_term
                    || (meta.current_term == configured_term
                        && meta.voted_for != Some(config.replica_id))
            });
        if let Some(meta) = conflict_meta {
            model::log::warn(
                "gamja-agent",
                "durable term or vote conflicts with configured primary term; booting as Follower",
                &[
                    model::log::Field::display("durable_term", &meta.current_term),
                    model::log::Field::display("configured_term", &configured_term),
                ],
            );
            effective_term = effective_term.max(meta.current_term);
            live_role = ReplicationRole::Follower;
        } else if let Some(higher_term) = probe_higher_peer_term(config, peers) {
            model::log::warn(
                "gamja-agent",
                "startup ReadFence observed higher peer term; stepping down to Follower",
                &[
                    model::log::Field::display("peer_term", &higher_term),
                    model::log::Field::display("configured_term", &configured_term),
                ],
            );
            effective_term = higher_term;
            live_role = ReplicationRole::Follower;
        } else if prepared
            .iter()
            .any(|p| p.runtime.require_leadable().is_err())
        {
            model::log::warn(
                "gamja-agent",
                "an approval journal is read-only; booting as Follower",
                &[],
            );
            live_role = ReplicationRole::Follower;
        }
    }

    if live_role == ReplicationRole::Follower {
        for lane in prepared {
            lane.state
                .ensure_meta(lane.group_id, config.replica_id, effective_term)?;
        }
        microstore_router.set_all_follower_mode();
    }
    Ok(live_role)
}

fn init_primary_coordinators(
    config: &ReplicationConfig,
    peers: &[PeerEndpoint],
    lanes: &[ShardConsensusLane],
) -> Result<BTreeMap<u32, Arc<QuorumCoordinator>>> {
    let quorum_peers: Vec<QuorumPeer> = peers
        .iter()
        .filter(|peer| peer.config.quorum)
        .map(|peer| QuorumPeer {
            replica: peer.config.replica_id,
            node: peer.config.node.clone(),
            client: peer.client.clone(),
        })
        .collect();
    let term = AuthorityTerm(config.term);
    let mut coordinators: BTreeMap<u32, Arc<QuorumCoordinator>> = BTreeMap::new();
    for lane in lanes {
        lane.applier.promote_to_term(term, 0)?;
        let mut quorum_cfg = QuorumConfig::new(lane.group_id, config.replica_id, term);
        quorum_cfg.rpc_timeout = config.rpc_timeout();
        let coord = QuorumCoordinator::new(
            quorum_cfg,
            quorum_peers.clone(),
            Arc::clone(&lane.state),
            Arc::clone(lane.applier.replicated_log()),
        )?;
        lane.applier.attach_coordinator(&coord);
        if let Err(err) = lane.runtime.attach_quorum(Arc::clone(&coord)) {
            coord.shutdown();
            for existing in coordinators.values() {
                existing.shutdown();
            }
            return Err(err);
        }
        coordinators.insert(lane.shard_id, coord);
    }
    Ok(coordinators)
}

fn build_repair_components(
    slab_fabric: &Arc<SlabFabric>,
    config: &ReplicationConfig,
    ec: &EcSettings,
    state: &Arc<ReplState>,
    rebalance_throttle_mbps: Arc<AtomicU32>,
) -> Result<RepairComponents> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let orphan_gc = Arc::new(OrphanShardGc::new(
        state.clone(),
        OrphanShardGcConfig {
            grace_window_ms: ec.orphan_grace_ms(),
            ..OrphanShardGcConfig::default()
        },
    )?);
    let healer = Arc::new(
        SelfHealer::new(
            Arc::clone(slab_fabric),
            Arc::clone(&orphan_gc),
            config.reconcile.clone(),
            Arc::clone(&clock),
        )?
        .with_orphan_delete_grace_ms(ec.orphan_grace_ms())?
        .with_rebalance_throttle(rebalance_throttle_mbps),
    );
    Ok(RepairComponents {
        clock,
        healer,
        orphan_gc,
    })
}

fn install_step_down_hooks(cluster: &Arc<ReplicationCluster>) {
    // Permanently demote ALL shards to Follower whenever an incoming higher-term ReadFence or
    // ReplicateBatch arrives on ANY shard consensus lane from a newly promoted Primary.
    for lane in &cluster.engines.lanes {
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
            bearer,
            heartbeat_wake,
            rebalance_throttle_mbps,
            slab_fabric,
            local_shards,
        } = params;

        let prepared = prepare_shard_lanes(config, &microstore_router)?;
        let peers = connect_peers(config, tls, bearer)?;
        let live_role = resolve_initial_role(config, &prepared, &peers, &microstore_router)?;

        let mut lanes = Vec::with_capacity(prepared.len());
        for lane in prepared {
            let applier = Arc::new(ReplicaApplier::new(
                lane.group_id,
                config.replica_id,
                lane.runtime.clone(),
                lane.state.clone(),
                lane.catchup,
            )?);
            lanes.push(ShardConsensusLane {
                shard_id: lane.shard_id,
                group_id: lane.group_id,
                runtime: lane.runtime,
                state: lane.state,
                applier,
            });
        }

        let coordinators = if live_role == ReplicationRole::Primary {
            init_primary_coordinators(config, &peers, &lanes)?
        } else {
            BTreeMap::new()
        };

        let quorum_router = Arc::new(MultiShardQuorumReplica::new(
            config.replica_id,
            lanes
                .iter()
                .map(|lane| (lane.group_id, Arc::clone(&lane.applier))),
        )?);

        let repair = build_repair_components(
            &slab_fabric,
            config,
            ec,
            &lanes[0].state,
            rebalance_throttle_mbps,
        )?;
        let peer_tls = tls.map(|(ca, cert, key)| PeerTls {
            ca: ca.to_vec(),
            cert: cert.to_vec(),
            key: Zeroizing::new(key.to_vec()),
        });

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
                orphan_gc: repair.orphan_gc,
                auto_seal_stats: Mutex::new(AutoSealStats::default()),
            },
            role: RoleCoordinatorState {
                role_state: ArcSwap::from_pointee(ActiveRoleState {
                    role: live_role,
                    coordinators,
                    peers,
                }),
                role_state_lock: Mutex::new(()),
                retired_coordinators: Mutex::new(Vec::new()),
            },
            control: ClusterControlState {
                peer_pool: ArcSwapOption::empty(),
                tls: ArcSwapOption::new(peer_tls.map(Arc::new)),
                bearer: bearer.map(|b| Zeroizing::new(b.to_owned())),
                heartbeat_wake,
                retirement_wake: gateway_kit::ShutdownSignal::new(),
                maintenance: ArcSwapOption::empty(),
                quota: ArcSwapOption::empty(),
            },
            locks: ClusterOpLocks {
                promote_lock: Mutex::new(()),
                reconcile_lock: Mutex::new(()),
                auto_seal_lock: Mutex::new(()),
                orphan_gc_lock: Mutex::new(()),
            },
        });

        install_step_down_hooks(&cluster);
        Ok(cluster)
    }
}
