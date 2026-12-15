mod control_sync;
#[cfg(test)]
pub(super) use control_sync::{
    ControlSyncBackend, ControlSyncInit, reconcile_table_schemas, sync_dirty_domains,
};
mod controller_bootstrap;

pub(super) use self::control_sync::ControlSyncMailbox;
use self::controller_bootstrap::{
    perform_initial_controller_sync, spawn_control_sync_and_heartbeat_workers,
    spawn_epoch_and_lifecycle_workers,
};
use super::{
    admin::AgentAdminService,
    microstore_routing::MicroStoreTableRouter,
    slab::SlabPlane,
    tree::{HeartbeatTarget, TreeSyncState},
};
use crate::{
    AgentConfig,
    catalog::Catalog,
    lifecycle::{AgentIlmRuntime, AgentSnapshotRuntime, ReplicationCluster},
};
use contracts::{
    agent::NodeState,
    containers::{Directory, Kind as ContainerKind},
    controller::{ClusterMapEpoch, HeartbeatReply},
};
use gateway_kit::{ShutdownSignal, TaskSupervisor};
use model::{DatasetId, JitterSchedule, Result};
use pki::now_ms;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use transport::{
    ControllerClient, SharedClusterMap, control::GroupPromotionResult,
    control::PromotionAuditRequest,
};

/// Upper bound on how long the epoch worker waits for a shared cluster-map change before
/// re-checking shutdown and retrying any still-unhandled epoch from local state.
const EPOCH_CHANGE_WAIT: Duration = Duration::from_secs(1);

fn epoch_watch_loop(
    controller: ControllerClient,
    watch: control_sync::FeatureWatch,
    admin: Arc<AgentAdminService>,
    tree_state: Arc<TreeSyncState>,
    slab_plane: Arc<SlabPlane>,
    replication: Option<Arc<ReplicationCluster>>,
    signal: ShutdownSignal,
) {
    let cluster_map = &watch.map;
    let mut seen_revision = 0u64;
    let mut last_handled_epoch = 0u64;
    while !signal.is_stopped() {
        cluster_map.wait_for_change(seen_revision, EPOCH_CHANGE_WAIT);
        watch.apply();
        if signal.is_stopped() {
            break;
        }
        let Some(epoch_map) = local_epoch_view(cluster_map, &mut seen_revision, last_handled_epoch)
        else {
            continue;
        };
        tree_state.sync_from_epoch(&epoch_map);
        if epoch_map.epoch <= last_handled_epoch {
            slab_plane.sync_from_agents(
                &epoch_map.agents,
                Some(&epoch_map.unavailable_replicas),
                epoch_map.revision,
            );
            continue;
        }
        let Some(repl) = &replication else {
            last_handled_epoch = epoch_map.epoch;
            slab_plane.sync_from_agents(
                &epoch_map.agents,
                Some(&epoch_map.unavailable_replicas),
                epoch_map.revision,
            );
            continue;
        };

        match repl.promote_from_cluster_epoch(&epoch_map) {
            Ok(Some(outcome))
                if outcome.promoted_locally
                    && outcome.new_term
                        == contracts::replication::AuthorityTerm(epoch_map.min_term) =>
            {
                let audit_req = PromotionAuditRequest {
                    epoch: outcome.epoch,
                    promotions: vec![GroupPromotionResult {
                        group_id: outcome.group_id,
                        new_leader: outcome.winner_replica,
                        term: outcome.new_term,
                        durable_order: outcome.durable_order,
                        surviving_members: repl.surviving_members(&outcome.fenced_replicas),
                    }],
                    reported_at_ms: now_ms(),
                };
                if controller.report_promotion_audit(&audit_req).is_ok() {
                    last_handled_epoch = epoch_map.epoch;
                }
                admin.wake_heartbeat();
            }
            Ok(Some(_)) | Ok(None) => {
                last_handled_epoch = epoch_map.epoch;
                admin.wake_heartbeat();
            }
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "quorum self-promotion failed closed",
                    &[
                        model::log::Field::u64("epoch", epoch_map.epoch),
                        model::log::Field::display("error", &err),
                    ],
                );
                last_handled_epoch = epoch_map.epoch;
                admin.wake_heartbeat();
            }
        }
        slab_plane.sync_from_agents(
            &epoch_map.agents,
            Some(&epoch_map.unavailable_replicas),
            epoch_map.revision,
        );
    }
}

trait HeartbeatClient: Send + 'static {
    fn send_heartbeat(&self, signal: &ShutdownSignal) -> Option<HeartbeatReply>;
    fn apply_desired_state(&self, desired: NodeState);
}

struct LiveHeartbeatClient {
    controller: ControllerClient,
    admin: Arc<AgentAdminService>,
    tree_state: Arc<TreeSyncState>,
}

impl HeartbeatClient for LiveHeartbeatClient {
    fn send_heartbeat(&self, signal: &ShutdownSignal) -> Option<HeartbeatReply> {
        let status = self.admin.heartbeat_status().ok()?;
        let req = self.admin.build_heartbeat_request(status);
        match self.tree_state.select_heartbeat_target() {
            HeartbeatTarget::DirectController => {}
            HeartbeatTarget::TreeParent { node_id, rpc_addr }
            | HeartbeatTarget::FallbackParent { node_id, rpc_addr } => {
                if !probe_parent_reachable(&rpc_addr) {
                    self.tree_state.mark_parent_failed(&node_id);
                }
                if signal.is_stopped() {
                    return None;
                }
            }
        }
        self.controller.heartbeat(&req).ok()
    }

    fn apply_desired_state(&self, desired: NodeState) {
        self.admin.sync_desired_state(desired);
    }
}

struct HeartbeatLoopContext<C: HeartbeatClient> {
    client: C,
    mailbox: Arc<ControlSyncMailbox>,
    sync_signal: ShutdownSignal,
    interval: Duration,
}

/// Pure-liveness heartbeat loop: sends heartbeats, applies in-memory `desired_state`,
/// and publishes domain revisions to `ControlSyncMailbox` without ever blocking on sync RPCs.
fn heartbeat_loop<C: HeartbeatClient>(ctx: HeartbeatLoopContext<C>, signal: ShutdownSignal) {
    let schedule = JitterSchedule::new_default(ctx.interval);
    heartbeat_loop_with_schedule(ctx, schedule, signal);
}

fn heartbeat_loop_with_schedule<C: HeartbeatClient>(
    ctx: HeartbeatLoopContext<C>,
    mut schedule: JitterSchedule,
    signal: ShutdownSignal,
) {
    let mut first_wait = true;
    let mut next_wait = next_heartbeat_wait(&mut schedule, &mut first_wait);
    while signal.wait_interval(next_wait) {
        next_wait = next_heartbeat_wait(&mut schedule, &mut first_wait);
        if signal.is_stopped() {
            break;
        }
        let Some(reply) = ctx.client.send_heartbeat(&signal) else {
            continue;
        };
        if let Some(desired) = reply.desired_state {
            ctx.client.apply_desired_state(desired);
        }
        if ctx.mailbox.publish(reply.domain_revisions) {
            ctx.sync_signal.wake();
        }
    }
}

pub(super) fn next_heartbeat_wait(
    schedule: &mut JitterSchedule,
    first_wait: &mut bool,
) -> Duration {
    if *first_wait {
        *first_wait = false;
        schedule.initial_phase()
    } else {
        schedule.next_bounded_interval()
    }
}

/// Bounded TCP reachability probe invoked exclusively from the dedicated `gamja-agent-hb` OS thread.
fn probe_parent_reachable(rpc_addr: &str) -> bool {
    let Ok(addr) = rpc_addr.parse::<std::net::SocketAddr>() else {
        return false;
    };
    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok()
}

pub(super) fn maintenance_loop(
    publications: crate::StackPublicationService,
    catalog: Arc<Catalog>,
    quota: Arc<crate::runtime::AgentQuotaRuntime>,
    root_files: Option<Arc<pool::Files>>,
    signal: ShutdownSignal,
) {
    let mut cursor = None;
    let buckets = publications.bucket_owner(&catalog);
    let mut recover = || {
        if !catalog.is_follower() && publications.reconcile(&buckets, &mut cursor).is_err() {
            model::log::warn("gamja-agent", "bucket reconciliation deferred", &[]);
        }
    };
    recover();
    let mut share_cursors: BTreeMap<u32, Option<u64>> = BTreeMap::new();
    let mut root_cursor: Option<u64> = None;
    let mut idx = 0usize;
    let mut schedule = JitterSchedule::new_default(Duration::from_secs(1));
    let mut next_wait = schedule.initial_phase();
    while signal.wait_interval(next_wait) {
        next_wait = schedule.next_interval();
        recover();
        if let Ok((true, Some(ds))) = catalog.retire_step_with_finalized() {
            quota.evict_dataset(ds);
        }
        quota.resync_stale_dataset_caches();
        if let Ok(shares) = catalog.containers(ContainerKind::Share) {
            share_cursors.retain(|slot, _| shares.iter().any(|c| c.slot == *slot));
            let managed: Vec<_> = shares.into_iter().filter(|c| c.slot != 0).collect();
            if !managed.is_empty() {
                let c = &managed[idx % managed.len()];
                idx = idx.wrapping_add(1);
                if let Ok(_lease) = catalog.enter(DatasetId(c.dataset))
                    && let Ok(fs) = catalog.filesystem(c)
                {
                    let cursor = share_cursors.get(&c.slot).copied().flatten();
                    let _ = fs.reconcile();
                    fs.resume_reclamation();
                    if let Ok(next) = fs.reap_orphans(cursor, 32) {
                        share_cursors.insert(c.slot, next);
                    }
                }
            }
        }
        if signal.is_stopped() {
            break;
        }
        if let Some(root) = &root_files {
            let _ = root.reconcile();
            root.resume_reclamation();
            if let Ok(next) = root.reap_orphans(root_cursor, 32) {
                root_cursor = next;
            }
        }
    }
    catalog.suspend_reclamation();
    if let Some(root) = &root_files {
        root.suspend_reclamation();
    }
}

pub(super) struct ControllerLoopContext<'a> {
    pub(super) controller: ControllerClient,
    pub(super) cluster_map: &'a SharedClusterMap,
    pub(super) branch_format: &'a contracts::BranchFrameFormatSource,
    pub(super) admin: &'a Arc<AgentAdminService>,
    pub(super) tree_state: &'a Arc<TreeSyncState>,
    pub(super) slab_plane: &'a Arc<SlabPlane>,
    pub(super) table_router: &'a Arc<MicroStoreTableRouter>,
    pub(super) replication: &'a Option<Arc<ReplicationCluster>>,
    pub(super) quota: &'a Arc<super::quota::AgentQuotaRuntime>,
    pub(super) shield: &'a Arc<super::shield::AgentShieldRuntime>,
    pub(super) ilm: &'a Arc<AgentIlmRuntime>,
    pub(super) snapshot_scheduler: &'a Arc<AgentSnapshotRuntime>,
    pub(super) workers: &'a TaskSupervisor,
    pub(super) heartbeat_wake: ShutdownSignal,
    pub(super) config: &'a AgentConfig,
}

pub(super) fn spawn_controller_loops(ctx: ControllerLoopContext<'_>) -> Result<()> {
    let interval = Duration::from_millis(ctx.config.network.heartbeat_interval_ms);
    ctx.table_router
        .attach_publication_client(ctx.controller.clone())?;
    let initial = perform_initial_controller_sync(&ctx)?;
    spawn_epoch_and_lifecycle_workers(&ctx)?;
    spawn_control_sync_and_heartbeat_workers(ctx, initial, interval)
}

/// Materialize the shared [`SharedClusterMap`] (kept fresh by the bootstrap `/v1/ctrl/watch-delta`
/// worker) as a `ClusterMapEpoch` when its revision moved past `seen_revision` or an epoch is
/// still unhandled (e.g. a promotion audit must be retried). `TreePosition` is then derived
/// locally from this view, so failover never fetches `/v1/ctrl/tree-position` full snapshots.
/// Returns `None` while the map is unloaded (fail-closed resync pending).
fn local_epoch_view(
    cluster_map: &SharedClusterMap,
    seen_revision: &mut u64,
    last_handled_epoch: u64,
) -> Option<ClusterMapEpoch> {
    let view = cluster_map.snapshot()?;
    if view.revision == *seen_revision && view.epoch <= last_handled_epoch {
        return None;
    }
    *seen_revision = view.revision;
    Some(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        controller::{SnapshotResyncCursor, TopologyDelta, WatchTopologyDeltaReply},
        replication::ReplicaId,
    };

    fn reply(revision: u64, epoch: u64) -> WatchTopologyDeltaReply {
        WatchTopologyDeltaReply {
            revision,
            epoch,
            leader_id: ReplicaId([1; 16]),
            leader_addr: "https://127.0.0.1:7443".into(),
            delta: None,
            full_snapshot: None,
            active_features: None,
            next_snapshot_cursor: None,
        }
    }

    fn snapshot(revision: u64, epoch: u64) -> WatchTopologyDeltaReply {
        WatchTopologyDeltaReply {
            full_snapshot: Some(ClusterMapEpoch {
                epoch,
                revision,
                min_term: epoch,
                decision_group: None,
                agents: Vec::new(),
                replica_groups: Vec::new(),
                unavailable_replicas: Vec::new(),
            }),
            ..reply(revision, epoch)
        }
    }

    #[test]
    fn feature_watch_keeps_latch_across_missing_and_empty_snapshots() {
        let watch = super::control_sync::FeatureWatch {
            map: Default::default(),
            format: contracts::BranchFrameFormatSource::new_gjbr01(),
        };
        for (revision, features) in [
            (1, None),
            (
                2,
                Some(vec![contracts::controller::BRANCH_FRAME_V2.to_owned()]),
            ),
            (
                3,
                Some(vec![
                    contracts::controller::BRANCH_QUALIFIED_OWNER_V1.into(),
                ]),
            ),
            (4, Some(Vec::new())),
            (
                5,
                Some(vec![
                    contracts::controller::BRANCH_FRAME_V2.into(),
                    contracts::controller::BRANCH_QUALIFIED_OWNER_V1.into(),
                ]),
            ),
            (6, None),
            (7, Some(vec![contracts::controller::BRANCH_FRAME_V2.into()])),
        ] {
            let mut reply = snapshot(revision, 1);
            reply.active_features = features;
            let wire =
                contracts::controller::binary_codec::encode_watch_topology_delta_reply(&reply)
                    .unwrap();
            let decoded =
                contracts::controller::binary_codec::decode_watch_topology_delta_reply(&wire)
                    .unwrap();
            assert!(watch.map.apply_if_current(revision - 1, decoded).unwrap());
            watch.apply();
            assert_eq!(watch.format.is_gjbr02(), revision >= 2);
            assert_eq!(watch.format.qualified_owners(), revision >= 5);
            assert_eq!(
                watch.map.active_features().is_empty(),
                revision == 1 || revision == 4
            );
        }
    }

    #[test]
    fn epoch_advance_is_materialized_locally_and_noop_retries_unhandled_epoch() {
        let map = SharedClusterMap::default();
        let mut seen = 0;
        assert!(
            local_epoch_view(&map, &mut seen, 0).is_none(),
            "unloaded map"
        );
        assert!(map.apply_if_current(0, snapshot(5, 1)).unwrap());
        let first = local_epoch_view(&map, &mut seen, 0).expect("initial snapshot");
        assert_eq!((first.revision, first.epoch, first.min_term), (5, 1, 1));
        let advance = WatchTopologyDeltaReply {
            delta: Some(TopologyDelta {
                from_revision: 5,
                to_revision: 10,
                epoch: 2,
                ..TopologyDelta::default()
            }),
            ..reply(10, 2)
        };
        assert!(map.apply_if_current(5, advance).unwrap());
        let view = local_epoch_view(&map, &mut seen, 1).expect("epoch advance");
        assert_eq!((view.revision, view.epoch, view.min_term), (10, 2, 2));
        // Unhandled epoch (e.g. failed promotion audit) is retried from local state without RPC.
        assert!(!map.apply_if_current(10, reply(10, 2)).unwrap());
        assert!(local_epoch_view(&map, &mut seen, 1).is_some());
        assert!(local_epoch_view(&map, &mut seen, 2).is_none());
        // A reply for a stale `since_revision` (raced by another local consumer) is discarded.
        assert!(!map.apply_if_current(5, snapshot(4, 1)).unwrap());
        assert_eq!(map.read(|s| s.revision()), 10);
    }

    #[test]
    fn gap_and_partial_pages_reset_to_full_resync_without_exposing_state() {
        let map = SharedClusterMap::default();
        let mut seen = 0;
        map.apply_if_current(0, snapshot(3, 1)).unwrap();
        local_epoch_view(&map, &mut seen, 0).expect("initial snapshot");
        let partial = WatchTopologyDeltaReply {
            active_features: None,
            next_snapshot_cursor: Some(SnapshotResyncCursor {
                snapshot_revision: 12,
                agent_offset: 1,
                group_offset: 0,
                unavailable_offset: 0,
            }),
            ..snapshot(12, 2)
        };
        assert!(map.apply_if_current(3, partial).is_err());
        assert_eq!(map.read(|s| s.watch_request(1_000).since_revision), 3);
        assert!(map.apply_if_current(3, reply(9, 1)).is_err());
        assert_eq!(map.read(|s| s.watch_request(1_000).since_revision), 0);
        assert!(local_epoch_view(&map, &mut seen, 1).is_none());
    }
}
