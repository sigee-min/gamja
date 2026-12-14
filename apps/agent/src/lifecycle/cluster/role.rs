use super::{ActiveRoleState, PeerEndpoint, ReplicationCluster, ShardConsensusLane};
use crate::config::ReplicationRole;
use contracts::replication::{AuthorityTerm, PeerStatus, ReplicationStatus};
use model::{Error, Result};
use replication::QuorumCoordinator;
use std::{collections::BTreeMap, sync::Arc};

fn should_demote_primary(state: &ActiveRoleState, higher_term: AuthorityTerm) -> bool {
    state.role == ReplicationRole::Primary
        && state.coordinators.values().any(|c| higher_term > c.term())
}

fn non_quorum_peer_status(peer: &PeerEndpoint) -> PeerStatus {
    PeerStatus {
        replica: peer.config.replica_id,
        node: peer.config.node.clone(),
        reachable: !peer.config.unhealthy,
        durable_order: 0,
    }
}

impl ReplicationCluster {
    pub(in crate::lifecycle) fn retire_coordinator(&self, coord: Arc<QuorumCoordinator>) {
        coord.close_queues();
        self.role.retired_coordinators.lock().push(coord);
    }

    pub(in crate::lifecycle) fn demote_to_follower_on_higher_term(
        &self,
        higher_term: AuthorityTerm,
    ) {
        if !should_demote_primary(&self.role.role_state.load(), higher_term) {
            return;
        }
        let detached: Vec<Arc<QuorumCoordinator>> = {
            let _write = self.role.role_state_lock.lock();
            let current = self.role.role_state.load();
            if !should_demote_primary(&current, higher_term) {
                return;
            }
            let mut next = (**current).clone();
            next.role = ReplicationRole::Follower;
            let taken = std::mem::take(&mut next.coordinators)
                .into_values()
                .collect();
            self.role.role_state.store(Arc::new(next));
            taken
        };
        let rt_old = self
            .engines
            .microstore_router
            .demote_all_shards_to_follower();
        for coord in detached {
            coord.step_down(higher_term);
            self.retire_coordinator(coord);
        }
        for (_, coord) in rt_old {
            coord.step_down(higher_term);
            self.retire_coordinator(coord);
        }
        self.wake_heartbeat();
    }

    pub(in crate::lifecycle) fn reconcile_deposed(&self) {
        let deposed_term = {
            let guard = self.role.role_state.load();
            guard
                .coordinators
                .values()
                .filter(|c| c.is_deposed_by_higher_term())
                .map(|c| c.current_term())
                .max()
        };
        if let Some(higher_term) = deposed_term {
            self.demote_to_follower_on_higher_term(higher_term);
        }
    }

    pub fn startup_follower_catchup(&self) -> Result<()> {
        if self.role() != ReplicationRole::Follower {
            return Ok(());
        }
        let quorum_peers: Vec<_> = self
            .role
            .role_state
            .load()
            .peers
            .iter()
            .filter(|peer| peer.config.quorum)
            .cloned()
            .collect();
        if quorum_peers.is_empty() {
            return Ok(());
        }
        for lane in &self.engines.lanes {
            catch_up_lane_from_peers(lane, &quorum_peers)?;
        }
        Ok(())
    }

    fn build_role_status_fields(
        &self,
        coordinators: &BTreeMap<u32, Arc<QuorumCoordinator>>,
        peers_snapshot: &[PeerEndpoint],
    ) -> Result<(AuthorityTerm, u64, bool, Vec<PeerStatus>)> {
        let any_unhealthy = self
            .engines
            .lanes
            .iter()
            .any(|l| l.runtime.require_healthy().is_err())
            || self.engines.microstore_router.all_shards_fenced();
        if let Some(coord) = coordinators.get(&0) {
            let mut statuses = coord.peer_statuses();
            for peer in peers_snapshot {
                if !peer.config.quorum {
                    statuses.push(non_quorum_peer_status(peer));
                }
            }
            let any_stepped_down = coordinators.values().any(|c| c.is_stepped_down());
            return Ok((
                coord.current_term(),
                coord.committed_order(),
                any_stepped_down || any_unhealthy,
                statuses,
            ));
        }
        let primary = self.primary_lane();
        let term = primary.applier.current_term()?;
        let committed_order = primary.applier.committed_order();
        let peers = peers_snapshot.iter().map(non_quorum_peer_status).collect();
        Ok((term, committed_order, any_unhealthy, peers))
    }

    pub fn status(&self) -> Result<ReplicationStatus> {
        self.reconcile_deposed();
        let local_entries = self.engines.local_shards.list_local_shards()?;
        let local_shards = u64::try_from(local_entries.len()).unwrap_or(u64::MAX);
        let local_shard_bytes = local_entries
            .iter()
            .fold(0u64, |acc, s| acc.saturating_add(s.size_bytes));
        let stripe_manifests =
            u64::try_from(self.engines.slab_fabric.directory().slab_count()).unwrap_or(u64::MAX);
        let last_reconcile = self.repair.healer.last_report();
        let applied_order = self.primary_lane().applier.applied_order();
        let (role, coordinators, peers_snapshot) = {
            let guard = self.role.role_state.load();
            (guard.role, guard.coordinators.clone(), guard.peers.clone())
        };
        let (term, committed_order, fenced, peers) =
            self.build_role_status_fields(&coordinators, &peers_snapshot)?;
        Ok(ReplicationStatus {
            role: role.to_contract(),
            group: self.meta.config.group_id,
            replica: self.meta.config.replica_id,
            term,
            committed_order,
            applied_order,
            fenced,
            peers,
            local_shards,
            local_shard_bytes,
            stripe_manifests,
            last_reconcile,
            auto_seal: self.auto_seal_stats(),
            orphan_gc: self.repair.orphan_gc.stats_snapshot(),
        })
    }

    pub fn shutdown_coordinator(&self) {
        let active: Vec<Arc<QuorumCoordinator>> = {
            let _write = self.role.role_state_lock.lock();
            let current = self.role.role_state.load();
            if !current.coordinators.is_empty() {
                let mut next = (**current).clone();
                let taken = std::mem::take(&mut next.coordinators)
                    .into_values()
                    .collect();
                self.role.role_state.store(Arc::new(next));
                taken
            } else {
                Vec::new()
            }
        };
        for coord in active {
            coord.shutdown();
        }
        for (_, coord) in self
            .engines
            .microstore_router
            .demote_all_shards_to_follower()
        {
            coord.shutdown();
        }
        let retired = {
            let mut guard = self.role.retired_coordinators.lock();
            std::mem::take(&mut *guard)
        };
        for coord in retired {
            coord.shutdown();
        }
    }

    pub(crate) fn primary_term(&self) -> Result<AuthorityTerm> {
        let lanes = self.require_active_primary()?;
        let mut terms = lanes.values().map(|c| c.term());
        let term = terms
            .next()
            .ok_or_else(|| Error::outcome_unknown("missing primary lane"))?;
        if terms.any(|other| other != term) {
            return Err(Error::outcome_unknown("inconsistent primary terms"));
        }
        Ok(term)
    }

    pub(in crate::lifecycle) fn require_active_primary(
        &self,
    ) -> Result<BTreeMap<u32, Arc<QuorumCoordinator>>> {
        self.reconcile_deposed();
        let coords = {
            let guard = self.role.role_state.load();
            if guard.role != ReplicationRole::Primary || guard.coordinators.is_empty() {
                return Err(Error::Conflict(
                    "operation requires an active primary replication role".into(),
                ));
            }
            guard.coordinators.clone()
        };
        if coords.values().any(|c| c.is_stepped_down()) {
            return Err(Error::Conflict(
                "primary replica has stepped down due to a higher authority term".into(),
            ));
        }
        for lane in &self.engines.lanes {
            lane.runtime.require_healthy()?;
        }
        Ok(coords)
    }
}

fn catch_up_lane_from_peers(
    lane: &ShardConsensusLane,
    quorum_peers: &[PeerEndpoint],
) -> Result<()> {
    let mut pruned_conflict: Option<Error> = None;
    for _round in 0..quorum_peers.len() {
        let before = lane.applier.replicated_log().committed_floor()?;
        pruned_conflict = None;
        for peer in quorum_peers {
            match lane.applier.catch_up_from(peer.client.as_ref()) {
                Ok(report) => {
                    if report.applied_entries > 0 {
                        model::log::info(
                            "gamja-agent",
                            "follower caught up",
                            &[
                                model::log::Field::u64("shard_id", u64::from(lane.shard_id)),
                                model::log::Field::str("peer", &peer.config.node),
                                model::log::Field::display("entries", &report.applied_entries),
                                model::log::Field::display("order", &report.durable_order),
                                model::log::Field::display("term", &report.term),
                            ],
                        );
                    }
                }
                Err(error) if replication::CatchupLog::is_log_gap_pruned(&error) => {
                    if pruned_conflict.is_none() {
                        pruned_conflict = Some(error);
                    }
                }
                Err(_) => {}
            }
        }
        if pruned_conflict.is_none() || lane.applier.replicated_log().committed_floor()? == before {
            break;
        }
    }
    if let Some(conflict) = pruned_conflict {
        return Err(conflict);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole};
    use contracts::{
        agent::{PromotePeer, PromoteTermRequest},
        replication::{
            AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReconcilePolicy,
            ReplicaGroupId, ReplicaId, ReplicatedBatch, ReplicatedEntry,
        },
    };
    use gateway_kit::ShutdownSignal;
    use pool::approval::{Owner, Runtime};
    use replication::{ApprovalApplyPort, CatchupLog, ReplState, ReplicaApplier};
    use std::sync::atomic::AtomicU32;
    use volume::{Limits, Store, device::Group};

    fn test_id(seed: u8) -> [u8; 16] {
        [seed; 16]
    }

    fn make_batch(
        group: ReplicaGroupId,
        leader: ReplicaId,
        order: u64,
        payload_bytes: usize,
    ) -> ReplicatedBatch {
        let raw = vec![(order & 0xff) as u8; payload_bytes];
        let payload_hash = model::ChunkId::from_bytes(&raw);
        let entry = ReplicatedEntry {
            shard_id: 0,
            order,
            epoch: 1,
            origin_incarnation: [9; 16],
            origin_sequence: order,
            mutation: b"TST1batch".to_vec(),
            payload_hash,
            payload: raw.into(),
        };
        ReplicatedBatch {
            group,
            term: AuthorityTerm(1),
            leader,
            prev_order: order - 1,
            prev_term: AuthorityTerm(u64::from(order > 1)),
            entry_term: AuthorityTerm(1),
            leader_commit: order,
            entries: vec![entry],
        }
    }

    fn make_peer_cfg(
        replica_id: ReplicaId,
        node: &str,
        address: std::net::SocketAddr,
    ) -> ReplicationPeer {
        ReplicationPeer {
            replica_id,
            node: node.to_owned(),
            rack: None,
            pool: None,
            address,
            quorum: true,
            backing_devices: Vec::new(),
            capacity_bytes: 100 << 30,
            unavailable_bytes: 0,
            weight: 1,
            draining: false,
            unhealthy: false,
        }
    }

    #[test]
    fn startup_follower_catchup_and_promote_term_fail_closed_when_catchup_log_pruned() -> Result<()>
    {
        const TEST_TOKEN: &str = "b10-test-bearer-token-32bytes-ok";
        let dir = tempfile::tempdir()?;
        let group = ReplicaGroupId(test_id(10));
        let leader_id = ReplicaId(test_id(1));
        let stale_peer_id = ReplicaId(test_id(2));
        let follower_id = ReplicaId(test_id(3));

        // 1. Build a leader peer whose CatchupLog has pruned earliest_retained_order > 1.
        let l_img = dir.path().join("leader.img");
        drop(pool::Pool::create_image(
            &l_img,
            32 << 20,
            Limits::default(),
        )?);
        let l_rt = Runtime::open(&[l_img], Limits::default())?;
        let l_state_img = dir.path().join("leader-state.img");
        let l_store = Arc::new(Store::new(
            Group::create_image(&l_state_img, 32 << 20)?,
            Limits::default(),
        )?);
        let l_catchup = Arc::new(CatchupLog::open(
            dir.path().join("leader-clog"),
            l_store.clone(),
            64 * 1024,
        )?);
        for order in 1..=12u64 {
            l_catchup.append(&make_batch(group, leader_id, order, 20 * 1024))?;
        }
        let earliest = l_catchup.earliest_retained_order();
        assert!(earliest > 2, "expected pruned catchup log, got {earliest}");
        let l_state = Arc::new(ReplState::new(l_store));
        l_state.ensure_meta(group, leader_id, AuthorityTerm(1))?;
        let l_applier = Arc::new(ReplicaApplier::new(
            group,
            leader_id,
            l_rt as Arc<dyn ApprovalApplyPort>,
            l_state,
            l_catchup,
        )?);
        let l_srv = transport::start_replication(
            transport::ServerConfig::loopback(0, TEST_TOKEN),
            Some(l_applier),
        )?;

        // 2. Build a lagging peer holding only order 1 so follower makes partial progress (0 -> 1)
        //    which is still strictly below `earliest_retained_order`.
        let s_img = dir.path().join("stale.img");
        drop(pool::Pool::create_image(
            &s_img,
            32 << 20,
            Limits::default(),
        )?);
        let s_rt = Runtime::open(&[s_img], Limits::default())?;
        let s_state_img = dir.path().join("stale-state.img");
        let s_store = Arc::new(Store::new(
            Group::create_image(&s_state_img, 32 << 20)?,
            Limits::default(),
        )?);
        let s_catchup = Arc::new(CatchupLog::open(
            dir.path().join("stale-clog"),
            s_store.clone(),
            64 * 1024,
        )?);
        s_catchup.append(&make_batch(group, stale_peer_id, 1, 1024))?;
        let s_state = Arc::new(ReplState::new(s_store));
        s_state.ensure_meta(group, stale_peer_id, AuthorityTerm(1))?;
        let s_applier = Arc::new(ReplicaApplier::new(
            group,
            stale_peer_id,
            s_rt as Arc<dyn ApprovalApplyPort>,
            s_state,
            s_catchup,
        )?);
        let s_srv = transport::start_replication(
            transport::ServerConfig::loopback(0, TEST_TOKEN),
            Some(s_applier),
        )?;

        // 3. Open follower ReplicationCluster with both peers.
        let f_img = dir.path().join("follower.img");
        drop(pool::Pool::create_image(
            &f_img,
            32 << 20,
            Limits::default(),
        )?);
        let f_owner = Arc::new(Owner::open_for_serving(&[f_img], Limits::default())?);
        let f_router = Arc::new(pool::MicroStoreRouter::for_primary_owner(
            f_owner,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        let f_cfg = ReplicationConfig {
            replica_id: follower_id,
            group_id: group,
            role: ReplicationRole::Follower,
            term: 1,
            catchup_directory: dir.path().join("f-clog"),
            max_catchup_bytes: 64 * 1024,
            rpc_timeout_ms: 2_000,
            backing_devices: Vec::new(),
            peers: vec![
                make_peer_cfg(stale_peer_id, "stale", s_srv.address()),
                make_peer_cfg(leader_id, "leader", l_srv.address()),
            ],
            reconcile: ReconcilePolicy::default(),
        };
        let f_local = Arc::new(replication::BlockTransport::new());
        f_local.register_container(follower_id, f_router.primary_shard().block_container());
        let f_target = placement::replication::ReplicaTarget {
            replica: follower_id,
            pool: format!("{:032x}", 3u128),
            node: "follower".into(),
            zone: None,
            rack: Some("r1".into()),
            backing_devices: Vec::new(),
            capacity_bytes: 64 << 20,
            unavailable_bytes: 0,
            weight: 1,
            media_class: placement::MediaClass::default(),
            tier_role: placement::TierRole::default(),
            labels: Default::default(),
            primary_affinity: placement::default_primary_affinity(),
            draining: false,
            unhealthy: false,
        };
        let f_fabric = Arc::new(replication::SlabFabric::new(
            replication::SlabConfig::new(vec![f_target]),
            Arc::clone(&f_local) as Arc<dyn replication::ShardTransport>,
        )?);
        let cluster = ReplicationCluster::open(crate::lifecycle::cluster::ReplicationOpenParams {
            node_id: "follower",
            config: &f_cfg,
            ec: &EcSettings::default(),
            microstore_router: f_router,
            tls: None,
            bearer: Some(TEST_TOKEN),
            heartbeat_wake: ShutdownSignal::new(),
            rebalance_throttle_mbps: Arc::new(AtomicU32::new(0)),
            slab_fabric: f_fabric,
            local_shards: f_local as Arc<dyn replication::ShardTransport>,
        })?;

        // Even though `stale` advanced order 0 -> 1, `leader` has pruned past 1 so
        // `startup_follower_catchup` must FAIL CLOSED rather than starting healthy!
        let startup_err = cluster.startup_follower_catchup().unwrap_err();
        assert!(
            replication::CatchupLog::is_log_gap_pruned(&startup_err),
            "expected pruned cursor error from startup_follower_catchup, got: {startup_err}"
        );

        // `promote_term` requiring `min_required_order = 12` must also surface the pruned
        // catch-up conflict instead of swallowing it.
        let promote_err = cluster
            .promote_term(PromoteTermRequest {
                group,
                new_term: AuthorityTerm(2),
                min_required_order: 12,
                peers: vec![PromotePeer {
                    replica: leader_id,
                    node: "leader".into(),
                    rpc_addr: l_srv.address().to_string(),
                }],
                force_subquorum: false,
            })
            .unwrap_err();
        assert!(
            replication::CatchupLog::is_log_gap_pruned(&promote_err),
            "expected pruned cursor error from promote_term, got: {promote_err}"
        );

        let _ = (
            <ReplicaApplier as QuorumReplica>::read_fence,
            ReadFenceReply::Confirmed {
                term: AuthorityTerm(1),
                durable_order: 0,
                durable_term: AuthorityTerm(0),
            },
            ReadFenceRequest {
                group,
                term: AuthorityTerm(1),
                leader: leader_id,
                read_order: 0,
            },
        );
        Ok(())
    }
}
