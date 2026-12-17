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

