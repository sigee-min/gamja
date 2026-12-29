use super::{ActiveRoleState, PeerEndpoint, ReplicationCluster};
use crate::config::{MembershipChange, ReplicationRole};
use contracts::{
    agent::NodeState,
    replication::{
        AuthorityTerm, Ballot, BallotReply, Member, PeerStatus, QuorumReplica, ReplicationStatus,
    },
};
use model::{Error, Result};
use replication::QuorumCoordinator;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

fn should_demote_primary(state: &ActiveRoleState, higher_term: AuthorityTerm) -> bool {
    state.role == ReplicationRole::Primary
        && state
            .coordinators
            .values()
            .any(|c| c.is_stepped_down() || higher_term > c.term())
}

/// What the controller view lets this member do with leadership.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::lifecycle) enum Standing {
    Free,
    /// Cordoned: it keeps a leadership it holds and does not stand.
    Hold,
    /// It stops leading and does not stand.
    Out,
}

impl Standing {
    pub(in crate::lifecycle) fn of(state: Option<NodeState>, unavailable: bool) -> Self {
        match state {
            _ if unavailable => Self::Out,
            Some(NodeState::Fenced | NodeState::Draining | NodeState::Maintenance) => Self::Out,
            Some(NodeState::Cordoned) => Self::Hold,
            Some(NodeState::Active | NodeState::Degraded) | None => Self::Free,
        }
    }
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
        if let Some(presence) = self.role.presence.get() {
            presence.forget();
        }
        let rt_old = self
            .engines
            .microstore_router
            .demote_all_shards_to_follower();
        for coord in detached {
            coord.step_down(coord.term());
            self.retire_coordinator(coord);
        }
        for (_, coord) in rt_old {
            coord.step_down(coord.term());
            self.retire_coordinator(coord);
        }
        self.wake_heartbeat();
    }

    /// Neither a fenced store nor any unhealthy lane.
    fn sound(&self) -> bool {
        !self.engines.microstore_router.all_shards_fenced()
            && self
                .engines
                .lanes
                .iter()
                .all(|lane| lane.runtime.require_healthy().is_ok())
    }

    pub(in crate::lifecycle) fn reconcile_deposed(&self) {
        // An operator can withdraw individual disks. A journal fault still ends
        // the member's authority across the whole fabric.
        let state = self.role.role_state.load();
        let withdrawn = |lane: &&super::ShardConsensusLane| lane.runtime.operator_fenced();
        if self
            .engines
            .lanes
            .iter()
            .filter(withdrawn)
            .any(|lane| state.coordinators.contains_key(&lane.shard_id))
        {
            let _write = self.role.role_state_lock.lock();
            let mut next = (**self.role.role_state.load()).clone();
            for lane in self.engines.lanes.iter().filter(withdrawn) {
                // Keep the final coordinator for the full-member demotion below.
                if next.coordinators.len() == 1 {
                    break;
                }
                if let Some(coord) = next.coordinators.remove(&lane.shard_id) {
                    self.retire_coordinator(coord);
                }
            }
            self.role.role_state.store(Arc::new(next));
        }
        if !self.sound() {
            for coord in self.role.role_state.load().coordinators.values() {
                coord.step_down(coord.term());
            }
        }
        let deposed_term = {
            let guard = self.role.role_state.load();
            guard
                .coordinators
                .values()
                .filter(|c| c.is_stepped_down())
                .map(|c| c.current_term())
                .max()
        };
        if let Some(higher_term) = deposed_term {
            self.demote_to_follower_on_higher_term(higher_term);
        }
    }

    pub(crate) fn election_report(&self) -> Option<contracts::replication::ElectionReport> {
        if !self.ready() {
            return None;
        }
        let lane = self.primary_lane();
        let meta = lane.state.load_meta().ok()??;
        let leader = meta.leader?;
        let configuration = lane.state.configuration().ok()??;
        if meta.current_term == AuthorityTerm::ZERO
            || !configuration.is_voter(leader)
            || (self.role() == ReplicationRole::Primary && leader != self.meta.config.replica_id)
            || !self.engines.lanes.iter().all(|l| {
                l.state
                    .load_meta()
                    .ok()
                    .flatten()
                    .is_some_and(|m| m.leader == Some(leader))
            })
        {
            return None;
        }
        Some(contracts::replication::ElectionReport {
            term: meta.current_term,
            group: lane.group_id,
            leader,
            configuration,
            store: lane.state.member(self.meta.config.replica_id).store,
        })
    }

    pub fn ready(&self) -> bool {
        if !self.sound() {
            return false;
        }
        let state = self.role.role_state.load();
        match state.role {
            ReplicationRole::Primary => self.engines.lanes.iter().all(|lane| {
                lane.runtime.operator_fenced()
                    || state
                        .coordinators
                        .get(&lane.shard_id)
                        .is_some_and(|c| !c.is_stepped_down())
            }),
            ReplicationRole::Follower => self.following().is_some(),
        }
    }

    pub(in crate::lifecycle) fn following(&self) -> Option<contracts::replication::ReplicaId> {
        let leader = self.primary_lane().applier.confirmed_leader()?;
        (leader != self.meta.config.replica_id
            && self
                .engines
                .lanes
                .iter()
                .all(|lane| lane.applier.confirmed_leader() == Some(leader)))
        .then_some(leader)
    }

    /// Read the view each time: nothing about eligibility is remembered.
    pub(in crate::lifecycle) fn may_stand(&self) -> bool {
        if !self.sound() || self.engines.microstore_router.any_shard_fenced() {
            return false;
        }
        let me = self.meta.config.replica_id;
        self.control.cluster_map.get().is_none_or(|map| {
            map.read(|view| {
                let state = view
                    .agents()
                    .find(|a| a.replica_id == me)
                    .map(|a| a.node_state);
                let unavailable = view.unavailable_replicas().any(|id| *id == me);
                Standing::of(state, unavailable) == Standing::Free
            })
        })
    }

    pub(in crate::lifecycle) fn due(&self, trigger: bool, voter: bool) -> bool {
        if !voter || !self.may_stand() {
            return false;
        }
        let now = self.engines.clock.now_ms();
        // Voters refuse a preview while they hear a leader, so a trigger that
        // this member can refute only delays the timer.
        let heard = self.role.presence.get().is_some_and(|leader| {
            let term = self.primary_lane().applier.current_term();
            term.is_ok_and(|term| leader.recent(term))
        });
        let mut timer = self.role.election.lock();
        let trigger = (std::mem::take(&mut timer.immediate) || trigger) && !heard;
        // One node leads every lane, and it heartbeats them in turn: a message
        // on any lane shows that it lives.
        let lanes = self.engines.lanes.iter();
        timer.clock.due(
            now,
            self.election_timeout(),
            lanes.map(|lane| lane.applier.election_contact()).sum(),
            trigger,
            replication::random_election_timeout,
        )
    }

    pub(super) fn election_timeout(&self) -> std::time::Duration {
        self.meta
            .config
            .rpc_timeout()
            .saturating_mul(2)
            .max(std::time::Duration::from_millis(750))
    }

    pub(crate) fn require_ready(&self) -> Result<()> {
        // A fenced store does not lead but stays observable: the store and the
        // admission bound refuse its data.
        if self.ready() || self.engines.microstore_router.all_shards_fenced() {
            return Ok(());
        }
        for lane in &self.engines.lanes {
            lane.runtime.require_healthy()?;
        }
        if self.role.role_state.load().role == ReplicationRole::Primary {
            return Err(Error::conflict(
                "primary stepped down; retry with the current leader",
            ));
        }
        if !self.may_stand() {
            return Err(Error::conflict("member is unavailable for election"));
        }
        match &self.role.election.lock().campaign_error {
            Some(reason) => Err(Error::conflict(format!("election failed; retry: {reason}"))),
            None => Err(Error::conflict("no confirmed leader; retry after election")),
        }
    }

    pub(crate) fn tick(&self) -> Result<()> {
        let Some(_promotion) = self.locks.promote_lock.try_lock() else {
            return Ok(());
        };
        self.reconcile_deposed();
        let current = self.role.role_state.load_full();
        if current.role == ReplicationRole::Primary {
            let mut result = Ok(());
            for coord in current.coordinators.values() {
                if let Err(e) = coord.heartbeat(self.election_timeout()) {
                    result = Err(e);
                }
            }
            self.reconcile_deposed();
            result?;
            if current.coordinators.len() == self.lane_count()
                && let Some(change) = self.meta.config.membership
            {
                self.advance_membership(&current, change)?;
            }
            return Ok(());
        }
        let peers: Vec<_> = current
            .peers
            .iter()
            .filter(|p| p.config.quorum)
            .cloned()
            .collect();
        let cfg = self.primary_lane().state.configuration()?;
        let eligible = cfg
            .as_ref()
            .map_or(self.meta.config.role == ReplicationRole::Primary, |cfg| {
                cfg.is_voter(self.meta.config.replica_id)
            });
        if self.due(false, eligible) {
            for lane in &self.engines.lanes {
                lane.applier.expire_confirmation();
            }
            return self.elect_named(&peers, false);
        }
        if self.ready() {
            return Ok(());
        }
        for lane in &self.engines.lanes {
            let mut result = Err(Error::conflict("no peer with a decided entry in this term"));
            for peer in &peers {
                match lane.applier.catch_up_from(peer.client.as_ref()) {
                    Ok(_) if lane.applier.confirmed_term() != AuthorityTerm::ZERO => {
                        result = Ok(());
                        break;
                    }
                    Ok(_)
                        if lane.state.configuration()?.is_some_and(|c| {
                            c.learners.contains_key(&self.meta.config.replica_id)
                        }) =>
                    {
                        result = Ok(());
                        break;
                    }
                    Ok(_) => {}
                    Err(error) => result = Err(error),
                }
            }
            result?;
        }
        if !self.ready()
            && !self
                .meta
                .config
                .membership
                .is_some_and(|change| change.learner() == Some(self.meta.config.replica_id))
        {
            return Err(Error::conflict("inconsistent lane terms during catch-up"));
        }
        Ok(())
    }

    // Membership spans all lanes of this fabric. Keep the proposed joint
    // cut active across concurrent projections until the outcome is known.
    pub(in crate::lifecycle) fn refresh_placement(&self) -> Result<()> {
        let proposed = self.locks.placement.lock();
        let mut leaving = proposed.clone();
        let mut configs = Vec::new();
        for lane in &self.engines.lanes {
            if let Some(cfg) = lane.state.configuration()? {
                leaving.extend(cfg.successors()?.into_keys());
                configs.push(cfg);
            }
        }
        // An added disk needs a registration on every lane. A joint change
        // seals the whole fabric at its first lane, even while others catch up.
        let mut registered = BTreeMap::new();
        let local = (self.meta.config.replica_id, &self.meta.node_id);
        let peers = self
            .meta
            .config
            .peers
            .iter()
            .filter(|p| p.quorum)
            .map(|p| (p.replica_id, &p.node));
        for (id, name) in std::iter::once(local).chain(peers) {
            let mut disks = BTreeSet::new();
            if configs.iter().any(|cfg| cfg.is_voter(id))
                && let Some(current) = configs.first().and_then(|cfg| cfg.disks.get(&id))
            {
                for (&disk, store) in current {
                    if !leaving.contains(&disk)
                        && configs
                            .iter()
                            .all(|cfg| cfg.disks.get(&id).and_then(|d| d.get(&disk)) == Some(store))
                    {
                        disks.insert(disk);
                    }
                }
            }
            if registered.insert(name.clone(), disks).is_some() {
                return Err(Error::conflict("duplicate voting node"));
            }
        }
        // No disk is withheld before a configuration names any.
        if configs.is_empty() {
            registered.clear();
        }
        self.engines.slab_fabric.leave_disks(leaving, registered);
        Ok(())
    }

    // The configured endpoints provide addresses. The ordered membership names
    // the retiring store, the replacement and the quorum for each step.
    fn advance_membership(&self, state: &ActiveRoleState, change: MembershipChange) -> Result<()> {
        let identity = |coord: &QuorumCoordinator, id| {
            let req = Ballot::Identify(coord.group(), coord.replica());
            let answer = if id == coord.replica() {
                self.engines
                    .lanes
                    .iter()
                    .find(|lane| lane.applier.group() == coord.group())
                    .ok_or_else(|| Error::conflict("unknown lane"))?
                    .applier
                    .ballot(req)?
            } else {
                state
                    .peers
                    .iter()
                    .find(|p| p.config.quorum && p.config.replica_id == id)
                    .ok_or_else(|| Error::conflict("unknown member endpoint"))?
                    .client
                    .ballot(req)?
            };
            match answer {
                BallotReply::Identity(member, disks, initialized) if member.replica == id => {
                    Ok((member, disks, initialized))
                }
                _ => Err(Error::conflict("unexpected member identity")),
            }
        };
        if let MembershipChange::AddDisk { member, disk } = change {
            for coord in state.coordinators.values() {
                let cfg = coord.configuration();
                if cfg
                    .disks
                    .get(&member)
                    .is_some_and(|d| d.contains_key(&disk))
                {
                    continue;
                }
                let (owner, disks, _) = identity(coord, member)?;
                let &store = disks
                    .get(&disk)
                    .ok_or_else(|| Error::conflict("disk is not mounted by member"))?;
                coord.add_disk(owner, disk, store)?;
            }
            return Ok(());
        }
        let learner = change
            .learner()
            .ok_or_else(|| Error::conflict("missing learner"))?;
        if matches!(change, MembershipChange::Withdraw { .. })
            && state.coordinators.values().any(|coord| {
                let cfg = coord.configuration();
                !cfg.joint.is_empty() || cfg.voters.contains_key(&learner)
            })
        {
            return Err(Error::conflict("joint membership must finish"));
        }
        if let MembershipChange::Replace { retiring, .. } = change {
            // The pairing is sorted. A partially registered disk must not
            // shift every later pair on only some of the lanes.
            let mut inventories = state
                .coordinators
                .values()
                .map(|c| c.configuration())
                .filter(|cfg| cfg.voters.contains_key(&retiring));
            if let Some(first) = inventories.next()
                && inventories.any(|cfg| cfg.disks.get(&retiring) != first.disks.get(&retiring))
            {
                return Err(Error::conflict(
                    "finish disk registration before replacing a member",
                ));
            }
        }
        for coord in state.coordinators.values() {
            let cfg = coord.configuration();
            let MembershipChange::Replace { retiring, .. } = change else {
                if let Some(&store) = cfg.learners.get(&learner) {
                    coord.withdraw_learner(Member {
                        replica: learner,
                        store,
                    })?;
                }
                continue;
            };
            if cfg.retired.contains(&retiring) && cfg.voters.contains_key(&learner) {
                continue;
            }
            if cfg.retiring.is_some_and(|id| id != retiring)
                || retiring == coord.replica()
                || !cfg.voters.contains_key(&retiring)
            {
                return Err(Error::conflict(
                    "replacement requires the outgoing follower",
                ));
            }
            if !cfg.joint.is_empty() {
                if !cfg.joint.contains_key(&learner) || cfg.joint.contains_key(&retiring) {
                    return Err(Error::conflict("different replacement in progress"));
                }
                coord.finalize_configuration()?;
            } else if cfg.learners.contains_key(&learner) {
                *self.locks.placement.lock() = cfg.disks[&retiring].keys().copied().collect();
                let result = self.refresh_placement().and_then(|()| coord.enter_joint());
                self.locks.placement.lock().clear();
                self.refresh_placement()?;
                result?;
            } else {
                let (member, disks, initialized) = identity(coord, learner)?;
                if initialized {
                    return Err(Error::conflict("replacement requires a new store"));
                }
                coord.add_learner(member, disks, retiring)?;
            }
        }
        Ok(())
    }

    fn build_role_status_fields(
        &self,
        coordinators: &BTreeMap<u32, Arc<QuorumCoordinator>>,
        peers_snapshot: &[PeerEndpoint],
    ) -> Result<(AuthorityTerm, u64, bool, Vec<PeerStatus>)> {
        let any_unhealthy = !self.sound();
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
        let term = match primary.applier.current_term() {
            // A fenced store cannot be read. The report still has to arrive.
            Err(_) if any_unhealthy => self
                .role
                .retired_coordinators
                .lock()
                .last()
                .map_or(AuthorityTerm::ZERO, |coord| coord.term()),
            term => term?,
        };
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
            left_behind_shards: self.engines.slab_fabric.left_behind_shards(),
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
        lanes
            .get(&0)
            .map(|c| c.term())
            .ok_or_else(|| Error::conflict("missing primary lane"))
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
        if coords.len() != self.lane_count() || coords.values().any(|c| c.is_stepped_down()) {
            return Err(Error::Conflict(
                "primary replica stepped down; retry with the current leader".into(),
            ));
        }
        for lane in &self.engines.lanes {
            lane.runtime.require_healthy()?;
        }
        Ok(coords)
    }
}
