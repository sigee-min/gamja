use super::super::cluster::{PeerEndpoint, ReplicationCluster};
use crate::config::{ReplicationConfig, ReplicationPeer};
use contracts::{
    agent::{PromotePeer, PromoteTermReply, PromoteTermRequest, StepDownReply, StepDownRequest},
    replication::{AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest},
};
use model::{Error, Result};
use std::{
    net::{SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};

impl ReplicationCluster {
    // Local handoff primitives only. External callers must use the admin
    // service so enrolled groups can commit the new term via the controller.
    pub(crate) fn planned_step_down(&self, req: StepDownRequest) -> Result<StepDownReply> {
        req.validate()?;
        if req.group != self.meta.config.group_id {
            return Err(Error::InvalidArgument("step-down group_id mismatch".into()));
        }
        let coords = self.require_active_primary()?;
        let drain_timeout = Duration::from_millis(req.drain_timeout_ms);
        let mut primary_reply = None;
        for (shard_id, coord) in &coords {
            let (fenced_term, final_order) =
                coord.planned_step_down(req.expected_term, drain_timeout)?;
            if *shard_id == 0 {
                primary_reply = Some((fenced_term, final_order));
            }
        }
        let (fenced_term, final_order) = primary_reply.ok_or_else(|| {
            Error::Conflict("primary shard 0 coordinator missing during step-down".into())
        })?;
        Ok(StepDownReply {
            fenced_term,
            final_order,
        })
    }

    /// Complete Tier 1 promotion & fencing handshake:
    /// 1. Resolve quorum peer endpoints (from `req.peers` or configured quorum peers).
    /// 2. Execute `FetchLog` catch-up from surviving peers if local order < `min_required_order`.
    /// 3. Claim `new_term` (durable term + own vote) and verify `durable_order >= min_required_order`.
    /// 4. `replication::ReplicaApplier::assume_leadership` builds the `QuorumCoordinator` at
    ///    `new_term` and executes `ReadFence(new_term)` across quorum (fencing any returning stale
    ///    Primary); fail closed without switching role if quorum fails.
    /// 5. ONLY after `ReadFence` + catch-up succeed, switch `Runtime` quorum and flip role to
    ///    `Primary` and wake an immediate heartbeat to `gamja-controller`.
    pub(crate) fn promote_term(&self, req: PromoteTermRequest) -> Result<PromoteTermReply> {
        req.validate()?;
        if req.group != self.meta.config.group_id {
            return Err(Error::InvalidArgument(
                "promote_term group_id mismatch".into(),
            ));
        }
        let _promote_guard = self.locks.promote_lock.lock();

        let existing_peers = self.role.role_state.load().peers.clone();
        let quorum_endpoints = self.resolve_promote_peers(&req, &existing_peers)?;

        // 1. Pull missing log entries from surviving peers BEFORE advancing local term.
        let primary_applier = &self.primary_lane().applier;
        if primary_applier.applied_order() < req.min_required_order {
            let mut catchup_peers = quorum_endpoints.clone();
            for existing in &existing_peers {
                if existing.config.quorum
                    && !catchup_peers
                        .iter()
                        .any(|p| p.config.replica_id == existing.config.replica_id)
                {
                    catchup_peers.push(existing.clone());
                }
            }
            let mut pruned_conflict: Option<Error> = None;
            for _round in 0..4 {
                let before = primary_applier.applied_order();
                if before >= req.min_required_order {
                    break;
                }
                pruned_conflict = None;
                for peer in &catchup_peers {
                    match primary_applier.catch_up_from(peer.client.as_ref()) {
                        Ok(_) => {}
                        Err(error) if replication::CatchupLog::is_log_gap_pruned(&error) => {
                            if pruned_conflict.is_none() {
                                pruned_conflict = Some(error);
                            }
                        }
                        Err(_) => {}
                    }
                    if primary_applier.applied_order() >= req.min_required_order {
                        break;
                    }
                }
                if primary_applier.applied_order() == before {
                    break;
                }
            }
            if primary_applier.applied_order() < req.min_required_order
                && let Some(conflict) = pruned_conflict
            {
                return Err(conflict);
            }
        }

        // 2. Claim `new_term` (durable term + own vote) and enforce `durable_order >= min_required_order`.
        let durable_order =
            primary_applier.promote_to_term(req.new_term, req.min_required_order)?;

        // 3. Build the `QuorumCoordinator` at `new_term` across ALL shard lanes `0..K-1`, confirm
        //    each with a quorum `ReadFence(new_term)` and attach; fail closed otherwise.
        let primary_coord = primary_applier.assume_leadership(
            self.quorum_config(req.new_term),
            super::commit::quorum_peers(&quorum_endpoints),
        )?;
        let all_coords =
            self.assume_secondary_lanes_leadership(req.new_term, primary_coord, &quorum_endpoints)?;

        // 4. Switch Runtime quorum on ALL shards `0..K-1` and flip to Primary.
        if let Err(error) = self.install_primary_lanes(all_coords, Some(quorum_endpoints)) {
            self.fence_local_at_term(req.new_term)?;
            return Err(error);
        }

        Ok(PromoteTermReply {
            term: req.new_term,
            leader: self.meta.config.replica_id,
            durable_order,
        })
    }

    fn resolve_promote_peers(
        &self,
        req: &PromoteTermRequest,
        existing_peers: &[PeerEndpoint],
    ) -> Result<Vec<PeerEndpoint>> {
        if !req.force_subquorum && req.peers.is_empty() {
            return Ok(existing_peers
                .iter()
                .filter(|p| p.config.quorum)
                .cloned()
                .collect());
        }
        let tls_guard = self.control.tls.load();
        let tls_tuple = tls_guard
            .as_ref()
            .map(|t| (t.ca.as_slice(), t.cert.as_slice(), t.key.as_slice()));
        let bearer = self.control.bearer.as_deref().map(String::as_str);

        let mut out = Vec::with_capacity(req.peers.len());
        for promote_peer in &req.peers {
            if promote_peer.replica == self.meta.config.replica_id {
                continue;
            }
            let addr = parse_promote_peer_addr(promote_peer)?;
            if let Some(existing) = existing_peers
                .iter()
                .find(|p| p.config.replica_id == promote_peer.replica && p.config.address == addr)
            {
                let mut cloned = existing.clone();
                cloned.config.quorum = true;
                out.push(cloned);
                continue;
            }
            let base = existing_peers
                .iter()
                .find(|p| p.config.replica_id == promote_peer.replica);
            let peer_cfg = ReplicationPeer {
                replica_id: promote_peer.replica,
                node: promote_peer.node.clone(),
                rack: base.and_then(|b| b.config.rack.clone()),
                pool: base.and_then(|b| b.config.pool.clone()),
                address: addr,
                quorum: true,
                backing_devices: base
                    .map(|b| b.config.backing_devices.clone())
                    .unwrap_or_default(),
                capacity_bytes: base.map_or(100 << 30, |b| b.config.capacity_bytes),
                unavailable_bytes: base.map_or(0, |b| b.config.unavailable_bytes),
                weight: base.map_or(1, |b| b.config.weight),
                draining: false,
                unhealthy: false,
            };
            let client = if let Some(pool) = self.control.peer_pool.load_full() {
                Arc::new(pool.replication_client(
                    peer_cfg.replica_id,
                    peer_cfg.address,
                    self.meta.config.rpc_timeout(),
                )?)
            } else {
                Arc::new(peer_cfg.connect(self.meta.config.rpc_timeout(), tls_tuple, bearer)?)
            };
            out.push(PeerEndpoint {
                config: peer_cfg,
                client,
            });
        }
        Ok(out)
    }
}

pub(in crate::lifecycle) fn probe_higher_peer_term(
    config: &ReplicationConfig,
    peers: &[PeerEndpoint],
) -> Option<AuthorityTerm> {
    let clients: Vec<_> = peers
        .iter()
        .filter(|p| p.config.quorum)
        .map(|p| p.client.clone())
        .collect();
    if clients.is_empty() {
        return None;
    }
    let current_term_bound = AuthorityTerm(config.term);
    let req = ReadFenceRequest::probe(config.group_id, current_term_bound, config.replica_id);
    model::exec::global_fanout_pool()
        .map(clients, move |client| match client.read_fence(req) {
            Ok(ReadFenceReply::StaleTerm { current_term }) if current_term > current_term_bound => {
                Some(current_term)
            }
            _ => None,
        })
        .ok()
        .and_then(|results| results.into_iter().flatten().max())
}

fn parse_promote_peer_addr(peer: &PromotePeer) -> Result<SocketAddr> {
    peer.rpc_addr
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| {
            peer.rpc_addr
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
        })
        .ok_or(Error::InvalidArgument(
            "invalid promote peer rpc_addr".into(),
        ))
}
