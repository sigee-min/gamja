mod commit;
mod manual;
use super::cluster::{PeerEndpoint, ReplicationCluster, Standing};
use crate::config::ReplicationRole;
use contracts::{agent::NodeState, controller::ClusterMapEpoch, replication::ReplicaId};
use model::{Error, Result};
use std::collections::BTreeSet;
use transport::control::GroupPromotionResult;

impl ReplicationCluster {
    pub fn promote_from_cluster_epoch(
        &self,
        epoch: &ClusterMapEpoch,
    ) -> Result<Option<GroupPromotionResult>> {
        epoch.validate()?;

        let _promote_guard = self.locks.promote_lock.lock();

        let (current_role, existing_peers) = {
            let guard = self.role.role_state.load();
            (guard.role, guard.peers.clone())
        };
        let quorum_peers: Vec<PeerEndpoint> = existing_peers
            .into_iter()
            .filter(|p| p.config.quorum)
            .collect();

        let me = self.meta.config.replica_id;
        let mut unavailable: BTreeSet<ReplicaId> =
            epoch.unavailable_replicas.iter().copied().collect();
        unavailable.extend(
            epoch
                .agents
                .iter()
                .filter(|a| a.node_state == NodeState::Fenced)
                .map(|a| a.replica_id),
        );
        let own = epoch.agents.iter().find(|a| a.replica_id == me);
        let standing = Standing::of(own.map(|a| a.node_state), unavailable.contains(&me));
        if standing == Standing::Out {
            for coord in self.role.role_state.load().coordinators.values() {
                coord.step_down(coord.term());
            }
            self.reconcile_deposed();
        }
        if self
            .following()
            .is_some_and(|id| !unavailable.contains(&id))
        {
            return Ok(None);
        }
        // A leader that was only cordoned is still the leader.
        if standing == Standing::Out
            || current_role != ReplicationRole::Primary && standing != Standing::Free
        {
            return Err(Error::conflict(
                "no confirmed available leader; local member ineligible",
            ));
        }
        if current_role != ReplicationRole::Primary {
            let trigger = quorum_peers
                .iter()
                .any(|p| unavailable.contains(&p.config.replica_id));
            if !self.due(trigger, true) {
                return Err(Error::conflict(
                    "waiting for a leader outside the unavailable set",
                ));
            }
            self.elect_named(&quorum_peers, false)?;
        }
        let lanes = self.require_active_primary()?;
        let target_term = lanes[&0].term();
        let voters = lanes[&0].configuration();
        if lanes
            .values()
            .any(|coord| !coord.configuration().same_members(&voters))
        {
            return Err(Error::conflict("membership switch incomplete across lanes"));
        }
        Ok(Some(GroupPromotionResult {
            group_id: self.meta.config.group_id,
            term: target_term,
            new_leader: self.meta.config.replica_id,
            durable_order: self.primary_lane().applier.applied_order(),
            surviving_members: voters
                .voter_ids()
                .into_iter()
                .filter(|id| !unavailable.contains(id))
                .collect(),
        }))
    }
}
