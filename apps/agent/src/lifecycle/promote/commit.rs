//! Composition glue between the agent's role state and `replication`'s leadership authority:
//! peer/config mapping, per-shard Primary role installation, and local term fencing.

use crate::{
    config::ReplicationRole,
    lifecycle::cluster::{PeerEndpoint, ReplicationCluster},
};
use contracts::replication::ReplicaGroupId;
use model::{Error, Result};
use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer};
use std::{collections::BTreeMap, sync::Arc};

fn quorum_peers(endpoints: &[PeerEndpoint]) -> Vec<QuorumPeer> {
    endpoints
        .iter()
        .map(|peer| QuorumPeer {
            replica: peer.config.replica_id,
            node: peer.config.node.clone(),
            client: peer.client.clone(),
        })
        .collect()
}

impl ReplicationCluster {
    fn quorum_config_for(&self, group: ReplicaGroupId) -> QuorumConfig {
        let mut config = QuorumConfig::new(group, self.meta.config.replica_id);
        config.rpc_timeout = self.meta.config.rpc_timeout();
        config
    }

    /// `transfer` marks a named promotion: it passes a leader that is still heard.
    pub(in crate::lifecycle) fn elect_named(
        &self,
        endpoints: &[PeerEndpoint],
        transfer: bool,
    ) -> Result<()> {
        let result = self.campaign_lanes(endpoints, transfer);
        self.role.election.lock().campaign_error = result.as_ref().err().map(ToString::to_string);
        result
    }

    fn campaign_lanes(&self, endpoints: &[PeerEndpoint], transfer: bool) -> Result<()> {
        let peers = quorum_peers(endpoints);
        let mut coords = BTreeMap::new();
        for lane in &self.engines.lanes {
            let mut config = self.quorum_config_for(lane.group_id);
            config.transfer = transfer;
            coords.insert(lane.shard_id, lane.applier.campaign(config, peers.clone())?);
        }
        self.install_primary_lanes(coords, endpoints)
    }

    /// Expose `ReplicationRole::Primary` behind the verified per-shard `coordinators` map
    /// (`0..K-1`), atomically installing each coordinator onto its owning shard `Runtime`.
    ///
    /// Node-local MicroStore route pins are rebuilt from the replicated shard data
    /// ([`pool::MicroStoreRouter::reconcile_routes`]) before the Primary role is exposed; on
    /// failure every shard is demoted back to Follower and the new coordinators are shut down.
    fn install_primary_lanes(
        &self,
        coordinators: BTreeMap<u32, Arc<QuorumCoordinator>>,
        endpoints: &[PeerEndpoint],
    ) -> Result<()> {
        if let Some(quota) = self.control.quota.load_full()
            && let Err(err) = quota.reload_durable_counters()
        {
            for coord in coordinators.values() {
                coord.shutdown();
            }
            return Err(err);
        }
        let mut prev_rt_coords = Vec::new();
        let install = (|| {
            self.refresh_placement()?;
            for lane in &self.engines.lanes {
                if let Some(coord) = coordinators.get(&lane.shard_id)
                    && let Some(old) = lane.runtime.replace_quorum(Arc::clone(coord))?
                {
                    prev_rt_coords.push(old);
                }
            }
            self.engines.microstore_router.reconcile_routes()?;
            for lane in &self.engines.lanes {
                lane.runtime.reconcile_table_acquisitions()?;
            }
            self.control
                .catalog
                .load_full()
                .ok_or_else(|| Error::conflict("catalog unavailable"))?
                .resume_primary()?;
            for lane in &self.engines.lanes {
                let coord = &coordinators[&lane.shard_id];
                if coord.is_stepped_down() || lane.applier.current_term()? != coord.term() {
                    return Err(Error::conflict("term changed during primary recovery"));
                }
            }
            self.engines
                .microstore_router
                .refresh_s3_event_subscribers()
        })();
        if let Err(err) = install {
            let _ = self
                .engines
                .microstore_router
                .demote_all_shards_to_follower();
            for coord in coordinators.values() {
                coord.shutdown();
            }
            for old in prev_rt_coords {
                self.retire_coordinator(old);
            }
            return Err(err);
        }
        let prev_role_coords: Vec<Arc<QuorumCoordinator>> = {
            let _write = self.role.role_state_lock.lock();
            let mut next = (**self.role.role_state.load()).clone();
            next.role = ReplicationRole::Primary;
            next.peers.retain(|p| !p.config.quorum);
            next.peers.extend_from_slice(endpoints);
            let prev = std::mem::replace(&mut next.coordinators, coordinators);
            self.role.role_state.store(Arc::new(next));
            prev.into_values().collect()
        };
        for old in prev_role_coords {
            self.retire_coordinator(old);
        }
        for old in prev_rt_coords {
            self.retire_coordinator(old);
        }
        self.wake_heartbeat();
        self.control.retirement_wake.wake();
        Ok(())
    }
}
