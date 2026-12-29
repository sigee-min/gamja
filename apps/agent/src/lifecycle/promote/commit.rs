//! Composition glue between the agent's role state and `replication`'s leadership authority:
//! peer/config mapping, per-shard Primary role installation, and local term fencing.

use crate::lifecycle::cluster::{PeerEndpoint, ReplicationCluster};
use model::{Error, Result};
use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};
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
    /// `transfer` marks a named promotion: it passes a leader that is still heard.
    pub(in crate::lifecycle) fn elect_named(
        &self,
        endpoints: &[PeerEndpoint],
        transfer: bool,
    ) -> Result<()> {
        let result = self.campaign_lanes(endpoints, transfer);
        self.role.election.lock().campaign =
            Some(result.as_ref().copied().map_err(ToString::to_string));
        result?;
        self.wake_heartbeat();
        self.control.retirement_wake.wake();
        Ok(())
    }

    fn campaign_lanes(
        &self,
        endpoints: &[PeerEndpoint],
        transfer: bool,
    ) -> Result<contracts::replication::AuthorityTerm> {
        let coords = ReplicaApplier::campaign_lanes(
            self.engines.lanes.iter().map(|lane| {
                let applier = lane.applier.as_ref();
                let mut config = QuorumConfig::new(applier.group(), applier.replica_id());
                config.transfer = transfer;
                config.rpc_timeout = self.meta.config.rpc_timeout();
                (lane.shard_id, applier, config)
            }),
            quorum_peers(endpoints),
        )?;
        let term = coords
            .get(&0)
            .ok_or_else(|| Error::conflict("missing primary lane"))?
            .term();
        self.install_primary_lanes(coords)?;
        Ok(term)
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
    ) -> Result<()> {
        if let Some(quota) = self.control.quota.load_full()
            && let Err(err) = quota.reload_durable_counters()
        {
            for coord in coordinators.values() {
                coord.shutdown();
            }
            return Err(err);
        }

        let install = (|| {
            self.refresh_placement()?;
            for lane in &self.engines.lanes {
                lane.runtime
                    .attach_quorum(coordinators[&lane.shard_id].clone())?;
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
            self.engines.microstore_router.set_all_follower_mode();
            for coord in coordinators.values() {
                coord.shutdown();
            }
            return Err(err);
        }
        Ok(())
    }
}
