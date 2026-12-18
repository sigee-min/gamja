//! Wiring for the CSI controller backed by `_gamja.csi.*` platform tables, Zero-Touch mTLS
//! (`transport::BootstrapConfig`), and pooled `AgentPool` `BlockAdminClient` discovery.
mod control;
mod rpc;
mod store;

use crate::{
    blocking::{KeyedGate, volume_key},
    config::{self, ControllerConfig, MAX_OWNERS, Route, STRIPE_BYTES},
    failover::Failover,
};
use contracts::{
    block::SECTOR_BYTES,
    controller::{AgentRecord, ClusterSnapshot},
    routing::ShardId,
};
use control::{Control, DetachAuthority, Target};
use model::Error;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::Arc,
};
use transport::{AgentPool, BootstrapHandle};

pub use crate::protocol::{PublishGrant, check_capabilities, parse_node_id};
pub use control::{HeldLane, LaneRelocation, LiveRelocation, ResumedLane, RouteChange};
pub use store::{PlatformTableCsiStore, SnapshotRecord};

pub struct Controller {
    control: Arc<Control>,
    gate: KeyedGate<String>,
    _bootstrap: Option<BootstrapHandle>,
}

impl Controller {
    fn from_control(control: Control, bootstrap: Option<BootstrapHandle>) -> Self {
        Self {
            control: Arc::new(control),
            gate: KeyedGate::default_bounded(),
            _bootstrap: bootstrap,
        }
    }

    pub fn open(
        config: &ControllerConfig,
        failover: Option<Arc<crate::failover::Failover>>,
    ) -> model::Result<Self> {
        let (control, bootstrap) = Self::open_control(config, failover)?;
        Ok(Self::from_control(control, Some(bootstrap)))
    }

    pub fn rebind(config: &ControllerConfig, change: RouteChange) -> model::Result<()> {
        let (control, _bootstrap) = Self::open_control(config, None)?;
        control.rebind(change)
    }

    pub fn fence_relocation(
        config: &ControllerConfig,
        intent: LiveRelocation,
    ) -> model::Result<()> {
        let (control, _bootstrap) = Self::open_control(config, None)?;
        control.fence_live(intent)
    }

    pub fn finish_relocation(
        config: &ControllerConfig,
        intent: LiveRelocation,
    ) -> model::Result<PublishGrant> {
        let (control, _bootstrap) = Self::open_control(config, None)?;
        control.finish_live(intent)
    }

    async fn run_lane<U: Send + 'static>(
        &self,
        volume_id: &str,
        call: impl FnOnce(&Control) -> model::Result<U> + Send + 'static,
    ) -> Result<U, tonic::Status> {
        let control = self.control.clone();
        self.gate
            .run(
                volume_key(volume_id),
                "a CSI operation is in progress",
                move || call(&control).map_err(rpc::backend_status),
            )
            .await
            .map(tonic::Response::into_inner)
    }

    pub async fn prepare_lane(
        &self,
        request: LaneRelocation,
        catch_up: bool,
    ) -> Result<(), tonic::Status> {
        let volume_id = request.intent.change.volume.clone();
        self.run_lane(&volume_id, move |control| {
            control.prepare_lane(request, catch_up)
        })
        .await
    }

    pub async fn cut_over_lane(&self, held: HeldLane) -> Result<PublishGrant, tonic::Status> {
        let volume_id = held.request.intent.change.volume.clone();
        self.run_lane(&volume_id, move |control| control.cut_over_lane(held))
            .await
    }

    pub async fn complete_lane(&self, resumed: ResumedLane) -> Result<(), tonic::Status> {
        let volume_id = resumed.request.intent.change.volume.clone();
        self.run_lane(&volume_id, move |control| control.complete_lane(resumed))
            .await
    }

    fn open_control(
        config: &ControllerConfig,
        failover: Option<Arc<crate::failover::Failover>>,
    ) -> model::Result<(Control, BootstrapHandle)> {
        let cluster = config::identity(&config.cluster)?;
        let boot_cfg = config.build_bootstrap_config()?;
        let handle = transport::bootstrap(boot_cfg, None)?;
        let pool = handle.agent_pool().clone();
        let control_plane = handle.controller().cloned().ok_or_else(|| {
            Error::InvalidArgument("CSI controller requires gamja-controller bootstrap".into())
        })?;
        let store = PlatformTableCsiStore::open(pool.platform_tables(), &cluster)?;
        let snapshot = control_plane.cluster_snapshot()?;
        let targets = discover_targets(&snapshot, &pool)?;
        let authority = failover.map(|policy| policy as Arc<dyn DetachAuthority>);
        let control = Control::new(
            store,
            cluster,
            targets,
            authority,
            Some(control_plane),
            config.rendezvous,
        )?;
        Ok((control, handle))
    }
}

fn discover_targets(
    snapshot: &ClusterSnapshot,
    pool: &AgentPool,
) -> model::Result<BTreeMap<String, Target>> {
    let mut agents: Vec<&AgentRecord> = snapshot.agents.iter().collect();
    agents.sort_unstable_by(|a, b| {
        a.pool_id
            .cmp(&b.pool_id)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    let mut targets = BTreeMap::new();
    let mut pools = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut shards = BTreeSet::new();
    for agent in agents {
        if targets.len() >= MAX_OWNERS {
            break;
        }
        let Ok(pool_bytes) = config::identity(&agent.pool_id) else {
            continue;
        };
        let Ok(address) = agent.rpc_addr.parse::<SocketAddr>() else {
            continue;
        };
        let raw_capacity = agent
            .last_status
            .as_ref()
            .map_or(0, |s| s.disk.capacity_bytes);
        let capacity = raw_capacity / (SECTOR_BYTES as u64) * (SECTOR_BYTES as u64);
        if capacity < STRIPE_BYTES {
            continue;
        }
        let mut shard = agent
            .labels
            .get("block_shard")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&s| s < 65_536)
            .unwrap_or_else(|| {
                u32::from(u16::from_be_bytes([pool_bytes[0], pool_bytes[1]])).max(1)
            });
        while !shards.insert(shard) {
            shard = (shard + 1) % 65_536;
        }
        let epoch = agent
            .labels
            .get("block_epoch")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&e| e > 0)
            .unwrap_or_else(|| {
                agent
                    .last_status
                    .as_ref()
                    .map_or(1, |s| s.generation.max(1))
            });
        let pool_hex = config::hex(pool_bytes);
        if !pools.insert(pool_bytes) || !addresses.insert(address) {
            continue;
        }
        let route = Route {
            shard,
            pool: pool_hex.clone(),
            address,
            epoch,
        };
        route.validate()?;
        let weight = agent
            .primary_affinity
            .unwrap_or(1)
            .clamp(1, placement::MAX_WEIGHT);
        let admin = Arc::new(pool.block_admin_client_at(address, ShardId(shard), pool_bytes)?);
        targets.insert(
            pool_hex,
            Target {
                route,
                capacity,
                node: Some(agent.node_id.clone()),
                weight,
                admin,
            },
        );
    }
    if targets.len() < 2 {
        return Err(Error::InvalidArgument(
            "CSI requires at least 2 active Block owners discovered from gamja-controller".into(),
        ));
    }
    Ok(targets)
}

impl DetachAuthority for Failover {
    fn authorize_revoke(&self, node: &str) -> model::Result<()> {
        Failover::authorize_revoke(self, node)
    }
}
