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
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};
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

    let mut targets: BTreeMap<String, Target> = BTreeMap::new();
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
        let pool_hex = config::hex(pool_bytes);
        if targets.contains_key(&pool_hex) || targets.values().any(|t| t.route.address == address) {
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
        while targets.values().any(|t| t.route.shard == shard) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn routes(pool: &AgentPool, rows: &[(&str, &str, &str, &str)]) -> model::Result<Vec<Route>> {
        let id = config::hex([1; 16]);
        let agents: Vec<_> = rows.iter().map(|(p, n, a, s)| serde_json::json!({
            "replica_id": id, "pool_id": p, "node_id": n, "rack": "r", "rpc_addr": a,
            "role": "primary", "node_state": "active", "last_heartbeat_ms": 1,
            "labels": { "block_shard": s },
            "last_status": {
                "replica_id": id, "pool_id": p, "node_id": n, "rack": "r",
                "node_state": "active", "role": "primary", "last_term": 1, "last_order": 1,
                "committed_order": 1, "applied_order": 1, "generation": 1, "uptime_secs": 1,
                "version": "0", "rpc_addr": a,
                "disk": { "capacity_bytes": STRIPE_BYTES, "committed_bytes": 0, "reusable_bytes": 0,
                    "unallocated_bytes": 0, "append_only": false, "oldest_pinned_snapshot_age_secs": 0,
                    "pending_free_segments": 0, "gc_runs_total": 0, "gc_reclaimed_bytes_total": 0 },
                "memory": { "budget_bytes": 0, "used_bytes": 0, "peak_bytes": 0, "cache_bytes": 0,
                    "s3_fifo_small_entries": 0, "s3_fifo_main_entries": 0, "s3_fifo_ghost_entries": 0,
                    "s3_fifo_hits_total": 0, "s3_fifo_misses_total": 0, "s3_fifo_promotions_total": 0,
                    "elastic_reclaims_total": 0, "elastic_reclaimed_bytes_total": 0, "memory_denials_total": 0 },
                "activity": { "transactions": 0, "journal_appends": 0, "journal_waiters": 0,
                    "read_views": 0, "write_waiters": 0, "draining": false }
            }
        })).collect();
        let snap: ClusterSnapshot = serde_json::from_value(serde_json::json!({
            "cluster_id": "c", "revision": 1, "term": 1, "committed_order": 1, "applied_order": 1,
            "leader_id": id, "leader_addr": "127.0.0.1:7443", "quorum_size": 1, "agents": agents,
            "ca_sha256_pin": "00".repeat(32), "active_join_tokens": 0, "issued_certs_count": 0,
            "audit_head_seq": 0, "audit_head_hash": "00".repeat(32), "captured_at_ms": 1
        }))
        .unwrap();
        Ok(discover_targets(&snap, pool)?
            .into_values()
            .map(|t| t.route)
            .collect())
    }

    #[test]
    fn rejected_duplicates_do_not_reserve_identities() {
        let (_, ca) = pki::CaAuthority::generate("csi-test", 1_700_000_000).unwrap();
        let kp = pki::generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
        let ip = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let spec = pki::LeafCertSpec {
            serial: 1,
            role: pki::PeerRole::CsiController,
            node_id: "csi-1",
            dns_names: &[],
            ip_addrs: &ip,
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: pki::LEAF_CERT_TTL_SECS,
            now_unix_secs: 1_700_000_000,
        };
        let leaf = ca.sign_leaf(&spec).unwrap();
        let cfg = transport::AgentPoolConfig::mtls(
            ca.cert_pem().as_bytes(),
            leaf.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
        )
        .unwrap();
        let pool = AgentPool::new(vec![], cfg).unwrap();
        let (a, b) = (config::hex([0x0a; 16]), config::hex([0x0b; 16]));
        let (x, y, z) = ("127.0.0.1:7001", "127.0.0.1:7002", "127.0.0.1:7003");
        let (a, b) = (a.as_str(), b.as_str());
        for (with, without, addr) in [
            (
                [(a, "n1", x, "5"), (b, "n2", x, "6"), (b, "n3", y, "6")],
                [(a, "n1", x, "5"), (b, "n3", y, "6")],
                y,
            ),
            (
                [(a, "n1", x, "5"), (a, "n2", y, "6"), (b, "n3", z, "6")],
                [(a, "n1", x, "5"), (b, "n3", z, "6")],
                z,
            ),
        ] {
            let (got, base) = (
                routes(&pool, &with).unwrap(),
                routes(&pool, &without).unwrap(),
            );
            let rev = [with[2], with[0], with[1]];
            assert_eq!(got, base);
            assert_eq!(routes(&pool, &rev).unwrap(), base);
            assert_eq!(got.len(), 2);
            assert_eq!((got[1].address, got[1].shard), (addr.parse().unwrap(), 6));
        }
        let col = routes(&pool, &[(a, "n1", x, "5"), (b, "n2", y, "5")]).unwrap();
        assert_eq!((col[0].shard, col[1].shard), (5, 6));
        assert!(col[0].pool != col[1].pool && col[0].address != col[1].address);
        assert!(routes(&pool, &[(a, "n1", x, "5")]).is_err());
        assert!(routes(&pool, &[(a, "n1", x, "5"), (a, "n2", y, "6")]).is_err());
    }
}
