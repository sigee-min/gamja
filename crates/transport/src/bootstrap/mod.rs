//! Unified node bootstrap (`GAMJA_CONTROLLER` + K8s Projected SA JWT / `GAMJA_JOIN_TOKEN`
//! Cluster Mode vs `GAMJA_AGENT` Direct Single-Node Mode), [`PinnedCaVerifier`] anti-MITM TLS
//! verifier, atomic `0600` PKI persistence, background cert renewal, and dynamic [`AgentPool`]
//! discovery.

mod pinned_tls;
mod pki_files;

pub use pinned_tls::{PinnedCaVerifier, parse_direct_agent_endpoint, pinned_tls_client_config};
pub(crate) use pinned_tls::{parse_https_origin, pinned_https_post_json};
pub use pki_files::{PkiMaterial, load_committed_pki, write_pki_files_atomic};

/// Default PKI directory for cluster-enrolled mTLS materials.
pub const DEFAULT_PKI_DIR: &str = "/run/gamja/pki";

/// Default path for the read-only projected Kubernetes ServiceAccount enrollment JWT.
pub const DEFAULT_K8S_SA_TOKEN_FILE: &str = "/var/run/secrets/gamja.io/serviceaccount/token";

/// Environment variable overriding the projected Kubernetes ServiceAccount enrollment JWT path.
pub const ENV_K8S_SA_TOKEN_FILE: &str = "GAMJA_K8S_SA_TOKEN_FILE";

/// Environment variable supplying the 64-hex controller Root CA SHA-256 pin for K8s enrollment.
pub const ENV_CA_SHA256_PIN: &str = "GAMJA_CA_SHA256_PIN";

/// Environment variable pointing to a PEM file containing the controller Root CA for K8s enrollment.
pub const ENV_CA_CERT_FILE: &str = "GAMJA_CA_CERT_FILE";

crate::cfg_items! {
    feature = "rpc" => {
    mod config;
    mod delta_state;
    mod settings;
    mod strategy;

    pub use config::{BootstrapConfig, BootstrapMode};
    pub use delta_state::{ClusterMapState, SharedClusterMap};
    pub(crate) use pinned_tls::resolve_first_addr;
    pub use settings::BootstrapSettings;

    use crate::{AgentEndpoint, AgentPool, control::ControllerClient};
    use contracts::{
        agent::NodeState,
        controller::{AgentRecord, ReplicaGroupRecord},
        replication::ReplicaRole,
    };
    use model::{Error, Result};
    use parking_lot::RwLock;
    use std::{
        collections::HashMap,
        net::{SocketAddr, ToSocketAddrs},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::Duration,
    };
    use zeroize::Zeroizing;






    /// Optional callback invoked whenever background mTLS renewal writes fresh certificates,
    /// allowing servers (`gamja-agent`, `gamja-controller`) to call `ServerHandle::reload_tls`.
    pub type TlsReloadCallback = Arc<dyn Fn(&[u8], &[u8], &[u8]) -> Result<()> + Send + Sync>;

    /// Which mode is active on a running [`BootstrapHandle`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ActiveBootstrapMode {
        Cluster,
        DirectAgent,
    }

    /// Active bootstrap runtime holding the hot-updated [`AgentPool`], optional [`ControllerClient`],
    /// live PKI material, and background discovery + cert renewal workers.
    pub struct BootstrapHandle {
        // Stop and join workers before dropping the rest of the bootstrap state.
        _workers: BootstrapWorkers,
        mode: ActiveBootstrapMode,
        agent_pool: AgentPool,
        controller: Option<ControllerClient>,
        cluster_map: SharedClusterMap,
        pki: Option<Arc<RwLock<PkiMaterial>>>,
        dns_names: Vec<String>,
        ip_addrs: Vec<String>,
        on_tls_reload: Option<TlsReloadCallback>,
    }

    impl BootstrapHandle {
        pub fn mode(&self) -> ActiveBootstrapMode {
            self.mode
        }

        pub fn agent_pool(&self) -> &AgentPool {
            &self.agent_pool
        }

        pub fn controller(&self) -> Option<&ControllerClient> {
            self.controller.as_ref()
        }

        pub fn pki(&self) -> Option<PkiMaterial> {
            self.pki.as_ref().map(|lock| lock.read().clone())
        }

        /// Process-wide incremental [`SharedClusterMap`] kept fresh by the discovery worker.
        pub fn cluster_map(&self) -> &SharedClusterMap {
            &self.cluster_map
        }

        /// Force an immediate non-blocking `/v1/ctrl/watch-delta` sync and update `AgentPool`.
        pub fn sync_discovery_now(&self) -> Result<u64> {
            let Some(ctrl) = &self.controller else {
                return Ok(self.agent_pool.revision());
            };
            self.cluster_map.sync(ctrl, 0)?;
            self.cluster_map.read(|state| {
                state.publish_to_pool(&self.agent_pool)?;
                Ok(state.revision())
            })
        }

        /// Force an immediate live mTLS certificate renewal, atomic disk write, and hot TLS reload.
        pub fn renew_now(&self) -> Result<PkiMaterial> {
            let Some(ctrl) = &self.controller else {
                return Err(Error::InvalidArgument(
                    "certificate renewal is only available in cluster mode".into(),
                ));
            };
            let Some(pki_slot) = &self.pki else {
                return Err(Error::InvalidArgument("no PKI material loaded".into()));
            };
            renew_and_reload(
                ctrl,
                pki_slot,
                &self.agent_pool,
                &self.dns_names,
                &self.ip_addrs,
                self.on_tls_reload.as_ref(),
            )
        }

        /// Stop background discovery and certificate renewal threads cleanly.
        pub fn shutdown(self) {
            drop(self);
        }
    }

    #[derive(Default)]
    struct BootstrapWorkers {
        stop: Arc<AtomicBool>,
        handles: Vec<thread::JoinHandle<()>>,
    }

    impl BootstrapWorkers {
        fn start(
            spawn_discovery: impl FnOnce(Arc<AtomicBool>) -> Result<thread::JoinHandle<()>>,
            spawn_renewal: impl FnOnce(Arc<AtomicBool>) -> Result<thread::JoinHandle<()>>,
        ) -> Result<Self> {
            let mut workers = Self::default();
            workers.handles.push(spawn_discovery(workers.stop.clone())?);
            workers.handles.push(spawn_renewal(workers.stop.clone())?);
            Ok(workers)
        }
    }

    impl Drop for BootstrapWorkers {
        fn drop(&mut self) {
            // Release pairs with Acquire loads in background worker loops and `sleep_interruptible`
            // so any state updates before shutdown happen-before workers observe `stop == true`.
            self.stop.store(true, Ordering::Release);
            for handle in self.handles.drain(..) {
                let _ = handle.join();
            }
        }
    }

    /// Bootstrap a Gamja workload (`gamja-agent`, gateway, `gamja-console`, `gamja-csi`) in either
    /// **Cluster Mode** (`GAMJA_CONTROLLER`) or **Direct Single-Node Mode** (`GAMJA_AGENT`).
    pub fn bootstrap(
        config: BootstrapConfig,
        on_tls_reload: Option<TlsReloadCallback>,
    ) -> Result<BootstrapHandle> {
        strategy::execute_mode(config.mode, on_tls_reload)
    }

    fn renew_and_reload(
        controller: &ControllerClient,
        pki_slot: &Arc<RwLock<PkiMaterial>>,
        agent_pool: &AgentPool,
        dns_names: &[String],
        ip_addrs: &[String],
        on_tls_reload: Option<&TlsReloadCallback>,
    ) -> Result<PkiMaterial> {
        let (reply, keypair) = controller.renew(dns_names.to_vec(), ip_addrs.to_vec())?;
        let pki_dir = pki_slot.read().pki_dir.clone();
        write_pki_files_atomic(
            &pki_dir,
            reply.ca_cert_pem.as_bytes(),
            reply.cert_pem.as_bytes(),
            keypair.key_pem.as_bytes(),
        )?;
        let next = PkiMaterial {
            pki_dir,
            ca_pem: reply.ca_cert_pem.into_bytes(),
            cert_pem: reply.cert_pem.into_bytes(),
            key_pem: Zeroizing::new(keypair.key_pem.as_bytes().to_vec()),
            expires_at_secs: reply.expires_at_ms / 1_000,
        };
        controller.reload_tls(&next.ca_pem, &next.cert_pem, &next.key_pem)?;
        agent_pool.reload_tls(&next.ca_pem, &next.cert_pem, &next.key_pem)?;
        if let Some(callback) = on_tls_reload {
            callback(&next.cert_pem, &next.key_pem, &next.ca_pem)?;
        }
        let mut guard = pki_slot.write();
        *guard = next.clone();
        Ok(next)
    }

    fn sleep_interruptible(stop: &AtomicBool, total: Duration) {
        let step = Duration::from_millis(50);
        let mut remaining = total;
        // Acquire pairs with the Release store in `BootstrapWorkers::drop`.
        while !remaining.is_zero() && !stop.load(Ordering::Acquire) {
            let nap = remaining.min(step);
            // Dedicated OS-thread TLS bootstrap/rotation backoff loop.
            #[allow(clippy::disallowed_methods)]
            thread::sleep(nap);
            remaining = remaining.saturating_sub(nap);
        }
    }

    /// Resolve a literal `SocketAddr` (`ip:port` or `[ipv6]:port`) or fall back to
    /// the first address returned by `host:port` lookup.
    pub fn resolve_socket_addr(raw: &str) -> Option<SocketAddr> {
        raw.parse::<SocketAddr>()
            .ok()
            .or_else(|| raw.to_socket_addrs().ok().and_then(|mut it| it.next()))
    }

    /// Convert controller `AgentRecord`s into deterministic [`AgentEndpoint`] entries for [`AgentPool`].
    pub fn agents_to_endpoints(agents: &[AgentRecord]) -> Vec<AgentEndpoint> {
        agents_to_endpoints_with_groups(agents, std::iter::empty())
    }

    /// Convert controller `AgentRecord`s + authoritative `ReplicaGroupRecord`s into deterministic
    /// [`AgentEndpoint`] entries for [`AgentPool`], prioritizing the current group leader Primary
    /// and deprioritizing stale/fenced or sub-quorum fail-closed endpoints.
    pub fn agents_to_endpoints_with_groups<'a>(
        agents: impl IntoIterator<Item = &'a AgentRecord>,
        replica_groups: impl IntoIterator<Item = &'a ReplicaGroupRecord>,
    ) -> Vec<AgentEndpoint> {
        let agents = agents.into_iter();
        let mut group_by_replica = HashMap::new();
        for group in replica_groups {
            for &member in &group.members {
                // Preserve the first matching group in discovery order.
                group_by_replica.entry(member).or_insert(group);
            }
        }

        let mut endpoints = Vec::with_capacity(agents.size_hint().0);
        for rec in agents {
            let Some(address) = resolve_socket_addr(&rec.rpc_addr) else {
                continue;
            };
            let is_primary = match group_by_replica.get(&rec.replica_id) {
                Some(g) => !g.sub_quorum_fail_closed && g.leader_replica == rec.replica_id,
                // A replica is primary by its group row. Its own claim to a group
                // that has none is not confirmed.
                None => match rec.role {
                    ReplicaRole::Follower => false,
                    ReplicaRole::Primary => rec
                        .last_status
                        .as_ref()
                        .is_none_or(|status| status.group_id.is_none()),
                    ReplicaRole::Standalone => true,
                },
            };
            let ready = matches!(rec.node_state, NodeState::Active | NodeState::Cordoned);
            endpoints.push(AgentEndpoint {
                node_id: rec.node_id.clone(),
                replica_id: Some(rec.replica_id),
                address,
                is_primary,
                ready,
            });
        }
        endpoints.sort_by(|a, b| {
            (!a.is_primary)
                .cmp(&(!b.is_primary))
                .then_with(|| (!a.ready).cmp(&(!b.ready)))
                .then_with(|| a.node_id.cmp(&b.node_id))
        });
        endpoints
    }

    }
}
