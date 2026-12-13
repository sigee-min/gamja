#![forbid(unsafe_code)]
//! Stateless Gamja console library (`:8080` HTTP + `:9090` probes/metrics) compiled into two
//! feature-isolated binaries: `gamja-console-user` (`user`) and `gamja-console-admin` (`admin`).
//!
//! Zero local disk storage (`pool`/`volume`/`kv`/`filesystem`/`nfs`/`webdav`/`erasure` excluded).
//! Aggregates `ControllerClient::cluster_snapshot()` + `AgentClient::telemetry()`, serves user
//! S3/Files/Registry browsers & resumable uploads over `:7000` mTLS RPCs, and enforces 4-layer
//! guarded administrative operations.

// Shared (always compiled) modules; each names its consumer in each binary.
// auth_ops: `sync` reloads `Authority` in both; settings admin (`admin`) is admin-only.
mod auth_ops;
// autorag/branch/projection catalogs: user owner-scoped ACL routes; admin unscoped catalog routes.
mod autorag_ops;
mod branch_ops;
// config: both binaries' `ConsoleConfig` (+ shared autopilot URL validation).
pub mod config;
// console_http: `assets` static mounts in both; the User Portal handler is user-only inside.
pub mod console_http;
mod projection_ops;
// registry_view: usage aggregation in both; registry browsing impls are user-only inside.
mod registry_view;
// router: shared accept loop + requirement gate; `user_server` / `admin_server` surfaces.
mod router;
// server: shared bootstrap/runtime core; `ConsoleUserNode` / `ConsoleAdminNode`.
mod server;
// shared: owner-state port + catalogs, hooks client, auth gate, HTTP codecs (both).
pub(crate) mod shared;
// storage_usage: read-only usage aggregation for the user usage page and admin cluster view.
mod storage_usage;
// table_view: table observability + search for user tables and admin ops; platform tables admin-only.
mod table_view;
// user_storage: bucket/share adapters behind `storage_usage` (both); browse/upload ports user-only.
pub mod user_storage;

// User Portal modules (`gamja-console-user`).
#[cfg(any(all(test, feature = "user"), feature = "test-support"))]
mod function_fixture;
#[cfg(feature = "user")]
mod uploads;
#[cfg(feature = "user")]
mod user;
#[cfg(feature = "user")]
mod user_ops;
#[cfg(feature = "test-support")]
pub use function_fixture::start_function_console;
#[cfg(feature = "test-support")]
pub use user::branch_migration::BranchMigrationFixture;
#[cfg(feature = "user")]
mod user_table_codec;
#[cfg(feature = "user")]
mod user_tables_ops;
#[cfg(feature = "user")]
mod user_volumes_hooks;

// Admin Console modules (`gamja-console-admin`).
#[cfg(feature = "admin")]
mod admin;
#[cfg(feature = "admin")]
mod autopilot_proxy;
#[cfg(feature = "admin")]
mod ops_proxy;
#[cfg(feature = "admin")]
mod provider;
#[cfg(feature = "admin")]
mod table_admin;

pub use config::ConsoleConfig;
#[cfg(feature = "admin")]
pub use server::admin::ConsoleAdminNode;
#[cfg(feature = "user")]
pub use server::user::ConsoleUserNode;

/// Log the bound `:8080` / `:9090` addresses for a started console binary.
pub fn log_listening(
    binary: &'static str,
    http: std::net::SocketAddr,
    metrics: Option<std::net::SocketAddr>,
) {
    server::log_listening(binary, http, metrics);
}

/// Public Admin Console HTTP wire DTOs and standalone proxies exposed for contract parity tests.
#[cfg(feature = "admin")]
pub mod wire {
    pub use crate::admin::ops::{
        AdminOpExecuteRequest, AdminOpPreviewReply, AdminOpPreviewRequest, ConsoleAdminOp,
    };
    pub use crate::autopilot_proxy::{AutopilotProxy, AutopilotProxyReply};
    pub use crate::autorag_ops::AutoRagReplayReply;
    pub use crate::ops_proxy::ErasureSummaryReply;
    pub use crate::provider::views::{
        AgentCardView, ClusterView, ReplicaGroupView, ReplicaMemberView,
    };
    pub use crate::table_view::models::{
        TableClusterTelemetry, TableMetricsView, TableOverviewView, TablePartitionView,
        TableSecondaryIndexView, TableSparseIndexView,
    };
    pub use crate::table_view::query::{HybridSearchResp, MultiVecSearchResp};
}

impl gateway_kit::GatewayConfig for ConsoleConfig {
    fn read(path: &std::path::Path) -> model::Result<Self> {
        Self::read(path)
    }

    fn from_env() -> model::Result<Self> {
        Self::from_env()
    }

    fn validate(&self) -> model::Result<()> {
        self.validate()
    }
}

#[cfg(feature = "admin")]
pub(crate) use model::hex::decode_array as decode_hex;
pub(crate) use model::hex::encode as encode_hex;

#[cfg(test)]
pub(crate) mod test_mtls {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::OnceLock;
    use transport::{AgentPoolConfig, MultiplexServices, ServerConfig, ServerHandle};

    pub(crate) struct TestMtls {
        pub ca: Vec<u8>,
        pub srv_cert: Vec<u8>,
        pub srv_key: Vec<u8>,
        pub cli_cert: Vec<u8>,
        pub cli_key: Vec<u8>,
    }

    impl TestMtls {
        pub(crate) fn pool_cfg(&self) -> AgentPoolConfig {
            AgentPoolConfig::mtls(&self.ca, &self.cli_cert, &self.cli_key).unwrap()
        }

        pub(crate) fn serve(&self, svcs: MultiplexServices) -> model::Result<ServerHandle> {
            transport::start_multiplex_tls(
                ServerConfig::mtls(std::net::SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                svcs,
                &self.srv_cert,
                &self.srv_key,
                &self.ca,
            )
        }
    }

    pub(crate) fn get() -> &'static TestMtls {
        static PKI: OnceLock<TestMtls> = OnceLock::new();
        PKI.get_or_init(|| {
            let now = pki::now_secs();
            let (mat, ca) = pki::CaAuthority::generate("console-unit-test", now).unwrap();
            let dns = ["localhost".to_owned()];
            let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
            let issue = |serial: u64, role: pki::PeerRole, node_id: &str| {
                let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec()).unwrap();
                let signed = ca
                    .sign_leaf(&pki::LeafCertSpec {
                        serial,
                        role,
                        node_id,
                        dns_names: &dns,
                        ip_addrs: &ips,
                        pubkey_sec1: &kp.pubkey_sec1,
                        now_unix_secs: now,
                        ttl_secs: 3600,
                    })
                    .unwrap();
                (signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
            };
            let (srv_cert, srv_key) = issue(10, pki::PeerRole::Agent, "agent-1");
            let (cli_cert, cli_key) = issue(11, pki::PeerRole::Console, "console-1");
            TestMtls {
                ca: mat.cert_pem.into_bytes(),
                srv_cert,
                srv_key,
                cli_cert,
                cli_key,
            }
        })
    }
}
