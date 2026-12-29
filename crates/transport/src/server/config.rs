use super::{MultiplexServices, PreboundListener, auth, catalog, rbac::AuthMode};
use crate::{metrics::RpcMetrics, wire};
use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use model::{Error, Result};
use pki::{LeafCertIdentity, PeerPrincipal};
use std::{
    convert::Infallible,
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::sync::Semaphore;

pub struct ServerConfig {
    pub bind: SocketAddr,
    pub ready: Option<Arc<dyn Fn() -> Result<()> + Send + Sync>>,
    pub token: String,
    pub auth_mode: AuthMode,
    pub(crate) loopback_bearer: bool,
    /// Only honored in direct `GAMJA_AGENT` mode when `Console` is explicitly allowed admin ops.
    pub allow_console_admin: bool,
    pub max_connections: usize,
    pub max_workers: usize,
    /// Optional Tokio multi-thread I/O worker count for accept, TLS, and mux loops.
    /// Defaults to `available_parallelism().clamp(2, 16)` (honoring `GAMJA_IO_WORKER_THREADS`, clamped to `1..=16`) when `None`.
    pub io_worker_threads: Option<usize>,
    pub max_stream_bytes: u64,
    pub request_timeout: Duration,
    pub node_credits: Option<Arc<contracts::admission::Credits>>,
    pub memory_reserve: Option<Arc<MemoryReserve>>,
    /// Durable ownership proof exposed by the Objects listener's authenticated probe.
    pub object_activation_digest: Option<[u8; 32]>,
    #[cfg(feature = "block")]
    pub block_admin: Option<BlockAdminPeer>,
    /// Optional pre-bound TCP listener to avoid bind-drop-rebind TOCTOU races when
    /// callers must know the ephemeral bound address before starting the server.
    pub prebound_listener: Option<PreboundListener>,
}

crate::cfg_items! {
    feature = "block" => {
        use super::block;
        use contracts::block::BlockAdmin;
        use tokio::sync::Notify;
        #[derive(Clone)]
        pub struct BlockAdminPeer {
            pub identity: [u8; 16],
            pub owner: Arc<dyn BlockAdmin>,
            /// The server memory callback charges inbound bodies to this admin owner's Store.
            pub input_reserved: bool,
        }
        impl BlockAdminPeer {
            /// Role-authorized BlockAdmin mount for mTLS SPIFFE RBAC (`CsiController | Controller | CliAdmin`).
            pub fn role_authorized(owner: Arc<dyn BlockAdmin>, input_reserved: bool) -> Self {
                Self {
                    identity: [0; 16],
                    owner,
                    input_reserved,
                }
            }
        }
        impl ServerState {
            pub(crate) fn block_admin(&self) -> Option<&BlockAdminPeer> {
                self.services
                    .control
                    .block_admin
                    .as_ref()
                    .or(self.config.block_admin.as_ref())
            }
        }
    }
}

pub type MemoryReserve = dyn Fn(usize) -> Result<Box<dyn Send + Sync>> + Send + Sync;

impl ServerConfig {
    fn base(
        bind: SocketAddr,
        token: String,
        loopback_bearer: bool,
        max_connections: usize,
        max_workers: usize,
    ) -> Self {
        Self {
            bind,
            ready: None,
            token,
            auth_mode: AuthMode::MtlsPrincipal,
            loopback_bearer,
            allow_console_admin: false,
            max_connections,
            max_workers,
            io_worker_threads: None,
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            request_timeout: Duration::from_secs(30),
            node_credits: None,
            memory_reserve: None,
            object_activation_digest: None,
            #[cfg(feature = "block")]
            block_admin: None,
            prebound_listener: None,
        }
    }

    /// Loopback-only plaintext bearer configuration for local dev/test listeners.
    pub fn loopback(port: u16, token: impl Into<String>) -> Self {
        Self::base(
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            token.into(),
            true,
            16,
            4,
        )
    }

    /// Cluster default configuration: SPIFFE mTLS principal + role/scope RBAC, no bearer token.
    pub fn mtls(bind: SocketAddr) -> Self {
        Self::base(bind, String::new(), false, 64, 8)
    }

    pub(crate) fn requires_bearer(&self) -> bool {
        self.loopback_bearer || self.auth_mode.requires_bearer()
    }

    pub(crate) fn enforces_role_rbac(&self) -> bool {
        !self.loopback_bearer && self.auth_mode.enforces_role_rbac()
    }

    pub(super) fn validate(&self, services: &MultiplexServices, has_tls: bool) -> Result<()> {
        if has_tls {
            if self.loopback_bearer {
                return Err(Error::InvalidArgument(
                    "TLS listener requires ServerConfig::mtls (loopback bearer mode cannot be used with TLS)".into(),
                ));
            }
            if self.auth_mode.requires_bearer() {
                auth::validate_token(&self.token)?;
            }
        } else {
            if !self.loopback_bearer {
                return Err(Error::InvalidArgument(
                    "mTLS authentication mode requires TLS credentials".into(),
                ));
            }
            if !self.bind.ip().is_loopback() {
                return Err(Error::InvalidArgument(
                    "plaintext bearer listener requires a loopback bind address".into(),
                ));
            }
            auth::validate_token(&self.token)?;
        }
        #[cfg(feature = "block")]
        let block_admin = services
            .control
            .block_admin
            .as_ref()
            .or(self.block_admin.as_ref());
        #[cfg(feature = "block")]
        if let Some(admin) = block_admin {
            if self.memory_reserve.is_none() && admin.input_reserved {
                return Err(Error::InvalidArgument(
                    "Block import input reservation is missing".into(),
                ));
            }
            if !has_tls {
                return Err(Error::InvalidArgument(
                    "Block administration requires an explicitly authorized mTLS peer".into(),
                ));
            }
            if admin.identity == [0; 16] && !self.enforces_role_rbac() {
                return Err(Error::InvalidArgument(
                    "Block administration requires an explicitly authorized mTLS peer".into(),
                ));
            }
            if services.data.block.is_none() && self.block_admin.is_some() {
                return Err(Error::InvalidArgument(
                    "Block administration requires a Block owner service".into(),
                ));
            }
        }
        if self.max_connections == 0
            || self.max_connections > 1024
            || self.max_workers == 0
            || self.max_workers > 64
            || self.io_worker_threads.is_some_and(|n| n == 0 || n > 64)
            || self.request_timeout.is_zero()
            || self.max_stream_bytes == 0
            || self.max_stream_bytes > u64::MAX - wire::MAX_MESSAGE as u64
        {
            return Err(Error::InvalidArgument(
                "invalid RPC connection, worker, timeout or stream limit".into(),
            ));
        }
        services.extensions.validate_all()?;
        Ok(())
    }
}

/// HTTP/1.1 JSON-or-binary-over-mTLS request passed to a mounted `gamja-controller` API handler.
#[derive(Clone, Debug)]
pub struct ControllerHttpRequest {
    pub path: String,
    pub content_type: String,
    pub body: Vec<u8>,
    pub peer: Option<LeafCertIdentity>,
    pub remote_addr: Option<SocketAddr>,
}

impl ControllerHttpRequest {
    /// Authenticated SPIFFE peer principal, when the request arrived over mTLS.
    pub fn peer_principal(&self) -> Option<&PeerPrincipal> {
        self.peer.as_ref().map(|peer| &peer.principal)
    }
}

/// HTTP/1.1 JSON-or-binary-over-mTLS response returned by a mounted `gamja-controller` API handler.
#[derive(Clone, Debug)]
pub struct ControllerHttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    pub leader_hint: Option<String>,
    pub close_connection: bool,
}

impl ControllerHttpResponse {
    pub fn json(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: "application/json",
            body,
            leader_hint: None,
            close_connection: false,
        }
    }

    pub fn binary(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type: contracts::controller::CTRL_BINARY_CONTENT_TYPE,
            body,
            leader_hint: None,
            close_connection: false,
        }
    }

    pub fn with_leader_hint(mut self, leader: Option<String>) -> Self {
        self.leader_hint = leader;
        self
    }

    pub fn with_close_connection(mut self) -> Self {
        self.close_connection = true;
        self
    }
}

/// Async handler mounted on `gamja-controller:7443` for `/v1/ctrl/*` and `/v1/{owners,placements,authorize}`.
pub type ControllerHandler = dyn Fn(ControllerHttpRequest) -> Pin<Box<dyn Future<Output = ControllerHttpResponse> + Send>>
    + Send
    + Sync;

pub(crate) struct ServerState {
    pub(crate) config: ServerConfig,
    pub(super) authorization: Option<auth::Authorization>,
    pub(crate) workers: Arc<Semaphore>,
    pub(crate) services: MultiplexServices,
    pub(super) catalog_leases: Arc<catalog::LeaseTable>,
    pub(super) rpc_metrics: Arc<RpcMetrics>,
    pub(super) keep_alive: bool,
    #[cfg(feature = "block")]
    pub(super) block_checkpoint: Option<Arc<Notify>>,
    #[cfg(feature = "block")]
    pub(super) attachment_recovery: Option<Arc<Notify>>,
    #[cfg(feature = "block")]
    pub(super) block_ready: Option<Arc<block::ReadyLane>>,
}

pub(crate) type ResponseBody = UnsyncBoxBody<Bytes, Infallible>;

#[derive(Clone)]
pub(crate) struct PeerConnection {
    pub(crate) identity: LeafCertIdentity,
}

impl PeerConnection {
    pub(crate) fn principal(&self) -> &PeerPrincipal {
        &self.identity.principal
    }

    pub(crate) fn fingerprint(&self) -> [u8; 16] {
        self.identity.principal.fingerprint
    }
}
