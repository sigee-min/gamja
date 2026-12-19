mod accept;
mod tls;

pub use accept::PreboundListener;

use super::{MultiplexServices, ServerConfig, ServerState, auth};
use crate::metrics::RpcMetrics;
use arc_swap::ArcSwap;
use contracts::replication::QuorumReplica;
use model::{Error, Result};
use std::{sync::Arc, thread, time::Duration};
use tokio::sync::{Semaphore, oneshot};

pub struct ServerHandle {
    address: std::net::SocketAddr,
    tls: Option<Arc<ArcSwap<tokio_rustls::TlsAcceptor>>>,
    allow_unauthenticated_client: bool,
    rpc_metrics: Arc<RpcMetrics>,
    runtime_handle: tokio::runtime::Handle,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}

impl ServerHandle {
    pub fn address(&self) -> std::net::SocketAddr {
        self.address
    }

    pub fn rpc_metrics(&self) -> Arc<RpcMetrics> {
        self.rpc_metrics.clone()
    }

    /// Borrow a Tokio runtime handle for the server's multi-threaded I/O reactor.
    pub fn runtime_handle(&self) -> &tokio::runtime::Handle {
        &self.runtime_handle
    }

    /// Atomically replace the live server TLS certificate, private key, and client CA bundle
    /// without restarting the listener or interrupting in-flight streams.
    pub fn reload_tls(
        &self,
        certificate_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: &[u8],
    ) -> Result<()> {
        let Some(slot) = &self.tls else {
            return Err(Error::InvalidArgument(
                "cannot reload TLS on a plaintext listener".into(),
            ));
        };
        tls::reload_tls(
            slot,
            self.allow_unauthenticated_client,
            certificate_pem,
            key_pem,
            client_ca_pem,
        )
    }

    pub fn is_finished(&self) -> bool {
        self.thread
            .as_ref()
            .is_none_or(|thread| thread.is_finished())
    }

    pub fn shutdown(mut self) -> Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| Error::backend_message("RPC server thread failed"))??;
        }
        Ok(())
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn require_loopback(config: &ServerConfig, msg: &'static str) -> Result<()> {
    if !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(msg.into()));
    }
    Ok(())
}

/// Start a loopback-only plaintext multiplexed RPC server (for local dev / `GAMJA_AGENT` loopback).
pub fn start_multiplex(config: ServerConfig, services: MultiplexServices) -> Result<ServerHandle> {
    require_loopback(&config, "non-loopback multiplexed RPC requires TLS")?;
    start_multiplex_internal_opts(config, services, None, false)
}

/// Start a single-port `:7000` mTLS multiplexed RPC server with live TLS reload support.
pub fn start_multiplex_tls(
    config: ServerConfig,
    services: MultiplexServices,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = pki::tls::server(certificate_pem, key_pem, client_ca_pem)?;
    start_multiplex_internal_opts(config, services, Some(tls), false)
}

/// Start a `:7443` `gamja-controller` mTLS listener supporting optional client certs strictly for
/// `POST /v1/ctrl/enroll` and `POST /v1/ctrl/enroll-k8s` while enforcing verified SPIFFE mTLS on
/// every other route.
pub fn start_controller_tls(
    config: ServerConfig,
    services: MultiplexServices,
    certificate_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<ServerHandle> {
    let tls = pki::tls::server_with_client_auth(certificate_pem, key_pem, client_ca_pem, true)?;
    start_multiplex_internal_opts(config, services, Some(tls), true)
}

crate::cfg_items! {
    feature = "object" => {
        use super::ObjectServices;
        use crate::wire;
        use contracts::ObjectService;
        pub fn start_objects(
            config: ServerConfig,
            service: Arc<dyn ObjectService>,
            epoch: u64,
        ) -> Result<ServerHandle> {
            require_loopback(&config, "non-loopback owner RPC requires TLS")?;
            let epoch = wire::object_owner_epoch(epoch)?;
            start_multiplex_internal_opts(
                config,
                MultiplexServices::default().with_objects(ObjectServices::single(service, epoch)),
                None,
                false,
            )
        }
        pub fn start_objects_tls(
            config: ServerConfig,
            service: Arc<dyn ObjectService>,
            epoch: u64,
            certificate_pem: &[u8],
            key_pem: &[u8],
            client_ca_pem: &[u8],
        ) -> Result<ServerHandle> {
            let epoch = wire::object_owner_epoch(epoch)?;
            start_multiplex_tls(
                config,
                MultiplexServices::default().with_objects(ObjectServices::single(service, epoch)),
                certificate_pem,
                key_pem,
                client_ca_pem,
            )
        }
    }
    feature = "block" => {
        use super::{BlockServices, block};
        use contracts::block::{BlockOwner, ReadySectorPairing};
        use tokio::sync::Notify;
        pub fn start_block(
            config: ServerConfig,
            service: Arc<dyn BlockOwner>,
            writer: [u8; 16],
        ) -> Result<ServerHandle> {
            if !config.bind.ip().is_loopback() || writer == [0; 16] {
                return Err(Error::InvalidArgument(
                    "plain block RPC needs a loopback and a configured writer".into(),
                ));
            }
            start_multiplex_internal_opts(
                config,
                MultiplexServices::default().with_block(BlockServices {
                    owner: service,
                    local_writer: Some(writer),
                }),
                None,
                false,
            )
        }
        pub fn start_block_tls(
            config: ServerConfig,
            service: Arc<dyn BlockOwner>,
            certificate_pem: &[u8],
            key_pem: &[u8],
            client_ca_pem: &[u8],
        ) -> Result<ServerHandle> {
            start_multiplex_tls(
                config,
                MultiplexServices::default().with_block(BlockServices {
                    owner: service,
                    local_writer: None,
                }),
                certificate_pem,
                key_pem,
                client_ca_pem,
            )
        }
    }
}

pub(crate) fn start_replication_server(
    config: ServerConfig,
    quorum: Option<Arc<dyn QuorumReplica>>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> Result<ServerHandle> {
    let quorum = quorum.ok_or_else(|| {
        Error::InvalidArgument("replication server requires a quorum service".into())
    })?;
    if tls.is_none() {
        require_loopback(&config, "non-loopback replication RPC requires TLS")?;
    }
    start_multiplex_internal_opts(
        config,
        MultiplexServices::default().with_quorum(quorum),
        tls,
        false,
    )
}

fn start_multiplex_internal_opts(
    mut config: ServerConfig,
    services: MultiplexServices,
    tls: Option<tokio_rustls::TlsAcceptor>,
    allow_unauthenticated_client: bool,
) -> Result<ServerHandle> {
    if services.is_empty() {
        return Err(Error::InvalidArgument(
            "RPC server requires at least one registered service".into(),
        ));
    }
    config.validate(&services, tls.is_some())?;
    let is_http_controller = services.control.controller_api.is_some();
    let authorization = if config.requires_bearer() {
        Some(auth::Authorization::new(&config.token)?)
    } else {
        None
    };
    let listener = match config.prebound_listener.take() {
        Some(listener) => listener,
        None => PreboundListener::bind(config.bind)?,
    };
    let address = listener.addr();
    let io_workers = resolve_server_io_workers(&config);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(io_workers)
        .max_blocking_threads(config.max_workers)
        .thread_keep_alive(Duration::from_secs(5))
        .thread_name("gamja-rpc")
        .enable_all()
        .build()?;
    let shutdown_timeout = config.request_timeout;
    #[cfg(feature = "block")]
    let (checkpoint_interval, block_checkpoint, attachment_recovery, block_ready) = {
        let block = services.data.block.as_ref();
        let pairing = block.map_or(ReadySectorPairing::Disabled, |b| {
            b.owner.ready_sector_pairing()
        });
        let admin = services
            .control
            .block_admin
            .as_ref()
            .or(config.block_admin.as_ref());
        (
            block.and_then(|b| b.owner.background_checkpoint_interval()),
            block
                .is_some_and(|b| b.owner.has_background_checkpoint())
                .then(|| Arc::new(Notify::new())),
            admin
                .is_some_and(|a| a.owner.supports_attachment_capacity_recovery())
                .then(|| Arc::new(Notify::new())),
            (pairing != ReadySectorPairing::Disabled).then(|| Arc::new(block::ReadyLane::default())),
        )
    };
    #[cfg(not(feature = "block"))]
    let checkpoint_interval = None;
    let has_catalog = services.data.catalog.is_some();
    let keep_alive = services.wants_keep_alive();
    let rpc_metrics = RpcMetrics::new();
    let shared_tls = tls.map(|t| Arc::new(ArcSwap::from_pointee(t)));
    let handle_tls = shared_tls.clone();
    let handle_metrics = rpc_metrics.clone();
    let workers = Arc::new(Semaphore::new(config.max_workers));
    let state = Arc::new(ServerState {
        config,
        authorization,
        workers,
        services,
        catalog_leases: Arc::new(super::catalog::LeaseTable::default()),
        rpc_metrics,
        keep_alive,
        #[cfg(feature = "block")]
        block_checkpoint,
        #[cfg(feature = "block")]
        attachment_recovery,
        #[cfg(feature = "block")]
        block_ready,
    });
    let runtime_handle = runtime.handle().clone();
    let (stop, stopped) = oneshot::channel();
    let listener = {
        let _entered = runtime.enter();
        tokio::net::TcpListener::from_std(listener.into_listener())?
    };
    let thread = accept::spawn_server_thread(
        runtime,
        accept::ServerLoopParams {
            listener,
            shared_tls,
            state,
            stopped,
            shutdown_timeout,
            checkpoint_interval,
            has_catalog,
            is_http_controller,
            allow_unauthenticated_client,
        },
    )?;
    Ok(ServerHandle {
        address,
        tls: handle_tls,
        allow_unauthenticated_client,
        rpc_metrics: handle_metrics,
        runtime_handle,
        stop: Some(stop),
        thread: Some(thread),
    })
}

pub(super) fn default_server_io_workers() -> usize {
    if let Some(raw) = std::env::var(model::env::IO_WORKER_THREADS)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|s| !s.is_empty())
        && let Ok(parsed) = raw.parse::<usize>()
        && parsed >= 1
    {
        return parsed.clamp(1, 16);
    }
    std::thread::available_parallelism()
        .map_or(2, |n| n.get())
        .clamp(2, 16)
}

pub(super) fn resolve_server_io_workers(config: &ServerConfig) -> usize {
    config
        .io_worker_threads
        .unwrap_or_else(default_server_io_workers)
        .max(1)
}
