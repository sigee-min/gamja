#![forbid(unsafe_code)]
//! Unified stateless protocol gateway application (`gamja-gateway`).
//!
//! Composes `gateway-kit` with the compiled protocol role(s) (`s3`, `sqs`, `function`, `rdb`,
//! `kvstore`, `table`, `nfs`, `registry`, `webdav`). Production container images compile with
//! `--no-default-features --features <role>` so each deployment links only its own protocol
//! crate and rejects any other role at startup.

#[cfg(any(
    feature = "function",
    feature = "kvstore",
    feature = "rdb",
    feature = "registry",
    feature = "s3",
    feature = "sqs",
    feature = "table",
    feature = "webdav"
))]
macro_rules! impl_async_gateway {
    ($node:ty, $config:ty, $service:literal, $label:literal, $addr:ident, |$cfg:ident| $runtime:expr $(, |$this:ident| $exit:expr)? $(,)?) => {
        impl gateway_kit::AsyncGateway for $node {
            type Config = $config;
            const SERVICE_NAME: &'static str = $service;
            const ENDPOINT_LABEL: &'static str = $label;

            fn runtime($cfg: &$config) -> gateway_kit::GatewayRuntime {
                $runtime
            }

            fn start(
                config: $config,
            ) -> impl std::future::Future<Output = model::Result<Self>> + Send {
                Self::start(config)
            }

            fn endpoint_addr(&self) -> std::net::SocketAddr {
                self.$addr()
            }

            fn metrics_addr(&self) -> Option<std::net::SocketAddr> {
                self.metrics_addr()
            }

            $(
                fn exit_future(
                    &mut self,
                ) -> std::pin::Pin<Box<dyn std::future::Future<Output = model::Result<()>> + Send>> {
                    let $this = self;
                    $exit
                }
            )?

            fn shutdown(self) -> impl std::future::Future<Output = model::Result<()>> + Send {
                self.shutdown()
            }
        }
    };
}
#[cfg(any(
    feature = "function",
    feature = "kvstore",
    feature = "rdb",
    feature = "registry",
    feature = "s3",
    feature = "sqs",
    feature = "table",
    feature = "webdav"
))]
pub(crate) use impl_async_gateway;

/// Bounded TCP accept/drain loop shared by protocol listeners (`pgwire`, `resp`).
///
/// Owns semaphore concurrency limiting, bounded `JoinSet` reaping, stop-signal priority,
/// resilient accept, `TCP_NODELAY`, and bounded shutdown drain. Returns `true` if all
/// active connections drained within `drain_timeout`, or `false` if the deadline expired.
#[cfg(any(feature = "rdb", feature = "kvstore"))]
pub(crate) async fn serve_tcp_listener<S, F, Fut>(
    listener: tokio::net::TcpListener,
    server: std::sync::Arc<S>,
    max_connections: usize,
    drain_timeout: std::time::Duration,
    mut stopping: tokio::sync::watch::Receiver<bool>,
    handle: F,
) -> bool
where
    S: Send + Sync + 'static,
    F: Fn(tokio::net::TcpStream, std::sync::Arc<S>, tokio::sync::watch::Receiver<bool>) -> Fut
        + Copy
        + Send
        + Sync
        + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let max_conns = max_connections.max(1);
    let conn_limit = std::sync::Arc::new(tokio::sync::Semaphore::new(max_conns));
    let mut conns = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            biased;
            res = stopping.changed() => {
                if res.is_err() || *stopping.borrow() {
                    break;
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            (stream, _) = streaming::net::accept_resilient(&listener), if conns.len() < max_conns => {
                if *stopping.borrow() {
                    drop(stream);
                    break;
                }
                let Ok(permit) = std::sync::Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let srv = std::sync::Arc::clone(&server);
                let conn_stop = stopping.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let _ = stream.set_nodelay(true);
                    handle(stream, srv, conn_stop).await;
                });
            }
        }
    }

    let drained = tokio::time::timeout(drain_timeout, async {
        while conns.join_next().await.is_some() {}
    })
    .await
    .is_ok();
    drop(conns);
    drained
}

#[cfg(feature = "function")]
pub mod function;
#[cfg(feature = "kvstore")]
pub mod kvstore;
#[cfg(feature = "nfs")]
pub mod nfs;
pub mod protocol;
#[cfg(feature = "rdb")]
pub mod rdb;
#[cfg(feature = "registry")]
pub mod registry;
#[cfg(feature = "s3")]
pub mod s3;
#[cfg(feature = "sqs")]
pub mod sqs;
#[cfg(feature = "table")]
pub mod table;
#[cfg(feature = "webdav")]
pub mod webdav;

pub use protocol::{GATEWAY_ROLE_ENV, Protocol, resolve_role_and_args, run, run_with_env};
