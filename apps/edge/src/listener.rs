//! Serving TCP listener owned directly by the Pingora proxy service.
//!
//! Binding the actual serving `TcpListener` once during startup and moving it into
//! [`BoundProxyService`] eliminates any pre-bind/re-bind TOCTOU race and ties
//! `/readyz` publication directly to this daemon's own serving socket lifecycle.

use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use model::{Error, Result};
use pingora_core::apps::ServerApp;
use pingora_core::listeners::tls::Acceptor as TlsAcceptor;
use pingora_core::protocols::Stream as PingoraStream;
use pingora_core::protocols::l4::listener::Listener as PingoraListener;
use pingora_core::protocols::l4::stream::Stream as L4Stream;
#[cfg(unix)]
use pingora_core::server::ListenFds;
use pingora_core::server::ShutdownWatch;
use pingora_core::services::Service;
use pingora_core::services::listening::Service as ListeningService;

use crate::probes::EdgeMetrics;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// Bind the actual serving TCP listener once during startup so bind errors fail
/// startup cleanly and the exact socket is handed off without a drop/re-bind gap.
pub(crate) fn bind_serving_listener(bind: SocketAddr) -> Result<StdTcpListener> {
    let listener = StdTcpListener::bind(bind)
        .map_err(|e| Error::backend_message(format!("failed to bind edge listener {bind}: {e}")))?;
    listener.set_nonblocking(true).map_err(|e| {
        Error::backend_message(format!("failed to configure edge listener {bind}: {e}"))
    })?;
    Ok(listener)
}

/// Pingora [`Service`] that serves an already-bound TCP listener and publishes
/// readiness on [`EdgeMetrics`] only after this listener enters its accept loop.
pub(crate) struct BoundProxyService<A> {
    name: String,
    bind_addr: SocketAddr,
    listener: Option<StdTcpListener>,
    tls: Option<Arc<TlsAcceptor>>,
    app_logic: Option<A>,
    metrics: Arc<EdgeMetrics>,
}

impl<A> BoundProxyService<A> {
    pub(crate) fn new(
        name: impl Into<String>,
        bind_addr: SocketAddr,
        listener: StdTcpListener,
        tls: Option<Arc<TlsAcceptor>>,
        app_logic: A,
        metrics: Arc<EdgeMetrics>,
    ) -> Self {
        Self {
            name: name.into(),
            bind_addr,
            listener: Some(listener),
            tls,
            app_logic: Some(app_logic),
            metrics,
        }
    }
}

async fn serve_connection<A: ServerApp + Send + Sync + 'static>(
    mut l4: L4Stream,
    tls: Option<Arc<TlsAcceptor>>,
    app_logic: Arc<A>,
    shutdown: ShutdownWatch,
) {
    let _ = l4.set_nodelay();
    let stream: PingoraStream = match tls {
        Some(acceptor) => {
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.tls_handshake(l4)).await {
                Ok(Ok(tls_stream)) => Box::new(tls_stream),
                Ok(Err(e)) => {
                    model::log::debug(
                        "gamja-edge",
                        "downstream TLS handshake failed",
                        &[model::log::Field::display("error", &e)],
                    );
                    return;
                }
                Err(_) => {
                    model::log::debug("gamja-edge", "downstream TLS handshake timed out", &[]);
                    return;
                }
            }
        }
        None => Box::new(l4),
    };
    ListeningService::handle_event(stream, app_logic, shutdown).await;
}

async fn run_accept_loop<A: ServerApp + Send + Sync + 'static>(
    listener: Arc<PingoraListener>,
    tls: Option<Arc<TlsAcceptor>>,
    app_logic: Arc<A>,
    mut shutdown: ShutdownWatch,
) {
    loop {
        if *shutdown.borrow() {
            break;
        }
        let accepted = tokio::select! {
            res = listener.accept() => res,
            sig = shutdown.changed() => {
                match sig {
                    Ok(()) if !*shutdown.borrow() => continue,
                    _ => break,
                }
            }
        };
        match accepted {
            Ok(l4) => {
                let app = Arc::clone(&app_logic);
                let tls = tls.clone();
                let conn_shutdown = shutdown.clone();
                tokio::runtime::Handle::current().spawn(async move {
                    serve_connection(l4, tls, app, conn_shutdown).await;
                });
            }
            Err(e) => {
                model::log::warn(
                    "gamja-edge",
                    "proxy listener accept failed",
                    &[model::log::Field::display("error", &e)],
                );
                if e.raw_os_error() == Some(24) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
}

#[async_trait]
impl<A: ServerApp + Send + Sync + 'static> Service for BoundProxyService<A> {
    async fn start_service(
        &mut self,
        #[cfg(unix)] _fds: Option<ListenFds>,
        shutdown: ShutdownWatch,
        listeners_per_fd: usize,
    ) {
        let Some(std_listener) = self.listener.take() else {
            return;
        };
        let Some(app_logic) = self.app_logic.take() else {
            return;
        };
        let tokio_listener = match tokio::net::TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                model::log::error(
                    "gamja-edge",
                    "failed to register bound proxy listener on runtime",
                    &[
                        model::log::Field::display("bind", &self.bind_addr),
                        model::log::Field::display("error", &e),
                    ],
                );
                self.metrics.set_ready(false);
                return;
            }
        };
        let listener = Arc::new(PingoraListener::from(tokio_listener));
        let app_logic = Arc::new(app_logic);

        let worker_count = listeners_per_fd.max(1);
        let mut handlers = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let listener = Arc::clone(&listener);
            let tls = self.tls.clone();
            let app_logic = Arc::clone(&app_logic);
            let shutdown = shutdown.clone();
            handlers.push(tokio::runtime::Handle::current().spawn(async move {
                run_accept_loop(listener, tls, app_logic, shutdown).await;
            }));
        }

        if !*shutdown.borrow() {
            self.metrics.set_ready(true);
        }

        for h in handlers {
            let _ = h.await;
        }
        self.metrics.set_ready(false);
        app_logic.cleanup().await;
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn listen_addresses(&self) -> Option<Vec<String>> {
        Some(vec![self.bind_addr.to_string()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pingora_core::protocols::Stream;
    use tokio::sync::watch;

    struct NoopApp;

    #[async_trait]
    impl ServerApp for NoopApp {
        async fn process_new(
            self: &Arc<Self>,
            _io: Stream,
            _shutdown: &ShutdownWatch,
        ) -> Option<Stream> {
            None
        }
    }

    #[tokio::test]
    async fn readiness_tracks_bound_service_lifecycle_and_respects_pre_shutdown() {
        let listener = bind_serving_listener("127.0.0.1:0".parse().expect("addr")).expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let metrics = EdgeMetrics::new(false, None);
        let (tx, rx) = watch::channel(true);

        let mut svc = BoundProxyService::new(
            "test-edge",
            addr,
            listener,
            None,
            NoopApp,
            Arc::clone(&metrics),
        );
        svc.start_service(
            #[cfg(unix)]
            None,
            rx,
            1,
        )
        .await;
        assert!(
            !metrics.is_ready(),
            "must never publish ready when shutdown is already signaled"
        );
        drop(tx);
    }
}
