use super::*;
use contracts::stream_admission::Admission;
use gateway_kit::http::{ClusterTlsSlot, HttpServerConfig, PeerRole, serve_api_http};
impl Gateway {
    /// Serve OCI v2 + ECR as HTTP/2 (`h2`, [`Http2Tuning::streaming`]) + HTTP/1.1 over the
    /// hot-reloadable cluster mTLS slot (`PeerRole::Edge` allowlist) until `shutdown`
    /// resolves. Admission, deadlines and permits are scoped per HTTP request/stream, so one
    /// pooled HTTP/2 connection multiplexes concurrent requests safely. Without cluster PKI
    /// (`tls = None`) only loopback binds are served.
    ///
    /// [`Http2Tuning::streaming`]: gateway_kit::http::Http2Tuning::streaming
    pub async fn serve(
        &self,
        listener: TcpListener,
        tls: Option<ClusterTlsSlot>,
        shutdown: impl std::future::Future<Output = ()> + Send,
    ) -> DomainResult<()> {
        let timeout = self.state.config.request_timeout;
        let server_cfg =
            HttpServerConfig::streaming(self.state.config.max_connections, timeout, timeout)
                .with_allowed_roles([PeerRole::Edge]);
        let (stop, stopping) = tokio::sync::watch::channel(false);
        let gateway = self.clone();
        let mut server = tokio::spawn(serve_api_http(
            listener,
            tls,
            server_cfg,
            stopping,
            move |request, peer| {
                let gateway = gateway.clone();
                async move {
                    let deadline = tokio::time::Instant::now() + timeout;
                    let peer = crate::ClientPeer::from_request(&request, peer.map(|p| p.ip()));
                    gateway.handle(request, peer, deadline).await
                }
            },
        ));
        tokio::pin!(shutdown);
        let mut cleanup = tokio::time::interval(Duration::from_secs(60));
        let mut maintenance: Option<tokio::task::JoinHandle<()>> = None;
        let served = loop {
            tokio::select! {
                _ = &mut shutdown => break None,
                res = &mut server => break Some(res),
                _ = cleanup.tick() => self.tick_maintenance(&mut maintenance).await,
            }
        };
        let _ = stop.send(true);
        let served = match served {
            Some(res) => res,
            None => server.await,
        };
        if let Some(mut task) = maintenance
            && tokio::time::timeout(timeout, &mut task).await.is_err()
        {
            task.abort();
        }
        // A started blocking job retains its worker permit; quiesce waits the actual work.
        served.map_err(|_| model::Error::ResourceExhausted("registry listener failed".into()))?
    }
    async fn tick_maintenance(&self, maintenance: &mut Option<tokio::task::JoinHandle<()>>) {
        if maintenance.as_ref().is_some_and(|task| task.is_finished())
            && let Some(task) = maintenance.take()
        {
            let _ = task.await;
        }
        // Never queue background work behind foreground workers or stall accept.
        if maintenance.is_none()
            && self.state.workers.available_permits() == self.state.config.storage_workers
            && let Ok(permit) = self.state.workers.clone().try_acquire_owned()
        {
            let state = self.state.clone();
            *maintenance = Some(tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _ = crate::manifest::cleanup(&state, 16);
                let _ = crate::upload::cleanup(&state, 16);
                let _ = crate::storage::recover_deletes(&state, 16);
            }));
        }
    }
    /// Call after listener shutdown; started blocking work retains its worker lease on cancellation.
    pub async fn quiesce(&self, timeout: Duration) -> DomainResult<()> {
        self.state.mark_closed();
        tokio::time::timeout(timeout, async {
            if let Some(slots) = &self.state.embedded_requests {
                let _ = slots
                    .clone()
                    .acquire_many_owned(self.state.config.max_active_requests as u32)
                    .await;
            }
            let _workers = self
                .state
                .workers
                .clone()
                .acquire_many_owned(self.state.config.storage_workers as u32)
                .await;
        })
        .await
        .map_err(|_| model::Error::ResourceExhausted("registry workers did not drain".into()))?;
        Ok(())
    }
    async fn handle(
        &self,
        request: Request<Incoming>,
        peer: crate::ClientPeer,
        deadline: tokio::time::Instant,
    ) -> Reply {
        if self.state.is_closed() {
            return Error::busy().response();
        }
        let ecr = crate::ecr::extract_target_action(&request);
        let throttle = |err: contracts::stream_admission::PlaneThrottleError| {
            wire::throttled(ecr.is_some(), err.retry_after_secs)
        };
        let permit = if let Some(hook) = &self.state.config.plane {
            match Admission::begin(hook.as_ref()) {
                Ok(permit) => permit,
                Err(err) => return throttle(err),
            }
        } else if let Some(slots) = &self.state.embedded_requests {
            match tokio::time::timeout_at(deadline, slots.clone().acquire_owned()).await {
                Ok(Ok(permit)) if tokio::time::Instant::now() < deadline => {
                    Admission::embedded(Box::new(permit))
                }
                Ok(Err(_)) => return Error::busy().response(),
                _ => {
                    return wire::generated(
                        Error::new(408, "UNKNOWN", "registry admission deadline exceeded")
                            .response(),
                    );
                }
            }
        } else {
            return Error::busy().response();
        };
        if self.state.is_closed() {
            return Error::busy().response();
        }
        // The admission permit lives until the response body is fully sent, the stream is
        // reset, or the deadline watchdog fires; the deadline bounds the response body as well
        // as routing. A handler timeout is a generated payload with its own write budget.
        let reply = match tokio::time::timeout_at(
            deadline,
            router::route(self, request, &peer, ecr.as_deref(), &permit),
        )
        .await
        {
            Ok(Ok(reply)) => reply,
            Ok(Err(error)) => error.response(),
            Err(_) => {
                return wire::generated(
                    Error::new(408, "UNKNOWN", "registry request deadline exceeded").response(),
                );
            }
        };
        if let Some(err) = permit.rejection() {
            return throttle(err);
        }
        if !reply.status().is_success() {
            permit.release();
        }
        wire::with_deadline(reply, deadline, permit)
    }
}
