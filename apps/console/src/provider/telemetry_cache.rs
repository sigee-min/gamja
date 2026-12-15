//! Short-timeout pooled telemetry client resolution, mTLS reload wiring, and
//! short-TTL single-flight [`ClusterView`] caching for [`super::ClusterProvider`].

use super::ClusterView;
use contracts::agent::{AgentAdmin, AgentTelemetry};
use model::{Result, time::now_ms};
use parking_lot::{Condvar, Mutex};
use std::{
    net::{SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};
use transport::{
    AgentClient, AgentPool, DirectPeerPool, PkiMaterial, PooledAgentClient, TlsReloadCallback,
};

/// Dedicated per-agent telemetry RPC timeout so one dead node fails fast instead of stalling for 30s.
pub(crate) const TELEMETRY_RPC_TIMEOUT: Duration = Duration::from_millis(2_000);

/// Default short TTL for coalescing overlapping Console Overview / Telemetry / Doctor requests.
pub(crate) const CLUSTER_VIEW_CACHE_TTL_MS: u64 = 1_000;

/// Resolves pooled, keep-alive [`AgentClient`] handles for Console telemetry fan-out.
///
/// Prefers [`transport::DirectPeerPool`] (pre-parsed flyweight mTLS config + bounded `ShardedCache`
/// keyed by `(SocketAddr, timeout)`) when mTLS materials are available, and delegates loopback /
/// non-direct lookups directly to [`AgentPool::agent_client_for`] (backed by `AgentPool`'s
/// unified generation-scoped `peer_connections` cache).
#[derive(Clone)]
pub(super) struct TelemetryClientResolver {
    pool: AgentPool,
    primary_agent: PooledAgentClient,
    direct_peers: Option<DirectPeerPool>,
    timeout: Duration,
}

impl TelemetryClientResolver {
    pub(super) fn new(pool: AgentPool, direct_peers: Option<DirectPeerPool>) -> Self {
        let primary_agent = pool.pooled_agent();
        Self {
            pool,
            primary_agent,
            direct_peers,
            timeout: TELEMETRY_RPC_TIMEOUT,
        }
    }

    pub(super) fn with_direct_peers(mut self, peers: DirectPeerPool) -> Self {
        self.direct_peers = Some(peers);
        self
    }

    #[cfg(test)]
    pub(super) fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Return a cached keep-alive [`AgentClient`] for `node_id` / `addr` with the short telemetry timeout.
    pub(super) fn agent_client_for(
        &self,
        node_id: &str,
        addr: Option<SocketAddr>,
    ) -> Option<AgentClient> {
        if let Some(peers) = &self.direct_peers {
            let socket_addr = addr?;
            return peers.agent_client(socket_addr, self.timeout).ok();
        }
        self.pool.agent_client_for(node_id).ok()
    }

    /// Collect live telemetry from the primary agent using a cached keep-alive client.
    pub(super) fn primary_telemetry(&self) -> Result<AgentTelemetry> {
        if let Some(peers) = &self.direct_peers {
            let ep = self.pool.primary_endpoint()?;
            return peers.agent_client(ep.address, self.timeout)?.telemetry();
        }
        self.primary_agent.telemetry()
    }

    #[cfg(test)]
    pub(super) fn direct_peers(&self) -> Option<&DirectPeerPool> {
        self.direct_peers.as_ref()
    }
}

/// Parse an agent `rpc_addr` string (`ip:port` or `host:port`) into a [`SocketAddr`].
pub(super) fn parse_agent_addr(raw: &str) -> Option<SocketAddr> {
    raw.parse::<SocketAddr>().ok().or_else(|| {
        raw.to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next())
    })
}

/// Bridges `transport::bootstrap`'s live mTLS certificate renewal callback to [`DirectPeerPool`].
///
/// Handles the race-free initialization window between `transport::bootstrap(...)` starting the
/// renewal worker and [`Self::bind_from_pki`] installing the initial [`DirectPeerPool`].
#[derive(Clone, Default)]
pub(crate) struct TelemetryPeerReloader {
    peers: Arc<Mutex<Option<DirectPeerPool>>>,
}

impl TelemetryPeerReloader {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Build a [`TlsReloadCallback`] for `transport::bootstrap`.
    ///
    /// Note: `transport::bootstrap` invokes `TlsReloadCallback` with `(cert_pem, key_pem, ca_pem)`,
    /// whereas [`DirectPeerPool::reload_mtls`] takes `(ca_pem, cert_pem, key_pem)`.
    pub(crate) fn reload_callback(&self) -> TlsReloadCallback {
        let slot = Arc::clone(&self.peers);
        Arc::new(move |cert_pem, key_pem, ca_pem| {
            let mut guard = slot.lock();
            if let Some(peers) = guard.as_ref() {
                peers.reload_mtls(ca_pem, cert_pem, key_pem)?;
            } else {
                *guard = Some(DirectPeerPool::new_mtls(ca_pem, cert_pem, key_pem)?);
            }
            Ok(())
        })
    }

    /// Bind initial PKI materials loaded or enrolled by `transport::bootstrap`.
    pub(crate) fn bind_from_pki(
        &self,
        pki: Option<&PkiMaterial>,
    ) -> Result<Option<DirectPeerPool>> {
        let mut guard = self.peers.lock();
        if let Some(existing) = guard.as_ref() {
            return Ok(Some(existing.clone()));
        }
        let Some(pki) = pki else {
            return Ok(None);
        };
        let peers = DirectPeerPool::new_mtls(&pki.ca_pem, &pki.cert_pem, &pki.key_pem)?;
        *guard = Some(peers.clone());
        Ok(Some(peers))
    }
}

struct CachedClusterView {
    stored_at_ms: u64,
    view: Arc<ClusterView>,
}

enum FlightOutcome {
    Ok(Arc<ClusterView>),
    Err(model::Error),
    Panicked,
}

struct FlightSlot {
    outcome: Mutex<Option<FlightOutcome>>,
    done_cv: Condvar,
}

impl FlightSlot {
    fn new() -> Self {
        Self {
            outcome: Mutex::new(None),
            done_cv: Condvar::new(),
        }
    }

    fn complete(&self, outcome: FlightOutcome) {
        let mut guard = self.outcome.lock();
        *guard = Some(outcome);
        drop(guard);
        self.done_cv.notify_all();
    }

    fn wait(&self) -> FlightOutcome {
        let mut guard = self.outcome.lock();
        loop {
            if let Some(outcome) = guard.as_ref() {
                return match outcome {
                    FlightOutcome::Ok(view) => FlightOutcome::Ok(Arc::clone(view)),
                    FlightOutcome::Err(err) => FlightOutcome::Err(err.duplicate()),
                    FlightOutcome::Panicked => FlightOutcome::Panicked,
                };
            }
            self.done_cv.wait(&mut guard);
        }
    }
}

struct CacheState {
    cached: Option<CachedClusterView>,
    in_flight: Option<Arc<FlightSlot>>,
    invalidation_seq: u64,
}

struct FlightGuard<'a> {
    state: &'a Mutex<CacheState>,
    slot: Arc<FlightSlot>,
    disarmed: bool,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        if self.disarmed {
            return;
        }
        {
            let mut state = self.state.lock();
            if state
                .in_flight
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &self.slot))
            {
                state.in_flight = None;
            }
        }
        self.slot.complete(FlightOutcome::Panicked);
    }
}

/// Short-TTL single-flight cache for [`ClusterView`] snapshots.
///
/// Coalesces concurrent requests onto one in-flight cluster collection and serves subsequent
/// callers within `ttl_ms` directly from memory without stampeding the controller or agents.
pub(super) struct ClusterViewCache {
    ttl_ms: u64,
    state: Mutex<CacheState>,
}

impl ClusterViewCache {
    pub(super) fn new(ttl_ms: u64) -> Self {
        Self {
            ttl_ms,
            state: Mutex::new(CacheState {
                cached: None,
                in_flight: None,
                invalidation_seq: 0,
            }),
        }
    }

    pub(super) fn get_or_load<F>(&self, fetch: F) -> Result<ClusterView>
    where
        F: FnOnce() -> Result<ClusterView>,
    {
        let (flight_slot, start_inv) = loop {
            let mut state = self.state.lock();
            if let Some(entry) = state.cached.as_ref()
                && is_fresh(entry.stored_at_ms, now_ms(), self.ttl_ms)
            {
                return Ok((*entry.view).clone());
            }
            if let Some(active) = state.in_flight.clone() {
                drop(state);
                match active.wait() {
                    FlightOutcome::Ok(view) => return Ok((*view).clone()),
                    FlightOutcome::Err(err) => return Err(err),
                    FlightOutcome::Panicked => continue,
                }
            }
            let slot = Arc::new(FlightSlot::new());
            state.in_flight = Some(Arc::clone(&slot));
            break (slot, state.invalidation_seq);
        };

        let mut guard = FlightGuard {
            state: &self.state,
            slot: Arc::clone(&flight_slot),
            disarmed: false,
        };
        let result = fetch();
        guard.disarmed = true;

        match result {
            Ok(view) => {
                let shared = Arc::new(view);
                {
                    let mut state = self.state.lock();
                    if state
                        .in_flight
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, &flight_slot))
                    {
                        state.in_flight = None;
                    }
                    if state.invalidation_seq == start_inv && self.ttl_ms > 0 {
                        state.cached = Some(CachedClusterView {
                            stored_at_ms: now_ms(),
                            view: Arc::clone(&shared),
                        });
                    }
                }
                flight_slot.complete(FlightOutcome::Ok(Arc::clone(&shared)));
                Ok(Arc::try_unwrap(shared).unwrap_or_else(|arc| (*arc).clone()))
            }
            Err(err) => {
                {
                    let mut state = self.state.lock();
                    if state
                        .in_flight
                        .as_ref()
                        .is_some_and(|active| Arc::ptr_eq(active, &flight_slot))
                    {
                        state.in_flight = None;
                    }
                }
                flight_slot.complete(FlightOutcome::Err(err.duplicate()));
                Err(err)
            }
        }
    }

    pub(super) fn invalidate(&self) {
        let mut state = self.state.lock();
        state.cached = None;
        state.in_flight = None;
        state.invalidation_seq = state.invalidation_seq.wrapping_add(1);
    }
}

fn is_fresh(stored_at_ms: u64, current_ms: u64, ttl_ms: u64) -> bool {
    ttl_ms > 0 && current_ms >= stored_at_ms && current_ms - stored_at_ms < ttl_ms
}
