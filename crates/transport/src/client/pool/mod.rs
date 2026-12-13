//! Thread-safe hot-swappable `:7000` agent client pool.
//!
//! Supports both:
//! - Direct single-node bypass (`GAMJA_AGENT=<host:port>`), and
//! - Dynamic topology/TLS updates pushed by the Slice 5B `gamja-controller` discovery watcher
//!   and background certificate renewal loop without restarting gateways or `gamja-console`.
//!
//! Also provides [`PooledObjectClient`], [`PooledFilesClient`],
//! [`PooledCatalogClient`], [`PooledAgentClient`], and [`PooledTableClient`] wrappers that
//! cache active HTTP/1.1 keep-alive clients per pool generation and transparently rebuild on
//! endpoint failover, partition split, or live mTLS certificate renewal.

mod cache;
mod clients;
mod direct;
#[cfg(test)]
mod tests;

use super::ClientConfig;
use crate::rpc::quic::QuicProfile;
use arc_swap::{ArcSwap, ArcSwapOption};
use contracts::{
    controller::ReplicaGroupRecord,
    replication::{ReplicaGroupId, ReplicaId},
};
use model::{Error, Result, cache::ShardedCache};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar for generation change notifications.
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

pub use super::pool_wrappers::{
    PooledAgentClient, PooledCatalogClient, PooledFilesClient, PooledObjectClient,
};
pub(super) use cache::{CachedClient, resolve_cached};
pub use direct::DirectPeerPool;

/// Discovered or statically pinned `gamja-agent:7000` endpoint descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentEndpoint {
    pub node_id: String,
    pub replica_id: Option<ReplicaId>,
    pub address: SocketAddr,
    pub is_primary: bool,
    pub ready: bool,
}

impl AgentEndpoint {
    pub fn direct(address: SocketAddr) -> Self {
        Self {
            node_id: "direct".to_owned(),
            replica_id: None,
            address,
            is_primary: true,
            ready: true,
        }
    }
}

/// Shared mTLS transport parameters applied to every client constructed by [`AgentPool`].
#[derive(Clone)]
pub struct AgentPoolConfig {
    pub timeout: Duration,
    pub max_stream_bytes: u64,
    pub quic_profile: QuicProfile,
    pub(crate) tls: pki::tls::ClientTlsConfig,
}

impl AgentPoolConfig {
    pub fn mtls(
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Ok(Self {
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
            quic_profile: QuicProfile::BulkData,
            tls,
        })
    }

    /// Select the QUIC flow-control workload profile for clients created by this pool.
    pub const fn with_quic_profile(mut self, quic_profile: QuicProfile) -> Self {
        self.quic_profile = quic_profile;
        self
    }

    pub(super) fn client_config(&self, address: SocketAddr) -> ClientConfig {
        ClientConfig {
            address,
            token: String::new(),
            timeout: self.timeout,
            max_stream_bytes: self.max_stream_bytes,
            quic_profile: self.quic_profile,
        }
    }
}

const DEFAULT_PEER_CONNECTION_CACHE_CAPACITY: usize = 256;

#[derive(Clone)]
struct PoolState {
    revision: u64,
    generation: u64,
    endpoints: Vec<AgentEndpoint>,
    group_leaders: BTreeMap<ReplicaGroupId, ReplicaId>,
    decision_group: Option<ReplicaGroupId>,
    group_topology_active: bool,
    config: AgentPoolConfig,
}

struct PoolInner {
    state: ArcSwap<PoolState>,
    write_lock: parking_lot::Mutex<()>,
    #[allow(clippy::disallowed_types)]
    // Paired with std::sync::Condvar for generation change notifications.
    changed_lock: Mutex<u64>,
    changed: Condvar,
    primary_connection: CachedClient<super::Connection>,
    peer_connections: ShardedCache<SocketAddr, (u64, Arc<super::Connection>)>,
    peer_connect_lock: parking_lot::Mutex<()>,
}

/// Thread-safe, hot-swappable client factory for one or more `gamja-agent:7000` endpoints.
#[derive(Clone)]
pub struct AgentPool {
    inner: Arc<PoolInner>,
}

impl AgentPool {
    /// Initialize the pool from a seed list of agent endpoints.
    pub fn new(endpoints: Vec<AgentEndpoint>, config: AgentPoolConfig) -> Result<Self> {
        validate_endpoints(&endpoints)?;
        Ok(Self {
            inner: Arc::new(PoolInner {
                state: ArcSwap::from_pointee(PoolState {
                    revision: 0,
                    generation: 1,
                    endpoints,
                    group_leaders: BTreeMap::new(),
                    decision_group: None,
                    group_topology_active: false,
                    config,
                }),
                write_lock: parking_lot::Mutex::new(()),
                #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar for generation change notifications.
                changed_lock: Mutex::new(1),
                changed: Condvar::new(),
                primary_connection: Arc::new(ArcSwapOption::empty()),
                peer_connections: ShardedCache::new(DEFAULT_PEER_CONNECTION_CACHE_CAPACITY),
                peer_connect_lock: parking_lot::Mutex::new(()),
            }),
        })
    }

    fn notify_generation(&self, generation: u64) {
        if let Ok(mut guard) = self.inner.changed_lock.lock() {
            *guard = generation;
            self.inner.changed.notify_all();
        }
    }

    /// Atomically replace the discovered agent set when `revision` advances.
    pub fn replace_endpoints(&self, revision: u64, endpoints: Vec<AgentEndpoint>) -> Result<()> {
        self.replace_topology_inner(revision, Some(endpoints), None)
    }

    /// Atomically replace group leader mappings from discovered `ReplicaGroupRecord`s.
    pub fn replace_group_leaders(
        &self,
        revision: u64,
        replica_groups: &[ReplicaGroupRecord],
    ) -> Result<()> {
        self.replace_topology_inner(revision, None, Some(replica_groups))
    }

    /// Atomically replace both discovered endpoints and group leader mappings when `revision` advances.
    pub fn replace_topology(
        &self,
        revision: u64,
        endpoints: Vec<AgentEndpoint>,
        replica_groups: &[ReplicaGroupRecord],
    ) -> Result<()> {
        self.replace_topology_inner(revision, Some(endpoints), Some(replica_groups))
    }

    fn replace_topology_inner(
        &self,
        revision: u64,
        endpoints: Option<Vec<AgentEndpoint>>,
        replica_groups: Option<&[ReplicaGroupRecord]>,
    ) -> Result<()> {
        let (next_gen, old_primary_lost, dead_addrs) = {
            let _write = self.inner.write_lock.lock();
            let current = self.inner.state.load();
            if let Some(ref eps) = endpoints {
                validate_endpoints(eps)?;
            }
            if revision < current.revision {
                return Ok(());
            }
            let old_primary_addr = select_primary(&current.endpoints).ok().map(|ep| ep.address);
            let mut next = (**current).clone();
            let mut changed = false;
            next.revision = revision;
            if let Some(eps) = endpoints
                && next.endpoints != eps
            {
                next.endpoints = eps;
                changed = true;
            }
            if let Some(groups) = replica_groups {
                next.group_topology_active = true;
                let next_leaders: BTreeMap<ReplicaGroupId, ReplicaId> = groups
                    .iter()
                    .filter(|g| !g.sub_quorum_fail_closed)
                    .map(|g| (g.group_id, g.leader_replica))
                    .collect();
                let home = groups.iter().map(|g| g.group_id).min();
                if next.group_leaders != next_leaders || next.decision_group != home {
                    next.decision_group = home;
                    next.group_leaders = next_leaders;
                    changed = true;
                }
            }
            if changed {
                let lost = old_primary_addr.is_some_and(|addr| {
                    !next
                        .endpoints
                        .iter()
                        .any(|ep| ep.address == addr && ep.ready)
                });
                let dead_addrs: Vec<SocketAddr> = current
                    .endpoints
                    .iter()
                    .map(|ep| ep.address)
                    .filter(|addr| {
                        !next
                            .endpoints
                            .iter()
                            .any(|ep| ep.address == *addr && ep.ready)
                    })
                    .collect();
                next.generation = next.generation.saturating_add(1);
                let generation = next.generation;
                self.inner.state.store(Arc::new(next));
                (Some(generation), lost, dead_addrs)
            } else {
                if next.revision != current.revision
                    || next.group_topology_active != current.group_topology_active
                {
                    self.inner.state.store(Arc::new(next));
                }
                (None, false, Vec::new())
            }
        };
        if let Some(generation) = next_gen {
            self.evict_stale_primary_clients(generation, old_primary_lost, &dead_addrs);
            self.notify_generation(generation);
        }
        Ok(())
    }

    /// Atomically swap client mTLS credentials after a certificate renewal without restart.
    pub fn reload_tls(
        &self,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<()> {
        let next_tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        let next_gen = {
            let _write = self.inner.write_lock.lock();
            let mut next = (**self.inner.state.load()).clone();
            next.config.tls = next_tls;
            next.generation = next.generation.saturating_add(1);
            let generation = next.generation;
            self.inner.state.store(Arc::new(next));
            generation
        };
        self.evict_stale_primary_clients(next_gen, false, &[]);
        self.notify_generation(next_gen);
        Ok(())
    }

    fn evict_stale_primary_clients(
        &self,
        generation: u64,
        close_dead_transport: bool,
        dead_addrs: &[SocketAddr],
    ) {
        let prev = self.inner.primary_connection.load_full();
        self.inner.primary_connection.rcu(|current| {
            current
                .as_ref()
                .filter(|entry| entry.0 >= generation)
                .cloned()
        });
        let dead_peers: Vec<Arc<super::Connection>> = {
            let _peer_guard = self.inner.peer_connect_lock.lock();
            let mut dead = Vec::with_capacity(dead_addrs.len());
            for addr in dead_addrs {
                if let Some((_, conn)) = self.inner.peer_connections.remove(addr) {
                    dead.push(conn);
                }
            }
            self.inner.peer_connections.clear();
            dead
        };
        for conn in dead_peers {
            conn.close_transport();
        }
        if close_dead_transport
            && let Some(old) = prev
            && old.0 < generation
        {
            old.1.close_transport();
        }
    }

    /// Evict any cached keep-alive peer connection for `addr` (e.g. after a failed RPC).
    pub fn evict_peer_connection(&self, addr: SocketAddr) {
        let _peer_guard = self.inner.peer_connect_lock.lock();
        if let Some((_, old)) = self.inner.peer_connections.remove(&addr) {
            old.close_transport();
        }
    }

    pub fn revision(&self) -> u64 {
        self.inner.state.load().revision
    }

    /// Monotonic generation bumped on every endpoint set change or live mTLS reload.
    pub fn generation(&self) -> u64 {
        self.inner.state.load().generation
    }

    pub fn endpoints(&self) -> Vec<AgentEndpoint> {
        self.inner.state.load().endpoints.clone()
    }

    /// Wait up to `timeout` for at least one agent endpoint to become available.
    pub fn wait_ready(&self, timeout: Duration) -> Result<AgentEndpoint> {
        if let Ok(ep) = self.primary_endpoint() {
            return Ok(ep);
        }
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .inner
            .changed_lock
            .lock()
            .map_err(|_| Error::ResourceExhausted("agent pool condvar poisoned".into()))?;
        loop {
            if let Ok(ep) = self.primary_endpoint() {
                return Ok(ep);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::ResourceExhausted(
                    "timed out waiting for a ready gamja-agent endpoint".into(),
                ));
            }
            let (next, _) = self
                .inner
                .changed
                .wait_timeout(guard, remaining.min(Duration::from_millis(200)))
                .map_err(|_| Error::ResourceExhausted("agent pool condvar poisoned".into()))?;
            guard = next;
        }
    }

    /// Select the preferred ready Primary endpoint (falling back to any ready endpoint).
    pub fn primary_endpoint(&self) -> Result<AgentEndpoint> {
        let state = self.inner.state.load();
        select_primary(&state.endpoints).cloned()
    }

    /// Resolve the ready leader endpoint for `group_id` if explicitly mapped in `group_leaders`.
    /// Returns `None` when `group_id` is unmapped or its leader endpoint is not ready.
    pub fn try_group_endpoint(&self, group_id: ReplicaGroupId) -> Option<AgentEndpoint> {
        let state = self.inner.state.load();
        let &leader = state.group_leaders.get(&group_id)?;
        state
            .endpoints
            .iter()
            .find(|ep| ep.replica_id == Some(leader) && ep.ready)
            .cloned()
    }

    /// Resolve the leader endpoint for `group_id`.
    ///
    /// When no `ReplicaGroup` leader mappings have been published yet (`group_leaders` empty,
    /// e.g. single-node direct mode or pre-group bootstrap), routes to the primary endpoint.
    /// Once `group_leaders` is populated, fails closed with [`Error::ResourceExhausted`] when
    /// `group_id` is unmapped or its leader is not ready — never silently misrouting to an
    /// arbitrary primary agent.
    pub fn group_endpoint(&self, group_id: ReplicaGroupId) -> Result<AgentEndpoint> {
        let state = self.inner.state.load();
        if let Some(&leader) = state.group_leaders.get(&group_id)
            && let Some(ep) = state
                .endpoints
                .iter()
                .find(|ep| ep.replica_id == Some(leader) && ep.ready)
        {
            return Ok(ep.clone());
        }
        if !state.group_topology_active && state.group_leaders.is_empty() {
            return select_primary(&state.endpoints).cloned();
        }
        Err(Error::ResourceExhausted(
            format!("replica group leader unavailable for group {group_id}").into(),
        ))
    }

    /// Returns `true` when 2 or more healthy `ReplicaGroup` leaders are active.
    pub fn is_multi_group(&self) -> bool {
        self.inner.state.load().group_leaders.len() > 1
    }

    /// Deterministically select the healthy `ReplicaGroup` leader endpoint for `key`
    /// via BLAKE3 rendezvous hashing (zero-overhead primary fast-path when `<= 1` group).
    pub fn group_endpoint_for_key(&self, key: &[u8]) -> Result<AgentEndpoint> {
        let state = self.inner.state.load();
        select_group_leader_for_key(&state, key).cloned()
    }

    /// Return all unique ready `ReplicaGroup` leader endpoints (falling back to primary).
    pub fn all_group_leader_endpoints(&self) -> Result<Vec<AgentEndpoint>> {
        let state = self.inner.state.load();
        let leaders = collect_group_leader_endpoints(&state);
        if leaders.is_empty() {
            return Ok(vec![select_primary(&state.endpoints)?.clone()]);
        }
        Ok(leaders)
    }

    pub(crate) fn primary_connection(&self) -> Result<super::Connection> {
        let base = resolve_cached(self, &self.inner.primary_connection, || {
            let (addr, cfg) = self.primary_target()?;
            super::Connection::peer(cfg.client_config(addr), Some(cfg.tls))
        })?;
        Ok((*base).clone())
    }

    /// Deterministically route `key` to its owning `ReplicaGroup` leader connection via BLAKE3
    /// rendezvous hashing. Resolves zero-overhead to [`Self::primary_connection`] in 1-group clusters.
    pub(crate) fn connection_for_key(&self, key: &[u8]) -> Result<super::Connection> {
        let state = self.inner.state.load();
        if state.group_leaders.len() <= 1 {
            drop(state);
            return self.primary_connection();
        }
        let addr = select_group_leader_for_key(&state, key)?.address;
        drop(state);
        self.peer_connection(addr)
    }

    /// Deterministically route `key` and return both the target leader address and its connection.
    pub(crate) fn connection_and_addr_for_key(
        &self,
        key: &[u8],
    ) -> Result<(SocketAddr, super::Connection)> {
        let state = self.inner.state.load();
        if state.group_leaders.len() <= 1 {
            let addr = select_primary(&state.endpoints)?.address;
            drop(state);
            return Ok((addr, self.primary_connection()?));
        }
        let addr = select_group_leader_for_key(&state, key)?.address;
        drop(state);
        Ok((addr, self.peer_connection(addr)?))
    }

    /// Return keep-alive connections for every unique healthy `ReplicaGroup` leader (deduped by
    /// socket address). Resolves zero-overhead to `[primary_connection()]` in 1-group clusters.
    pub(crate) fn all_group_leader_connections(&self) -> Result<Vec<super::Connection>> {
        let state = self.inner.state.load();
        if state.group_leaders.len() <= 1 {
            drop(state);
            return Ok(vec![self.primary_connection()?]);
        }
        let addrs: Vec<SocketAddr> = collect_group_leader_endpoints(&state)
            .into_iter()
            .map(|ep| ep.address)
            .collect();
        drop(state);
        if addrs.is_empty() {
            return Ok(vec![self.primary_connection()?]);
        }
        addrs
            .into_iter()
            .map(|addr| self.peer_connection(addr))
            .collect()
    }

    pub(super) fn primary_target(&self) -> Result<(SocketAddr, AgentPoolConfig)> {
        let state = self.inner.state.load();
        let ep = select_primary(&state.endpoints)?;
        Ok((ep.address, state.config.clone()))
    }

    pub(super) fn node_address(&self, node_id: &str) -> Result<SocketAddr> {
        let state = self.inner.state.load();
        let ep = state
            .endpoints
            .iter()
            .find(|ep| ep.node_id == node_id)
            .ok_or(Error::NotFound)?;
        Ok(ep.address)
    }

    pub(crate) fn peer_connection(&self, address: SocketAddr) -> Result<super::Connection> {
        let state = self.inner.state.load();
        let generation = state.generation;
        if let Some((cached_gen, conn)) = self.inner.peer_connections.get(&address)
            && cached_gen == generation
        {
            return Ok((*conn).clone());
        }
        let _peer_guard = self.inner.peer_connect_lock.lock();
        let state = self.inner.state.load();
        let generation = state.generation;
        if let Some((cached_gen, conn)) = self.inner.peer_connections.get(&address)
            && cached_gen == generation
        {
            return Ok((*conn).clone());
        }
        let conn = Arc::new(super::Connection::peer(
            state.config.client_config(address),
            Some(state.config.tls.clone()),
        )?);
        if self.inner.state.load().generation == generation {
            self.inner
                .peer_connections
                .insert(address, (generation, Arc::clone(&conn)));
        }
        Ok((*conn).clone())
    }

    #[cfg(test)]
    pub(in crate::client) fn peer_connection_cache_len(&self) -> usize {
        self.inner.peer_connections.len()
    }
}

fn select_primary(endpoints: &[AgentEndpoint]) -> Result<&AgentEndpoint> {
    endpoints
        .iter()
        .find(|ep| ep.is_primary && ep.ready)
        .or_else(|| endpoints.iter().find(|ep| ep.ready))
        .or_else(|| endpoints.first())
        .ok_or_else(|| Error::ResourceExhausted("no gamja-agent endpoints available".into()))
}

fn rendezvous_score(group_id: ReplicaGroupId, key: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja:replica-group:rendezvous:v1\0");
    hasher.update(&group_id.0);
    hasher.update(key);
    *hasher.finalize().as_bytes()
}

fn select_group_leader_for_key<'a>(state: &'a PoolState, key: &[u8]) -> Result<&'a AgentEndpoint> {
    if state.group_leaders.len() <= 1 {
        return select_primary(&state.endpoints);
    }
    let mut best: Option<([u8; 32], [u8; 16], &'a AgentEndpoint)> = None;
    for (&group_id, &leader_replica) in &state.group_leaders {
        let Some(ep) = state
            .endpoints
            .iter()
            .find(|ep| ep.replica_id == Some(leader_replica) && ep.ready)
        else {
            continue;
        };
        let score = rendezvous_score(group_id, key);
        if best.is_none_or(|(bs, bg, _)| (score, group_id.0) > (bs, bg)) {
            best = Some((score, group_id.0, ep));
        }
    }
    match best {
        Some((_, _, ep)) => Ok(ep),
        None => select_primary(&state.endpoints),
    }
}

fn collect_group_leader_endpoints(state: &PoolState) -> Vec<AgentEndpoint> {
    let mut seen = Vec::with_capacity(state.group_leaders.len());
    let mut out = Vec::with_capacity(state.group_leaders.len());
    for &leader_replica in state.group_leaders.values() {
        if let Some(ep) = state
            .endpoints
            .iter()
            .find(|ep| ep.replica_id == Some(leader_replica) && ep.ready)
            && !seen.contains(&ep.address)
        {
            seen.push(ep.address);
            out.push(ep.clone());
        }
    }
    out
}

fn validate_endpoints(endpoints: &[AgentEndpoint]) -> Result<()> {
    for ep in endpoints {
        if ep.node_id.is_empty() || ep.address.port() == 0 {
            return Err(Error::InvalidArgument("invalid agent pool endpoint".into()));
        }
    }
    Ok(())
}
