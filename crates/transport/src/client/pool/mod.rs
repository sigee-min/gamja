//! Thread-safe hot-swappable `:7000` agent client pool.
//!
//! Supports both:
//! - Direct single-node bypass (`GAMJA_AGENT=<host:port>`), and
//! - Dynamic topology/TLS updates pushed by the Slice 5B `gamja-controller` discovery watcher
//!   and background certificate renewal loop without restarting gateways or `gamja-console`.
//!
//! Clients bound to an [`AgentPool`] resolve live keep-alive peer connections per invocation
//! and transparently follow endpoint failover, partition split, or live mTLS certificate renewal.

/// Single canonical declaration of pool-managed RPC service clients shared across
/// [`AgentPool`] (`clients.rs`) and [`DirectPeerPool`] (`direct.rs`).
macro_rules! for_each_pool_service {
    ($cb:ident) => {
        $cb! {
            catalog_client      => crate::client::CatalogClient : primary, pooled(pooled_catalog);
            agent_client        => crate::client::AgentClient   : primary, pooled(pooled_agent), direct;
            #[cfg(feature = "table")]
            table_client        => crate::client::TableClient   : primary, at(table_client_at), direct;
            slab_client         => crate::client::SlabClient    : direct;
            #[cfg(feature = "sqs")]
            sqs_client          => crate::client::SqsRpcClient  : pooled_checked, at(sqs_client_at), direct;
            #[cfg(feature = "rdb")]
            rdb_client          => crate::client::RdbPeerClient : pooled_checked, at(rdb_client_at), direct;
            #[cfg(all(feature = "object", feature = "block"))]
            branch_client       => crate::BranchClient          : pooled_checked, direct;
            #[cfg(feature = "object")]
            branch_table_client => crate::BranchTableClient     : pooled_checked, direct;
            #[cfg(feature = "files")]
            projection_client   => crate::ProjectionClient      : pooled_checked, direct;
            #[cfg(feature = "table")]
            autorag_client      => crate::AutoRagClient         : pooled_checked, direct;
            shield_client       => crate::ShieldClient          : pooled_checked, direct;
            live_events_client  => crate::LiveEventsClient      : pooled_checked;
        }
    };
}

use for_each_pool_service;

mod clients;
mod direct;

use super::ClientConfig;
use arc_swap::ArcSwap;
use contracts::{
    controller::ReplicaGroupRecord,
    replication::{ReplicaGroupId, ReplicaId},
};
use model::{Error, Result, cache::ShardedCache};
#[allow(clippy::disallowed_types)]
// Paired with std::sync::Condvar for generation change notifications.
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};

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
            tls,
        })
    }

    pub(super) fn client_config(&self, address: SocketAddr) -> ClientConfig {
        ClientConfig {
            address,
            token: String::new(),
            timeout: self.timeout,
            max_stream_bytes: self.max_stream_bytes,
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
    sub_quorum_groups: BTreeSet<ReplicaGroupId>,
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
                    sub_quorum_groups: BTreeSet::new(),
                    decision_group: None,
                    group_topology_active: false,
                    config,
                }),
                write_lock: parking_lot::Mutex::new(()),
                #[allow(clippy::disallowed_types)] // Paired with std::sync::Condvar for generation change notifications.
                changed_lock: Mutex::new(1),
                changed: Condvar::new(),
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
        self.replace_topology_inner(revision, Some(endpoints), None, None)
    }

    /// Atomically replace group leader mappings from discovered `ReplicaGroupRecord`s.
    pub fn replace_group_leaders(
        &self,
        revision: u64,
        replica_groups: &[ReplicaGroupRecord],
    ) -> Result<()> {
        self.replace_topology_inner(revision, None, Some(replica_groups), None)
    }

    /// Atomically replace both discovered endpoints and group leader mappings when `revision` advances.
    pub fn replace_topology(
        &self,
        revision: u64,
        endpoints: Vec<AgentEndpoint>,
        replica_groups: &[ReplicaGroupRecord],
    ) -> Result<()> {
        self.publish_topology(revision, endpoints, replica_groups, None)
    }

    /// Publish the controller's immutable decision binding alongside the leader map.
    /// Membership-only refreshes cannot clear or replace a known binding.
    pub(crate) fn publish_topology(
        &self,
        revision: u64,
        endpoints: Vec<AgentEndpoint>,
        replica_groups: &[ReplicaGroupRecord],
        decision_group: Option<ReplicaGroupId>,
    ) -> Result<()> {
        self.replace_topology_inner(
            revision,
            Some(endpoints),
            Some(replica_groups),
            decision_group,
        )
    }

    fn replace_topology_inner(
        &self,
        revision: u64,
        endpoints: Option<Vec<AgentEndpoint>>,
        replica_groups: Option<&[ReplicaGroupRecord]>,
        decision_group: Option<ReplicaGroupId>,
    ) -> Result<()> {
        let (next_gen, dead_addrs) = {
            let _write = self.inner.write_lock.lock();
            let current = self.inner.state.load();
            if let Some(ref eps) = endpoints {
                validate_endpoints(eps)?;
            }
            if revision < current.revision {
                return Ok(());
            }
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
                let mut next_leaders = BTreeMap::new();
                let mut next_sub_quorum = BTreeSet::new();
                for group in groups {
                    if group.sub_quorum_fail_closed {
                        next_leaders.remove(&group.group_id);
                        next_sub_quorum.insert(group.group_id);
                    } else if !next_sub_quorum.contains(&group.group_id) {
                        next_leaders.insert(group.group_id, group.leader_replica);
                    }
                }
                if let Some(home) = decision_group {
                    home.validate()?;
                    if next.decision_group.is_some_and(|saved| saved != home) {
                        return Err(Error::corruption("decision group changed"));
                    }
                    changed |= next.decision_group.is_none();
                    next.decision_group = Some(home);
                }
                if next.group_leaders != next_leaders || next.sub_quorum_groups != next_sub_quorum {
                    next.group_leaders = next_leaders;
                    next.sub_quorum_groups = next_sub_quorum;
                    changed = true;
                }
            }
            if changed {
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
                (Some(generation), dead_addrs)
            } else {
                if next.revision != current.revision
                    || next.group_topology_active != current.group_topology_active
                {
                    self.inner.state.store(Arc::new(next));
                }
                (None, Vec::new())
            }
        };
        if let Some(generation) = next_gen {
            self.evict_stale_connections(&dead_addrs);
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
        self.evict_stale_connections(&[]);
        self.notify_generation(next_gen);
        Ok(())
    }

    fn evict_stale_connections(&self, dead_addrs: &[SocketAddr]) {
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
        // Primary and explicitly routed RPCs to the same agent share one set of TCP lanes.
        self.peer_connection(self.primary_endpoint()?.address)
    }

    /// Deterministically route `key` to its owning `ReplicaGroup` leader connection via BLAKE3
    /// rendezvous hashing. Resolves zero-overhead to [`Self::primary_connection`] in 1-group clusters.
    #[cfg(feature = "table")]
    pub(crate) fn connection_for_key(&self, key: &[u8]) -> Result<super::Connection> {
        self.connection_and_addr_for_key(key).map(|(_, conn)| conn)
    }

    /// Deterministically route `key` and return both the target leader address and its connection.
    #[cfg(feature = "table")]
    pub(crate) fn connection_and_addr_for_key(
        &self,
        key: &[u8],
    ) -> Result<(SocketAddr, super::Connection)> {
        let addr = self.group_endpoint_for_key(key)?.address;
        Ok((addr, self.peer_connection(addr)?))
    }

    /// Return keep-alive connections for every unique healthy `ReplicaGroup` leader (deduped by
    /// socket address). Resolves zero-overhead to `[primary_connection()]` in 1-group clusters.
    #[cfg(feature = "table")]
    pub(crate) fn all_group_leader_connections(&self) -> Result<Vec<super::Connection>> {
        self.all_group_leader_endpoints()?
            .into_iter()
            .map(|ep| self.peer_connection(ep.address))
            .collect()
    }

    /// Return keep-alive connections covering every known replica group from one topology
    /// snapshot, deduplicating shared leader endpoints only after verifying complete coverage.
    /// Fails closed when any known group is sub-quorum or lacks a ready leader endpoint.
    #[cfg(any(feature = "files", feature = "sqs"))]
    pub(crate) fn covered_group_leader_connections(&self) -> Result<Vec<super::Connection>> {
        let state = self.inner.state.load();
        collect_covered_group_leader_addrs(&state)?
            .into_iter()
            .map(|addr| self.peer_connection(addr))
            .collect()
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
        let lookup = |generation: u64| {
            self.inner
                .peer_connections
                .get(&address)
                .filter(|(cached_gen, _)| *cached_gen == generation)
                .map(|(_, conn)| (*conn).clone())
        };
        if let Some(conn) = lookup(self.inner.state.load().generation) {
            return Ok(conn);
        }
        let _peer_guard = self.inner.peer_connect_lock.lock();
        let state = self.inner.state.load();
        let generation = state.generation;
        if let Some(conn) = lookup(generation) {
            return Ok(conn);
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
}

fn select_primary(endpoints: &[AgentEndpoint]) -> Result<&AgentEndpoint> {
    endpoints
        .iter()
        .find(|ep| ep.is_primary && ep.ready)
        .or_else(|| endpoints.iter().find(|ep| ep.ready))
        .ok_or_else(|| Error::ResourceExhausted("no gamja-agent endpoints available".into()))
}

fn rendezvous_score(group_id: ReplicaGroupId, key: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja:replica-group:rendezvous:v1\0");
    hasher.update(&group_id.0);
    hasher.update(key);
    *hasher.finalize().as_bytes()
}

fn ready_leader_endpoint(endpoints: &[AgentEndpoint], leader: ReplicaId) -> Option<&AgentEndpoint> {
    endpoints
        .iter()
        .find(|ep| ep.replica_id == Some(leader) && ep.ready)
}

fn select_group_leader_for_key<'a>(state: &'a PoolState, key: &[u8]) -> Result<&'a AgentEndpoint> {
    if state.group_leaders.len() <= 1 {
        return select_primary(&state.endpoints);
    }
    let mut best: Option<([u8; 32], [u8; 16], &'a AgentEndpoint)> = None;
    for (&group_id, &leader_replica) in &state.group_leaders {
        let Some(ep) = ready_leader_endpoint(&state.endpoints, leader_replica) else {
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
        if let Some(ep) = ready_leader_endpoint(&state.endpoints, leader_replica)
            && !seen.contains(&ep.address)
        {
            seen.push(ep.address);
            out.push(ep.clone());
        }
    }
    out
}

#[cfg(any(feature = "files", feature = "sqs"))]
fn collect_covered_group_leader_addrs(state: &PoolState) -> Result<Vec<SocketAddr>> {
    if !state.group_topology_active {
        return Ok(vec![select_primary(&state.endpoints)?.address]);
    }
    if let Some(&group_id) = state.sub_quorum_groups.first() {
        return Err(Error::ResourceExhausted(
            format!("replica group leader unavailable for group {group_id}").into(),
        ));
    }
    if state.group_leaders.is_empty() {
        return Err(Error::ResourceExhausted(
            "no replica groups available".into(),
        ));
    }
    let mut addrs = Vec::with_capacity(state.group_leaders.len());
    for (&group_id, &leader_replica) in &state.group_leaders {
        let ep = ready_leader_endpoint(&state.endpoints, leader_replica).ok_or_else(|| {
            Error::ResourceExhausted(
                format!("replica group leader unavailable for group {group_id}").into(),
            )
        })?;
        addrs.push(ep.address);
    }
    addrs.sort_unstable();
    addrs.dedup();
    Ok(addrs)
}

fn validate_endpoints(endpoints: &[AgentEndpoint]) -> Result<()> {
    for ep in endpoints {
        if ep.node_id.is_empty() || ep.address.port() == 0 {
            return Err(Error::InvalidArgument("invalid agent pool endpoint".into()));
        }
    }
    Ok(())
}
