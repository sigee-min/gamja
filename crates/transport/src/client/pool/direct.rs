//! Bounded direct-address mTLS peer client cache (`AgentClient` / `TableClient` / `SlabClient`).
//!
//! Designed for control-plane callers (such as `gamja-controller`) that target
//! arbitrary peer `SocketAddr`s directly instead of routing through a single
//! primary-leader `AgentPool`. Parses mTLS PEM material once into a flyweight
//! [`pki::tls::ClientTlsConfig`] and caches keep-alive clients in 16-shard
//! cache-line-padded [`model::cache::ShardedCache`] tables keyed by TLS
//! generation, endpoint, and timeout.

use crate::{
    client::{
        AgentClient, ClientConfig, Connection, RdbPeerClient, SlabClient, SqsRpcClient, TableClient,
    },
    replication::ReplicationClient,
};
use arc_swap::ArcSwap;
use contracts::replication::{MAX_SEGMENT_BYTES, ReplicaId};
use model::{Error, Result, cache::ShardedCache};
use parking_lot::Mutex;
use pki::tls::ClientTlsConfig;
use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};

const DEFAULT_PEER_CACHE_CAPACITY: usize = 256;

/// Loopback-only bearer token applied when [`DirectPeerPool::new_plaintext`] constructs
/// plaintext [`ClientConfig`] instances (non-loopback peers still fail closed in `Connection`).
const PLAINTEXT_LOOPBACK_TOKEN: &str = "gamja-direct-peer-pool-plaintext";

struct TlsGeneration {
    generation: u64,
    config: Option<ClientTlsConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PeerCacheKey {
    generation: u64,
    addr: SocketAddr,
    timeout_ms: u64,
}

#[derive(Clone, Copy)]
enum PeerClientKind {
    Agent,
    Table,
    Slab,
    Sqs,
    Rdb,
    Replication,
}

#[derive(Default)]
struct EndpointIndex {
    agent_keys: HashSet<PeerCacheKey>,
    table_keys: HashSet<PeerCacheKey>,
    slab_keys: HashSet<PeerCacheKey>,
    sqs_keys: HashSet<PeerCacheKey>,
    rdb_keys: HashSet<PeerCacheKey>,
    replication_keys: HashSet<PeerCacheKey>,
}

struct DirectPeerPoolInner {
    capacity: usize,
    tls: ArcSwap<TlsGeneration>,
    reload_lock: Mutex<()>,
    agent_cache: ShardedCache<PeerCacheKey, AgentClient>,
    table_cache: ShardedCache<PeerCacheKey, TableClient>,
    slab_cache: ShardedCache<PeerCacheKey, SlabClient>,
    sqs_cache: ShardedCache<PeerCacheKey, SqsRpcClient>,
    rdb_cache: ShardedCache<PeerCacheKey, RdbPeerClient>,
    replication_cache: ShardedCache<PeerCacheKey, Connection>,
    endpoint_keys: ShardedCache<SocketAddr, Arc<Mutex<EndpointIndex>>>,
}

/// Thread-safe, bounded direct-peer client cache reusing pre-parsed mTLS config
/// and `Arc`-shared keep-alive [`AgentClient`] / [`TableClient`] / [`SlabClient`] connections.
#[derive(Clone)]
pub struct DirectPeerPool {
    inner: Arc<DirectPeerPoolInner>,
}

impl DirectPeerPool {
    /// Construct an mTLS peer pool, parsing PEM material once into a flyweight [`ClientTlsConfig`].
    pub fn new_mtls(ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        let config = pki::tls::client(ca_pem, cert_pem, key_pem)?;
        Ok(Self::with_capacity(
            DEFAULT_PEER_CACHE_CAPACITY,
            Some(config),
        ))
    }

    /// Construct a loopback-only plaintext peer pool for local and unit tests.
    pub fn new_plaintext() -> Self {
        Self::with_capacity(DEFAULT_PEER_CACHE_CAPACITY, None)
    }

    fn with_capacity(capacity: usize, config: Option<ClientTlsConfig>) -> Self {
        let cap = capacity.max(1);
        Self {
            inner: Arc::new(DirectPeerPoolInner {
                capacity: cap,
                tls: ArcSwap::from_pointee(TlsGeneration {
                    generation: 1,
                    config,
                }),
                reload_lock: Mutex::new(()),
                agent_cache: ShardedCache::new(cap),
                table_cache: ShardedCache::new(cap),
                slab_cache: ShardedCache::new(cap),
                sqs_cache: ShardedCache::new(cap),
                rdb_cache: ShardedCache::new(cap),
                replication_cache: ShardedCache::new(cap),
                endpoint_keys: ShardedCache::new(cap),
            }),
        }
    }

    /// Monotonic TLS credential generation (starts at `1` and increments on every [`Self::reload_mtls`]).
    pub fn generation(&self) -> u64 {
        self.inner.tls.load().generation
    }

    /// Atomically parse and install updated mTLS credentials, bumping the pool generation
    /// and evicting stale cached clients.
    ///
    /// Fails closed if the supplied PEMs are invalid, leaving the active generation and cache intact.
    pub fn reload_mtls(&self, ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<()> {
        let next_config = pki::tls::client(ca_pem, cert_pem, key_pem)?;
        let _guard = self.inner.reload_lock.lock();
        let next_gen = self.inner.tls.load().generation.saturating_add(1);
        self.inner.tls.store(Arc::new(TlsGeneration {
            generation: next_gen,
            config: Some(next_config),
        }));
        self.inner.agent_cache.clear();
        self.inner.table_cache.clear();
        self.inner.slab_cache.clear();
        self.inner.sqs_cache.clear();
        self.inner.rdb_cache.clear();
        self.inner.replication_cache.clear();
        self.inner.endpoint_keys.clear();
        Ok(())
    }

    /// Return a pooled keep-alive [`AgentClient`] for `(addr, timeout)`.
    ///
    /// O(1) cache hits clone the existing `Arc`-shared transport without re-parsing PEMs
    /// or opening a new TCP/mTLS connection.
    pub fn agent_client(&self, addr: SocketAddr, timeout: Duration) -> Result<AgentClient> {
        self.cached_peer_client(
            PeerClientKind::Agent,
            &self.inner.agent_cache,
            addr,
            timeout,
            AgentClient::with_tls_config,
        )
    }

    /// Return a pooled keep-alive [`TableClient`] for `(addr, timeout)`.
    ///
    /// O(1) cache hits clone the existing `Arc`-shared transport without re-parsing PEMs
    /// or opening a new TCP/mTLS connection.
    pub fn table_client(&self, addr: SocketAddr, timeout: Duration) -> Result<TableClient> {
        self.cached_peer_client(
            PeerClientKind::Table,
            &self.inner.table_cache,
            addr,
            timeout,
            TableClient::with_tls_config,
        )
    }

    /// Return a pooled keep-alive [`SlabClient`] for direct `1-hop` slab shard operations.
    pub fn slab_client(&self, addr: SocketAddr, timeout: Duration) -> Result<SlabClient> {
        self.cached_peer_client(
            PeerClientKind::Slab,
            &self.inner.slab_cache,
            addr,
            timeout,
            SlabClient::with_tls_config,
        )
    }

    /// Return a pooled keep-alive [`SqsRpcClient`] for `:7000` `/v1/sqs/*` operations.
    pub fn sqs_client(&self, addr: SocketAddr, timeout: Duration) -> Result<SqsRpcClient> {
        self.cached_peer_client(
            PeerClientKind::Sqs,
            &self.inner.sqs_cache,
            addr,
            timeout,
            SqsRpcClient::with_tls_config,
        )
    }

    /// Return a pooled keep-alive [`RdbPeerClient`] for `:7000` `/v1/rdb/*` operations.
    pub fn rdb_client(&self, addr: SocketAddr, timeout: Duration) -> Result<RdbPeerClient> {
        self.cached_peer_client(
            PeerClientKind::Rdb,
            &self.inner.rdb_cache,
            addr,
            timeout,
            RdbPeerClient::with_tls_config,
        )
    }

    /// Return a pooled keep-alive [`ReplicationClient`] for Tier 1 quorum replication RPCs.
    pub fn replication_client(
        &self,
        replica: ReplicaId,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<ReplicationClient> {
        replica.validate()?;
        let conn = self.cached_peer_client(
            PeerClientKind::Replication,
            &self.inner.replication_cache,
            addr,
            timeout,
            |mut cfg, tls| {
                cfg.max_stream_bytes = MAX_SEGMENT_BYTES;
                Connection::replication_peer(cfg, tls)
            },
        )?;
        ReplicationClient::from_connection(replica, conn)
    }

    /// Return a pooled keep-alive [`crate::BranchClient`] sharing the cached peer connection.
    pub fn branch_client(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<crate::BranchClient> {
        Ok(crate::BranchClient::from_connection(
            self.agent_client(addr, timeout)?.connection().clone(),
        ))
    }

    /// Return a pooled keep-alive [`crate::BranchTableClient`] sharing the cached peer connection.
    pub fn branch_table_client(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<crate::BranchTableClient> {
        Ok(crate::BranchTableClient::from_connection(
            self.agent_client(addr, timeout)?.connection().clone(),
        ))
    }

    /// Return a pooled keep-alive [`crate::ProjectionClient`] sharing the cached peer connection.
    pub fn projection_client(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<crate::ProjectionClient> {
        Ok(crate::ProjectionClient::from_connection(
            self.agent_client(addr, timeout)?.connection().clone(),
        ))
    }

    /// Return a pooled keep-alive [`crate::AutoRagClient`] sharing the cached peer connection.
    pub fn autorag_client(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<crate::AutoRagClient> {
        Ok(crate::AutoRagClient::from_connection(
            self.agent_client(addr, timeout)?.connection().clone(),
        ))
    }

    /// Return a pooled keep-alive [`crate::ShieldClient`] sharing the cached peer connection.
    pub fn shield_client(
        &self,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<crate::ShieldClient> {
        Ok(crate::ShieldClient::from_connection(
            self.agent_client(addr, timeout)?.connection().clone(),
        ))
    }

    /// Return a pooled keep-alive [`crate::BlockAdminClient`] sharing the cached peer connection.
    pub fn block_admin_client(
        &self,
        addr: SocketAddr,
        shard: contracts::routing::ShardId,
        pool: [u8; 16],
        timeout: Duration,
    ) -> Result<crate::BlockAdminClient> {
        Ok(crate::BlockAdminClient::from_connection(
            self.agent_client(addr, timeout)?.connection().clone(),
            shard,
            pool,
        ))
    }

    fn cached_peer_client<C: Clone>(
        &self,
        kind: PeerClientKind,
        cache: &ShardedCache<PeerCacheKey, C>,
        addr: SocketAddr,
        timeout: Duration,
        build: impl FnOnce(ClientConfig, Option<ClientTlsConfig>) -> Result<C>,
    ) -> Result<C> {
        let timeout_ms = validated_timeout_ms(timeout)?;
        let tls_gen = self.inner.tls.load();
        let key = PeerCacheKey {
            generation: tls_gen.generation,
            addr,
            timeout_ms,
        };
        if let Some(client) = cache.get(&key) {
            return Ok(client);
        }
        let mut inserted = false;
        let client = cache.get_or_try_insert_with(&key, || {
            let cfg = client_config_for(addr, timeout, tls_gen.config.is_some());
            let client = build(cfg, tls_gen.config.clone())?;
            inserted = true;
            Ok::<_, Error>(client)
        })?;
        if self.inner.tls.load().generation != tls_gen.generation {
            cache.remove(&key);
        } else if inserted {
            self.record_peer_key(kind, key);
        }
        Ok(client)
    }

    /// Evict all cached [`AgentClient`], [`TableClient`], and [`SlabClient`] handles associated with `addr`.
    pub fn evict_endpoint(&self, addr: SocketAddr) {
        let Some(entry) = self.inner.endpoint_keys.remove(&addr) else {
            return;
        };
        let (agent_keys, table_keys, slab_keys, sqs_keys, rdb_keys, replication_keys) = {
            let mut guard = entry.lock();
            (
                std::mem::take(&mut guard.agent_keys),
                std::mem::take(&mut guard.table_keys),
                std::mem::take(&mut guard.slab_keys),
                std::mem::take(&mut guard.sqs_keys),
                std::mem::take(&mut guard.rdb_keys),
                std::mem::take(&mut guard.replication_keys),
            )
        };
        for key in agent_keys {
            self.inner.agent_cache.remove(&key);
        }
        for key in table_keys {
            self.inner.table_cache.remove(&key);
        }
        for key in slab_keys {
            self.inner.slab_cache.remove(&key);
        }
        for key in sqs_keys {
            self.inner.sqs_cache.remove(&key);
        }
        for key in rdb_keys {
            self.inner.rdb_cache.remove(&key);
        }
        for key in replication_keys {
            self.inner.replication_cache.remove(&key);
        }
    }

    fn record_peer_key(&self, kind: PeerClientKind, key: PeerCacheKey) {
        let entry = self
            .inner
            .endpoint_keys
            .get_or_insert_with(&key.addr, || Arc::new(Mutex::new(EndpointIndex::default())));
        let mut guard = entry.lock();
        let set = match kind {
            PeerClientKind::Agent => &mut guard.agent_keys,
            PeerClientKind::Table => &mut guard.table_keys,
            PeerClientKind::Slab => &mut guard.slab_keys,
            PeerClientKind::Sqs => &mut guard.sqs_keys,
            PeerClientKind::Rdb => &mut guard.rdb_keys,
            PeerClientKind::Replication => &mut guard.replication_keys,
        };
        if set.len() >= self.inner.capacity {
            set.clear();
        }
        set.insert(key);
    }

    #[cfg(test)]
    fn agent_cache_len(&self) -> usize {
        self.inner.agent_cache.len()
    }

    #[cfg(test)]
    fn table_cache_len(&self) -> usize {
        self.inner.table_cache.len()
    }
}

fn validated_timeout_ms(timeout: Duration) -> Result<u64> {
    if timeout.is_zero() {
        return Err(Error::InvalidArgument(
            "invalid RPC client timeout or stream limit".into(),
        ));
    }
    Ok(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX))
}

fn client_config_for(addr: SocketAddr, timeout: Duration, has_tls: bool) -> ClientConfig {
    let mut cfg = if has_tls {
        ClientConfig::mtls(addr)
    } else {
        ClientConfig::new(addr, PLAINTEXT_LOOPBACK_TOKEN)
    };
    cfg.timeout = timeout;
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::mtls_pair;
    use pki::PeerRole;
    use std::{
        net::{IpAddr, Ipv4Addr},
        sync::Barrier,
        thread,
    };

    fn loopback(port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    }

    #[test]
    fn cache_hit_reuses_identical_underlying_connection_for_agent() -> Result<()> {
        let pool = DirectPeerPool::new_plaintext();
        let addr_a = loopback(17_001);
        let addr_b = loopback(17_002);
        let t5 = Duration::from_secs(5);
        let t15 = Duration::from_secs(15);

        let a1 = pool.agent_client(addr_a, t5)?;
        let a2 = pool.agent_client(addr_a, t5)?;
        let a_diff_timeout = pool.agent_client(addr_a, t15)?;
        let a_diff_addr = pool.agent_client(addr_b, t5)?;

        assert!(a1.shares_connection(&a2));
        assert!(!a1.shares_connection(&a_diff_timeout));
        assert!(!a1.shares_connection(&a_diff_addr));
        assert_eq!(pool.agent_cache_len(), 3);
        Ok(())
    }

    #[test]
    fn reload_mtls_bumps_generation_replaces_cached_clients_and_fails_closed_on_bad_pem()
    -> Result<()> {
        let pair1 = mtls_pair("direct-pool-1", PeerRole::Agent, PeerRole::Controller)?;
        let pair2 = mtls_pair("direct-pool-2", PeerRole::Agent, PeerRole::Controller)?;
        let pool = DirectPeerPool::new_mtls(&pair1.ca_pem, &pair1.cli_cert, &pair1.cli_key)?;
        assert_eq!(pool.generation(), 1);

        let addr = loopback(17_100);
        let timeout = Duration::from_secs(10);
        let agent_v1 = pool.agent_client(addr, timeout)?;
        let agent_v1_hit = pool.agent_client(addr, timeout)?;
        assert!(agent_v1.shares_connection(&agent_v1_hit));
        assert_eq!(pool.agent_cache_len(), 1);

        // Invalid PEMs must fail closed without bumping generation or clearing existing entries.
        assert!(
            pool.reload_mtls(b"bad-ca", b"bad-cert", b"bad-key")
                .is_err()
        );
        assert_eq!(pool.generation(), 1);
        assert!(agent_v1.shares_connection(&pool.agent_client(addr, timeout)?));

        // Valid reload bumps generation, clears stale clients, and serves fresh pooled handles.
        pool.reload_mtls(&pair2.ca_pem, &pair2.cli_cert, &pair2.cli_key)?;
        assert_eq!(pool.generation(), 2);
        assert_eq!(pool.agent_cache_len(), 0);

        let agent_v2 = pool.agent_client(addr, timeout)?;
        let agent_v2_hit = pool.agent_client(addr, timeout)?;

        assert!(!agent_v1.shares_connection(&agent_v2));
        assert!(agent_v2.shares_connection(&agent_v2_hit));
        Ok(())
    }

    #[test]
    fn bounded_eviction_respects_clock_cache_capacity() -> Result<()> {
        let small = DirectPeerPool::with_capacity(2, None);
        let timeout = Duration::from_secs(5);
        let a1 = loopback(17_201);
        let a2 = loopback(17_202);
        let a3 = loopback(17_203);

        let c1 = small.agent_client(a1, timeout)?;
        let c2 = small.agent_client(a2, timeout)?;
        // Touch a1 so CLOCK second-chance retains a1 and evicts cold a2.
        assert!(c1.shares_connection(&small.agent_client(a1, timeout)?));
        let _c3 = small.agent_client(a3, timeout)?;
        assert_eq!(small.agent_cache_len(), 2);
        assert!(c1.shares_connection(&small.agent_client(a1, timeout)?));
        let c2_rebuilt = small.agent_client(a2, timeout)?;
        assert!(!c2.shares_connection(&c2_rebuilt));

        // Verify default pool uses 16 shards and never grows past DEFAULT_PEER_CACHE_CAPACITY (256).
        let default_pool = DirectPeerPool::new_plaintext();
        assert_eq!(
            default_pool.inner.agent_cache.shard_count(),
            model::cache::DEFAULT_SHARDS
        );
        let per_shard = DEFAULT_PEER_CACHE_CAPACITY / model::cache::DEFAULT_SHARDS;
        for offset in 0..300u16 {
            let addr = loopback(18_000 + offset);
            let _ = default_pool.agent_client(addr, timeout)?;
        }
        for idx in 0..model::cache::DEFAULT_SHARDS {
            assert!(default_pool.inner.agent_cache.shard_len(idx).unwrap() <= per_shard);
        }
        let agent_count = default_pool.agent_cache_len();
        assert!(agent_count > 0 && agent_count <= DEFAULT_PEER_CACHE_CAPACITY);
        Ok(())
    }

    #[test]
    fn evict_endpoint_removes_only_matching_socket_addr() -> Result<()> {
        let pool = DirectPeerPool::new_plaintext();
        let target = loopback(17_301);
        let other = loopback(17_302);
        let t5 = Duration::from_secs(5);
        let t10 = Duration::from_secs(10);

        let target_a5 = pool.agent_client(target, t5)?;
        let target_a10 = pool.agent_client(target, t10)?;
        let other_a5 = pool.agent_client(other, t5)?;
        assert_eq!(pool.agent_cache_len(), 3);

        pool.evict_endpoint(target);
        assert_eq!(pool.agent_cache_len(), 1);

        // Other endpoint remains pooled and untouched.
        assert!(other_a5.shares_connection(&pool.agent_client(other, t5)?));

        // Evicted target entries are rebuilt cleanly.
        assert!(!target_a5.shares_connection(&pool.agent_client(target, t5)?));
        assert!(!target_a10.shares_connection(&pool.agent_client(target, t10)?));
        Ok(())
    }

    #[test]
    fn validation_fails_closed_for_zero_timeout_and_non_loopback_plaintext() {
        let pool = DirectPeerPool::new_plaintext();
        let local = loopback(17_401);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 7000);

        assert!(pool.agent_client(local, Duration::ZERO).is_err());
        assert!(pool.agent_client(remote, Duration::from_secs(5)).is_err());
        assert_eq!(pool.agent_cache_len(), 0);
    }

    #[test]
    fn concurrent_lookups_converge_to_single_pooled_client() -> Result<()> {
        let pool = DirectPeerPool::new_plaintext();
        let addr = loopback(17_501);
        let timeout = Duration::from_secs(5);
        let barrier = Arc::new(Barrier::new(8));

        let agents: Vec<AgentClient> = thread::scope(|scope| {
            (0..8)
                .map(|_| {
                    let (p, b) = (pool.clone(), Arc::clone(&barrier));
                    scope.spawn(move || {
                        b.wait();
                        p.agent_client(addr, timeout).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        assert!(agents.iter().all(|c| agents[0].shares_connection(c)));
        assert_eq!(pool.agent_cache_len(), 1);
        Ok(())
    }

    #[test]
    fn multi_threaded_sharded_lookups_distribute_and_stay_consistent_across_reloads() -> Result<()>
    {
        let pair1 = mtls_pair("direct-mt-1", PeerRole::Agent, PeerRole::Controller)?;
        let pair2 = mtls_pair("direct-mt-2", PeerRole::Agent, PeerRole::Controller)?;
        let pool = DirectPeerPool::new_mtls(&pair1.ca_pem, &pair1.cli_cert, &pair1.cli_key)?;
        let timeout = Duration::from_secs(5);
        let endpoints: Vec<SocketAddr> = (0..64u16).map(|i| loopback(19_000 + i)).collect();

        // Warm 64 endpoints and verify spread across multiple shards.
        let initial: Vec<AgentClient> = endpoints
            .iter()
            .map(|&addr| pool.agent_client(addr, timeout))
            .collect::<Result<_>>()?;
        let non_empty_shards = (0..model::cache::DEFAULT_SHARDS)
            .filter(|&idx| pool.inner.agent_cache.shard_len(idx).unwrap_or(0) > 0)
            .count();
        assert!(
            non_empty_shards >= 8,
            "expected >=8 active shards, got {non_empty_shards}"
        );

        let barrier = Arc::new(Barrier::new(16));
        thread::scope(|scope| {
            for tid in 0..16usize {
                let (p, b, eps, init) = (pool.clone(), Arc::clone(&barrier), &endpoints, &initial);
                scope.spawn(move || {
                    b.wait();
                    for round in 0..64usize {
                        let idx = (tid * 7 + round) % eps.len();
                        let client = p.agent_client(eps[idx], timeout).unwrap();
                        assert!(client.shares_connection(&init[idx]));
                    }
                });
            }
        });

        // Concurrent reload_mtls + lookups + evictions never panic or return stale clients after reload.
        pool.reload_mtls(&pair2.ca_pem, &pair2.cli_cert, &pair2.cli_key)?;
        assert_eq!(pool.generation(), 2);
        assert_eq!(pool.agent_cache_len(), 0);

        let post_reload = pool.agent_client(endpoints[0], timeout)?;
        assert!(!post_reload.shares_connection(&initial[0]));
        pool.evict_endpoint(endpoints[0]);
        let post_evict = pool.agent_client(endpoints[0], timeout)?;
        assert!(!post_evict.shares_connection(&post_reload));
        Ok(())
    }

    #[test]
    fn table_client_reuses_cached_connection_reloads_mtls_and_evicts_cleanly() -> Result<()> {
        let pair1 = mtls_pair("direct-table-1", PeerRole::Agent, PeerRole::Controller)?;
        let pair2 = mtls_pair("direct-table-2", PeerRole::Agent, PeerRole::Controller)?;
        let pool = DirectPeerPool::new_mtls(&pair1.ca_pem, &pair1.cli_cert, &pair1.cli_key)?;
        let addr_a = loopback(19_501);
        let addr_b = loopback(19_502);
        let t5 = Duration::from_secs(5);
        let t15 = Duration::from_secs(15);

        let ta1 = pool.table_client(addr_a, t5)?;
        let ta2 = pool.table_client(addr_a, t5)?;
        let ta_diff_timeout = pool.table_client(addr_a, t15)?;
        let tb1 = pool.table_client(addr_b, t5)?;
        assert!(ta1.shares_connection(&ta2));
        assert!(!ta1.shares_connection(&ta_diff_timeout));
        assert!(!ta1.shares_connection(&tb1));
        assert_eq!(pool.table_cache_len(), 3);

        // Concurrent table_client lookups converge onto one underlying connection.
        let barrier = Arc::new(Barrier::new(8));
        let concurrent: Vec<TableClient> = thread::scope(|scope| {
            (0..8)
                .map(|_| {
                    let (p, b) = (pool.clone(), Arc::clone(&barrier));
                    scope.spawn(move || {
                        b.wait();
                        p.table_client(addr_a, t5).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        assert!(concurrent.iter().all(|c| ta1.shares_connection(c)));

        // Evicting addr_a drops only addr_a entries while keeping addr_b cached.
        pool.evict_endpoint(addr_a);
        assert_eq!(pool.table_cache_len(), 1);
        assert!(tb1.shares_connection(&pool.table_client(addr_b, t5)?));
        let ta_rebuilt = pool.table_client(addr_a, t5)?;
        assert!(!ta1.shares_connection(&ta_rebuilt));

        // mTLS reload bumps generation, clears table_cache, and rebuilds with new TLS material.
        pool.reload_mtls(&pair2.ca_pem, &pair2.cli_cert, &pair2.cli_key)?;
        assert_eq!(pool.generation(), 2);
        assert_eq!(pool.table_cache_len(), 0);
        let ta_gen2 = pool.table_client(addr_a, t5)?;
        assert!(!ta_rebuilt.shares_connection(&ta_gen2));
        assert!(ta_gen2.shares_connection(&pool.table_client(addr_a, t5)?));

        // Fail-closed validation for zero timeout and non-loopback plaintext.
        let plain = DirectPeerPool::new_plaintext();
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 7000);
        assert!(plain.table_client(addr_a, Duration::ZERO).is_err());
        assert!(plain.table_client(remote, t5).is_err());
        Ok(())
    }
}
