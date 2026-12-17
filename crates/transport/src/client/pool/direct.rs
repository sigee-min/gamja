//! Bounded direct-address mTLS peer client cache (`AgentClient` / `TableClient` / `SlabClient` /
//! `SqsRpcClient` / `RdbPeerClient` / `ReplicationClient`).
//!
//! Designed for control-plane callers (such as `gamja-controller`) that target
//! arbitrary peer `SocketAddr`s directly instead of routing through a single
//! primary-leader `AgentPool`. Parses mTLS PEM material once into a flyweight
//! [`pki::tls::ClientTlsConfig`] and caches keep-alive connections in per-kind
//! 16-shard cache-line-padded [`model::cache::ShardedCache`] tables keyed by
//! client kind, TLS generation, endpoint, and timeout.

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
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const DEFAULT_PEER_CACHE_CAPACITY: usize = 256;

/// Loopback-only bearer token applied when [`DirectPeerPool::new_plaintext`] constructs
/// plaintext [`ClientConfig`] instances (non-loopback peers still fail closed in `Connection`).
const PLAINTEXT_LOOPBACK_TOKEN: &str = "gamja-direct-peer-pool-plaintext";

struct TlsGeneration {
    generation: u64,
    config: Option<ClientTlsConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(usize)]
enum PeerClientKind {
    Agent = 0,
    Table = 1,
    Slab = 2,
    Sqs = 3,
    Rdb = 4,
    Replication = 5,
}

impl PeerClientKind {
    const COUNT: usize = 6;

    fn build_connection(
        self,
        mut cfg: ClientConfig,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Connection> {
        match self {
            Self::Replication => {
                cfg.max_stream_bytes = MAX_SEGMENT_BYTES;
                Connection::replication_peer(cfg, tls)
            }
            Self::Agent | Self::Table | Self::Slab | Self::Sqs | Self::Rdb => {
                Connection::peer(cfg, tls)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PeerCacheKey {
    kind: PeerClientKind,
    generation: u64,
    addr: SocketAddr,
    timeout_ms: u64,
}

#[derive(Default)]
struct EndpointKeys {
    evicted: bool,
    keys: HashSet<PeerCacheKey>,
}

struct DirectPeerPoolInner {
    capacity: usize,
    tls: ArcSwap<TlsGeneration>,
    reload_lock: Mutex<()>,
    evict_seq: AtomicU64,
    caches: [ShardedCache<PeerCacheKey, Connection>; PeerClientKind::COUNT],
    endpoint_keys: ShardedCache<SocketAddr, Arc<Mutex<EndpointKeys>>>,
}

/// Thread-safe, bounded direct-peer client cache reusing pre-parsed mTLS config
/// and `Arc`-shared keep-alive peer connections.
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
                evict_seq: AtomicU64::new(0),
                caches: std::array::from_fn(|_| ShardedCache::new(cap)),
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
        for cache in &self.inner.caches {
            cache.clear();
        }
        self.inner.endpoint_keys.clear();
        Ok(())
    }

    pub fn replication_client(
        &self,
        replica: ReplicaId,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<ReplicationClient> {
        replica.validate()?;
        let conn = self.cached_connection(PeerClientKind::Replication, addr, timeout)?;
        ReplicationClient::from_connection(replica, conn)
    }

    pub fn block_admin_client(
        &self,
        addr: SocketAddr,
        shard: contracts::routing::ShardId,
        pool: [u8; 16],
        timeout: Duration,
    ) -> Result<crate::BlockAdminClient> {
        Ok(crate::BlockAdminClient::from_connection(
            self.cached_connection(PeerClientKind::Agent, addr, timeout)?,
            shard,
            pool,
        ))
    }

    fn cached_connection(
        &self,
        kind: PeerClientKind,
        addr: SocketAddr,
        timeout: Duration,
    ) -> Result<Connection> {
        let timeout_ms = validated_timeout_ms(timeout)?;
        let tls_gen = self.inner.tls.load();
        let key = PeerCacheKey {
            kind,
            generation: tls_gen.generation,
            addr,
            timeout_ms,
        };
        let cache = &self.inner.caches[kind as usize];
        if let Some(conn) = cache.get(&key) {
            return Ok(conn);
        }
        let evict_before = self.inner.evict_seq.load(Ordering::Acquire);
        let mut inserted = false;
        let conn = cache.get_or_try_insert_with(&key, || {
            let cfg = client_config_for(addr, timeout, tls_gen.config.is_some());
            let conn = kind.build_connection(cfg, tls_gen.config.clone())?;
            inserted = true;
            Ok::<_, Error>(conn)
        })?;
        if inserted {
            let stale = self.inner.tls.load().generation != tls_gen.generation
                || self.inner.evict_seq.load(Ordering::Acquire) != evict_before
                || !self.record_peer_key(key)
                || self.inner.tls.load().generation != tls_gen.generation
                || self.inner.evict_seq.load(Ordering::Acquire) != evict_before;
            if stale {
                cache.remove(&key);
            }
        }
        Ok(conn)
    }

    /// Evict all cached peer connections associated with `addr` across every client kind.
    pub fn evict_endpoint(&self, addr: SocketAddr) {
        self.inner.evict_seq.fetch_add(1, Ordering::AcqRel);
        let Some(entry) = self.inner.endpoint_keys.remove(&addr) else {
            return;
        };
        let keys = {
            let mut guard = entry.lock();
            guard.evicted = true;
            std::mem::take(&mut guard.keys)
        };
        for key in keys {
            self.inner.caches[key.kind as usize].remove(&key);
        }
    }

    fn record_peer_key(&self, key: PeerCacheKey) -> bool {
        let entry = self
            .inner
            .endpoint_keys
            .get_or_insert_with(&key.addr, || Arc::new(Mutex::new(EndpointKeys::default())));
        let max_keys = self.inner.capacity.saturating_mul(PeerClientKind::COUNT);
        let overflow = {
            let mut guard = entry.lock();
            if guard.evicted {
                return false;
            }
            let overflow = if guard.keys.len() >= max_keys {
                std::mem::take(&mut guard.keys)
            } else {
                HashSet::new()
            };
            guard.keys.insert(key);
            overflow
        };
        for old in overflow {
            self.inner.caches[old.kind as usize].remove(&old);
        }
        true
    }
}

macro_rules! direct_client_accessors {
    ($(pub fn $name:ident -> $ty:path [$kind:ident];)*) => {
        impl DirectPeerPool {
            $(
                pub fn $name(&self, addr: SocketAddr, timeout: Duration) -> Result<$ty> {
                    Ok(<$ty>::from_connection(self.cached_connection(
                        PeerClientKind::$kind,
                        addr,
                        timeout,
                    )?))
                }
            )*
        }
    };
}

direct_client_accessors! {
    pub fn agent_client -> AgentClient [Agent];
    pub fn table_client -> TableClient [Table];
    pub fn slab_client -> SlabClient [Slab];
    pub fn sqs_client -> SqsRpcClient [Sqs];
    pub fn rdb_client -> RdbPeerClient [Rdb];
    pub fn branch_client -> crate::BranchClient [Agent];
    pub fn branch_table_client -> crate::BranchTableClient [Agent];
    pub fn projection_client -> crate::ProjectionClient [Agent];
    pub fn autorag_client -> crate::AutoRagClient [Agent];
    pub fn shield_client -> crate::ShieldClient [Agent];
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

    fn cache_len(pool: &DirectPeerPool, kind: PeerClientKind) -> usize {
        pool.inner.caches[kind as usize].len()
    }

    #[test]
    fn cache_reuse_and_policy_separation_by_kind_addr_and_timeout() -> Result<()> {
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
        assert_eq!(cache_len(&pool, PeerClientKind::Agent), 3);

        // Extension clients reuse the cached Agent connection, while Table/Slab/Replication keep
        // independent channels and policies.
        let b1 = pool.branch_client(addr_a, t5)?;
        let b2 = pool.branch_client(addr_a, t5)?;
        assert!(b1.shares_connection(&b2));

        let a_conn = pool.cached_connection(PeerClientKind::Agent, addr_a, t5)?;
        let t_conn = pool.cached_connection(PeerClientKind::Table, addr_a, t5)?;
        let r_conn = pool.cached_connection(PeerClientKind::Replication, addr_a, t5)?;
        assert!(!a_conn.shares_transport(&t_conn));
        assert!(!a_conn.shares_transport(&r_conn));
        assert!(!t_conn.shares_transport(&r_conn));
        assert_eq!(r_conn.max_stream_bytes(), MAX_SEGMENT_BYTES);
        assert_eq!(cache_len(&pool, PeerClientKind::Table), 1);
        assert_eq!(cache_len(&pool, PeerClientKind::Replication), 1);
        Ok(())
    }

    #[test]
    fn mtls_reload_and_concurrent_sharded_lookups() -> Result<()> {
        let pair1 = mtls_pair("direct-mt-1", PeerRole::Agent, PeerRole::Controller)?;
        let pair2 = mtls_pair("direct-mt-2", PeerRole::Agent, PeerRole::Controller)?;
        let pool = DirectPeerPool::new_mtls(&pair1.ca_pem, &pair1.cli_cert, &pair1.cli_key)?;
        let timeout = Duration::from_secs(5);
        assert_eq!(pool.generation(), 1);

        // Concurrent cold lookups for the same endpoint converge onto one underlying connection.
        let hot = loopback(17_501);
        let barrier = Arc::new(Barrier::new(8));
        let converged: Vec<AgentClient> = thread::scope(|scope| {
            (0..8)
                .map(|_| {
                    let (p, b) = (pool.clone(), Arc::clone(&barrier));
                    scope.spawn(move || {
                        b.wait();
                        p.agent_client(hot, timeout).unwrap()
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|h| h.join().unwrap())
                .collect()
        });
        assert!(converged.iter().all(|c| converged[0].shares_connection(c)));
        let table_v1 = pool.table_client(hot, timeout)?;

        // Invalid PEMs fail closed without bumping generation or clearing existing entries.
        assert!(
            pool.reload_mtls(b"bad-ca", b"bad-cert", b"bad-key")
                .is_err()
        );
        assert_eq!(pool.generation(), 1);
        assert!(converged[0].shares_connection(&pool.agent_client(hot, timeout)?));

        // Warm 64 endpoints, verify shard spread, and hammer concurrently.
        let endpoints: Vec<SocketAddr> = (0..64u16).map(|i| loopback(19_000 + i)).collect();
        let initial: Vec<AgentClient> = endpoints
            .iter()
            .map(|&addr| pool.agent_client(addr, timeout))
            .collect::<Result<_>>()?;
        let non_empty_shards = (0..model::cache::DEFAULT_SHARDS)
            .filter(|&idx| {
                pool.inner.caches[PeerClientKind::Agent as usize]
                    .shard_len(idx)
                    .unwrap_or(0)
                    > 0
            })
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

        // Valid reload bumps generation, clears every kind, and serves fresh connections.
        pool.reload_mtls(&pair2.ca_pem, &pair2.cli_cert, &pair2.cli_key)?;
        assert_eq!(pool.generation(), 2);
        assert_eq!(cache_len(&pool, PeerClientKind::Agent), 0);
        assert_eq!(cache_len(&pool, PeerClientKind::Table), 0);

        let agent_v2 = pool.agent_client(hot, timeout)?;
        let table_v2 = pool.table_client(hot, timeout)?;
        assert!(!converged[0].shares_connection(&agent_v2));
        assert!(agent_v2.shares_connection(&pool.agent_client(hot, timeout)?));
        assert!(!table_v1.shares_connection(&table_v2));
        Ok(())
    }

    #[test]
    fn bounded_per_kind_clock_capacity_and_shard_bounds() -> Result<()> {
        let small = DirectPeerPool::with_capacity(2, None);
        let timeout = Duration::from_secs(5);
        let (a1, a2, a3) = (loopback(17_201), loopback(17_202), loopback(17_203));

        let c1 = small.agent_client(a1, timeout)?;
        let c2 = small.agent_client(a2, timeout)?;
        let t1 = small.table_client(a1, timeout)?;
        // Touch a1 so CLOCK second-chance retains a1 and evicts cold a2 without touching Table.
        assert!(c1.shares_connection(&small.agent_client(a1, timeout)?));
        let _c3 = small.agent_client(a3, timeout)?;
        assert_eq!(cache_len(&small, PeerClientKind::Agent), 2);
        assert!(c1.shares_connection(&small.agent_client(a1, timeout)?));
        assert!(!c2.shares_connection(&small.agent_client(a2, timeout)?));
        assert!(t1.shares_connection(&small.table_client(a1, timeout)?));

        // Default pool uses 16 shards and never exceeds DEFAULT_PEER_CACHE_CAPACITY (256).
        let default_pool = DirectPeerPool::new_plaintext();
        let agent_cache = &default_pool.inner.caches[PeerClientKind::Agent as usize];
        assert_eq!(agent_cache.shard_count(), model::cache::DEFAULT_SHARDS);
        let per_shard = DEFAULT_PEER_CACHE_CAPACITY / model::cache::DEFAULT_SHARDS;
        for offset in 0..300u16 {
            let _ = default_pool.agent_client(loopback(18_000 + offset), timeout)?;
        }
        for idx in 0..model::cache::DEFAULT_SHARDS {
            assert!(agent_cache.shard_len(idx).unwrap() <= per_shard);
        }
        let agent_count = cache_len(&default_pool, PeerClientKind::Agent);
        assert!(agent_count > 0 && agent_count <= DEFAULT_PEER_CACHE_CAPACITY);
        Ok(())
    }

    #[test]
    fn evict_endpoint_clears_all_kinds_for_target_only() -> Result<()> {
        let pool = DirectPeerPool::new_plaintext();
        let target = loopback(17_301);
        let other = loopback(17_302);
        let (t5, t10) = (Duration::from_secs(5), Duration::from_secs(10));

        let target_a5 = pool.agent_client(target, t5)?;
        let target_a10 = pool.agent_client(target, t10)?;
        let target_t5 = pool.table_client(target, t5)?;
        let other_a5 = pool.agent_client(other, t5)?;
        let other_t5 = pool.table_client(other, t5)?;

        pool.evict_endpoint(target);
        assert_eq!(cache_len(&pool, PeerClientKind::Agent), 1);
        assert_eq!(cache_len(&pool, PeerClientKind::Table), 1);

        assert!(other_a5.shares_connection(&pool.agent_client(other, t5)?));
        assert!(other_t5.shares_connection(&pool.table_client(other, t5)?));
        assert!(!target_a5.shares_connection(&pool.agent_client(target, t5)?));
        assert!(!target_a10.shares_connection(&pool.agent_client(target, t10)?));
        assert!(!target_t5.shares_connection(&pool.table_client(target, t5)?));
        Ok(())
    }

    #[test]
    fn validation_fails_closed_for_zero_timeout_and_non_loopback_plaintext() {
        let pool = DirectPeerPool::new_plaintext();
        let local = loopback(17_401);
        let remote = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 7000);

        assert!(pool.agent_client(local, Duration::ZERO).is_err());
        assert!(pool.agent_client(remote, Duration::from_secs(5)).is_err());
        assert!(pool.table_client(local, Duration::ZERO).is_err());
        assert!(pool.table_client(remote, Duration::from_secs(5)).is_err());
        assert_eq!(cache_len(&pool, PeerClientKind::Agent), 0);
        assert_eq!(cache_len(&pool, PeerClientKind::Table), 0);
    }
}
