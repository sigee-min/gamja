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

