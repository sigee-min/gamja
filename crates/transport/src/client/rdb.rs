//! Binary `:7000` `/v1/rdb/*` keep-alive RPC client over `Connection` / `DirectPeerPool` / `AgentPool`.

use super::{ClientConfig, Connection, Target, impl_peer_client, shard_key};
use contracts::rdb::{
    MAX_RDB_WIRE_FRAME_BYTES, RdbError, RdbFuture, RdbPort, RdbRequestRef, RdbResponse, RdbResult,
    RdbTxId, decode_rdb_response, encode_rdb_request_ref,
};
use model::{Result, cache::ShardedCache};
use std::{net::SocketAddr, sync::Arc};

const TX_AFFINITY_CACHE_CAPACITY: usize = 4096;

#[derive(Clone, Copy)]
enum TxMode {
    None,
    Pin,
    Follow(Option<RdbTxId>),
    Clear(RdbTxId),
}

/// Keep-alive `:7000` `/v1/rdb/*` RPC client implementing [`RdbPort`].
///
/// Pooled handles deterministically route `(cluster, database)` operations across healthy
/// `ReplicaGroup` leaders via BLAKE3 rendezvous hashing while preserving transaction affinity
/// across `BeginTx`/`Execute`/`CommitTx`/`RollbackTx`.
#[derive(Clone)]
pub struct RdbPeerClient {
    target: Target,
    tx_affinity: Option<Arc<ShardedCache<RdbTxId, SocketAddr>>>,
}

impl RdbPeerClient {
    impl_peer_client!(RdbPeerClient, config_only);

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: Target::Direct(connection),
            tx_affinity: None,
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: Target::Pooled(pool),
            tx_affinity: Some(Arc::new(ShardedCache::new(TX_AFFINITY_CACHE_CAPACITY))),
        }
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.target.shares_connection(&other.target)
    }

    fn route(
        &self,
        cluster: &str,
        database: &str,
        tx: TxMode,
    ) -> Result<(Option<SocketAddr>, Connection)> {
        if let (Target::Pooled(p), Some(a), TxMode::Follow(Some(id)) | TxMode::Clear(id)) =
            (&self.target, &self.tx_affinity, tx)
            && let Some(addr) = a.get(&id)
        {
            return Ok((Some(addr), p.peer_connection(addr)?));
        }
        let c = if cluster.is_empty() {
            "default"
        } else {
            cluster
        };
        let d = if database.is_empty() {
            "postgres"
        } else {
            database
        };
        let key = shard_key(&[b"rdb", c.as_bytes(), d.as_bytes()]);
        self.target.for_key_with_addr(&key)
    }

    async fn call_ref<T>(
        &self,
        path: &'static str,
        (cluster, database): (&str, &str),
        tx: TxMode,
        req: RdbRequestRef<'_>,
        unpack: fn(RdbResponse) -> RdbResult<T>,
    ) -> RdbResult<T> {
        let payload = encode_rdb_request_ref(req).map_err(RdbError::from_model_error)?;
        let (target_addr, connection) = self
            .route(cluster, database, tx)
            .map_err(RdbError::from_model_error)?;
        let res = connection
            .call_raw_binary_async(path, payload, MAX_RDB_WIRE_FRAME_BYTES, decode_rdb_response)
            .await
            .map_err(RdbError::from_model_error);
        if let Some(aff) = &self.tx_affinity {
            match (tx, &res) {
                (TxMode::Pin, Ok(RdbResponse::BeginTx(beg))) => {
                    if let Some(addr) = target_addr {
                        aff.insert(beg.tx_id, addr);
                    }
                }
                (TxMode::Clear(id), _) => {
                    aff.remove(&id);
                }
                _ => {}
            }
        }
        match res? {
            RdbResponse::RdbErr(err) => Err(err),
            resp => unpack(resp),
        }
    }
}

macro_rules! rdb_client_glue {
    ($(
        $var:ident, $method:ident, $path:path, $qos:ident, $class:ident, $shard:ident, $tx:ident,
        $resp_var:ident($resp_ty:ty)
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty = $mode:ident($aty:ty), )+ };
    )+) => {
        impl RdbPort for RdbPeerClient {
            $(
                fn $method<'a>(&'a self, $( $field: $aty, )+) -> RdbFuture<'a, $resp_ty> {
                    let (shard, tx) = rdb_client_glue!(@route $var, $shard, $tx, $($field),+);
                    Box::pin(self.call_ref($path, shard, tx, RdbRequestRef::$var { $($field,)+ }, |r| rdb_client_glue!(@unpack $resp_var, r)))
                }
            )+
        }
    };
    (@route BeginTx, session, no_tx, $s:ident $(, $_:ident)*) => {
        (($s.cluster.as_str(), $s.database.as_str()), TxMode::Pin)
    };
    (@route $var:ident, session, opt_tx, $s:ident $(, $_:ident)*) => {
        (($s.cluster.as_str(), $s.database.as_str()), TxMode::Follow($s.tx_id))
    };
    (@route $var:ident, session, tx_id, $s:ident, $tx:ident) => {
        (($s.cluster.as_str(), $s.database.as_str()), TxMode::Clear($tx))
    };
    (@route $var:ident, cluster, no_tx, $c:ident $(, $_:ident)*) => {
        (($c, "postgres"), TxMode::None)
    };
    (@unpack Ack, $r:expr) => {
        matches!($r, RdbResponse::Ack).then_some(()).ok_or_else(|| RdbError::internal("unexpected RDB RPC response variant"))
    };
    (@unpack $rv:ident, $r:expr) => {
        match $r {
            RdbResponse::$rv(v) => Ok(v),
            _ => Err(RdbError::internal("unexpected RDB RPC response variant")),
        }
    };
}
contracts::for_each_rdb_op!(rdb_client_glue);
