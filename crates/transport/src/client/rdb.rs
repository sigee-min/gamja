//! Binary `:7000` `/v1/rdb/*` keep-alive RPC client over `Connection` / `DirectPeerPool` / `AgentPool`.

use super::{ClientConfig, Connection, Target, impl_peer_client, shard_key};
use contracts::rdb::{
    MAX_RDB_WIRE_FRAME_BYTES, RdbError, RdbFuture, RdbPort, RdbRequest, RdbResponse, RdbResult,
    RdbTxId, decode_rdb_response, encode_rdb_request,
};
use model::{Result, cache::ShardedCache};
use std::{net::SocketAddr, sync::Arc};

const TX_AFFINITY_CACHE_CAPACITY: usize = 4096;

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

    fn route_request(&self, req: &RdbRequest) -> Result<(Option<SocketAddr>, Connection)> {
        if let (Target::Pooled(pool), Some(tx_affinity)) = (&self.target, &self.tx_affinity)
            && let Some(tx_id) = request_tx_id(req)
            && let Some(addr) = tx_affinity.get(&tx_id)
        {
            return Ok((Some(addr), pool.peer_connection(addr)?));
        }
        self.target.for_key_with_addr(&rdb_shard_key(req))
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.target.shares_connection(&other.target)
    }

    async fn call_raw(&self, req: &RdbRequest) -> RdbResult<RdbResponse> {
        let payload = encode_rdb_request(req).map_err(RdbError::from_model_error)?;
        let (target_addr, connection) = self
            .route_request(req)
            .map_err(RdbError::from_model_error)?;
        let resp = connection
            .call_raw_binary_async(
                req.rpc_path(),
                payload,
                MAX_RDB_WIRE_FRAME_BYTES,
                decode_rdb_response,
            )
            .await
            .map_err(RdbError::from_model_error)?;
        if let Some(tx_affinity) = &self.tx_affinity {
            match (req, &resp) {
                (RdbRequest::BeginTx { .. }, RdbResponse::BeginTx(beg)) => {
                    if let Some(addr) = target_addr {
                        tx_affinity.insert(beg.tx_id, addr);
                    }
                }
                (RdbRequest::CommitTx { tx_id, .. } | RdbRequest::RollbackTx { tx_id, .. }, _) => {
                    tx_affinity.remove(tx_id);
                }
                _ => {}
            }
        }
        if let RdbResponse::RdbErr(err) = resp {
            return Err(err);
        }
        Ok(resp)
    }
}

macro_rules! rdb_client_glue {
    ($(
        $var:ident, $method:ident, $path:path, $qos:ident, $class:ident, $shard:ident, $tx:ident,
        $resp_var:ident($resp_ty:ty)
        { $( $(#[$fmeta:meta])* $field:ident : $fty:ty = $mode:ident($aty:ty), )+ };
    )+) => {
        fn request_tx_id(req: &RdbRequest) -> Option<RdbTxId> {
            $( if let Some(tx) = rdb_client_glue!(@tx_of req, $var, $tx) { return Some(tx); } )+
            None
        }

        fn rdb_shard_key(req: &RdbRequest) -> Vec<u8> {
            let (cluster, database) = match req {
                $( RdbRequest::$var { .. } => rdb_client_glue!(@shard_of req, $var, $shard), )+
            };
            let cluster = if cluster.is_empty() { "default" } else { cluster };
            let database = if database.is_empty() { "postgres" } else { database };
            shard_key(&[b"rdb", cluster.as_bytes(), database.as_bytes()])
        }

        impl RdbPort for RdbPeerClient {
            $(
                fn $method<'a>(
                    &'a self,
                    $( $field: $aty, )+
                ) -> RdbFuture<'a, $resp_ty> {
                    Box::pin(async move {
                        let req = RdbRequest::$var {
                            $( $field: rdb_client_glue!(@to_owned $mode, $field), )+
                        };
                        rdb_client_glue!(@unpack $resp_var, self.call_raw(&req).await?)
                    })
                }
            )+
        }
    };
    (@tx_of $req:expr, $var:ident, opt_tx) => {
        if let RdbRequest::$var { session, .. } = $req { session.tx_id } else { None }
    };
    (@tx_of $req:expr, $var:ident, tx_id) => {
        if let RdbRequest::$var { tx_id, .. } = $req { Some(*tx_id) } else { None }
    };
    (@tx_of $req:expr, $var:ident, no_tx) => {{ let _ = $req; None::<RdbTxId> }};
    (@shard_of $req:expr, $var:ident, session) => {
        if let RdbRequest::$var { session, .. } = $req { (session.cluster.as_str(), session.database.as_str()) } else { unreachable!() }
    };
    (@shard_of $req:expr, $var:ident, cluster) => {
        if let RdbRequest::$var { cluster, .. } = $req { (cluster.as_str(), "postgres") } else { unreachable!() }
    };
    (@to_owned clone, $f:ident) => { $f.clone() };
    (@to_owned owned, $f:ident) => { $f.to_owned() };
    (@to_owned slice, $f:ident) => { $f.to_vec() };
    (@to_owned bytes, $f:ident) => { $f.to_vec() };
    (@to_owned val, $f:ident) => { $f };
    (@unpack Ack, $res:expr) => {
        match $res {
            RdbResponse::Ack => Ok(()),
            _ => Err(RdbError::internal("unexpected RDB RPC response variant")),
        }
    };
    (@unpack $rv:ident, $res:expr) => {
        match $res {
            RdbResponse::$rv(r) => Ok(r),
            _ => Err(RdbError::internal("unexpected RDB RPC response variant")),
        }
    };
}
contracts::for_each_rdb_op!(rdb_client_glue);
