//! Binary `:7000` `/v1/rdb/*` keep-alive RPC client over `Connection` / `DirectPeerPool` / `AgentPool`.

use super::{ClientConfig, Connection, Target, shard_key};
use crate::ext_rpc::rdb::rdb_request_path;
use contracts::rdb::{
    MAX_RDB_WIRE_FRAME_BYTES, RdbBatchExecuteResp, RdbBeginTxResp, RdbCopyOutResp, RdbError,
    RdbFuture, RdbIsolationLevel, RdbPort, RdbQueryResult, RdbRequest, RdbResponse, RdbResult,
    RdbResultCap, RdbRoleAuthInfo, RdbSessionContext, RdbTxId, RdbValue, decode_rdb_response,
    encode_rdb_request,
};
use model::{Result, cache::ShardedCache};
use pki::tls::ClientTlsConfig;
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
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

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
                rdb_request_path(req),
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

fn request_tx_id(req: &RdbRequest) -> Option<RdbTxId> {
    match req {
        RdbRequest::ExecuteStatement { session, .. }
        | RdbRequest::BatchExecute { session, .. }
        | RdbRequest::CopyIn { session, .. }
        | RdbRequest::CopyOut { session, .. } => session.tx_id,
        RdbRequest::CommitTx { tx_id, .. } | RdbRequest::RollbackTx { tx_id, .. } => Some(*tx_id),
        RdbRequest::BeginTx { .. } | RdbRequest::GetRoleAuthInfo { .. } => None,
    }
}

fn rdb_shard_key(req: &RdbRequest) -> Vec<u8> {
    let (cluster, database) = match req {
        RdbRequest::ExecuteStatement { session, .. }
        | RdbRequest::BatchExecute { session, .. }
        | RdbRequest::BeginTx { session, .. }
        | RdbRequest::CommitTx { session, .. }
        | RdbRequest::RollbackTx { session, .. }
        | RdbRequest::CopyIn { session, .. }
        | RdbRequest::CopyOut { session, .. } => {
            (session.cluster.as_str(), session.database.as_str())
        }
        RdbRequest::GetRoleAuthInfo { cluster, .. } => (cluster.as_str(), "postgres"),
    };
    let cluster = if cluster.is_empty() {
        "default"
    } else {
        cluster
    };
    let database = if database.is_empty() {
        "postgres"
    } else {
        database
    };
    shard_key(&[b"rdb", cluster.as_bytes(), database.as_bytes()])
}

fn unexpected_resp() -> RdbError {
    RdbError::internal("unexpected RDB RPC response variant")
}

macro_rules! rdb_call {
    ($self:ident, $req:expr, $pat:pat => $out:expr) => {
        Box::pin(async move {
            match $self.call_raw(&$req).await? {
                $pat => Ok($out),
                _ => Err(unexpected_resp()),
            }
        })
    };
}

impl RdbPort for RdbPeerClient {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        rdb_call!(self, RdbRequest::ExecuteStatement { session: session.clone(), sql: sql.to_owned(), params: params.to_vec(), result_cap }, RdbResponse::Query(r) => r)
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        rdb_call!(self, RdbRequest::BatchExecute { session: session.clone(), sql: sql.to_owned(), param_sets: param_sets.to_vec() }, RdbResponse::Batch(r) => r)
    }

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        rdb_call!(self, RdbRequest::BeginTx { session: session.clone(), isolation, read_only }, RdbResponse::BeginTx(r) => r)
    }

    fn commit_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        rdb_call!(self, RdbRequest::CommitTx { session: session.clone(), tx_id }, RdbResponse::Ack => ())
    }

    fn rollback_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        rdb_call!(self, RdbRequest::RollbackTx { session: session.clone(), tx_id }, RdbResponse::Ack => ())
    }

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        rdb_call!(self, RdbRequest::CopyIn { session: session.clone(), sql: sql.to_owned(), payload: payload.to_vec() }, RdbResponse::Query(r) => r)
    }

    fn copy_out<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        rdb_call!(self, RdbRequest::CopyOut { session: session.clone(), sql: sql.to_owned() }, RdbResponse::CopyOut(r) => r)
    }

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        rdb_call!(self, RdbRequest::GetRoleAuthInfo { cluster: cluster.to_owned(), role_name: role_name.to_owned() }, RdbResponse::RoleAuthInfo(r) => r)
    }
}
