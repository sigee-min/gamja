//! Binary `:7000` `/v1/sqs/*` keep-alive RPC client over `Connection` / `DirectPeerPool` / `AgentPool`.

use super::{ClientConfig, Connection};
use contracts::sqs::{
    ChangeMessageVisibilityReq, ExecutionAdmission, ListQueuesReq, ListQueuesResp,
    MAX_SQS_WIRE_FRAME_BYTES, QueueAuthzInfo, SqsError, SqsFuture, SqsOperation, SqsPort,
    SqsResult, SqsRpcRequest, SqsRpcResponse, decode_rpc_response, encode_rpc_request,
    parse_queue_arn, parse_queue_url_parts,
};
use model::Result;
use pki::tls::ClientTlsConfig;

#[derive(Clone)]
enum SqsRpcTarget {
    Direct(Connection),
    Pooled(crate::AgentPool),
}

/// Keep-alive `:7000` `/v1/sqs/*` RPC client implementing [`SqsPort`].
#[derive(Clone)]
pub struct SqsRpcClient {
    target: SqsRpcTarget,
}

impl SqsRpcClient {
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
            target: SqsRpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: SqsRpcTarget::Pooled(pool),
        }
    }

    fn connection_for_request(&self, req: &SqsRpcRequest) -> Result<Connection> {
        match &self.target {
            SqsRpcTarget::Direct(conn) => Ok(conn.clone()),
            SqsRpcTarget::Pooled(pool) => match sqs_shard_key(req) {
                Some(key) => pool.connection_for_key(&key),
                None => pool.primary_connection(),
            },
        }
    }

    fn all_connections(&self) -> Result<Vec<Connection>> {
        match &self.target {
            SqsRpcTarget::Direct(conn) => Ok(vec![conn.clone()]),
            SqsRpcTarget::Pooled(pool) => pool.all_group_leader_connections(),
        }
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        let conn = |c: &Self| match &c.target {
            SqsRpcTarget::Direct(conn) => Ok(conn.clone()),
            SqsRpcTarget::Pooled(pool) => pool.primary_connection(),
        };
        match (conn(self), conn(other)) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }

    async fn call_on(
        connection: Connection,
        path: &str,
        payload: Vec<u8>,
    ) -> SqsResult<SqsRpcResponse> {
        let raw = connection
            .raw_binary_async(path, payload, MAX_SQS_WIRE_FRAME_BYTES)
            .await
            .map_err(SqsError::from_model_error)?;
        let resp = decode_rpc_response(&raw).map_err(SqsError::from_model_error)?;
        if let SqsRpcResponse::SqsErr(err) = resp {
            return Err(err);
        }
        Ok(resp)
    }

    async fn call_raw(&self, req: &SqsRpcRequest) -> SqsResult<SqsRpcResponse> {
        let payload = encode_rpc_request(req).map_err(SqsError::from_model_error)?;
        let connection = self
            .connection_for_request(req)
            .map_err(SqsError::from_model_error)?;
        Self::call_on(connection, req.rpc_path(), payload).await
    }
}

pub(super) fn format_sqs_shard_key(ns: &str, name: &str) -> Vec<u8> {
    let ns = if ns.is_empty() { "root" } else { ns };
    let mut key = Vec::with_capacity(6 + ns.len() + name.len());
    key.extend_from_slice(b"sqs\0");
    key.extend_from_slice(ns.as_bytes());
    key.push(0);
    key.extend_from_slice(name.as_bytes());
    key
}

fn sqs_url_shard_key(queue_url: &str) -> Vec<u8> {
    match parse_queue_url_parts(queue_url, "root") {
        Ok((ns, name)) => format_sqs_shard_key(&ns, &name),
        Err(_) => queue_url.as_bytes().to_vec(),
    }
}

fn sqs_shard_key(req: &SqsRpcRequest) -> Option<Vec<u8>> {
    match req {
        SqsRpcRequest::CreateQueue(r) => Some(format_sqs_shard_key(&r.namespace, &r.queue_name)),
        SqsRpcRequest::GetQueueUrl(r) => {
            let ns = r
                .queue_owner_aws_account_id
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or(&r.namespace);
            Some(format_sqs_shard_key(ns, &r.queue_name))
        }
        SqsRpcRequest::StartMessageMoveTask(r) => Some(sqs_arn_shard_key(&r.source_arn)),
        SqsRpcRequest::ListMessageMoveTasks(r) => Some(sqs_arn_shard_key(&r.source_arn)),
        SqsRpcRequest::CancelMessageMoveTask(r) => Some(r.task_handle.as_bytes().to_vec()),
        SqsRpcRequest::ListQueues(_) => None,
        other => other.queue_url().map(sqs_url_shard_key),
    }
}

fn sqs_arn_shard_key(arn: &str) -> Vec<u8> {
    parse_queue_arn(arn)
        .map(|(_, ns, name)| format_sqs_shard_key(&ns, &name))
        .unwrap_or_else(|_| arn.as_bytes().to_vec())
}

fn unexpected_resp() -> SqsError {
    SqsError::internal("unexpected SQS RPC response variant")
}

macro_rules! sqs_client_method {
    (custom, $variant:ident, $method:ident, $req:ident, $resp:tt) => {};
    (std, $variant:ident, $method:ident, $req:ident, ()) => {
        fn $method<'a>(&'a self, req: &'a contracts::sqs::$req) -> SqsFuture<'a, ()> {
            Box::pin(async move {
                match self.call_raw(&SqsRpcRequest::$variant(req.clone())).await? {
                    SqsRpcResponse::Ack => Ok(()),
                    _ => Err(unexpected_resp()),
                }
            })
        }
    };
    (std, $variant:ident, $method:ident, $req:ident, $resp:ident) => {
        fn $method<'a>(
            &'a self,
            req: &'a contracts::sqs::$req,
        ) -> SqsFuture<'a, contracts::sqs::$resp> {
            Box::pin(async move {
                match self.call_raw(&SqsRpcRequest::$variant(req.clone())).await? {
                    SqsRpcResponse::$variant(r) => Ok(r),
                    _ => Err(unexpected_resp()),
                }
            })
        }
    };
}

macro_rules! impl_sqs_client_std_ops {
    ($(($variant:ident, $method:ident, $req:ident, $resp:tt, $path:literal, $owns_path:literal, $vis:ident, $iam:ident, $is_write:literal, $is_cp:literal, $url_kind:ident, $client_mode:ident),)+) => {
        $(sqs_client_method!($client_mode, $variant, $method, $req, $resp);)+
    };
}

impl SqsPort for SqsRpcClient {
    contracts::for_each_sqs_op!(impl_sqs_client_std_ops);

    fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
        Box::pin(async move {
            let conns = self.all_connections().map_err(SqsError::from_model_error)?;
            if conns.len() <= 1 {
                return match self
                    .call_raw(&SqsRpcRequest::ListQueues(req.clone()))
                    .await?
                {
                    SqsRpcResponse::ListQueues(r) => Ok(r),
                    _ => Err(unexpected_resp()),
                };
            }
            let payload = encode_rpc_request(&SqsRpcRequest::ListQueues(ListQueuesReq {
                namespace: req.namespace.clone(),
                queue_name_prefix: req.queue_name_prefix.clone(),
                next_token: None,
                max_results: None,
            }))
            .map_err(SqsError::from_model_error)?;
            let mut set = tokio::task::JoinSet::new();
            for conn in conns {
                let body = payload.clone();
                set.spawn(async move {
                    Self::call_on(conn, SqsOperation::ListQueues.rpc_path(), body).await
                });
            }
            let mut merged = std::collections::BTreeSet::new();
            while let Some(res) = set.join_next().await {
                let resp =
                    res.map_err(|_| SqsError::internal("sqs list_queues fan-out panicked"))??;
                match resp {
                    SqsRpcResponse::ListQueues(page) => merged.extend(page.queue_urls),
                    _ => return Err(unexpected_resp()),
                }
            }
            let mut urls: Vec<String> = merged.into_iter().collect();
            if let Some(after) = req.next_token.as_deref() {
                urls.retain(|u| u.as_str() > after);
            }
            let limit = req.max_results.unwrap_or(1000).clamp(1, 1000) as usize;
            let next_token = if urls.len() > limit {
                urls.truncate(limit);
                urls.last().cloned()
            } else {
                None
            };
            Ok(ListQueuesResp {
                queue_urls: urls,
                next_token,
            })
        })
    }

    fn claim_execution<'a>(
        &'a self,
        req: &'a ChangeMessageVisibilityReq,
    ) -> SqsFuture<'a, ExecutionAdmission> {
        Box::pin(async move {
            match self
                .call_raw(&SqsRpcRequest::ChangeMessageVisibility(req.clone()))
                .await?
            {
                SqsRpcResponse::ExecutionAdmitted(admission) => Ok(admission),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
        Box::pin(async move {
            match self
                .call_raw(&SqsRpcRequest::GetQueueAuthzInfo {
                    queue_url: queue_url.to_owned(),
                })
                .await?
            {
                SqsRpcResponse::GetQueueAuthzInfo(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }
}
