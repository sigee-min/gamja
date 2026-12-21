//! Binary `:7000` `/v1/sqs/*` keep-alive RPC client over `Connection` / `DirectPeerPool` / `AgentPool`.

use super::{ClientConfig, Connection, Target, impl_peer_client, shard_key};
use contracts::sqs::{
    ChangeMessageVisibilityReq, ExecutionAdmission, ListQueuesReq, ListQueuesResp,
    MAX_SQS_WIRE_FRAME_BYTES, QueueAuthzInfo, SqsError, SqsFuture, SqsOperation, SqsPort,
    SqsResult, SqsRpcRequestRef, SqsRpcResponse, decode_rpc_response, encode_rpc_request_ref,
    parse_queue_arn, parse_queue_url_parts,
};
use model::Result;
use std::collections::VecDeque;

const MAX_LIST_QUEUES_RESULTS: u32 = 1000;

/// Keep-alive `:7000` `/v1/sqs/*` RPC client implementing [`SqsPort`].
#[derive(Clone)]
pub struct SqsRpcClient {
    target: Target,
}

impl SqsRpcClient {
    impl_peer_client!(SqsRpcClient, target);

    async fn call_on(
        connection: Connection,
        path: &str,
        payload: Vec<u8>,
    ) -> SqsResult<SqsRpcResponse> {
        let resp = connection
            .call_raw_binary_async(path, payload, MAX_SQS_WIRE_FRAME_BYTES, decode_rpc_response)
            .await
            .map_err(SqsError::from_model_error)?;
        if let SqsRpcResponse::SqsErr(err) = resp {
            return Err(err);
        }
        Ok(resp)
    }

    async fn call<T>(
        &self,
        req: SqsRpcRequestRef<'_>,
        extract: impl FnOnce(SqsRpcResponse) -> Option<T>,
    ) -> SqsResult<T> {
        let payload = encode_rpc_request_ref(req).map_err(SqsError::from_model_error)?;
        let conn = match sqs_shard_key(&req) {
            Some(key) => self.target.for_key(&key),
            None => self.target.primary(),
        }
        .map_err(SqsError::from_model_error)?;
        let resp = Self::call_on(conn, req.rpc_path(), payload).await?;
        extract(resp).ok_or_else(unexpected_resp)
    }

    async fn call_list_queues(conn: Connection, req: &ListQueuesReq) -> SqsResult<ListQueuesResp> {
        let body = encode_rpc_request_ref(SqsRpcRequestRef::ListQueues(req))
            .map_err(SqsError::from_model_error)?;
        match Self::call_on(conn, SqsOperation::ListQueues.rpc_path(), body).await? {
            SqsRpcResponse::ListQueues(v) => Ok(v),
            _ => Err(unexpected_resp()),
        }
    }
}

pub(super) fn format_sqs_shard_key(ns: &str, name: &str) -> Vec<u8> {
    let ns = if ns.is_empty() { "root" } else { ns };
    shard_key(&[b"sqs", ns.as_bytes(), name.as_bytes()])
}

fn sqs_url_shard_key(queue_url: &str) -> Vec<u8> {
    parse_queue_url_parts(queue_url, "root")
        .map(|(ns, name)| format_sqs_shard_key(&ns, &name))
        .unwrap_or_else(|_| queue_url.as_bytes().to_vec())
}

fn sqs_arn_shard_key(arn: &str) -> Vec<u8> {
    parse_queue_arn(arn)
        .map(|(_, ns, name)| format_sqs_shard_key(&ns, &name))
        .unwrap_or_else(|_| arn.as_bytes().to_vec())
}

fn unexpected_resp() -> SqsError {
    SqsError::internal("unexpected SQS RPC response variant")
}

macro_rules! sqs_client_from_inventory {
    (@route url, $r:ident) => { Some(sqs_url_shard_key(&$r.queue_url)) };
    (@route msg_url, $r:ident) => { Some(sqs_url_shard_key(&$r.message.queue_url)) };
    (@route ns_name, $r:ident) => { Some(format_sqs_shard_key(&$r.namespace, &$r.queue_name)) };
    (@route owner_name, $r:ident) => {{
        let ns = $r.queue_owner_aws_account_id.as_deref().filter(|s| !s.is_empty()).unwrap_or(&$r.namespace);
        Some(format_sqs_shard_key(ns, &$r.queue_name))
    }};
    (@route source_arn, $r:ident) => { Some(sqs_arn_shard_key(&$r.source_arn)) };
    (@route task_handle, $r:ident) => { Some($r.task_handle.as_bytes().to_vec()) };
    (@route fanout, $r:ident) => {{ let _ = $r; None }};
    (@method custom, $v:ident, $m:ident, $req:ident, $resp:tt) => {};
    (@method std, $v:ident, $m:ident, $req:ident, ()) => {
        fn $m<'a>(&'a self, req: &'a contracts::sqs::$req) -> SqsFuture<'a, ()> {
            Box::pin(self.call(SqsRpcRequestRef::$v(req), |r| matches!(r, SqsRpcResponse::Ack).then_some(())))
        }
    };
    (@method std, $v:ident, $m:ident, $req:ident, $resp:ident) => {
        fn $m<'a>(&'a self, req: &'a contracts::sqs::$req) -> SqsFuture<'a, contracts::sqs::$resp> {
            Box::pin(self.call(SqsRpcRequestRef::$v(req), |r| match r { SqsRpcResponse::$v(v) => Some(v), _ => None }))
        }
    };
    ($(($v:ident, $m:ident, $req:ident, $resp:tt, $path:literal, $owns:literal, $vis:ident, $iam:ident, $write:literal, $cp:literal, $rk:ident, $cm:ident),)+) => {
        fn sqs_shard_key(req: &SqsRpcRequestRef<'_>) -> Option<Vec<u8>> {
            match req {
                $(SqsRpcRequestRef::$v(r) => sqs_client_from_inventory!(@route $rk, r),)+
                SqsRpcRequestRef::GetQueueAuthzInfo { queue_url } => Some(sqs_url_shard_key(queue_url)),
            }
        }

        impl SqsPort for SqsRpcClient {
            $(sqs_client_from_inventory!(@method $cm, $v, $m, $req, $resp);)+

            fn list_queues<'a>(&'a self, req: &'a ListQueuesReq) -> SqsFuture<'a, ListQueuesResp> {
                Box::pin(async move {
                    let mut conns = self
                        .target
                        .covered_group_leaders()
                        .map_err(SqsError::from_model_error)?;
                    match conns.len() {
                        0 => Err(SqsError::from_model_error(model::Error::ResourceExhausted(
                            "no gamja-agent endpoints available".into(),
                        ))),
                        1 => match conns.pop() {
                            Some(conn) => Self::call_list_queues(conn, req).await,
                            None => Err(unexpected_resp()),
                        },
                        _ => merge_list_queues(conns, req).await,
                    }
                })
            }

            fn claim_execution<'a>(&'a self, req: &'a ChangeMessageVisibilityReq) -> SqsFuture<'a, ExecutionAdmission> {
                Box::pin(self.call(SqsRpcRequestRef::ChangeMessageVisibility(req), |r| match r {
                    SqsRpcResponse::ExecutionAdmitted(a) => Some(a),
                    _ => None,
                }))
            }

            fn get_queue_authz_info<'a>(&'a self, queue_url: &'a str) -> SqsFuture<'a, QueueAuthzInfo> {
                Box::pin(self.call(SqsRpcRequestRef::GetQueueAuthzInfo { queue_url }, |r| match r {
                    SqsRpcResponse::GetQueueAuthzInfo(v) => Some(v),
                    _ => None,
                }))
            }
        }
    };
}

contracts::for_each_sqs_op!(sqs_client_from_inventory);

struct LeaderCursor {
    conn: Connection,
    pending: VecDeque<String>,
    next_token: Option<String>,
    exhausted: bool,
}

async fn merge_list_queues(
    conns: Vec<Connection>,
    req: &ListQueuesReq,
) -> SqsResult<ListQueuesResp> {
    let limit = req.max_results.unwrap_or(MAX_LIST_QUEUES_RESULTS);
    if !(1..=MAX_LIST_QUEUES_RESULTS).contains(&limit) {
        return Err(SqsError::invalid_param(format!(
            "MaxResults must be 1..={MAX_LIST_QUEUES_RESULTS}"
        )));
    }
    let (want, emit_token, after) = (
        limit as usize,
        req.max_results.is_some(),
        req.next_token.as_deref(),
    );
    let ns = if req.namespace.is_empty() {
        "root"
    } else {
        req.namespace.as_str()
    };
    let after_local = after.and_then(|u| {
        let (ans, name) = parse_queue_url_parts(u, ns).ok()?;
        let slash = u.rfind('/')?;
        (ans == ns && u[slash + 1..] == name).then_some((&u[..=slash], name))
    });
    let mut leaders: Vec<_> = conns
        .into_iter()
        .map(|conn| LeaderCursor {
            conn,
            pending: VecDeque::new(),
            next_token: None,
            exhausted: false,
        })
        .collect();
    let mut out = Vec::with_capacity(want.min(64));

    loop {
        let mut set = tokio::task::JoinSet::new();
        for (idx, leader) in leaders.iter().enumerate() {
            if leader.pending.is_empty() && !leader.exhausted {
                let page_req = ListQueuesReq {
                    namespace: req.namespace.clone(),
                    queue_name_prefix: req.queue_name_prefix.clone(),
                    next_token: leader.next_token.clone(),
                    max_results: Some(limit),
                };
                let body = encode_rpc_request_ref(SqsRpcRequestRef::ListQueues(&page_req))
                    .map_err(SqsError::from_model_error)?;
                let conn = leader.conn.clone();
                set.spawn(async move {
                    match SqsRpcClient::call_on(conn, SqsOperation::ListQueues.rpc_path(), body)
                        .await?
                    {
                        SqsRpcResponse::ListQueues(page) => Ok((idx, page)),
                        _ => Err(unexpected_resp()),
                    }
                });
            }
        }
        // Dropping `set` on early `Err` aborts remaining in-flight leader RPCs.
        while let Some(res) = set.join_next().await {
            let (idx, page) =
                res.map_err(|_| SqsError::internal("sqs list_queues fan-out panicked"))??;
            let leader = &mut leaders[idx];
            let sent = leader.next_token.take();
            let mut next = match page.next_token {
                None => None,
                Some(tok)
                    if tok.is_empty()
                        || sent.as_deref().is_some_and(|prev| tok.as_str() <= prev) =>
                {
                    return Err(SqsError::internal("sqs list_queues cursor did not advance"));
                }
                Some(tok) => Some(tok),
            };
            if let (Some(tok), Some((after_pfx, after_name))) = (next.as_deref(), &after_local)
                && page.queue_urls.is_sorted()
                && page
                    .queue_urls
                    .last()
                    .and_then(|u| u.strip_prefix(after_pfx))
                    == Some(tok)
                && page.queue_urls.iter().all(|u| u.starts_with(after_pfx))
                && tok < after_name.as_str()
            {
                next = Some(after_name.clone());
            }
            let mut urls = page.queue_urls;
            urls.sort();
            urls.dedup();
            let last = out.last().map(String::as_str);
            urls.retain(|u| {
                after.is_none_or(|a| u.as_str() > a) && last.is_none_or(|p| u.as_str() > p)
            });
            leader.pending = VecDeque::from(urls);
            leader.exhausted = next.is_none();
            leader.next_token = next;
        }
        while leaders.iter().all(|l| !l.pending.is_empty() || l.exhausted) {
            let Some(min_url) = leaders
                .iter()
                .filter_map(|l| l.pending.front())
                .min()
                .cloned()
            else {
                return Ok(ListQueuesResp {
                    queue_urls: out,
                    next_token: None,
                });
            };
            if out.len() == want {
                return Ok(ListQueuesResp {
                    next_token: emit_token.then(|| out.last().cloned()).flatten(),
                    queue_urls: out,
                });
            }
            for l in &mut leaders {
                if l.pending.front() == Some(&min_url) {
                    l.pending.pop_front();
                }
            }
            out.push(min_url);
            if out.len() == want && !emit_token {
                return Ok(ListQueuesResp {
                    queue_urls: out,
                    next_token: None,
                });
            }
        }
    }
}
