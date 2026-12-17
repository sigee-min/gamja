//! Multi-seed leader-redirect RPC transport, quorum failover, and keep-alive consensus RPCs.

use super::{
    ControllerClient, MAX_CTRL_REPLY_BYTES,
    delivery::{Replay, SeedEvent, deliver},
};
use crate::control::RouteTarget;
use crate::{
    bootstrap::parse_https_origin,
    rpc::{http_ctrl::HttpCtrlClient, http_json::decode_domain_error},
};
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, LeaderRedirect, ReadIndexReply,
        ReadIndexRequest, VoteReply, VoteRequest,
    },
    replication::{ReplicateReply, ReplicatedBatch},
};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::time::Duration;

/// Flyweight keep-alive mTLS client for direct peer-to-peer `gamja-controller` consensus RPCs.
///
/// Parses the mTLS PEM bundle once on construction into a shared [`HttpCtrlClient`] and reuses
/// its sharded HTTP/1.1 keep-alive connection pool across `request_vote`, `consensus_heartbeat`,
/// and `replicate_batch` RPCs without per-RPC PEM parsing or TLS handshakes.
#[derive(Clone)]
pub struct ConsensusPeerClient {
    http: HttpCtrlClient,
}

impl ConsensusPeerClient {
    /// Construct a keep-alive consensus peer client from `(ca_pem, cert_pem, key_pem)`.
    pub fn new(ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> Result<Self> {
        let http = build_mtls_http_client(ca_pem, cert_pem, key_pem)?;
        Ok(Self { http })
    }

    /// Direct single-peer consensus vote RPC used between `gamja-controller` peers.
    pub fn request_vote(
        &self,
        peer_origin: &str,
        req: &VoteRequest,
        timeout: Duration,
    ) -> Result<VoteReply> {
        self.post_json(peer_origin, ctrl_route!(ConsensusVote), req, timeout)
    }

    /// Direct single-peer consensus heartbeat RPC used between `gamja-controller` peers.
    pub fn consensus_heartbeat(
        &self,
        peer_origin: &str,
        req: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        self.post_json(peer_origin, ctrl_route!(ConsensusHeartbeat), req, timeout)
    }

    /// Direct follower-to-leader ReadIndex RPC using the same keep-alive peer client.
    pub fn read_index(
        &self,
        peer_origin: &str,
        req: &ReadIndexRequest,
        timeout: Duration,
    ) -> Result<ReadIndexReply> {
        self.post_json(peer_origin, ctrl_route!(ConsensusReadIndex), req, timeout)
    }

    /// Direct single-peer controller quorum log replication RPC over `:7443` HTTPS mTLS.
    pub fn replicate_batch(
        &self,
        peer_origin: &str,
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply> {
        self.post_json(peer_origin, ctrl_route!(ConsensusReplicate), batch, timeout)
    }

    fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        peer_origin: &str,
        route: RouteTarget,
        req: &Req,
        timeout: Duration,
    ) -> Result<Resp> {
        let origin = normalize_origin(peer_origin)?;
        let payload = serde_json::to_vec(req).map_err(Error::backend)?;
        let resp =
            self.http
                .post_json(&origin, route.path, payload, MAX_CTRL_REPLY_BYTES, timeout)?;
        if resp.status != 200 {
            return Err(decode_domain_error(resp.status, &resp.body));
        }
        serde_json::from_slice(&resp.body)
            .map_err(|_| Error::Corruption("invalid consensus JSON reply".into()))
    }
}

impl ControllerClient {
    /// JSON controller request using the route's canonical path and replay semantics.
    pub(crate) fn call_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        route: RouteTarget,
        req: &Req,
        timeout_override: Option<Duration>,
    ) -> Result<Resp> {
        self.request_json(route.path, req, timeout_override, route.replay)
    }

    /// Empty-body JSON controller request (`{}`) using the route's canonical path and replay semantics.
    pub(crate) fn call_json_empty<Resp: DeserializeOwned>(
        &self,
        route: RouteTarget,
    ) -> Result<Resp> {
        self.call_json(route, &serde_json::json!({}), None)
    }

    /// Mutating controller request carrying an explicit client idempotency `request_id`.
    pub(crate) fn call_json_with_request_id<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        route: RouteTarget,
        req: &Req,
        request_id: &str,
        timeout_override: Option<Duration>,
    ) -> Result<Resp> {
        contracts::controller::validate_request_id(request_id)?;
        let mut val = serde_json::to_value(req).map_err(Error::backend)?;
        let obj = val.as_object_mut().ok_or_else(|| {
            Error::InvalidArgument("request_id requires a JSON object payload".into())
        })?;
        obj.insert(
            contracts::controller::REQUEST_ID_JSON_FIELD.to_owned(),
            serde_json::Value::String(request_id.to_owned()),
        );
        let payload = serde_json::to_vec(&val).map_err(Error::backend)?;
        self.request_payload(route.path, payload, timeout_override, route.replay)
    }

    fn request_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
        timeout_override: Option<Duration>,
        replay: Replay,
    ) -> Result<Resp> {
        let payload = serde_json::to_vec(req).map_err(Error::backend)?;
        self.request_payload(path, payload, timeout_override, replay)
    }

    pub(super) fn ordered_seeds_and_http(&self) -> (HttpCtrlClient, Vec<String>, Duration) {
        let guard = self.inner.read();
        let mut order = Vec::with_capacity(guard.seeds.len() + 1);
        if let Some(leader) = &guard.preferred_leader {
            order.push(leader.clone());
        }
        for seed in &guard.seeds {
            if !order.contains(seed) {
                order.push(seed.clone());
            }
        }
        (guard.http.clone(), order, guard.timeout)
    }

    fn request_payload<Resp: DeserializeOwned>(
        &self,
        path: &str,
        payload: Vec<u8>,
        timeout_override: Option<Duration>,
        replay: Replay,
    ) -> Result<Resp> {
        let (http, order, base_timeout) = self.ordered_seeds_and_http();
        let timeout = timeout_override.unwrap_or(base_timeout);
        let body = deliver(
            order,
            replay,
            |origin| http.post_json(origin, path, payload.clone(), MAX_CTRL_REPLY_BYTES, timeout),
            |event| match event {
                SeedEvent::Answered(origin) | SeedEvent::Redirected(origin) => {
                    self.set_preferred(origin.to_owned())
                }
                SeedEvent::Failed(origin) => self.clear_preferred_if(origin),
            },
        )?;
        serde_json::from_slice(&body)
            .map_err(|_| Error::Corruption("invalid controller JSON reply".into()))
    }

    pub(super) fn set_preferred(&self, origin: String) {
        self.inner.write().preferred_leader = Some(origin);
    }

    pub(super) fn clear_preferred_if(&self, origin: &str) {
        let mut guard = self.inner.write();
        if guard.preferred_leader.as_deref() == Some(origin) {
            guard.preferred_leader = None;
        }
    }
}

pub(super) fn build_mtls_http_client(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<HttpCtrlClient> {
    let tls = pki::tls::client(ca_pem, cert_pem, key_pem)?;
    Ok(HttpCtrlClient::new(tls.http_config))
}

pub(super) fn normalize_seeds(seeds: &[String]) -> Result<Vec<String>> {
    if seeds.is_empty() {
        return Err(Error::InvalidArgument(
            "controller client requires at least one seed URL".into(),
        ));
    }
    let mut out = Vec::with_capacity(seeds.len());
    for raw in seeds {
        let normalized = normalize_origin(raw)?;
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn normalize_origin(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let with_scheme = if trimmed.starts_with("https://") {
        trimmed.to_owned()
    } else if !trimmed.contains("://") {
        format!("https://{trimmed}")
    } else {
        return Err(Error::InvalidArgument(
            "controller seed URL must use https://".into(),
        ));
    };
    parse_https_origin(&with_scheme)?;
    Ok(with_scheme)
}

pub(super) fn extract_redirect_target(
    header_leader: Option<String>,
    body: &[u8],
) -> Option<String> {
    if let Ok(redirect) = serde_json::from_slice::<LeaderRedirect>(body)
        && let Some(addr) = redirect.leader_addr
        && let Ok(norm) = normalize_origin(&addr)
    {
        return Some(norm);
    }
    header_leader.and_then(|h| normalize_origin(&h).ok())
}

