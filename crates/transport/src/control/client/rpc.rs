//! Multi-seed leader-redirect RPC transport, quorum failover, and keep-alive consensus RPCs.

use super::{
    ControllerClient, MAX_CTRL_REPLY_BYTES,
    delivery::{Replay, SeedEvent, deliver},
};
use crate::{
    bootstrap::parse_https_origin,
    rpc::{http_ctrl::HttpCtrlClient, http_json::decode_domain_error},
};
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, ControllerRoute, LeaderRedirect,
        ReadIndexReply, ReadIndexRequest, VoteReply, VoteRequest,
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
        self.post_json(peer_origin, ControllerRoute::ConsensusVote, req, timeout)
    }

    /// Direct single-peer consensus heartbeat RPC used between `gamja-controller` peers.
    pub fn consensus_heartbeat(
        &self,
        peer_origin: &str,
        req: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        self.post_json(
            peer_origin,
            ControllerRoute::ConsensusHeartbeat,
            req,
            timeout,
        )
    }

    /// Direct follower-to-leader ReadIndex RPC using the same keep-alive peer client.
    pub fn read_index(
        &self,
        peer_origin: &str,
        req: &ReadIndexRequest,
        timeout: Duration,
    ) -> Result<ReadIndexReply> {
        self.post_json(
            peer_origin,
            ControllerRoute::ConsensusReadIndex,
            req,
            timeout,
        )
    }

    /// Direct single-peer controller quorum log replication RPC over `:7443` HTTPS mTLS.
    pub fn replicate_batch(
        &self,
        peer_origin: &str,
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply> {
        self.post_json(
            peer_origin,
            ControllerRoute::ConsensusReplicate,
            batch,
            timeout,
        )
    }

    fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        peer_origin: &str,
        route: ControllerRoute,
        req: &Req,
        timeout: Duration,
    ) -> Result<Resp> {
        let origin = normalize_origin(peer_origin)?;
        let payload = serde_json::to_vec(req).map_err(Error::backend)?;
        let resp = self.http.post_json(
            &origin,
            route.path(),
            payload,
            MAX_CTRL_REPLY_BYTES,
            timeout,
        )?;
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
        route: ControllerRoute,
        req: &Req,
        timeout_override: Option<Duration>,
    ) -> Result<Resp> {
        self.request_json(route.path(), req, timeout_override, route.replay())
    }

    /// Empty-body JSON controller request (`{}`) using the route's canonical path and replay semantics.
    pub(crate) fn call_json_empty<Resp: DeserializeOwned>(
        &self,
        route: ControllerRoute,
    ) -> Result<Resp> {
        self.call_json(route, &serde_json::json!({}), None)
    }

    /// Mutating controller request carrying an explicit client idempotency `request_id`.
    pub(crate) fn call_json_with_request_id<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        route: ControllerRoute,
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
        self.request_payload(route.path(), payload, timeout_override, route.replay())
    }

    #[cfg(test)]
    pub(crate) fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        req: &Req,
        timeout_override: Option<Duration>,
    ) -> Result<Resp> {
        self.request_json(path, req, timeout_override, Replay::AtMostOnce)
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

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicatedEntry};
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, header::CONTENT_LENGTH, service::service_fn};
    use hyper_util::rt::TokioIo;
    use model::ChunkId;
    use pki::PeerRole;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::net::TcpListener;

    #[test]
    fn consensus_peer_client_reuses_keepalive_mtls_connection_across_rpcs() -> Result<()> {
        let pair = crate::tests::mtls_pair(
            "consensus-keepalive-test",
            PeerRole::Controller,
            PeerRole::Controller,
        )?;
        let acceptor =
            pki::tls::server_with_client_auth(&pair.srv_cert, &pair.srv_key, &pair.ca_pem, true)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let accepts = Arc::new(AtomicUsize::new(0));
        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let accepts_c = Arc::clone(&accepts);
        let calls_c = Arc::clone(&rpc_calls);
        let port = rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let (stream, _) = streaming::net::accept_resilient(&listener).await;
                    accepts_c.fetch_add(1, Ordering::SeqCst);
                    let acc = acceptor.clone();
                    let calls = Arc::clone(&calls_c);
                    tokio::spawn(async move {
                        if let Ok(tls) = acc.accept(stream).await {
                            let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                                let calls = Arc::clone(&calls);
                                async move {
                                    let path = req.uri().path().to_owned();
                                    let _ = req
                                        .into_body()
                                        .collect()
                                        .await
                                        .map_err(std::io::Error::other)?;
                                    calls.fetch_add(1, Ordering::SeqCst);
                                    let (status, body) = match path.as_str() {
                                        "/v1/ctrl/consensus/vote" => (
                                            200,
                                            serde_json::to_vec(&VoteReply {
                                                term: AuthorityTerm(3),
                                                granted: true,
                                            })
                                            .unwrap(),
                                        ),
                                        "/v1/ctrl/consensus/heartbeat" => (
                                            200,
                                            serde_json::to_vec(&ConsensusHeartbeatReply {
                                                term: AuthorityTerm(3),
                                                durable_order: 42,
                                                durable_term: AuthorityTerm(3),
                                            })
                                            .unwrap(),
                                        ),
                                        "/v1/ctrl/consensus/replicate" => (
                                            200,
                                            serde_json::to_vec(&ReplicateReply::Accepted {
                                                term: AuthorityTerm(3),
                                                durable_order: 43,
                                            })
                                            .unwrap(),
                                        ),
                                        _ => (404, b"{}".to_vec()),
                                    };
                                    Response::builder()
                                        .status(status)
                                        .header(CONTENT_LENGTH, body.len().to_string())
                                        .body(Full::new(Bytes::from(body)))
                                        .map_err(std::io::Error::other)
                                }
                            });
                            let _ = crate::http_server::hardened_http1_builder()
                                .keep_alive(true)
                                .serve_connection(TokioIo::new(tls), svc)
                                .await;
                        }
                    });
                }
            });
            port
        });

        let origin = format!("https://127.0.0.1:{port}");
        let timeout = Duration::from_secs(5);
        let client = ConsensusPeerClient::new(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?;

        let gid = ReplicaGroupId([7u8; 16]);
        let rid = ReplicaId([1u8; 16]);
        let vote = client.request_vote(
            &origin,
            &VoteRequest {
                group: gid,
                term: AuthorityTerm(3),
                candidate: rid,
                last_order: 0,
                last_term: AuthorityTerm::ZERO,
            },
            timeout,
        )?;
        assert_eq!(vote.term, AuthorityTerm(3));
        assert!(vote.granted);

        for _ in 0..4 {
            let hb = client.consensus_heartbeat(
                &origin,
                &ConsensusHeartbeat {
                    group: gid,
                    term: AuthorityTerm(3),
                    leader: rid,
                    leader_commit: 42,
                    leader_commit_term: AuthorityTerm(3),
                    leader_addr: origin.clone(),
                },
                timeout,
            )?;
            assert_eq!(hb.durable_order, 42);
        }

        let payload = Bytes::from_static(b"entry-payload");
        let rep = client.replicate_batch(
            &origin,
            &ReplicatedBatch {
                group: gid,
                term: AuthorityTerm(3),
                leader: rid,
                prev_order: 42,
                prev_term: AuthorityTerm(3),
                entry_term: AuthorityTerm(3),
                leader_commit: 42,
                entries: vec![ReplicatedEntry {
                    shard_id: 0,
                    order: 43,
                    epoch: 3,
                    origin_incarnation: [9u8; 16],
                    origin_sequence: 1,
                    mutation: vec![1, 2, 3],
                    payload_hash: ChunkId::from_bytes(&payload),
                    payload,
                }],
            },
            timeout,
        )?;
        assert_eq!(
            rep,
            ReplicateReply::Accepted {
                term: AuthorityTerm(3),
                durable_order: 43,
            }
        );

        assert_eq!(rpc_calls.load(Ordering::SeqCst), 6);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "all 6 sequential consensus RPCs must reuse one keep-alive mTLS connection"
        );
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum MockReply {
        Ok,
        OutcomeUnknown503,
        DropPostSend,
        RedirectTo(&'static str),
    }

    fn spawn_mock_controller(
        rt: &tokio::runtime::Runtime,
        acceptor: tokio_rustls::TlsAcceptor,
        mode: MockReply,
        hits: Arc<AtomicUsize>,
        redirect_target: Option<String>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let handle = tokio::spawn(async move {
                loop {
                    let (stream, _) = streaming::net::accept_resilient(&listener).await;
                    let acc = acceptor.clone();
                    let hits = Arc::clone(&hits);
                    let redirect_target = redirect_target.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acc.accept(stream).await else {
                            return;
                        };
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let hits = Arc::clone(&hits);
                            let redirect_target = redirect_target.clone();
                            async move {
                                let _ = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map_err(std::io::Error::other)?;
                                hits.fetch_add(1, Ordering::SeqCst);
                                match mode {
                                    MockReply::Ok => {
                                        let body = br#"{"ok":true}"#.to_vec();
                                        Response::builder()
                                            .status(200)
                                            .header(CONTENT_LENGTH, body.len().to_string())
                                            .body(Full::new(Bytes::from(body)))
                                            .map_err(std::io::Error::other)
                                    }
                                    MockReply::OutcomeUnknown503 => {
                                        let (status, body) =
                                            crate::rpc::http_json::encode_domain_error(
                                                &Error::outcome_unknown("staged, no quorum"),
                                            );
                                        Response::builder()
                                            .status(status)
                                            .header(CONTENT_LENGTH, body.len().to_string())
                                            .body(Full::new(Bytes::from(body)))
                                            .map_err(std::io::Error::other)
                                    }
                                    MockReply::DropPostSend => {
                                        Err(std::io::Error::other("drop post-send"))
                                    }
                                    MockReply::RedirectTo(fallback) => {
                                        let addr =
                                            redirect_target.unwrap_or_else(|| fallback.to_owned());
                                        let body = serde_json::to_vec(&LeaderRedirect {
                                            leader_id: None,
                                            leader_addr: Some(addr),
                                            term: AuthorityTerm(5),
                                            message: "not leader".into(),
                                        })
                                        .unwrap();
                                        Response::builder()
                                            .status(421)
                                            .header(CONTENT_LENGTH, body.len().to_string())
                                            .body(Full::new(Bytes::from(body)))
                                            .map_err(std::io::Error::other)
                                    }
                                }
                            }
                        });
                        let _ = crate::http_server::hardened_http1_builder()
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    });
                }
            });
            (format!("https://127.0.0.1:{port}"), handle)
        })
    }

    #[test]
    fn controller_client_post_json_failover_safety_across_mtls_replicas() -> Result<()> {
        let pair = crate::tests::mtls_pair(
            "ctrl-failover-safety",
            PeerRole::Controller,
            PeerRole::Controller,
        )?;
        let acceptor =
            pki::tls::server_with_client_auth(&pair.srv_cert, &pair.srv_key, &pair.ca_pem, true)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        // 1. Replica 1 returns 503 OutcomeUnknown -> post_json MUST NOT fail over to Replica 2.
        let hits_r1 = Arc::new(AtomicUsize::new(0));
        let hits_r2 = Arc::new(AtomicUsize::new(0));
        let (r1, h1) = spawn_mock_controller(
            &rt,
            acceptor.clone(),
            MockReply::OutcomeUnknown503,
            Arc::clone(&hits_r1),
            None,
        );
        let (r2, h2) = spawn_mock_controller(
            &rt,
            acceptor.clone(),
            MockReply::Ok,
            Arc::clone(&hits_r2),
            None,
        );
        let client = ControllerClient::connect_mtls(
            vec![r1, r2.clone()],
            &pair.ca_pem,
            &pair.cli_cert,
            &pair.cli_key,
        )?;
        let err = client
            .post_json::<_, serde_json::Value>(
                "/v1/ctrl/mutate",
                &serde_json::json!({"op": 1}),
                None,
            )
            .expect_err("503 OutcomeUnknown must stay sticky and never fail over");
        assert!(matches!(err, Error::OutcomeUnknown(_)), "{err:?}");
        assert_eq!(hits_r1.load(Ordering::SeqCst), 1);
        assert_eq!(hits_r2.load(Ordering::SeqCst), 0);
        h1.abort();

        // 2. Replica 1 drops connection post-send -> post_json MUST NOT fail over to Replica 2.
        let hits_drop = Arc::new(AtomicUsize::new(0));
        let (r_drop, h_drop) = spawn_mock_controller(
            &rt,
            acceptor.clone(),
            MockReply::DropPostSend,
            Arc::clone(&hits_drop),
            None,
        );
        let client_drop = ControllerClient::connect_mtls(
            vec![r_drop, r2.clone()],
            &pair.ca_pem,
            &pair.cli_cert,
            &pair.cli_key,
        )?;
        let err = client_drop
            .post_json::<_, serde_json::Value>(
                "/v1/ctrl/mutate",
                &serde_json::json!({"op": 2}),
                None,
            )
            .expect_err("post-send drop must stay OutcomeUnknown and never fail over");
        assert!(matches!(err, Error::OutcomeUnknown(_)), "{err:?}");
        assert_eq!(hits_drop.load(Ordering::SeqCst), 1);
        assert_eq!(hits_r2.load(Ordering::SeqCst), 0);
        h_drop.abort();

        // 3. Replica 1 returns 421 NotLeader -> post_json DOES fail over to Replica 2.
        let hits_redir = Arc::new(AtomicUsize::new(0));
        let (r_redir, h_redir) = spawn_mock_controller(
            &rt,
            acceptor,
            MockReply::RedirectTo(""),
            Arc::clone(&hits_redir),
            Some(r2.clone()),
        );
        let client_redir = ControllerClient::connect_mtls(
            vec![r_redir],
            &pair.ca_pem,
            &pair.cli_cert,
            &pair.cli_key,
        )?;
        let ok: serde_json::Value =
            client_redir.post_json("/v1/ctrl/mutate", &serde_json::json!({"op": 3}), None)?;
        assert_eq!(ok["ok"], true);
        assert_eq!(hits_redir.load(Ordering::SeqCst), 1);
        assert_eq!(hits_r2.load(Ordering::SeqCst), 1);
        h_redir.abort();

        // 4. Replica 1 connection refused -> post_json DOES fail over to Replica 2.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let refused_origin = format!("https://127.0.0.1:{}", closed.local_addr().unwrap().port());
        drop(closed);
        let client_refused = ControllerClient::connect_mtls(
            vec![refused_origin, r2],
            &pair.ca_pem,
            &pair.cli_cert,
            &pair.cli_key,
        )?;
        let ok2: serde_json::Value = client_refused.call_json_with_request_id(
            ControllerRoute::AdminExecute,
            &serde_json::json!({"op": 4}),
            "req-failover-4",
            None,
        )?;
        assert_eq!(ok2["ok"], true);
        assert_eq!(hits_r2.load(Ordering::SeqCst), 2);
        h2.abort();

        Ok(())
    }
}
