#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use bytes::Bytes;
use contracts::{
    containers::{Container, Create, Directory, Kind as CK},
    controller::{AgentRecord, PeerRole, ReplicaGroupRecord},
    events::{HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry, HookUpsertRequest},
    replication::ReplicaId,
    table::*,
    test_support::{MemFiles, MemObjects, MemTable, StaticAgentTelemetry},
};
use gamja_console::{
    ConsoleAdminNode, ConsoleConfig, ConsoleUserNode,
    config::{AuthSettings, BootstrapSettings},
};
use gateway_kit::http::test_support::{ClusterTestPki, cluster_peer_http_client, spawn_http};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Response};
use model::{DatasetId, Error, Result};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    CatalogServices, ControllerHandler, ControllerHttpResponse as Chr, CreateTableRequest,
    DeleteTableRequest, DescribeTableRequest, FilesServices, ListTablesReply, ListTablesRequest,
    ListTablesScope, MultiplexServices, ObjectServices, ServerConfig, ServerHandle,
    TableDirectoryRequest, TableServices, bootstrap::write_pki_files_atomic, start_controller_tls,
    start_multiplex_tls,
};

macro_rules! ret_stub {
    {$(fn $f:ident($($a:ty),*) -> $r:ty = $v:expr;)*} => { $(fn $f(&self, $(_: $a),*) -> $r { Ok($v) })* };
}

pub fn j(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}
fn de<T: DeserializeOwned>(s: &str) -> T {
    serde_json::from_str(s).unwrap()
}
fn js<T: DeserializeOwned>(b: &[u8]) -> T {
    serde_json::from_slice(b).unwrap()
}
pub fn to_j<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap()
}

pub fn assert_subset(actual: &Value, expected: &Value) {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => e
            .iter()
            .for_each(|(k, ev)| assert_subset(a.get(k).unwrap_or(&Value::Null), ev)),
        (Value::Array(a), Value::Array(e)) => {
            assert!(
                a.len() >= e.len(),
                "array too short: {actual} vs {expected}"
            );
            a.iter().zip(e).for_each(|(av, ev)| assert_subset(av, ev));
        }
        _ => assert_eq!(actual, expected),
    }
}

pub fn http_get_raw(addr: SocketAddr, path: &str) -> Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = String::new();
    s.read_to_string(&mut raw)?;
    let st = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    Ok((
        st,
        raw.split_once("\r\n\r\n")
            .map_or_else(String::new, |(_, b)| b.into()),
    ))
}

pub fn json_http(st: u16, body: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(st)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap()
}

pub struct MemCatalog(pub Mutex<Vec<Container>>);
impl MemCatalog {
    pub fn ctr(kind: CK, name: &str, dataset: u64, slot: u32) -> Container {
        Container {
            kind,
            id: name.into(),
            name: name.into(),
            dataset,
            slot,
            revision: 1,
            read_only: false,
            creation_token: None,
        }
    }
}
impl Default for MemCatalog {
    fn default() -> Self {
        Self(Mutex::new(vec![Self::ctr(CK::Bucket, "photos", 10, 1)]))
    }
}
impl Directory for MemCatalog {
    fn containers(&self, kind: CK) -> Result<Vec<Container>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }
    fn create(&self, r: Create) -> Result<Container> {
        let mut g = self.0.lock().unwrap();
        let c = Container {
            kind: r.kind,
            id: r.name.clone(),
            name: r.name,
            dataset: 100 + g.len() as u64,
            slot: g.len() as u32 + 1,
            revision: 1,
            read_only: r.read_only,
            creation_token: None,
        };
        g.push(c.clone());
        Ok(c)
    }
    fn delete(&self, kind: CK, id: &str, _: u64) -> Result<()> {
        let mut g = self.0.lock().unwrap();
        let n = g.len();
        g.retain(|c| !(c.kind == kind && (c.id == id || c.name == id)));
        (g.len() != n).then_some(()).ok_or(Error::NotFound)
    }
    fn enter(&self, _: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

pub fn seeded_docs_vec_table() -> Arc<MemTable> {
    let mem = MemTable::new();
    let schema: TableSchema = de(
        r#"{"id":7,"name":"docs-vec","ownership":"User","key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"Number"}},"lsis":[],"gsis":[],"vector_indexes":[{"name":"emb_idx","vector_attr":"emb","dimension":128,"metric":"Cosine","quantization":"Int8Scalar","nlist":8}],"sparse_indexes":[{"name":"bm25_body","attribute":"body","metric":{"Bm25":{"k1_millis":1200,"b_millis":750}},"tokenizer":"UnicodeWordCjk2Gram"}],"payload_indexes":[{"name":"pl_tenant","attribute":"tenant","field_type":"Keyword"},{"name":"pl_tags","attribute":"tags","field_type":"TagSet"}],"multi_vector_indexes":[{"name":"mv_colbert","attribute":"tok_embs","dimensions":128,"metric":"Dot","compression":"RaBitQ4"}],"ttl":{"attr_name":"ttl","enabled":true},"throughput":{"read_capacity_units":0,"write_capacity_units":0},"created_at_ms":1700000000000,"incarnation":0,"stream_specification":null,"schema_version":0}"#,
    );
    mem.create_table(&schema).unwrap();
    Arc::new(mem)
}

pub struct VectorSearchStub {
    tables: Arc<MemTable>,
    pub compactions: Arc<Mutex<Vec<CompactVectorsReq>>>,
}

impl VectorSearchStub {
    fn new(tables: Arc<MemTable>) -> Arc<Self> {
        Arc::new(Self {
            tables,
            compactions: Arc::default(),
        })
    }

    fn first_item(&self, tid: TableId, fb: &str) -> Item {
        self.tables
            .scan(&ScanReq {
                table_id: tid,
                index_name: None,
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                limit: 1,
                exclusive_start_key: None,
                segment: 0,
                total_segments: 1,
            })
            .ok()
            .and_then(|resp| resp.items.into_iter().next())
            .unwrap_or_else(|| BTreeMap::from([("pk".into(), AttributeValue::S(fb.into()))]))
    }
}

impl VectorSearchPort for VectorSearchStub {
    ret_stub! { fn vector_query(&VectorQueryReq) -> Result<VectorQueryResp> = VectorQueryResp { hits: vec![], probed_lists: 0 }; }
    fn compact_vectors(&self, r: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        self.compactions.lock().unwrap().push(r.clone());
        Ok(CompactVectorsResp {
            compacted_vectors: 42,
            segment_bytes: 8192,
        })
    }
    fn hybrid_query(&self, r: &HybridQueryReq) -> Result<HybridQueryResp> {
        let ep = if r.payload_filter.is_some() {
            "PayloadPreFilterExact"
        } else {
            "HybridRrf"
        };
        let item = r.include_item.then(|| self.first_item(r.table_id, "doc-1"));
        let plan = if r.explain {
            format!(r#"{{"execution_path":"{ep}","estimated_candidates":24,"selectivity_bps":75}}"#)
        } else {
            "null".into()
        };
        Ok(de(&format!(
            r#"{{"items":[{{"key":{{"pk":{{"String":"doc-1"}},"sk":{{"Number":"1"}}}},"item":{},"score":0.0328,"dense_rank":1,"sparse_rank":2}}],"plan":{plan}}}"#,
            to_j(&item)
        )))
    }
    fn multi_vector_query(&self, r: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        let item = r
            .include_item
            .then(|| self.first_item(r.table_id, "doc-mv"));
        let plan = if r.explain {
            r#"{"execution_path":"MultiVectorMaxSim","estimated_candidates":16,"selectivity_bps":1000}"#
        } else {
            "null"
        };
        Ok(de(&format!(
            r#"{{"items":[{{"key":{{"pk":{{"String":"doc-mv"}},"sk":{{"Number":"2"}}}},"item":{},"score":0.914}}],"plan":{plan}}}"#,
            to_j(&item)
        )))
    }
}

impl StreamConsumerPort for VectorSearchStub {
    ret_stub! { fn poll_cdc(&PollCdcReq) -> Result<PollCdcResp> = PollCdcResp { records: vec![], high_watermark: 0, stream_generations: vec![] }; }
}

pub fn principal_hook_tag(p: &str) -> String {
    Sha256::digest(p.as_bytes())[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub type WebhookReceived = Arc<Mutex<Vec<(Option<String>, String)>>>;
pub type CapturedApRequests = Arc<Mutex<Vec<(String, String, Option<String>, String)>>>;

pub async fn start_mock_webhook_server(
    rx: WebhookReceived,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    spawn_http(false, move |_, _, req| {
        let rx = rx.clone();
        async move {
            let sig = req
                .headers()
                .get("x-gamja-signature-256")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = req.into_body().collect().await.unwrap().to_bytes();
            rx.lock()
                .unwrap()
                .push((sig, String::from_utf8_lossy(&body).into_owned()));
            Response::new(Full::new(Bytes::from_static(b"ok")))
        }
    })
    .await
}

pub async fn start_mock_autopilot_mtls_server(
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    cap: CapturedApRequests,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let acceptor = pki::tls::server_http11_mtls(cert_pem, key_pem, ca_pem).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let cap = cap.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let peer = tls_stream
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .and_then(|cert| pki::extract_peer_principal(cert.as_ref()).ok());
                let Some(peer) = peer else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| {
                        let cap = cap.clone();
                        let peer = peer.clone();
                        async move {
                            let (m, path) = (req.method().clone(), req.uri().path().to_owned());
                            if !matches!(
                                peer.role,
                                PeerRole::Console | PeerRole::Controller | PeerRole::CliAdmin
                            ) {
                                return Ok::<_, std::convert::Infallible>(json_http(
                                    403,
                                    r#"{"error":"forbidden"}"#.into(),
                                ));
                            }
                            if req.headers().contains_key(http::header::AUTHORIZATION) {
                                return Ok(json_http(
                                    400,
                                    r#"{"error":"legacy_bearer_header_forbidden"}"#.into(),
                                ));
                            }
                            let actor = req
                                .headers()
                                .get("x-gamja-actor")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            if actor.is_some() {
                                return Ok(json_http(
                                    400,
                                    r#"{"error":"forbidden_actor_header"}"#.into(),
                                ));
                            }
                            let body = String::from_utf8_lossy(
                                &req.into_body().collect().await.unwrap().to_bytes(),
                            )
                            .into_owned();
                            cap.lock().unwrap().push((
                                m.to_string(),
                                path.clone(),
                                actor.clone(),
                                body.clone(),
                            ));
                            let act = "admin";
                            let (st, out): (u16, String) = match (m, path.as_str()) {
                            (Method::GET, "/v1/autopilot/status") => (200, r#"{"configured":true,"enabled":true,"native_decision_enabled":true,"llm_enabled":true,"mode":"assisted","tier2_approval_mode":"auto_approve","circuit_breaker":{"count":0,"limit":12,"remaining":12,"tripped":false},"provider":"openai_compat","fast_model":"qwen2.5-7b","deep_model":"qwen2.5-32b","coalesce_window_secs":60,"incidents":[],"cards":[],"prescriptions":[{"prescription_id":"rx-000001","incident_id":"inc-1","rule_id":"r1","title":"Throttle","root_cause":"IO","confidence_pct":85,"tier":"tier1","recommended_action":"adjust_scrub_iops","rollback_hint":"Restore","status":"executed","audit_seq":1,"created_at_ms":1700000000000}],"prescriptions_count":1,"pending_count":0,"audit_entries":[],"audit_head_hash":"0123456789abcdef","chain_valid":true}"#.into()),
                            (Method::GET, "/v1/autopilot/prescriptions") => (200, r#"{"prescriptions":[{"prescription_id":"rx-000001","incident_id":"inc-1","rule_id":"r1","title":"Throttle","root_cause":"IO","confidence_pct":85,"tier":"tier1","recommended_action":"adjust_scrub_iops","rollback_hint":"Restore","status":"executed","audit_seq":1,"created_at_ms":1700000000000}],"total":1}"#.into()),
                            (Method::POST, "/v1/autopilot/decide") => (200, r#"{"prescription":{"prescription_id":"rx-000002","incident_id":"d1","rule_id":"r2","title":"Sub-quorum","root_cause":"Quorum","confidence_pct":94,"tier":"tier2","recommended_action":"force_failover","rollback_hint":"Step","status":"pending_approval","approval_card_id":"card-000001","audit_seq":2,"created_at_ms":1700000001000},"executed_tier1":[],"blocked_cards":[{"card_id":"card-000001"}],"suppressed_by_maintenance":false}"#.into()),
                            (Method::POST, "/v1/autopilot/tickets") => (200, r#"{"configured":true,"outcome":{"Completed":{"blocked_cards":[{"card_id":"card-000001"}]}},"pending_count":1,"chain_valid":true}"#.into()),
                            (Method::POST, "/v1/autopilot/ask") => (200, r#"{"configured":true,"mode":"enabled","model_used":"qwen2.5-7b","escalated_to_deep":false,"steps_taken":2,"step_cap_reached":false,"answer":"Standalone gamja-autopilot diagnosed NVMe queue depth.","rejected_forbidden_tools":[],"blocked_cards":[],"scrub_report":{"total_redactions":1}}"#.into()),
                            (Method::POST, "/v1/autopilot/approvals/card-000001/approve") => (200, format!(r#"{{"card":{{"card_id":"card-000001","status":"approved","decided_by":"{act}"}},"execution_result":"approved","chain_valid":true}}"#)),
                            (Method::POST, "/v1/autopilot/approvals/card-000002/reject") => (200, format!(r#"{{"card":{{"card_id":"card-000002","status":"rejected","decided_by":"{act}"}},"chain_valid":true}}"#)),
                            (Method::POST, "/v1/autopilot/mode") => match serde_json::from_str::<Value>(&body).unwrap_or_default()["mode"].as_str().unwrap_or("auto_approve") {
                                m @ ("auto_approve" | "advisory" | "manual_only") => (200, format!(r#"{{"tier2_approval_mode":"{m}","circuit_breaker":{{"count":1,"limit":12,"remaining":11,"tripped":false}}}}"#)),
                                _ => (400, r#"{"error":"invalid"}"#.into()),
                            },
                            _ => (404, r#"{"error":"not_found"}"#.into()),
                        };
                            Ok(json_http(st, out))
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(hyper_util::rt::TokioIo::new(tls_stream), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

pub struct Session {
    pub client: EdgeHttpClient,
    pub origin: String,
    pub cookie: String,
    pub csrf: String,
    pub principal: String,
    pub access_key_id: Option<String>,
    pub session_token: Option<String>,
}
impl Session {
    /// Fresh unauthenticated `PeerRole::Edge` client (the console listener only admits edge).
    pub fn anon() -> EdgeHttpClient {
        edge_client()
    }
    fn from_info(client: EdgeHttpClient, origin: &str, cookie: String, info: Value) -> Self {
        let (csrf, principal) = (
            info["csrf_token"].as_str().unwrap().into(),
            info["principal"].as_str().unwrap_or("admin").into(),
        );
        Self {
            client,
            origin: origin.into(),
            cookie,
            csrf,
            principal,
            access_key_id: None,
            session_token: None,
        }
    }
    pub async fn login_oidc(h: &TlsClusterHarness) -> Result<Self> {
        use transport::http_client::{HttpClient, HttpRequest};
        let cookie_name = contracts::headers::CONSOLE_SESSION_COOKIE;
        let auth = h.node.user.authority().unwrap();
        let login = auth.oidc_start().await?;
        let redirect = HttpClient::new(Default::default())?
            .send(HttpRequest::get(login.authorization_url))
            .await
            .unwrap();
        assert_eq!(redirect.status, 302);
        let params: std::collections::BTreeMap<_, _> =
            url::Url::parse(redirect.headers["location"].to_str().unwrap())
                .unwrap()
                .query_pairs()
                .into_owned()
                .collect();
        let session = auth
            .oidc_callback(&params["state"], &params["code"], &login.pending_cookie)
            .await?;
        Ok(Session {
            client: Session::anon(),
            origin: h.origin.clone(),
            cookie: format!("{cookie_name}={}", session.cookie),
            csrf: session.csrf_token,
            principal: session.principal,
            access_key_id: None,
            session_token: None,
        })
    }

    pub async fn login_web_identity_role(
        h: &TlsClusterHarness,
        role_arn: &str,
        jwt: &str,
        principal: &str,
    ) -> Self {
        let auth = h.node.authority().unwrap();
        let (identity, token_exp) = auth.verify_external_workload_token(jwt).await.unwrap();
        let creds = auth
            .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified: None,
                role_arn,
                session_name: principal,
                duration_seconds: Some(3600),
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await
            .unwrap()
            .credentials;
        Self {
            client: Self::anon(),
            origin: h.origin.clone(),
            cookie: String::new(),
            csrf: String::new(),
            principal: principal.into(),
            access_key_id: Some(creds.access_key_id),
            session_token: Some(creds.session_token),
        }
    }
    fn cookies(r: &transport::http_client::HttpResponse) -> Vec<String> {
        r.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.split(';').next().unwrap().into())
            .collect()
    }
    pub async fn login_local(origin: &str, pw: &str) -> Self {
        let c = Self::anon();
        let r = c
            .send(
                transport::http_client::HttpRequest::post(format!("{origin}/auth/local/login"))
                    .header("Origin", origin)
                    .unwrap()
                    .header("content-type", "application/json")
                    .unwrap()
                    .body(format!(r#"{{"username":"admin","password":"{pw}"}}"#)),
            )
            .await
            .unwrap();
        assert_eq!(r.status, 200);
        let ck = Self::cookies(&r).remove(0);
        Self::from_info(c, origin, ck, r.json().unwrap())
    }
    pub async fn req(
        &self,
        m: transport::http_client::Method,
        path: &str,
        origin: Option<&str>,
        csrf: Option<&str>,
        body: Option<&str>,
    ) -> transport::http_client::HttpResponse {
        self.request(m, path, origin, csrf, &[], body.map(str::as_bytes))
            .await
    }

    async fn request(
        &self,
        m: transport::http_client::Method,
        path: &str,
        origin: Option<&str>,
        csrf: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> transport::http_client::HttpResponse {
        let mut r = transport::http_client::HttpRequest::new(m, route_url(&self.origin, path));
        if let Some(ref ak) = self.access_key_id {
            r = r.header("Authorization", &format!("Bearer {ak}")).unwrap();
            if let Some(ref tok) = self.session_token {
                r = r.header("X-Amz-Security-Token", tok).unwrap();
            }
        } else {
            r = r.header("Cookie", &self.cookie).unwrap();
        }
        if let Some(o) = origin {
            r = r.header("Origin", o).unwrap();
        }
        if let Some(c) = csrf {
            r = r.header("X-CSRF-Token", c).unwrap();
        }
        for &(k, v) in extra {
            r = r.header(k, v).unwrap();
        }
        if let Some(b) = body {
            r = r
                .header("Content-Type", "application/json")
                .unwrap()
                .body(b.to_vec());
        }
        self.client.send(r).await.unwrap()
    }
    pub async fn send(
        &self,
        m: transport::http_client::Method,
        p: &str,
        b: Option<&str>,
    ) -> transport::http_client::HttpResponse {
        self.req(m, p, Some(&self.origin), Some(&self.csrf), b)
            .await
    }
    pub async fn get(&self, p: &str) -> transport::http_client::HttpResponse {
        self.send(transport::http_client::Method::GET, p, None)
            .await
    }
    pub async fn post(&self, p: &str, b: &str) -> transport::http_client::HttpResponse {
        self.send(transport::http_client::Method::POST, p, Some(b))
            .await
    }
    async fn req_j(&self, m: transport::http_client::Method, p: &str, b: Option<&str>) -> Value {
        let r = self.send(m.clone(), p, b).await;
        let (s, t) = (r.status, r.text().unwrap());
        assert_eq!(s, 200, "{m} {p}: {t}");
        j(t)
    }
    pub async fn get_j(&self, p: &str) -> Value {
        self.req_j(transport::http_client::Method::GET, p, None)
            .await
    }
    pub async fn post_j(&self, p: &str, b: &str) -> Value {
        self.req_j(transport::http_client::Method::POST, p, Some(b))
            .await
    }
    pub async fn post_raw(&self, p: &str, o: Option<&str>, c: Option<&str>, b: &str) -> u16 {
        self.req(transport::http_client::Method::POST, p, o, c, Some(b))
            .await
            .status
            .as_u16()
    }
    pub async fn run_cases(&self, spec: &str) {
        for line in spec.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut p = line.split(" | ");
            let (m, path) = p.next().unwrap().split_once(' ').unwrap();
            let codes: Vec<u16> = p
                .next()
                .unwrap()
                .split('|')
                .map(|c| c.parse().unwrap())
                .collect();
            let r = self
                .send(
                    m.parse().unwrap(),
                    path,
                    p.next().filter(|s| !s.is_empty() && *s != "-"),
                )
                .await;
            let (st, txt) = (r.status.as_u16(), r.text().unwrap());
            assert!(
                codes.contains(&st),
                "{m} {path}: got {st}, expected {codes:?}: {txt}"
            );
            if let Some(e) = p.next().filter(|s| !s.is_empty()) {
                assert_subset(&j(txt), &j(e));
            }
        }
    }
}

/// Process-wide cluster PKI shared by every harness: console, agent, controller and autopilot
/// leaves plus the `PeerRole::Edge` client that drives the console's cluster mTLS listener.
static CLUSTER_PKI: std::sync::LazyLock<ClusterTestPki> =
    std::sync::LazyLock::new(ClusterTestPki::new);

pub fn cluster_ca_pem() -> Vec<u8> {
    CLUSTER_PKI.ca_pem().as_bytes().to_vec()
}

/// Issue a cluster `role` leaf `(cert_pem, key_pem)` (`localhost` / `127.0.0.1` SANs).
pub fn cluster_leaf(role: PeerRole, node_id: &str) -> (Vec<u8>, Vec<u8>) {
    CLUSTER_PKI.leaf_bytes(role, node_id)
}

/// HTTP/1.1 `PeerRole::Edge` mTLS client for the console listener (`https://` origins).
/// Declares HTTPS client ingress (`x-forwarded-proto: https`) on every request unless the
/// caller overrides it, matching the `gamja-edge` forwarding hop pinned by #989.
#[derive(Clone)]
pub struct EdgeHttpClient(transport::http_client::HttpClient);

impl EdgeHttpClient {
    pub async fn send(
        &self,
        mut req: transport::http_client::HttpRequest,
    ) -> std::result::Result<
        transport::http_client::HttpResponse,
        transport::http_client::HttpClientError,
    > {
        if !req.headers.contains_key("x-forwarded-proto") {
            req = req.header("x-forwarded-proto", "https").unwrap();
        }
        self.0.send(req).await
    }
}

/// HTTP/1.1 `PeerRole::Edge` mTLS client for the console listener (`https://` origins).
pub fn edge_client() -> EdgeHttpClient {
    let (cert, key) = cluster_leaf(PeerRole::Edge, "edge-test");
    EdgeHttpClient(cluster_peer_http_client(&cert, &key, &cluster_ca_pem()))
}

/// `PeerRole::Edge` cluster TLS slot for raw HTTP/2 connections to the console listener.
pub fn edge_slot() -> gateway_kit::http::ClusterTlsSlot {
    CLUSTER_PKI.slot(PeerRole::Edge, "edge-h2-test")
}

/// User-portal node address per public origin: both console binaries share one public origin
/// (as behind the production ingress) and [`route_url`] sends User Portal paths to the user node.
static USER_NODES: std::sync::LazyLock<Mutex<BTreeMap<String, SocketAddr>>> =
    std::sync::LazyLock::new(|| Mutex::new(BTreeMap::new()));

/// `true` for paths the ingress routes to `gamja-console-user`.
pub fn is_user_portal_path(path: &str) -> bool {
    path.starts_with("/console/api/user/")
        || path.starts_with("/console/user/")
        || path.starts_with("/auth/v1/denials/")
}

/// Resolve `path` under `origin` to the serving binary: User Portal paths go to the user node,
/// everything else to the admin node bound at `origin`.
pub fn route_url(origin: &str, path: &str) -> String {
    if is_user_portal_path(path)
        && let Some(addr) = USER_NODES.lock().unwrap().get(origin)
    {
        return format!("https://{addr}{path}");
    }
    format!("{origin}{path}")
}

/// Both console binaries composed over one bootstrap, sharing a public origin.
pub struct ConsoleNodes {
    pub admin: ConsoleAdminNode,
    pub user: ConsoleUserNode,
}

impl ConsoleNodes {
    pub fn authority(&self) -> Option<&Arc<auth::Authority>> {
        self.admin.authority()
    }

    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self.admin.metrics_addr()
    }

    pub async fn shutdown(self) -> Result<()> {
        let origin = format!("https://{}", self.admin.http_addr());
        USER_NODES.lock().unwrap().remove(&origin);
        let user = self.user.shutdown().await;
        self.admin.shutdown().await?;
        user
    }
}

async fn start_console(
    _dir: &std::path::Path,
    pw: &str,
    metrics_bind: Option<SocketAddr>,
    with_ep: bool,
    ap_addr: Option<SocketAddr>,
    bootstrap: BootstrapSettings,
    configure_user: impl FnOnce(&mut ConsoleConfig),
) -> (ConsoleNodes, String) {
    // The public origin needs the admin's actual port before either node starts.
    // Keep this listener open and transfer it to the admin; never reserve then rebind.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    let ep = |s: &str| with_ep.then(|| format!("https://{s}.wave25.test"));
    let cfg = ConsoleConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind,
            bootstrap: Some(bootstrap),
            ..gateway_kit::BaseConfig::with_bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        },
        public_origin: origin,
        allow_insecure_loopback: true,
        interval_seconds: 1,
        s3_endpoint: ep("s3"),
        table_endpoint: ep("table"),
        registry_endpoint: ep("registry"),
        webdav_endpoint: ep("webdav"),
        autopilot_url: ap_addr.map(|a| format!("https://{a}")),
        auth: AuthSettings {
            bootstrap_admin_password: Some(pw.into()),
            ..Default::default()
        },
        ..Default::default()
    };
    let admin = ConsoleAdminNode::start_with_listener(cfg.clone(), listener)
        .await
        .unwrap();
    let origin = format!("https://{}", admin.http_addr());
    let mut user_cfg = ConsoleConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: None,
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            ..cfg.base
        },
        public_origin: origin.clone(),
        autopilot_url: None,
        ..cfg
    };
    configure_user(&mut user_cfg);
    let user = ConsoleUserNode::start(user_cfg).await.unwrap();
    USER_NODES
        .lock()
        .unwrap()
        .insert(origin.clone(), user.http_addr());
    (ConsoleNodes { admin, user }, origin)
}

pub struct DirectHarness {
    pub _dir: tempfile::TempDir,
    pub node: ConsoleNodes,
    pub rpc_server: ServerHandle,
    pub origin: String,
    pub ap_handle: Option<tokio::task::JoinHandle<()>>,
}
impl DirectHarness {
    pub async fn start(
        pw: &str,
        metrics_bind: Option<SocketAddr>,
        tables: Option<Arc<MemTable>>,
        ap_cap: Option<CapturedApRequests>,
    ) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let ca_pem = cluster_ca_pem();
        let (ac, ak) = cluster_leaf(pki::PeerRole::Agent, "direct-agent-1");
        let (cc, ck) = cluster_leaf(pki::PeerRole::Console, "console-test");
        let tls_dir = dir.path().join("direct-tls");
        write_pki_files_atomic(&tls_dir, &ca_pem, &cc, &ck)?;
        let mut sc = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        (sc.allow_console_admin, sc.max_connections) = (true, 64);
        let objs = ObjectServices::scoped()
            .with_scope("user", Arc::new(MemObjects::default()))
            .with_scope(
                "tenant:web-multipart-parts",
                Arc::new(MemObjects::default()),
            );
        let tables = tables.unwrap_or_else(|| Arc::new(MemTable::new()));
        let vec_stub = VectorSearchStub::new(tables.clone());
        let tbls = TableServices::new(tables.clone())
            .with_scan(tables.clone())
            .with_vector(vec_stub.clone())
            .with_directory(tables.clone())
            .with_stream(vec_stub)
            .with_platform_ensure(tables);
        let svcs = MultiplexServices::default()
            .with_objects(objs)
            .with_catalog(CatalogServices::new(Arc::new(MemCatalog::default())))
            .with_agent_admin(Arc::new(StaticAgentTelemetry::new(
                "direct-agent-1",
                "127.0.0.1:0",
            )))
            .with_table(tbls);
        let rpc_server = start_multiplex_tls(sc, svcs, &ac, &ak, &ca_pem)?;
        let boot = BootstrapSettings {
            node_id: Some("console-test".into()),
            agent_addr: Some(rpc_server.address().to_string()),
            tls_dir: Some(tls_dir),
            ..Default::default()
        };
        let (ap_addr, ap_handle) = if let Some(cap) = ap_cap {
            let (apc, apk) = cluster_leaf(pki::PeerRole::Autopilot, "autopilot-direct-test");
            let (addr, h) = start_mock_autopilot_mtls_server(&ca_pem, &apc, &apk, cap).await;
            (Some(addr), Some(h))
        } else {
            (None, None)
        };
        let (node, origin) =
            start_console(dir.path(), pw, metrics_bind, false, ap_addr, boot, |_| {}).await;
        Ok(Self {
            _dir: dir,
            node,
            rpc_server,
            origin,
            ap_handle,
        })
    }
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(h) = self.ap_handle.take() {
            h.abort();
            let _ = h.await;
        }
        self.node.shutdown().await?;
        self.rpc_server.shutdown()
    }
}

pub struct TlsClusterHarness {
    pub _dir: tempfile::TempDir,
    pub node: ConsoleNodes,
    pub agent_srv: ServerHandle,
    pub ctrl_srv: ServerHandle,
    pub origin: String,
    pub objects: Arc<MemObjects>,
    pub tables: Arc<MemTable>,
    pub dlq: Arc<Mutex<Vec<HookDlqEntry>>>,
    /// Controller transactional outbox served on `/v1/ctrl/events/outbox` (Console SSE source).
    pub outbox: Arc<Mutex<Vec<contracts::events::OutboxEventRecord>>>,
    pub ap_handle: Option<tokio::task::JoinHandle<()>>,
}
impl TlsClusterHarness {
    pub async fn start(pw: &str, webhook_url: Option<String>, with_ep: bool) -> Result<Self> {
        Self::start_with_autopilot(pw, webhook_url, with_ep, None).await
    }

    pub async fn start_with_autopilot(
        pw: &str,
        webhook_url: Option<String>,
        with_ep: bool,
        ap_cap: Option<CapturedApRequests>,
    ) -> Result<Self> {
        Self::start_configured(pw, webhook_url, with_ep, ap_cap, |_| {}).await
    }

    pub async fn start_configured(
        pw: &str,
        webhook_url: Option<String>,
        with_ep: bool,
        ap_cap: Option<CapturedApRequests>,
        configure_user: impl FnOnce(&mut ConsoleConfig),
    ) -> Result<Self> {
        let dir = tempfile::tempdir().unwrap();
        let ca_pem = cluster_ca_pem();
        let ((cc, ck), (ac, ak), (nc, nk)) = (
            cluster_leaf(PeerRole::Controller, "ctrl-1"),
            cluster_leaf(PeerRole::Agent, "agent-1"),
            cluster_leaf(PeerRole::Console, "console-tls"),
        );
        let pki_dir = dir.path().join("pki");
        write_pki_files_atomic(&pki_dir, &ca_pem, &nc, &nk)?;

        let (objects, tables) = (Arc::new(MemObjects::default()), Arc::new(MemTable::new()));
        let catalog = Arc::new(MemCatalog(Mutex::new(vec![
            MemCatalog::ctr(CK::Bucket, "bucket-a", 11, 1),
            MemCatalog::ctr(CK::Bucket, "bucket-b", 12, 2),
            MemCatalog::ctr(CK::Share, "share-a", 21, 3),
            MemCatalog::ctr(CK::Share, "share-b", 22, 4),
        ])));
        objects.put_bytes(DatasetId(11), "hello.txt", b"s3-obj")?;
        objects.put_bytes(DatasetId(21), "notes/v1.txt", b"file")?;

        let files = Arc::new(
            MemFiles::new(21)
                .with_export_id([2; 16])
                .with_write_batch_limit(None),
        );
        let notes = files.seed_dir(1, "notes").unwrap();
        files.seed_file(notes, "v1.txt", &[0u8; 16]).unwrap();
        let (group1, rep1) = (MemTable::GROUP_ID, ReplicaId([1; 16]));
        let mut ag_cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
        (ag_cfg.allow_console_admin, ag_cfg.max_connections) = (true, 64);
        let objs = ObjectServices::scoped()
            .with_scope("user", objects.clone())
            .with_scope(
                "tenant:web-multipart-parts",
                Arc::new(MemObjects::default()),
            )
            .with_scope("protocol:registry", Arc::new(MemObjects::default()));
        let vec_stub = VectorSearchStub::new(tables.clone());
        let tbls = TableServices::new(tables.clone())
            .with_scan(tables.clone())
            .with_vector(vec_stub.clone())
            .with_directory(tables.clone())
            .with_stream(vec_stub)
            .with_platform_ensure(tables.clone());
        let ag_svcs = MultiplexServices::default()
            .with_objects(objs)
            .with_catalog(CatalogServices::new(catalog))
            .with_files(FilesServices::single(files.clone()))
            .with_agent_admin(Arc::new(StaticAgentTelemetry::new(
                "agent-1",
                "127.0.0.1:0",
            )))
            .with_table(tbls);
        let agent_srv = start_multiplex_tls(ag_cfg, ag_svcs, &ac, &ak, &ca_pem)?;

        let hooks: Arc<Mutex<Vec<HookConfig>>> = Arc::new(Mutex::new(webhook_url.map(|u| de(&format!(r#"{{"id":"admin-global-hook","name":"Admin","preset":"webhook","url":{},"secret_masked":null,"enabled":true,"dedup_window_secs":0,"filter":{{"event_types":[],"min_severity":"info","subjects":[]}}}}"#, to_j(&u)))).into_iter().collect()));
        let dlq: Arc<Mutex<Vec<HookDlqEntry>>> = Arc::new(Mutex::new(de(
            r#"[{"incarnation":1,"entry_id":"dlq-admin","hook_id":"admin-global-hook","event":{"specversion":"1.0","id":"evt-a","source":"gamja/ctrl","type":"cluster.degraded","time_ms":1700000000000,"subject":"cluster:main","severity":"warning","data":{}},"attempts":3,"last_error":"500","last_http_status":500,"failed_at_ms":1700000000100}]"#,
        )));
        let agents_list: Vec<AgentRecord> = de(&format!(
            r#"[{{"replica_id":"{}","pool_id":"pool-a","node_id":"agent-1","rack":"rack-1","rpc_addr":"{}","role":"primary","node_state":"active","labels":{{}},"last_heartbeat_ms":1}}]"#,
            rep1.to_hex(),
            agent_srv.address()
        ));
        let groups_list: Vec<ReplicaGroupRecord> = de(&format!(
            r#"[{{"group_id":"{}","leader_replica":"{}","term":1,"members":["{}"],"erasure":null,"last_promotion_ms":1,"sub_quorum_fail_closed":false}}]"#,
            group1.to_hex(),
            rep1.to_hex(),
            rep1.to_hex()
        ));
        let (auth_cfg, shield) = (
            Arc::new(Mutex::new(
                contracts::ops::ExternalAuthRuntimeConfig::default(),
            )),
            Arc::new(Mutex::new(contracts::security_shield::ShieldStatusReply {
                policy_revision: 0_u64,
                policy: Default::default(),
                active_worm_locks: vec![],
                quarantined_principals: vec![],
                suspected_alerts_total: 0,
            })),
        );

        // The real controller persists quarantine records into `_gamja.shield.quarantine`, which
        // every binary's canonical security sync reads; the mock mirrors that write path.
        let quarantine_tid =
            contracts::table::PlatformTableClient::from_unified(Arc::clone(&tables))
                .ensure_table(&contracts::table::platform_specs::shield_quarantine_spec())?;
        let quarantine_table = Arc::clone(&tables);
        let dlq_c = dlq.clone();
        let outbox: Arc<Mutex<Vec<contracts::events::OutboxEventRecord>>> = Arc::default();
        let outbox_c = Arc::clone(&outbox);
        let ctrl_tables = Arc::clone(&tables);
        let ctrl_handler: Arc<ControllerHandler> = Arc::new(move |req| {
            let quarantine_table = Arc::clone(&quarantine_table);
            let outbox = Arc::clone(&outbox_c);
            let (agents, groups, ctrl_tables, hooks, dlq, auth_cfg, shield) = (
                agents_list.clone(),
                groups_list.clone(),
                ctrl_tables.clone(),
                hooks.clone(),
                dlq_c.clone(),
                auth_cfg.clone(),
                shield.clone(),
            );
            Box::pin(async move {
                fn ok<T: serde::Serialize>(v: &T) -> Chr {
                    Chr::json(200, serde_json::to_vec(v).unwrap())
                }
                let nf = || {
                    Chr::json(
                        404,
                        transport::http_json::encode_status_error_body(404, "not found"),
                    )
                };
                let mk_dir = |tid| PartitionDirectorySnapshot {
                    table_id: tid,
                    epoch: 1,
                    partitions: vec![PartitionRange {
                        id: PartitionId(1),
                        table_id: tid,
                        start_key: vec![],
                        end_key: None,
                        group_id: group1,
                        epoch: 1,
                    }],
                };
                let z32 = [0u8; 32];
                match req.path.as_str() {
                    "/v1/ctrl/watch-delta" => Chr::binary(200, contracts::test_support::watch_delta_snapshot_body(&req.body, 1, &agents, &groups).unwrap()),
                    "/v1/ctrl/events/outbox" => { let p: transport::control::OutboxListRequest = js(&req.body); ok(&outbox.lock().unwrap().iter().filter(|r| r.seq > p.since_seq).take(p.limit).cloned().collect::<Vec<_>>()) }
                    "/v1/ctrl/cluster/snapshot" => ok(&json!({"cluster_id":"tls-cluster","revision":1,"term":1,"committed_order":1,"applied_order":1,"leader_id":rep1,"leader_addr":"https://127.0.0.1:7443","quorum_size":1,"controllers":[],"agents":agents,"replica_groups":groups,"ca_sha256_pin":z32,"active_join_tokens":0,"issued_certs_count":3,"audit_head_seq":1,"audit_head_hash":z32,"captured_at_ms":1700000000000u64})),
                    "/v1/ctrl/tables/create" => { let p: CreateTableRequest = js(&req.body); let schema = ctrl_tables.create_table_spec(p.spec).unwrap(); ok(&json!({"schema": schema, "directory": mk_dir(schema.id)})) }
                    "/v1/ctrl/tables/describe" => { let p: DescribeTableRequest = js(&req.body); p.table_id.and_then(|id| ctrl_tables.get_table_schema(id).ok()).or_else(|| p.table_name.as_deref().and_then(|n| TableName::parse(n).ok()).and_then(|n| ctrl_tables.get_table_schema_by_name(&n).ok())).map_or_else(nf, |s| ok(&json!({"directory": mk_dir(s.id), "schema": s}))) }
                    "/v1/ctrl/tables/list" => { let p: ListTablesRequest = js(&req.body); let tables = ctrl_tables.list_tables().into_iter().filter(|s| match p.scope { ListTablesScope::UserOnly => !s.is_platform_managed(), ListTablesScope::PlatformOnly => s.is_platform_managed(), ListTablesScope::All => true }).collect(); ok(&ListTablesReply { tables, last_evaluated_table_name: None }) }
                    "/v1/ctrl/tables/delete" => { let p: DeleteTableRequest = js(&req.body); let removed = p.table_name.as_deref().and_then(|n| ctrl_tables.delete_table_by_name(n).ok()).or_else(|| p.table_id.and_then(|id| ctrl_tables.delete_table(id).ok())); match removed { Some(s) => ok(&json!({"deleted": true, "table_id": s.id, "table_name": s.name})), None => nf() } }
                    "/v1/ctrl/tables/directory" => ok(&mk_dir(js::<TableDirectoryRequest>(&req.body).table_id.unwrap_or(TableId(1)))),
                    "/v1/ctrl/hooks/list" => ok(&*hooks.lock().unwrap()),
                    "/v1/ctrl/hooks/upsert" => { let up: HookUpsertRequest = js(&req.body); let cfg = HookConfig { id: up.id, name: up.name, preset: up.preset, url: up.url, secret_masked: up.secret.as_ref().map(|s| contracts::events::mask_secret(s.expose_secret())), enabled: up.enabled, dedup_window_secs: up.dedup_window_secs, filter: up.filter }; let mut g = hooks.lock().unwrap(); if let Some(i) = g.iter().position(|h| h.id == cfg.id) { g[i] = cfg.clone(); } else { g.push(cfg.clone()); } ok(&cfg) }
                    "/v1/ctrl/hooks/delete" => { let id = js::<Value>(&req.body)["hook_id"].as_str().unwrap_or("").to_owned(); hooks.lock().unwrap().retain(|h| h.id != id); Chr::json(200, br#"{"deleted":true}"#.to_vec()) }
                    "/v1/ctrl/hooks/test" => {
                        let transport::control::HookTestRequest { hook_id, .. } = js(&req.body);
                        if !hooks.lock().unwrap().iter().any(|hook| hook.id == hook_id) {
                            return nf();
                        }
                        ok(&HookDeliveryRecord {
                            delivery_id: format!("delivery-test-{hook_id}"),
                            event_id: format!("hook-test-{hook_id}"),
                            hook_id,
                            event_type: "io.gamja.hook.test".into(),
                            status: HookDeliveryStatus::Delivered,
                            attempt: 1,
                            http_status: Some(200),
                            error: None,
                            updated_at_ms: 1_700_000_005_000,
                        })
                    }
                    "/v1/ctrl/hooks/dlq/list" => ok(&json!({"entries":&*dlq.lock().unwrap(),"next_cursor":null})),
                    "/v1/ctrl/hooks/dlq/replay" => { let id = js::<Value>(&req.body)["entry_id"].as_str().unwrap_or("").to_owned(); let mut g = dlq.lock().unwrap(); g.iter().position(|e| e.entry_id == id).map_or_else(nf, |i| { let e = g.remove(i); ok(&json!({"delivery_id":format!("deliv-{}", e.entry_id),"hook_id":e.hook_id,"event_id":e.event.id,"event_type":e.event.event_type,"status":"delivered","attempt":e.attempts+1,"http_status":200,"error":null,"updated_at_ms":1700000005000u64})) }) }
                    "/v1/ctrl/ops/quotas/list" => Chr::json(200, br#"[{"tenant_id":"bucket-a","soft_bytes":1000000,"hard_bytes":2000000,"max_iops":1000,"max_bandwidth_bps":10000000,"warn_at_pct":80}]"#.to_vec()),
                    "/v1/ctrl/ops/ilm/list" => Chr::json(200, br#"[{"policy_id":"ilm-a","dataset":"bucket-a","rules":[{"id":"expire-logs","prefix":"logs/","action":{"action":"expire","after_days":30},"enabled":true}],"updated_at_ms":1700000000000}]"#.to_vec()),
                    "/v1/ctrl/ops/auth/get" => ok(&auth_cfg.lock().unwrap().masked()),
                    "/v1/ctrl/ops/auth/runtime" => {
                        if req.peer_principal().map(|p| p.role) != Some(PeerRole::Console) {
                            Chr::json(
                                403,
                                transport::http_json::encode_status_error_body(
                                    403,
                                    "console role required",
                                ),
                            )
                        } else {
                            ok(&*auth_cfg.lock().unwrap())
                        }
                    }
                    "/v1/ctrl/ops/auth/upsert" => {
                        let up: contracts::ops::ControllerExternalAuthUpsertReq = js(&req.body);
                        let mut g = auth_cfg.lock().unwrap();
                        *g = up.merge(g.clone(), 1_700_000_000_000).unwrap();
                        ok(&g.masked())
                    }
                    "/v1/ctrl/ops/auth/scim/rotate" => {
                        let tok = "scim_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
                        let masked = contracts::events::mask_secret(tok);
                        let mut g = auth_cfg.lock().unwrap();
                        g.config.revision += 1;
                        g.config.scim.token_masked = Some(masked.clone());
                        g.scim_static_bearer_token = Some(contracts::SecretString::new(tok));
                        g.config.updated_at_ms = 1_700_000_000_001;
                        ok(&contracts::ops::ScimRotateTokenResp {
                            token: tok.into(),
                            token_masked: masked,
                        })
                    }
                    "/v1/ctrl/ops/shield/status" => ok(&*shield.lock().unwrap()),
                    "/v1/ctrl/ops/shield/policy" => { let update: contracts::security_shield::ShieldPolicyUpdate = js(&req.body);
                    let mut status = shield.lock().unwrap();
                    assert_eq!(status.policy_revision, update.expected_policy_revision);
                    status.policy_revision += 1;
                    status.policy = update.policy;
                    ok(&contracts::security_shield::ShieldPolicyReply { policy: status.policy.clone(), policy_revision: status.policy_revision }) }
                    "/v1/ctrl/ops/shield/worm/seal" => { let s: transport::SealWormRequest = js(&req.body); let now = 1_700_000_100_000u64; let lock = contracts::security_shield::WormLockRecord { lock_id: s.lock_id.unwrap_or_else(|| format!("worm-{}", s.target.base_generation)), target: s.target, retain_until_ms: s.retain_until_ms.unwrap_or(now + s.retain_secs * 1000), sealed_at_ms: s.sealed_at_ms.unwrap_or(now), sealed_by: s.sealed_by.unwrap_or_else(|| "console".into()) }; shield.lock().unwrap().active_worm_locks.push(lock.clone()); ok(&lock) }
                    "/v1/ctrl/ops/shield/worm/restore" => { let r: transport::RestoreWormRequest = js(&req.body); shield.lock().unwrap().active_worm_locks.iter().find(|l| l.lock_id == r.lock_id).cloned().map_or_else(nf, |lock| ok(&json!({"restored":true,"target_scope":r.target_scope.unwrap_or_else(|| lock.target.scope.clone()),"target_generation":r.target_generation.unwrap_or(lock.target.base_generation),"lock":lock,"restored_at_ms":1700000200000u64}))) }
                    "/v1/ctrl/ops/shield/quarantine" => { let q: transport::QuarantineRequest = js(&req.body); let rec = contracts::security_shield::QuarantinedPrincipal { target: q.target, incident_id: q.incident_id.unwrap_or_else(|| "inc-1".into()), quarantined_at_ms: 1_700_000_150_000, quarantined_by: q.quarantined_by.unwrap_or_else(|| "console".into()) }; let mut g = shield.lock().unwrap(); g.quarantined_principals.retain(|p| p.target.principal_id != rec.target.principal_id); g.quarantined_principals.push(rec.clone()); quarantine_table.transact_write(&contracts::shield::put_quarantine_record_transact(quarantine_tid, &rec, None).unwrap()).unwrap(); ok(&rec) }
                    "/v1/ctrl/ops/shield/unquarantine" => { let u: transport::UnquarantineRequest = js(&req.body); quarantine_table.transact_write(&contracts::shield::delete_quarantine_record_transact(quarantine_tid, &u.principal_id)).unwrap(); let mut g = shield.lock().unwrap(); g.quarantined_principals.iter().position(|p| p.target.principal_id == u.principal_id).map_or_else(nf, |i| ok(&json!({"unquarantined": true, "principal": g.quarantined_principals.remove(i)}))) }
                    _ => nf(),
                }
            })
        });
        let ctrl_srv = start_controller_tls(
            ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
            MultiplexServices::default().with_controller_api(ctrl_handler),
            &cc,
            &ck,
            &ca_pem,
        )?;
        let boot = BootstrapSettings {
            controller_seeds: vec![format!("https://{}", ctrl_srv.address())],
            pki_dir: Some(pki_dir),
            node_id: Some("console-tls".into()),
            ..Default::default()
        };
        let (ap_addr, ap_handle) = if let Some(cap) = ap_cap {
            let (apc, apk) = cluster_leaf(PeerRole::Autopilot, "autopilot-tls");
            let (addr, h) = start_mock_autopilot_mtls_server(&ca_pem, &apc, &apk, cap).await;
            (Some(addr), Some(h))
        } else {
            (None, None)
        };
        let (node, origin) =
            start_console(dir.path(), pw, None, with_ep, ap_addr, boot, configure_user).await;
        Ok(Self {
            _dir: dir,
            node,
            agent_srv,
            ctrl_srv,
            origin,
            objects,
            tables,
            dlq,
            outbox,
            ap_handle,
        })
    }
    pub async fn shutdown(mut self) -> Result<()> {
        if let Some(h) = self.ap_handle.take() {
            h.abort();
            let _ = h.await;
        }
        self.node.shutdown().await?;
        self.agent_srv.shutdown()?;
        self.ctrl_srv.shutdown()
    }
}
