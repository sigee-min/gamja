#![allow(clippy::unwrap_used, clippy::expect_used)]
use crate::{
    Config, OidcConfig,
    oidc::JwtAlgorithm,
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionRange, PlatformTableClient, PlatformTableEnsurePort,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http::{HeaderMap, HeaderValue};
use http_body_util::Full;
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

#[derive(Default)]
pub(crate) struct CountingMemTable {
    pub inner: MemTable,
    pub after_snapshot: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub get_calls: AtomicUsize,
    pub batch_get_calls: AtomicUsize,
    pub query_calls: AtomicUsize,
    pub scan_calls: AtomicUsize,
    pub fail_next_write: AtomicBool,
    pub fail_next_transact: AtomicBool,
    pub transact_calls: AtomicUsize,
    pub lose_next_transact_reply: AtomicBool,
    pub after_get: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    pub last_get_projection: parking_lot::Mutex<Option<String>>,
    pub last_query_projection: parking_lot::Mutex<Option<String>>,
    pub batch_get_key_counts: parking_lot::Mutex<Vec<usize>>,
    pub last_batch_get_consistent: parking_lot::Mutex<Option<bool>>,
    pub last_batch_get_projection: parking_lot::Mutex<Option<String>>,
    pub get_item_keys: parking_lot::Mutex<Vec<String>>,
}

impl CountingMemTable {
    pub fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::clone(self))
    }

    pub fn read_calls(&self) -> usize {
        self.get_calls.load(Ordering::Acquire) + self.batch_get_calls.load(Ordering::Acquire)
    }

    pub fn get_calls(&self) -> usize {
        self.get_calls.load(Ordering::Acquire)
    }

    pub fn batch_get_calls(&self) -> usize {
        self.batch_get_calls.load(Ordering::Acquire)
    }

    pub fn reset_read_counts(&self) {
        self.get_calls.store(0, Ordering::Release);
        self.batch_get_calls.store(0, Ordering::Release);
        self.batch_get_key_counts.lock().clear();
        self.get_item_keys.lock().clear();
    }

    pub fn get_calls_matching(&self, needle: &str) -> usize {
        self.get_item_keys
            .lock()
            .iter()
            .filter(|key| key.contains(needle))
            .count()
    }

    pub fn batch_get_key_counts(&self) -> Vec<usize> {
        self.batch_get_key_counts.lock().clone()
    }

    pub fn last_batch_get_consistent(&self) -> Option<bool> {
        *self.last_batch_get_consistent.lock()
    }

    pub fn last_batch_get_projection(&self) -> Option<String> {
        self.last_batch_get_projection.lock().clone()
    }

    pub fn list_calls(&self) -> usize {
        self.query_calls.load(Ordering::Acquire) + self.scan_calls.load(Ordering::Acquire)
    }

    pub fn last_get_projection(&self) -> Option<String> {
        self.last_get_projection.lock().clone()
    }

    pub fn last_query_projection(&self) -> Option<String> {
        self.last_query_projection.lock().clone()
    }
}

impl TablePort for CountingMemTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        if self.fail_next_write.swap(false, Ordering::SeqCst) {
            return Err(Error::backend_message("injected put failure"));
        }
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.get_calls.fetch_add(1, Ordering::AcqRel);
        self.get_item_keys.lock().push(format!("{:?}", req.key));
        *self.last_get_projection.lock() = req.projection_expr.clone();
        let result = self.inner.get_item(req)?;
        let hook = self.after_get.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(result)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.query_calls.fetch_add(1, Ordering::AcqRel);
        *self.last_query_projection.lock() = req.projection_expr.clone();
        self.inner.query(req)
    }
    fn batch_get_snapshot(
        &self,
        entry: &contracts::table::BatchGetTableKeys,
    ) -> Result<BatchGetResp> {
        let result = self.batch_get(&BatchGetReq {
            tables: vec![entry.clone()],
            page_bytes: None,
        })?;
        let hook = self.after_snapshot.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(result)
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.batch_get_calls.fetch_add(1, Ordering::AcqRel);
        let key_count: usize = req.tables.iter().map(|t| t.keys.len()).sum();
        self.batch_get_key_counts.lock().push(key_count);
        if let Some(first) = req.tables.first() {
            *self.last_batch_get_consistent.lock() = Some(first.consistent_read);
            *self.last_batch_get_projection.lock() = first.projection_expr.clone();
        }
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.transact_calls.fetch_add(1, Ordering::Relaxed);
        if self.fail_next_transact.swap(false, Ordering::SeqCst)
            || self.fail_next_write.swap(false, Ordering::SeqCst)
        {
            return Err(Error::backend_message("injected transact failure"));
        }
        let response = self.inner.transact_write(req)?;
        if self.lose_next_transact_reply.swap(false, Ordering::SeqCst) {
            return Err(Error::OutcomeUnknown("lost transaction reply".into()));
        }
        Ok(response)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

impl PartitionDirectoryPort for CountingMemTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.inner.is_platform_managed_table(table_id)
    }
}

impl PlatformTableEnsurePort for CountingMemTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

pub(crate) fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

pub(crate) fn loopback_cfg() -> Config {
    let mut cfg = Config::new("http://127.0.0.1:39001").unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg
}

pub(crate) fn signed_sts_headers(
    ak: &str,
    sk: &str,
    token: Option<&str>,
    body: &[u8],
) -> HeaderMap {
    let amz_date = model::time::format_amz_date_utc(model::time::now_secs());
    let payload_hash = sha256_hex(body);
    let mut pairs = vec![
        ("host", "127.0.0.1:8000"),
        (
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.as_str(),
        ),
        (contracts::headers::amz::DATE, amz_date.as_str()),
    ];
    if let Some(tok) = token {
        pairs.push((contracts::headers::amz::SECURITY_TOKEN, tok));
    }
    let auth = sign_v4(
        SigV4Credentials {
            access_key: ak,
            secret_key: sk,
            region: "us-east-1",
            service: "sts",
        },
        "POST",
        "/sts",
        "",
        &pairs,
        &amz_date,
        &payload_hash,
    );
    let mut map = HeaderMap::new();
    for (k, v) in pairs {
        map.insert(
            http::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    map.insert("authorization", HeaderValue::from_str(&auth).unwrap());
    map
}

pub(crate) struct MockOidcIdp {
    pub issuer: String,
    key: SigningKey,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for MockOidcIdp {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl MockOidcIdp {
    pub async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let jwks = json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","alg":"EdDSA","use":"sig","x":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]});
        let iss = issuer.clone();
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = streaming::net::accept_resilient(&listener).await;
                let (iss, jwks) = (iss.clone(), jwks.clone());
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (iss, jwks) = (iss.clone(), jwks.clone());
                        async move {
                            let body = match req.uri().path() {
                                "/.well-known/openid-configuration" => {
                                    json!({"issuer":iss,"authorization_endpoint":format!("{iss}/authorize"),"token_endpoint":format!("{iss}/token"),"jwks_uri":format!("{iss}/jwks"),"code_challenge_methods_supported":["S256"]})
                                }
                                "/jwks" => jwks,
                                _ => json!({}),
                            };
                            Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                Bytes::from(body.to_string()),
                            )))
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self { issuer, key, task }
    }
    pub fn sign_jwt(&self, sub: &str, groups: &[&str]) -> String {
        let now = model::time::now_secs();
        let mut h = jsonwebtoken::Header::new(JwtAlgorithm::EdDSA);
        h.kid = Some("k1".into());
        let der = self.key.to_pkcs8_der().unwrap();
        let claims: Value = json!({"iss":self.issuer,"sub":sub,"aud":"console","iat":now-1,"exp":now+600,"groups":groups});
        jsonwebtoken::encode(
            &h,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes()),
        )
        .unwrap()
    }
    pub fn oidc_config(&self) -> OidcConfig {
        let mut c = OidcConfig::new(&self.issuer, "console");
        c.allowed_algorithms = vec![JwtAlgorithm::EdDSA];
        c
    }
}
