#![forbid(unsafe_code)]
//! S3 bucket auto-index subresource (`PUT/GET/POST/DELETE /{bucket}?gamja-auto-index`)
//! with SigV4 verification and IAM authorization (`s3:PutBucketAutoIndex` / `s3:GetBucketAutoIndex`).

use crate::{
    authentication::provider::S3AuthContext,
    server::{ClientTransportMeta, State, storage_task},
};
use auth::{SigV4Request, SigV4Verifier, sigv4::SigV4ErrorKind};
use bytes::Bytes;
use contracts::{
    RequestId,
    authz::Arn,
    auto_rag::{
        AUTO_INDEX_UNSUPPORTED_TOPOLOGY_CODE, BucketAutoIndexStatus, PutBucketAutoIndexReq,
        ReconcileBucketAutoIndexResp, is_auto_index_id_conflict, is_auto_index_table_conflict,
        is_auto_index_unsupported_topology,
    },
    headers::amz,
    iam_actions::s3 as s3_act,
    validation::{MAX_CONFIG_BYTES, validate_bucket_name},
};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use hyper::body::Body as HttpBody;
use model::{Error, Result, crypto::ct_eq, encoding::percent_decode_utf8_bounded};
use s3s::Body;
use serde::Deserialize;
use serde_json::json;
use std::{pin::Pin, sync::Arc};

/// S3 query subresource key for bucket auto-index management.
pub const AUTO_INDEX_QUERY_KEY: &str = "gamja-auto-index";

/// Port implemented by `apps/gw-s3` (and in-process harnesses) to forward bucket auto-index
/// management calls to the cluster Auto-RAG authority.
pub trait BucketAutoIndexPort: Send + Sync {
    fn put_bucket_auto_index(&self, req: &PutBucketAutoIndexReq) -> Result<BucketAutoIndexStatus>;
    fn get_bucket_auto_index(&self, bucket: &str) -> Result<BucketAutoIndexStatus>;
    fn reconcile_bucket_auto_index(&self, bucket: &str) -> Result<ReconcileBucketAutoIndexResp>;
    fn delete_bucket_auto_index(&self, bucket: &str) -> Result<()>;
}

/// Returns `true` when `uri` targets the `?gamja-auto-index` S3 bucket subresource.
pub(crate) fn is_auto_index_subresource(uri: &Uri) -> bool {
    let Some(query) = uri.query() else {
        return false;
    };
    query.split('&').any(|pair| {
        let key = pair.split_once('=').map_or(pair, |(k, _)| k);
        key == AUTO_INDEX_QUERY_KEY
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutBucketAutoIndexHttpBody {
    #[serde(default)]
    bucket: Option<String>,
    enabled: bool,
    #[serde(default)]
    target_table: Option<String>,
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    sparse_bm25: Option<bool>,
    #[serde(default)]
    include_prefixes: Option<Vec<String>>,
    #[serde(default)]
    include_suffixes: Option<Vec<String>>,
    #[serde(default)]
    max_object_bytes: Option<u64>,
}

/// Handle `PUT/GET/POST/DELETE /{bucket}?gamja-auto-index` over HTTP.
pub(crate) async fn handle_http_request(
    request: Request<hyper::body::Incoming>,
    state: &Arc<State>,
    transport: ClientTransportMeta,
    req_id: RequestId,
) -> Response<Body> {
    let (parts, body) = request.into_parts();
    let method = parts.method.clone();
    let uri = parts.uri.clone();
    let headers = parts.headers.clone();

    let action = match method {
        Method::GET => s3_act::GET_BUCKET_AUTO_INDEX,
        Method::PUT | Method::POST | Method::DELETE => s3_act::PUT_BUCKET_AUTO_INDEX,
        _ => {
            return json_error(
                StatusCode::METHOD_NOT_ALLOWED,
                "MethodNotAllowed",
                "only GET, PUT, POST, DELETE are supported for gamja-auto-index",
            );
        }
    };

    let bucket = match extract_bucket_from_path(uri.path()) {
        Ok(bucket) => bucket,
        Err(err) => return map_model_error(err),
    };

    let body_bytes = match read_bounded_body(body, MAX_CONFIG_BYTES).await {
        Ok(bytes) => bytes,
        Err(resp) => return *resp,
    };

    let admission = match authorize_request(
        state,
        &AutoIndexAuthInput {
            permit: parts.extensions.get(),
            method: &method,
            uri: &uri,
            headers: &headers,
            body: &body_bytes,
            bucket: &bucket,
            action,
            transport,
            req_id,
        },
    )
    .await
    {
        Ok(guard) => guard,
        Err(resp) => return *resp,
    };

    let Some(port) = state.config.security.auto_index.clone() else {
        return json_error(
            StatusCode::NOT_IMPLEMENTED,
            "NotImplemented",
            "bucket auto-index is not configured on this S3 gateway",
        );
    };

    match method {
        Method::GET => {
            let b = bucket.clone();
            match storage_task(move || {
                let _guard = admission;
                port.get_bucket_auto_index(&b)
            })
            .await
            {
                Ok(Ok(status)) => json_ok(StatusCode::OK, &status),
                Ok(Err(err)) => map_model_error(err),
                Err(_) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    "auto-index worker failed",
                ),
            }
        }
        Method::PUT => {
            let parsed: PutBucketAutoIndexHttpBody = match serde_json::from_slice(&body_bytes) {
                Ok(v) => v,
                Err(err) => {
                    return json_error(
                        StatusCode::BAD_REQUEST,
                        "InvalidArgument",
                        &format!("invalid JSON body: {err}"),
                    );
                }
            };
            if let Some(ref body_bucket) = parsed.bucket
                && body_bucket != &bucket
            {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    "InvalidArgument",
                    "body bucket does not match URL bucket",
                );
            }
            let req = PutBucketAutoIndexReq {
                bucket,
                enabled: parsed.enabled,
                target_table: parsed.target_table,
                provider_id: parsed.provider_id,
                sparse_bm25: parsed.sparse_bm25,
                include_prefixes: parsed.include_prefixes,
                include_suffixes: parsed.include_suffixes,
                max_object_bytes: parsed.max_object_bytes,
            };
            match storage_task(move || {
                let _guard = admission;
                port.put_bucket_auto_index(&req)
            })
            .await
            {
                Ok(Ok(status)) => json_ok(StatusCode::OK, &status),
                Ok(Err(err)) => map_model_error(err),
                Err(_) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    "auto-index worker failed",
                ),
            }
        }
        Method::POST => {
            let b = bucket.clone();
            match storage_task(move || {
                let _guard = admission;
                port.reconcile_bucket_auto_index(&b)
            })
            .await
            {
                Ok(Ok(report)) => json_ok(StatusCode::OK, &report),
                Ok(Err(err)) => map_model_error(err),
                Err(_) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    "auto-index worker failed",
                ),
            }
        }
        Method::DELETE => {
            let b = bucket.clone();
            match storage_task(move || {
                let _guard = admission;
                port.delete_bucket_auto_index(&b)
            })
            .await
            {
                Ok(Ok(())) => Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Body::empty())
                    .unwrap_or_else(|_| Response::new(Body::empty())),
                Ok(Err(err)) => map_model_error(err),
                Err(_) => json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "InternalError",
                    "auto-index worker failed",
                ),
            }
        }
        _ => json_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "unsupported HTTP method",
        ),
    }
}

struct AutoIndexAuthInput<'a> {
    permit: Option<&'a Arc<contracts::stream_admission::Admission>>,
    method: &'a Method,
    uri: &'a Uri,
    headers: &'a HeaderMap,
    body: &'a [u8],
    bucket: &'a str,
    action: &'a str,
    transport: ClientTransportMeta,
    req_id: RequestId,
}

async fn authorize_request(
    state: &Arc<State>,
    input: &AutoIndexAuthInput<'_>,
) -> std::result::Result<contracts::containers::BucketAdmission, Box<Response<Body>>> {
    let resource = Arn::s3_bucket(input.bucket).to_gamja_arn();
    let mut auth_ctx = S3AuthContext {
        bucket_instance: None,
        action: input.action,
        resource: &resource,
        source_ip: input.transport.source_ip,
        secure_transport: input.transport.secure_transport,
        s3_prefix: None,
        s3_delimiter: None,
        s3_max_keys: None,
        branch_id: None,
        tag_loader: None,
        request_id: Some(input.req_id),
    };

    let signed = if input.headers.contains_key(header::AUTHORIZATION) {
        let region = input
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| contracts::sigv4::parse_authorization_header(raw).ok())
            .map_or("us-east-1", |auth| auth.scope.region);
        let verifier = SigV4Verifier::new(region, &["s3"], 900);
        let validated = verifier
            .parse_and_validate(SigV4Request {
                method: input.method.as_str(),
                path: input.uri.path(),
                query: input.uri.query().unwrap_or(""),
                headers: input.headers,
                body: input.body,
            })
            .map_err(|e| Box::new(map_sigv4_error(e)))?;

        let Some(provider) = &state.config.security.credential_provider else {
            return Err(Box::new(json_error(
                StatusCode::FORBIDDEN,
                "AccessDenied",
                "Access Denied",
            )));
        };
        let credential = match provider.lookup(validated.access_key()).await {
            Ok(Some(cred)) => cred,
            Ok(None) => {
                return Err(Box::new(json_error(
                    StatusCode::FORBIDDEN,
                    "InvalidAccessKeyId",
                    "The AWS Access Key Id you provided does not exist in our records.",
                )));
            }
            Err(_) => {
                return Err(Box::new(json_error(
                    StatusCode::FORBIDDEN,
                    "AccessDenied",
                    "Access Denied",
                )));
            }
        };
        if credential
            .expires_at
            .is_some_and(|exp| exp <= crate::object::now())
        {
            return Err(Box::new(json_error(
                StatusCode::FORBIDDEN,
                "ExpiredToken",
                "The provided token has expired.",
            )));
        }
        let session_token = extract_session_token(input.headers)?;
        match (
            credential.session_token.as_deref(),
            session_token.as_deref(),
        ) {
            (Some(expected), Some(supplied)) if ct_eq(expected.as_bytes(), supplied.as_bytes()) => {
            }
            (None, None) => {}
            _ => {
                return Err(Box::new(json_error(
                    StatusCode::FORBIDDEN,
                    "InvalidToken",
                    "The provided token is malformed or otherwise invalid.",
                )));
            }
        }
        validated
            .verify_signature(credential.secret_key.expose_secret())
            .map_err(|e| Box::new(map_sigv4_error(e)))?;

        Some((provider, validated.access_key().to_owned(), session_token))
    } else {
        None
    };
    let denied = || {
        Box::new(json_error(
            StatusCode::FORBIDDEN,
            "AccessDenied",
            "Access Denied",
        ))
    };
    if signed.is_none() && state.config.security.authorizer.is_none() {
        return Err(denied());
    }
    if let Some(permit) = input.permit {
        permit.handoff(false).map_err(|_| {
            Box::new(json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "SlowDown",
                "request capacity exceeded",
            ))
        })?;
    }
    let directory = state.config.security.bucket_directory.clone();
    let bucket = input.bucket.to_owned();
    let admission = storage_task(move || directory.admit_bucket(&bucket))
        .await
        .map_err(|_| denied())?;
    auth_ctx.bucket_instance = admission.as_ref().ok().map(|a| a.instance);
    let allowed = if let Some((provider, key, token)) = signed {
        provider
            .authorize_context(&key, token.as_deref(), &auth_ctx)
            .await
    } else {
        let authorizer = state
            .config
            .security
            .authorizer
            .as_ref()
            .ok_or_else(denied)?;
        crate::authentication::check_anonymous_authorizer(authorizer, &auth_ctx)
    };
    if !matches!(allowed, Ok(true)) {
        return Err(denied());
    }
    admission.map_err(|err| {
        Box::new(match err {
            Error::NotFound => {
                json_error(StatusCode::NOT_FOUND, "NoSuchBucket", "bucket unavailable")
            }
            other => map_model_error(other),
        })
    })
}

fn extract_session_token(
    headers: &HeaderMap,
) -> std::result::Result<Option<String>, Box<Response<Body>>> {
    let mut vals = headers.get_all(amz::SECURITY_TOKEN).iter();
    let first = match vals.next() {
        Some(v) => Some(v.to_str().map(str::to_owned).map_err(|_| {
            Box::new(json_error(
                StatusCode::FORBIDDEN,
                "InvalidToken",
                "Invalid token",
            ))
        })?),
        None => None,
    };
    if vals.next().is_some() {
        return Err(Box::new(json_error(
            StatusCode::FORBIDDEN,
            "InvalidToken",
            "Duplicate session token headers",
        )));
    }
    Ok(first)
}

pub(crate) fn extract_bucket_from_path(path: &str) -> Result<String> {
    let trimmed = path.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() || trimmed.contains('/') {
        return Err(Error::InvalidArgument(
            "gamja-auto-index requires a bucket-level path '/{bucket}'".into(),
        ));
    }
    let decoded = percent_decode_utf8_bounded(trimmed, 256)?;
    validate_bucket_name(&decoded)?;
    Ok(decoded)
}

pub(crate) async fn read_bounded_body(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, Box<Response<Body>>> {
    let mut out = Vec::new();
    while let Some(frame_res) =
        futures_util::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
    {
        let frame = frame_res.map_err(|_| {
            Box::new(json_error(
                StatusCode::BAD_REQUEST,
                "IncompleteBody",
                "failed to read request body",
            ))
        })?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(Box::new(json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "EntityTooLarge",
                    "request body exceeds maximum allowed size",
                )));
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn map_sigv4_error(err: auth::SigV4Error) -> Response<Body> {
    let (status, code) = match err.kind {
        SigV4ErrorKind::SignatureMismatch => (StatusCode::FORBIDDEN, "SignatureDoesNotMatch"),
        SigV4ErrorKind::ClockSkewExceeded => (StatusCode::FORBIDDEN, "RequestTimeTooSkewed"),
        SigV4ErrorKind::MissingAuthorization => (StatusCode::FORBIDDEN, "AccessDenied"),
        SigV4ErrorKind::PayloadDigestMismatch => {
            (StatusCode::BAD_REQUEST, "XAmzContentSHA256Mismatch")
        }
        _ => (StatusCode::BAD_REQUEST, "AuthorizationHeaderMalformed"),
    };
    json_error(status, code, &err.message)
}

fn map_model_error(err: Error) -> Response<Body> {
    if is_auto_index_unsupported_topology(&err) {
        return json_error(
            StatusCode::NOT_IMPLEMENTED,
            AUTO_INDEX_UNSUPPORTED_TOPOLOGY_CODE,
            "bucket auto-index requires a single-node agent",
        );
    }
    if is_auto_index_id_conflict(&err) {
        return json_error(
            StatusCode::CONFLICT,
            "AutoIndexIdConflict",
            &err.to_string(),
        );
    }
    if is_auto_index_table_conflict(&err) {
        return json_error(
            StatusCode::CONFLICT,
            "AutoIndexTableConflict",
            &err.to_string(),
        );
    }
    match err {
        Error::NotFound => json_error(StatusCode::NOT_FOUND, "NotFound", "resource not found"),
        Error::InvalidArgument(msg) => json_error(StatusCode::BAD_REQUEST, "InvalidArgument", &msg),
        Error::Unauthorized => json_error(StatusCode::FORBIDDEN, "AccessDenied", "Access Denied"),
        Error::Conflict(msg) => json_error(StatusCode::CONFLICT, "Conflict", &msg),
        other => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            &other.to_string(),
        ),
    }
}

fn json_ok<T: serde::Serialize>(status: StatusCode, payload: &T) -> Response<Body> {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::new(Body::from(Bytes::from(bytes)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    resp
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let body = json!({
        "code": code,
        "message": message,
    });
    json_ok(status, &body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, CredentialProvider, Gateway, SigningCredential,
        authentication::provider::S3AuthContext,
        test_support::{StaticBucketDirectory, in_memory_persistent_state},
    };
    use contracts::{
        SecretString,
        auto_rag::{
            BucketAutoIndexPhase, BucketAutoIndexStatus, ReconcileBucketAutoIndexResp,
            auto_index_id_conflict,
        },
    };
    use http_body_util::BodyExt;
    use model::{DatasetId, crypto::hmac_sha256};
    use parking_lot::Mutex;
    use sha2::{Digest, Sha256};
    use std::collections::{BTreeMap, HashSet};
    use tokio::net::TcpListener;

    struct ScopedCredProvider {
        allowed_actions: HashSet<(String, String)>,
    }

    #[async_trait::async_trait]
    impl CredentialProvider for ScopedCredProvider {
        async fn lookup(&self, access_key: &str) -> Result<Option<SigningCredential>> {
            Ok(Some(SigningCredential {
                secret_key: SecretString::new("test-secret-key"),
                session_token: None,
                expires_at: None,
                principal: format!("user:{access_key}"),
            }))
        }

        async fn authorize(
            &self,
            access_key: &str,
            _session_token: Option<&str>,
            action: &str,
            _resource: &str,
        ) -> Result<bool> {
            Ok(self
                .allowed_actions
                .contains(&(access_key.to_owned(), action.to_owned())))
        }

        async fn authorize_context(
            &self,
            access_key: &str,
            session_token: Option<&str>,
            ctx: &S3AuthContext<'_>,
        ) -> Result<bool> {
            self.authorize(access_key, session_token, ctx.action, ctx.resource)
                .await
        }
    }

    struct MockAutoIndexPort {
        calls: Mutex<Vec<String>>,
        conflict_bucket: Option<String>,
        unsupported_bucket: Option<String>,
    }

    impl BucketAutoIndexPort for MockAutoIndexPort {
        fn put_bucket_auto_index(
            &self,
            req: &PutBucketAutoIndexReq,
        ) -> Result<BucketAutoIndexStatus> {
            if self.unsupported_bucket.as_deref() == Some(req.bucket.as_str()) {
                return Err(contracts::auto_rag::auto_index_unsupported_topology());
            }
            self.calls.lock().push(format!("put:{}", req.bucket));
            if self.conflict_bucket.as_deref() == Some(req.bucket.as_str()) {
                return Err(auto_index_id_conflict("conflict"));
            }
            Ok(BucketAutoIndexStatus {
                revision: 1,
                incarnation: None,
                bucket: req.bucket.clone(),
                policy_id: format!("bucket.{}", req.bucket),
                enabled: req.enabled,
                target_table: format!("rag_{}", req.bucket),
                provider_id: req.provider_id.clone(),
                include_prefixes: req.include_prefixes.clone().unwrap_or_default(),
                include_suffixes: req.include_suffixes.clone().unwrap_or_default(),
                max_object_bytes: req.max_object_bytes.unwrap_or(1024 * 1024),
                state: BucketAutoIndexPhase::Ready,
                indexed: 0,
                pending: 0,
                failed: 0,
                generation: 0,
                provider_fingerprint: "fp-0".into(),
                last_reconciled_ms: None,
                other_policies: Vec::new(),
            })
        }

        fn get_bucket_auto_index(&self, bucket: &str) -> Result<BucketAutoIndexStatus> {
            self.calls.lock().push(format!("get:{bucket}"));
            Ok(BucketAutoIndexStatus {
                revision: 1,
                incarnation: None,
                bucket: bucket.to_owned(),
                policy_id: format!("bucket.{bucket}"),
                enabled: true,
                target_table: format!("rag_{bucket}"),
                provider_id: None,
                include_prefixes: Vec::new(),
                include_suffixes: Vec::new(),
                max_object_bytes: 1024 * 1024,
                state: BucketAutoIndexPhase::Ready,
                indexed: 5,
                pending: 0,
                failed: 0,
                generation: 0,
                provider_fingerprint: "fp-0".into(),
                last_reconciled_ms: None,
                other_policies: vec!["legacy-1".into()],
            })
        }

        fn reconcile_bucket_auto_index(
            &self,
            bucket: &str,
        ) -> Result<ReconcileBucketAutoIndexResp> {
            if self.unsupported_bucket.as_deref() == Some(bucket) {
                return Err(contracts::auto_rag::auto_index_unsupported_topology());
            }
            self.calls.lock().push(format!("reconcile:{bucket}"));
            Ok(ReconcileBucketAutoIndexResp {
                bucket: bucket.to_owned(),
                policy_id: format!("bucket.{bucket}"),
                generation: 0,
                enqueued_missing_or_stale: 2,
                deleted_orphans: 3,
                reconciled_at_ms: 42,
            })
        }

        fn delete_bucket_auto_index(&self, bucket: &str) -> Result<()> {
            self.calls.lock().push(format!("delete:{bucket}"));
            Ok(())
        }
    }

    fn sigv4_signature(secret: &str, date: &str, region: &str, string_to_sign: &str) -> String {
        let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
        let k_region = hmac_sha256(&k_date, region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        model::hex::encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()))
    }

    async fn send_signed(
        addr: std::net::SocketAddr,
        method: Method,
        path_and_query: &str,
        body: &[u8],
        access_key: Option<&str>,
    ) -> (StatusCode, Vec<u8>) {
        send_request(
            addr,
            method,
            path_and_query,
            body,
            access_key,
            "us-east-1",
            false,
        )
        .await
    }

    async fn send_request(
        addr: std::net::SocketAddr,
        method: Method,
        path_and_query: &str,
        body: &[u8],
        access_key: Option<&str>,
        region: &str,
        stack: bool,
    ) -> (StatusCode, Vec<u8>) {
        let host = format!("127.0.0.1:{}", addr.port());
        let mut req_builder = Request::builder()
            .method(method.clone())
            .uri(format!("http://{host}{path_and_query}"))
            .header(header::HOST, &host);
        if let Some(ak) = access_key {
            let now_secs = model::time::now_secs();
            let (amz_date, date) = format_amz_date(now_secs);
            let payload_hash = model::hex::encode(&Sha256::digest(body));
            let mut hdrs = BTreeMap::from([
                ("host".to_owned(), host.clone()),
                (
                    contracts::headers::amz::CONTENT_SHA256.to_owned(),
                    payload_hash.clone(),
                ),
                (contracts::headers::amz::DATE.to_owned(), amz_date.clone()),
            ]);
            if stack {
                hdrs.insert(
                    contracts::headers::STACK_MUTATION.to_owned(),
                    "unsupported".into(),
                );
            }
            let (path, query) = path_and_query
                .split_once('?')
                .unwrap_or((path_and_query, ""));
            let mut qp: Vec<_> = query
                .split('&')
                .filter(|p| !p.is_empty())
                .map(|p| p.split_once('=').unwrap_or((p, "")))
                .collect();
            qp.sort_unstable();
            let qstr = qp
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            let signed = hdrs.keys().cloned().collect::<Vec<_>>().join(";");
            let canon_h: String = hdrs
                .iter()
                .map(|(k, v)| format!("{k}:{}\n", v.trim()))
                .collect();
            let canon = format!("{method}\n{path}\n{qstr}\n{canon_h}\n{signed}\n{payload_hash}");
            let scope = format!("{date}/{region}/s3/aws4_request");
            let ch = model::hex::encode(&Sha256::digest(canon.as_bytes()));
            let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{ch}");
            let sig = sigv4_signature("test-secret-key", &date, region, &sts);
            hdrs.insert(
                "authorization".to_owned(),
                format!(
                    "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}"
                ),
            );
            for (k, v) in hdrs {
                if k != "host" {
                    req_builder = req_builder.header(k.as_str(), v.as_str());
                }
            }
        }
        let req = req_builder
            .body(http_body_util::Full::new(Bytes::copy_from_slice(body)))
            .unwrap();
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let io = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, bytes)
    }

    fn format_amz_date(epoch_secs: u64) -> (String, String) {
        let dt = model::time::format_rfc3339_utc(epoch_secs);
        // dt is YYYY-MM-DDTHH:MM:SSZ
        let compact = dt.replace(['-', ':'], "");
        let date = compact[..8].to_owned();
        (compact, date)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ac4_s3_auto_index_enforces_iam_permissions() -> Result<()> {
        let persistent = in_memory_persistent_state();
        let objects = Arc::clone(&persistent.parts);
        let buckets = StaticBucketDirectory::new([
            ("docs", DatasetId(1)),
            ("conflict-bkt", DatasetId(2)),
            ("enrolled-bkt", DatasetId(3)),
        ]);
        let port = Arc::new(MockAutoIndexPort {
            calls: Mutex::new(Vec::new()),
            conflict_bucket: Some("conflict-bkt".into()),
            unsupported_bucket: Some("enrolled-bkt".into()),
        });
        let creds = Arc::new(ScopedCredProvider {
            allowed_actions: HashSet::from([
                ("reader-only".into(), s3_act::GET_BUCKET_AUTO_INDEX.into()),
                ("admin-key".into(), s3_act::GET_BUCKET_AUTO_INDEX.into()),
                ("admin-key".into(), s3_act::PUT_BUCKET_AUTO_INDEX.into()),
            ]),
        });
        let mut cfg = Config::new(persistent, buckets);
        cfg.security.credential_provider = Some(creds);
        cfg.security.auto_index = Some(port.clone());

        let gateway = Gateway::new(objects, cfg)?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let _ = gateway
                .serve(listener, None, async move {
                    let _ = stop_rx.await;
                })
                .await;
        });

        let put_body = br#"{"enabled":true}"#;

        // Even an authorized toggle must not fall back to the ordinary owner.
        for (method, body) in [(Method::PUT, &put_body[..]), (Method::DELETE, &b""[..])] {
            let (status, _) = send_request(
                addr,
                method,
                "/docs?gamja-auto-index",
                body,
                Some("admin-key"),
                "us-east-1",
                true,
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        assert!(port.calls.lock().is_empty());

        // 1. Unsigned request -> 403 AccessDenied.
        let (st, _) = send_signed(addr, Method::GET, "/docs?gamja-auto-index", b"", None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 2. Caller with NO auto-index IAM actions -> 403 on ALL four verbs, port never called.
        for (m, b) in [
            (Method::GET, &b""[..]),
            (Method::PUT, &put_body[..]),
            (Method::POST, &b""[..]),
            (Method::DELETE, &b""[..]),
        ] {
            let (st, body) =
                send_signed(addr, m, "/docs?gamja-auto-index", b, Some("no-perm-key")).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["code"], "AccessDenied");
        }
        assert!(port.calls.lock().is_empty());

        // 3. Caller with ONLY `s3:GetBucketAutoIndex`: GET succeeds (200), PUT/POST/DELETE denied (403).
        let (st, body) = send_signed(
            addr,
            Method::GET,
            "/docs?gamja-auto-index",
            b"",
            Some("reader-only"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let status_json: BucketAutoIndexStatus = serde_json::from_slice(&body).unwrap();
        assert_eq!(status_json.revision, 1);
        assert_eq!(status_json.other_policies, vec!["legacy-1"]);

        for (m, b) in [
            (Method::PUT, &put_body[..]),
            (Method::POST, &b""[..]),
            (Method::DELETE, &b""[..]),
        ] {
            let (st, _) =
                send_signed(addr, m, "/docs?gamja-auto-index", b, Some("reader-only")).await;
            assert_eq!(st, StatusCode::FORBIDDEN);
        }

        let calls_before_endpoint = port.calls.lock().len();
        let (st, _) = send_signed(
            addr,
            Method::PUT,
            "/docs?gamja-auto-index",
            br#"{"enabled":true,"dense_embed":{"endpoint_url":"http://127.0.0.1/v1","allow_local_loopback":true}}"#,
            Some("admin-key"),
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert_eq!(port.calls.lock().len(), calls_before_endpoint);

        // 4. Caller with both actions: PUT 200, GET 200, POST 200, DELETE 204.
        let (st, _) = send_signed(
            addr,
            Method::PUT,
            "/docs?gamja-auto-index",
            put_body,
            Some("admin-key"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, body) = send_signed(
            addr,
            Method::POST,
            "/docs?gamja-auto-index",
            b"",
            Some("admin-key"),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let rec: ReconcileBucketAutoIndexResp = serde_json::from_slice(&body).unwrap();
        assert_eq!(rec.deleted_orphans, 3);

        let (st, _) = send_signed(
            addr,
            Method::DELETE,
            "/docs?gamja-auto-index",
            b"",
            Some("admin-key"),
        )
        .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        for (method, body) in [(Method::PUT, &put_body[..]), (Method::POST, &b""[..])] {
            let (status, body) = send_signed(
                addr,
                method,
                "/enrolled-bkt?gamja-auto-index",
                body,
                Some("admin-key"),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
            let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(error["code"], AUTO_INDEX_UNSUPPORTED_TOPOLOGY_CODE);
        }

        // 5. AutoIndexIdConflict maps to HTTP 409 with code `AutoIndexIdConflict`.
        let (st, body) = send_signed(
            addr,
            Method::PUT,
            "/conflict-bkt?gamja-auto-index",
            put_body,
            Some("admin-key"),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT);
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["code"], "AutoIndexIdConflict");

        // 6. Non-default valid SigV4 region succeeds; malformed scopes fail closed with 400.
        let (st, _) = send_request(
            addr,
            Method::GET,
            "/docs?gamja-auto-index",
            b"",
            Some("reader-only"),
            "eu-west-1",
            false,
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let calls_before_malformed = port.calls.lock().len();
        let host = format!("127.0.0.1:{}", addr.port());
        let (amz_date, date) = format_amz_date(model::time::now_secs());
        let empty_hash = model::hex::encode(&Sha256::digest(b""));
        let sig_hex = "00".repeat(32);
        for bad_auth in [
            format!(
                "AWS4-HMAC-SHA256 Credential=reader-only/{date}/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig_hex}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=reader-only/{date}//s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig_hex}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=reader-only/{date}/eu-west-1/s3/aws4_request/extra, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig_hex}"
            ),
            format!(
                "AWS4-HMAC-SHA256 Credential=reader-only/{date}/eu-west-1/s3/wrong, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig_hex}"
            ),
            format!("AWS4-HMAC-SHA256 Credential=reader-only/{date}/eu-west-1/s3/aws4_request"),
        ] {
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("http://{host}/docs?gamja-auto-index"))
                .header(header::HOST, &host)
                .header(contracts::headers::amz::CONTENT_SHA256, &empty_hash)
                .header(contracts::headers::amz::DATE, &amz_date)
                .header(header::AUTHORIZATION, bad_auth.as_str())
                .body(http_body_util::Full::new(Bytes::new()))
                .unwrap();
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let io = hyper_util::rt::TokioIo::new(stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let resp = sender.send_request(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "for {bad_auth}");
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["code"], "AuthorizationHeaderMalformed", "for {bad_auth}");
        }
        assert_eq!(port.calls.lock().len(), calls_before_malformed);

        let _ = stop_tx.send(());
        let _ = server.await;
        Ok(())
    }
}
