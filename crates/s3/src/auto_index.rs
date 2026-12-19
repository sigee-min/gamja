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
            run_auto_index_op(
                admission,
                move || port.get_bucket_auto_index(&b),
                |status| json_ok(StatusCode::OK, &status),
            )
            .await
        }
        Method::PUT => {
            let req = match PutBucketAutoIndexReq::from_http_json(bucket, &body_bytes) {
                Ok(req) => req,
                Err(err) => return map_model_error(err),
            };
            run_auto_index_op(
                admission,
                move || port.put_bucket_auto_index(&req),
                |status| json_ok(StatusCode::OK, &status),
            )
            .await
        }
        Method::POST => {
            let b = bucket.clone();
            run_auto_index_op(
                admission,
                move || port.reconcile_bucket_auto_index(&b),
                |report| json_ok(StatusCode::OK, &report),
            )
            .await
        }
        Method::DELETE => {
            let b = bucket.clone();
            run_auto_index_op(
                admission,
                move || port.delete_bucket_auto_index(&b),
                |()| {
                    Response::builder()
                        .status(StatusCode::NO_CONTENT)
                        .body(Body::empty())
                        .unwrap_or_else(|_| Response::new(Body::empty()))
                },
            )
            .await
        }
        _ => json_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "MethodNotAllowed",
            "unsupported HTTP method",
        ),
    }
}

async fn run_auto_index_op<T, G>(
    admission: G,
    op: impl FnOnce() -> model::Result<T> + Send + 'static,
    on_ok: impl FnOnce(T) -> Response<Body>,
) -> Response<Body>
where
    T: Send + 'static,
    G: Send + 'static,
{
    match storage_task(move || {
        let _guard = admission;
        op()
    })
    .await
    {
        Ok(Ok(value)) => on_ok(value),
        Ok(Err(err)) => map_model_error(err),
        Err(_) => json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "InternalError",
            "auto-index worker failed",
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

#[cfg(all(test, feature = "test-support"))]
mod tests {
    use super::*;
    use contracts::auto_rag::{
        BucketAutoIndexPhase,
        rpc::{AutoRagRpcReq, decode_autorag_rpc_req, encode_autorag_rpc_req},
    };
    use parking_lot::Mutex;

    struct RecordingPort(Arc<Mutex<Vec<PutBucketAutoIndexReq>>>);

    impl BucketAutoIndexPort for RecordingPort {
        fn put_bucket_auto_index(
            &self,
            req: &PutBucketAutoIndexReq,
        ) -> Result<BucketAutoIndexStatus> {
            self.0.lock().push(req.clone());
            Ok(BucketAutoIndexStatus {
                revision: 1,
                incarnation: None,
                bucket: req.bucket.clone(),
                policy_id: format!("bucket.{}", req.bucket),
                enabled: req.enabled,
                target_table: req.target_table.clone().unwrap_or_default(),
                provider_id: req.provider_id.clone(),
                include_prefixes: req.include_prefixes.clone().unwrap_or_default(),
                include_suffixes: req.include_suffixes.clone().unwrap_or_default(),
                max_object_bytes: req.max_object_bytes.unwrap_or(0),
                state: BucketAutoIndexPhase::Disabled,
                indexed: 0,
                pending: 0,
                failed: 0,
                generation: 0,
                provider_fingerprint: String::new(),
                last_reconciled_ms: None,
                other_policies: Vec::new(),
            })
        }
        fn get_bucket_auto_index(&self, _: &str) -> Result<BucketAutoIndexStatus> {
            Err(Error::NotFound)
        }
        fn reconcile_bucket_auto_index(&self, _: &str) -> Result<ReconcileBucketAutoIndexResp> {
            Err(Error::NotFound)
        }
        fn delete_bucket_auto_index(&self, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
    }

    #[tokio::test]
    async fn put_http_and_service_json_contract_and_port_isolation() {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let port = Arc::new(RecordingPort(Arc::clone(&recorded)));
        let store = Arc::new(contracts_test_support::MemObjects::default());
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let srv = crate::test_support::http::Running::start_cfg(store, dir.path(), |cfg| {
            cfg.security.auto_index = Some(port);
        })
        .await;

        const FULL_SERVICE_JSON: &str = r#"{"bucket":"test-bucket","enabled":true,"target_table":"tbl","provider_id":"prov","sparse_bm25":false,"include_prefixes":["a/"],"include_suffixes":[".md"],"max_object_bytes":1024}"#;
        const EMPTY_LISTS_JSON: &str = r#"{"bucket":"test-bucket","enabled":true,"include_prefixes":[],"include_suffixes":[]}"#;

        let accepted: &[(&str, &str, &str)] = &[
            (
                "absent bucket",
                r#"{"enabled":true}"#,
                r#"{"bucket":"test-bucket","enabled":true}"#,
            ),
            (
                "null bucket",
                r#"{"bucket":null,"enabled":true}"#,
                r#"{"bucket":"test-bucket","enabled":true}"#,
            ),
            (
                "equal bucket",
                r#"{"bucket":"test-bucket","enabled":true}"#,
                r#"{"bucket":"test-bucket","enabled":true}"#,
            ),
            (
                "disabled",
                r#"{"enabled":false}"#,
                r#"{"bucket":"test-bucket","enabled":false}"#,
            ),
            ("explicit empty lists", EMPTY_LISTS_JSON, EMPTY_LISTS_JSON),
            (
                "null optionals",
                r#"{"enabled":true,"target_table":null,"provider_id":null,"sparse_bm25":null,"include_prefixes":null,"include_suffixes":null,"max_object_bytes":null}"#,
                r#"{"bucket":"test-bucket","enabled":true}"#,
            ),
            ("all optionals", FULL_SERVICE_JSON, FULL_SERVICE_JSON),
        ];

        for &(label, http_body, expected_service_json) in accepted {
            recorded.lock().clear();
            let resp = srv
                .call(
                    "PUT",
                    "/test-bucket?gamja-auto-index",
                    http_body.as_bytes(),
                    &[],
                )
                .await;
            assert_eq!(resp.status, 200, "{label}: {}", resp.text());
            let calls = recorded.lock();
            assert_eq!(calls.len(), 1, "{label}: expected one port call");
            let actual_json =
                serde_json::to_string(&calls[0]).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(actual_json, expected_service_json, "{label}: service JSON");
            let service_req: PutBucketAutoIndexReq = serde_json::from_str(expected_service_json)
                .unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(calls[0], service_req, "{label}: HTTP vs service parity");
        }

        // Binary RPC framing must remain flat and round-trip without flatten/deserialize_any.
        let full_req: PutBucketAutoIndexReq = serde_json::from_str(FULL_SERVICE_JSON)
            .unwrap_or_else(|e| panic!("full service JSON: {e}"));
        let rpc_req = AutoRagRpcReq::PutBucketAutoIndex(full_req);
        let wire = encode_autorag_rpc_req(&rpc_req).unwrap_or_else(|e| panic!("encode: {e}"));
        assert_eq!(
            decode_autorag_rpc_req(&wire).unwrap_or_else(|e| panic!("decode: {e}")),
            rpc_req
        );

        let http_rejected: &[(&str, &str, Option<&str>)] = &[
            (
                "conflicting bucket",
                r#"{"bucket":"other-bucket","enabled":true}"#,
                Some("body bucket does not match URL bucket"),
            ),
            ("missing enabled", r#"{"bucket":"test-bucket"}"#, None),
            ("null enabled", r#"{"enabled":null}"#, None),
            ("unknown field", r#"{"enabled":true,"extra":1}"#, None),
            (
                "duplicate enabled",
                r#"{"enabled":true,"enabled":false}"#,
                None,
            ),
            (
                "duplicate bucket",
                r#"{"bucket":"test-bucket","bucket":"test-bucket","enabled":true}"#,
                None,
            ),
        ];

        for &(label, http_body, expected_msg) in http_rejected {
            recorded.lock().clear();
            let resp = srv
                .call(
                    "PUT",
                    "/test-bucket?gamja-auto-index",
                    http_body.as_bytes(),
                    &[],
                )
                .await;
            assert_eq!(resp.status, 400, "{label}: {}", resp.text());
            assert!(
                recorded.lock().is_empty(),
                "{label}: invalid request must never call mutation port"
            );
            let err: serde_json::Value =
                serde_json::from_slice(&resp.body).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert_eq!(err["code"], "InvalidArgument", "{label}");
            if let Some(msg) = expected_msg {
                assert_eq!(err["message"], msg, "{label}");
            }
        }

        for (label, service_json) in [
            ("service absent bucket", r#"{"enabled":true}"#),
            ("service null bucket", r#"{"bucket":null,"enabled":true}"#),
            ("service missing enabled", r#"{"bucket":"test-bucket"}"#),
            (
                "service unknown field",
                r#"{"bucket":"test-bucket","enabled":true,"extra":1}"#,
            ),
            (
                "service duplicate key",
                r#"{"bucket":"test-bucket","enabled":true,"enabled":false}"#,
            ),
        ] {
            assert!(
                serde_json::from_str::<PutBucketAutoIndexReq>(service_json).is_err(),
                "{label}: service JSON must reject"
            );
        }

        srv.stop().await;
    }
}
