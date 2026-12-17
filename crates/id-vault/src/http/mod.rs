//! HTTP router for `id-vault` (`IdVaultService`): health probes, sys/unseal/audit,
//! OIDC 1.0 / OAuth 2.1 + Mail verification, AWS STS/SecretsManager/KMS, Vault/ESO & PKI/SSH.

pub mod aws_compat;
pub mod idp;
mod idp_oauth;
mod peer_rpc;

pub use peer_rpc::{
    FRONT_DOOR_PEER_ROLES, listener_peer_roles, serve_unavailable as serve_peer_rpc_unavailable,
};

use crate::{IdVaultService, json_fields::req_str};
use auth::http::front_door::FrontDoorTransport;
use auth::sigv4::SigV4Request;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::{Buf, Bytes};
use gateway_kit::http::{
    BodyCollectError, BodyReadError, collect_budgeted_body, parse_content_length,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::{Body, Incoming};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Arc, atomic::Ordering},
};

/// Serve one HTTP request from the direct socket peer `remote_ip` whose verified cluster mTLS
/// identity is `principal` (forwarded headers are trusted only from `PeerRole::Edge`).
pub async fn handle_hyper_request(
    svc: Arc<IdVaultService>,
    req: Request<Incoming>,
    remote_ip: Option<IpAddr>,
    principal: Option<&pki::PeerPrincipal>,
) -> Response<Full<Bytes>> {
    handle_http_body(svc, req, remote_ip, principal).await
}

pub async fn handle_http_body<B>(
    svc: Arc<IdVaultService>,
    req: Request<B>,
    remote_ip: Option<IpAddr>,
    principal: Option<&pki::PeerPrincipal>,
) -> Response<Full<Bytes>>
where
    B: Body + Unpin,
    B::Data: Buf,
{
    let (parts, body) = req.into_parts();
    if transport::id_vault_rpc::is_rpc_path(parts.uri.path()) {
        return peer_rpc::serve(&svc, &parts, body, principal).await;
    }
    if !peer_rpc::front_door_admits(principal) {
        return json_error_response(&Error::Unauthorized);
    }
    let remote =
        gateway_kit::http::forwarded::resolve_edge_transport(remote_ip, principal, &parts.headers);
    let collected = match collect_budgeted_body(
        body,
        parse_content_length(&parts.headers),
        svc.max_http_body_bytes,
        &svc.http_body_budget,
        svc.body_read_timeout,
    )
    .await
    {
        Ok(b) => b,
        Err(err) => return body_collect_error_response(err),
    };
    let pq = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or(parts.uri.path());
    let resp = svc
        .handle_resolved(
            &parts.method,
            pq,
            &parts.headers,
            collected.clone_bytes(),
            remote,
        )
        .await;
    drop(collected);
    resp
}

pub async fn dispatch_raw(
    svc: &IdVaultService,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: Bytes,
    remote: FrontDoorTransport,
) -> Response<Full<Bytes>> {
    let (path, query) = match path_and_query.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path_and_query, ""),
    };

    if method == Method::GET && path == "/livez" {
        return json_resp(StatusCode::OK, &json!({ "status": "live" }));
    }
    if method == Method::GET && path == "/readyz" {
        let state = svc.readiness();
        let code = if state.ready {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        return json_resp(
            code,
            &json!({ "ready": state.ready, "sealed": state.sealed }),
        );
    }

    if let Some(resp) = handle_sys_route(svc, method, path, query, headers, &body, remote).await {
        return resp;
    }

    // `gamja-id` is the single auth HTTP front door: sessions, local/OIDC/SAML login,
    // `/auth/dav/credentials`, and static keys run on the shared credential `Authority`. These do
    // not depend on the vault seal, so they are served before the seal gate.
    if is_auth_front_door_path(path) {
        return auth_front_door(svc, method, path_and_query, headers, body, remote).await;
    }

    // Refuse crypto / token / secret operations until booted & unsealed.
    if !svc.ready_flag.load(Ordering::Acquire) || svc.keys.is_sealed() {
        return json_error_response(&Error::ResourceExhausted(
            "id-vault is bootstrapping or sealed".into(),
        ));
    }

    if let Some(resp) =
        idp::handle_idp_route(svc, method, path, query, headers, &body, remote).await
    {
        return resp;
    }

    aws_compat::handle_aws_and_vault_route(svc, method, path, query, headers, &body, remote).await
}

/// Public auth front-door paths `gamja-id` owns (`/auth` and descendants). `gamja-edge` routes
/// them here from the WebDAV host so clients keep their URLs.
pub fn is_auth_front_door_path(path: &str) -> bool {
    path == "/auth" || path.starts_with("/auth/")
}

async fn auth_front_door(
    svc: &IdVaultService,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: Bytes,
    remote: FrontDoorTransport,
) -> Response<Full<Bytes>> {
    let mut request = match Request::builder()
        .method(method.clone())
        .uri(path_and_query)
        .body(Full::new(body))
    {
        Ok(request) => request,
        Err(_) => return json_error_response(&Error::InvalidArgument("invalid auth URI".into())),
    };
    *request.headers_mut() = headers.clone();
    svc.authority
        .handle_buffered_http_request(request, remote)
        .await
}

async fn handle_sys_route(
    svc: &IdVaultService,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    remote: FrontDoorTransport,
) -> Option<Response<Full<Bytes>>> {
    match (method.clone(), path) {
        (Method::GET, "/v1/sys/seal-status") => match svc.keys.status() {
            Ok(st) => Some(json_resp(StatusCode::OK, &st)),
            Err(e) => Some(json_error_response(&e)),
        },
        (Method::POST, "/v1/sys/init") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                return Some(json_error_response(&e));
            }
            Some(match parse_json_or_empty(body) {
                Ok(v) => {
                    let threshold = v
                        .get("secret_threshold")
                        .and_then(Value::as_u64)
                        .unwrap_or(1) as u8;
                    let shares = v.get("secret_shares").and_then(Value::as_u64).unwrap_or(1) as u8;
                    match svc.keys.init_shamir(threshold, shares) {
                        Ok(out) => {
                            let keys_str: Vec<String> = out
                                .iter()
                                .map(|s| format!("{}:{}", s.index, s.value_b64))
                                .collect();
                            json_resp(StatusCode::OK, &json!({ "keys": keys_str, "shares": out }))
                        }
                        Err(e) => json_error_response(&e),
                    }
                }
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/v1/sys/unseal") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                return Some(json_error_response(&e));
            }
            Some(match parse_json(body) {
                Ok(v) => {
                    let share = parse_share_input(&v);
                    match share.and_then(|s| svc.keys.submit_unseal_share(s)) {
                        Ok(st) => json_resp(StatusCode::OK, &st),
                        Err(e) => json_error_response(&e),
                    }
                }
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/v1/sys/seal") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                return Some(json_error_response(&e));
            }
            Some(match svc.keys.seal() {
                Ok(st) => json_resp(StatusCode::OK, &st),
                Err(e) => json_error_response(&e),
            })
        }
        (Method::GET, "/v1/sys/audit/verify") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                return Some(json_error_response(&e));
            }
            Some(match svc.audit.verify_chain() {
                Ok(count) => json_resp(StatusCode::OK, &json!({ "valid": true, "entries": count })),
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/v1/sys/authz/manifest") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                return Some(json_error_response(&e));
            }
            Some(
                match serde_json::from_slice::<auth::authz::AuthzManifest>(body) {
                    Ok(manifest) => match svc.iam.apply_manifest(manifest) {
                        Ok(()) => json_resp(StatusCode::OK, &json!({ "applied": true })),
                        Err(e) => json_error_response(&e),
                    },
                    Err(_) => {
                        json_error_response(&Error::InvalidArgument("invalid AuthzManifest".into()))
                    }
                },
            )
        }
        (Method::POST, "/v1/sys/authz/static-key") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                return Some(json_error_response(&e));
            }
            Some(
                match serde_json::from_slice::<auth::static_key::CreateStaticKeyRequest>(body)
                    .map_err(|e| Error::InvalidArgument(format!("invalid JSON body: {e}").into()))
                {
                    Ok(req) => match svc.authority.create_static_key_as_root(req).await {
                        Ok(created) => json_resp(
                            StatusCode::OK,
                            &json!({
                                "created": true,
                                "access_key": created.access_key,
                                "secret_access_key": created.secret_access_key.expose_secret(),
                            }),
                        ),
                        Err(e) => json_error_response(&e),
                    },
                    Err(e) => json_error_response(&e),
                },
            )
        }
        _ => None,
    }
}

pub(crate) async fn require_admin_or_sigv4(
    svc: &IdVaultService,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    remote: FrontDoorTransport,
) -> Result<()> {
    if let Some(expected) = &svc.admin_token
        && let Some(supplied) = bearer_or_vault_token(headers)
        && model::crypto::ct_eq(supplied.as_bytes(), expected.as_bytes())
    {
        return Ok(());
    }
    let sig_req = SigV4Request {
        method: method.as_str(),
        path,
        query,
        headers,
        body: body.as_ref(),
    };
    let caller = svc
        .iam
        .verify_sigv4_with_peer(sig_req, &["iam", "sts", "kms", "secretsmanager"], remote)
        .await?;
    if caller.principal.namespace() == "root" {
        Ok(())
    } else {
        Err(Error::Unauthorized)
    }
}

pub(crate) struct IdpAuthzReq<'a> {
    pub(crate) method: &'a Method,
    pub(crate) path: &'a str,
    pub(crate) query: &'a str,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) body: &'a Bytes,
    pub(crate) remote: FrontDoorTransport,
    pub(crate) tenant: Option<&'a str>,
    pub(crate) action: &'a str,
}

pub(crate) async fn require_operator_or_tenant_iam(
    svc: &IdVaultService,
    req: IdpAuthzReq<'_>,
) -> Result<()> {
    if let Some(expected) = &svc.admin_token
        && let Some(supplied) = bearer_or_vault_token(req.headers)
        && model::crypto::ct_eq(supplied.as_bytes(), expected.as_bytes())
    {
        return Ok(());
    }
    let sig_req = SigV4Request {
        method: req.method.as_str(),
        path: req.path,
        query: req.query,
        headers: req.headers,
        body: req.body.as_ref(),
    };
    let caller = svc
        .iam
        .verify_sigv4_with_peer(
            sig_req,
            &["iam", "sts", "kms", "secretsmanager"],
            req.remote,
        )
        .await?;
    if caller.principal.namespace() == "root" {
        return Ok(());
    }
    let Some(target_tenant) = req.tenant else {
        return Err(Error::Unauthorized);
    };
    if caller.principal.namespace() != target_tenant {
        return Err(Error::Unauthorized);
    }
    let resource = format!("arn:gamja:iam::{target_tenant}:idp/{target_tenant}");
    svc.iam
        .authorize_caller(&caller, req.action, &resource, &BTreeMap::new())
}

fn parse_share_input(v: &Value) -> Result<crate::crypto::ShamirShare> {
    if let Some(obj) = v.get("share") {
        return serde::Deserialize::deserialize(obj)
            .map_err(|_| Error::InvalidArgument("invalid share object".into()));
    }
    let raw = req_str(v, "key")?;
    if let Some((idx_s, b64)) = raw.split_once(':') {
        let index: u8 = idx_s
            .trim()
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid share index".into()))?;
        let trimmed = b64.trim();
        let _ = STANDARD
            .decode(trimmed)
            .map_err(|_| Error::InvalidArgument("invalid share base64".into()))?;
        return Ok(crate::crypto::ShamirShare {
            index,
            value_b64: trimmed.to_owned(),
        });
    }
    serde_json::from_str(raw)
        .map_err(|_| Error::InvalidArgument("expected '<idx>:<b64>' key".into()))
}

pub(crate) fn bearer_or_vault_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(v) = headers.get("x-vault-token").and_then(|h| h.to_str().ok()) {
        return Some(v.trim());
    }
    headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
}

const MAX_FORM_URLENCODED_PAIRS: usize = 128;

pub(crate) fn parse_form_urlencoded(bytes: &[u8]) -> BTreeMap<String, String> {
    model::encoding::parse_urlencoded_map(bytes, MAX_FORM_URLENCODED_PAIRS)
}

pub(crate) fn parse_json(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice(bytes).map_err(|_| Error::InvalidArgument("invalid JSON body".into()))
}

pub(crate) fn parse_json_or_empty(bytes: &[u8]) -> Result<Value> {
    if bytes.is_empty() {
        Ok(json!({}))
    } else {
        parse_json(bytes)
    }
}

pub(crate) fn json_resp<T: serde::Serialize>(
    status: StatusCode,
    payload: &T,
) -> Response<Full<Bytes>> {
    json_response(status, payload, "application/json")
}

pub(crate) fn amz_json_resp(status: StatusCode, payload: &Value) -> Response<Full<Bytes>> {
    json_response(status, payload, "application/x-amz-json-1.1")
}

fn json_response<T: serde::Serialize>(
    status: StatusCode,
    payload: &T,
    content_type: &'static str,
) -> Response<Full<Bytes>> {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .body(Full::new(Bytes::from(body)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

pub(crate) fn json_error_response(err: &Error) -> Response<Full<Bytes>> {
    let status = status_for_error(err);
    let code = format!("{:?}", err.kind());
    json_resp(
        status,
        &json!({ "__type": code, "message": err.to_string(), "error": err.to_string() }),
    )
}

pub(crate) fn status_for_error(err: &Error) -> StatusCode {
    StatusCode::from_u16(err.kind().rpc_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

fn body_collect_error_response(err: BodyCollectError) -> Response<Full<Bytes>> {
    let status = StatusCode::from_u16(err.request_status()).unwrap_or(StatusCode::BAD_REQUEST);
    let (code, message) = match err {
        BodyCollectError::Read(BodyReadError::TooLarge) => {
            ("PayloadTooLarge", "HTTP body exceeds size limit")
        }
        BodyCollectError::Read(BodyReadError::TimedOut) => {
            ("RequestTimeout", "HTTP body read timed out")
        }
        BodyCollectError::Read(BodyReadError::StreamFailed) => {
            ("InvalidArgument", "failed to read HTTP request body")
        }
        BodyCollectError::BudgetExhausted => (
            "ResourceExhausted",
            "in-flight HTTP request body memory budget exhausted",
        ),
    };
    json_resp(
        status,
        &json!({ "__type": code, "message": message, "error": message }),
    )
}

