//! AWS STS Query XML, Secrets Manager (`secretsmanager.*`), KMS (`TrentService.*`),
//! Vault/ESO (`/v1/secret/data/*`, `/v1/auth/{kubernetes,jwt}/login`), and PKI/SSH routes.

mod registry;

use super::{
    amz_json_resp, bearer_or_vault_token, json_error_response, json_resp, parse_form_urlencoded,
    parse_json, status_for_error,
};
use crate::{
    IdVaultService,
    authz_bridge::{IamBridge, VerifiedCaller, account_for_ns},
    idp::{DirectoryService, OidcIdp},
    pki_ssh::{IssueCertRequest, SignSshRequest},
    secrets::SecretRequestOpts,
    sts::format_sts_error_xml,
};
use auth::http::front_door::FrontDoorTransport;
use auth::{authz::pure_eval::mint_principal, sigv4::SigV4Request};
use bytes::Bytes;
use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, PrincipalKind};
use contracts::headers::{AS_OF, BRANCH, amz};
use gateway_kit::runtime::{spawn_blocking_mutation, spawn_blocking_read};
use http::{HeaderMap, Method, Response, StatusCode, header};
use http_body_util::Full;
use model::{Error, Result, time::now_secs};
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};

pub async fn handle_aws_and_vault_route(
    svc: &IdVaultService,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    remote: FrontDoorTransport,
) -> Response<Full<Bytes>> {
    let ctx = HttpReqCtx {
        method,
        path,
        query,
        headers,
        body,
        remote,
    };
    if path == contracts::public_api::STACK_PATH
        || path
            .strip_prefix(contracts::public_api::STACK_PATH)
            .is_some_and(|rest| rest.starts_with('/'))
    {
        return registry::handle(svc, ctx).await;
    }
    // Even read-shaped domain operations commit an audit record. Await the
    // mutation worker before returning any secret, signature or credential.
    // 1. AWS JSON 1.1 Targets (`X-Amz-Target: secretsmanager.*` | `TrentService.*`)
    if method == Method::POST
        && let Some(target) = headers.get(amz::TARGET).and_then(|v| v.to_str().ok())
    {
        if let Some(op) = target.strip_prefix("secretsmanager.") {
            let caller = match verify_sigv4(svc, ctx, &["secretsmanager"]).await {
                Ok(c) => c,
                Err(e) => return amz_error_resp(&e),
            };
            let json_body = match parse_json(body) {
                Ok(v) => v,
                Err(e) => return amz_error_resp(&e),
            };
            let opts = extract_secret_opts(headers);
            let service = Arc::clone(&svc.secrets);
            let op = op.to_owned();
            return match spawn_blocking_mutation("id-vault secrets target", move || {
                service.handle_target(&op, &json_body, &caller, &opts)
            })
            .await
            {
                Ok(v) => amz_json_resp(StatusCode::OK, &v),
                Err(e) => amz_error_resp(&e),
            };
        }
        if let Some(op) = target.strip_prefix("TrentService.") {
            let caller = match verify_sigv4(svc, ctx, &["kms"]).await {
                Ok(c) => c,
                Err(e) => return amz_error_resp(&e),
            };
            let json_body = match parse_json(body) {
                Ok(v) => v,
                Err(e) => return amz_error_resp(&e),
            };
            let service = Arc::clone(&svc.kms);
            let op = op.to_owned();
            return match spawn_blocking_mutation("id-vault kms target", move || {
                service.handle_target(&op, &json_body, &caller)
            })
            .await
            {
                Ok(v) => amz_json_resp(StatusCode::OK, &v),
                Err(e) => amz_error_resp(&e),
            };
        }
    }

    // 2. AWS STS Query XML (`POST /` or `POST /sts`)
    if method == Method::POST && (path == "/" || path == "/sts") {
        let mut params = parse_form_urlencoded(query.as_bytes());
        params.extend(parse_form_urlencoded(body));
        let action = params.get("Action").map(String::as_str).unwrap_or("");
        let caller = if action == "AssumeRoleWithWebIdentity" {
            None
        } else {
            match verify_sigv4(svc, ctx, &["sts"]).await {
                Ok(c) => Some(c),
                Err(e) => return xml_error_resp(&e),
            }
        };
        return match svc.sts.handle_query(&params, caller.as_ref()).await {
            Ok(xml) => xml_resp(StatusCode::OK, xml),
            Err(e) => xml_error_resp(&e),
        };
    }

    // 3. Vault/ESO KV v2 (`/v1/secret/data/<path>`)
    if let Some(secret_path) = path.strip_prefix("/v1/secret/data/") {
        let caller = match authenticate_sigv4_or_bearer(svc, ctx, &["secretsmanager"]).await {
            Ok(c) => c,
            Err(e) => return json_error_response(&e),
        };
        let opts = extract_secret_opts(headers);
        let secrets = Arc::clone(&svc.secrets);
        let path = secret_path.to_owned();
        return match *method {
            Method::GET => {
                vault_mutation("read Vault secret", move || {
                    secrets.vault_kv_get(&path, &caller, &opts)
                })
                .await
            }
            Method::POST | Method::PUT => match parse_json(body) {
                Ok(v) => {
                    vault_mutation("write Vault secret", move || {
                        secrets.vault_kv_put(&path, &v, &caller, &opts)
                    })
                    .await
                }
                Err(e) => json_error_response(&e),
            },
            Method::DELETE => {
                vault_mutation("delete Vault secret", move || {
                    secrets.vault_kv_delete(&path, &caller, &opts)
                })
                .await
            }
            _ => json_error_response(&Error::InvalidArgument(
                "unsupported method on /v1/secret/data".into(),
            )),
        };
    }

    // 4. Vault/ESO Kubernetes / JWT Auth Login (`/v1/auth/{kubernetes,jwt}/login`)
    if method == Method::POST
        && (path == "/v1/auth/kubernetes/login" || path == "/v1/auth/jwt/login")
    {
        let v = match parse_json(body) {
            Ok(v) => v,
            Err(e) => return json_error_response(&e),
        };
        let idp = Arc::clone(&svc.idp);
        let iam = Arc::clone(&svc.iam);
        return vault_mutation("Vault JWT login", move || {
            handle_vault_jwt_login(&idp, &iam, v)
        })
        .await;
    }

    // 5. Dynamic PKI (`POST /v1/pki/issue/<role>`)
    if method == Method::POST
        && let Some(role) = path.strip_prefix("/v1/pki/issue/")
    {
        let caller = match authenticate_sigv4_or_bearer(svc, ctx, &["pki"]).await {
            Ok(c) => c,
            Err(e) => return json_error_response(&e),
        };
        return match serde_json::from_slice::<IssueCertRequest>(body) {
            Ok(req) => {
                let signer = Arc::clone(&svc.pki_ssh);
                let role = role.to_owned();
                vault_mutation("id-vault issue_certificate", move || {
                    signer.issue_certificate(&role, &req, &caller)
                })
                .await
            }
            Err(_) => {
                json_error_response(&Error::InvalidArgument("invalid IssueCertRequest".into()))
            }
        };
    }

    // 6. Dynamic SSH CA (`POST /v1/ssh/sign/<role>`)
    if method == Method::POST
        && let Some(role) = path.strip_prefix("/v1/ssh/sign/")
    {
        let caller = match authenticate_sigv4_or_bearer(svc, ctx, &["ssh"]).await {
            Ok(c) => c,
            Err(e) => return json_error_response(&e),
        };
        return match serde_json::from_slice::<SignSshRequest>(body) {
            Ok(req) => {
                let signer = Arc::clone(&svc.pki_ssh);
                let role = role.to_owned();
                vault_mutation("id-vault sign_ssh_key", move || {
                    signer.sign_ssh_key(&role, &req, &caller)
                })
                .await
            }
            Err(_) => json_error_response(&Error::InvalidArgument("invalid SignSshRequest".into())),
        };
    }

    json_error_response(&Error::NotFound)
}

async fn vault_mutation<T: serde::Serialize + Send + 'static>(
    context: &'static str,
    op: impl FnOnce() -> Result<T> + Send + 'static,
) -> Response<Full<Bytes>> {
    match spawn_blocking_mutation(context, op).await {
        Ok(v) => json_resp(StatusCode::OK, &v),
        Err(e) => json_error_response(&e),
    }
}

fn handle_vault_jwt_login(idp: &OidcIdp, iam: &IamBridge, v: Value) -> Result<Value> {
    let jwt = v
        .get("jwt")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidArgument("missing jwt".into()))?;
    let role_name = v
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidArgument("missing role".into()))?;
    let claims = idp.verify_access_token(jwt)?;
    if let Some(req_tenant) = v.get("tenant").and_then(Value::as_str)
        && req_tenant != claims.tenant
    {
        return Err(Error::Unauthorized);
    }
    let scope = v
        .get("scope")
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| Error::InvalidArgument("invalid_scope".into()))
        })
        .transpose()?;
    let resp = idp.mint_vault_role_token(iam, jwt, role_name, scope)?;
    Ok(json!({
        "auth": {
            "client_token": resp.access_token,
            "lease_duration": resp.expires_in,
            "renewable": false,
            "metadata": { "role": role_name, "tenant": claims.tenant, "sub": claims.sub }
        }
    }))
}

struct HttpReqCtx<'a> {
    method: &'a Method,
    path: &'a str,
    query: &'a str,
    headers: &'a HeaderMap,
    body: &'a Bytes,
    remote: FrontDoorTransport,
}

async fn verify_sigv4(
    svc: &IdVaultService,
    ctx: HttpReqCtx<'_>,
    services: &[&str],
) -> Result<VerifiedCaller> {
    svc.iam
        .verify_sigv4_with_peer(
            SigV4Request {
                method: ctx.method.as_str(),
                path: ctx.path,
                query: ctx.query,
                headers: ctx.headers,
                body: ctx.body.as_ref(),
            },
            services,
            ctx.remote,
        )
        .await
}

async fn authenticate_sigv4_or_bearer(
    svc: &IdVaultService,
    ctx: HttpReqCtx<'_>,
    services: &[&str],
) -> Result<VerifiedCaller> {
    if ctx.headers.contains_key(header::AUTHORIZATION)
        && ctx
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256"))
    {
        return verify_sigv4(svc, ctx, services).await;
    }
    let tok = bearer_or_vault_token(ctx.headers).ok_or(Error::Unauthorized)?;
    let tok = tok.to_owned();
    let idp = Arc::clone(&svc.idp);
    let dir = svc.dir.clone();
    let iam = Arc::clone(&svc.iam);
    let remote = ctx.remote;
    spawn_blocking_read("verify Vault bearer", move || {
        verify_bearer(&idp, &dir, &iam, &tok, remote)
    })
    .await
}

fn verify_bearer(
    idp: &OidcIdp,
    dir: &DirectoryService,
    iam: &IamBridge,
    tok: &str,
    transport: FrontDoorTransport,
) -> Result<VerifiedCaller> {
    let claims = idp.verify_vault_bearer_token(tok)?;
    let role_name = claims
        .vault_role
        .as_deref()
        .filter(|r| !r.is_empty())
        .ok_or(Error::Unauthorized)?;
    let user = dir
        .get_user(&claims.tenant, &claims.sub)?
        .ok_or(Error::Unauthorized)?;
    if user.status != crate::idp::UserStatus::Active {
        return Err(Error::Unauthorized);
    }
    let role_arn = crate::idp::vault_token::evaluate_vault_role_trust(iam, &claims, role_name)?;
    let (tags, trans) = crate::idp::vault_token::extract_effective_tags(&claims);
    let source_aud = claims.source_aud.clone().ok_or(Error::Unauthorized)?;
    let session_name = format!("vault-jwt-{}", claims.sub);
    let principal = mint_principal(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!(
            "arn:gamja:sts::{}:assumed-role/{role_name}/{session_name}",
            claims.tenant
        ),
        namespace: claims.tenant.clone(),
        userid: claims.sub.clone(),
        role_name: Some(role_name.to_owned()),
        role_session_name: Some(session_name),
        source_identity: None,
        issuer: Some(claims.iss),
        sub: Some(claims.sub),
        aud: vec![source_aud],
        tags,
        transitive_tag_keys: trans,
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(claims.exp.max(now_secs() + 1)),
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;
    Ok(VerifiedCaller {
        account_id: account_for_ns(&claims.tenant),
        principal,
        role_arn: Some(role_arn),
        inline_policy_json: None,
        session_policy_json: None,
        email_verified: claims.email_verified,
        chain_depth: 0,
        expires_at_sec: Some(claims.exp),
        access_key_id: None,
        signing_session: None,
        source_ip: transport.source_ip,
        secure_transport: transport.secure_transport,
    })
}

fn extract_secret_opts(headers: &HeaderMap) -> SecretRequestOpts {
    let branch = headers
        .get(BRANCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let as_of_ms = headers
        .get(AS_OF)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    SecretRequestOpts { branch, as_of_ms }
}

fn aws_status_for_error(err: &Error) -> StatusCode {
    match err {
        Error::Unauthorized => StatusCode::FORBIDDEN,
        _ => status_for_error(err),
    }
}

fn amz_error_resp(err: &Error) -> Response<Full<Bytes>> {
    let code = match err {
        Error::Unauthorized => "AccessDeniedException",
        Error::NotFound => "ResourceNotFoundException",
        Error::Conflict(_) => "ResourceExistsException",
        Error::InvalidArgument(_) => "InvalidParameterException",
        _ => "InternalServiceError",
    };
    amz_json_resp(
        aws_status_for_error(err),
        &json!({ "__type": code, "message": err.to_string(), "Message": err.to_string() }),
    )
}

fn xml_resp(status: StatusCode, xml: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/xml")
        .body(Full::new(Bytes::from(xml)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn xml_error_resp(err: &Error) -> Response<Full<Bytes>> {
    let code = match err {
        Error::Unauthorized => "AccessDenied",
        Error::InvalidArgument(_) => "InvalidParameterValue",
        _ => "InternalFailure",
    };
    xml_resp(
        aws_status_for_error(err),
        format_sts_error_xml(code, &err.to_string()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_does_not_redeclare_contract_header_names() {
        let source = include_str!("aws_compat.rs");
        for name in [amz::TARGET, BRANCH, AS_OF] {
            assert!(
                !source.contains(&format!("{name:?}")),
                "use the shared constant for {name}"
            );
        }
    }

    #[test]
    fn secret_options_preserve_branch_and_timestamp_bounds() {
        let mut headers = HeaderMap::new();
        headers.insert(BRANCH, "Release".parse().unwrap());
        for timestamp in [0, u64::MAX] {
            headers.insert(AS_OF, timestamp.into());
            let opts = extract_secret_opts(&headers);
            assert_eq!(opts.branch.as_deref(), Some("Release"));
            assert_eq!(opts.as_of_ms, Some(timestamp));
        }
    }

    #[test]
    fn missing_or_invalid_secret_options_are_ignored() {
        let mut headers = HeaderMap::new();
        let opts = extract_secret_opts(&headers);
        assert_eq!(opts.branch, None);
        assert_eq!(opts.as_of_ms, None);

        headers.insert(BRANCH, http::HeaderValue::from_bytes(b"\xff").unwrap());
        headers.insert(AS_OF, "18446744073709551616".parse().unwrap());
        let opts = extract_secret_opts(&headers);
        assert_eq!(opts.branch, None);
        assert_eq!(opts.as_of_ms, None);
    }
}
