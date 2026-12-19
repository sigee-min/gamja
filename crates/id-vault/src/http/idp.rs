//! OIDC 1.0 / OAuth 2.1, Directory, Mail Settings, Email Verification, and Simulator HTTP routes.

mod oauth_client;

use super::{
    IdpAuthzReq, bearer_or_vault_token, idp_oauth, json_error_response, json_resp,
    parse_form_urlencoded, parse_json, req_str, require_admin_or_sigv4,
    require_operator_or_tenant_iam, result_json,
};
use crate::{
    IdVaultService,
    idp::{
        directory::CreateUserReq,
        mail::{PutEmailSettingsReq, load_email_settings, redact_settings, save_email_settings},
        types::{EmailDomainPolicy, SimulateTokenReq},
        vault_token::RECENT_SESSION_MAX_AGE_SECS,
        verify_email::{SendVerificationReq, VerifyEmailReq},
    },
};
use auth::http::front_door::FrontDoorTransport;
use bytes::Bytes;
use contracts::iam_actions::iam as iam_act;
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::Full;
use model::{Error, Result};
use oauth_client::{handle_upsert_client, split_client};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const VERIFY_EMAIL_HTML: &[u8] = br#"<!doctype html><html><head><meta charset="utf-8"><title>Verify Email</title></head><body><h1>Verify your Gamja email</h1><form id="f"><label>Session token <input id="t" type="password" required></label><button type="submit">Confirm</button></form><pre id="out"></pre><script>const p=new URLSearchParams(location.search);document.getElementById('f').onsubmit=async(e)=>{e.preventDefault();const r=await fetch('/v1/idp/email/verify',{method:'POST',headers:{'content-type':'application/json','authorization':'Bearer '+document.getElementById('t').value},body:JSON.stringify({tenant:p.get('tenant'),user_id:p.get('user_id'),magic_token:p.get('magic_token')})});document.getElementById('out').textContent=await r.text();};</script></body></html>"#;

pub async fn handle_idp_route(
    svc: &IdVaultService,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    remote: FrontDoorTransport,
) -> Option<Response<Full<Bytes>>> {
    let base = IdpAuthzReq {
        method,
        path,
        query,
        headers,
        body,
        remote,
        tenant: None,
        action: "",
    };
    let res = match (method.clone(), path) {
        (Method::GET, "/.well-known/openid-configuration") => {
            json_resp(StatusCode::OK, &svc.idp.discovery_document())
        }
        (Method::GET, "/.well-known/jwks.json") => result_json(svc.idp.jwks_document()),
        (Method::POST, "/v1/idp/jwks/rotate") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                json_error_response(&e)
            } else {
                result_json(
                    svc.idp
                        .rotate_signing_key()
                        .map(|(kid, _)| json!({ "kid": kid })),
                )
            }
        }
        (Method::POST, "/v1/idp/tenants") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                json_error_response(&e)
            } else {
                result_json(decode_input::<TenantInput>(body).and_then(|req| {
                    svc.dir.upsert_tenant(
                        &req.tenant,
                        EmailDomainPolicy {
                            allowed_email_domains: req.allowed_email_domains,
                        },
                    )
                }))
            }
        }
        (Method::POST, "/v1/idp/users") => {
            let res: Result<Value> = async {
                let req: CreateUserReq = serde_json::from_slice(body)
                    .map_err(|_| Error::InvalidArgument("invalid CreateUserReq".into()))?;
                tenant_authz(svc, &base, Some(&req.tenant), iam_act::CREATE_USER).await?;
                let hash = match req.password.as_deref() {
                    Some(pw) => {
                        let key = format!("create-user:{}:{}", req.tenant, req.user_id);
                        Some(
                            svc.password_guard
                                .hash_password(&key, remote.source_ip, pw.to_owned())
                                .await?,
                        )
                    }
                    None => None,
                };
                let u = svc.dir.create_user_with_hash(&req, hash)?;
                // Keep the creation response independent of credentials added to the durable record.
                Ok(json!({
                    "tenant": u.tenant,
                    "user_id": u.user_id,
                    "email": u.email,
                    "email_verified": u.email_verified,
                    "email_verified_at_ms": u.email_verified_at_ms,
                    "principal_tags": u.principal_tags,
                    "transitive_tag_keys": u.transitive_tag_keys,
                    "status": u.status,
                    "created_at_ms": u.created_at_ms,
                    "updated_at_ms": u.updated_at_ms,
                }))
            }
            .await;
            result_json(res)
        }
        (Method::POST, "/v1/idp/groups") => {
            let res: Result<Value> = async {
                let req: GroupInput = decode_input(body)?;
                tenant_authz(svc, &base, Some(&req.tenant), iam_act::CREATE_GROUP).await?;
                let g = svc
                    .dir
                    .create_group(&req.tenant, &req.group_name, req.principal_tags)?;
                Ok(json!({
                    "tenant": g.tenant,
                    "group_name": g.group_name,
                    "principal_tags": g.principal_tags,
                    "created_at_ms": g.created_at_ms,
                    "updated_at_ms": g.updated_at_ms,
                }))
            }
            .await;
            result_json(res)
        }
        (Method::POST, "/v1/idp/groups/members") => {
            let res = async {
                let req: MemberInput = decode_input(body)?;
                tenant_authz(svc, &base, Some(&req.tenant), iam_act::ADD_USER_TO_GROUP).await?;
                svc.dir.add_group_membership(
                    &req.tenant,
                    &req.user_id,
                    &req.group_name,
                    req.ttl_secs,
                )
            }
            .await;
            result_json(res)
        }
        (Method::POST, "/v1/idp/clients") => {
            let res = async {
                let (client_val, secret) = split_client(parse_json(body)?)?;
                let tenant = client_val.get("tenant").and_then(Value::as_str);
                tenant_authz(svc, &base, tenant, iam_act::CREATE_OAUTH_CLIENT).await?;
                handle_upsert_client(svc, client_val, secret, remote).await
            }
            .await;
            result_json(res)
        }
        (Method::GET, "/v1/idp/settings/email")
        | (Method::PUT, "/v1/idp/settings/email")
        | (Method::POST, "/v1/idp/settings/email/test") => {
            let tenant = query_param(query, "tenant").unwrap_or_else(|| "default".to_owned());
            if let Err(e) =
                tenant_authz(svc, &base, Some(&tenant), iam_act::MANAGE_EMAIL_SETTINGS).await
            {
                json_error_response(&e)
            } else {
                match (method.clone(), path) {
                    (Method::GET, _) => result_json(
                        load_email_settings(&svc.store, &tenant)
                            .map(|rec| json!({ "settings": rec.as_ref().map(redact_settings) })),
                    ),
                    (Method::PUT, _) => result_json(
                        serde_json::from_slice::<PutEmailSettingsReq>(body)
                            .map_err(|_| {
                                Error::InvalidArgument("invalid PutEmailSettingsReq".into())
                            })
                            .and_then(|req| {
                                save_email_settings(&svc.store, &svc.keys, &tenant, &req)
                            }),
                    ),
                    _ => result_json(
                        async {
                            let v = parse_json(body)?;
                            handle_test_email(svc, &tenant, &v).await?;
                            Ok(json!({ "sent": true }))
                        }
                        .await,
                    ),
                }
            }
        }
        (Method::POST, "/v1/idp/email/send-verification") => result_json(
            async {
                let claims = require_recent_session(svc, headers)?;
                let req: SendVerificationReq = serde_json::from_slice(body)
                    .map_err(|_| Error::InvalidArgument("invalid SendVerificationReq".into()))?;
                if req.tenant != claims.tenant || req.user_id != claims.sub {
                    return Err(Error::Unauthorized);
                }
                let source_ip = remote.source_ip.ok_or_else(|| {
                    Error::InvalidArgument(
                        "verification requires a transport source address".into(),
                    )
                })?;
                svc.email_verifier
                    .send_verification(&svc.keys, &req, source_ip)
                    .await
            }
            .await,
        ),
        (Method::POST, "/v1/idp/email/verify") => result_json((|| {
            let claims = require_recent_session(svc, headers)?;
            let req: VerifyEmailReq = serde_json::from_slice(body)
                .map_err(|_| Error::InvalidArgument("invalid VerifyEmailReq".into()))?;
            if req.tenant != claims.tenant || req.user_id != claims.sub {
                return Err(Error::Unauthorized);
            }
            svc.email_verifier.verify_code(&req)
        })()),
        (Method::GET, "/verify-email") => Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .header("cache-control", "no-store")
            .header("x-content-type-options", "nosniff")
            .body(Full::new(Bytes::from_static(VERIFY_EMAIL_HTML)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        (Method::GET, "/v1/idp/email/verify") => result_json((|| {
            let claims = require_recent_session(svc, headers)?;
            let params = parse_form_urlencoded(query.as_bytes());
            let req = VerifyEmailReq {
                tenant: params
                    .get("tenant")
                    .cloned()
                    .unwrap_or_else(|| claims.tenant.clone()),
                user_id: params
                    .get("user_id")
                    .cloned()
                    .unwrap_or_else(|| claims.sub.clone()),
                otp: params.get("otp").cloned(),
                magic_token: params.get("magic_token").cloned(),
            };
            if req.tenant != claims.tenant || req.user_id != claims.sub {
                return Err(Error::Unauthorized);
            }
            svc.email_verifier.verify_code(&req)
        })()),
        (Method::POST, "/oauth2/webauthn/challenge") => {
            idp_oauth::handle_webauthn_challenge(svc, body)
        }
        (Method::POST, "/oauth2/authorize") => result_json(
            async {
                let code =
                    idp_oauth::handle_oauth_authorize(svc, parse_json(body)?, remote).await?;
                Ok(json!({ "code": code }))
            }
            .await,
        ),
        (Method::POST, "/oauth2/token") => {
            result_json(idp_oauth::handle_oauth_token(svc, headers, body, remote).await)
        }
        (Method::POST, "/oauth2/device_authorization") => {
            idp_oauth::handle_device_authorization(svc, headers, body)
        }
        (Method::GET, crate::idp::device::VERIFY_PATH) => {
            idp_oauth::handle_device_preview(svc, headers, query)
        }
        (Method::POST, "/oauth2/device/approve") => {
            idp_oauth::handle_device_approve(svc, headers, body)
        }
        (Method::GET, "/oauth2/userinfo") => result_json(
            bearer_or_vault_token(headers)
                .ok_or(Error::Unauthorized)
                .and_then(|tok| svc.idp.verify_access_token(tok)),
        ),
        (Method::POST, "/v1/idp/simulate-token") => result_json(
            async {
                let req: SimulateTokenReq = serde_json::from_slice(body)
                    .map_err(|_| Error::InvalidArgument("invalid SimulateTokenReq".into()))?;
                tenant_authz(
                    svc,
                    &base,
                    Some(&req.tenant),
                    iam_act::SIMULATE_PRINCIPAL_POLICY,
                )
                .await?;
                svc.idp.simulate_token(&svc.iam, &req)
            }
            .await,
        ),
        _ => return None,
    };
    Some(res)
}

async fn tenant_authz(
    svc: &IdVaultService,
    base: &IdpAuthzReq<'_>,
    tenant: Option<&str>,
    action: &'static str,
) -> Result<()> {
    require_operator_or_tenant_iam(
        svc,
        IdpAuthzReq {
            method: base.method,
            path: base.path,
            query: base.query,
            headers: base.headers,
            body: base.body,
            remote: base.remote,
            tenant,
            action,
        },
    )
    .await
}

pub(super) fn decode_input<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T> {
    // Serde also accepts positional arrays for structs. These routes require named fields.
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Error::InvalidArgument("expected JSON object".into()));
    }
    serde_json::from_slice(body)
        .map_err(|_| Error::InvalidArgument("invalid request fields".into()))
}

pub(super) fn required_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<String, D::Error> {
    let value = <String as serde::Deserialize>::deserialize(d)?;
    if value.is_empty() {
        return Err(serde::de::Error::custom("empty required field"));
    }
    Ok(value)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TenantInput {
    #[serde(deserialize_with = "required_string")]
    tenant: String,
    #[serde(default)]
    allowed_email_domains: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupInput {
    #[serde(deserialize_with = "required_string")]
    tenant: String,
    #[serde(deserialize_with = "required_string")]
    group_name: String,
    #[serde(default)]
    principal_tags: BTreeMap<String, String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberInput {
    #[serde(deserialize_with = "required_string")]
    tenant: String,
    #[serde(deserialize_with = "required_string")]
    user_id: String,
    #[serde(deserialize_with = "required_string")]
    group_name: String,
    #[serde(default, deserialize_with = "present_ttl")]
    ttl_secs: Option<u64>,
}

// Only omission means permanent membership. A supplied null must fail.
fn present_ttl<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<u64>, D::Error> {
    <u64 as serde::Deserialize>::deserialize(d).map(Some)
}

fn require_recent_session(
    svc: &IdVaultService,
    headers: &HeaderMap,
) -> Result<crate::idp::OidcClaims> {
    let tok = bearer_or_vault_token(headers).ok_or(Error::Unauthorized)?;
    svc.idp
        .verify_interactive_session_token(tok, Some(RECENT_SESSION_MAX_AGE_SECS))
}

async fn handle_test_email(svc: &IdVaultService, tenant: &str, v: &Value) -> Result<()> {
    let to = req_str(v, "to")?;
    let cfg = load_email_settings(&svc.store, tenant)?.ok_or(Error::NotFound)?;
    crate::idp::mail::send_with_settings(
        &svc.keys,
        &cfg,
        &crate::idp::MailMessage {
            from: cfg.from_address.clone(),
            to: to.to_owned(),
            subject: "Gamja IdP email settings test".to_owned(),
            text_body: "Your Gamja IdP email transport test succeeded.".to_owned(),
        },
        None,
    )
    .await
}

fn query_param(query: &str, name: &str) -> Option<String> {
    parse_form_urlencoded(query.as_bytes()).remove(name)
}
