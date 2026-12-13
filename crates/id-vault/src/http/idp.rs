//! OIDC 1.0 / OAuth 2.1, Directory, Mail Settings, Email Verification, and Simulator HTTP routes.

mod created_user;
use super::{
    IdpAuthzReq, bearer_or_vault_token, idp_oauth, json_error_response, json_resp,
    parse_form_urlencoded, parse_json, req_str, require_admin_or_sigv4,
    require_operator_or_tenant_iam,
};
use crate::{
    IdVaultService,
    idp::{
        directory::CreateUserReq,
        mail::{PutEmailSettingsReq, load_email_settings, redact_settings, save_email_settings},
        types::{EmailDomainPolicy, OAuthClientRecord, SimulateTokenReq},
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
    match (method.clone(), path) {
        (Method::GET, "/.well-known/openid-configuration") => {
            Some(json_resp(StatusCode::OK, &svc.idp.discovery_document()))
        }
        (Method::GET, "/.well-known/jwks.json") => Some(match svc.idp.jwks_document() {
            Ok(doc) => json_resp(StatusCode::OK, &doc),
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/idp/jwks/rotate") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                return Some(json_error_response(&e));
            }
            Some(match svc.idp.rotate_signing_key() {
                Ok((kid, _)) => json_resp(StatusCode::OK, &json!({ "kid": kid })),
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/v1/idp/tenants") => {
            if let Err(e) =
                require_admin_or_sigv4(svc, method, path, query, headers, body, remote).await
            {
                return Some(json_error_response(&e));
            }
            Some(
                match decode_input::<TenantInput>(body).and_then(|req| {
                    svc.dir.upsert_tenant(
                        &req.tenant,
                        EmailDomainPolicy {
                            allowed_email_domains: req.allowed_email_domains,
                        },
                    )
                }) {
                    Ok(rec) => json_resp(StatusCode::OK, &rec),
                    Err(e) => json_error_response(&e),
                },
            )
        }
        (Method::POST, "/v1/idp/users") => {
            Some(match serde_json::from_slice::<CreateUserReq>(body) {
                Ok(req) => {
                    if let Err(e) = require_operator_or_tenant_iam(
                        svc,
                        IdpAuthzReq {
                            method,
                            path,
                            query,
                            headers,
                            body,
                            remote,
                            tenant: Some(&req.tenant),
                            action: iam_act::CREATE_USER,
                        },
                    )
                    .await
                    {
                        return Some(json_error_response(&e));
                    }
                    let client_ip = remote.source_ip;
                    let hash = match req.password.as_deref() {
                        Some(pw) => {
                            let key = format!("create-user:{}:{}", req.tenant, req.user_id);
                            match svc
                                .password_guard
                                .hash_password(&key, client_ip, pw.to_owned())
                                .await
                            {
                                Ok(h) => Some(h),
                                Err(e) => return Some(json_error_response(&e)),
                            }
                        }
                        None => None,
                    };
                    match svc.dir.create_user_with_hash(&req, hash) {
                        Ok(u) => json_resp(StatusCode::OK, &created_user::public_view(&u)),
                        Err(e) => json_error_response(&e),
                    }
                }
                Err(_) => {
                    json_error_response(&Error::InvalidArgument("invalid CreateUserReq".into()))
                }
            })
        }
        (Method::POST, "/v1/idp/groups") => Some(match decode_input::<GroupInput>(body) {
            Ok(req) => {
                if let Err(e) = require_operator_or_tenant_iam(
                    svc,
                    IdpAuthzReq {
                        method,
                        path,
                        query,
                        headers,
                        body,
                        remote,
                        tenant: Some(&req.tenant),
                        action: iam_act::CREATE_GROUP,
                    },
                )
                .await
                {
                    return Some(json_error_response(&e));
                }
                match svc
                    .dir
                    .create_group(&req.tenant, &req.group_name, req.principal_tags)
                {
                    Ok(mut g) => {
                        g.membership_id = None;
                        json_resp(StatusCode::OK, &g)
                    }
                    Err(e) => json_error_response(&e),
                }
            }
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/idp/groups/members") => Some(match decode_input::<MemberInput>(body) {
            Ok(req) => {
                if let Err(e) = require_operator_or_tenant_iam(
                    svc,
                    IdpAuthzReq {
                        method,
                        path,
                        query,
                        headers,
                        body,
                        remote,
                        tenant: Some(&req.tenant),
                        action: iam_act::ADD_USER_TO_GROUP,
                    },
                )
                .await
                {
                    return Some(json_error_response(&e));
                }
                match svc.dir.add_group_membership(
                    &req.tenant,
                    &req.user_id,
                    &req.group_name,
                    req.ttl_secs,
                ) {
                    Ok(m) => json_resp(StatusCode::OK, &m),
                    Err(e) => json_error_response(&e),
                }
            }
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/idp/clients") => Some(match parse_json(body) {
            Ok(v) => {
                let (client_val, secret) = match split_client(v) {
                    Ok(parts) => parts,
                    Err(e) => return Some(json_error_response(&e)),
                };
                let tenant = client_val.get("tenant").and_then(Value::as_str);
                if let Err(e) = require_operator_or_tenant_iam(
                    svc,
                    IdpAuthzReq {
                        method,
                        path,
                        query,
                        headers,
                        body,
                        remote,
                        tenant,
                        action: iam_act::CREATE_OAUTH_CLIENT,
                    },
                )
                .await
                {
                    return Some(json_error_response(&e));
                }
                match handle_upsert_client(svc, client_val, secret, remote).await {
                    Ok(c) => json_resp(StatusCode::OK, &c),
                    Err(e) => json_error_response(&e),
                }
            }
            Err(e) => json_error_response(&e),
        }),
        (Method::GET, "/v1/idp/settings/email") => {
            let tenant = query_param(query, "tenant").unwrap_or_else(|| "default".to_owned());
            if let Err(e) = require_operator_or_tenant_iam(
                svc,
                IdpAuthzReq {
                    method,
                    path,
                    query,
                    headers,
                    body,
                    remote,
                    tenant: Some(&tenant),
                    action: iam_act::MANAGE_EMAIL_SETTINGS,
                },
            )
            .await
            {
                return Some(json_error_response(&e));
            }
            Some(match handle_get_email_settings(svc, &tenant) {
                Ok(v) => json_resp(StatusCode::OK, &v),
                Err(e) => json_error_response(&e),
            })
        }
        (Method::PUT, "/v1/idp/settings/email") => {
            let tenant = query_param(query, "tenant").unwrap_or_else(|| "default".to_owned());
            if let Err(e) = require_operator_or_tenant_iam(
                svc,
                IdpAuthzReq {
                    method,
                    path,
                    query,
                    headers,
                    body,
                    remote,
                    tenant: Some(&tenant),
                    action: iam_act::MANAGE_EMAIL_SETTINGS,
                },
            )
            .await
            {
                return Some(json_error_response(&e));
            }
            Some(match serde_json::from_slice::<PutEmailSettingsReq>(body) {
                Ok(req) => match save_email_settings(&svc.store, &svc.keys, &tenant, &req) {
                    Ok(redacted) => json_resp(StatusCode::OK, &redacted),
                    Err(e) => json_error_response(&e),
                },
                Err(_) => json_error_response(&Error::InvalidArgument(
                    "invalid PutEmailSettingsReq".into(),
                )),
            })
        }
        (Method::POST, "/v1/idp/settings/email/test") => {
            let tenant = query_param(query, "tenant").unwrap_or_else(|| "default".to_owned());
            if let Err(e) = require_operator_or_tenant_iam(
                svc,
                IdpAuthzReq {
                    method,
                    path,
                    query,
                    headers,
                    body,
                    remote,
                    tenant: Some(&tenant),
                    action: iam_act::MANAGE_EMAIL_SETTINGS,
                },
            )
            .await
            {
                return Some(json_error_response(&e));
            }
            Some(match parse_json(body) {
                Ok(v) => match handle_test_email(svc, &tenant, &v).await {
                    Ok(()) => json_resp(StatusCode::OK, &json!({ "sent": true })),
                    Err(e) => json_error_response(&e),
                },
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/v1/idp/email/send-verification") => {
            let claims = match require_recent_session(svc, headers) {
                Ok(c) => c,
                Err(e) => return Some(json_error_response(&e)),
            };
            Some(match serde_json::from_slice::<SendVerificationReq>(body) {
                Ok(req) => {
                    if req.tenant != claims.tenant || req.user_id != claims.sub {
                        return Some(json_error_response(&Error::Unauthorized));
                    }
                    let Some(source_ip) = remote.source_ip else {
                        return Some(json_error_response(&Error::InvalidArgument(
                            "verification requires a transport source address".into(),
                        )));
                    };
                    match svc
                        .email_verifier
                        .send_verification(&svc.keys, &req, source_ip)
                        .await
                    {
                        Ok(r) => json_resp(StatusCode::OK, &r),
                        Err(e) => json_error_response(&e),
                    }
                }
                Err(_) => json_error_response(&Error::InvalidArgument(
                    "invalid SendVerificationReq".into(),
                )),
            })
        }
        (Method::POST, "/v1/idp/email/verify") => {
            let claims = match require_recent_session(svc, headers) {
                Ok(c) => c,
                Err(e) => return Some(json_error_response(&e)),
            };
            Some(match serde_json::from_slice::<VerifyEmailReq>(body) {
                Ok(req) => {
                    if req.tenant != claims.tenant || req.user_id != claims.sub {
                        return Some(json_error_response(&Error::Unauthorized));
                    }
                    match svc.email_verifier.verify_code(&req) {
                        Ok(r) => json_resp(StatusCode::OK, &r),
                        Err(e) => json_error_response(&e),
                    }
                }
                Err(_) => {
                    json_error_response(&Error::InvalidArgument("invalid VerifyEmailReq".into()))
                }
            })
        }
        (Method::GET, "/verify-email") => Some(
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/html; charset=utf-8")
                .header("cache-control", "no-store")
                .header("x-content-type-options", "nosniff")
                .body(Full::new(Bytes::from_static(VERIFY_EMAIL_HTML)))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
        ),
        (Method::GET, "/v1/idp/email/verify") => {
            let claims = match require_recent_session(svc, headers) {
                Ok(c) => c,
                Err(e) => return Some(json_error_response(&e)),
            };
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
                return Some(json_error_response(&Error::Unauthorized));
            }
            Some(match svc.email_verifier.verify_code(&req) {
                Ok(r) => json_resp(StatusCode::OK, &r),
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/oauth2/webauthn/challenge") => {
            Some(idp_oauth::handle_webauthn_challenge(svc, body))
        }
        (Method::POST, "/oauth2/authorize") => Some(match parse_json(body) {
            Ok(v) => match idp_oauth::handle_oauth_authorize(svc, v, remote).await {
                Ok(code) => json_resp(StatusCode::OK, &json!({ "code": code })),
                Err(e) => json_error_response(&e),
            },
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/oauth2/token") => Some(
            match idp_oauth::handle_oauth_token(svc, headers, body, remote).await {
                Ok(tok) => json_resp(StatusCode::OK, &tok),
                Err(e) => json_error_response(&e),
            },
        ),
        (Method::POST, "/oauth2/device_authorization") => {
            Some(idp_oauth::handle_device_authorization(svc, headers, body))
        }
        (Method::GET, crate::idp::device::VERIFY_PATH) => {
            Some(idp_oauth::handle_device_preview(svc, headers, query))
        }
        (Method::POST, "/oauth2/device/approve") => {
            Some(idp_oauth::handle_device_approve(svc, headers, body))
        }
        (Method::GET, "/oauth2/userinfo") => Some(match bearer_or_vault_token(headers) {
            Some(tok) => match svc.idp.verify_access_token(tok) {
                Ok(claims) => json_resp(StatusCode::OK, &claims),
                Err(e) => json_error_response(&e),
            },
            None => json_error_response(&Error::Unauthorized),
        }),
        (Method::POST, "/v1/idp/simulate-token") => {
            Some(match serde_json::from_slice::<SimulateTokenReq>(body) {
                Ok(req) => {
                    if let Err(e) = require_operator_or_tenant_iam(
                        svc,
                        IdpAuthzReq {
                            method,
                            path,
                            query,
                            headers,
                            body,
                            remote,
                            tenant: Some(&req.tenant),
                            action: iam_act::SIMULATE_PRINCIPAL_POLICY,
                        },
                    )
                    .await
                    {
                        return Some(json_error_response(&e));
                    }
                    match svc.idp.simulate_token(&svc.iam, &req) {
                        Ok(r) => json_resp(StatusCode::OK, &r),
                        Err(e) => json_error_response(&e),
                    }
                }
                Err(_) => {
                    json_error_response(&Error::InvalidArgument("invalid SimulateTokenReq".into()))
                }
            })
        }
        _ => None,
    }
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

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateOAuthClientInput {
    tenant: String,
    client_id: String,
    #[serde(default)]
    confidential: bool,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    allowed_scopes: Vec<String>,
    #[serde(default)]
    principal_tags: BTreeMap<String, String>,
    #[serde(default)]
    transitive_tag_keys: Vec<String>,
    #[serde(default)]
    revocation_webhook_url: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    created_at_ms: u64,
}

fn default_true() -> bool {
    true
}

fn split_client(mut body: Value) -> Result<(Value, Option<String>)> {
    let invalid = || Error::InvalidArgument("invalid OAuth client secret".into());
    let fields = body.as_object_mut().ok_or_else(invalid)?;
    let secret = match fields.remove("client_secret") {
        Some(Value::String(raw)) if !raw.trim().is_empty() => Some(raw),
        None => None,
        _ => return Err(invalid()),
    };
    if fields.contains_key("client_secret_hash")
        || fields
            .get("client")
            .is_some_and(|v| v.get("client_secret").is_some())
    {
        return Err(invalid());
    }
    Ok((fields.remove("client").unwrap_or(body), secret))
}

fn decode_client(client: Value) -> Result<CreateOAuthClientInput> {
    serde_json::from_value(client)
        .map_err(|_| Error::InvalidArgument("invalid OAuthClientRecord".into()))
}

async fn handle_upsert_client(
    svc: &IdVaultService,
    client_val: Value,
    secret: Option<String>,
    remote: FrontDoorTransport,
) -> Result<Value> {
    let input = decode_client(client_val)?;
    let client = OAuthClientRecord {
        tenant: input.tenant,
        client_id: input.client_id,
        client_secret_hash: None,
        confidential: input.confidential,
        redirect_uris: input.redirect_uris,
        allowed_scopes: input.allowed_scopes,
        principal_tags: input.principal_tags,
        transitive_tag_keys: input.transitive_tag_keys,
        revocation_webhook_url: input.revocation_webhook_url,
        enabled: input.enabled,
        created_at_ms: input.created_at_ms,
    };
    let secret_hash = match secret {
        Some(raw) => {
            let key = format!("client-secret:{}:{}", client.tenant, client.client_id);
            Some(
                svc.password_guard
                    .hash_password(&key, remote.source_ip, raw)
                    .await?,
            )
        }
        None => None,
    };
    let mut out = svc.dir.upsert_client_with_hash(client, secret_hash)?;
    out.client_secret_hash = None;
    serde_json::to_value(out).map_err(Error::backend)
}

fn require_recent_session(
    svc: &IdVaultService,
    headers: &HeaderMap,
) -> Result<crate::idp::OidcClaims> {
    let tok = bearer_or_vault_token(headers).ok_or(Error::Unauthorized)?;
    svc.idp
        .verify_interactive_session_token(tok, Some(RECENT_SESSION_MAX_AGE_SECS))
}

fn handle_get_email_settings(svc: &IdVaultService, tenant: &str) -> Result<Value> {
    let rec = load_email_settings(&svc.store, tenant)?;
    Ok(json!({ "settings": rec.as_ref().map(redact_settings) }))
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

#[cfg(test)]
mod decode_tests;
