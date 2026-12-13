//! OAuth 2.1, WebAuthn challenge/assertion, and RFC 8628 Device Flow HTTP handlers.

use super::{
    bearer_or_vault_token, json_error_response, json_resp, parse_form_urlencoded, parse_json,
    parse_json_or_empty, req_str,
};
use crate::{
    IdVaultService,
    idp::{
        crypto_auth::{ClientData, PasskeyAssertion, verify_passkey_assertion},
        oauth::IssueAuthCodeReq,
    },
};
use auth::http::front_door::FrontDoorTransport;
use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode, header};
use http_body_util::Full;
use model::{Error, Result};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub(crate) fn handle_webauthn_challenge(
    svc: &IdVaultService,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    match parse_json(body) {
        Ok(v) => {
            let tenant = v.get("tenant").and_then(Value::as_str).unwrap_or("default");
            match req_str(&v, "user_id")
                .and_then(|uid| svc.idp.issue_webauthn_challenge(tenant, uid))
            {
                Ok(c) => json_resp(StatusCode::OK, &c),
                Err(e) => json_error_response(&e),
            }
        }
        Err(e) => json_error_response(&e),
    }
}

pub(crate) fn handle_device_authorization(
    svc: &IdVaultService,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    match parse_form_or_json(headers, body) {
        Ok(p) => {
            let tenant = p.get("tenant").map(String::as_str).unwrap_or("default");
            let client_id = p.get("client_id").map(String::as_str).unwrap_or("");
            let scope = p.get("scope").map(String::as_str);
            match svc.idp.start_device_authorization(tenant, client_id, scope) {
                Ok(r) => json_resp(StatusCode::OK, &r),
                Err(e) => json_error_response(&e),
            }
        }
        Err(e) => json_error_response(&e),
    }
}

// The browser shell contains no request data. Only a recent interactive
// bearer can load the client and scope, including for a prefilled link.
const DEVICE_PAGE: &str = r#"<!doctype html>
<meta charset="utf-8"><title>Verify device</title>
<h1>Verify your device</h1>
<p>Continue only if you requested access on this device and the codes match.</p>
<form id="lookup">
<label>Device user code <input id="code" required></label>
<label>Session token <input type="password" id="token" autocomplete="off" required></label>
<button>Review request</button>
</form>
<pre id="details" role="status"></pre>
<div id="decision" hidden><button id="approve">Approve</button><button id="deny">Deny</button></div>
<script>
const el = id => document.getElementById(id);
el('code').value = new URLSearchParams(location.search).get('user_code') || '';
el('lookup').onsubmit = async event => {
  event.preventDefault();
  const code = el('code').value;
  const headers = {authorization: 'Bearer ' + el('token').value};
  el('token').value = '';
  el('lookup').hidden = true;
  try {
    const response = await fetch(location.pathname + '?user_code=' + encodeURIComponent(code), {headers});
    if (!response.ok) throw Error();
    const request = await response.json();
    el('details').textContent = ['Code: ' + code, 'Client: ' + JSON.stringify(request.client_id), 'Scopes: ' + JSON.stringify(request.scope)].join('\n');
    el('decision').hidden = false;
    for (const action of ['approve', 'deny']) {
      el(action).onclick = async () => {
        el('decision').hidden = true;
        el('details').textContent = 'Submitting decision…';
        try {
          const result = await fetch('/oauth2/device/approve', {
            method: 'POST',
            headers: {...headers, 'content-type': 'application/json', 'x-csrf-token': request.csrf_token},
            body: JSON.stringify({confirmation: request.confirmation, approve: action === 'approve'})
          });
          if (!result.ok) throw Error();
          el('details').textContent = action === 'approve' ? 'Device approved.' : 'Device denied.';
        } catch {
          el('details').textContent = 'Decision could not be confirmed. Check your device.';
        }
      };
    }
  } catch {
    el('details').textContent = 'Check the code and your session token.';
    el('lookup').hidden = false;
  }
};
</script>"#;

fn device_session<'a>(
    svc: &IdVaultService,
    headers: &'a HeaderMap,
) -> Result<(&'a str, crate::idp::OidcClaims)> {
    let token = bearer_or_vault_token(headers).ok_or(Error::Unauthorized)?;
    let claims = svc.idp.verify_interactive_session_token(
        token,
        Some(crate::idp::vault_token::RECENT_SESSION_MAX_AGE_SECS),
    )?;
    Ok((token, claims))
}

fn device_csrf(token: &str, confirmation: &str) -> String {
    let key = blake3::derive_key("gamja device confirmation CSRF v1", token.as_bytes());
    model::hex::encode(blake3::keyed_hash(&key, confirmation.as_bytes()).as_bytes())
}

pub(crate) fn handle_device_preview(
    svc: &IdVaultService,
    headers: &HeaderMap,
    query: &str,
) -> Response<Full<Bytes>> {
    let mut response = if headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == "text/html"))
    {
        Response::builder()
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
            .header(header::REFERRER_POLICY, "no-referrer")
            .body(Full::new(Bytes::from_static(DEVICE_PAGE.as_bytes())))
            .unwrap_or_else(|_| json_error_response(&Error::backend_message("device page unavailable")))
    } else {
        let result = device_session(svc, headers).and_then(|(token, claims)| {
            let code = query
                .strip_prefix("user_code=")
                .ok_or_else(|| Error::InvalidArgument("missing user code".into()))?;
            let request =
                crate::idp::device::preview(&svc.store, code, &claims.tenant, &claims.sub)?;
            Ok(json!({
                "csrf_token": device_csrf(token, &request.confirmation),
                "confirmation": request.confirmation,
                "client_id": request.client_id,
                "scope": request.scope,
            }))
        });
        match result {
            Ok(v) => json_resp(StatusCode::OK, &v),
            Err(e) => json_error_response(&e),
        }
    };
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}

pub(crate) fn handle_device_approve(
    svc: &IdVaultService,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response<Full<Bytes>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct DeviceDecision {
        #[serde(deserialize_with = "super::idp::required_string")]
        confirmation: String,
        approve: bool,
    }
    let result = device_session(svc, headers).and_then(|(token, claims)| {
        let decision = super::idp::decode_input::<DeviceDecision>(body)?;
        auth::http::front_door::CsrfOriginGuard::verify_csrf_token(
            headers,
            &device_csrf(token, &decision.confirmation),
        )?;
        svc.idp
            .approve_device_code(&decision.confirmation, &claims, decision.approve)?;
        Ok(decision.approve)
    });
    match result {
        Ok(approved) => json_resp(StatusCode::OK, &json!({ "approved": approved })),
        Err(e) => json_error_response(&e),
    }
}

pub(crate) async fn handle_oauth_authorize(
    svc: &IdVaultService,
    v: Value,
    remote: FrontDoorTransport,
) -> Result<String> {
    let client_ip = remote.source_ip;
    let tenant = v.get("tenant").and_then(Value::as_str).unwrap_or("default");
    let user_id = req_str(&v, "user_id")?;
    let user = svc
        .dir
        .get_user(tenant, user_id)?
        .ok_or(Error::Unauthorized)?;
    if let Some(pw) = v.get("password").and_then(Value::as_str) {
        let hash = user.password_hash.clone().ok_or(Error::Unauthorized)?;
        let key = format!("user:{tenant}:{user_id}");
        if !svc
            .password_guard
            .verify_password(&key, client_ip, hash, pw.to_owned())
            .await?
        {
            return Err(Error::Unauthorized);
        }
    } else if let Some(passkey) = v.get("passkey") {
        let cred_id = req_str(passkey, "credential_id_b64")?;
        let stored = user
            .passkeys
            .iter()
            .find(|p| p.credential_id_b64 == cred_id)
            .ok_or(Error::Unauthorized)?;
        let client_data = ClientData::parse(req_str(passkey, "client_data_json_b64")?)?;
        let challenge_rec =
            svc.idp
                .consume_webauthn_challenge(client_data.challenge(), tenant, user_id)?;
        if stored.rp_id != challenge_rec.rp_id {
            return Err(Error::Unauthorized);
        }
        let new_sign_count = verify_passkey_assertion(&PasskeyAssertion {
            alg: &stored.alg,
            pubkey_b64: &stored.pubkey_b64,
            rp_id: &challenge_rec.rp_id,
            expected_origin: &challenge_rec.origin,
            expected_challenge: &challenge_rec.challenge,
            client_data: &client_data,
            authenticator_data_b64: req_str(passkey, "authenticator_data_b64")?,
            signature_b64: req_str(passkey, "signature_b64")?,
            prev_sign_count: stored.sign_count,
        })?;
        if new_sign_count > stored.sign_count {
            svc.dir.advance_passkey_sign_count(
                tenant,
                user_id,
                cred_id,
                stored.sign_count,
                new_sign_count,
            )?;
        }
    } else {
        return Err(Error::Unauthorized);
    }

    if let Some(sealed_totp) = user.totp_sealed_b64 {
        let code = v
            .get("totp_code")
            .and_then(Value::as_str)
            .ok_or(Error::Unauthorized)?;
        let dir = svc.dir.clone();
        let tenant = tenant.to_owned();
        let user_id = user_id.to_owned();
        let code = code.to_owned();
        gateway_kit::runtime::spawn_blocking_mutation("consume user TOTP", move || {
            dir.verify_user_totp(&tenant, &user_id, &sealed_totp, &code)
        })
        .await?;
    }

    svc.idp.issue_auth_code(&decode_authorize(v)?)
}

pub(super) fn decode_authorize(v: Value) -> Result<IssueAuthCodeReq> {
    validate_scope_type(&v)?;
    serde_json::from_value(v)
        .map_err(|_| Error::InvalidArgument("invalid authorize request".into()))
}

pub(crate) async fn handle_oauth_token(
    svc: &IdVaultService,
    headers: &HeaderMap,
    body: &Bytes,
    remote: FrontDoorTransport,
) -> Result<crate::idp::TokenResponse> {
    let p = parse_form_or_json(headers, body)?;
    let grant = p
        .get("grant_type")
        .map(String::as_str)
        .ok_or_else(|| Error::InvalidArgument("missing grant_type".into()))?;
    match grant {
        "authorization_code" => svc.idp.exchange_auth_code(
            req_map(&p, "code")?,
            req_map(&p, "client_id")?,
            req_map(&p, "redirect_uri")?,
            req_map(&p, "code_verifier")?,
        ),
        "client_credentials" => {
            let client_ip = remote.source_ip;
            svc.idp
                .client_credentials_async(
                    &svc.password_guard,
                    p.get("tenant").map(String::as_str).unwrap_or("default"),
                    req_map(&p, "client_id")?,
                    req_map(&p, "client_secret")?,
                    p.get("scope").map(String::as_str).unwrap_or(""),
                    client_ip,
                )
                .await
        }
        "refresh_token" => svc.idp.refresh_token(
            req_map(&p, "refresh_token")?,
            req_map(&p, "client_id")?,
            p.get("scope").map(String::as_str),
        ),
        "urn:ietf:params:oauth:grant-type:device_code" => svc
            .idp
            .exchange_device_code(req_map(&p, "device_code")?, req_map(&p, "client_id")?),
        "urn:ietf:params:oauth:grant-type:token-exchange" => svc.idp.token_exchange(
            req_map(&p, "subject_token")?,
            req_map(&p, "audience")?,
            p.get("scope").map(String::as_str),
        ),
        _ => Err(Error::InvalidArgument(
            format!("unsupported grant_type: {grant}").into(),
        )),
    }
}

fn validate_scope_type(v: &Value) -> Result<()> {
    if v.get("scope").is_some_and(|scope| !scope.is_string()) {
        return Err(Error::InvalidArgument("invalid_scope".into()));
    }
    Ok(())
}

fn parse_form_or_json(headers: &HeaderMap, body: &Bytes) -> Result<BTreeMap<String, String>> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.contains("application/json") {
        let v = parse_json_or_empty(body)?;
        validate_scope_type(&v)?;
        let mut map = BTreeMap::new();
        if let Some(obj) = v.as_object() {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    map.insert(k.clone(), s.to_owned());
                }
            }
        }
        Ok(map)
    } else {
        Ok(parse_form_urlencoded(body))
    }
}

fn req_map<'a>(m: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str> {
    m.get(k)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing parameter: {k}").into()))
}

#[cfg(test)]
mod totp_tests;
