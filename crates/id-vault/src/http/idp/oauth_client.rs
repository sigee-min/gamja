use crate::{IdVaultService, idp::types::OAuthClientRecord};
use auth::http::front_door::FrontDoorTransport;
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;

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

pub(super) fn split_client(mut body: Value) -> Result<(Value, Option<String>)> {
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

pub(super) async fn handle_upsert_client(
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

