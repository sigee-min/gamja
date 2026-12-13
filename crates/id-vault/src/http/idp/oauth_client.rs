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

#[cfg(test)]
mod tests {
    use super::super::req_str;
    use super::*;
    use serde_json::json;

    #[test]
    fn client_decode_moves_uri_and_outer_secret() -> Result<()> {
        for wrapped in [false, true] {
            for size in [16, 65536] {
                let mut body =
                    json!({"tenant":"inner","client_id":"app","redirect_uris":["x".repeat(size)]});
                if wrapped {
                    body = json!({"tenant":"outer","client":body});
                }
                body["client_secret"] = json!("secret");
                let client = body.get("client").unwrap_or(&body);
                let uri_ptr = client["redirect_uris"][0].as_str().map(str::as_ptr);
                let secret_ptr = req_str(&body, "client_secret")?.as_ptr();
                let (client, secret) = split_client(body)?;
                assert_eq!(req_str(&client, "tenant")?, "inner");
                let input = decode_client(client)?;
                assert_eq!(input.tenant, "inner");
                assert_eq!(Some(input.redirect_uris[0].as_ptr()), uri_ptr);
                assert_eq!(secret.as_deref(), Some("secret"));
                assert_eq!(secret.as_deref().map(str::as_ptr), Some(secret_ptr));
            }
        }
        Ok(())
    }

    #[test]
    fn client_decode_preserves_secret_scope_and_validation() -> Result<()> {
        for invalid in [
            json!({"client":{"client_secret":"nested"}}),
            json!({"client":{"client_secret":"nested"},"client_secret":"outer"}),
            json!({"client_secret":null}),
            json!({"client_secret":""}),
            json!({"client_secret":42}),
        ] {
            assert!(split_client(invalid).is_err());
        }
        for body in [
            json!({"client":null,"tenant":"t","client_id":"c"}),
            json!({"tenant":"t","client_id":"c","client_secret_hash":"injected"}),
            json!({"client":{"tenant":42,"client_id":"c"}}),
        ] {
            assert!(matches!(
                split_client(body).and_then(|(client, _)| decode_client(client)),
                Err(Error::InvalidArgument(_))
            ));
        }
        Ok(())
    }
}
