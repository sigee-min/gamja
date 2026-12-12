use crate::idp::types::{UserRecord, UserStatus};
use serde::Serialize;
use std::collections::BTreeMap;

// Keep the creation response independent of credentials added to the durable record.
#[derive(Serialize)]
pub(super) struct CreatedUser<'a> {
    tenant: &'a str,
    user_id: &'a str,
    email: &'a str,
    email_verified: bool,
    email_verified_at_ms: Option<u64>,
    principal_tags: &'a BTreeMap<String, String>,
    transitive_tag_keys: &'a [String],
    status: UserStatus,
    created_at_ms: u64,
    updated_at_ms: u64,
}

pub(super) fn public_view(user: &UserRecord) -> CreatedUser<'_> {
    CreatedUser {
        tenant: &user.tenant,
        user_id: &user.user_id,
        email: &user.email,
        email_verified: user.email_verified,
        email_verified_at_ms: user.email_verified_at_ms,
        principal_tags: &user.principal_tags,
        transitive_tag_keys: &user.transitive_tag_keys,
        status: user.status,
        created_at_ms: user.created_at_ms,
        updated_at_ms: user.updated_at_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::StaticAutoUnseal,
        idp::{crypto_auth::verify_password, types::PasskeyCredential},
        tests::open_test_vault,
    };
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, Method, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use std::sync::Arc;

    fn assert_public_schema(actual: Value, stored: &UserRecord) {
        let expected = json!({
            "tenant": "acme",
            "user_id": "alice",
            "email": "alice@acme.test",
            "email_verified": false,
            "email_verified_at_ms": null,
            "principal_tags": {"team": "ops"},
            "transitive_tag_keys": ["team"],
            "status": "active",
            "created_at_ms": stored.created_at_ms,
            "updated_at_ms": stored.updated_at_ms,
        });
        // Never print response values on failure.
        assert!(actual == expected, "unexpected create-user response");
    }

    #[tokio::test]
    async fn creation_keeps_credentials_private_and_verifiable() -> model::Result<()> {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([11; 32]))).await?;
        let svc = &vault.svc;
        svc.bootstrap_auto_unseal()?;
        let mut headers = HeaderMap::new();
        headers.insert("x-vault-token", HeaderValue::from_static("adm-tok"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        let password = "Synthetic!Password123";
        let body = json!({
            "tenant": "acme",
            "user_id": "alice",
            "email": "alice@acme.test",
            "password": password,
            "principal_tags": {"team": "ops"},
            "transitive_tag_keys": ["team"],
        });
        let response = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/users",
                &headers,
                Bytes::from(body.to_string()),
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let mut stored = svc.dir.get_user("acme", "alice")?.expect("stored user");
        assert_public_schema(serde_json::from_slice(&bytes).expect("JSON"), &stored);

        let hash = stored.password_hash.as_deref().expect("stored verifier");
        assert!(verify_password(hash, password));
        assert!(!verify_password(hash, "incorrect"));

        // Enrollment happens after creation. Exercise populated private fields in memory.
        stored.totp_sealed_b64 = Some("c2VhbGVk".into());
        stored.passkeys.push(PasskeyCredential {
            credential_id_b64: "aWQ".into(),
            alg: "EdDSA".into(),
            pubkey_b64: "a2V5".into(),
            sign_count: 1,
            rp_id: "acme.test".into(),
        });
        stored.pending_email = Some("pending@acme.test".into());
        stored.revocation_gen = 7;
        assert_public_schema(
            serde_json::to_value(public_view(&stored)).expect("JSON"),
            &stored,
        );
        Ok(())
    }
}
