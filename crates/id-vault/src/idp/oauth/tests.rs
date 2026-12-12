use super::*;
use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};

async fn replay_fixture() -> Result<crate::tests::TestVaultHandle> {
    open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x11; 32]))).await
}

fn seed_consumed(idp: &OidcIdp, used_in_payload: bool, expires_at_sec: u64) -> Result<()> {
    let rec = StoredRefreshToken {
        tenant: "acme".into(),
        family_id: "family".into(),
        client_id: "client".into(),
        user_id: "alice".into(),
        scope: "openid".into(),
        session_tags: BTreeMap::new(),
        auth_time: None,
        used: used_in_payload,
        expires_at_sec,
    };
    idp.store.put_json(
        idp.store.ids.idp_tokens,
        &format!("{PK_REFRESH_PREFIX}token"),
        SK_META,
        &rec,
        |item| {
            // A stale unused payload reaches the CAS, where the consumed flag forces conflict.
            item.insert("used".into(), AttributeValue::Bool(true));
            item.insert(
                "gsi_family_id_pk".into(),
                AttributeValue::S(rec.family_id.clone()),
            );
        },
    )
}

fn family_revoked(idp: &OidcIdp) -> Result<bool> {
    Ok(idp
        .store
        .get_item(
            idp.store.ids.idp_tokens,
            &format!("{PK_FAMILY_REVOKED_PREFIX}family"),
            SK_META,
        )?
        .is_some())
}

#[tokio::test]
async fn consumed_and_conflicting_refreshes_revoke_and_audit_once() -> Result<()> {
    for used_in_payload in [true, false] {
        let h = replay_fixture().await?;
        let idp = &h.svc.idp;
        seed_consumed(idp, used_in_payload, now_secs() + 3600)?;
        assert!(matches!(
            idp.refresh_token("token", "client"),
            Err(Error::Unauthorized)
        ));
        assert!(family_revoked(idp)?);
        assert!(
            idp.store
                .get_item(
                    idp.store.ids.idp_tokens,
                    &format!("{PK_REFRESH_PREFIX}token"),
                    SK_META
                )?
                .is_none()
        );
        let events = idp.audit.list(0, 2)?;
        assert_eq!(events.len(), 1);
        let event = &events[0];
        assert_eq!(event.tenant, "acme");
        assert_eq!(event.actor, "alice");
        assert_eq!(event.action, "oidc:RefreshReplayKilledFamily");
        assert_eq!(event.target, "family");
        assert_eq!(event.outcome, "denied");
    }
    Ok(())
}

#[tokio::test]
async fn wrong_client_and_expired_tokens_are_denied_before_replay_handling() -> Result<()> {
    let h = replay_fixture().await?;
    let idp = &h.svc.idp;
    for (client, expiry) in [("other", now_secs() + 3600), ("client", now_secs())] {
        seed_consumed(idp, true, expiry)?;
        assert!(matches!(
            idp.refresh_token("token", client),
            Err(Error::Unauthorized)
        ));
        assert!(!family_revoked(idp)?);
        assert!(idp.audit.list(0, 1)?.is_empty());
    }
    Ok(())
}

const CLIENT: &str = "aurora-lab-724";
const CALLBACK: &str = "https://aurora.example/callback";

async fn identity_fixture() -> Result<crate::tests::TestVaultHandle> {
    fixture_with_scopes(&["openid", "lab.read", "openid.extra"]).await
}

async fn fixture_with_scopes(scopes: &[&str]) -> Result<crate::tests::TestVaultHandle> {
    let h = replay_fixture().await?;
    h.svc.bootstrap_auto_unseal()?;
    let dir = &h.svc.idp.dir;
    dir.create_user(&crate::idp::directory::CreateUserReq {
        tenant: "acme".into(),
        user_id: "kim".into(),
        email: "kim@acme.test".into(),
        password: None,
        email_verified: true,
        principal_tags: BTreeMap::from([("team".into(), "polar".into())]),
        transitive_tag_keys: vec![],
    })?;
    dir.upsert_client(
        crate::idp::OAuthClientRecord {
            tenant: "acme".into(),
            client_id: CLIENT.into(),
            client_secret_hash: None,
            redirect_uris: vec![CALLBACK.into()],
            allowed_scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            confidential: false,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
            revocation_webhook_url: None,
            enabled: true,
            created_at_ms: model::time::now_ms(),
        },
        None,
    )?;
    Ok(h)
}

fn redeem(idp: &OidcIdp, scope: &str, nonce: Option<&str>) -> Result<TokenResponse> {
    let verifier = "pkce-aurora-lab-724-12345678901234567890123456789";
    let code = idp.issue_auth_code(&IssueAuthCodeReq {
        tenant: "acme".into(),
        client_id: CLIENT.into(),
        user_id: "kim".into(),
        redirect_uri: CALLBACK.into(),
        scope: scope.into(),
        code_challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())),
        code_challenge_method: "S256".into(),
        nonce: nonce.map(str::to_owned),
        session_tags: BTreeMap::from([("project".into(), "tundra".into())]),
    })?;
    idp.exchange_auth_code(&code, CLIENT, CALLBACK, verifier)
}

#[tokio::test]
async fn issuance_and_claims_only_simulation_validate_user_overrides_at_tag_limit() -> Result<()> {
    use contracts::authz::MAX_PRINCIPAL_TAGS;

    let h = identity_fixture().await?;
    let idp = &h.svc.idp;
    let tags = (0..MAX_PRINCIPAL_TAGS)
        .map(|i| (format!("tag{i}"), "group".into()))
        .collect();
    idp.dir.create_group("acme", "full", tags)?;
    idp.dir.add_group_membership("acme", "kim", "full", None)?;
    let req = SimulateTokenReq {
        tenant: "acme".into(),
        user_id: "kim".into(),
        client_id: Some(CLIENT.into()),
        scopes: vec!["lab.read".into()],
        session_tags: BTreeMap::new(),
        role_arn: None,
        action: None,
        resource: None,
    };
    let issue = || redeem(idp, "lab.read", None);
    let simulate = || idp.simulate_token(&h.svc.iam, &req);

    // The fixture's "team" key is distinct from every group key.
    assert!(matches!(issue(), Err(Error::InvalidArgument(_))));
    assert!(matches!(simulate(), Err(Error::InvalidArgument(_))));

    idp.dir.update_user_cas("acme", "kim", |user| {
        user.principal_tags = BTreeMap::from([("tag0".into(), "user".into())]);
        Ok(())
    })?;
    let issued = idp.verify_access_token(&issue()?.access_token)?;
    let simulated: OidcClaims =
        serde_json::from_value(simulate()?.claims).map_err(Error::backend)?;
    let tags = issued.aws_tags.unwrap().principal_tags;
    assert_eq!(tags.len(), MAX_PRINCIPAL_TAGS);
    assert_eq!(tags["tag0"], ["user"]);
    assert_eq!(simulated.aws_tags.unwrap().principal_tags, tags);
    Ok(())
}

#[tokio::test]
async fn identity_and_access_are_not_interchangeable_for_the_same_client() -> Result<()> {
    let h = identity_fixture().await?;
    let idp = &h.svc.idp;
    let tokens = redeem(idp, "lab.read openid", Some("challenge"))?;
    let jwt = tokens.id_token.as_deref().expect("openid assertion");
    assert_ne!(jwt, tokens.access_token);
    let mut access = idp.verify_access_token(&tokens.access_token)?;
    let verify = |token: &str, client: &str, nonce: Option<&str>| {
        jwks::verify_id_token(&idp.store, &idp.issuer, token, "acme", client, nonce)
    };
    let identity = verify(jwt, CLIENT, Some("challenge"))?;
    assert_ne!(identity.jti, access.jti);
    assert_eq!(identity.aud, CLIENT);
    assert_eq!(identity.aud, access.aud);
    assert_eq!(identity.sub, "kim");
    assert_eq!(identity.sub, access.sub);
    assert_eq!(identity.auth_time, access.auth_time);
    assert!(identity.auth_time.is_some());
    assert_eq!(identity.token_use.as_deref(), Some("id"));
    assert_eq!(access.token_use.as_deref(), Some("access"));
    assert_eq!(identity.nonce.as_deref(), Some("challenge"));
    assert!(access.nonce.is_none());
    assert!(identity.scope.is_none() && identity.aws_tags.is_none());
    assert!(identity.session_tags.is_empty() && identity.groups.is_empty());
    assert!(access.aws_tags.is_some() && !access.session_tags.is_empty());
    assert!(matches!(
        idp.verify_access_token(jwt),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        verify(&tokens.access_token, CLIENT, None),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        verify(jwt, "another", Some("challenge")),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        verify(jwt, CLIENT, Some("wrong")),
        Err(Error::Unauthorized)
    ));
    access.token_use = None;
    let missing_use = jwks::sign_jwt(&idp.store, &idp.keys, &access)?;
    assert!(matches!(
        idp.verify_access_token(&missing_use),
        Err(Error::Unauthorized)
    ));
    Ok(())
}

#[tokio::test]
async fn only_initial_openid_grants_include_identity() -> Result<()> {
    let h = identity_fixture().await?;
    let idp = &h.svc.idp;
    let plain = redeem(idp, "lab.read openid.extra", Some("challenge"))?;
    let tokens = redeem(idp, "openid", None)?;
    let jwt = tokens.id_token.as_deref().expect("nonce is optional");
    jwks::verify_id_token(&idp.store, &idp.issuer, jwt, "acme", CLIENT, None)?;
    let exchanged = idp.token_exchange(&tokens.access_token, CLIENT, "openid")?;
    let refreshed = idp.refresh_token(tokens.refresh_token.as_deref().expect("refresh"), CLIENT)?;
    for response in [plain, exchanged, refreshed] {
        idp.verify_access_token(&response.access_token)?;
        assert!(
            serde_json::to_value(response)
                .expect("response")
                .get("id_token")
                .is_none()
        );
    }
    Ok(())
}

#[tokio::test]
async fn device_assertions_require_openid() -> Result<()> {
    let h = identity_fixture().await?;
    let idp = &h.svc.idp;
    let session =
        idp.verify_interactive_session_token(&redeem(idp, "openid", None)?.access_token, None)?;
    for scope in ["openid", "lab.read"] {
        let device = idp.start_device_authorization("acme", CLIENT, scope)?;
        assert!(matches!(
            idp.approve_device_code(&device.device_code, &session, true),
            Err(Error::Unauthorized)
        ));
        let preview = device::preview(&idp.store, &device.user_code, "acme", "kim")?;
        assert_eq!(preview.client_id, CLIENT);
        assert_eq!(preview.scope, scope);
        idp.approve_device_code(&preview.confirmation, &session, true)?;
        let tokens = idp.exchange_device_code(&device.device_code, CLIENT)?;
        idp.verify_access_token(&tokens.access_token)?;
        assert_eq!(tokens.id_token.is_some(), scope == "openid");
        if let Some(jwt) = tokens.id_token {
            jwks::verify_id_token(&idp.store, &idp.issuer, &jwt, "acme", CLIENT, None)?;
            assert!(matches!(
                idp.verify_access_token(&jwt),
                Err(Error::Unauthorized)
            ));
        }
    }
    Ok(())
}

#[tokio::test]
async fn client_scope_policy_limits_code_and_device_grants() -> Result<()> {
    let h = fixture_with_scopes(&["lab.read"]).await?;
    let idp = &h.svc.idp;
    let requested = "openid lab.read";
    let code_tokens = redeem(idp, requested, Some("challenge"))?;
    let session = idp.verify_interactive_session_token(&code_tokens.access_token, None)?;
    let device = idp.start_device_authorization("acme", CLIENT, requested)?;
    let preview = device::preview(&idp.store, &device.user_code, "acme", "kim")?;
    assert_eq!(preview.scope, "lab.read");
    idp.approve_device_code(&preview.confirmation, &session, true)?;
    let device_tokens = idp.exchange_device_code(&device.device_code, CLIENT)?;
    for tokens in [code_tokens, device_tokens] {
        assert!(tokens.id_token.is_none());
        assert_eq!(tokens.scope.as_deref(), Some("lab.read"));
        let access = idp.verify_access_token(&tokens.access_token)?;
        assert_eq!(access.scope.as_deref(), Some("lab.read"));
    }
    Ok(())
}

fn session_headers(idp: &OidcIdp, session: &OidcClaims) -> Result<HeaderMap> {
    let token = jwks::sign_jwt(&idp.store, &idp.keys, session)?;
    let mut headers = HeaderMap::new();
    headers.insert(
        "authorization",
        format!("Bearer {token}").parse().expect("bearer"),
    );
    headers.insert("content-type", "application/json".parse().expect("mime"));
    Ok(headers)
}

#[tokio::test]
async fn device_approval_requires_session_auth_time() -> Result<()> {
    let h = identity_fixture().await?;
    let idp = &h.svc.idp;
    let device = idp.start_device_authorization("acme", CLIENT, "openid")?;
    let mut session = idp.verify_access_token(&redeem(idp, "openid", None)?.access_token)?;
    session.auth_time = None;
    let headers = session_headers(idp, &session)?;
    let path = format!("{}?user_code={}", device::VERIFY_PATH, device.user_code);
    let preview = h
        .svc
        .handle_raw(&Method::GET, &path, &headers, Bytes::new(), None)
        .await;
    assert_eq!(preview.status(), StatusCode::UNAUTHORIZED);
    let preview = device::preview(&idp.store, &device.user_code, "acme", "kim")?;
    assert!(matches!(
        idp.approve_device_code(&preview.confirmation, &session, true),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        idp.exchange_device_code(&device.device_code, CLIENT),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[tokio::test]
async fn delayed_device_redemption_preserves_authentication_time() -> Result<()> {
    let h = identity_fixture().await?;
    let idp = &h.svc.idp;
    let device = idp.start_device_authorization("acme", CLIENT, "openid")?;
    let authenticated_at = now_secs() - 300;
    let mut session = idp.verify_access_token(&redeem(idp, "openid", None)?.access_token)?;
    session.auth_time = Some(authenticated_at);
    let mut headers = session_headers(idp, &session)?;
    let path = format!("{}?user_code={}", device::VERIFY_PATH, device.user_code);
    let preview = h
        .svc
        .handle_raw(&Method::GET, &path, &headers, Bytes::new(), None)
        .await;
    assert_eq!(preview.status(), StatusCode::OK);
    let bytes = preview
        .into_body()
        .collect()
        .await
        .expect("preview")
        .to_bytes();
    let view: Value = serde_json::from_slice(&bytes).expect("device preview");
    headers.insert(
        "x-csrf-token",
        view["csrf_token"]
            .as_str()
            .expect("csrf")
            .parse()
            .expect("header"),
    );
    let body =
        Bytes::from(json!({"confirmation": view["confirmation"], "approve": true}).to_string());
    let approval = h
        .svc
        .handle_raw(
            &Method::POST,
            "/oauth2/device/approve",
            &headers,
            body,
            None,
        )
        .await;
    assert_eq!(approval.status(), StatusCode::OK);
    let tokens = idp.exchange_device_code(&device.device_code, CLIENT)?;
    let access = idp.verify_access_token(&tokens.access_token)?;
    assert_eq!(access.auth_time, session.auth_time);
    let jwt = tokens.id_token.as_deref().expect("openid assertion");
    let identity = jwks::verify_id_token(&idp.store, &idp.issuer, jwt, "acme", CLIENT, None)?;
    assert_eq!(identity.auth_time, Some(authenticated_at));
    assert!(identity.iat > authenticated_at);
    Ok(())
}

#[tokio::test]
async fn approved_openid_device_without_auth_time_is_rejected() -> Result<()> {
    let h = identity_fixture().await?;
    let idp = &h.svc.idp;
    let mut code = device::StoredDeviceCode {
        poll_hash: *blake3::hash(b"secret").as_bytes(),
        confirmation_key: [0; 32],
        tenant: "acme".into(),
        client_id: CLIENT.into(),
        user_code: "1234-5678".into(),
        scope: "openid".into(),
        authorized_user_id: Some("kim".into()),
        denied: false,
        expires_at_sec: now_secs() + 300,
    };
    device::reserve(&idp.store, &mut code, || Err(Error::Unauthorized))?;
    assert!(matches!(
        idp.exchange_device_code("1234-5678.secret", CLIENT),
        Err(Error::Unauthorized)
    ));
    Ok(())
}
