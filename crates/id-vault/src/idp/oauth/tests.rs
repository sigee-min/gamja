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
    idp.dir
        .upsert_client(registration("client", &["openid"]), None)?;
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
            idp.refresh_token("token", "client", None),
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
            idp.refresh_token("token", client, None),
            Err(Error::Unauthorized)
        ));
        assert!(!family_revoked(idp)?);
        assert!(idp.audit.list(0, 1)?.is_empty());
    }
    Ok(())
}

fn registration(name: &str, scopes: &[&str]) -> OAuthClientRecord {
    OAuthClientRecord {
        tenant: "acme".into(),
        client_id: name.into(),
        client_secret_hash: None,
        confidential: false,
        redirect_uris: vec!["https://example.org/cb".into()],
        allowed_scopes: scopes.iter().map(|s| s.to_string()).collect(),
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        revocation_webhook_url: None,
        enabled: true,
        created_at_ms: 1,
    }
}

fn assert_scope(idp: &OidcIdp, token: &TokenResponse, expected: &str) -> Result<()> {
    assert_eq!(token.scope.as_deref(), Some(expected));
    let claims = idp.verify_access_token(&token.access_token)?;
    assert_eq!(claims.scope.as_deref(), Some(expected));
    Ok(())
}

fn invalid<T>(result: Result<T>) {
    assert!(matches!(result, Err(Error::InvalidArgument(msg)) if msg.as_ref() == "invalid_scope"));
}

async fn scope_fixture() -> Result<crate::tests::TestVaultHandle> {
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
    Ok(h)
}

fn authorize(idp: &OidcIdp, scope: Option<&str>) -> Result<String> {
    let mut req = serde_json::json!({
        "tenant":"acme","user_id":"kim","client_id":"client",
        "redirect_uri":"https://example.org/cb",
        "code_challenge": URL_SAFE_NO_PAD.encode(Sha256::digest(b"verifier")),
        "code_challenge_method":"S256"
    });
    if let Some(scope) = scope {
        req["scope"] = scope.into();
    }
    idp.issue_auth_code(&serde_json::from_value(req).expect("authorize request"))
}

fn redeem(idp: &OidcIdp, code: &str) -> Result<TokenResponse> {
    idp.exchange_auth_code(code, "client", "https://example.org/cb", "verifier")
}

fn approve(idp: &OidcIdp, device: &DeviceAuthReply) -> Result<()> {
    let review = device::preview(&idp.store, &device.user_code, "acme", "kim")?;
    let tokens = redeem(idp, &authorize(idp, None)?)?;
    let session = idp.verify_interactive_session_token(&tokens.access_token, None)?;
    idp.approve_device_code(&review.confirmation, &session, true)
}

#[tokio::test]
async fn code_device_and_machine_scopes_follow_registration() -> Result<()> {
    let h = scope_fixture().await?;
    let idp = &h.svc.idp;
    for (scopes, expected) in [(&["email", "orbit:Map"][..], "email"), (&[][..], "")] {
        let mut client = registration("client", scopes);
        client.confidential = true;
        let client = idp.dir.upsert_client(client, Some("MachineSecret!123"))?;
        let device = |scope| idp.start_device_authorization("acme", "client", scope);
        let hash = client
            .client_secret_hash
            .as_deref()
            .expect("machine credential");
        let machine = |scope| idp.mint_client_credentials_token("acme", "client", hash, scope);
        for bad in ["email orbit:map", "openid"] {
            invalid(authorize(idp, Some(bad)));
            invalid(device(Some(bad)));
            invalid(machine(bad));
        }
        assert_scope(idp, &redeem(idp, &authorize(idp, None)?)?, expected)?;
        let code = device(None)?;
        approve(idp, &code)?;
        assert_scope(
            idp,
            &idp.exchange_device_code(&code.device_code, "client")?,
            expected,
        )?;
        assert_scope(idp, &machine("")?, "")?;
        if !scopes.is_empty() {
            let machine = idp.client_credentials(
                "acme",
                "client",
                "MachineSecret!123",
                "orbit:Map  email orbit:Map",
            )?;
            assert_scope(idp, &machine, "orbit:Map email")?;
            let pending = authorize(idp, Some("email"))?;
            let code = device(Some("email"))?;
            approve(idp, &code)?;
            let mut narrowed = registration("client", &[]);
            narrowed.confidential = true;
            idp.dir.upsert_client(narrowed, None)?;
            assert_scope(idp, &redeem(idp, &pending)?, "")?;
            assert_scope(
                idp,
                &idp.exchange_device_code(&code.device_code, "client")?,
                "",
            )?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn machine_mint_rechecks_registration_after_verification() -> Result<()> {
    let h = scope_fixture().await?;
    let idp = &h.svc.idp;
    let mut client = registration("client", &["openid", "email"]);
    client.confidential = true;
    let secret = "MachineSecret!123";
    let mut current = idp.dir.upsert_client(client, Some(secret))?;
    let hash = current
        .client_secret_hash
        .clone()
        .expect("machine credential");
    assert!(crate::idp::crypto_auth::verify_password(&hash, secret));
    let mint = |scope| idp.mint_client_credentials_token("acme", "client", &hash, scope);

    // Change the directory after verification, before the shared mint step.
    current.allowed_scopes = vec!["openid".into()];
    idp.dir.upsert_client(current.clone(), None)?;
    invalid(mint("openid email"));
    assert_scope(idp, &mint("openid")?, "openid")?;
    current.enabled = false;
    idp.dir.upsert_client(current.clone(), None)?;
    assert!(matches!(mint("openid"), Err(Error::Unauthorized)));
    current.enabled = true;
    idp.dir.upsert_client(current, Some("RotatedSecret!456"))?;
    assert!(matches!(mint("openid"), Err(Error::Unauthorized)));
    Ok(())
}

#[tokio::test]
async fn refresh_and_exchange_cannot_regain_scope() -> Result<()> {
    let h = scope_fixture().await?;
    let idp = &h.svc.idp;
    let register = |name, scopes: &[&str]| idp.dir.upsert_client(registration(name, scopes), None);
    let all = ["openid", "orbit:Map", "email"];
    register("client", &all)?;
    register("target", &["openid"])?;
    let token = redeem(idp, &authorize(idp, Some("openid orbit:Map openid"))?)?;
    assert_scope(idp, &token, "openid orbit:Map")?;
    let rt = token.refresh_token.as_deref().expect("refresh");
    let exchange = |scope| idp.token_exchange(&token.access_token, "target", scope);
    assert_scope(idp, &exchange(None)?, "openid")?;
    invalid(exchange(Some("openid orbit:Map")));
    register("target", &all)?;
    invalid(exchange(Some("email")));
    assert_scope(idp, &exchange(Some("orbit:Map"))?, "orbit:Map")?;
    invalid(idp.refresh_token(rt, "client", Some("openid email")));
    let narrowed = idp.refresh_token(rt, "client", Some("orbit:Map"))?;
    assert_scope(idp, &narrowed, "orbit:Map")?;
    let rt = narrowed.refresh_token.as_deref().expect("successor");
    invalid(idp.refresh_token(rt, "client", Some("openid")));
    let rotated = idp.refresh_token(rt, "client", None)?;
    assert_scope(idp, &rotated, "orbit:Map")?;
    register("target", &[])?;
    invalid(exchange(Some("openid")));
    assert_scope(idp, &exchange(None)?, "")?;
    register("target", &all)?;
    register("client", &[])?;
    invalid(exchange(Some("orbit:Map")));
    assert_scope(idp, &exchange(None)?, "")?;
    let rt = rotated.refresh_token.as_deref().expect("rotated");
    invalid(idp.refresh_token(rt, "client", Some("orbit:Map")));
    let empty = idp.refresh_token(rt, "client", None)?;
    assert_scope(idp, &empty, "")?;
    register("client", &all)?;
    assert_scope(
        idp,
        &idp.refresh_token(
            empty.refresh_token.as_deref().expect("empty"),
            "client",
            None,
        )?,
        "",
    )?;
    Ok(())
}

#[tokio::test]
async fn http_preserves_omission_and_forwards_refresh_narrowing() -> Result<()> {
    let h = scope_fixture().await?;
    let idp = &h.svc.idp;
    idp.dir
        .upsert_client(registration("client", &["email", "profile"]), None)?;
    let post = async |path: &str, form: String| {
        let response = h
            .svc
            .handle_raw(&Method::POST, path, &HeaderMap::new(), form.into(), None)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
    };
    let device: DeviceAuthReply = serde_json::from_slice(
        &post(
            "/oauth2/device_authorization",
            "tenant=acme&client_id=client".into(),
        )
        .await,
    )
    .expect("device authorization");
    approve(idp, &device)?;
    let token = idp.exchange_device_code(&device.device_code, "client")?;
    assert_scope(idp, &token, "profile email")?;
    let rt = token.refresh_token.expect("refresh");
    let refresh: TokenResponse = serde_json::from_slice(
        &post(
            "/oauth2/token",
            format!("grant_type=refresh_token&refresh_token={rt}&client_id=client&scope=email"),
        )
        .await,
    )
    .expect("refresh response");
    assert_scope(idp, &refresh, "email")?;
    let exchange: TokenResponse = serde_json::from_slice(&post("/oauth2/token",format!("grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token={}&audience=client",refresh.access_token)).await).expect("exchange response");
    assert_scope(idp, &exchange, "")
}

const CLIENT: &str = "aurora-lab-724";
const CALLBACK: &str = "https://aurora.example/callback";

async fn identity_fixture() -> Result<crate::tests::TestVaultHandle> {
    fixture_with_scopes(&["openid", "lab.read", "openid.extra"]).await
}

async fn fixture_with_scopes(scopes: &[&str]) -> Result<crate::tests::TestVaultHandle> {
    let h = scope_fixture().await?;
    let mut client = registration(CLIENT, scopes);
    client.redirect_uris = vec![CALLBACK.into()];
    h.svc.idp.dir.upsert_client(client, None)?;
    Ok(h)
}

fn redeem_with_nonce(idp: &OidcIdp, scope: &str, nonce: Option<&str>) -> Result<TokenResponse> {
    let verifier = "pkce-aurora-lab-724-12345678901234567890123456789";
    let code = idp.issue_auth_code(&IssueAuthCodeReq {
        tenant: "acme".into(),
        client_id: CLIENT.into(),
        user_id: "kim".into(),
        redirect_uri: CALLBACK.into(),
        scope: Some(scope.into()),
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
    let issue = || redeem_with_nonce(idp, "lab.read", None);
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
    let tokens = redeem_with_nonce(idp, "lab.read openid", Some("challenge"))?;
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
    let plain = redeem_with_nonce(idp, "lab.read openid.extra", Some("challenge"))?;
    let tokens = redeem_with_nonce(idp, "openid", None)?;
    let jwt = tokens.id_token.as_deref().expect("nonce is optional");
    jwks::verify_id_token(&idp.store, &idp.issuer, jwt, "acme", CLIENT, None)?;
    let exchanged = idp.token_exchange(&tokens.access_token, CLIENT, Some("openid"))?;
    let refreshed = idp.refresh_token(
        tokens.refresh_token.as_deref().expect("refresh"),
        CLIENT,
        None,
    )?;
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
    let session = idp.verify_interactive_session_token(
        &redeem_with_nonce(idp, "openid", None)?.access_token,
        None,
    )?;
    for scope in ["openid", "lab.read"] {
        let device = idp.start_device_authorization("acme", CLIENT, Some(scope))?;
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
    invalid(redeem_with_nonce(idp, requested, Some("challenge")));
    invalid(idp.start_device_authorization("acme", CLIENT, Some(requested)));
    let code_tokens = redeem_with_nonce(idp, "lab.read", Some("challenge"))?;
    let session = idp.verify_interactive_session_token(&code_tokens.access_token, None)?;
    let device = idp.start_device_authorization("acme", CLIENT, Some("lab.read"))?;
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
    let device = idp.start_device_authorization("acme", CLIENT, Some("openid"))?;
    let mut session =
        idp.verify_access_token(&redeem_with_nonce(idp, "openid", None)?.access_token)?;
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
    let device = idp.start_device_authorization("acme", CLIENT, Some("openid"))?;
    let authenticated_at = now_secs() - 300;
    let mut session =
        idp.verify_access_token(&redeem_with_nonce(idp, "openid", None)?.access_token)?;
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

#[tokio::test]
async fn device_approval_age_survives_restart_poll_and_refresh() -> Result<()> {
    use crate::idp::vault_token::RECENT_SESSION_MAX_AGE_SECS;
    struct At(u64);
    impl model::time::Clock for At {
        fn now_ms(&self) -> u64 {
            self.0 * 1000
        }
    }

    let h = identity_fixture().await?;
    let mut idp = (*h.svc.idp).clone();
    let now = now_secs();
    let original = now - 890;
    idp.session_clock = Arc::new(At(now));
    let mut session =
        idp.verify_access_token(&redeem_with_nonce(&idp, "openid", None)?.access_token)?;
    let recent = Some(RECENT_SESSION_MAX_AGE_SECS);
    let mut pending = Vec::new();
    for age in [899, 900, 901, 920] {
        let device = idp.start_device_authorization("acme", CLIENT, Some("openid"))?;
        let preview = device::preview(&idp.store, &device.user_code, "acme", "kim")?;
        for invalid in [0, now + 61, now - 901] {
            session.auth_time = Some(invalid);
            assert!(matches!(
                idp.approve_device_code(&preview.confirmation, &session, true),
                Err(Error::Unauthorized)
            ));
        }
        session.auth_time = Some(original);
        let signed = jwks::sign_jwt(&idp.store, &idp.keys, &session)?;
        let verified = idp.verify_interactive_session_token(&signed, recent)?;
        idp.approve_device_code(&preview.confirmation, &verified, true)?;
        pending.push((age, device.device_code));
    }
    drop(idp);
    drop(h.svc);
    let restarted = crate::tests::test_vault_on_engine(
        None,
        h.engine,
        Arc::new(StaticAutoUnseal::from_bytes([0x11; 32])),
        None,
        |_| {},
    )
    .await?;
    restarted.svc.bootstrap_auto_unseal()?;
    let mut idp = (*restarted.svc.idp).clone();
    for (age, code) in pending {
        idp.session_clock = Arc::new(At(original + age));
        let issued = idp.exchange_device_code(&code, CLIENT)?;
        let rotated = idp.refresh_token(
            issued.refresh_token.as_deref().expect("refresh"),
            CLIENT,
            None,
        )?;
        for response in [issued, rotated] {
            let token = &response.access_token;
            let claims = idp.verify_access_token(token)?;
            assert_eq!(claims.auth_time, Some(original));
            assert_eq!(claims.sub, "kim");
            assert_eq!(claims.tenant, "acme");
            let result = idp.verify_interactive_session_token(token, recent);
            if age <= 900 {
                result?;
            } else {
                assert!(matches!(result, Err(Error::Unauthorized)));
            }
        }
    }
    Ok(())
}

#[test]
fn persisted_identity_fields_must_be_present_even_when_null() {
    fn check<T: Serialize + serde::de::DeserializeOwned>(record: T, fields: &[&str]) {
        let value = serde_json::to_value(record).unwrap();
        let decoded: T = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), value);
        for field in fields {
            let mut incomplete = value.clone();
            assert!(incomplete.as_object_mut().unwrap().remove(*field).is_some());
            assert!(serde_json::from_value::<T>(incomplete).is_err(), "{field}");
        }
    }
    check(
        crate::idp::types::TenantRecord {
            tenant: "acme".into(),
            display_name: None,
            email_policy: Default::default(),
            created_at_ms: 1,
        },
        &["display_name", "email_policy"],
    );
    check(
        registration("client", &["openid"]),
        &[
            "principal_tags",
            "transitive_tag_keys",
            "revocation_webhook_url",
        ],
    );
    check(
        StoredAuthCode {
            tenant: "acme".into(),
            client_id: "client".into(),
            user_id: "alice".into(),
            redirect_uri: "https://example.org/cb".into(),
            scope: "openid".into(),
            code_challenge: "challenge".into(),
            nonce: None,
            session_tags: BTreeMap::new(),
            auth_time: Some(1),
            expires_at_sec: 2,
            used: false,
        },
        &["auth_time"],
    );
    check(
        StoredRefreshToken {
            tenant: "acme".into(),
            family_id: "family".into(),
            client_id: "client".into(),
            user_id: "alice".into(),
            scope: "openid".into(),
            session_tags: BTreeMap::new(),
            auth_time: None,
            expires_at_sec: 2,
            used: false,
        },
        &["auth_time"],
    );
}
