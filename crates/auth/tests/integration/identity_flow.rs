#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use crate::common;

use auth::{
    Authority, Config,
    authz::{ActorAuthority, UpsertRoleInput},
    oidc::JwtAlgorithm,
    test_support::{MockOidcIdp, OidcSigningKey, sign_eddsa},
};
use common::{
    Http, form_body, loopback_cfg, mem_tables, now_secs, secret, seed_default_storage_role,
    start_oidc,
};
use ed25519_dalek::SigningKey;
use model::Error;
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const ORG: &str = "http://127.0.0.1:33333";

fn idp_config(idp: &MockOidcIdp) -> Config {
    let mut cfg = loopback_cfg(ORG, None);
    cfg.providers.oidc = Some(idp.oidc_config());
    cfg
}

async fn serve(a: &Arc<Authority>) -> (auth::http::RunningServer, Http) {
    let s = a
        .clone()
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let h = Http::new(s.local_addr(), ORG);
    (s, h)
}
async fn sts_web(h: &Http, role: &str, tok: &str) -> transport::http_client::HttpResponse {
    h.send(
        transport::http_client::HttpRequest::post(format!("{}/sts", h.base))
            .header("content-type", "application/x-www-form-urlencoded")
            .unwrap()
            .body(form_body(&[
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", role),
                ("RoleSessionName", "http"),
                ("WebIdentityToken", tok),
                ("DurationSeconds", "900"),
            ])),
    )
    .await
}

async fn issue_web_identity(
    auth: &Authority,
    token: &str,
    role_arn: &str,
    session_name: &str,
    duration_seconds: u64,
) -> model::Result<auth::sts::TemporaryCredentials> {
    let (identity, token_exp) = auth.verify_external_workload_token(token).await?;
    Ok(auth
        .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn,
            session_name,
            duration_seconds: Some(duration_seconds),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials)
}

#[tokio::test]
async fn cryptographic_oidc_pkce_sts_persistence_revocation_jwt_and_http() {
    let idp = MockOidcIdp::start().await;
    let state = mem_tables();
    let auth = Authority::new(state.clone(), idp_config(&idp))
        .await
        .unwrap();
    seed_default_storage_role(&auth, &idp.issuer, true);
    let role = "arn:aws:iam::123456789012:role/storage";

    let (login, f) = start_oidc(&auth).await;
    idp.prepare_flow(f["nonce"].clone(), f["code_challenge"].clone());
    assert!(
        auth.oidc_callback(&f["state"], "code", "wrong")
            .await
            .is_err()
    );
    let sess = auth
        .oidc_callback(&f["state"], "code", &login.pending_cookie)
        .await
        .unwrap();
    assert!(
        auth.oidc_callback(&f["state"], "code", &login.pending_cookie)
            .await
            .is_err()
    );

    let cred = issue_web_identity(&auth, &idp.sign_token(), role, "client", 900)
        .await
        .unwrap();
    let tok = Some(cred.session_token.as_str());
    for (t, act, res, ok) in [
        (tok, "s3:GetObject", "arn:aws:s3:::data/f", true),
        (None, "s3:GetObject", "arn:aws:s3:::data/f", false),
        (Some("wrong"), "s3:GetObject", "arn:aws:s3:::data/f", false),
        (tok, "s3:DeleteObject", "arn:aws:s3:::data/f", false),
        (tok, "s3:GetObject", "arn:aws:s3:::other/f", false),
    ] {
        assert_eq!(
            auth.authorize(&cred.access_key_id, t, act, res)
                .await
                .unwrap(),
            ok
        );
    }
    let restored = Authority::new(state, idp_config(&idp)).await.unwrap();
    let sig = restored.lookup(&cred.access_key_id).await.unwrap().unwrap();
    assert!(sig.secret_key == cred.secret_access_key && sig.principal == cred.principal);
    assert!(
        restored
            .revoke(&sess.cookie, "bad", &cred.access_key_id)
            .await
            .is_err()
    );
    restored
        .revoke(&sess.cookie, &sess.csrf_token, &cred.access_key_id)
        .await
        .unwrap();
    assert!(
        restored
            .lookup(&cred.access_key_id)
            .await
            .unwrap()
            .is_none()
    );

    let (srv, h) = serve(&restored).await;
    // Embedded POST /sts is permanently purged from Authority HTTP (`gamja-id` owns external STS).
    let sts = sts_web(&h, role, &idp.sign_token()).await;
    assert_eq!(sts.status, 404);
    assert_eq!(
        h.post_st("/auth/admin/disable", None, json!({"disabled":true}))
            .await,
        401
    );
    srv.shutdown().await.unwrap();

    // JWT claim / key / HS256 / unmapped group / unknown kid spam rejections.
    let auth2 = Authority::new(mem_tables(), idp_config(&idp))
        .await
        .unwrap();
    auth2.verify_identity(&idp.sign_token()).await.unwrap();
    for (k, v) in [
        ("iss", json!("https://wrong")),
        ("aud", json!("other")),
        ("exp", json!(now_secs() - 1)),
        ("iat", json!(now_secs() + 20)),
        ("nbf", json!(now_secs() + 20)),
        ("azp", json!("other")),
    ] {
        let mut c = idp.default_claims();
        c[k] = v;
        let t = idp.sign_claims(&c);
        assert!(auth2.verify_identity(&t).await.is_err());
    }
    let wrong_k = sign_eddsa(
        &SigningKey::from_bytes(&[42; 32]),
        idp.signing_key().kid(),
        &idp.default_claims(),
    );
    assert!(auth2.verify_identity(&wrong_k).await.is_err());
    let mut hdr = jsonwebtoken::Header::new(JwtAlgorithm::HS256);
    hdr.kid = Some(idp.signing_key().kid().into());
    let forged = jsonwebtoken::encode(
        &hdr,
        &idp.default_claims(),
        &jsonwebtoken::EncodingKey::from_secret(b"x").unwrap(),
    )
    .unwrap();
    assert!(auth2.verify_identity(&forged).await.is_err());
    let mut unauth = idp.default_claims();
    unauth["groups"] = json!(["visitors"]);
    let ut = idp.sign_claims(&unauth);
    assert!(
        issue_web_identity(&auth2, &ut, role, "s", 900)
            .await
            .is_err()
    );
    assert!(
        issue_web_identity(
            &auth2,
            &idp.sign_token(),
            "arn:aws:iam::123456789012:role/other",
            "s",
            900
        )
        .await
        .is_err()
    );
    let before = idp.jwks_hits();
    for _ in 0..8 {
        let rt = idp.sign_claims_with_kid("random-kid", &idp.default_claims());
        assert!(auth2.verify_identity(&rt).await.is_err());
    }
    assert_eq!(
        (idp.jwks_hits(), auth2.jwks_cache_stats().await.0),
        (before, 1)
    );
    idp.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_argon_reserve_rate_limit_origin_csrf_and_oidc_replay_revocation() {
    let state = mem_tables();
    let live = Arc::new(AtomicUsize::new(0));
    struct Lease(Arc<AtomicUsize>);
    impl Drop for Lease {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let mut cfg = loopback_cfg(ORG, Some("a-strong-bootstrap-password"));
    let lc = live.clone();
    cfg.ports.memory_reserve = Some(Arc::new(move |b| {
        assert!(b >= 19 << 20 && lc.fetch_add(1, Ordering::SeqCst) == 0);
        Ok(Box::new(Lease(lc.clone())))
    }));
    let boot = Authority::new(state.clone(), cfg).await.unwrap();
    assert_eq!(live.load(Ordering::SeqCst), 0);
    let tid = state
        .ensure_table(&contracts::table::platform_specs::auth_sessions_spec())
        .unwrap();
    let item = state
        .tables()
        .get_item(&contracts::table::GetItemReq {
            table_id: tid,
            key: contracts::table::TableKey {
                pk: contracts::table::KeyScalar::String("meta".to_string()),
                sk: Some(contracts::table::KeyScalar::String("v1/admin".to_string())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    let enc = match item.get("val") {
        Some(contracts::table::AttributeValue::B(b)) => String::from_utf8(b.clone()).unwrap(),
        other => panic!("unexpected val attr: {other:?}"),
    };
    assert!(enc.contains("argon2id") && !enc.contains("a-strong-bootstrap-password"));
    drop(boot);

    let auth = Authority::new(state.clone(), loopback_cfg(ORG, None))
        .await
        .unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    assert!(
        auth.local_login(ip, "someone", secret("a-strong-bootstrap-password"))
            .await
            .is_err()
    );
    let (srv, h) = serve(&auth).await;
    let lr = h
        .send(h.post(
            "/auth/local/login",
            None,
            json!({"username":"admin","password":"a-strong-bootstrap-password"}),
        ))
        .await;
    assert_eq!(lr.status, 200);
    let sc = lr.headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(sc.contains("HttpOnly") && sc.contains("SameSite=Strict"));
    let sess: Value = lr.json().unwrap();
    let (ck, csrf) = (
        sess["cookie"].as_str().unwrap(),
        sess["csrf_token"].as_str().unwrap(),
    );
    assert_eq!(
        h.post_st(
            "/auth/admin/disable",
            Some((ck, "")),
            json!({"disabled":true})
        )
        .await,
        401
    );
    assert_eq!(
        h.post_st(
            "/auth/admin/disable",
            Some((ck, csrf)),
            json!({"disabled":true})
        )
        .await,
        204
    );
    let bad = h
        .send(
            transport::http_client::HttpRequest::post(format!("{}/sts", h.base))
                .header("content-type", "application/x-www-form-urlencoded")
                .unwrap()
                .body(form_body(&[
                    ("Action", "AssumeRoleWithWebIdentity"),
                    ("Version", "2011-06-15"),
                    ("Policy", "{}"),
                ])),
        )
        .await;
    assert_eq!(bad.status, 404);
    srv.shutdown().await.unwrap();

    let restored = Authority::new(state, loopback_cfg(ORG, Some("another-password")))
        .await
        .unwrap();
    assert!(restored.status().await.unwrap().local_admin_disabled);
    for _ in 0..5 {
        assert!(
            restored
                .local_login(ip, "admin", secret("another-password"))
                .await
                .is_err()
        );
    }
    assert!(matches!(
        restored
            .local_login(ip, "admin", secret("another-password"))
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    // OIDC nonce mismatch, concurrent one-use callback, credential expiry prune, mapping disable revokes grants.
    let idp = MockOidcIdp::start().await;
    let st = mem_tables();
    let auth = Authority::new(st.clone(), idp_config(&idp)).await.unwrap();
    seed_default_storage_role(&auth, &idp.issuer, true);
    let (s0, f0) = start_oidc(&auth).await;
    idp.prepare_flow("wrong", f0["code_challenge"].clone());
    assert!(
        auth.oidc_callback(&f0["state"], "code", &s0.pending_cookie)
            .await
            .is_err()
    );
    let session_tid = st
        .ensure_table(&contracts::table::platform_specs::auth_sessions_spec())
        .unwrap();
    let sess_resp = st
        .tables()
        .query(&contracts::table::QueryReq {
            table_id: session_tid,
            index_name: None,
            key_condition: contracts::table::KeyCondition {
                expression: "pk = :pk".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: std::collections::BTreeMap::from([(
                    ":pk".into(),
                    contracts::table::AttributeValue::S("session".into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 128,
            exclusive_start_key: None,
        })
        .unwrap();
    assert!(sess_resp.items.is_empty());

    let (s1, f1) = start_oidc(&auth).await;
    idp.prepare_flow(f1["nonce"].clone(), f1["code_challenge"].clone());
    let (a, b) = tokio::join!(
        auth.oidc_callback(&f1["state"], "code", &s1.pending_cookie),
        auth.oidc_callback(&f1["state"], "code", &s1.pending_cookie)
    );
    assert_ne!(a.is_ok(), b.is_ok());
    let session = a.or(b).unwrap();

    let role = "arn:aws:iam::123456789012:role/storage";
    let exp = issue_web_identity(&auth, &idp.sign_token(), role, "exp", 900)
        .await
        .unwrap();
    let k = format!("auth/v1/credential/{}", exp.access_key_id);
    let tid = st
        .ensure_table(&contracts::table::platform_specs::auth_sessions_spec())
        .unwrap();
    let key = contracts::table::TableKey {
        pk: contracts::table::KeyScalar::String("credential".to_string()),
        sk: Some(contracts::table::KeyScalar::String(
            exp.access_key_id.clone(),
        )),
    };
    let mut item = st
        .tables()
        .get_item(&contracts::table::GetItemReq {
            table_id: tid,
            key: key.clone(),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap()
        .item
        .unwrap();
    let raw = match item.get("val") {
        Some(contracts::table::AttributeValue::B(b)) => b.clone(),
        other => panic!("unexpected val attr: {other:?}"),
    };
    let mut rec: Value = serde_json::from_slice(&raw).unwrap();
    let expired = now_secs() - 1;
    rec["expires"] = json!(expired);
    let bytes = serde_json::to_vec(&rec).unwrap();
    let rev = model::ChunkId::from_bytes(&bytes).0.to_vec();
    item.insert(
        "val".to_string(),
        contracts::table::AttributeValue::B(bytes),
    );
    item.insert("rev".to_string(), contracts::table::AttributeValue::B(rev));
    item.insert(
        "ttl_secs".to_string(),
        contracts::table::AttributeValue::N(expired.to_string()),
    );
    st.tables()
        .put_item(&contracts::table::PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })
        .unwrap();
    assert!(auth.lookup(&exp.access_key_id).await.unwrap().is_none());
    auth.prune_expired("credential", None, 1).await.unwrap();
    assert!(
        st.tables()
            .get_item(&contracts::table::GetItemReq {
                table_id: tid,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .unwrap()
            .item
            .is_none(),
        "expected {k} to be pruned"
    );

    let cred = issue_web_identity(&auth, &idp.sign_token(), role, "client", 900)
        .await
        .unwrap();
    let cur_role = auth
        .authz_store()
        .get_role("123456789012", "storage")
        .unwrap()
        .unwrap();
    auth.authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: cur_role.namespace,
                name: cur_role.name,
                description: cur_role.description,
                trust_policy_json: cur_role.trust_policy_json,
                attached_policies: cur_role.attached_policies,
                inline_policy_json: cur_role.inline_policy_json,
                permission_boundary: cur_role.permission_boundary,
                max_session_secs: cur_role.max_session_secs,
                allow_console_admin: cur_role.allow_console_admin,
                enabled: false,
            },
        )
        .unwrap();
    auth.bump_revocation_epoch().unwrap();
    assert!(
        auth.lookup(&cred.access_key_id).await.unwrap().is_none()
            && auth.console_session(&session.cookie).await.is_err()
    );
    idp.shutdown().await;
}

#[tokio::test]
async fn jwks_bounds_outage_503_recovery_and_nonblocking_cached_kid() {
    let idp = MockOidcIdp::start().await;
    let orig = idp.jwks();
    assert!(
        Authority::new(mem_tables(), Config::new("http://example.com").unwrap())
            .await
            .is_err()
    );
    let mut bad_ttl = idp_config(&idp);
    bad_ttl.providers.oidc.as_mut().unwrap().cache_ttl = Duration::from_secs(7200);
    assert!(Authority::new(mem_tables(), bad_ttl).await.is_err());

    idp.set_jwks(json!({"keys": vec![orig["keys"][0].clone(); 17]}));
    let auth = Authority::new(mem_tables(), idp_config(&idp))
        .await
        .unwrap();
    assert!(
        auth.verify_identity(&idp.sign_token()).await.is_err()
            && auth.jwks_cache_stats().await == (0, 0)
    );

    idp.set_jwks(json!({"keys": []}));
    let mut cfg = idp_config(&idp);
    cfg.providers.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(30);
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    assert!(matches!(
        auth.verify_identity(&idp.sign_token()).await,
        Err(Error::Backend(_))
    ));
    idp.set_jwks(orig);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(auth.verify_identity(&idp.sign_token()).await.is_ok());

    idp.fail_next(1);
    let mut cfg = idp_config(&idp);
    cfg.providers.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(120);
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    seed_default_storage_role(&auth, &idp.issuer, true);
    let (srv, h) = serve(&auth).await;
    let role = "arn:aws:iam::123456789012:role/storage";
    assert!(matches!(
        issue_web_identity(&auth, &idp.sign_token(), role, "http", 900).await,
        Err(Error::Backend(_))
    ));
    assert!(matches!(
        auth.verify_identity(&idp.sign_token()).await,
        Err(Error::Backend(_))
    ));
    assert!(matches!(
        issue_web_identity(&auth, &idp.sign_token(), role, "http", 900).await,
        Err(Error::Backend(_))
    ));
    tokio::time::sleep(Duration::from_millis(150)).await;
    let ok_cred = issue_web_identity(&auth, &idp.sign_token(), role, "http", 900)
        .await
        .unwrap();
    assert!(ok_cred.access_key_id.starts_with("ASIA"));
    let mut inv = idp.default_claims();
    inv["aud"] = "wrong".into();
    let bad = idp.sign_claims(&inv);
    assert!(
        matches!(auth.verify_identity(&bad).await, Err(Error::Unauthorized))
            && matches!(
                issue_web_identity(&auth, &bad, role, "http", 900).await,
                Err(Error::Unauthorized)
            )
    );
    assert_eq!(sts_web(&h, role, &idp.sign_token()).await.status, 404);
    srv.shutdown().await.unwrap();
    auth.quiesce(Duration::from_secs(2)).await.unwrap();

    // Cached kid verifies promptly while unknown kid JWKS refresh sleeps.
    idp.rotate_key(OidcSigningKey::ed25519([7u8; 32], "kid-known"), false);
    let mut cfg = idp_config(&idp);
    cfg.providers.oidc.as_mut().unwrap().refresh_cooldown = Duration::from_millis(10);
    let auth = Authority::new(mem_tables(), cfg).await.unwrap();
    let (known, unknown) = (
        idp.sign_claims_with_kid("kid-known", &idp.default_claims()),
        idp.sign_claims_with_kid("kid-unknown", &idp.default_claims()),
    );
    assert_eq!(
        auth.verify_identity(&known).await.unwrap().subject,
        "person-stable"
    );
    tokio::time::sleep(Duration::from_millis(25)).await;
    idp.set_jwks_delay_ms(300);
    let a2 = auth.clone();
    let ut = tokio::spawn(async move { a2.verify_identity(&unknown).await });
    tokio::time::timeout(Duration::from_secs(2), idp.jwks_delay_started().notified())
        .await
        .unwrap();
    let t0 = Instant::now();
    assert_eq!(
        auth.verify_identity(&known).await.unwrap().subject,
        "person-stable"
    );
    assert!(
        t0.elapsed() < Duration::from_millis(50)
            && matches!(ut.await.unwrap(), Err(Error::Unauthorized))
    );
    auth.quiesce(Duration::from_secs(2)).await.unwrap();
    idp.shutdown().await;
}
