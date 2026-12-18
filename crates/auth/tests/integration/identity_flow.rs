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

#[tokio::test]
async fn stack_iam_publication_reauthorizes_once_and_denies_when_permission_expires_at_boundary() {
    use auth::{
        ReadonlyAuthorityOpen, authz::http::StackIamGate, http::front_door::FrontDoorTransport,
        sigv4::sign_request, static_key::CreateStaticKeyRequest,
    };
    use bytes::Bytes;
    use contracts::{
        headers::STACK_MUTATION,
        stack_rpc::{
            self, Lease, StackTarget,
            mutation::{
                Action, Effect, Kind, MutationContext, ServiceCall, ServiceOwner, ServiceReply,
            },
        },
        table::platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec,
            shield_quarantine_spec,
        },
    };
    use http_body_util::{BodyExt, Full};
    use model::time::{Clock, ManualClock};
    use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use transport::{
        AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig,
        public_client::credentials::Credentials, start_multiplex_tls,
    };

    const START_MS: u64 = 1_700_000_000_999;
    const SECOND_BOUNDARY_MS: u64 = 1_700_000_001_000;
    const SIGN_SECS: u64 = 1_700_000_000;

    #[derive(Clone, Copy)]
    enum Mode {
        ExpireOnceThenPublish,
        AlwaysExpireSecondBoundary,
        GenericUnauthorized,
    }

    struct ControlledOwner {
        clock: Arc<ManualClock>,
        mode: parking_lot::Mutex<Mode>,
        iam_calls: AtomicUsize,
        committed: AtomicUsize,
        seen_op_ids: parking_lot::Mutex<Vec<String>>,
    }

    impl ServiceOwner for ControlledOwner {
        fn execute(&self, request: ServiceCall) -> model::Result<ServiceReply> {
            match request.effect {
                Effect::InspectReceipt => Ok(ServiceReply::Missing),
                Effect::Iam(_) => {
                    let call_idx = self.iam_calls.fetch_add(1, Ordering::SeqCst);
                    self.seen_op_ids
                        .lock()
                        .push(request.evaluation.context.operation_id.clone());
                    let mode = *self.mode.lock();
                    match mode {
                        Mode::ExpireOnceThenPublish if call_idx == 0 => {
                            // Cross the exclusive whole-second boundary by 1 ms on first attempt.
                            self.clock.advance_ms(1);
                            assert_eq!(self.clock.now_ms(), SECOND_BOUNDARY_MS);
                            Ok(ServiceReply::SecondBoundaryExpired)
                        }
                        Mode::ExpireOnceThenPublish => {
                            self.committed.fetch_add(1, Ordering::SeqCst);
                            Ok(ServiceReply::Published("iam-inc-1".into()))
                        }
                        Mode::AlwaysExpireSecondBoundary => {
                            self.clock.advance_ms(1);
                            Ok(ServiceReply::SecondBoundaryExpired)
                        }
                        Mode::GenericUnauthorized => Err(Error::Unauthorized),
                    }
                }
                _ => Err(Error::Unauthorized),
            }
        }
    }

    // Bootstrap shared tables and static keys with a normal Authority, then open a
    // clock-controlled Authority over the same tables.
    let tables = mem_tables();
    tables
        .ensure_tables(&[
            auth_sessions_spec(),
            auth_policies_spec(),
            auth_resource_policies_spec(),
            shield_quarantine_spec(),
        ])
        .unwrap();
    let bootstrap = Authority::new(tables.clone(), loopback_cfg(ORG, None))
        .await
        .unwrap();
    bootstrap
        .authz_store()
        .upsert_namespace(
            &ActorAuthority::root(),
            auth::authz::UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
    let valid_key = bootstrap
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "stack-iam-valid".into(),
            description: "valid across second boundary".into(),
            namespace: Some("root".into()),
            role_arn: None,
            policy_json: Some(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:CreatePolicy","Resource":"*"}]}"#
                    .into(),
            ),
            expires_at: None,
        })
        .await
        .unwrap();
    // 2023-11-14T22:13:21Z == 1_700_000_001s (the exact second boundary).
    let expiring_key = bootstrap
        .create_static_key_as_root(CreateStaticKeyRequest {
            name: "stack-iam-expiring".into(),
            description: "permission expires at second boundary".into(),
            namespace: Some("root".into()),
            role_arn: None,
            policy_json: Some(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:CreatePolicy","Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"2023-11-14T22:13:21Z"}}}]}"#
                    .into(),
            ),
            expires_at: None,
        })
        .await
        .unwrap();
    bootstrap.quiesce(Duration::from_secs(2)).await.unwrap();

    let clock = ManualClock::arc(START_MS);
    let ReadonlyAuthorityOpen::Ready(auth) = Authority::open_readonly_classified(
        tables,
        Box::new(loopback_cfg(ORG, None)),
        clock.clone(),
    )
    .await
    .unwrap() else {
        panic!("expected initialized authority");
    };

    // Start a loopback mTLS publication server backed by ControlledOwner.
    let (ca_cert, ca) = CaAuthority::generate("iam-reauth-test", model::time::now_secs()).unwrap();
    let issue = |serial, role| {
        let kp = generate_keypair_and_pop(|_| b"iam-reauth".to_vec()).unwrap();
        let signed = ca
            .sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id: "iam-reauth",
                dns_names: &["localhost".into()],
                ip_addrs: &[Ipv4Addr::LOCALHOST.into()],
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: model::time::now_secs(),
                ttl_secs: 3600,
            })
            .unwrap();
        (signed.cert_pem, kp.key_pem)
    };
    let (srv_cert, srv_key) = issue(1, PeerRole::Agent);
    let (cli_cert, cli_key) = issue(2, PeerRole::Console);
    let owner = Arc::new(ControlledOwner {
        clock: clock.clone(),
        mode: parking_lot::Mutex::new(Mode::ExpireOnceThenPublish),
        iam_calls: AtomicUsize::new(0),
        committed: AtomicUsize::new(0),
        seen_op_ids: parking_lot::Mutex::new(Vec::new()),
    });
    let services = MultiplexServices::default()
        .with_publications(owner.clone())
        .with_table(transport::TableServices::new(Arc::new(
            contracts::test_support::MemTable::new(),
        )));
    let ca_pem = ca_cert.cert_pem.as_bytes();
    let server = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        services,
        srv_cert.as_bytes(),
        srv_key.as_bytes(),
        ca_pem,
    )
    .unwrap();
    let pool = AgentPool::direct(
        AgentEndpoint::direct(server.address()),
        AgentPoolConfig::mtls(ca_pem, cli_cert.as_bytes(), cli_key.as_bytes()).unwrap(),
    )
    .unwrap();

    let send_publish = |key: &auth::static_key::StaticKeyCreated, op_id: &str| {
        let auth = auth.clone();
        let pool = pool.clone();
        let access_key = key.access_key.clone();
        let secret_key = key.secret_access_key.clone();
        let op_id = op_id.to_owned();
        async move {
            let body = Bytes::from_static(
                br#"{"name":"app-read","namespace":"root","policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}}"#,
            );
            let ctx = MutationContext {
                target: StackTarget {
                    account: "root".into(),
                    stack: "demo".into(),
                    target: "main".into(),
                },
                lease: Lease {
                    holder: "worker".into(),
                    token: "lease-token".into(),
                    expires_at_ms: START_MS + 120_000,
                },
                kind: Kind::IamPolicy,
                logical: "app-read".into(),
                name: "app-read".into(),
                action: Action::Create,
                expected_revision: None,
                operation_id: op_id,
                dependencies: Default::default(),
                payload: model::ChunkId::from_bytes(&body).0,
            };
            let mut signed = http::Request::builder()
                .method(http::Method::POST)
                .uri("/auth/v1/authz/policies")
                .header("host", "127.0.0.1:33333")
                .header("origin", ORG)
                .header(STACK_MUTATION, ctx.encode(&body).unwrap())
                .body(body.clone())
                .unwrap();
            sign_request(
                &mut signed,
                &Credentials {
                    access_key_id: access_key,
                    secret_access_key: secret_key,
                    session_token: None,
                    expires_at: None,
                },
                "us-east-1",
                "iam",
                SIGN_SECS,
            )
            .unwrap();
            let (mut parts, body) = signed.into_parts();
            let transport = FrontDoorTransport::direct_plaintext(IpAddr::V4(Ipv4Addr::LOCALHOST));
            parts.extensions.insert(StackIamGate {
                action: "iam:CreatePolicy",
                resource: "*".into(),
                region: "us-east-1".into(),
                transport,
                sync_deadline_ms: START_MS + 60_000,
            });
            parts.extensions.insert(pool);
            let req = http::Request::from_parts(parts, Full::new(body));
            auth.handle_buffered_http_request(req, transport).await
        }
    };

    // Scenario 1: still-valid principal crosses a second boundary during publication.
    // Reauthorizes from scratch once, preserves operation_id, commits exactly one effect & receipt.
    let op1 = "11".repeat(32);
    let resp = send_publish(&valid_key, &op1).await;
    assert_eq!(resp.status(), 200);
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let reply: ServiceReply = stack_rpc::decode(&resp_bytes).unwrap();
    assert!(matches!(reply, ServiceReply::Published(ref id) if id == "iam-inc-1"));
    assert_eq!(owner.iam_calls.load(Ordering::SeqCst), 2);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 1);
    assert_eq!(*owner.seen_op_ids.lock(), vec![op1.clone(), op1]);

    // Scenario 2: permission expires at that same second boundary -> fresh authorization
    // denies with 401 and publishes zero effects.
    clock.set_ms(START_MS);
    owner.iam_calls.store(0, Ordering::SeqCst);
    owner.committed.store(0, Ordering::SeqCst);
    owner.seen_op_ids.lock().clear();
    *owner.mode.lock() = Mode::ExpireOnceThenPublish;
    let op2 = "22".repeat(32);
    let resp = send_publish(&expiring_key, &op2).await;
    assert_eq!(resp.status(), 401);
    assert_eq!(owner.iam_calls.load(Ordering::SeqCst), 1);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);

    // Negative check A: if the fresh attempt also hits SecondBoundaryExpired, fail closed
    // with 401 after exactly one retry (never leak internal variant).
    clock.set_ms(START_MS);
    owner.iam_calls.store(0, Ordering::SeqCst);
    owner.committed.store(0, Ordering::SeqCst);
    *owner.mode.lock() = Mode::AlwaysExpireSecondBoundary;
    let resp = send_publish(&valid_key, &"33".repeat(32)).await;
    assert_eq!(resp.status(), 401);
    assert_eq!(owner.iam_calls.load(Ordering::SeqCst), 2);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);

    // Negative check B: generic 401 (Unauthorized) never retries.
    clock.set_ms(START_MS);
    owner.iam_calls.store(0, Ordering::SeqCst);
    owner.committed.store(0, Ordering::SeqCst);
    *owner.mode.lock() = Mode::GenericUnauthorized;
    let resp = send_publish(&valid_key, &"44".repeat(32)).await;
    assert_eq!(resp.status(), 401);
    assert_eq!(owner.iam_calls.load(Ordering::SeqCst), 1);
    assert_eq!(owner.committed.load(Ordering::SeqCst), 0);

    server.shutdown().unwrap();
    auth.quiesce(Duration::from_secs(2)).await.unwrap();
}
