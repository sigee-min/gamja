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
    test_support::{MockOidcIdp, sign_eddsa},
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
    time::Duration,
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
    let early = issue_web_identity(&auth, &idp.sign_token(), role, "early", 900).await;
    assert!(early.is_err());
    let committed = auth.active_external_auth();
    let removed = auth::ExternalAuthState::default();
    auth.publish_registration(1, &removed).await.unwrap();
    auth.publish_registration(1, &removed).await.unwrap();
    assert_eq!(auth.local_revocation_epoch(), 1);
    assert!(auth.publish_registration(0, &committed).await.is_err());
    auth.publish_registration(1, &committed).await.unwrap();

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
    // A peer with its own settings follows: (change still open, revision, providers, accepted).
    let current = (*auth.active_external_auth()).clone();
    let mut other_client = current.clone();
    other_client.oidc.as_mut().unwrap().client_id = "other".into();
    for (open, revision, state, live) in [
        (false, 1, &removed, false),
        (false, 2, &current, true),
        (true, 2, &current, true),
        (true, 2, &other_client, false),
        (false, 2, &current, false),
        (false, 3, &current, true),
    ] {
        if open {
            auth.withdraw_changed_registration(revision, state).await
        } else {
            auth.publish_registration(revision, state).await
        }
        .ok();
        restored.sync_revocation_epoch().unwrap();
        let signing = restored.signing_session(&cred.access_key_id).await.unwrap();
        let object = "arn:aws:s3:::data/f";
        let allowed = signing.unwrap().allows("s3:GetObject", object);
        assert_eq!(allowed.unwrap(), live);
    }
    assert!(auth.publish_registration(1, &removed).await.is_err());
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
    let ext = auth.active_external_auth();
    auth.publish_registration(0, &ext).await.unwrap();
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
            selection: Default::default(),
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
    assert!(!item.contains_key("ttl_secs"), "current row form");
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
async fn stack_iam_publication_reauthorizes_once_and_denies_when_permission_expires_at_boundary() {
    use auth::{
        ReadonlyAuthorityOpen, authz::http::StackIamGate, http::front_door::FrontDoorTransport,
        sigv4::sign_request, static_key::CreateStaticKeyRequest,
    };
    use bytes::Bytes;
    use contracts::{
        headers::STACK_MUTATION,
        stack_rpc::{
            self, Lease, StackTarget, iam,
            mutation::{
                Action, Effect, EpochGuards, Evaluated, Kind, MutationContext, ServiceCall,
                ServiceOwner, ServiceReply,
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
        Work(u64),
    }

    struct ControlledOwner {
        clock: Arc<ManualClock>,
        mode: parking_lot::Mutex<Mode>,
        iam_calls: AtomicUsize,
        committed: AtomicUsize,
        seen_op_ids: parking_lot::Mutex<Vec<String>>,
        renewable: parking_lot::Mutex<Option<bool>>,
    }

    impl ControlledOwner {
        /// The owner's entry and final deadline checks around its own work.
        fn work(&self, guards: &EpochGuards) -> model::Result<()> {
            let Mode::Work(work_ms) = *self.mode.lock() else {
                return Err(Error::Unauthorized);
            };
            *self.renewable.lock() = Some(guards.sole_second_boundary_deadline(u64::MAX).is_some());
            guards.check_deadline(self.clock.as_ref())?;
            self.clock.advance_ms(work_ms);
            guards.check_deadline(self.clock.as_ref())
        }
    }

    impl ServiceOwner for ControlledOwner {
        fn observe_iam(
            &self,
            read: Evaluated<iam::Observe>,
        ) -> model::Result<Option<iam::Observation<Vec<u8>>>> {
            self.iam_calls.fetch_add(1, Ordering::SeqCst);
            self.work(&read.guards).map(|()| None)
        }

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
                        Mode::Work(_) => self
                            .work(&request.evaluation.guards)
                            .map(|()| ServiceReply::Published("iam-inc-1".into())),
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
    let scoped_key = |name: &str, policy_json: &str| {
        bootstrap.create_static_key_as_root(CreateStaticKeyRequest {
            name: name.into(),
            description: name.into(),
            namespace: Some("root".into()),
            role_arn: None,
            policy_json: Some(policy_json.into()),
            expires_at: None,
        })
    };
    let valid_key = scoped_key(
        "stack-iam-valid",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreatePolicy","iam:GetPolicy"],"Resource":"*"}]}"#,
    )
    .await
    .unwrap();
    // 2023-11-14T22:13:21Z == 1_700_000_001s (the exact second boundary).
    let expiring_key = scoped_key(
        "stack-iam-expiring",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreatePolicy","iam:GetPolicy"],"Resource":"*","Condition":{"DateLessThan":{"aws:CurrentTime":"2023-11-14T22:13:21Z"}}}]}"#,
    )
    .await
    .unwrap();
    // A deny that never matches still makes the evidence depend on time.
    let deny_key = scoped_key(
        "stack-iam-time-deny",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["iam:CreatePolicy","iam:GetPolicy"],"Resource":"*"},{"Effect":"Deny","Action":"iam:*","Resource":"*","Condition":{"NumericLessThan":{"aws:EpochTime":"0"}}}]}"#,
    )
    .await
    .unwrap();
    // Allows the exact entity but not the collection route's wildcard.
    let narrow_key = scoped_key(
        "stack-iam-narrow",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iam:CreatePolicy","Resource":"arn:gamja:iam::root:policy/app-read"}]}"#,
    )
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
        renewable: parking_lot::Mutex::new(None),
    });
    let services = MultiplexServices::default()
        .with_publications(owner.clone())
        .with_table(transport::TableServices::new(Arc::new(
            contracts_test_support::MemTable::new(),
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

    // (GET observation, gateway sync limit, signing time)
    let wire = parking_lot::Mutex::new((false, START_MS + 60_000, SIGN_SECS));
    let send_publish = |key: &auth::static_key::StaticKeyCreated, op_id: &str| {
        let (observe, sync_deadline_ms, signed_secs) = *wire.lock();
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
            let (mut method, mut uri) = (http::Method::POST, "/auth/v1/authz/policies");
            let (mut header, mut body) = (ctx.encode(&body).unwrap(), body);
            let (mut action, mut resource) = ("iam:CreatePolicy", "*");
            if observe {
                let read = iam::Observe {
                    target: ctx.target,
                    lease: ctx.lease,
                    kind: ctx.kind,
                    name: ctx.name,
                };
                (method, uri) = (http::Method::GET, "/auth/v1/authz/policies/root/app-read");
                (header, body) = (read.encode().unwrap(), Bytes::new());
                (action, resource) = ("iam:GetPolicy", "arn:gamja:iam::root:policy/app-read");
            }
            let mut signed = http::Request::builder()
                .method(method)
                .uri(uri)
                .header("host", "127.0.0.1:33333")
                .header("origin", ORG)
                .header(STACK_MUTATION, header)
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
                signed_secs,
            )
            .unwrap();
            let (mut parts, body) = signed.into_parts();
            let transport = FrontDoorTransport::direct_plaintext(IpAddr::V4(Ipv4Addr::LOCALHOST));
            parts.extensions.insert(StackIamGate {
                action,
                resource: resource.into(),
                region: "us-east-1".into(),
                transport,
                sync_deadline_ms,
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

    // Evidence age (#2861). Samples sit 999 ms into their second (START_MS) or on it (`x`).
    // Columns: key, GET, sample, sync limit, signed at, owner work, status, and whether the
    // deadline is renewable (never for a GET; `None`: the owner is never reached).
    let (x, far, soon) = (START_MS - 999, START_MS + 60_000, START_MS + 500);
    let stale = SIGN_SECS - 300; // The signature expires 1 ms after START_MS.
    let (age, time, deny, narrow) = (&valid_key, &expiring_key, &deny_key, &narrow_key);
    let rows = [
        (age, false, START_MS, far, SIGN_SECS, 5, 200, Some(false)),
        (age, false, START_MS, far, SIGN_SECS, 999, 200, Some(false)),
        (age, false, START_MS, far, SIGN_SECS, 1000, 401, Some(false)),
        (age, true, START_MS, far, SIGN_SECS, 5, 200, Some(false)),
        (age, true, START_MS, far, SIGN_SECS, 999, 200, Some(false)),
        (age, true, START_MS, far, SIGN_SECS, 1000, 401, Some(false)),
        (age, false, x, far, SIGN_SECS, 999, 200, Some(false)),
        (age, false, x, far, SIGN_SECS, 1000, 401, Some(false)),
        (time, false, x, far, SIGN_SECS, 999, 200, Some(true)),
        (time, true, START_MS, far, SIGN_SECS, 5, 401, Some(false)),
        (deny, false, START_MS, far, SIGN_SECS, 5, 401, Some(true)),
        (deny, true, START_MS, far, SIGN_SECS, 5, 401, Some(false)),
        (narrow, false, START_MS, far, SIGN_SECS, 0, 401, None),
        (age, false, START_MS, soon, SIGN_SECS, 499, 200, Some(false)),
        (age, false, START_MS, soon, SIGN_SECS, 500, 401, Some(false)),
        (age, false, START_MS, far, stale, 0, 200, Some(false)),
        (age, false, START_MS, far, stale, 1, 401, Some(false)),
    ];
    for (row, (key, get, sample, sync, signed, work, status, renewable)) in
        rows.into_iter().enumerate()
    {
        clock.set_ms(sample);
        *wire.lock() = (get, sync, signed);
        *owner.mode.lock() = Mode::Work(work);
        *owner.renewable.lock() = None;
        owner.iam_calls.store(0, Ordering::SeqCst);
        let got = send_publish(key, &format!("{row:064}")).await.status();
        let seen = (got.as_u16(), *owner.renewable.lock());
        assert_eq!(seen, (status, renewable), "row {row}");
        // One authorization and one owner attempt: nothing is retried.
        let calls = owner.iam_calls.load(Ordering::SeqCst);
        assert_eq!(calls, usize::from(renewable.is_some()), "row {row}");
    }

    server.shutdown().unwrap();
    auth.quiesce(Duration::from_secs(2)).await.unwrap();
}

#[test]
fn namespace_lifetime() -> model::Result<()> {
    use auth::authz::{AuthzStore, UpsertNamespaceInput};
    use contracts::{
        containers::{Create, Kind},
        ownership::{Claims, ContainerClaim, Settlement},
    };
    let tables = mem_tables();
    let open = || AuthzStore::new(tables.clone(), Default::default());
    let (a, b) = (open()?, open()?);
    let root = ActorAuthority::root();
    let ns = "tenant";
    let create = || {
        a.upsert_namespace(
            &root,
            serde_json::from_value::<UpsertNamespaceInput>(json!({"namespace":ns})).unwrap(),
        )
    };
    let (_, first) = create()?;
    let (_, epoch) = create()?;
    assert_eq!(b.namespace_incarnation(ns)?, first);
    let req = |kind: Kind| {
        serde_json::from_value::<Create>(json!({"kind":kind,"name":"example"})).unwrap()
    };
    let reserve = |store: &AuthzStore, kind| store.reserve_container(ns, epoch, req(kind));
    assert!(a.reserve_container(ns, first, req(Kind::Bucket)).is_err());
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(|| reserve(&a, Kind::Bucket));
        let y = reserve(&b, Kind::Share);
        (x.join().unwrap(), y)
    });
    let (x, y) = (x?, y?);
    assert_eq!(reserve(&open()?, Kind::Bucket)?, x);
    assert_eq!(a.container_count(ns)?, 2);
    assert!(b.delete_namespace(&root, ns).is_err());
    let claims = Claims::open(&tables)?;
    let bind = |c: &ContainerClaim, home| {
        let mut r = c.request.clone();
        r.creation_token = Some(c.token());
        claims.bind(&r, [home; 16])
    };
    let x = bind(&x, 1)?;
    let y = bind(&y, 2)?;
    assert!(bind(&x, 2).is_err());
    struct Aborted;
    impl Settlement for Aborted {
        fn deleting(&self, _: &ContainerClaim) -> model::Result<bool> {
            Ok(false)
        }
        fn settled(&self, _: &ContainerClaim) -> model::Result<bool> {
            Ok(true)
        }
    }
    for c in [&x, &x, &y] {
        claims.release(c, &Aborted)?;
    }
    assert!(claims.verify_claim(&x).is_err());
    let mut request = req(Kind::Bucket);
    request.creation_token = a.reserve_bucket_owner("example", ns, None)?.creation_token;
    let (deleted, acquired) = std::thread::scope(|scope| {
        let delete = scope.spawn(|| a.delete_namespace(&root, ns));
        let acquire = reserve(&b, Kind::Share);
        (delete.join().unwrap(), acquire)
    });
    assert_ne!(deleted.is_ok(), acquired.is_ok());
    if let Ok(c) = acquired {
        assert_ne!(c.token(), y.token());
        claims.release(&bind(&c, 2)?, &Aborted)?;
        a.delete_namespace(&root, ns)?;
    }
    assert!(create()?.1 > first);
    assert!(reserve(&b, Kind::Bucket).is_err());
    let bind_s3 = |r: &Create| Claims::open(&tables)?.bind_bucket(r, [1; 16]);
    assert!(bind_s3(&request).is_err());
    let reserve_at = |now| a.reserve_bucket_owner_at("example", ns, None, now, 30_000);
    let now = model::time::now_ms() + 60_000;
    request.creation_token = reserve_at(now)?.creation_token;
    let mut next = request.clone();
    next.creation_token = reserve_at(now + 30_001)?.creation_token;
    assert_ne!(request.creation_token, next.creation_token);
    assert!(bind_s3(&request).is_err());
    let claim = bind_s3(&next)?;
    assert_eq!(bind_s3(&next)?, claim);
    assert!(reserve_at(now + 60_002).is_err());
    assert_eq!(open()?.container_count(ns)?, 1);
    assert!(a.delete_namespace(&root, ns).is_err());
    claims.release(&claim, &Aborted)?;
    assert!(bind_s3(&next).is_err());
    assert_eq!(a.container_count(ns)?, 0);
    Ok(())
}
