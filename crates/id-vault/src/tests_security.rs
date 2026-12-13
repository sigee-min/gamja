//! Deterministic security regression tests for GitHub issue #615 (Phase 5):
//! A1 lifecycle/directory authz, A2 device approval + atomic grant consumption,
//! A3 Vault bearer `aud` + IAM trust-policy boundary, A4 WebAuthn replay protection,
//! A5 authenticated email verification + SSRF/SMTP bounds, A7 Argon2 pool isolation & throttling.

#[cfg(test)]
mod security_tests {
    use crate::{
        IdVaultService,
        crypto::{ShamirUnsealProvider, StaticAutoUnseal},
        idp::{
            directory::CreateUserReq,
            mail::{HttpWebhookMailSender, read_smtp_reply},
            password_guard::{PasswordGuard, PasswordGuardConfig},
            types::{OAuthClientRecord, PasskeyCredential},
        },
        tests::open_test_vault,
    };
    use auth::authz::{
        ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput,
        pure_eval::mint_principal,
    };
    use base64::{
        Engine,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use bytes::Bytes;
    use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, PrincipalKind};
    use ed25519_dalek::{Signer, SigningKey};
    use http::{HeaderMap, HeaderValue, Method, StatusCode};
    use http_body_util::BodyExt;
    use model::{Error, Result, time::now_ms};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };
    use tokio::io::BufReader;

    fn admin_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("content-type", HeaderValue::from_static("application/json"));
        h.insert("x-vault-token", HeaderValue::from_static("adm-tok"));
        h
    }

    fn bearer_headers(tok: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("content-type", HeaderValue::from_static("application/json"));
        h.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {tok}")).expect("hdr"),
        );
        h
    }

    async fn body_json(resp: http::Response<http_body_util::Full<Bytes>>) -> Value {
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    }

    async fn setup_user_and_client(
        svc: &IdVaultService,
        tenant: &str,
        user_id: &str,
        email: &str,
        email_verified: bool,
        client_id: &str,
    ) -> Result<String> {
        svc.dir.create_user(&CreateUserReq {
            tenant: tenant.to_owned(),
            user_id: user_id.to_owned(),
            email: email.to_owned(),
            password: Some("SuperSecret!1234".to_owned()),
            email_verified,
            principal_tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
        })?;
        svc.dir.upsert_client(
            OAuthClientRecord {
                tenant: tenant.to_owned(),
                client_id: client_id.to_owned(),
                confidential: false,
                client_secret_hash: None,
                redirect_uris: vec!["https://app.example/cb".to_owned()],
                allowed_scopes: vec![
                    "openid".to_owned(),
                    "profile".to_owned(),
                    "email".to_owned(),
                ],
                principal_tags: BTreeMap::new(),
                transitive_tag_keys: Vec::new(),
                enabled: true,
                revocation_webhook_url: None,
                created_at_ms: now_ms(),
            },
            None,
        )?;
        let verifier = "verifier-12345678901234567890123456789012345678901234";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let resp = svc
            .handle_raw(
                &Method::POST,
                "/oauth2/authorize",
                &HeaderMap::new(),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "tenant": tenant,
                        "user_id": user_id,
                        "password": "SuperSecret!1234",
                        "client_id": client_id,
                        "redirect_uri": "https://app.example/cb",
                        "code_challenge": challenge,
                        "code_challenge_method": "S256"
                    }))
                    .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let code = body_json(resp).await["code"]
            .as_str()
            .expect("code")
            .to_owned();
        let tok =
            svc.idp
                .exchange_auth_code(&code, client_id, "https://app.example/cb", verifier)?;
        Ok(tok.access_token)
    }

    async fn post_option(
        svc: &IdVaultService,
        path: &str,
        headers: &HeaderMap,
        body: &Value,
        expected: StatusCode,
    ) -> Value {
        let response = svc
            .handle_raw(
                &Method::POST,
                path,
                headers,
                Bytes::from(body.to_string()),
                None,
            )
            .await;
        assert_eq!(response.status(), expected, "{path} {body}");
        body_json(response).await
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn directory_options_reject_invalid_values_without_replacing_records() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x19; 32]))).await?;
        let svc = &h.svc;
        svc.bootstrap_auto_unseal()?;
        let admin = admin_headers();
        let table = svc.store.ids.idp_directory;
        svc.dir.create_user(
            &serde_json::from_value(
                json!({"tenant":"larch","user_id":"ivy","email":"ivy@larch.test"}),
            )
            .unwrap(),
        )?;
        for (path, pk, sk, mut body, field, valid, invalid) in [
            (
                "/v1/idp/tenants",
                "TENANT#larch",
                "META",
                json!({"tenant":"larch"}),
                "allowed_email_domains",
                json!(["larch.test"]),
                vec![
                    json!("larch.test"),
                    json!([1]),
                    json!(["larch.test", null]),
                    json!(["bad domain"]),
                ],
            ),
            (
                "/v1/idp/groups",
                "GROUP#larch#quartz",
                "META",
                json!({"tenant":"larch","group_name":"quartz"}),
                "principal_tags",
                json!({"orbit_7":"blue"}),
                vec![
                    json!([]),
                    json!({"orbit_7":"blue","z":1}),
                    json!({"Bad":"v"}),
                    json!({"k":"x".repeat(257)}),
                ],
            ),
            (
                "/v1/idp/groups/members",
                "MEMBER#larch#ivy",
                "quartz",
                json!({"tenant":"larch","user_id":"ivy","group_name":"quartz"}),
                "ttl_secs",
                json!(3600),
                vec![
                    json!("60"),
                    json!(false),
                    json!(-1),
                    json!(0),
                    json!(1.5),
                    json!(u64::MAX),
                ],
            ),
        ] {
            let mut default_body = body.clone();
            if field == "principal_tags" {
                // Group creation is insert-only. Keep the default case on a separate key.
                default_body["group_name"] = json!("granite");
                for bad in invalid.iter().cloned().chain([Value::Null]) {
                    body[field] = bad;
                    post_option(svc, path, &admin, &body, StatusCode::BAD_REQUEST).await;
                    assert!(svc.store.get_item(table, pk, sk)?.is_none(), "{body}");
                }
            }
            let defaults = post_option(svc, path, &admin, &default_body, StatusCode::OK).await;
            body[field] = valid.clone();
            let saved = post_option(svc, path, &admin, &body, StatusCode::OK).await;
            match field {
                "allowed_email_domains" => {
                    assert_eq!(defaults["email_policy"][field], json!([]));
                    assert_eq!(saved["email_policy"][field], valid);
                }
                "principal_tags" => {
                    assert_eq!(defaults[field], json!({}));
                    assert_eq!(saved[field], valid);
                }
                _ => {
                    assert!(defaults.get("expires_at_sec").is_none());
                    assert!(saved["expires_at_sec"].is_u64());
                }
            }
            let before = svc.store.get_item(table, pk, sk)?.expect("seed record");
            for bad in invalid.into_iter().chain([Value::Null]) {
                body[field] = bad;
                post_option(svc, path, &admin, &body, StatusCode::BAD_REQUEST).await;
                assert_eq!(
                    svc.store.get_item(table, pk, sk)?.as_ref(),
                    Some(&before),
                    "{body}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn device_options_require_explicit_boolean_before_changing_pending_state() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x29; 32]))).await?;
        let svc = &h.svc;
        svc.bootstrap_auto_unseal()?;
        let token =
            setup_user_and_client(svc, "larch", "ivy", "ivy@larch.test", true, "quartz").await?;
        let headers = bearer_headers(&token);
        let path = "/oauth2/device/approve";
        for approve in [false, true] {
            let grant = post_option(
                svc,
                "/oauth2/device_authorization",
                &headers,
                &json!({"tenant":"larch","client_id":"quartz","scope":"openid"}),
                StatusCode::OK,
            )
            .await;
            let code = grant["user_code"].as_str().expect("user code");
            let link = format!("{}?user_code={code}", crate::idp::device::VERIFY_PATH);
            let view = svc
                .handle_raw(&Method::GET, &link, &headers, Bytes::new(), None)
                .await;
            assert_eq!(view.status(), StatusCode::OK);
            let review = body_json(view).await;
            let confirmation = review["confirmation"].as_str().expect("confirmation");
            let mut headers = headers.clone();
            headers.insert(
                "x-csrf-token",
                HeaderValue::from_str(review["csrf_token"].as_str().expect("CSRF token")).unwrap(),
            );
            let pk = format!("OIDC#DEVICE#{code}");
            let read = || svc.store.get_item(svc.store.ids.idp_tokens, &pk, "META");
            let pending = read()?.expect("pending grant");
            for body in [
                json!({"confirmation":"","approve":true}),
                json!({"confirmation":confirmation}),
                json!({"confirmation":confirmation,"approve":null}),
                json!({"confirmation":confirmation,"approve":1}),
                json!({"confirmation":confirmation,"approve":"false"}),
                json!({"confirmation":confirmation,"approve":true,"user_id":"ivy"}),
                json!([confirmation, true]),
            ] {
                post_option(svc, path, &headers, &body, StatusCode::BAD_REQUEST).await;
                assert_eq!(read()?.as_ref(), Some(&pending));
            }
            let reply = post_option(
                svc,
                path,
                &headers,
                &json!({"confirmation":confirmation,"approve":approve}),
                StatusCode::OK,
            )
            .await;
            assert_eq!(reply["approved"], approve);
            let record: Value = svc
                .store
                .get_json(svc.store.ids.idp_tokens, &pk, "META")?
                .expect("decision");
            assert_eq!(record["denied"], !approve);
            assert_eq!(
                record["authorized_user_id"].as_str(),
                approve.then_some("ivy")
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a1_unauthorized_lifecycle_and_directory_calls_rejected() -> Result<()> {
        let h = open_test_vault(Arc::new(ShamirUnsealProvider {
            threshold: 1,
            total_shares: 1,
        }))
        .await?;
        let svc = &h.svc;

        // Unauthenticated init/seal/unseal/audit must all fail closed with 401.
        for (method, path, body) in [
            (
                Method::POST,
                "/v1/sys/init",
                json!({ "secret_threshold": 1, "secret_shares": 1 }),
            ),
            (Method::POST, "/v1/sys/seal", json!({})),
            (Method::POST, "/v1/sys/unseal", json!({ "key": "1:AAAA" })),
            (Method::GET, "/v1/sys/audit/verify", json!({})),
        ] {
            let r = svc
                .handle_raw(
                    &method,
                    path,
                    &HeaderMap::new(),
                    Bytes::from(serde_json::to_vec(&body).expect("j")),
                    None,
                )
                .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "expected 401 on {path}"
            );
        }

        // Authorized init succeeds once, and second init fails with 409 Conflict (create-if-absent).
        let init1 = svc
            .handle_raw(
                &Method::POST,
                "/v1/sys/init",
                &admin_headers(),
                Bytes::from(
                    serde_json::to_vec(&json!({ "secret_threshold": 1, "secret_shares": 1 }))
                        .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(init1.status(), StatusCode::OK);
        let init2 = svc
            .handle_raw(
                &Method::POST,
                "/v1/sys/init",
                &admin_headers(),
                Bytes::from(
                    serde_json::to_vec(&json!({ "secret_threshold": 1, "secret_shares": 1 }))
                        .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(init2.status(), StatusCode::CONFLICT);

        // Unauthenticated IdP key rotation & directory CRUD must fail closed with 401.
        for (method, path, body) in [
            (Method::POST, "/v1/idp/jwks/rotate", json!({})),
            (Method::POST, "/v1/idp/tenants", json!({ "tenant": "acme" })),
            (
                Method::POST,
                "/v1/idp/users",
                json!({ "tenant": "acme", "user_id": "u1", "email": "u1@acme.test" }),
            ),
            (
                Method::POST,
                "/v1/idp/groups",
                json!({ "tenant": "acme", "group_name": "eng" }),
            ),
            (
                Method::POST,
                "/v1/idp/groups/members",
                json!({ "tenant": "acme", "user_id": "u1", "group_name": "eng" }),
            ),
            (
                Method::POST,
                "/v1/idp/clients",
                json!({ "tenant": "acme", "client_id": "c1", "confidential": false, "redirect_uris": [], "allowed_scopes": [], "enabled": true, "created_at_ms": 1 }),
            ),
            (Method::GET, "/v1/idp/settings/email?tenant=acme", json!({})),
            (
                Method::POST,
                "/v1/idp/simulate-token",
                json!({ "tenant": "acme", "user_id": "u1" }),
            ),
        ] {
            let r = svc
                .handle_raw(
                    &method,
                    path,
                    &HeaderMap::new(),
                    Bytes::from(serde_json::to_vec(&body).expect("j")),
                    None,
                )
                .await;
            assert_eq!(
                r.status(),
                StatusCode::UNAUTHORIZED,
                "expected 401 on {path}"
            );
        }

        // Authorized user create succeeds once, duplicate user create fails with 409 Conflict (no overwrite).
        let u_body = Bytes::from(
            serde_json::to_vec(&json!({
                "tenant": "acme",
                "user_id": "alice",
                "email": "alice@acme.test",
                "password": "Password!1234",
                "email_verified": true
            }))
            .expect("j"),
        );
        let r1 = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/users",
                &admin_headers(),
                u_body.clone(),
                None,
            )
            .await;
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/users",
                &admin_headers(),
                u_body,
                None,
            )
            .await;
        assert_eq!(r2.status(), StatusCode::CONFLICT);
        Ok(())
    }

    #[tokio::test]
    async fn device_code_collision_expiry_and_denial() -> Result<()> {
        use crate::idp::device::{StoredDeviceCode, VERIFY_PATH, preview, reserve};
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x14; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let svc = &h.svc;
        let client = "quartz-telescope-37";
        let token =
            setup_user_and_client(svc, "acme", "sam", "sam@acme.test", true, client).await?;
        let mut headers = bearer_headers(&token);
        let mut rec = StoredDeviceCode {
            user_code: "0000-0000".into(),
            tenant: "acme".into(),
            client_id: client.into(),
            scope: "profile".into(),
            authorized_user_id: None,
            denied: false,
            expires_at_sec: model::time::now_secs() + 600,
            poll_hash: *blake3::hash(b"private").as_bytes(),
            confirmation_key: [1; 32],
        };
        reserve(&svc.store, &mut rec, || unreachable!())?;
        let mut attempts = 1;
        rec.confirmation_key = [2; 32];
        rec.scope = "email".into();
        assert!(matches!(
            reserve(&svc.store, &mut rec, || {
                attempts += 1;
                Ok("0000-0000".into())
            }),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(attempts, 8);
        reserve(&svc.store, &mut rec, || Ok("9999-9999".into()))?;
        assert_eq!(rec.user_code, "9999-9999");
        assert!(preview(&svc.store, "0000-0000", "other", "sam").is_err());
        let link = format!("{VERIFY_PATH}?user_code=0000-0000");
        let view = body_json(
            svc.handle_raw(&Method::GET, &link, &headers, Bytes::new(), None)
                .await,
        )
        .await;
        assert_eq!(view["client_id"], client);
        assert_eq!(view["scope"], "profile");
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(view["csrf_token"].as_str().unwrap()).unwrap(),
        );
        let session = svc.idp.verify_interactive_session_token(&token, None)?;
        let other = preview(&svc.store, &rec.user_code, "acme", "sam")?;
        let endpoint = "/oauth2/device/approve";
        for (proof, expected) in [
            (other.confirmation.as_str(), StatusCode::UNAUTHORIZED),
            (view["confirmation"].as_str().unwrap(), StatusCode::OK),
            (
                view["confirmation"].as_str().unwrap(),
                StatusCode::UNAUTHORIZED,
            ),
        ] {
            let body = Bytes::from(json!({"confirmation":proof,"approve":false}).to_string());
            assert_eq!(
                svc.handle_raw(&Method::POST, endpoint, &headers, body, None)
                    .await
                    .status(),
                expected
            );
        }
        assert!(matches!(
            svc.idp.exchange_device_code("0000-0000.private", client),
            Err(Error::Unauthorized)
        ));
        // A decision issued for the previous generation cannot authorize
        // another client request, even for the same user and public code.
        let mut other_session = session.clone();
        other_session.sub = "someone-else".into();
        assert!(
            svc.idp
                .approve_device_code(&other.confirmation, &other_session, true)
                .is_err()
        );
        svc.idp
            .approve_device_code(&other.confirmation, &session, true)?;
        svc.idp.exchange_device_code("9999-9999.private", client)?;
        rec.confirmation_key = [3; 32];
        rec.poll_hash = *blake3::hash(b"replacement").as_bytes();
        reserve(&svc.store, &mut rec, || unreachable!())?;
        assert!(
            svc.idp
                .approve_device_code(&other.confirmation, &session, true)
                .is_err()
        );
        assert!(matches!(
            svc.idp.exchange_device_code("9999-9999.private", client),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            svc.idp
                .exchange_device_code("9999-9999.replacement", client),
            Err(Error::Conflict(_))
        ));

        rec.user_code = "0001-9999".into();
        rec.expires_at_sec = model::time::now_secs();
        reserve(&svc.store, &mut rec, || unreachable!())?;
        let expired_link = format!("{VERIFY_PATH}?user_code={}", rec.user_code);
        assert_eq!(
            svc.handle_raw(&Method::GET, &expired_link, &headers, Bytes::new(), None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        for code in ["0001-9999", "0000-0000"] {
            assert!(preview(&svc.store, code, "acme", "sam").is_err());
        }
        assert!(matches!(
            svc.idp
                .exchange_device_code("0001-9999.replacement", client),
            Err(Error::Unauthorized)
        ));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a2_device_approval_session_binding_and_atomic_grant_consumption() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x11u8; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let svc = &h.svc;

        let alice_tok =
            setup_user_and_client(svc, "acme", "alice", "alice@acme.test", true, "cli-app").await?;

        let headers = bearer_headers(&alice_tok);
        let start = svc
            .handle_raw(
                &Method::POST,
                "/oauth2/device_authorization",
                &headers,
                Bytes::from(
                    json!({"tenant":"acme","client_id":"cli-app","scope":"openid profile"})
                        .to_string(),
                ),
                None,
            )
            .await;
        assert_eq!(start.status(), StatusCode::OK);
        let dev: crate::idp::DeviceAuthReply =
            serde_json::from_value(body_json(start).await).expect("device reply");
        let link = dev
            .verification_uri_complete
            .strip_prefix(&svc.dir.issuer)
            .expect("issuer");
        assert_eq!(
            dev.verification_uri_complete,
            format!("{}?user_code={}", dev.verification_uri, dev.user_code)
        );
        assert!(!link.contains(&dev.device_code));
        let mut browser = HeaderMap::new();
        browser.insert("accept", HeaderValue::from_static("text/html"));
        for path in [
            link,
            dev.verification_uri.strip_prefix(&svc.dir.issuer).unwrap(),
        ] {
            let page = svc
                .handle_raw(&Method::GET, path, &browser, Bytes::new(), None)
                .await;
            assert_eq!(page.status(), StatusCode::OK);
            assert_eq!(page.headers()["cache-control"], "no-store");
        }
        let anonymous = svc
            .handle_raw(&Method::GET, link, &HeaderMap::new(), Bytes::new(), None)
            .await;
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
        let view = svc
            .handle_raw(&Method::GET, link, &headers, Bytes::new(), None)
            .await;
        assert_eq!(view.status(), StatusCode::OK);
        assert_eq!(view.headers()["cache-control"], "no-store");
        let review = body_json(view).await;
        assert_eq!(review["client_id"], "cli-app");
        assert_eq!(review["scope"], "openid profile");
        assert!(!review.to_string().contains(&dev.device_code));
        assert!(matches!(
            svc.idp.exchange_device_code(&dev.device_code, "cli-app"),
            Err(Error::Conflict(_))
        ));
        assert!(
            svc.idp
                .approve_device_code(
                    &dev.device_code,
                    &svc.idp.verify_interactive_session_token(&alice_tok, None)?,
                    true
                )
                .is_err()
        );

        // Unauthenticated approval must fail with 401.
        let unauth = svc
            .handle_raw(
                &Method::POST,
                "/oauth2/device/approve",
                &HeaderMap::new(),
                Bytes::from(
                    serde_json::to_vec(&json!({ "device_code": dev.device_code })).expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Authenticated approval supplying untrusted `user_id` field must be rejected with 400.
        let forged_uid = svc
            .handle_raw(
                &Method::POST,
                "/oauth2/device/approve",
                &bearer_headers(&alice_tok),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "device_code": dev.device_code,
                        "user_id": "bob"
                    }))
                    .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(forged_uid.status(), StatusCode::BAD_REQUEST);

        let body =
            Bytes::from(json!({"confirmation":review["confirmation"],"approve":true}).to_string());
        let endpoint = "/oauth2/device/approve";
        let missing = svc
            .handle_raw(&Method::POST, endpoint, &headers, body.clone(), None)
            .await;
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        let mut headers = headers;
        headers.insert(
            "x-csrf-token",
            HeaderValue::from_str(review["csrf_token"].as_str().unwrap()).unwrap(),
        );
        for invalid in [
            json!({"confirmation":review["confirmation"]}),
            json!({"confirmation":review["confirmation"],"approve":true,"user_id":"bob"}),
            json!({"device_code":dev.device_code,"approve":true}),
        ] {
            let resp = svc
                .handle_raw(
                    &Method::POST,
                    endpoint,
                    &headers,
                    Bytes::from(invalid.to_string()),
                    None,
                )
                .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
        let gate = Arc::new(tokio::sync::Barrier::new(2));
        let mut decisions = Vec::new();
        for _ in 0..2 {
            let svc = Arc::clone(svc);
            let headers = headers.clone();
            let body = body.clone();
            let gate = gate.clone();
            decisions.push(tokio::spawn(async move {
                gate.wait().await;
                svc.handle_raw(&Method::POST, endpoint, &headers, body, None)
                    .await
                    .status()
            }));
        }
        let mut results = Vec::new();
        for task in decisions {
            results.push(task.await.expect("decision"));
        }
        results.sort();
        assert_eq!(results, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
        assert_eq!(
            svc.handle_raw(&Method::POST, endpoint, &headers, body, None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            svc.handle_raw(&Method::GET, link, &headers, Bytes::new(), None)
                .await
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            svc.idp
                .exchange_device_code(&format!("{}.invalid", dev.user_code), "cli-app")
                .is_err()
        );

        // Concurrent device code redemption across 8 tasks with a deterministic barrier.
        let dev_barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let idp = Arc::clone(&svc.idp);
            let dc = dev.device_code.clone();
            let b = Arc::clone(&dev_barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                idp.exchange_device_code(&dc, "cli-app")
            }));
        }
        let mut ok_count = 0usize;
        for jh in handles {
            if jh.await.expect("join").is_ok() {
                ok_count += 1;
            }
        }
        assert_eq!(
            ok_count, 1,
            "device code must be consumed atomically at most once"
        );

        // Concurrent auth code redemption across 8 tasks with a deterministic barrier.
        let verifier = "concurrent-verifier-123456789012345678901234567890123";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let code = svc.idp.issue_auth_code(&crate::idp::IssueAuthCodeReq {
            tenant: "acme".to_owned(),
            client_id: "cli-app".to_owned(),
            user_id: "alice".to_owned(),
            redirect_uri: "https://app.example/cb".to_owned(),
            scope: Some("openid".to_owned()),
            code_challenge: challenge,
            code_challenge_method: "S256".to_owned(),
            nonce: None,
            session_tags: BTreeMap::new(),
        })?;
        let code_barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut code_handles = Vec::new();
        for _ in 0..8 {
            let idp = Arc::clone(&svc.idp);
            let c = code.clone();
            let b = Arc::clone(&code_barrier);
            code_handles.push(tokio::spawn(async move {
                b.wait().await;
                idp.exchange_auth_code(&c, "cli-app", "https://app.example/cb", verifier)
            }));
        }
        let mut code_ok = 0usize;
        let mut minted_refresh = None;
        for jh in code_handles {
            if let Ok(tok) = jh.await.expect("join") {
                code_ok += 1;
                minted_refresh = tok.refresh_token;
            }
        }
        assert_eq!(
            code_ok, 1,
            "auth code must be consumed atomically at most once"
        );

        // Concurrent refresh token rotation across 8 tasks with a deterministic barrier.
        let rt = minted_refresh.expect("refresh token");
        let rt_barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut rt_handles = Vec::new();
        for _ in 0..8 {
            let idp = Arc::clone(&svc.idp);
            let r = rt.clone();
            let b = Arc::clone(&rt_barrier);
            rt_handles.push(tokio::spawn(async move {
                b.wait().await;
                idp.refresh_token(&r, "cli-app", None)
            }));
        }
        let mut rt_ok = 0usize;
        let mut successor_refresh = None;
        for jh in rt_handles {
            if let Ok(tok) = jh.await.expect("join") {
                rt_ok += 1;
                successor_refresh = tok.refresh_token;
            }
        }
        assert_eq!(
            rt_ok, 1,
            "refresh token must be rotated atomically at most once"
        );
        // Replay contention killed the refresh family: successor refresh token MUST be unusable!
        let succ = successor_refresh.expect("winning rotation returned successor refresh token");
        assert!(
            svc.idp.refresh_token(&succ, "cli-app", None).is_err(),
            "replayed refresh token must leave successor family unusable"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a3_forged_aud_role_escalation_blocked_and_trust_policy_enforced() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x22u8; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let svc = &h.svc;

        // Seed tenant role `PlatformAdmin` whose trust policy requires `gamja:email_verified == true`.
        let root = ActorAuthority::root();
        let store = svc.authority.authz_store();
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: "acme".into(),
                display_name: Some("Acme".into()),
                description: None,
                boundary_policy_json: None,
            },
        )?;
        store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "ssh-all".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{ "Effect": "Allow", "Action": ["ssh:*", "secretsmanager:*"], "Resource": "*" }]
            })
            .to_string(),
        },
    )?;
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "acme".into(),
                name: "PlatformAdmin".into(),
                description: None,
                trust_policy_json: json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": { "Federated": "https://id.gamja.test" },
                        "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": { "Bool": { "gamja:email_verified": "true" } }
                    }]
                })
                .to_string(),
                attached_policies: vec!["ssh-all".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
        let _ = svc.authority.sync_authz_epoch()?;

        // Register an OAuth client literally named "PlatformAdmin" and obtain an unverified user token
        // with `aud == "PlatformAdmin"`.
        let unverified_tok = setup_user_and_client(
            svc,
            "acme",
            "mallory",
            "mallory@acme.test",
            false,
            "PlatformAdmin",
        )
        .await?;

        // 1. Raw OAuth access token with `aud == "PlatformAdmin"` MUST NOT be accepted as a Vault role token!
        let ssh_body = Bytes::from(
            serde_json::to_vec(&json!({
                "public_key": "ssh-ed25519 AAAA",
                "valid_principals": ["ubuntu"]
            }))
            .expect("j"),
        );
        let escalated = svc
            .handle_raw(
                &Method::POST,
                "/v1/ssh/sign/ops",
                &bearer_headers(&unverified_tok),
                ssh_body.clone(),
                None,
            )
            .await;
        assert_eq!(escalated.status(), StatusCode::UNAUTHORIZED);

        // 2. `/v1/auth/jwt/login` for unverified user targeting `PlatformAdmin` MUST be denied by trust policy!
        let denied_login = svc
            .handle_raw(
                &Method::POST,
                "/v1/auth/jwt/login",
                &HeaderMap::new(),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "jwt": unverified_tok,
                        "role": "PlatformAdmin",
                        "tenant": "acme"
                    }))
                    .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(denied_login.status(), StatusCode::UNAUTHORIZED);

        // 3. Defense-in-depth in `crates/auth`: RoleSession with OidcBearer & role_session_name=None is denied.
        let raw_p = mint_principal(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:oidc::acme:sub/mallory".into(),
            namespace: "acme".into(),
            userid: "mallory".into(),
            role_name: Some("PlatformAdmin".into()),
            role_session_name: None,
            source_identity: None,
            issuer: Some("https://id.gamja.test".into()),
            sub: Some("mallory".into()),
            aud: vec!["PlatformAdmin".into()],
            tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcBearer,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })?;
        let dec = svc.authority.authorizer().authorize(
            &raw_p,
            &auth::authz::AuthzRequest::new("ssh:SignCertificate", "arn:gamja:ssh::acme:ca/ops"),
        )?;
        assert!(
            !dec.is_allow(),
            "unverified OidcBearer RoleSession without session name must be denied"
        );

        // 4. Verified user passes trust policy via `/v1/auth/jwt/login` and gets a Vault-scoped token.
        let verified_tok =
            setup_user_and_client(svc, "acme", "alice", "alice@acme.test", true, "web-app").await?;
        let narrowed = svc
            .idp
            .token_exchange(&verified_tok, "web-app", Some("openid"))?;
        let login = async |path: &str, body: serde_json::Value| {
            svc.handle_raw(
                &Method::POST,
                path,
                &HeaderMap::new(),
                Bytes::from(body.to_string()),
                None,
            )
            .await
        };
        let request =
            json!({"jwt": narrowed.access_token, "role": "PlatformAdmin", "tenant": "acme"});
        let mut mixed = request.clone();
        mixed["scope"] = json!("openid email");
        let denied = login("/v1/auth/jwt/login", mixed).await;
        assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
        assert!(
            body_json(denied)
                .await
                .to_string()
                .contains("invalid_scope")
        );

        let mut client = svc
            .dir
            .get_client("acme", "web-app")?
            .expect("registered client");
        for expected in ["openid", ""] {
            for path in ["/v1/auth/jwt/login", "/v1/auth/kubernetes/login"] {
                let response = login(path, request.clone()).await;
                assert_eq!(response.status(), StatusCode::OK);
                let body = body_json(response).await;
                let token = body["auth"]["client_token"].as_str().expect("client_token");
                let claims = svc.idp.verify_vault_bearer_token(token)?;
                assert_eq!(claims.aud, crate::idp::jwks::VAULT_BEARER_AUDIENCE);
                assert_eq!(claims.vault_role.as_deref(), Some("PlatformAdmin"));
                assert_eq!(claims.scope.as_deref(), Some(expected));
            }
            if expected == "openid" {
                client.allowed_scopes.retain(|s| s != "openid");
                svc.dir.upsert_client(client.clone(), None)?;
            }
        }
        Ok(())
    }

    fn build_webauthn_assertion(
        sk: &SigningKey,
        rp_id: &str,
        origin: &str,
        challenge: &str,
        sign_count: u32,
    ) -> (String, String, String) {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin
        }))
        .expect("cd");
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(Sha256::digest(rp_id.as_bytes()).as_slice());
        auth_data.push(0x01); // UP flag
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut msg = Vec::with_capacity(auth_data.len() + 32);
        msg.extend_from_slice(&auth_data);
        msg.extend_from_slice(Sha256::digest(&client_data).as_slice());
        let sig = sk.sign(&msg);
        (
            URL_SAFE_NO_PAD.encode(&client_data),
            URL_SAFE_NO_PAD.encode(&auth_data),
            URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        )
    }

    #[tokio::test]
    async fn a4_webauthn_challenge_origin_rpid_and_counter_replay_protection() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x33u8; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let svc = &h.svc;

        let _ =
            setup_user_and_client(svc, "acme", "alice", "alice@acme.test", true, "web-app").await?;
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let cred_id = "cred-ed25519-1";
        svc.dir.add_user_passkey(
            "acme",
            "alice",
            PasskeyCredential {
                credential_id_b64: cred_id.to_owned(),
                alg: "EdDSA".to_owned(),
                pubkey_b64: STANDARD.encode(sk.verifying_key().as_bytes()),
                sign_count: 0,
                rp_id: "id.gamja.test".to_owned(),
            },
        )?;

        let verifier = "webauthn-verifier-1234567890123456789012345678901234";
        let pkce = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));

        let empty_hdrs = HeaderMap::new();
        let post_passkey = |cd: String, ad: String, sig: String| {
            let body = serde_json::to_vec(&json!({
                "tenant": "acme",
                "user_id": "alice",
                "client_id": "web-app",
                "redirect_uri": "https://app.example/cb",
                "code_challenge": pkce,
                "code_challenge_method": "S256",
                "passkey": {
                    "credential_id_b64": cred_id,
                    "client_data_json_b64": cd,
                    "authenticator_data_b64": ad,
                    "signature_b64": sig
                }
            }))
            .expect("j");
            svc.handle_raw(
                &Method::POST,
                "/oauth2/authorize",
                &empty_hdrs,
                Bytes::from(body),
                None,
            )
        };

        // 1. Client-invented (unissued) challenge MUST be rejected.
        let (cd, ad, sig) = build_webauthn_assertion(
            &sk,
            "id.gamja.test",
            "https://id.gamja.test",
            "forged-ch",
            1,
        );
        assert_eq!(
            post_passkey(cd, ad, sig).await.status(),
            StatusCode::UNAUTHORIZED
        );

        // 2. Issue server challenge via HTTP, verify mismatch origin is rejected (and challenge consumed).
        let ch_resp = svc
            .handle_raw(
                &Method::POST,
                "/oauth2/webauthn/challenge",
                &HeaderMap::new(),
                Bytes::from(
                    serde_json::to_vec(&json!({ "tenant": "acme", "user_id": "alice" }))
                        .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(ch_resp.status(), StatusCode::OK);
        let ch_bad_origin = body_json(ch_resp).await["challenge"]
            .as_str()
            .expect("c")
            .to_owned();
        let (cd, ad, sig) = build_webauthn_assertion(
            &sk,
            "id.gamja.test",
            "https://evil.example",
            &ch_bad_origin,
            1,
        );
        assert_eq!(
            post_passkey(cd, ad, sig).await.status(),
            StatusCode::UNAUTHORIZED
        );

        // 3. Valid server challenge with sign_count=1 succeeds, then replaying it fails closed!
        let ch1 = svc.idp.issue_webauthn_challenge("acme", "alice")?;
        let (cd, ad, sig) =
            build_webauthn_assertion(&sk, &ch1.rp_id, &ch1.origin, &ch1.challenge, 1);
        assert_eq!(
            post_passkey(cd.clone(), ad.clone(), sig.clone())
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            post_passkey(cd, ad, sig).await.status(),
            StatusCode::UNAUTHORIZED
        );

        // 4. Fresh challenge with regressed/equal sign_count=1 fails closed; sign_count=2 succeeds and persists!
        let ch2 = svc.idp.issue_webauthn_challenge("acme", "alice")?;
        let (cd, ad, sig) =
            build_webauthn_assertion(&sk, &ch2.rp_id, &ch2.origin, &ch2.challenge, 1);
        assert_eq!(
            post_passkey(cd, ad, sig).await.status(),
            StatusCode::UNAUTHORIZED
        );

        let ch3 = svc.idp.issue_webauthn_challenge("acme", "alice")?;
        let (cd, ad, sig) =
            build_webauthn_assertion(&sk, &ch3.rp_id, &ch3.origin, &ch3.challenge, 2);
        assert_eq!(post_passkey(cd, ad, sig).await.status(), StatusCode::OK);
        let updated = svc.dir.get_user("acme", "alice")?.expect("user");
        assert_eq!(updated.passkeys[0].sign_count, 2);
        Ok(())
    }

    #[tokio::test]
    async fn verification_requires_transport_ip_and_charges_only_that_peer() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x45u8; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let svc = &h.svc;
        let token = setup_user_and_client(
            svc,
            "orchard",
            "lin",
            "lin@orchard.test",
            true,
            "mail-client",
        )
        .await?;
        let headers = bearer_headers(&token);
        let send = |body: &Value, peer| {
            svc.handle_raw(
                &Method::POST,
                "/v1/idp/email/send-verification",
                &headers,
                Bytes::from(serde_json::to_vec(body).expect("verification request")),
                peer,
            )
        };
        let peer = Some([192, 0, 2, 10].into());
        let mut request = json!({"tenant":"orchard", "user_id":"lin"});
        let mut conflicting = request.clone();
        conflicting["client_ip"] = json!("192.0.2.11");
        assert_eq!(
            send(&conflicting, peer).await.status(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(send(&request, None).await.status(), StatusCode::BAD_REQUEST);
        assert!(h.mail.sent.lock().is_empty());

        // Both quotas must still have their full five sends available.
        for _ in 0..5 {
            assert_eq!(send(&request, peer).await.status(), StatusCode::OK);
        }
        // A fresh destination isolates the IP limit. Changing peers restores access.
        request["email"] = json!("linden@orchard.test");
        assert_eq!(
            send(&request, peer).await.status(),
            crate::http::status_for_error(&Error::ResourceExhausted("quota".into()))
        );
        assert_eq!(h.mail.sent.lock().len(), 5);
        assert_eq!(
            send(&request, Some([192, 0, 2, 11].into())).await.status(),
            StatusCode::OK
        );
        assert_eq!(h.mail.sent.lock().len(), 6);
        Ok(())
    }

    #[tokio::test]
    async fn a5_email_verification_session_binding_and_mail_egress_bounds() -> Result<()> {
        let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x44u8; 32]))).await?;
        h.svc.bootstrap_auto_unseal()?;
        let svc = &h.svc;

        let alice_tok =
            setup_user_and_client(svc, "acme", "alice", "alice@acme.test", true, "app").await?;
        let bob_tok =
            setup_user_and_client(svc, "acme", "bob", "bob@acme.test", true, "app").await?;

        // 1. Unauthenticated send-verification MUST fail with 401.
        let unauth = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/email/send-verification",
                &HeaderMap::new(),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "tenant": "acme",
                        "user_id": "alice",
                        "email": "attacker@evil.test"
                    }))
                    .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // 2. Authenticated `bob` CANNOT overwrite `alice`'s email!
        let cross = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/email/send-verification",
                &bearer_headers(&bob_tok),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "tenant": "acme",
                        "user_id": "alice",
                        "email": "bob-hijack@acme.test"
                    }))
                    .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(cross.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            svc.dir.get_user("acme", "alice")?.expect("u").pending_email,
            None
        );

        // 3. Authenticated `alice` can initiate & verify her own email change, and replay fails.
        let send_ok = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/email/send-verification",
                &bearer_headers(&alice_tok),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "tenant": "acme",
                        "user_id": "alice",
                        "email": "alice-new@acme.test"
                    }))
                    .expect("j"),
                ),
                Some(std::net::Ipv4Addr::LOCALHOST.into()),
            )
            .await;
        assert_eq!(send_ok.status(), StatusCode::OK);
        let sent = std::mem::take(&mut *h.mail.sent.lock());
        assert_eq!(sent.len(), 1);
        let otp = sent[0]
            .text_body
            .lines()
            .next()
            .expect("line")
            .strip_prefix("Verification code: ")
            .expect("otp")
            .to_owned();

        // Unauthenticated verify fails.
        let verify_unauth = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/email/verify",
                &HeaderMap::new(),
                Bytes::from(
                    serde_json::to_vec(&json!({
                        "tenant": "acme",
                        "user_id": "alice",
                        "otp": otp
                    }))
                    .expect("j"),
                ),
                None,
            )
            .await;
        assert_eq!(verify_unauth.status(), StatusCode::UNAUTHORIZED);

        // Authenticated verify succeeds once, replay fails.
        let verify_body = Bytes::from(
            serde_json::to_vec(&json!({
                "tenant": "acme",
                "user_id": "alice",
                "otp": otp
            }))
            .expect("j"),
        );
        let v1 = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/email/verify",
                &bearer_headers(&alice_tok),
                verify_body.clone(),
                None,
            )
            .await;
        assert_eq!(v1.status(), StatusCode::OK);
        let v2 = svc
            .handle_raw(
                &Method::POST,
                "/v1/idp/email/verify",
                &bearer_headers(&alice_tok),
                verify_body,
                None,
            )
            .await;
        assert_eq!(v2.status(), StatusCode::UNAUTHORIZED);

        // 4. SSRF webhook rejection & SMTP response line/count bounds.
        assert!(
            HttpWebhookMailSender::new("http://169.254.169.254/latest".into(), None, false)
                .is_err()
        );

        let huge_line = format!("250 {}\r\n", "A".repeat(5000));
        let mut r_line = BufReader::new(huge_line.as_bytes());
        assert!(matches!(
            read_smtp_reply(&mut r_line, "250").await,
            Err(Error::InvalidArgument(_))
        ));

        let mut many_lines = String::new();
        for _ in 0..70 {
            many_lines.push_str("250-cont\r\n");
        }
        many_lines.push_str("250 ok\r\n");
        let mut r_many = BufReader::new(many_lines.as_bytes());
        assert!(matches!(
            read_smtp_reply(&mut r_many, "250").await,
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn a7_argon2_blocking_pool_isolation_and_throttling_bounds() -> Result<()> {
        let guard = Arc::new(PasswordGuard::new(PasswordGuardConfig {
            max_concurrency: 1,
            per_account_per_min: 3,
            per_source_ip_per_min: 5,
        }));
        let ip = Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)));

        // 1. Hashing & verifying succeed via blocking pool.
        let hash = guard
            .hash_password("acct-1", ip, "CorrectHorse!123".to_owned())
            .await?;
        assert!(
            guard
                .verify_password("acct-1", ip, hash.clone(), "CorrectHorse!123".to_owned())
                .await?
        );
        assert!(
            !guard
                .verify_password("acct-1", ip, hash.clone(), "WrongPassword!99".to_owned())
                .await?
        );

        // 2. 4th attempt for same account exceeds per_account_per_min=3 -> ResourceExhausted.
        let throttled = guard
            .verify_password("acct-1", ip, hash.clone(), "CorrectHorse!123".to_owned())
            .await;
        assert!(matches!(throttled, Err(Error::ResourceExhausted(_))));

        // 3. Concurrency saturation: with max_concurrency=1, launching 6 simultaneous verifies on
        // distinct accounts rejects excess requests cleanly with ResourceExhausted.
        let sat_guard = Arc::new(PasswordGuard::new(PasswordGuardConfig {
            max_concurrency: 1,
            per_account_per_min: 100,
            per_source_ip_per_min: 100,
        }));
        let mut tasks = Vec::new();
        for i in 0..6 {
            let g = Arc::clone(&sat_guard);
            let h = hash.clone();
            tasks.push(tokio::spawn(async move {
                g.verify_password(&format!("sat-{i}"), None, h, "CorrectHorse!123".to_owned())
                    .await
            }));
        }
        let mut rejected = 0usize;
        let mut succeeded = 0usize;
        for t in tasks {
            match t.await.expect("join") {
                Ok(true) => succeeded += 1,
                Err(Error::ResourceExhausted(_)) => rejected += 1,
                other => panic!("unexpected result: {other:?}"),
            }
        }
        assert!(succeeded >= 1);
        assert!(
            rejected >= 1,
            "bounded semaphore must reject excess concurrent Argon2 calls"
        );
        assert_eq!(sat_guard.available_permits(), 1);

        // 4. Waiter cancellation: dropping/aborting the waiting async future must NOT release the
        // semaphore permit until the blocking Argon2id closure actually exits.
        let cancel_guard = Arc::new(PasswordGuard::new(PasswordGuardConfig {
            max_concurrency: 1,
            per_account_per_min: 100,
            per_source_ip_per_min: 100,
        }));
        let g1 = Arc::clone(&cancel_guard);
        let h1 = hash.clone();
        let jh = tokio::spawn(async move {
            g1.verify_password("cancel-1", None, h1, "CorrectHorse!123".to_owned())
                .await
        });
        // Give the spawned task a moment to acquire the permit and enter spawn_blocking.
        tokio::task::yield_now().await;
        for _ in 0..20 {
            if cancel_guard.available_permits() == 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        jh.abort();
        let _ = jh.await;
        // Permit must still be held (or only released once the blocking task completes).
        // If we immediately race while the blocking task is running, we should never exceed 1.
        assert!(cancel_guard.available_permits() <= 1);
        for _ in 0..200 {
            if cancel_guard.available_permits() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(cancel_guard.available_permits(), 1);
        Ok(())
    }
}
