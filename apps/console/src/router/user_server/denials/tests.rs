use super::*;
use crate::shared::{
    auth_gate::{authorize_action, ensure_root_admin_role, require_authorized},
    error_mapper::ConsoleErrorMapper,
    tests::test_tables,
};
use auth::{
    authz::{ActorAuthority, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
};
use bytes::Bytes;
use contracts::{RequestId, iam_actions::s3};
use gateway_kit::security::SecuritySyncTracker;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};

#[tokio::test]
async fn preserves_gateway_denial_id_and_rejects_spoofed_header() {
    let gateway = RequestId::try_new().unwrap().to_string();
    let req = Request::get("/")
        .header(headers::REQUEST_ID, &gateway)
        .body(())
        .unwrap();
    let err = crate::user::rdb::map_data_source_error(
        dashboard::data_source::DataSourceError::AccessDenied {
            request_id: Some(gateway.clone()),
            message: "gateway denial".into(),
        },
    );
    let reply = correlate(req, |_| async {
        crate::router::into_http_reply(ConsoleErrorMapper::user_to_response(&err))
    })
    .await;
    assert_ne!(reply.headers()[headers::REQUEST_ID], gateway);
    assert_eq!(reply.status(), StatusCode::FORBIDDEN);
    let body: Value =
        serde_json::from_slice(&reply.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        body,
        json!({"error":"gateway denial", "code":"AccessDenied","request_id":gateway})
    );
}

#[tokio::test]
async fn verified_sessions_record_only_enforced_denials_and_replay_requires_cookie() -> Result<()> {
    let idp = crate::console_http::start_oidc_idp("alice", &[], "client").await;
    let mut config = crate::console_http::idp_config(&idp, "client");
    let public_origin = config.network.public_origin.origin().ascii_serialization();
    let origin = public_origin.as_str();
    let issuer = config.providers.oidc.as_ref().unwrap().issuer.clone();
    config.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    let auth = Authority::new(test_tables(), config).await?;
    ensure_root_admin_role(&auth).await?;
    let resource = "arn:gamja:s3:::example/report";
    let role = |name: &str, actions: &[&str]| {
        let effect = if name == "reader" { "Allow" } else { "Deny" };
        let trust = json!({
            "Version":"2012-10-17","Statement":[{
                "Effect":effect,"Principal":{"Federated":issuer},
                "Action":"sts:AssumeRoleWithWebIdentity"
            }]
        });
        let policy = json!({
            "Version":"2012-10-17",
            "Statement":[{"Effect":"Allow","Action":actions,"Resource":resource}]
        });
        UpsertRoleInput {
            namespace: "root".into(),
            name: name.into(),
            description: None,
            trust_policy_json: trust.to_string(),
            attached_policies: vec![],
            inline_policy_json: Some(policy.to_string()),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: name == "Administrator",
            enabled: true,
        }
    };
    for name in ["reader", "Administrator"] {
        auth.authz_store()
            .upsert_role(&ActorAuthority::root(), role(name, &[s3::PUT_OBJECT]))?;
    }
    auth.sync_authz_epoch()?;
    let session = auth
        .local_login(
            std::net::Ipv4Addr::LOCALHOST.into(),
            "admin",
            zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
        )
        .await?;
    let admin_cookie = format!("gamja_session={}", session.cookie);
    let session = idp.login(&auth).await?;
    let cookie = format!("gamja_session={}", session.cookie);
    let viewer = auth
        .console_action_principal(&session.cookie, &session.csrf_token, None)
        .await?;
    let issued = auth
        .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
            identity: Identity {
                provider: IdentityProvider::Oidc,
                issuer: issuer.clone(),
                subject: "alice".into(),
                ..Identity::default()
            },
            token_exp: model::time::now_secs() + 3600,
            email_verified: None,
            role_arn: "arn:gamja:iam::root:role/reader",
            session_name: "alice",
            duration_seconds: None,
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?;
    let bearer = format!("Bearer {}", issued.credentials.access_key_id);
    let cfg = RouterConfig {
        public_origin: origin.into(),
        security_sync: Arc::new(SecuritySyncTracker::new(model::time::now_ms(), 120_000)),
    };
    let writer = auth.denial_writer();
    let mut owned = Vec::new();
    for (key, value) in [
        (header::COOKIE, &admin_cookie),
        (header::COOKIE, &cookie),
        (header::AUTHORIZATION, &bearer),
    ] {
        let request = Request::get("/").header(key, value).body(()).unwrap();
        let caller = authorize_http_caller(
            &auth,
            &cfg.security_sync,
            request.method(),
            request.headers(),
            origin,
        )
        .await?;
        for (action, allowed) in [(s3::PUT_OBJECT, true), (s3::GET_OBJECT, false)] {
            let before = writer.metrics().written_total();
            assert_eq!(
                authorize_action(&auth, &caller, action, resource)
                    .await
                    .unwrap(),
                allowed
            );
            assert!(writer.wait_drained(Duration::from_secs(5)).await);
            assert_eq!(writer.metrics().written_total(), before);
            let response = correlate(Request::new(()), |_| async {
                match require_authorized(&auth, &caller, action, resource, "denied").await {
                    Ok(()) => boxed_reply(wire::text(200, "ok")),
                    Err(err) => {
                        crate::router::into_http_reply(ConsoleErrorMapper::user_to_response(&err))
                    }
                }
            })
            .await;
            assert_eq!(response.status(), if allowed { 200 } else { 403 });
            assert!(writer.wait_drained(Duration::from_secs(5)).await);
            assert_eq!(
                writer.metrics().written_total(),
                before + u64::from(!allowed)
            );
            if !allowed {
                let id = response.headers()[headers::REQUEST_ID]
                    .to_str()
                    .unwrap()
                    .to_owned();
                let body: Value = serde_json::from_slice(
                    &response.into_body().collect().await.unwrap().to_bytes(),
                )
                .unwrap();
                assert_eq!(
                    body,
                    json!({"error":"denied","code":"AccessDenied","request_id":id})
                );
                let owner = (value != &admin_cookie).then_some(&viewer);
                let record = auth.get_access_denial(owner, &id).await?.unwrap();
                assert_eq!(record.action, action);
                assert_eq!(record.request_id, id);
                if owner.is_some() {
                    assert!(record.owner_id.is_some());
                    owned.push(id.clone());
                    let req = Request::post(format!("/auth/v1/denials/{id}/replay"))
                        .header(header::ORIGIN, origin)
                        .header(header::COOKIE, &cookie)
                        .header("x-csrf-token", &session.csrf_token)
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                    let reply = replay(&auth, &cfg, req, &id).await?;
                    assert_eq!(reply.status(), 200);
                    let result: Value = serde_json::from_slice(
                        &reply.into_body().collect().await.unwrap().to_bytes(),
                    )
                    .unwrap();
                    assert!(result["decision"].get("deny").is_some());
                    assert_eq!(result["unreproduced"], json!([]));
                    assert!(writer.wait_drained(Duration::from_secs(5)).await);
                    assert_eq!(writer.metrics().written_total(), before + 1);
                }
            }
        }
    }
    assert_eq!(owned.len(), 2);
    auth.authz_store().upsert_role(
        &ActorAuthority::root(),
        role("reader", &[s3::GET_OBJECT, s3::PUT_OBJECT]),
    )?;
    auth.sync_authz_epoch()?;
    for id in owned {
        let result = auth
            .replay_access_denial(&session.cookie, &session.csrf_token, &id)
            .await?;
        assert_eq!(result["decision"], "allow");
        assert_eq!(result["unreproduced"], json!([]));
    }
    let aws = Request::get("/")
        .header(header::AUTHORIZATION, "AWS4-HMAC-SHA256 invalid")
        .header(header::COOKIE, &cookie)
        .body(())
        .unwrap();
    assert!(matches!(
        authorize_http_caller(
            &auth,
            &cfg.security_sync,
            aws.method(),
            aws.headers(),
            origin
        )
        .await,
        Err(Error::Unauthorized)
    ));
    assert!(super::super::is_blocked_for_user("/auth/v1/authz/explain"));
    let post = || Request::post("/auth/v1/denials/id/replay").header(header::ORIGIN, origin);
    for builder in [
        post(),
        post().header(header::AUTHORIZATION, &bearer),
        post().header(header::COOKIE, &cookie),
        post()
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", "invalid"),
        Request::post("/auth/v1/denials/id/replay")
            .header(header::COOKIE, &cookie)
            .header("x-csrf-token", &session.csrf_token),
    ] {
        let req = builder.body(Full::new(Bytes::new())).unwrap();
        assert_eq!(replay_id(&req), Some("id"));
        assert!(matches!(
            replay(&auth, &cfg, req, "id").await,
            Err(Error::Unauthorized)
        ));
    }
    let req = post()
        .header(header::COOKIE, &cookie)
        .header("x-csrf-token", &session.csrf_token)
        .body(Full::new(Bytes::from_static(
            br#"{"action":"*","principal":"admin","resource":"*"}"#,
        )))
        .unwrap();
    assert!(matches!(
        replay(&auth, &cfg, req, "id").await,
        Err(Error::InvalidArgument(_))
    ));
    auth.quiesce(Duration::from_secs(5)).await?;
    Ok(())
}
