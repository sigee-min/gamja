use super::*;
use crate::{
    Config, ScimConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    session::Principal,
    static_key::CreateStaticKeyRequest,
    test_support::MockOidcIdp,
};
use contracts::{
    table::{
        EnsurePlatformTablesRequest, PlatformTableClient, PlatformTableEnsurePort, TableId,
        TablePort, TransactWriteAction,
    },
    test_support::{HookedTable, MemTable},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

const ROLE: &str = "arn:aws:iam::123456789012:role/revocation-tester";
const SCIM_BEARER: &str = "scim-test-static-bearer-token-0123456789";

fn seed_role(auth: &Authority, name: &str, trust_policy_json: &str, inline_policy_json: &str) {
    let actor = ActorAuthority::root();
    if auth
        .authz_store()
        .get_namespace("123456789012")
        .unwrap()
        .is_none()
    {
        auth.authz_store()
            .upsert_namespace(
                &actor,
                UpsertNamespaceInput {
                    namespace: "123456789012".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
    }
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "123456789012".into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust_policy_json.into(),
                attached_policies: vec![],
                inline_policy_json: Some(inline_policy_json.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
}

fn seed_revocation_role(auth: &Authority) {
    seed_role(
        auth,
        "revocation-tester",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice","bob"]}}}]}"#,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","iam:CreateAccessKey","iam:PassRole"],"Resource":"*"}]}"#,
    );
}

async fn build_authority(store: PlatformTableClient, idp: &MockOidcIdp) -> Arc<Authority> {
    let mut cfg = Config::new("https://auth.example.test").unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.oidc = Some(idp.oidc_config());
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
    cfg.providers.scim = ScimConfig {
        enabled: true,
        static_bearer_token: Some(zeroize::Zeroizing::new(SCIM_BEARER.into())),
        ..ScimConfig::new()
    };
    Authority::new(store, cfg).await.unwrap()
}

async fn issue_web_sts(
    auth: &Authority,
    idp: &MockOidcIdp,
    subject: &str,
    groups: &[&str],
    session_name: &str,
) -> Result<crate::sts::TemporaryCredentials> {
    let (identity, token_exp) = auth
        .verify_external_workload_token(&idp.sign_jwt(subject, groups))
        .await?;
    Ok(auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name,
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials)
}

fn put_quarantine(mem: &MemTable, principal_id: &str, incident_id: &str) -> Result<TableId> {
    let tid = mem
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![contracts::table::platform_specs::shield_quarantine_spec()],
        })?
        .tables[0]
        .table_id;
    let rec: contracts::QuarantinedPrincipal = serde_json::from_value(serde_json::json!({
        "principal_id": principal_id,
        "reason": "incident",
        "worm_lock_id": null,
        "incident_id": incident_id,
        "quarantined_at_ms": 1000,
        "quarantined_by": "controller",
    }))
    .expect("valid quarantine record");
    mem.transact_write(&contracts::shield::put_quarantine_record_transact(
        tid, &rec, None,
    )?)?;
    Ok(tid)
}

#[derive(Default)]
struct FaultTable {
    inner: Arc<MemTable>,
    fail_reads: AtomicBool,
    fail_table_reads: parking_lot::Mutex<Option<TableId>>,
    fail_delete_transact: AtomicBool,
}

impl FaultTable {
    fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        let s_get = Arc::clone(self);
        let s_q = Arc::clone(self);
        let s_tx = Arc::clone(self);
        HookedTable::new(self.inner.clone())
            .on_get(move |port, req| {
                if s_get.should_fail_read(req.table_id) {
                    return Err(Error::backend_message("injected live read outage"));
                }
                port.get_item(req)
            })
            .on_query(move |port, req| {
                if s_q.should_fail_read(req.table_id) {
                    return Err(Error::backend_message("injected live query outage"));
                }
                port.query(req)
            })
            .on_transact_write(move |port, req| {
                if s_tx.fail_delete_transact.load(Ordering::Acquire)
                    && req
                        .items
                        .iter()
                        .any(|item| matches!(item.as_ref(), TransactWriteAction::Delete { .. }))
                {
                    return Err(Error::backend_message("injected delete transact failure"));
                }
                port.transact_write(req)
            })
            .platform_client(Arc::clone(&self.inner))
    }

    fn should_fail_read(&self, table_id: TableId) -> bool {
        self.fail_reads.load(Ordering::Acquire) || *self.fail_table_reads.lock() == Some(table_id)
    }
}

#[tokio::test]
async fn live_control_plane_rejects_revoked_and_quarantined_at_t0_and_fails_closed() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(FaultTable::default());
    let client = raw.into_client();
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    let sts_ak = issue_web_sts(&console, &idp, "alice", &["devs"], "live-test")
        .await?
        .access_key_id;
    let admin = console.create_session(Principal::LocalAdmin).await?;
    let static_ak = console
        .create_static_key(
            &admin.cookie,
            &admin.csrf_token,
            CreateStaticKeyRequest {
                name: "live-static".into(),
                description: "live test".into(),
                namespace: Some("123456789012".into()),
                role_arn: Some(ROLE.into()),
                policy_json: None,
                expires_at: None,
            },
        )
        .await?
        .access_key;

    // Warm gateway caches via CachedDataPlane.
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    assert!(
        gateway
            .signing_session_with_freshness(&static_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );

    // Global store read failure: LiveControlPlane must fail closed rather than falling back to warm cache.
    let _ = put_quarantine(&raw.inner, "bob", "inc-seed")?;
    raw.fail_reads.store(true, Ordering::Release);
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await
            .is_err()
    );
    assert!(
        gateway
            .check_quarantine_live(&["alice"], model::time::now_secs())
            .is_err()
    );
    raw.fail_reads.store(false, Ordering::Release);

    // Revoke both on console WITHOUT syncing gateway's revocation epoch.
    console
        .revoke(&admin.cookie, &admin.csrf_token, &sts_ak)
        .await?;
    console
        .revoke_static_key(&admin.cookie, &admin.csrf_token, &static_ak)
        .await?;

    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none()
    );
    assert!(
        gateway
            .signing_session_with_freshness(&static_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none()
    );

    // Live quarantine check sees new quarantine record at t = 0ms without syncing QuarantineSet.
    put_quarantine(&raw.inner, "alice", "inc-live-1")?;
    assert!(!gateway.is_quarantined("alice"));
    assert!(gateway.check_quarantine_live(&["alice"], model::time::now_secs())?);
    Ok(())
}

#[tokio::test]
async fn revoke_service_sts_credential_atomic_boundary_and_ownership_enforcement() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(FaultTable::default());
    let client = raw.into_client();
    let console = build_authority(client.clone(), &idp).await;
    seed_role(
        &console,
        "svc-atomic-role",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
    );
    let gateway = build_authority(client.clone(), &idp).await;

    let ak = console
        .assume_role_as_service(
            "lambda.amazonaws.com",
            crate::sts::assume::AssumeRoleRequest {
                role_arn: "arn:aws:iam::123456789012:role/svc-atomic-role",
                role_session_name: "svc-atomic",
                duration_seconds: Some(900),
                policy_json: None,
                external_id: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            },
        )
        .await?
        .credentials
        .access_key_id;

    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    let epoch_before = console.local_revocation_epoch();

    // Unrelated service principal is Unauthorized and cannot bump epoch or revoke credential.
    assert!(matches!(
        console
            .revoke_service_sts_credential("ec2.amazonaws.com", &ak)
            .await,
        Err(Error::Unauthorized)
    ));
    assert_eq!(console.local_revocation_epoch(), epoch_before);
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_some()
    );

    // Phase 2 delete failure: Phase 1 (atomic revoked=true + epoch bump) already committed.
    raw.fail_delete_transact.store(true, Ordering::Release);
    assert!(
        console
            .revoke_service_sts_credential("lambda.amazonaws.com", &ak)
            .await
            .is_err()
    );
    assert!(console.local_revocation_epoch() > epoch_before);
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none()
    );
    assert!(gateway.sync_revocation_epoch()?);
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_none()
    );

    // Once delete succeeds, retrying reclaims the row cleanly.
    raw.fail_delete_transact.store(false, Ordering::Release);
    console
        .revoke_service_sts_credential("lambda.amazonaws.com", &ak)
        .await?;
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn public_live_verify_sigv4_and_authorizer_enforce_live_quarantine_and_fail_closed()
-> Result<()> {
    use crate::{authz::AuthzRequest, sigv4::SigV4Request};
    use sha2::Digest;

    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(FaultTable::default());
    let client = raw.into_client();
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;
    let creds = issue_web_sts(&console, &idp, "alice", &["devs"], "live-q-test").await?;

    let now_secs = model::time::now_secs();
    let amz_date = model::time::format_rfc3339_utc(now_secs).replace(['-', ':'], "");
    let payload_hash = model::hex::encode(&sha2::Sha256::digest(b"payload"));
    let sign_req = || {
        let mut headers = http::HeaderMap::new();
        headers.insert("host", "s3.example.test".parse().unwrap());
        headers.insert("x-amz-date", amz_date.parse().unwrap());
        headers.insert("x-amz-content-sha256", payload_hash.parse().unwrap());
        headers.insert("x-amz-security-token", creds.session_token.parse().unwrap());
        let auth_hdr = crate::sigv4::sign_v4(
            crate::sigv4::SigV4Credentials {
                access_key: &creds.access_key_id,
                secret_key: creds.secret_access_key.expose_secret(),
                region: "us-east-1",
                service: "s3",
            },
            "PUT",
            "/bucket/key",
            "",
            &[
                ("host", "s3.example.test"),
                ("x-amz-content-sha256", &payload_hash),
                ("x-amz-date", &amz_date),
                ("x-amz-security-token", &creds.session_token),
            ],
            &amz_date,
            &payload_hash,
        );
        headers.insert("authorization", auth_hdr.parse().unwrap());
        headers
    };
    let verify = |headers: http::HeaderMap| {
        let gateway = Arc::clone(&gateway);
        async move {
            gateway
                .verify_sigv4_session_live_at(
                    SigV4Request {
                        method: "PUT",
                        path: "/bucket/key",
                        query: "",
                        headers: &headers,
                        body: b"payload",
                    },
                    "us-east-1",
                    &["s3"],
                    now_secs,
                )
                .await
        }
    };

    let (ak, session) = verify(sign_req()).await?;
    assert_eq!(ak, creds.access_key_id);
    let principal = session.authz_principal().expect("principal").clone();
    let write_req = AuthzRequest::new("iam:CreateAccessKey", "*");
    assert!(
        gateway
            .authorizer()
            .authorize_with_freshness(
                &principal,
                &write_req,
                VerificationFreshness::LiveControlPlane
            )?
            .is_allow()
    );

    let q_tid = put_quarantine(&raw.inner, principal.arn(), "inc-live-boundary")?;
    assert!(!gateway.is_quarantined(principal.arn()));

    assert!(verify(sign_req()).await.is_err());
    let q_decision = gateway.authorizer().authorize_with_freshness(
        &principal,
        &write_req,
        VerificationFreshness::LiveControlPlane,
    )?;
    assert_eq!(
        q_decision.deny_kind(),
        Some(contracts::authz::DenyKind::Quarantine)
    );
    assert!(q_decision.trace().is_none());

    *raw.fail_table_reads.lock() = Some(q_tid);
    assert!(verify(sign_req()).await.is_err());
    assert!(
        gateway
            .authorizer()
            .authorize_with_freshness(
                &principal,
                &write_req,
                VerificationFreshness::LiveControlPlane
            )
            .is_err()
    );
    *raw.fail_table_reads.lock() = None;
    Ok(())
}
