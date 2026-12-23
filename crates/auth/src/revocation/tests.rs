use super::*;
use crate::{
    Config, ScimConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    records::{COUNTER_STRIPES, Kind, stripe_pk},
    session::Principal,
    static_key::CreateStaticKeyRequest,
    sts::{IssueUserStsRequest, UserStsScope},
    table_store::{
        AuthRecordMutation, AuthTable, AuthTableKind, CounterStripeState, CounterStripeUpdate,
        RecordCondition, kv_key,
    },
    test_support::MockOidcIdp,
};
use contracts::table::{
    AttributeValue, EnsurePlatformTablesRequest, PartitionDirectoryPort,
    PartitionDirectorySnapshot, PartitionRange, PlatformTableClient, PlatformTableEnsurePort,
    ReturnValues, TableId, TableName, TablePort, TableSchema, TransactWriteAction, UpdateExpr,
    UpdateItemReq,
};
use contracts_test_support::{HookedTable, MemTable};
#[cfg(feature = "scim-admin")]
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
#[cfg(feature = "scim-admin")]
use transport::http_client::{HttpClient, HttpRequest};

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
                allow_console_admin: name.ends_with("admin"),
                enabled: true,
            },
        )
        .unwrap();
}

fn seed_revocation_role(auth: &Authority) {
    for name in ["revocation-tester", "revocation-admin"] {
        seed_role(
            auth,
            name,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice","bob"]}}},{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:AssumeRole","s3:GetObject","iam:CreateAccessKey","iam:PassRole","cluster:ExternalAuthPut","iam:DeleteRole"],"Resource":"*"}]}"#,
        );
    }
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
        max_users: 1,
        ..ScimConfig::new()
    };
    let auth = Authority::new(store, cfg).await.unwrap();
    let ext = auth.active_external_auth();
    auth.publish_registration(0, &ext).await.unwrap();
    auth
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

fn done<T>(issued: impl Future<Output = Result<T>>) -> impl Future<Output = Result<()>> {
    let issued = Box::pin(issued);
    async { issued.await.map(drop) }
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
    fail_gets: AtomicBool,
    fail_registration: AtomicUsize,
    writes: AtomicUsize,
    fail_table_reads: parking_lot::Mutex<Option<TableId>>,
    fail_delete_transact: AtomicBool,
    fail_write: parking_lot::Mutex<Option<WriteFault>>,
}

type WriteFault = Box<dyn FnMut(&str) -> bool + Send>;

impl FaultTable {
    fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        let s_get = Arc::clone(self);
        let s_q = Arc::clone(self);
        let s_tx = Arc::clone(self);
        HookedTable::new(self.inner.clone())
            .on_get(move |port, req| {
                let outage = s_get.fail_gets.load(Ordering::Acquire)
                    || s_get.fail_registration.load(Ordering::Acquire) == 1
                        && format!("{req:?}").contains("registered_providers");
                if outage || s_get.should_fail_read(req.table_id) {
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
                s_tx.fail_registration.fetch_min(1, Ordering::AcqRel);
                s_tx.writes.fetch_add(1, Ordering::AcqRel);
                let fault = &mut *s_tx.fail_write.lock();
                if fault.as_mut().is_some_and(|f| f(&format!("{req:?}"))) {
                    return Err(Error::backend_message("injected write failure"));
                }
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

#[tokio::test]
async fn traversal_is_bounded_and_reports_incomplete_coverage() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(FaultTable::default());
    let auth = build_authority(raw.into_client(), &idp).await;
    seed_revocation_role(&auth);
    let admin = auth.create_session(Principal::LocalAdmin).await?;
    let token = idp.sign_jwt("alice", &["devs"]);
    let mut identity = auth.verify_external_workload_token(&token).await?.0;
    identity.registration.as_mut().unwrap().generation = 7;
    let login = Principal::External {
        identity: Box::new(identity),
        role_arn: ROLE.into(),
    };
    let user = auth.create_session(login.clone()).await?;
    let mut boss = login.clone(); // an administrator stored without a mark
    if let Principal::External { identity, role_arn } = &mut boss {
        (identity.registration, *role_arn) = (None, ROLE.replace("tester", "admin"));
    }
    let request = || serde_json::from_value(serde_json::json!({"name": "k", "role_arn": ROLE}));
    let (cookie, csrf) = (&user.cookie, &user.csrf_token);
    let own = auth.create_static_key(cookie, csrf, request().unwrap());
    let own = own.await?.access_key;
    let root = auth.create_static_key_as_root(request().unwrap()).await?;
    // What is derived from a key: a local owner needs no registration and gets no mark, a stored
    // mark is kept, and a missing one of an external owner is the interactive one.
    let (none, ext) = (Default::default(), auth.active_external_auth());
    let stored = format!("{}{own}", crate::static_key::STATIC_KEY_PREFIX);
    let derive = crate::sts::assume::AssumeRoleRequest {
        role_arn: ROLE,
        role_session_name: "derived",
        ..Default::default()
    };
    let local = (&root.access_key, &none, None);
    for (ak, registered, mark) in [local, (&own, &*ext, Some(7)), (&own, &*ext, Some(0))] {
        auth.publish_registration(0, registered).await?;
        if mark == Some(0) {
            let raw = auth.records.load(&stored)?.unwrap();
            let marked = r#""registration":{"domain":"interactive","generation":7},"#;
            let text = String::from_utf8_lossy(&raw).replace(marked, "");
            let at = RecordCondition::Revision(ChunkId::from_bytes(&raw));
            let put = AuthRecordMutation::put(stored.as_str(), at, text.into_bytes());
            auth.records.apply(&[put])?;
        }
        auth.sts_cache.invalidate_access(ak);
        let key = auth.signing_session(ak).await?.unwrap();
        let made = auth.assume_role_with_session(ak, &key, derive).await?;
        let made = made.credentials.access_key_id;
        let session = auth.signing_session(&made).await?.unwrap();
        assert!(session.allows("s3:GetObject", "arn:aws:s3:::b/o")?);
        let row = auth.load_signing_session_record(crate::sts::key(&made)?);
        let owner = row.await?.unwrap().0.identity;
        assert_eq!(owner.registration.map(|r| r.generation), mark);
    }
    // One unverifiable entry per class, ahead of the rest.
    let odd = "AKIA0000000000000000";
    let key = format!("{}{odd}", crate::static_key::STATIC_KEY_PREFIX);
    let row = format!("auth/v1/session/{}", "-".repeat(43));
    for (kind, id) in [(Kind::StaticKey, &key), (Kind::Session, &row)] {
        let limit = kind.limit(&auth.config.limits);
        auth.create_counted(kind, id.clone(), &serde_json::json!({}), limit)
            .await?;
    }
    let expired = crate::session::Session {
        principal: Principal::LocalAdmin,
        expires: 1,
        csrf: String::new(),
    };
    let gone = format!("auth/v1/session/{}", "0".repeat(43));
    let limit = auth.config.limits.max_sessions;
    auth.create_counted(Kind::Session, gone.clone(), &expired, limit)
        .await?;

    let mine = auth.list_static_keys(&user.cookie).await?;
    assert_eq!(
        mine.iter().map(|k| &k.access_key).collect::<Vec<_>>(),
        [&own]
    );
    assert_eq!(auth.list_static_keys(&admin.cookie).await?.len(), 2);
    let strict = auth.get_static_key(&admin.cookie, odd).await;
    assert!(matches!(strict, Err(Error::Corruption(_))));

    raw.fail_gets.store(true, Ordering::Release);
    assert!(auth.prune_expired("session", None, 128).await.is_err());
    raw.fail_gets.store(false, Ordering::Release);
    let first = auth.prune_expired("session", None, 1).await?;
    assert_eq!((first.unresolved, first.deleted), (1, 0));
    let rest = auth.prune_expired("session", first.next, 128).await?;
    assert_eq!((rest.unresolved, rest.deleted, rest.next), (0, 1, None));
    let again = auth.prune_expired("session", None, 128).await?;
    assert_eq!((again.unresolved, again.deleted), (1, 0), "never complete");
    assert!(auth.records.load(&gone)?.is_none());
    assert!(auth.records.load(&row)?.is_some() && auth.records.load(&key)?.is_some());
    let writer = build_authority(raw.into_client(), &idp).await;
    let signing = auth.signing_session(&own).await?.unwrap();
    let access = auth.principal_access(&login).await?;
    let temporary = IssueUserStsRequest {
        cookie,
        csrf,
        duration_seconds: 900,
        scope: UserStsScope::S3,
        role_session_name: None,
    };
    let top = auth.create_session(boss.clone()).await?;
    let (bc, bx) = (&top.cookie, &top.csrf_token);
    #[cfg(feature = "scim-admin")]
    let id = auth.issue_or_rotate_scim_token(bc, bx, "old", None);
    #[cfg(feature = "scim-admin")]
    let id = id.await?.id;
    let path = "/auth/v1/authz/roles/123456789012/revocation-tester";
    let empty = || http::Request::new(http_body_util::Full::<bytes::Bytes>::default());
    let issue = async |way| match way {
        0 => done(auth.create_session(login.clone())).await,
        1 => done(auth.create_static_key(cookie, csrf, request().unwrap())).await,
        2 => done(auth.issue_dav_credential(login.clone(), &access, u64::MAX)).await,
        3 => done(auth.issue_user_sts(temporary)).await,
        4 => done(auth.assume_role_with_session(&own, &signing, derive)).await,
        5 => done(issue_web_sts(&auth, &idp, "alice", &["devs"], "web")).await,
        6 => done(auth.console_action_principal(bc, bx, None)).await,
        7 => done(auth.handle_authz_route(&http::Method::DELETE, path, "", bc, bx, empty())).await,
        #[cfg(feature = "scim-admin")]
        8 | 9 => done(auth.issue_or_rotate_scim_token(bc, bx, "x", (way > 8).then_some(&id))).await,
        _ => done(auth.revoke_static_key(bc, bx, &root.access_key)).await,
    };
    let live = |row: &[u8]| Ok(!String::from_utf8_lossy(row).contains("\"revoked\":true"));
    let store = &auth.records;
    let kept = || {
        ["session", "credential", "static", "davcredential"].map(|kind| {
            let rows = store.list_records(&format!("auth/v1/{kind}/"), None, 64, live);
            rows.unwrap().0.into_iter().filter(|live| *live).count()
        })
    };
    // Fault 0: withdrawn elsewhere. 1: unreadable. 2: unreadable once written; from way 6, ambiguous.
    for (way, fault) in (0..11).flat_map(|way| (0..3).map(move |fault| (way, fault))) {
        writer.publish_registration(0, &ext).await?;
        writer.replace_workload_oidc_issuers(vec![]).await?;
        auth.sync_revocation_epoch()?;
        auth.principal_access(&boss).await?;
        let before = kept();
        raw.fail_registration.store(fault, Ordering::Release);
        if fault == 0 {
            writer.publish_registration(0, &none).await?;
        }
        if fault == 2 && way > 5 {
            let workload = idp.workload_issuer_config("w", &["gamja"]);
            writer.replace_workload_oidc_issuers(vec![workload]).await?;
        }
        let written = raw.writes.load(Ordering::Acquire);
        let failed = issue(way).await.expect_err("admitted");
        let unauthorized = matches!(failed, Error::Unauthorized);
        assert_eq!(unauthorized, fault == 0 || fault == 2 && way > 5);
        assert!(way < 6 || written == raw.writes.load(Ordering::Acquire));
        raw.fail_registration.store(0, Ordering::Release);
        assert_eq!(kept(), before, "way {way} fault {fault}");
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_maintenance_resumes_across_calls() -> Result<()> {
    use contracts::table::KeyScalar;
    // The first row of every session page read; one read can be held and one can fail.
    let pages = Arc::new(parking_lot::Mutex::new(Vec::<Option<u32>>::new()));
    let (hold, fail_at) = (Arc::<AtomicBool>::default(), Arc::<AtomicUsize>::default());
    let gate = Arc::new(std::sync::Barrier::new(2));
    let (seen, held, fails, wait) = (pages.clone(), hold.clone(), fail_at.clone(), gate.clone());
    let mem = Arc::new(MemTable::default());
    let store = HookedTable::new(mem.clone())
        .on_query(move |port, req| {
            let pk = req.key_condition.expr_attr_values.get(":pk");
            let listing = req.projection_expr.as_deref() == Some("full_key");
            if listing && matches!(pk, Some(AttributeValue::S(pk)) if pk == "session") {
                let start = req
                    .exclusive_start_key
                    .as_ref()
                    .and_then(|key| match &key.sk {
                        Some(KeyScalar::String(sk)) => sk.parse().ok(),
                        _ => None,
                    });
                let read = {
                    let mut seen = seen.lock();
                    seen.push(start);
                    seen.len()
                };
                if held.swap(false, Ordering::SeqCst) {
                    wait.wait();
                    wait.wait();
                }
                let once = fails.compare_exchange(read, 0, Ordering::SeqCst, Ordering::SeqCst);
                if once.is_ok() {
                    return Err(Error::backend_message("injected page failure"));
                }
            }
            port.query(req)
        })
        .platform_client(mem);
    let config = || {
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        (cfg.limits.max_sessions, cfg.limits.max_credentials) = (2100, 1);
        cfg
    };
    let auth = Authority::new(store.clone(), config()).await?;
    let add = |node: &Arc<Authority>, i: u32, expires: u64| {
        let (node, key) = (node.clone(), session_key(i));
        async move {
            let value = serde_json::json!({"expires": expires});
            node.create_counted(Kind::Session, key, &value, 2100).await
        }
    };
    // The expired row is last, beyond the reach of one call.
    for i in 0..2100 {
        add(&auth, i, if i < 2099 { u64::MAX } else { 1 }).await?;
    }
    pages.lock().clear();
    hold.store(true, Ordering::SeqCst);
    let late = tokio::spawn(add(&auth, 3000, u64::MAX));
    gate.wait();
    let full = add(&auth, 3001, u64::MAX).await;
    assert!(matches!(full, Err(Error::ResourceExhausted(_))));
    assert_eq!(pages.lock().len(), 1 + 16);
    fail_at.store(1 + 16 + 1, Ordering::SeqCst);
    gate.wait();
    assert!(late.await.unwrap().is_err());
    // Another class in between has its own position.
    for id in ["auth/v1/credential/a", "auth/v1/credential/b"] {
        let value = serde_json::json!({"expires": 1});
        auth.create_counted(Kind::Credential, id.into(), &value, 1)
            .await?;
    }
    pages.lock().clear();
    add(&auth, 3002, u64::MAX).await?;
    assert_eq!(*pages.lock(), [Some(2047)], "late caller set it back");
    // Completed pages are kept when a later one fails.
    pages.lock().clear();
    fail_at.store(3, Ordering::SeqCst);
    assert!(add(&auth, 3003, u64::MAX).await.is_err());
    // The same call wraps and reclaims a changed row at the front.
    let (key, changed) = (session_key(0), br#"{"expires":1}"#.to_vec());
    let condition = RecordCondition::from_raw(auth.records.load(&key)?.as_deref());
    auth.apply(vec![AuthRecordMutation::put(key, condition, changed)])
        .await?;
    pages.lock().clear();
    add(&auth, 3004, u64::MAX).await?;
    let read = pages.lock().clone();
    assert_eq!((read.len(), read[0], read[15]), (16, Some(255), None));
    // A restart reads from the first row again, and every release was counted once.
    let restarted = Authority::new(store, config()).await?;
    pages.lock().clear();
    let full = add(&restarted, 3005, u64::MAX).await;
    assert!(matches!(full, Err(Error::ResourceExhausted(_))));
    assert_eq!(pages.lock()[0], None);
    assert!(restarted.records.load(&session_key(2))?.is_some());
    Ok(())
}

/// The directory of `MemTable`, read as two partitions or under another epoch on demand.
struct Layout(Arc<MemTable>, Arc<parking_lot::Mutex<&'static str>>);

impl PartitionDirectoryPort for Layout {
    fn get_table_schema(&self, id: TableId) -> Result<TableSchema> {
        self.0.get_table_schema(id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.0.get_table_schema_by_name(name)
    }
    fn get_directory(&self, id: TableId) -> Result<PartitionDirectorySnapshot> {
        let mut directory = self.0.get_directory(id)?;
        match *self.1.lock() {
            "two" => directory.partitions.extend(directory.partitions.clone()),
            "epoch" => directory.epoch += 1,
            _ => {}
        }
        Ok(directory)
    }
    fn route_key(&self, id: TableId, pk: &[u8]) -> Result<PartitionRange> {
        self.0.route_key(id, pk)
    }
}

fn session_key(i: u32) -> String {
    format!("auth/v1/session/{i:064}")
}

fn delete_row(store: &AuthTable, i: u32) -> Result<AuthRecordMutation> {
    let condition = RecordCondition::from_raw(store.load(&session_key(i))?.as_deref());
    Ok(AuthRecordMutation::delete(session_key(i), condition))
}

/// The session total, and whether every stripe is sealed.
fn sessions(store: &AuthTable) -> (u64, bool) {
    let pks: Vec<_> = (0..COUNTER_STRIPES)
        .map(|s| stripe_pk(Kind::Session, s))
        .collect();
    let now = store.load_counter_stripes(&pks).unwrap();
    let total = now.values().map(|s| s.count).sum();
    (total, now.values().all(|s| s.draining))
}

#[tokio::test(start_paused = true)]
async fn maintenance_and_recount_change_only_what_is_proven() -> Result<()> {
    let mem = Arc::new(MemTable::default());
    let plain = PlatformTableClient::from_unified(mem.clone());
    let side = AuthTable::new(plain, AuthTableKind::Sessions);
    let event = Arc::<parking_lot::Mutex<&str>>::default();
    let scans = Arc::<AtomicUsize>::default();
    let (store, next, seen) = (side.clone(), Arc::clone(&event), scans.clone());
    let hooked = HookedTable::new(mem.clone())
        .on_query(move |port, req| {
            let counting = req.projection_expr.as_deref() == Some("sk, rev, ttl_secs");
            let pk = req.key_condition.expr_attr_values.get(":pk");
            let session = matches!(pk, Some(AttributeValue::S(pk)) if pk == "session");
            let second = counting && req.exclusive_start_key.is_some();
            seen.fetch_add(usize::from(counting), Ordering::SeqCst);
            assert!(!counting || sessions(&store).1, "open to creates");
            let now = *next.lock();
            if (now == "lost page" && session) || (now == "failed count" && second) {
                *next.lock() = "";
                return Err(Error::backend_message("injected page failure"));
            }
            match now {
                "delete" if second => {
                    *next.lock() = "";
                    let pk = stripe_pk(Kind::Session, 0);
                    let one = CounterStripeUpdate::Decrement { pk };
                    store.apply_with_counters(&[one], &[delete_row(&store, 10)?])?;
                }
                "split" if counting => *next.lock() = "two",
                "move" if counting => *next.lock() = "epoch",
                _ => {}
            }
            port.query(req)
        })
        .platform_client(mem.clone())
        .with_directory(Arc::new(Layout(mem.clone(), event.clone())));
    let config = || {
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        cfg.limits.max_sessions = 140;
        cfg
    };
    let auth = Authority::new(hooked.clone(), config()).await?;
    let add = |i: u32, expires: u64| {
        let (auth, key) = (auth.clone(), session_key(i));
        async move {
            let value = serde_json::json!({"expires": expires});
            auth.create_counted(Kind::Session, key, &value, 140).await
        }
    };
    // Scheduled maintenance below capacity: one page per class and tick, a failed page again.
    for i in 0..130 {
        add(i, 1).await?;
    }
    let (flow, value) = ("auth/v1/flow/a", serde_json::json!({"expires": 1}));
    auth.create_counted(Kind::Flow, flow.into(), &value, 140)
        .await?;
    *event.lock() = "lost page";
    let (stop, stopping) = tokio::sync::watch::channel(false);
    let run = |node: Arc<Authority>| tokio::spawn(node.run_expiry_maintenance(stopping.clone()));
    let wait = |millis| tokio::time::sleep(std::time::Duration::from_millis(millis));
    let first = run(auth.clone());
    for (millis, left) in [(1, 130), (5000, 2)] {
        wait(millis).await;
        assert_eq!(sessions(&side).0, left);
        assert!(auth.records.load(flow)?.is_none(), "not held back");
    }
    // A second writer meets the same rows, and each is released once.
    for i in 200..330 {
        add(i, 1).await?;
    }
    let second = run(Authority::new(hooked.clone(), config()).await?);
    wait(10_000).await;
    assert_eq!(sessions(&side).0, 0);
    stop.send(true).unwrap();
    tokio::try_join!(first, second).unwrap();
    // Full, with a row that does not decode.
    for i in 0..139 {
        add(i, u64::MAX).await?;
    }
    auth.create_counted(Kind::Session, session_key(139), &serde_json::json!({}), 140)
        .await?;
    for i in 0..3 {
        side.apply(&[delete_row(&side, i)?])?;
    }
    let logs = model::log::LogCapture::new(model::log::LogLevel::Warn);
    for (change, left) in [
        ("failed count", (140, false)),
        ("delete", (139, true)),
        ("move", (140, false)),
        ("split", (140, false)),
    ] {
        *event.lock() = change;
        assert!(add(500, u64::MAX).await.is_err(), "{change}");
        assert_eq!(sessions(&side), left, "{change}");
        *event.lock() = "";
        if change == "delete" {
            Authority::new(hooked.clone(), config()).await?;
            assert_eq!(sessions(&side), (139, false), "a start ends the seal");
            add(400, u64::MAX).await?;
        }
    }
    assert_eq!(logs.snapshot().matches("not available").count(), 1);
    add(501, u64::MAX).await?;
    assert_eq!(sessions(&side), (138, false), "137 rows and the new one");
    // Really full, then a later pass converges.
    add(502, u64::MAX).await?;
    add(503, u64::MAX).await?;
    mem.update_item(&UpdateItemReq {
        table_id: side.resolve_ro()?.unwrap(),
        key: kv_key("session", format!("{:064}", 3)),
        update: UpdateExpr {
            expression: "SET ttl_secs = :at".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: [(":at".into(), AttributeValue::N("4000000000".into()))].into(),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert!(add(504, u64::MAX).await.is_err());
    assert!(!side.count_page("session", None, 128)?.1, "row form");
    side.apply(&[delete_row(&side, 3)?])?;
    add(504, u64::MAX).await?;
    let before = scans.load(Ordering::SeqCst);
    for (millis, pages) in [(0, 2), (59_000, 2), (1_000, 4)] {
        wait(millis).await;
        assert!(add(505, u64::MAX).await.is_err());
        assert_eq!(scans.load(Ordering::SeqCst), before + pages, "{millis}");
    }
    Ok(())
}

#[cfg(feature = "scim-admin")]
async fn scim(
    node: &Arc<Authority>,
    request: fn(String) -> HttpRequest,
    path: &str,
    body: &Value,
) -> Result<(u16, Value)> {
    let server = node.clone().serve("127.0.0.1:0".parse().unwrap()).await?;
    let addr = server.local_addr();
    let request = request(format!("http://{addr}/scim/v2/Users{path}"));
    let request = request.bearer_auth(SCIM_BEARER).unwrap().json(body);
    let client = HttpClient::new(Default::default()).unwrap();
    let reply = client.send(request.unwrap()).await.unwrap();
    server.shutdown().await?;
    Ok((reply.status.as_u16(), reply.json().unwrap_or_default()))
}

#[cfg(feature = "scim-admin")]
async fn usable(node: &Authority, cookie: &str, dav: &str, keys: [&str; 2]) -> Result<[bool; 4]> {
    Ok([
        node.user_session(cookie).await.is_ok(),
        node.dav_credential_access(dav).await.is_ok(),
        node.signing_session(keys[0]).await?.is_some(),
        node.signing_session(keys[1]).await?.is_some(),
    ])
}

#[cfg(feature = "scim-admin")]
async fn remove(node: &Arc<Authority>, path: &str) -> Result<u16> {
    Ok(scim(node, HttpRequest::delete, path, &Value::Null).await?.0)
}

#[cfg(feature = "scim-admin")]
async fn provision(node: &Arc<Authority>, name: &str) -> Result<(u16, String)> {
    let user = json!({"userName": name, "externalId": name, "displayName": name, "active": true});
    let (status, user) = scim(node, HttpRequest::post, "", &user).await?;
    Ok((
        status,
        format!("/{}", user["id"].as_str().unwrap_or_default()),
    ))
}

#[cfg(feature = "scim-admin")]
async fn sign_in(auth: &Arc<Authority>, token: &str) -> Result<([Principal; 2], String, String)> {
    let identity = auth.verify_external_workload_token(token).await?.0;
    assert!(identity.directory.is_none(), "no input sets the mark");
    assert!(serde_json::to_value(&identity).unwrap()["directory"].is_null());
    let identity = Box::new(identity);
    let login = Principal::External {
        identity,
        role_arn: ROLE.into(),
    };
    let session = auth.create_session(login.clone()).await?;
    let request = serde_json::from_value(json!({"name": "k", "role_arn": ROLE}));
    let (cookie, csrf) = (&session.cookie, &session.csrf_token);
    let key = auth
        .create_static_key(cookie, csrf, request.unwrap())
        .await?;
    let identity = Box::new(auth.session_identity(cookie).await?.unwrap());
    let held = Principal::External {
        identity,
        role_arn: ROLE.into(),
    };
    Ok(([login, held], session.cookie, key.access_key))
}

#[cfg(feature = "scim-admin")]
#[tokio::test]
async fn removal_completes_after_interruption() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let token = idp.sign_jwt("alice", &["devs"]);
    let cached = VerificationFreshness::CachedDataPlane;
    let bad_id = "ASIA0000000000000000";
    for step in 0.. {
        let raw = Arc::new(FaultTable::default());
        let first = build_authority(raw.into_client(), &idp).await;
        seed_revocation_role(&first);
        let observer = build_authority(raw.into_client(), &idp).await;
        let path = provision(&first, "alice").await?.1;
        let one = issue_web_sts(&first, &idp, "alice", &["devs"], "one").await?;
        let two = issue_web_sts(&first, &idp, "alice", &["devs"], "two").await?;
        let ([login, held], _, static_key) = sign_in(&first, &token).await?;
        let keys = [one.access_key_id, two.access_key_id, static_key];
        let access = first.principal_access(&held).await?;
        first.issue_dav_credential(held, &access, u64::MAX).await?;
        for key in &keys {
            assert!(observer.signing_session(key).await?.is_some());
        }
        // Step 0: an unwritable and an undecodable row, sorted first. Step n: dies at write n.
        let (kind, bad) = (crate::records::Kind::Credential, crate::sts::key(bad_id)?);
        if step == 0 {
            let (id, limit) = (bad.clone(), first.config.limits.max_credentials);
            first.create_counted(kind, id, &json!({}), limit).await?;
        }
        let (mut left, row) = (step, keys[0].clone());
        *raw.fail_write.lock() = Some(Box::new(move |write: &str| match step {
            0 => write.contains(&row),
            _ if left > 1 => {
                left -= 1;
                false
            }
            _ => true,
        }));
        let done = remove(&first, &path).await? == 204;
        if step == 0 {
            assert!(!done, "work is left");
            let kept = scim(&first, HttpRequest::get, &path, &Value::Null).await?;
            assert_eq!((kept.0, &kept.1["active"]), (200, &false.into()));
            for key in &keys[1..] {
                assert!(first.signing_session(key).await?.is_none());
            }
            for prefix in ["auth/v1/davcredential/", "auth/v1/session/"] {
                assert!(first.records.list(prefix, None, 8)?.keys.is_empty());
            }
            let on = json!({"Operations": [{"op": "replace", "path": "active", "value": true}]});
            assert_eq!(scim(&first, HttpRequest::patch, &path, &on).await?.0, 409);
        }
        *raw.fail_write.lock() = None;
        let restarted = build_authority(raw.into_client(), &idp).await;
        if step == 0 {
            assert_ne!(remove(&restarted, &path).await?, 204, "unreadable row");
            let admin = restarted.create_session(Principal::LocalAdmin).await?;
            let stale = restarted.delete_counted_with(kind, &bad, b"old", true);
            assert!(stale.await.is_err(), "another revision is never removed");
            let epoch = restarted.local_revocation_epoch();
            restarted
                .revoke(&admin.cookie, &admin.csrf_token, bad_id)
                .await?;
            assert_eq!(restarted.local_revocation_epoch(), epoch + 1);
        }
        let again = remove(&restarted, &path).await?;
        assert!(again == 404 || (!done && again == 204), "{again}");
        observer.sync_revocation_epoch()?;
        for node in [&restarted, &observer] {
            for key in &keys {
                let live = node.signing_session_with_freshness(key, cached).await;
                assert!(!matches!(live, Ok(Some(_))), "step {step}");
            }
            assert!(node.create_session(login.clone()).await.is_err());
        }
        issue_web_sts(&restarted, &idp, "bob", &["devs"], "bob").await?;
        if done && step > 0 {
            assert_eq!(provision(&restarted, "alice").await?.0, 201);
            assert!(restarted.signing_session(&keys[1]).await?.is_none());
            issue_web_sts(&restarted, &idp, "alice", &["devs"], "new").await?;
            break;
        }
    }
    Ok(())
}

#[cfg(feature = "scim-admin")]
#[tokio::test]
async fn directory_names_never_delete_and_replacement_fits() -> Result<()> {
    use crate::{identity::DirectoryMark::Managed, scim::append_user_history as history};
    use contracts::table::AttributeValue;
    let idp = MockOidcIdp::start().await;
    let faults = Arc::new(FaultTable::default());
    let client = faults.into_client();
    let auth = build_authority(client.clone(), &idp).await;
    let peer = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&auth);
    let mut claims = idp.default_claims();
    claims["sub"] = "bob".into();
    claims["directory"] = json!({"managed": "usr_other"});
    let ([login, held], cookie, key) = sign_in(&auth, &idp.sign_claims(&claims)).await?;
    let stored = format!("{}{key}", crate::static_key::STATIC_KEY_PREFIX);
    let access = auth.principal_access(&held).await?;
    let old = auth.create_session(login).await?;
    let dav = auth.issue_dav_credential(held, &access, u64::MAX).await?;
    let dav = serde_json::to_value(dav).unwrap();
    let password = dav["password"].as_str().unwrap();
    let temporary = issue_web_sts(&auth, &idp, "bob", &["devs"], "bob").await?;
    let keys = [key.as_str(), temporary.access_key_id.as_str()];
    let path = provision(&auth, "bob").await?.1;
    // A row alone can only block an independent credential: it lends nothing.
    assert_eq!(usable(&peer, &cookie, password, keys).await?, [true; 4]);
    let effective = auth.session_access_with_context(&cookie, None).await?.1;
    assert_eq!(effective.unwrap().display_name, None, "nothing is lent");
    // What is derived from a session stored without a mark gets none either.
    let session = format!("auth/v1/session/{}", old.cookie.split('.').nth(1).unwrap());
    let raw = auth.records.load(&session)?.unwrap();
    let text = String::from_utf8_lossy(&raw).replace("\"directory\":\"independent\",", "");
    let at = RecordCondition::Revision(ChunkId::from_bytes(&raw));
    let put = AuthRecordMutation::put(session, at, text.into_bytes());
    auth.records.apply(&[put])?;
    let request = serde_json::from_value(json!({"name": "d", "role_arn": ROLE})).unwrap();
    let derived = auth.create_static_key(&old.cookie, &old.csrf_token, request);
    let derived = derived.await?.access_key;
    let kept = format!("{}{derived}", crate::static_key::STATIC_KEY_PREFIX);
    let kept = auth.records.load(&kept)?.unwrap();
    assert!(!String::from_utf8_lossy(&kept).contains("\"directory\""));
    let id = path[1..].to_owned();
    let payload = auth.idp_directory.get_user(&id)?.unwrap().1;
    let foreign = build_authority(client.clone(), &MockOidcIdp::start().await).await;
    assert!(foreign.signing_session(&key).await?.is_none(), "origin");
    for active in [false, true] {
        let op = json!({"Operations": [{"op": "replace", "path": "active", "value": active}]});
        scim(&auth, HttpRequest::patch, &path, &op).await?;
        assert!(auth.signing_session(&key).await?.is_none(), "moved");
    }
    assert_eq!(remove(&auth, &path).await?, 204);
    let raw = auth.records.load(&stored)?.unwrap();
    let mut row: crate::static_key::StaticKeyRecord = crate::records::decode(&raw)?;
    assert!(!row.revoked, "a name alone deletes nothing");
    assert!(auth.signing_session(&key).await?.is_none(), "but it blocks");
    let mut path = provision(&auth, "bob").await?.1;
    peer.sync_revocation_epoch()?;
    let restarted = build_authority(client.clone(), &idp).await;
    for node in [&auth, &peer, &restarted] {
        assert_eq!(usable(node, &cookie, password, keys).await?, [false; 4]);
        for again in [&key, &derived] {
            let live = VerificationFreshness::LiveControlPlane;
            let session = node.signing_session_with_freshness(again, live).await?;
            assert!(session.is_none());
        }
    }
    // The id is used again, as the ID vault can, and the new row takes later edits.
    let users = client.ensure_table(&contracts::table::platform_specs::idp_directory_spec())?;
    let mut user: contracts::directory::UserRow<String> = serde_json::from_str(&payload).unwrap();
    let (table, mut log) = (client.tables().as_ref(), Vec::new());
    history(table, users, &auth, None, &mut user, &mut log)?;
    history(
        table,
        users,
        &auth,
        Some(&user.clone()),
        &mut user,
        &mut log,
    )?;
    let pk = contracts::directory::primary_key("USER", "root", &id);
    let text = serde_json::to_string(&user).unwrap();
    let item = [("pk", pk), ("sk", "META".into()), ("payload", text)];
    table.put_item(&contracts::table::PutItemReq {
        table_id: users,
        item: item.map(|(k, v)| (k.into(), AttributeValue::S(v))).into(),
        condition: None,
        return_values: contracts::table::ReturnValues::None,
    })?;
    // Without a mark the row is as the version before marks encoded it.
    let mark = |generation| {
        Some(Managed {
            id: id.clone(),
            generation,
        })
    };
    let now = user.revocation_gen;
    for (directory, works) in [(None, false), (mark(now - 2), false), (mark(now), true)] {
        row.owner_identity.directory = directory;
        let raw = auth.records.load(&stored)?.unwrap();
        let at = RecordCondition::Revision(ChunkId::from_bytes(&raw));
        let put = AuthRecordMutation::put(stored.clone(), at, crate::records::encode(&row)?);
        auth.records.apply(&[put])?;
        assert_eq!(restarted.signing_session(&key).await?.is_some(), works);
    }
    // An unreadable history is not an empty one, and a mark that does not decode is not absent.
    *faults.fail_table_reads.lock() = Some(users);
    let live = VerificationFreshness::LiveControlPlane;
    let unread = restarted.signing_session_with_freshness(&key, live).await;
    assert!(!matches!(unread, Ok(Some(_))));
    *faults.fail_table_reads.lock() = None;
    let raw = auth.records.load(&stored)?.unwrap();
    let mark = serde_json::to_string(&row.owner_identity.directory).unwrap();
    for bad in ["null", "{}"] {
        let bytes = String::from_utf8_lossy(&raw).replace(&mark, bad);
        let read = crate::records::decode::<crate::static_key::StaticKeyRecord>(bytes.as_bytes());
        assert!(read.is_err(), "{bad}");
    }
    for turn in 0.. {
        let (one, two) = tokio::join!(remove(&auth, &path), remove(&peer, &path));
        assert!([one?, two?].contains(&204), "turn {turn}");
        assert_eq!(remove(&peer, &path).await?, 404);
        let (status, next) = provision(&auth, &format!("u{turn}")).await?;
        if status != 201 {
            assert!(turn > 5, "history holds many replacements: {turn} {status}");
            break;
        }
        path = next;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_start_moves_flow_stripes_to_the_session_limit_and_keeps_their_rows() -> Result<()> {
    let (lose, race) = (Arc::<AtomicUsize>::default(), Arc::<AtomicUsize>::default());
    let (mem, gate) = (Arc::new(MemTable::default()), std::sync::Barrier::new(2));
    let (l, r) = (lose.clone(), race.clone());
    let store = HookedTable::new(mem.clone())
        .on_transact_write(move |port, req| {
            if l.swap(0, Ordering::SeqCst) == 1 {
                return Err(Error::outcome_unknown("lost"));
            }
            if r.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                gate.wait();
            }
            port.transact_write(req)
        })
        .platform_client(mem.clone());
    let side = AuthTable::new(
        PlatformTableClient::from_unified(mem),
        AuthTableKind::Sessions,
    );
    let pks: Vec<_> = (0..COUNTER_STRIPES)
        .map(|s| stripe_pk(Kind::Flow, s))
        .collect();
    let flows = || side.load_counter_stripes(&pks).unwrap();
    let reshape = |limit: u64, draining: bool, seal: u64| {
        let updates: Vec<_> = flows()
            .into_iter()
            .map(|(pk, expected)| {
                let target = CounterStripeState {
                    limit,
                    draining,
                    seal,
                    ..expected
                };
                CounterStripeUpdate::Reconcile {
                    pk,
                    expected,
                    target,
                }
            })
            .collect();
        side.apply_with_counters(&updates, &[])
    };
    let config = |max_credentials: u64| {
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        (cfg.limits.max_sessions, cfg.limits.max_credentials) = (4, max_credentials);
        cfg
    };
    // As a release with a flow limit of its own left it, in the middle of a recount.
    let old = Authority::new(store.clone(), config(4096)).await?;
    reshape(1024, false, 0)?;
    for i in 0..6u64 {
        let value = serde_json::json!({"expires": if i < 3 { 1 } else { u64::MAX }});
        old.create_counted(Kind::Flow, format!("auth/v1/flow/{i}"), &value, 1024)
            .await?;
    }
    reshape(1024, true, 3)?;
    let before = flows();
    Authority::open_readonly(store.clone(), config(4096)).await?;
    let conflict = Authority::new(store.clone(), config(5000)).await;
    assert!(matches!(conflict, Err(Error::Conflict(_))));
    lose.store(1, Ordering::SeqCst);
    assert!(Authority::new(store.clone(), config(4096)).await.is_err());
    assert_eq!(
        flows(),
        before,
        "read, refused and lost starts write nothing"
    );
    race.store(2, Ordering::SeqCst);
    let (a, b) = tokio::join!(
        Authority::new(store.clone(), config(4096)),
        Authority::new(store.clone(), config(4096))
    );
    let (a, _b) = (a?, b?);
    let totals = || {
        let now = flows();
        assert!(now.values().all(|s| s.limit == 4 && s.seal >= 3));
        now.values().map(|s| s.count).sum::<u64>()
    };
    assert_eq!(totals(), 6);
    assert!(flows().values().all(|s| s.draining));
    // Full: the expired rows are released once, then one more fits.
    let value = serde_json::json!({"expires": u64::MAX});
    a.create_counted(Kind::Flow, "auth/v1/flow/new".into(), &value, 4)
        .await?;
    let full = a
        .create_counted(Kind::Flow, "auth/v1/flow/more".into(), &value, 4)
        .await;
    assert!(matches!(full, Err(Error::ResourceExhausted(_))));
    assert_eq!(a.prune_expired("flow", None, 128).await?.deleted, 0);
    assert_eq!(totals(), 4);
    Ok(())
}
