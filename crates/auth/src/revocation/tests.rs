use super::*;
use crate::{
    Config, ScimConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    identity::{Identity, IdentityProvider},
    session::Principal,
    static_key::{CreateStaticKeyRequest, UpdateStaticKeyRequest},
    test_support::MockOidcIdp,
};
use contracts::{
    table::{
        AttributeValue, DeleteItemReq, EnsurePlatformTablesRequest, KeyScalar, PlatformTableClient,
        PlatformTableEnsurePort, PutItemReq, ReturnValues, TableId, TableKey, TablePort,
        TransactWriteAction, platform_specs::idp_directory_spec,
    },
    test_support::{HookedTable, MemTable},
};
use http::Method;
use http_body_util::BodyExt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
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

async fn scim_call(
    auth: &Authority,
    method: Method,
    path: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let header = format!("Bearer {SCIM_BEARER}");
    let resp = auth
        .handle_scim(&method, path, "", Some(&header), &bytes)
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let raw = resp.into_body().collect().await.unwrap().to_bytes();
    let json = if raw.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&raw).unwrap()
    };
    (status, json)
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

type BeforeCredential = (String, Box<dyn FnOnce() + Send>);

#[derive(Default)]
struct FaultTable {
    inner: Arc<MemTable>,
    conflicts_remaining: AtomicUsize,
    before_credential: parking_lot::Mutex<Option<BeforeCredential>>,
    after_read: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    fail_reads: AtomicBool,
    fail_table_reads: parking_lot::Mutex<Option<TableId>>,
    fail_inventory: AtomicBool,
    fail_registry_reads: AtomicBool,
    fail_delete_transact: AtomicBool,
    non_consistent_or_gsi_queries: AtomicUsize,
}

impl FaultTable {
    fn with_conflicts(conflicts: usize) -> Self {
        Self {
            conflicts_remaining: AtomicUsize::new(conflicts),
            ..Self::default()
        }
    }

    fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        let s_get = Arc::clone(self);
        let s_q = Arc::clone(self);
        let s_tx = Arc::clone(self);
        let s_m = Arc::clone(self);
        HookedTable::new(self.inner.clone())
            .on_get(move |port, req| {
                if s_get.should_fail_read(req.table_id)
                    || (s_get.fail_registry_reads.load(Ordering::Acquire)
                        && req.key.pk == KeyScalar::String("meta".into())
                        && req.key.sk == Some(KeyScalar::String("local_idp_issuers".into())))
                {
                    return Err(Error::backend_message("injected live read outage"));
                }
                if !req.consistent_read {
                    s_get
                        .non_consistent_or_gsi_queries
                        .fetch_add(1, Ordering::AcqRel);
                }
                let reply = port.get_item(req)?;
                let hook = s_get.after_read.lock().take();
                if let Some(hook) = hook {
                    hook();
                }
                Ok(reply)
            })
            .on_query(move |port, req| {
                if s_q.should_fail_read(req.table_id) {
                    return Err(Error::backend_message("injected live query outage"));
                }
                if !req.consistent_read || req.index_name.is_some() {
                    s_q.non_consistent_or_gsi_queries
                        .fetch_add(1, Ordering::AcqRel);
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
                let touches_epoch = req.items.iter().any(|action| match action.as_ref() {
                    TransactWriteAction::Put { item, .. } => {
                        matches!(item.get("sk"), Some(AttributeValue::S(s)) if s == "revocation_epoch")
                    }
                    TransactWriteAction::Delete { key, .. } => {
                        matches!(key.sk, Some(KeyScalar::String(ref s)) if s == "revocation_epoch")
                    }
                    _ => false,
                });
                for action in &req.items {
                    if let TransactWriteAction::Put { item, .. } = action.as_ref()
                        && let Some(AttributeValue::S(key)) = item.get("full_key")
                        && key.starts_with(crate::sts::CREDENTIAL_PREFIX)
                    {
                        let hook = s_tx
                            .before_credential
                            .lock()
                            .take_if(|(target, _)| target == key);
                        if let Some((_, run)) = hook {
                            assert!(touches_epoch, "credential and epoch must commit together");
                            run();
                        }
                    }
                }
                if touches_epoch {
                    let prev = s_tx.conflicts_remaining.load(Ordering::Acquire);
                    if prev > 0
                        && s_tx
                            .conflicts_remaining
                            .compare_exchange(prev, prev - 1, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    {
                        return Err(Error::Conflict("injected epoch CAS conflict".into()));
                    }
                }
                port.transact_write(req)
            })
            .on_table_metrics(move |port, table_id| {
                if s_m.fail_inventory.load(Ordering::Acquire) {
                    return Err(Error::corruption("missing table counters"));
                }
                port.table_metrics(table_id)
            })
            .platform_client(Arc::clone(&self.inner))
    }

    fn should_fail_read(&self, table_id: TableId) -> bool {
        self.fail_reads.load(Ordering::Acquire) || *self.fail_table_reads.lock() == Some(table_id)
    }

    fn reset_query_audit(&self) {
        self.non_consistent_or_gsi_queries
            .store(0, Ordering::Release);
    }

    fn non_consistent_or_gsi_queries(&self) -> usize {
        self.non_consistent_or_gsi_queries.load(Ordering::Acquire)
    }
}

#[tokio::test]
async fn multi_instance_scim_sa_and_sts_revocation_propagates_via_epoch() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let store = Arc::new(crate::test_support::CountingMemTable::default());
    let client = store.into_client();
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    assert_eq!(console.local_revocation_epoch(), 0);
    assert_eq!(gateway.local_revocation_epoch(), 0);
    assert!(!gateway.sync_revocation_epoch()?);

    // 1. Provision SCIM user "alice" and issue real STS + Service Account credentials.
    let (status, created_user) = scim_call(
        &console,
        Method::POST,
        "/scim/v2/Users",
        Some(serde_json::json!({ "userName": "alice", "active": true })),
    )
    .await;
    assert_eq!(status, 201);
    let user_id = created_user["id"].as_str().unwrap().to_owned();

    let sts_ak = issue_web_sts(&console, &idp, "alice", &["devs"], "sess-alice")
        .await?
        .access_key_id;
    let admin = console.create_session(Principal::LocalAdmin).await?;
    let alice_session = console
        .create_session(Principal::External {
            identity: Box::new(Identity {
                provider: IdentityProvider::Oidc,
                issuer: idp.issuer.clone(),
                subject: "alice".into(),
                groups: vec!["devs".into()],
                ..Default::default()
            }),
            role_arn: ROLE.into(),
        })
        .await?;
    let make_sa = |name: &str| CreateStaticKeyRequest {
        name: name.into(),
        description: "workload".into(),
        namespace: None,
        role_arn: Some(ROLE.into()),
        policy_json: None,
        expires_at: None,
    };
    let sa = console
        .create_static_key(
            &alice_session.cookie,
            &alice_session.csrf_token,
            make_sa("alice-sa"),
        )
        .await?;

    // Warm Gateway's STS session cache for both STS & SA credentials and verify cache hits.
    assert!(gateway.signing_session(&sts_ak).await?.is_some());
    assert!(gateway.signing_session(&sa.access_key).await?.is_some());
    let reads_after_warm = store.read_calls();
    assert!(gateway.signing_session(&sts_ak).await?.is_some());
    assert!(gateway.signing_session(&sa.access_key).await?.is_some());
    assert_eq!(store.read_calls(), reads_after_warm);

    // 2. Console deactivates SCIM user "alice" -> bumps shared revocation epoch.
    console
        .set_scim_user_active(&admin.cookie, &admin.csrf_token, &user_id, false)
        .await?;
    assert!(console.local_revocation_epoch() >= 1);
    assert!(gateway.sync_revocation_epoch()?);
    assert_eq!(
        gateway.local_revocation_epoch(),
        console.local_revocation_epoch()
    );
    assert!(!gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sts_ak).await?.is_none());
    assert!(gateway.signing_session(&sa.access_key).await?.is_none());

    // 3. Re-activate "alice", re-warm Gateway cache, then revoke SA on Console.
    console
        .set_scim_user_active(&admin.cookie, &admin.csrf_token, &user_id, true)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sa.access_key).await?.is_some());

    console
        .revoke_static_key(&admin.cookie, &admin.csrf_token, &sa.access_key)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(!gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sa.access_key).await?.is_none());

    // 4. Create a second static key, warm Gateway cache, then disable it via update_static_key.
    let sa2 = console
        .create_static_key(
            &alice_session.cookie,
            &alice_session.csrf_token,
            make_sa("alice-sa-2"),
        )
        .await?;
    assert!(gateway.signing_session(&sa2.access_key).await?.is_some());
    console
        .update_static_key(
            &admin.cookie,
            &admin.csrf_token,
            &sa2.access_key,
            UpdateStaticKeyRequest {
                name: None,
                description: None,
                policy_json: None,
                expires_at: None,
                disabled: Some(true),
            },
        )
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&sa2.access_key).await?.is_none());

    // 5. A suspension permanently invalidates the old STS generation, even after reactivation.
    assert!(gateway.signing_session(&sts_ak).await?.is_none());
    let fresh_sts_ak = issue_web_sts(&console, &idp, "alice", &["devs"], "sess-alice-reactivated")
        .await?
        .access_key_id;
    assert!(gateway.signing_session(&fresh_sts_ak).await?.is_some());
    console
        .revoke(&admin.cookie, &admin.csrf_token, &fresh_sts_ak)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&fresh_sts_ak).await?.is_none());

    // 6. SCIM user deletion and SCIM group deletion both bump the revocation epoch.
    let sts_bob = issue_web_sts(&console, &idp, "bob", &[], "sess-bob")
        .await?
        .access_key_id;
    let (g_status, created_grp) = scim_call(
        &console,
        Method::POST,
        "/scim/v2/Groups",
        Some(serde_json::json!({ "displayName": "finance", "members": [{ "value": user_id }] })),
    )
    .await;
    assert_eq!(g_status, 201);
    let group_id = created_grp["id"].as_str().unwrap().to_owned();
    assert_eq!(
        scim_call(
            &console,
            Method::DELETE,
            &format!("/scim/v2/Groups/{group_id}"),
            None
        )
        .await
        .0,
        204
    );
    assert!(gateway.sync_revocation_epoch()?);

    assert!(gateway.signing_session(&sts_bob).await?.is_some());
    assert_eq!(
        scim_call(
            &console,
            Method::DELETE,
            &format!("/scim/v2/Users/{user_id}"),
            None
        )
        .await
        .0,
        204
    );
    assert!(gateway.sync_revocation_epoch()?);

    // 7. Console session logout bumps the revocation epoch.
    console
        .logout(&alice_session.cookie, &alice_session.csrf_token)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);

    // 8. Fresh Authority initialized on the same store starts synced to the current epoch.
    let fresh_gateway = build_authority(client, &idp).await;
    assert_eq!(
        fresh_gateway.local_revocation_epoch(),
        console.local_revocation_epoch()
    );
    assert!(!fresh_gateway.sync_revocation_epoch()?);
    Ok(())
}

#[test]
fn bump_revocation_epoch_fails_closed_on_cas_exhaustion_without_regressing_epoch() -> Result<()> {
    use crate::table_store::AuthTableKind;
    let raw_retry = Arc::new(FaultTable::with_conflicts(3));
    let store_retry = AuthTable::new(raw_retry.into_client(), AuthTableKind::Sessions);
    assert_eq!(bump_revocation_epoch_in_store(&store_retry, 0)?, 1);
    assert_eq!(raw_retry.conflicts_remaining.load(Ordering::Acquire), 0);

    let raw_exhausted = Arc::new(FaultTable::with_conflicts(DEFAULT_CAS_RETRIES + 2));
    let store_exhausted = AuthTable::new(raw_exhausted.into_client(), AuthTableKind::Sessions);
    store_exhausted.save(AUTH_REVOCATION_EPOCH_KEY, &20u64.to_be_bytes())?;
    assert!(matches!(
        bump_revocation_epoch_in_store(&store_exhausted, 12),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(
        decode_epoch(&store_exhausted.load(AUTH_REVOCATION_EPOCH_KEY)?.unwrap())?,
        20
    );

    store_exhausted.save(AUTH_REVOCATION_EPOCH_KEY, &[1, 2, 3, 4])?;
    assert!(matches!(
        bump_revocation_epoch_in_store(&store_exhausted, 20),
        Err(Error::Corruption(_))
    ));
    Ok(())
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
async fn sync_fences_cold_oidc_loader_after_final_revision_read() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let table = Arc::new(FaultTable::default());
    let client = table.into_client();
    let auth = build_authority(client.clone(), &idp).await;
    auth.sync_revocation_epoch()?;
    auth.idp_oidc.invalidate();

    let next = table.clone();
    let reader = auth.clone();
    *table.after_read.lock() = Some(Box::new(move || {
        *next.after_read.lock() = Some(Box::new(move || {
            crate::oidc::IdpOidcStore::new(client, true)
                .replace_all(&[], false)
                .unwrap();
            assert!(!reader.sync_revocation_epoch().unwrap());
        }));
    }));
    for _ in 0..2 {
        assert!(matches!(
            auth.idp_oidc
                .for_authorization(VerificationFreshness::CachedDataPlane),
            Err(Error::Conflict(_))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn cached_data_plane_zero_live_rpcs_and_capabilities_batch_epoch_read() -> Result<()> {
    use crate::authz::AuthzRequest;

    let idp = MockOidcIdp::start().await;
    let store = Arc::new(crate::test_support::CountingMemTable::default());
    let client = store.into_client();
    let auth = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&auth);
    auth.sync_authz_epoch()?;

    let sts_ak = issue_web_sts(&auth, &idp, "alice", &["devs"], "dp-zero-rpc")
        .await?
        .access_key_id;
    let principal = auth
        .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
        .await?
        .expect("session")
        .authz_principal()
        .expect("principal")
        .clone();
    let req = AuthzRequest::new("s3:GetObject", "arn:aws:s3:::bucket/key");
    let queries = vec![
        AuthzRequest::new("s3:GetObject", "arn:aws:s3:::b/1"),
        AuthzRequest::new("iam:CreateAccessKey", "*"),
        AuthzRequest::new("iam:PassRole", "*"),
    ];
    assert!(
        auth.authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::CachedDataPlane)?
            .is_allow()
    );
    let _ = auth.authorizer().capabilities_with_freshness(
        &principal,
        &queries,
        VerificationFreshness::CachedDataPlane,
    )?;

    store.reset_read_counts();
    assert!(
        auth.signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    assert!(
        auth.authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::CachedDataPlane)?
            .is_allow()
    );
    assert_eq!(
        auth.authorizer()
            .capabilities_with_freshness(
                &principal,
                &queries,
                VerificationFreshness::CachedDataPlane
            )?
            .len(),
        3
    );
    assert_eq!(store.get_calls(), 0);
    assert_eq!(store.read_calls(), 0);

    // 2 epoch reads + 1 workload issuer revision check + 3 live role lookups + 1 S3 bucket policy = 7.
    store.reset_read_counts();
    assert_eq!(
        auth.authorizer()
            .capabilities_with_freshness(
                &principal,
                &queries,
                VerificationFreshness::LiveControlPlane
            )?
            .len(),
        3
    );
    assert_eq!(store.get_calls(), 7);

    // A peer committing a pending revision and crashing before epoch bump still fences warm issuer.
    crate::oidc::IdpOidcStore::new(client, true).replace_all(&[], false)?;
    assert!(!auth.sync_revocation_epoch()?);
    assert!(!auth.authorizer().authorize(&principal, &req)?.is_allow());
    Ok(())
}

#[tokio::test]
async fn live_scim_directory_check_is_strongly_consistent_and_fails_closed_independently()
-> Result<()> {
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(FaultTable::default());
    let client = raw.into_client();
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    let (status, created) = scim_call(
        &console,
        Method::POST,
        "/scim/v2/Users",
        Some(serde_json::json!({
            "userName": "alice-login",
            "externalId": "alice",
            "emails": [{"value": "alice@example.test", "primary": true}],
            "active": true
        })),
    )
    .await;
    assert_eq!(status, 201);
    let scim_user_id = created["id"].as_str().unwrap().to_owned();
    let sts_ak = issue_web_sts(&console, &idp, "alice", &["devs"], "scim-live")
        .await?
        .access_key_id;

    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );

    // 1. LiveControlPlane check while active must use ONLY consistent_read: true base-table ops (zero GSI).
    raw.reset_query_audit();
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_some()
    );
    assert_eq!(raw.non_consistent_or_gsi_queries(), 0);

    // 2. Directory read outage fails closed independently of credential-row reads.
    let dir_tid = client
        .resolve_readonly(&idp_directory_spec().name)?
        .expect("idp directory table id");
    *raw.fail_table_reads.lock() = Some(dir_tid);
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await
            .is_err()
    );
    *raw.fail_table_reads.lock() = None;

    // 3. Restart + missing lookup key repair on update + live rejection without epoch sync.
    let restarted = build_authority(client.clone(), &idp).await;
    raw.inner.delete_item(&DeleteItemReq {
        table_id: dir_tid,
        key: TableKey {
            pk: KeyScalar::String("SCIM_LOOKUP#EXT#alice".into()),
            sk: Some(KeyScalar::String(scim_user_id.clone())),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let (mut rec, rev) = restarted.idp_directory.get_user(&scim_user_id)?.unwrap();
    rec.active = false;
    restarted.idp_directory.update_user(&rec, &rev)?;

    raw.reset_query_audit();
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none()
    );
    let (_, rev) = restarted.idp_directory.get_user(&scim_user_id)?.unwrap();
    restarted.idp_directory.delete_user(&scim_user_id, &rev)?;
    assert!(
        restarted
            .idp_directory
            .lookup_user_live(&Identity {
                subject: "alice".into(),
                ..Default::default()
            })?
            .is_none()
    );
    assert_eq!(raw.non_consistent_or_gsi_queries(), 0);
    Ok(())
}

#[tokio::test]
async fn authz_epoch_monotonic_under_concurrent_mutation_and_sync_and_live_bypasses_cached()
-> Result<()> {
    use crate::authz::AuthzRequest;

    let idp = MockOidcIdp::start().await;
    let client = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    let sts_ak = issue_web_sts(&console, &idp, "alice", &["devs"], "authz-gen")
        .await?
        .access_key_id;
    let principal = gateway
        .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
        .await?
        .expect("session")
        .authz_principal()
        .expect("principal")
        .clone();
    let req = AuthzRequest::new("s3:GetObject", "arn:aws:s3:::bucket/key");
    assert!(
        gateway
            .authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::CachedDataPlane)?
            .is_allow()
    );

    let c_mut = Arc::clone(&console);
    let c_sync = Arc::clone(&console);
    let mut_handle = std::thread::spawn(move || {
        let actor = ActorAuthority::root();
        for i in 0..8 {
            let effect = if i % 2 == 0 { "Allow" } else { "Deny" };
            let (_, committed) = c_mut
                .authz_store()
                .upsert_role(
                    &actor,
                    UpsertRoleInput {
                        namespace: "123456789012".into(),
                        name: "revocation-tester".into(),
                        description: Some(format!("rev-{i}")),
                        trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                        attached_policies: vec![],
                        inline_policy_json: Some(format!(
                            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"{effect}","Action":"s3:GetObject","Resource":"*"}}]}}"#
                        )),
                        permission_boundary: None,
                        max_session_secs: 3600,
                        allow_console_admin: false,
                        enabled: true,
                    },
                )
                .unwrap();
            assert!(c_mut.local_authz_epochs.load_pair().0 >= committed);
        }
    });
    let sync_handle = std::thread::spawn(move || {
        let mut last = (0u64, 0u64);
        for _ in 0..32 {
            let _ = c_sync.sync_authz_epoch().unwrap();
            let cur = c_sync.local_authz_epochs.load_pair();
            assert!(cur.0 >= last.0 && cur.1 >= last.1);
            last = cur;
        }
    });
    mut_handle.join().unwrap();
    sync_handle.join().unwrap();

    // Final mutation ended with Deny. LiveControlPlane sees Deny immediately; sync updates CachedDataPlane.
    assert!(
        !gateway
            .authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::LiveControlPlane)?
            .is_allow()
    );
    assert!(gateway.sync_authz_epoch()?);
    assert!(
        !gateway
            .authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::CachedDataPlane)?
            .is_allow()
    );

    // Role disable + live check must not consume background signing-session cache invalidation.
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    assert!(
        console
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    console.authz_store().upsert_role(
        &ActorAuthority::root(),
        UpsertRoleInput {
            namespace: "123456789012".into(),
            name: "revocation-tester".into(),
            description: Some("disabled".into()),
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
            attached_policies: vec![],
            inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#.into()),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: false,
        },
    )?;
    let _ = gateway.authorizer().authorize_with_freshness(
        &principal,
        &req,
        VerificationFreshness::LiveControlPlane,
    )?;
    for auth in [&gateway, &console] {
        assert!(auth.sync_authz_epoch()?);
        assert!(
            auth.signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
                .await?
                .is_none()
        );
    }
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
async fn live_scim_directory_lookup_rejects_unindexed_users_without_writes() -> Result<()> {
    use std::collections::BTreeMap;

    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(FaultTable::default());
    let client = raw.into_client();
    let dir_tid = client.ensure_table(&idp_directory_spec())?;
    let initial_console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&initial_console);
    let sts_ak = issue_web_sts(&initial_console, &idp, "alice", &["devs"], "legacy-scim")
        .await?
        .access_key_id;

    assert_eq!(raw.inner.table_metrics(dir_tid)?.item_count, 0);
    raw.fail_inventory.store(true, Ordering::Release);
    assert!(matches!(
        initial_console
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await,
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        crate::scim::ensure_scim_lookup_index_ready(client.tables().as_ref(), dir_tid),
        Err(Error::Corruption(_))
    ));
    raw.fail_inventory.store(false, Ordering::Release);

    let legacy_payload = serde_json::json!({
        "tenant": "root",
        "user_id": "u-legacy-1",
        "email": "legacy@example.test",
        "status": "suspended",
        "external_id": "alice",
        "user_name": "legacy-login",
        "created_at_ms": 1000,
        "updated_at_ms": 1000
    })
    .to_string();
    raw.inner.put_item(&PutItemReq {
        table_id: dir_tid,
        item: BTreeMap::from([
            (
                "pk".into(),
                AttributeValue::S("USER#root#u-legacy-1".into()),
            ),
            ("sk".into(), AttributeValue::S("META".into())),
            ("entity_kind".into(), AttributeValue::S("USER".into())),
            (
                "entity_sk".into(),
                AttributeValue::S("root#u-legacy-1".into()),
            ),
            ("payload".into(), AttributeValue::S(legacy_payload)),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    let mut ro_cfg = crate::Config::new("https://auth.example.test")?;
    ro_cfg.network.allow_insecure_loopback = true;
    ro_cfg.providers.oidc = Some(idp.oidc_config());
    let ro_gateway = Authority::open_readonly(client.clone(), ro_cfg).await?;
    raw.reset_query_audit();
    let restarted = build_authority(client.clone(), &idp).await;
    for authority in [&initial_console, &ro_gateway, &restarted] {
        assert!(
            authority
                .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
                .await
                .is_err()
        );
    }
    assert!(
        crate::scim::ensure_scim_lookup_index_ready(client.tables().as_ref(), dir_tid).is_err()
    );
    assert_eq!(raw.non_consistent_or_gsi_queries(), 0);
    assert_eq!(raw.inner.table_metrics(dir_tid)?.item_count, 1);
    Ok(())
}

#[tokio::test]
async fn revocation_sync_retries_registry_failure_at_the_same_epoch() -> Result<()> {
    let table = Arc::new(FaultTable::default());
    let client = table.into_client();
    let idp = MockOidcIdp::start().await;
    let writer = build_authority(client.clone(), &idp).await;
    let reader = build_authority(client, &idp).await;
    let previous = reader.local_revocation_epoch();
    let cache_epoch = reader.sts_cache.epoch();

    let issuer = "https://local-idp.example.test";
    writer.activate_local_idp_issuer(issuer)?;
    let committed = writer.local_revocation_epoch();
    assert!(committed > previous);

    table.fail_registry_reads.store(true, Ordering::Release);
    assert!(reader.sync_revocation_epoch().is_err());
    assert_eq!(reader.local_revocation_epoch(), committed);
    assert_eq!(
        reader.applied_revocation_epoch.load(Ordering::Acquire),
        previous
    );
    assert_eq!(reader.sts_cache.epoch(), cache_epoch);
    assert!(!reader.trusted_local_issuers.read().contains(issuer));
    assert!(reader.sync_revocation_epoch().is_err());

    table.fail_registry_reads.store(false, Ordering::Release);
    assert_eq!(load_remote_epoch(&reader.records)?, committed);
    assert!(reader.sync_revocation_epoch()?);
    assert_eq!(
        reader.applied_revocation_epoch.load(Ordering::Acquire),
        committed
    );
    assert!(reader.trusted_local_issuers.read().contains(issuer));
    assert!(reader.sts_cache.epoch() > cache_epoch);
    assert!(!reader.sync_revocation_epoch()?);
    Ok(())
}

mod bulk {
    use super::*;
    use crate::{records, sts};

    const ISSUER: &str = "https://issuer.example.test";

    fn key(i: usize) -> String {
        sts::key(&format!("ASIA{i:016X}")).unwrap()
    }

    fn session(issuer: &str, subject: &str) -> sts::Issued {
        sts::Issued::new(
            Identity {
                issuer: issuer.into(),
                subject: subject.into(),
                ..Default::default()
            },
            ROLE,
            "bulk",
            4_000_000_000,
        )
        .unwrap()
    }

    fn alice() -> sts::Issued {
        session(&format!("{ISSUER}/"), "alice")
    }

    fn revoked(auth: &Authority, i: usize) -> Result<bool> {
        Ok(records::decode::<sts::Issued>(&auth.records.load(&key(i))?.unwrap())?.revoked)
    }

    #[tokio::test]
    async fn suspension_counts_only_stale_rows_across_pages_and_honors_cap() -> Result<()> {
        let mut cfg = Config::new(ISSUER)?;
        cfg.limits.max_credentials = 129;
        let client = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let auth = Authority::new(client, cfg).await?;
        for i in 1..=130 {
            let mut row = alice();
            match i {
                1 => row.revoked = true,
                2 => row.identity.provider = IdentityProvider::Local,
                3 => row = session("other", "alice"),
                4 => row = session(&format!("{ISSUER}/"), "bob"),
                5 => row.identity.tenant = Some("other".into()),
                128 => {}
                129 | 130 => {
                    row.identity.tenant = Some("acme".into());
                    row.user_revocation_gen = Some(4);
                }
                _ => row.user_revocation_gen = Some(5),
            }
            auth.records.save(&key(i), &records::encode(&row)?)?;
        }
        let epoch = auth.local_revocation_epoch();
        let revoke = || auth.revoke_stale_sts_sessions_for_user(ISSUER, "acme", "alice", 5);
        assert_eq!(revoke()?, 2);
        assert_eq!(auth.local_revocation_epoch(), epoch + 3);
        assert_eq!(revoke()?, 0);
        assert_eq!(auth.local_revocation_epoch(), epoch + 4);
        for i in 1..=130 {
            assert_eq!(revoked(&auth, i)?, matches!(i, 1 | 128 | 129), "slot {i}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn suspension_invalidates_before_and_after_partial_failure() -> Result<()> {
        let client = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let auth = Authority::new(client, Config::new(ISSUER)?).await?;
        let raw = records::encode(&alice())?;
        auth.records.save(&key(1), &raw)?;
        auth.records.save(&key(2), b"{")?;
        let epoch = auth.local_revocation_epoch();
        let cache = auth.sts_cache.epoch();
        let suspend = || auth.revoke_sts_sessions_for_user(ISSUER, "acme", "alice");
        assert!(matches!(suspend(), Err(Error::Corruption(_))));
        assert_eq!(auth.sts_cache.epoch(), cache + 2);
        assert_eq!(load_remote_epoch(&auth.records)?, epoch + 2);
        assert!(revoked(&auth, 1)?);
        auth.records.save(&key(2), &raw)?;
        assert_eq!(suspend()?, 1);
        assert_eq!(suspend()?, 0);
        assert_eq!(load_remote_epoch(&auth.records)?, epoch + 5);
        Ok(())
    }

    #[tokio::test]
    async fn revision_conflicts_recheck_generation_issuer_and_missing_rows() -> Result<()> {
        let table = Arc::new(FaultTable::default());
        let auth = Authority::new(table.into_client(), Config::new(ISSUER)?).await?;
        let original = records::encode(&alice())?;
        let epoch = auth.local_revocation_epoch();
        for case in 0..3 {
            auth.records.save(&key(1), &original)?;
            let store = auth.records.clone();
            let revision = ChunkId::from_bytes(&original);
            *table.before_credential.lock() = Some((
                key(1),
                Box::new(move || {
                    let mut row = alice();
                    match case {
                        0 => row.user_revocation_gen = Some(5),
                        1 => row = session("other", "alice"),
                        _ => {
                            store
                                .apply(&[AuthRecordMutation::delete(
                                    key(1),
                                    RecordCondition::Revision(revision),
                                )])
                                .unwrap();
                            return;
                        }
                    }
                    store
                        .save(&key(1), &records::encode(&row).unwrap())
                        .unwrap();
                }),
            ));
            let count = match case {
                0 => auth.revoke_stale_sts_sessions_for_user(ISSUER, "acme", "alice", 5)?,
                _ => auth.revoke_sts_sessions_for_user(ISSUER, "acme", "alice")?,
            };
            assert_eq!(count, 0);
            assert!(table.before_credential.lock().is_none());
            if case == 2 {
                assert!(auth.records.load(&key(1))?.is_none());
            } else {
                assert!(!revoked(&auth, 1)?);
            }
        }
        assert_eq!(load_remote_epoch(&auth.records)?, epoch + 3);
        Ok(())
    }

    #[tokio::test]
    async fn activation_denies_previous_credentials_without_scanning_or_rewriting() -> Result<()> {
        let table = Arc::new(crate::test_support::CountingMemTable::default());
        let client = table.into_client();
        let writer = Authority::new(client.clone(), Config::new(ISSUER)?).await?;
        seed_revocation_role(&writer);
        let reader = Authority::new(client.clone(), Config::new(ISSUER)?).await?;
        let issued = alice();
        let input = || sts::VerifiedWebIdentityInput {
            identity: issued.identity.clone(),
            token_exp: 4_000_000_000,
            email_verified: None,
            role_arn: ROLE,
            session_name: "previous",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        };
        let access = writer
            .issue_verified_web_identity(input())
            .await?
            .credentials
            .access_key_id;
        assert!(writer.signing_session(&access).await?.is_some());
        let credential = sts::key(&access)?;
        let original = writer.records.load(&credential)?.unwrap();
        let epoch = writer.local_revocation_epoch();
        let mut service = alice();
        service.identity.provider = IdentityProvider::Local;
        writer.records.save(&key(2), &records::encode(&service)?)?;
        let queries = table.query_calls.load(Ordering::Relaxed);
        writer.activate_local_idp_issuer(&format!(" {ISSUER}/ "))?;
        assert_eq!(table.query_calls.load(Ordering::Relaxed), queries);
        assert!(
            reader
                .is_ambiguous_local_idp_identity_live(&issued.identity)
                .await?
        );
        let restarted = Authority::new(client, Config::new(ISSUER)?).await?;
        for auth in [&writer, &reader, &restarted] {
            assert!(auth.is_ambiguous_local_idp_identity(&issued.identity));
            assert!(matches!(
                auth.issue_verified_web_identity(input()).await,
                Err(Error::Unauthorized)
            ));
            assert!(
                auth.is_ambiguous_local_idp_identity_live(&issued.identity)
                    .await?
            );
            assert!(!auth.is_ambiguous_local_idp_identity(&service.identity));
            assert!(
                !auth
                    .is_ambiguous_local_idp_identity_live(&service.identity)
                    .await?
            );
            for freshness in [
                VerificationFreshness::LiveControlPlane,
                VerificationFreshness::CachedDataPlane,
            ] {
                assert!(
                    auth.signing_session_with_freshness(&access, freshness)
                        .await?
                        .is_none()
                );
            }
        }
        restarted.activate_local_idp_issuer(ISSUER)?;
        assert_eq!(load_remote_epoch(&reader.records)?, epoch + 1);
        assert_eq!(reader.records.load(&credential)?, Some(original));
        assert!(!revoked(&reader, 2)?);
        let registry: serde_json::Value = records::decode(
            &reader
                .records
                .load(super::local_idp::LOCAL_IDP_ISSUERS_KEY)?
                .unwrap(),
        )?;
        assert_eq!(registry, serde_json::json!({"issuers":[ISSUER]}));
        Ok(())
    }
}
