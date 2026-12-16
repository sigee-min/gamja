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
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, KeyScalar, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionRange, PlatformTableClient, PlatformTableEnsurePort,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use http::Method;
use http_body_util::BodyExt;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const ROLE: &str = "arn:aws:iam::123456789012:role/revocation-tester";
const SCIM_BEARER: &str = "scim-test-static-bearer-token-0123456789";

fn seed_revocation_role(auth: &Authority) {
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
                name: "revocation-tester".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":["alice","bob"]}}}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","iam:CreateAccessKey","iam:PassRole"],"Resource":"*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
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
        Some(serde_json::json!({
            "userName": "alice",
            "active": true
        })),
    )
    .await;
    assert_eq!(status, 201);
    let user_id = created_user["id"].as_str().unwrap().to_owned();

    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "sess-alice",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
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
    let sa = console
        .create_static_key(
            &alice_session.cookie,
            &alice_session.csrf_token,
            CreateStaticKeyRequest {
                name: "alice-sa".into(),
                description: "workload".into(),
                namespace: None,
                role_arn: Some(ROLE.into()),
                policy_json: None,
                expires_at: None,
            },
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

    // Gateway detects epoch advance in O(1), invalidates its cache, and immediately rejects both credentials!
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
            CreateStaticKeyRequest {
                name: "alice-sa-2".into(),
                description: "workload-2".into(),
                namespace: None,
                role_arn: Some(ROLE.into()),
                policy_json: None,
                expires_at: None,
            },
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

    // 5. A suspension permanently invalidates the old STS generation, even after
    // reactivation. Issue and warm a fresh session, then test explicit revocation.
    assert!(gateway.signing_session(&sts_ak).await?.is_none());
    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let fresh_sts_ak = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "sess-alice-reactivated",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;
    assert!(gateway.signing_session(&fresh_sts_ak).await?.is_some());
    console
        .revoke(&admin.cookie, &admin.csrf_token, &fresh_sts_ak)
        .await?;
    assert!(gateway.sync_revocation_epoch()?);
    assert!(gateway.signing_session(&fresh_sts_ak).await?.is_none());

    // 6. SCIM user deletion and SCIM group deletion both bump the revocation epoch.
    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("bob", &[]))
        .await?;
    let sts_bob = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "sess-bob",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;
    let (g_status, created_grp) = scim_call(
        &console,
        Method::POST,
        "/scim/v2/Groups",
        Some(serde_json::json!({
            "displayName": "finance",
            "members": [{ "value": user_id }]
        })),
    )
    .await;
    assert_eq!(g_status, 201);
    let group_id = created_grp["id"].as_str().unwrap().to_owned();
    let (del_g_status, _) = scim_call(
        &console,
        Method::DELETE,
        &format!("/scim/v2/Groups/{group_id}"),
        None,
    )
    .await;
    assert_eq!(del_g_status, 204);
    assert!(gateway.sync_revocation_epoch()?);

    assert!(gateway.signing_session(&sts_bob).await?.is_some());
    let (del_u_status, _) = scim_call(
        &console,
        Method::DELETE,
        &format!("/scim/v2/Users/{user_id}"),
        None,
    )
    .await;
    assert_eq!(del_u_status, 204);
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

type BeforeCredential = (String, Box<dyn FnOnce() + Send>);

struct ConflictInjectingTable {
    before_credential: parking_lot::Mutex<Option<BeforeCredential>>,
    inner: MemTable,
    conflicts_remaining: AtomicUsize,
}

impl ConflictInjectingTable {
    fn new(conflicts: usize) -> Self {
        Self {
            inner: MemTable::new(),
            conflicts_remaining: AtomicUsize::new(conflicts),
            before_credential: parking_lot::Mutex::new(None),
        }
    }
}

impl TablePort for ConflictInjectingTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let touches_epoch = req.items.iter().any(|action| match action.as_ref() {
            TransactWriteAction::Put { item, .. } => {
                matches!(item.get("sk"), Some(contracts::table::AttributeValue::S(s)) if s == "revocation_epoch")
            }
            TransactWriteAction::Delete { key, .. } => {
                matches!(key.sk, Some(KeyScalar::String(ref s)) if s == "revocation_epoch")
            }
            _ => false,
        });
        for action in &req.items {
            if let TransactWriteAction::Put { item, .. } = action.as_ref()
                && let Some(contracts::table::AttributeValue::S(key)) = item.get("full_key")
                && key.starts_with(crate::sts::CREDENTIAL_PREFIX)
            {
                assert!(touches_epoch, "credential and epoch must commit together");
                let hook = self
                    .before_credential
                    .lock()
                    .take_if(|(target, _)| target == key);
                if let Some((_, run)) = hook {
                    run();
                }
            }
        }
        if touches_epoch {
            let prev = self.conflicts_remaining.load(Ordering::Acquire);
            if prev > 0
                && self
                    .conflicts_remaining
                    .compare_exchange(prev, prev - 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                return Err(Error::Conflict("injected epoch CAS conflict".into()));
            }
        }
        self.inner.transact_write(req)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.table_metrics(table_id)
    }
}

impl PartitionDirectoryPort for ConflictInjectingTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
}

impl PlatformTableEnsurePort for ConflictInjectingTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

#[test]
fn bump_revocation_epoch_fails_closed_on_cas_exhaustion_without_regressing_epoch() -> Result<()> {
    use crate::table_store::AuthTableKind;
    // Bounded CAS retry succeeds when conflicts < DEFAULT_CAS_RETRIES.
    let raw_retry = Arc::new(ConflictInjectingTable::new(3));
    let store_retry = AuthTable::new(
        PlatformTableClient::from_unified(Arc::clone(&raw_retry)),
        AuthTableKind::Sessions,
    );
    let next = bump_revocation_epoch_in_store(&store_retry, 0)?;
    assert_eq!(next, 1);
    assert_eq!(raw_retry.conflicts_remaining.load(Ordering::Acquire), 0);

    // When CAS conflicts exhaust DEFAULT_CAS_RETRIES, fail closed with ResourceExhausted
    // and never overwrite or regress an already-higher remote epoch.
    let raw_exhausted = Arc::new(ConflictInjectingTable::new(DEFAULT_CAS_RETRIES + 2));
    let store_exhausted = AuthTable::new(
        PlatformTableClient::from_unified(raw_exhausted),
        AuthTableKind::Sessions,
    );
    store_exhausted.save(AUTH_REVOCATION_EPOCH_KEY, &20u64.to_be_bytes())?;
    assert!(matches!(
        bump_revocation_epoch_in_store(&store_exhausted, 12),
        Err(Error::ResourceExhausted(_))
    ));
    let stored = store_exhausted.load(AUTH_REVOCATION_EPOCH_KEY)?.unwrap();
    assert_eq!(decode_epoch(&stored)?, 20);

    // Corrupted epoch bytes fail closed with Error::Corruption.
    store_exhausted.save(AUTH_REVOCATION_EPOCH_KEY, &[1, 2, 3, 4])?;
    assert!(matches!(
        bump_revocation_epoch_in_store(&store_exhausted, 20),
        Err(Error::Corruption(_))
    ));

    Ok(())
}

/// Toggleable failing `TablePort` wrapper for deterministic fail-closed tests.
struct ToggleFailTable {
    after_read: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    inner: MemTable,
    fail_reads: std::sync::atomic::AtomicBool,
    fail_table_reads: parking_lot::Mutex<Option<TableId>>,
    fail_inventory: std::sync::atomic::AtomicBool,
    fail_registry_reads: std::sync::atomic::AtomicBool,
    fail_delete_transact: std::sync::atomic::AtomicBool,
    non_consistent_or_gsi_queries: AtomicUsize,
}

impl ToggleFailTable {
    fn new() -> Self {
        Self {
            inner: MemTable::new(),
            after_read: parking_lot::Mutex::new(None),
            fail_reads: std::sync::atomic::AtomicBool::new(false),
            fail_table_reads: parking_lot::Mutex::new(None),
            fail_inventory: std::sync::atomic::AtomicBool::new(false),
            fail_registry_reads: std::sync::atomic::AtomicBool::new(false),
            fail_delete_transact: std::sync::atomic::AtomicBool::new(false),
            non_consistent_or_gsi_queries: AtomicUsize::new(0),
        }
    }

    fn set_fail_reads(&self, fail: bool) {
        self.fail_reads.store(fail, Ordering::Release);
    }

    fn set_fail_table_reads(&self, table_id: Option<TableId>) {
        *self.fail_table_reads.lock() = table_id;
    }

    fn set_fail_delete_transact(&self, fail: bool) {
        self.fail_delete_transact.store(fail, Ordering::Release);
    }

    fn reset_query_audit(&self) {
        self.non_consistent_or_gsi_queries
            .store(0, Ordering::Release);
    }

    fn non_consistent_or_gsi_queries(&self) -> usize {
        self.non_consistent_or_gsi_queries.load(Ordering::Acquire)
    }

    fn should_fail_read(&self, table_id: TableId) -> bool {
        self.fail_reads.load(Ordering::Acquire) || *self.fail_table_reads.lock() == Some(table_id)
    }
}

impl TablePort for ToggleFailTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        if self.should_fail_read(req.table_id)
            || (self.fail_registry_reads.load(Ordering::Acquire)
                && req.key.pk == KeyScalar::String("meta".into())
                && req.key.sk == Some(KeyScalar::String("local_idp_issuers".into())))
        {
            return Err(Error::backend_message("injected live read outage"));
        }
        if !req.consistent_read {
            self.non_consistent_or_gsi_queries
                .fetch_add(1, Ordering::AcqRel);
        }
        let reply = self.inner.get_item(req)?;
        let hook = self.after_read.lock().take();
        if let Some(hook) = hook {
            hook();
        }
        Ok(reply)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        if self.should_fail_read(req.table_id) {
            return Err(Error::backend_message("injected live query outage"));
        }
        if !req.consistent_read || req.index_name.is_some() {
            self.non_consistent_or_gsi_queries
                .fetch_add(1, Ordering::AcqRel);
        }
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        if self.fail_delete_transact.load(Ordering::Acquire)
            && req
                .items
                .iter()
                .any(|item| matches!(item.as_ref(), TransactWriteAction::Delete { .. }))
        {
            return Err(Error::backend_message("injected delete transact failure"));
        }
        self.inner.transact_write(req)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        if self.fail_inventory.load(Ordering::Acquire) {
            return Err(Error::corruption("missing table counters"));
        }
        self.inner.table_metrics(table_id)
    }
}

impl PartitionDirectoryPort for ToggleFailTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.inner.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, pk_bytes)
    }
}

impl PlatformTableEnsurePort for ToggleFailTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        self.inner.ensure_platform_tables(req)
    }
}

#[tokio::test]
async fn live_control_plane_rejects_revoked_static_key_sts_and_quarantine_at_t0() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let mem = Arc::new(MemTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&mem));
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    // Issue an STS session and a static key for alice.
    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "live-test",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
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

    // Revoke both on console WITHOUT syncing gateway's revocation epoch.
    console
        .revoke(&admin.cookie, &admin.csrf_token, &sts_ak)
        .await?;
    console
        .revoke_static_key(&admin.cookie, &admin.csrf_token, &static_ak)
        .await?;

    // LiveControlPlane must reject both immediately at t = 0ms (within cache TTL).
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none(),
        "LiveControlPlane must immediately reject revoked STS session"
    );
    assert!(
        gateway
            .signing_session_with_freshness(&static_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none(),
        "LiveControlPlane must immediately reject revoked static key"
    );

    // Insert a live quarantine record into `_gamja.shield.quarantine` WITHOUT syncing gateway.
    let spec = contracts::table::platform_specs::shield_quarantine_spec();
    let tid = mem
        .ensure_platform_tables(&EnsurePlatformTablesRequest { tables: vec![spec] })?
        .tables[0]
        .table_id;
    let rec: contracts::QuarantinedPrincipal = serde_json::from_value(serde_json::json!({
        "principal_id": "alice",
        "reason": "incident",
        "worm_lock_id": null,
        "incident_id": "inc-live-1",
        "quarantined_at_ms": 1000,
        "quarantined_by": "controller",
    }))
    .expect("valid quarantine record");
    mem.transact_write(&contracts::shield::put_quarantine_record_transact(
        tid, &rec, None,
    )?)?;
    assert!(
        !gateway.is_quarantined("alice"),
        "cached QuarantineSet should not yet know about alice"
    );
    assert!(
        gateway.check_quarantine_live(&["alice"], model::time::now_secs())?,
        "LiveControlPlane quarantine check must see new quarantine record at t = 0ms"
    );
    Ok(())
}

#[tokio::test]
async fn live_control_plane_fails_closed_on_store_error() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&raw));
    let auth = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&auth);

    let (identity, token_exp) = auth
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "fail-closed",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;

    // Ensure `_gamja.shield.quarantine` exists so `check_quarantine_live` reaches `get_item`.
    raw.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![contracts::table::platform_specs::shield_quarantine_spec()],
    })?;

    // Warm cache, then inject read failure.
    assert!(
        auth.signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    raw.set_fail_reads(true);

    // LiveControlPlane must fail closed rather than falling back to the warm cache.
    assert!(
        auth.signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await
            .is_err(),
        "LiveControlPlane must fail closed on store read error"
    );
    assert!(
        auth.check_quarantine_live(&["alice"], model::time::now_secs())
            .is_err(),
        "LiveControlPlane quarantine check must fail closed on store read error"
    );
    Ok(())
}

#[tokio::test]
async fn sync_fences_cold_oidc_loader_after_final_revision_read() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let table = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(table.clone());
    let auth = build_authority(client.clone(), &idp).await;
    auth.sync_revocation_epoch()?;
    auth.idp_oidc.invalidate();

    // Arm the second GetItem after the initial revision read. Its reply
    // is captured before the peer commits, but returned only after sync.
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

    let (identity, token_exp) = auth
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "dp-zero-rpc",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;

    // Warm caches (including the 3 capability queries' EffectiveSet entries).
    let session = auth
        .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
        .await?
        .expect("session");
    let principal = session.authz_principal().expect("principal").clone();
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

    // Steady-state CachedDataPlane calls must perform ZERO table reads.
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
    let caps = auth.authorizer().capabilities_with_freshness(
        &principal,
        &queries,
        VerificationFreshness::CachedDataPlane,
    )?;
    assert_eq!(caps.len(), 3);
    assert_eq!(
        store.get_calls(),
        0,
        "CachedDataPlane must perform 0 live get_item RPCs"
    );
    assert_eq!(
        store.read_calls(),
        0,
        "CachedDataPlane must perform 0 live table read RPCs"
    );

    // LiveControlPlane capabilities batch bypasses EffectiveSetCache (never mistaking a
    // cached-mode entry for a live generation) and resolves the authz epoch pair once per batch:
    // 2 epoch reads + 1 durable workload issuer revision check per batch
    // + 3 live role lookups + 1 S3 bucket policy lookup = 7.
    store.reset_read_counts();
    let live_caps = auth.authorizer().capabilities_with_freshness(
        &principal,
        &queries,
        VerificationFreshness::LiveControlPlane,
    )?;
    assert_eq!(live_caps.len(), 3);
    assert_eq!(
        store.get_calls(),
        7,
        "live capabilities must read epochs and issuer revision once per batch and bypass EffectiveSetCache"
    );

    // A peer can commit a pending revision and crash before bumping the epoch.
    // The next security sync must fence even a previously warm issuer.
    crate::oidc::IdpOidcStore::new(client, true).replace_all(&[], false)?;
    assert!(!auth.sync_revocation_epoch()?);
    assert!(!auth.authorizer().authorize(&principal, &req)?.is_allow());
    Ok(())
}

#[tokio::test]
async fn revoke_service_sts_credential_bumps_revocation_epoch_across_instances() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let mem = Arc::new(MemTable::new());
    let client = PlatformTableClient::from_unified(mem);
    let console = build_authority(client.clone(), &idp).await;
    let actor = ActorAuthority::root();
    console.authz_store().upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "123456789012".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    console.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "123456789012".into(),
            name: "svc-rev-role".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#.into(),
            attached_policies: vec![],
            inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#.into()),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    let gateway = build_authority(client.clone(), &idp).await;

    let creds = console
        .assume_role_as_service(
            "lambda.amazonaws.com",
            crate::sts::assume::AssumeRoleRequest {
                role_arn: "arn:aws:iam::123456789012:role/svc-rev-role",
                role_session_name: "svc-sess",
                duration_seconds: Some(900),
                policy_json: None,
                external_id: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            },
        )
        .await?
        .credentials;
    let ak = creds.access_key_id;

    // Warm gateway cache.
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );
    let epoch_before = console.local_revocation_epoch();

    // Revoke service STS credential on console.
    console
        .revoke_service_sts_credential("lambda.amazonaws.com", &ak)
        .await?;
    assert!(
        console.local_revocation_epoch() > epoch_before,
        "revoke_service_sts_credential must bump auth/revocation_epoch"
    );

    // Gateway LiveControlPlane rejects immediately at t = 0ms.
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none()
    );

    // After sync_revocation_epoch(), gateway CachedDataPlane also rejects without waiting for TTL.
    assert!(gateway.sync_revocation_epoch()?);
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_none()
    );
    Ok(())
}

#[tokio::test]
async fn live_scim_directory_check_is_strongly_consistent_and_fails_closed_independently()
-> Result<()> {
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&raw));
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    // Provision SCIM user with externalId = "alice", userName = "alice-login", email = "alice@example.test".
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

    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "scim-live",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;

    // Warm gateway caches while user is active.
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
    assert_eq!(
        raw.non_consistent_or_gsi_queries(),
        0,
        "LiveControlPlane directory check must never use eventually consistent or GSI queries"
    );

    // 2. Inject a read failure ONLY on `_gamja.idp.directory` while `_gamja.auth.sessions` succeeds.
    let dir_tid = client
        .resolve_readonly(&contracts::table::platform_specs::idp_directory_spec().name)?
        .expect("idp directory table id");
    raw.set_fail_table_reads(Some(dir_tid));
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await
            .is_err(),
        "directory read outage must fail closed independently of credential-row reads"
    );
    raw.set_fail_table_reads(None);

    // 3. Deactivate the SCIM user directly in `_gamja.idp.directory` WITHOUT revoking the STS row
    //    or invalidating gateway's ScimDirectoryCache. LiveControlPlane must immediately reject it.
    let (mut rec, rev) = console
        .idp_directory
        .get_user(&scim_user_id)?
        .expect("scim user");
    rec.active = false;
    console.idp_directory.update_user(&rec, &rev)?;

    raw.reset_query_audit();
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none(),
        "LiveControlPlane must immediately reject a freshly deactivated SCIM user even when STS row is unrevoked"
    );
    assert_eq!(raw.non_consistent_or_gsi_queries(), 0);
    Ok(())
}

#[tokio::test]
async fn authz_epoch_monotonic_under_concurrent_mutation_and_sync_and_live_bypasses_cached()
-> Result<()> {
    use crate::authz::AuthzRequest;

    let idp = MockOidcIdp::start().await;
    let mem = Arc::new(MemTable::new());
    let client = PlatformTableClient::from_unified(mem);
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "authz-gen",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;
    let principal = gateway
        .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
        .await?
        .expect("session")
        .authz_principal()
        .expect("principal")
        .clone();
    let req = AuthzRequest::new("s3:GetObject", "arn:aws:s3:::bucket/key");

    // Warm gateway's CachedDataPlane EffectiveSetCache with Allow.
    assert!(
        gateway
            .authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::CachedDataPlane)?
            .is_allow()
    );

    // Concurrent mutation + sync storm on console must never regress local_authz_epochs.
    let c_mut = Arc::clone(&console);
    let c_sync = Arc::clone(&console);
    let mut_handle = std::thread::spawn(move || {
        let actor = ActorAuthority::root();
        for i in 0..8 {
            let allow = i % 2 == 0;
            let effect = if allow { "Allow" } else { "Deny" };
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
            let (obs_pol, _) = c_mut.local_authz_epochs.load_pair();
            assert!(
                obs_pol >= committed,
                "local policy epoch {obs_pol} regressed below committed {committed}"
            );
        }
    });
    let sync_handle = std::thread::spawn(move || {
        let mut last = (0u64, 0u64);
        for _ in 0..32 {
            let _ = c_sync.sync_authz_epoch().unwrap();
            let cur = c_sync.local_authz_epochs.load_pair();
            assert!(
                cur.0 >= last.0 && cur.1 >= last.1,
                "sync_authz_epoch regressed local_authz_epochs from {last:?} to {cur:?}"
            );
            last = cur;
        }
    });
    mut_handle.join().unwrap();
    sync_handle.join().unwrap();

    // Final mutation ended with Deny (i = 7). Gateway has NOT synced yet, so its CachedDataPlane
    // cache still holds Allow — LiveControlPlane MUST immediately see Deny and never mistake the
    // cached-mode entry for a current live generation.
    assert!(
        !gateway
            .authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::LiveControlPlane)?
            .is_allow(),
        "LiveControlPlane must immediately reflect committed Deny without hitting CachedDataPlane entry"
    );

    // After sync_authz_epoch, CachedDataPlane also sees Deny.
    assert!(
        gateway.sync_authz_epoch()?,
        "sync_authz_epoch must not be suppressed after LiveControlPlane observed the newer policy epoch"
    );
    assert!(
        !gateway
            .authorizer()
            .authorize_with_freshness(&principal, &req, VerificationFreshness::CachedDataPlane)?
            .is_allow()
    );

    // Role-state change + signing-session cache regression:
    // Warm BOTH gateway and console signing-session caches while the role is enabled, then
    // disable the role on console, run a LiveControlPlane authorization on gateway (which
    // observes the new committed epoch), and prove that background sync STILL invalidates
    // gateway's AND console's signing-session caches rather than consuming the notification.
    let actor = ActorAuthority::root();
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
        &actor,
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

    // LiveControlPlane on gateway advances `local_authz_epochs` to the role-disable generation.
    let _ = gateway.authorizer().authorize_with_freshness(
        &principal,
        &req,
        VerificationFreshness::LiveControlPlane,
    )?;

    // Background sync MUST still observe the unapplied cache-invalidation boundary and clear
    // `sts_cache` so the disabled role's cached signing session is immediately rejected.
    assert!(
        gateway.sync_authz_epoch()?,
        "live authorization must not consume signing-session cache invalidation for role changes"
    );
    assert!(
        gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_none(),
        "gateway cached signing session must be invalidated after role disable + sync"
    );
    assert!(
        console.sync_authz_epoch()?,
        "local authz mutation must not consume console's own signing-session cache invalidation"
    );
    assert!(
        console
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_none(),
        "console cached signing session must be invalidated after local role disable + sync"
    );
    Ok(())
}

#[tokio::test]
async fn revoke_service_sts_credential_atomic_boundary_under_concurrent_refresh() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&raw));
    let console = build_authority(client.clone(), &idp).await;
    let actor = ActorAuthority::root();
    console.authz_store().upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "123456789012".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    console.authz_store().upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "123456789012".into(),
            name: "svc-atomic-role".into(),
            description: None,
            trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#.into(),
            attached_policies: vec![],
            inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#.into()),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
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

    // Warm gateway cache.
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_some()
    );

    // Inject failure on Phase 2 (row deletion) so Phase 1 (atomic `revoked = true` + epoch bump)
    // commits while the row is still present in storage — simulating a concurrent peer refresh
    // landing between epoch bump and row deletion.
    raw.set_fail_delete_transact(true);
    let err = console
        .revoke_service_sts_credential("lambda.amazonaws.com", &ak)
        .await;
    assert!(err.is_err(), "Phase 2 delete failure must surface error");

    // Concurrent peer sync observes the bumped epoch and refreshes its cache BEFORE deletion:
    // because `revoked = true` committed atomically with the epoch bump, the peer MUST reject it
    // and never re-cache it as active.
    assert!(gateway.sync_revocation_epoch()?);
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::CachedDataPlane)
            .await?
            .is_none(),
        "concurrent peer refresh after atomic Phase 1 must reject revoked service credential"
    );
    assert!(
        gateway
            .signing_session_with_freshness(&ak, VerificationFreshness::LiveControlPlane)
            .await?
            .is_none()
    );

    // Once transient delete error clears, retrying revoke_service_sts_credential reclaims the row.
    raw.set_fail_delete_transact(false);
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
    let raw = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&raw));
    let console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&console);
    let gateway = build_authority(client.clone(), &idp).await;

    let (identity, token_exp) = console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let creds = console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "live-q-test",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials;

    let now_secs = model::time::now_secs();
    let amz_date = {
        let rfc = model::time::format_rfc3339_utc(now_secs);
        // Convert `YYYY-MM-DDTHH:MM:SSZ` -> `YYYYMMDDTHHMMSSZ`.
        rfc.replace(['-', ':'], "")
    };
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

    // Baseline: unquarantined caller passes both verify_sigv4_session_live_at and authorize_with_freshness.
    let headers = sign_req();
    let (ak, session) = gateway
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
        .await?;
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

    // Write quarantine record for `principal.arn()` into `_gamja.shield.quarantine` WITHOUT syncing
    // gateway's local QuarantineSet.
    let q_spec = contracts::table::platform_specs::shield_quarantine_spec();
    let q_tid = raw
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![q_spec],
        })?
        .tables[0]
        .table_id;
    let rec: contracts::QuarantinedPrincipal = serde_json::from_value(serde_json::json!({
        "principal_id": principal.arn(),
        "reason": "incident",
        "worm_lock_id": null,
        "incident_id": "inc-live-boundary",
        "quarantined_at_ms": 1000,
        "quarantined_by": "controller",
    }))
    .expect("valid quarantine record");
    raw.transact_write(&contracts::shield::put_quarantine_record_transact(
        q_tid, &rec, None,
    )?)?;
    assert!(!gateway.is_quarantined(principal.arn()));

    // 1. Public `verify_sigv4_session_live_at` MUST reject the quarantined identity at t = 0ms.
    let headers_q = sign_req();
    assert!(
        gateway
            .verify_sigv4_session_live_at(
                SigV4Request {
                    method: "PUT",
                    path: "/bucket/key",
                    query: "",
                    headers: &headers_q,
                    body: b"payload",
                },
                "us-east-1",
                &["s3"],
                now_secs,
            )
            .await
            .is_err(),
        "verify_sigv4_session_live_at must enforce live quarantine"
    );

    // 2. Public `Authorizer::authorize_with_freshness(..., LiveControlPlane)` MUST deny with Quarantine.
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

    // 3. Inject storage read failure ONLY on `_gamja.shield.quarantine`: both public APIs MUST fail closed.
    raw.set_fail_table_reads(Some(q_tid));
    let headers_err = sign_req();
    assert!(
        gateway
            .verify_sigv4_session_live_at(
                SigV4Request {
                    method: "PUT",
                    path: "/bucket/key",
                    query: "",
                    headers: &headers_err,
                    body: b"payload",
                },
                "us-east-1",
                &["s3"],
                now_secs,
            )
            .await
            .is_err(),
        "verify_sigv4_session_live_at must fail closed on quarantine table read error"
    );
    assert!(
        gateway
            .authorizer()
            .authorize_with_freshness(
                &principal,
                &write_req,
                VerificationFreshness::LiveControlPlane,
            )
            .is_err(),
        "Authorizer::authorize_with_freshness(LiveControlPlane) must fail closed on quarantine table read error"
    );
    raw.set_fail_table_reads(None);
    Ok(())
}

#[tokio::test]
async fn live_scim_directory_lookup_rejects_unindexed_users_without_writes() -> Result<()> {
    use contracts::table::{AttributeValue, ReturnValues, platform_specs::idp_directory_spec};
    use std::collections::BTreeMap;

    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&raw));

    let dir_tid = client.ensure_table(&idp_directory_spec())?;
    let initial_console = build_authority(client.clone(), &idp).await;
    seed_revocation_role(&initial_console);
    let (identity, token_exp) = initial_console
        .verify_external_workload_token(&idp.sign_jwt("alice", &["devs"]))
        .await?;
    let sts_ak = initial_console
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: ROLE,
            session_name: "legacy-scim",
            duration_seconds: Some(900),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials
        .access_key_id;

    assert_eq!(raw.table_metrics(dir_tid)?.item_count, 0);
    raw.fail_inventory.store(true, Ordering::Release);
    assert!(matches!(
        initial_console
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await,
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        crate::scim::ensure_scim_lookup_index_ready(raw.as_ref(), dir_tid),
        Err(Error::Corruption(_))
    ));
    raw.fail_inventory.store(false, Ordering::Release);
    assert_eq!(raw.table_metrics(dir_tid)?.item_count, 0);
    // The next lookup must not reuse the previous empty inventory.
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
    raw.put_item(&PutItemReq {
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

    // Before writable restart, a read-only gateway MUST fail closed when lookup index
    //    completeness is not assured (never treat a missing lookup row as "active").
    let mut ro_cfg = crate::Config::new("https://auth.example.test")?;
    ro_cfg.network.allow_insecure_loopback = true;
    ro_cfg.providers.oidc = Some(idp.oidc_config());
    let ro_gateway = Authority::open_readonly(client.clone(), ro_cfg).await?;
    assert!(
        ro_gateway
            .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
            .await
            .is_err(),
        "LiveControlPlane must fail closed when SCIM lookup index completeness marker is absent"
    );

    raw.reset_query_audit();
    let restarted = build_authority(client, &idp).await;
    for authority in [&initial_console, &ro_gateway, &restarted] {
        assert!(
            authority
                .signing_session_with_freshness(&sts_ak, VerificationFreshness::LiveControlPlane)
                .await
                .is_err()
        );
    }
    assert!(crate::scim::ensure_scim_lookup_index_ready(raw.as_ref(), dir_tid).is_err());
    assert_eq!(raw.non_consistent_or_gsi_queries(), 0);
    assert_eq!(raw.table_metrics(dir_tid)?.item_count, 1);
    Ok(())
}

#[tokio::test]
async fn current_directory_survives_restart_and_transactional_updates() -> Result<()> {
    use contracts::table::{ReturnValues, TableKey, platform_specs::idp_directory_spec};
    let idp = MockOidcIdp::start().await;
    let raw = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(raw.clone());
    let console = build_authority(client.clone(), &idp).await;
    let (status, created) = scim_call(
        &console,
        Method::POST,
        "/scim/v2/Users",
        Some(serde_json::json!({"userName":"login","externalId":"alice","active":true})),
    )
    .await;
    assert_eq!(status, 201);
    let id = created["id"].as_str().unwrap();
    let dir_tid = client
        .resolve_readonly(&idp_directory_spec().name)?
        .unwrap();
    let identity = Identity {
        subject: "alice".into(),
        ..Default::default()
    };
    raw.reset_query_audit();
    let restarted = build_authority(client, &idp).await;
    let directory = &restarted.idp_directory;
    assert!(directory.lookup_user_live(&identity)?.unwrap().active);
    assert_eq!(raw.non_consistent_or_gsi_queries(), 0);
    // Ordinary updates still write every current key in the user transaction.
    raw.delete_item(&DeleteItemReq {
        table_id: dir_tid,
        key: TableKey {
            pk: KeyScalar::String("SCIM_LOOKUP#EXT#alice".into()),
            sk: Some(KeyScalar::String(id.into())),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let (mut rec, rev) = directory.get_user(id)?.unwrap();
    rec.active = false;
    directory.update_user(&rec, &rev)?;
    assert!(!directory.lookup_user_live(&identity)?.unwrap().active);
    let (_, rev) = directory.get_user(id)?.unwrap();
    directory.delete_user(id, &rev)?;
    assert!(directory.lookup_user_live(&identity)?.is_none());
    assert_eq!(raw.non_consistent_or_gsi_queries(), 0);
    Ok(())
}

#[tokio::test]
async fn revocation_sync_retries_registry_failure_at_the_same_epoch() -> Result<()> {
    let table = Arc::new(ToggleFailTable::new());
    let client = PlatformTableClient::from_unified(Arc::clone(&table));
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
            crate::identity::Identity {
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
                2 => row.identity.provider = crate::identity::IdentityProvider::Local,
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
        let table = Arc::new(ConflictInjectingTable::new(0));
        let client = PlatformTableClient::from_unified(table.clone());
        let auth = Authority::new(client, Config::new(ISSUER)?).await?;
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
        // All three suspension barriers advanced the epoch.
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
