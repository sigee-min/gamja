//! Deterministic WP2 tests for `AuthzStore`, 4-stage `Authorizer`, `DenialEmitter`,
//! `bootstrap`, STS tag persistence + 300s TTL + dual AWS/Gamja ARN, and `/auth/v1/authz/*` HTTP routes.

use super::*;
use crate::{
    Authority,
    sigv4::SigV4Request,
    sts::assume::AssumeRoleRequest,
    test_support::{CountingMemTable, MockOidcIdp, loopback_cfg, mem_tables, signed_sts_headers},
};
use contracts::table::PlatformTableClient;
use contracts::{
    authz::{
        AuthMethod, AuthenticatedPrincipalSpec, AuthzQuotas, ContextNeeds, Decision, DenyKind,
        DenyReason, Principal, PrincipalKind,
    },
    events::CloudEvent,
    security_shield::{QuarantineTarget, QuarantinedPrincipal},
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Bytes};
use model::{Error, Result, time::Clock};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use transport::http_client::{HttpClient, HttpRequest};

#[derive(Default)]
struct CountingStore {
    inner: Arc<CountingMemTable>,
}

impl CountingStore {
    fn list_calls(&self) -> usize {
        self.inner.list_calls()
    }
    fn reset_list_calls(&self) {
        self.inner.query_calls.store(0, Ordering::Release);
        self.inner.scan_calls.store(0, Ordering::Release);
    }
    fn client(&self) -> PlatformTableClient {
        self.inner.into_client()
    }
}

struct MockClock(AtomicU64);

impl MockClock {
    fn new(now_ms: u64) -> Self {
        Self(AtomicU64::new(now_ms))
    }
    fn set_ms(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::Release);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

fn s3_allow(resource: &str) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": resource}]
    })
    .to_string()
}

fn s3_res_allow(resource: &str) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": resource}]
    })
    .to_string()
}

fn trust_all_web(allow_tag_session: bool) -> String {
    let actions: Value = if allow_tag_session {
        json!([
            "sts:AssumeRoleWithWebIdentity",
            "sts:AssumeRole",
            "sts:TagSession"
        ])
    } else {
        json!(["sts:AssumeRoleWithWebIdentity", "sts:AssumeRole"])
    };
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": actions
        }]
    })
    .to_string()
}

#[test]
fn store_o1_quotas_and_cas_epoch_without_prefix_scan() -> Result<()> {
    let raw_store = Arc::new(CountingStore::default());
    let quotas = AuthzQuotas {
        max_namespaces: 2,
        max_policies_per_namespace: 2,
        max_roles_per_namespace: 2,
        ..AuthzQuotas::default()
    };
    let store = AuthzStore::new(raw_store.client(), quotas)?;
    let root = ActorAuthority::root();

    raw_store.reset_list_calls();
    let (_, e1) = store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "alpha".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let (_, e2) = store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "beta".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    assert_eq!(e2, e1 + 1);
    assert_eq!(store.namespace_count()?, 2);

    let quota_err = store
        .upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: "gamma".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap_err();
    assert!(matches!(quota_err, Error::ResourceExhausted(_)));

    // Updating existing namespace succeeds without consuming extra quota.
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "alpha".into(),
            display_name: Some("Alpha".into()),
            description: None,
            boundary_policy_json: None,
        },
    )?;

    // Policy & Role O(1) per-namespace quotas.
    for p in ["p1", "p2"] {
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "alpha".into(),
                name: p.into(),
                description: None,
                policy_json: s3_allow("arn:aws:s3:::b/*"),
            },
        )?;
    }
    assert!(matches!(
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "alpha".into(),
                name: "p3".into(),
                description: None,
                policy_json: s3_allow("arn:aws:s3:::b/*"),
            },
        ),
        Err(Error::ResourceExhausted(_))
    ));

    for r in ["r1", "r2"] {
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "alpha".into(),
                name: r.into(),
                description: None,
                trust_policy_json: trust_all_web(true),
                attached_policies: vec!["p1".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
    }
    assert!(matches!(
        store.upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "alpha".into(),
                name: "r3".into(),
                description: None,
                trust_policy_json: trust_all_web(true),
                attached_policies: vec![],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 600,
                allow_console_admin: false,
                enabled: true,
            },
        ),
        Err(Error::ResourceExhausted(_))
    ));
    // Delete frees slot and bumps epoch atomically.
    let del_epoch = store.delete_role(&root, "alpha", "r2")?;
    assert!(del_epoch > e2);
    assert_eq!(store.namespace_counts("alpha")?.unwrap().roles, 1);

    // ZERO StateStore::list() prefix scans happened across all quota/counter operations.
    assert_eq!(raw_store.list_calls(), 0);
    Ok(())
}

#[test]
fn store_cursor_pagination_and_dual_arn_resolution() -> Result<()> {
    let store = AuthzStore::new(mem_tables(), AuthzQuotas::default())?;
    let root = ActorAuthority::root();

    for ns in ["root", "alpha", "beta", "gamma"] {
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: ns.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }
    for pol in ["p-a", "p-b", "p-c"] {
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: "alpha".into(),
                name: pol.into(),
                description: None,
                policy_json: s3_allow("arn:aws:s3:::data/*"),
            },
        )?;
    }
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "alpha".into(),
            name: "worker".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec!["p-a".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3_600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "admin-role".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec![],
            inline_policy_json: Some(s3_allow("*")),
            permission_boundary: None,
            max_session_secs: 3_600,
            allow_console_admin: true,
            enabled: true,
        },
    )?;
    for b in ["b1", "b2", "b3"] {
        store.record_bucket_owner(b, "root", "1:1")?;
        store.put_resource_policy(
            &root,
            UpsertResourcePolicyInput {
                bucket: b.into(),
                authoring_namespace: "root".into(),
                policy_json: s3_res_allow(&format!("arn:aws:s3:::{b}/*")),
            },
        )?;
    }

    // Cursor-paginated namespaces (excludes child role/policy/meta keys cleanly).
    let p1 = store.list_namespaces(None, 2)?;
    let p2 = store.list_namespaces(p1.next_cursor.as_deref(), 2)?;
    assert_eq!(p1.items.len(), 2);
    assert_eq!(p2.items.len(), 2);
    assert!(p2.next_cursor.is_none());

    // Cursor-paginated policies, roles, and resource policies.
    let pol1 = store.list_policies("alpha", None, 2)?;
    let pol2 = store.list_policies("alpha", pol1.next_cursor.as_deref(), 2)?;
    assert_eq!(pol1.items.len(), 2);
    assert_eq!(pol2.items.len(), 1);

    let rp1 = store.list_resource_policies(None, 2)?;
    let rp2 = store.list_resource_policies(rp1.next_cursor.as_deref(), 2)?;
    assert_eq!(rp1.items.len(), 2);
    assert_eq!(rp2.items.len(), 1);

    // O(1) role resolution by dual AWS/Gamja ARN + 000000000000 alias.
    assert_eq!(
        store
            .resolve_role_by_arn("arn:aws:iam::alpha:role/worker")?
            .unwrap()
            .name,
        "worker"
    );
    assert_eq!(
        store
            .resolve_role_by_arn("arn:gamja:iam::alpha:role/worker")?
            .unwrap()
            .name,
        "worker"
    );
    assert_eq!(
        store
            .resolve_role_by_arn("arn:aws:iam::000000000000:role/admin-role")?
            .unwrap()
            .namespace,
        "root"
    );
    Ok(())
}

#[test]
fn delegation_authority_and_namespace_boundary_enforcement() -> Result<()> {
    let store = AuthzStore::new(mem_tables(), AuthzQuotas::default())?;
    let root = ActorAuthority::root();

    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "team-a".into(),
            display_name: None,
            description: None,
            boundary_policy_json: Some(s3_allow("arn:aws:s3:::team-a/*")),
        },
    )?;
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "team-b".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "root".into(),
            name: "shared-read-public".into(),
            description: None,
            policy_json: s3_allow("arn:aws:s3:::team-a/public/*"),
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "team-b".into(),
            name: "secret".into(),
            description: None,
            policy_json: s3_allow("*"),
        },
    )?;

    let store = Arc::new(store);
    let team_a_p = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::team-a:assumed-role/admin/s1".into(),
        namespace: "team-a".into(),
        userid: "a1".into(),
        role_name: Some("admin".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: Some("https://idp.test".into()),
        sub: Some("a1".into()),
        aud: vec![],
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
    let team_a_admin = ActorAuthority::from_principal(&team_a_p);
    // Non-root cannot alter boundary policy.
    assert!(matches!(
        store.upsert_namespace(
            &team_a_admin,
            UpsertNamespaceInput {
                namespace: "team-a".into(),
                display_name: Some("Team A".into()),
                description: None,
                boundary_policy_json: None,
            },
        ),
        Err(Error::Unauthorized)
    ));
    // Non-root cannot attach policies from team-b.
    assert!(matches!(
        store.upsert_role(
            &team_a_admin,
            UpsertRoleInput {
                namespace: "team-a".into(),
                name: "bad".into(),
                description: None,
                trust_policy_json: trust_all_web(false),
                attached_policies: vec!["team-b/secret".into()],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 600,
                allow_console_admin: false,
                enabled: true,
            },
        ),
        Err(Error::Unauthorized)
    ));
    // Non-root CAN attach own policy + root shared/* policy.
    store.upsert_policy(
        &team_a_admin,
        UpsertPolicyInput {
            namespace: "team-a".into(),
            name: "rw".into(),
            description: None,
            policy_json: s3_allow("*"),
        },
    )?;
    store.upsert_role(
        &team_a_admin,
        UpsertRoleInput {
            namespace: "team-a".into(),
            name: "good".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec!["rw".into(), "root/shared-read-public".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    // Authorizer respects authoring namespace boundary: team-a policy claiming `*` is bounded to `team-a/*`.
    let denials = Arc::new(DenialEmitter::new(Duration::from_secs(60), None));
    let authz = Authorizer::new(
        store,
        Arc::new(contracts::QuarantineSet::new()),
        denials,
        120_000,
        1 << 20,
    );
    let p = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::team-a:assumed-role/good/s1".into(),
        namespace: "team-a".into(),
        userid: "u1".into(),
        role_name: Some("good".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: Some("https://idp.test".into()),
        sub: Some("u1".into()),
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;
    assert_eq!(
        authz.authorize(
            &p,
            &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::team-a/k")
        )?,
        Decision::Allow
    );
    let boundary_deny = authz.authorize(
        &p,
        &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::other/k"),
    )?;
    assert_eq!(boundary_deny.deny_kind(), Some(DenyKind::AuthoringBoundary));
    assert!(boundary_deny.trace().is_some());
    Ok(())
}

#[tokio::test]
async fn startup_refuses_legacy_rbac_and_mapping_keys_fail_closed() -> Result<()> {
    use crate::table_store::{AuthTable, AuthTableKind};
    let st1 = mem_tables();
    drop(Authority::new(st1.clone(), loopback_cfg()).await?);
    AuthTable::new(st1.clone(), AuthTableKind::Policies).save("auth/v1/rbac/policy", br#"{}"#)?;
    let err1 = Authority::new(st1, loopback_cfg()).await.err().unwrap();
    assert!(matches!(err1, Error::InvalidArgument(_)), "{err1:?}");

    let st2 = mem_tables();
    drop(Authority::new(st2.clone(), loopback_cfg()).await?);
    AuthTable::new(st2.clone(), AuthTableKind::Policies)
        .save("auth/v1/mapping/old-role", br#"{}"#)?;
    let err2 = Authority::new(st2, loopback_cfg()).await.err().unwrap();
    assert!(matches!(err2, Error::InvalidArgument(_)), "{err2:?}");
    Ok(())
}

#[test]
fn authorizer_four_stages_rate_limited_denials_lazy_tags_explain_and_capabilities() -> Result<()> {
    let store = Arc::new(AuthzStore::new(mem_tables(), AuthzQuotas::default())?);
    let root = ActorAuthority::root();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "prod".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let tag_gated_policy = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": "arn:aws:s3:::res-bucket/*",
            "Condition": { "StringEquals": { "aws:ResourceTag/env": "prod" } }
        }]
    })
    .to_string();
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "prod".into(),
            name: "app".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec![],
            inline_policy_json: Some(tag_gated_policy),
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let emitted: Arc<Mutex<Vec<CloudEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let emitted_c = emitted.clone();
    let denials = Arc::new(DenialEmitter::new(
        Duration::from_secs(60),
        Some(Arc::new(move |evt| emitted_c.lock().push(evt))),
    ));
    let clock = Arc::new(MockClock::new(1_000_000));
    let quarantine = Arc::new(contracts::QuarantineSet::new());
    let rev_epoch = Arc::new(AtomicU64::new(5));
    let sync_ms = Arc::new(AtomicU64::new(1_000_000));
    let issuer_ok = Arc::new(AtomicUsize::new(1));
    let issuer_ok_c = issuer_ok.clone();

    let authorizer = Authorizer::new(store, quarantine.clone(), denials, 120_000, 1 << 20)
        .with_clock(clock.clone())
        .with_shared_epochs(sync_ms, rev_epoch.clone())
        .with_issuer_check(Arc::new(move |_| issuer_ok_c.load(Ordering::Acquire) == 1));

    let base_spec = AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:aws:sts::prod:assumed-role/app/s1".into(),
        namespace: "prod".into(),
        userid: "alice".into(),
        role_name: Some("app".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: Some("https://idp.example".into()),
        sub: Some("alice".into()),
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(2_000),
        revocation_epoch: Some(5),
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    };

    // Stage 1 failures -> Deny(Credential).
    let mut expired = base_spec.clone();
    expired.expires_at = Some(999);
    let d_expired = authorizer.authorize(
        &Principal::authenticated(expired)?,
        &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k"),
    )?;
    assert_eq!(d_expired.deny_kind(), Some(DenyKind::Credential));
    assert!(d_expired.trace().is_some());
    let mut stale_rev = base_spec.clone();
    stale_rev.revocation_epoch = Some(4);
    assert_eq!(
        authorizer
            .authorize(
                &Principal::authenticated(stale_rev)?,
                &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
            )?
            .deny_kind(),
        Some(DenyKind::Credential)
    );
    let mut scim_off = base_spec.clone();
    scim_off.scim_active = false;
    assert_eq!(
        authorizer
            .authorize(
                &Principal::authenticated(scim_off)?,
                &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
            )?
            .deny_kind(),
        Some(DenyKind::Credential)
    );
    let valid_p = Principal::authenticated(base_spec)?;
    issuer_ok.store(0, Ordering::Release);
    assert_eq!(
        authorizer
            .authorize(
                &valid_p,
                &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
            )?
            .deny_kind(),
        Some(DenyKind::Credential)
    );
    issuer_ok.store(1, Ordering::Release);

    // Stage 2 Quarantine.
    quarantine.quarantine(QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: "alice".into(),
            reason: "anomaly".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-1".into(),
        quarantined_at_ms: 100,
        quarantined_by: "test".into(),
    })?;
    let d_quarantine = authorizer.authorize(
        &valid_p,
        &AuthzRequest::new("s3:PutObject", "arn:aws:s3:::res-bucket/k"),
    )?;
    assert_eq!(d_quarantine.deny_kind(), Some(DenyKind::Quarantine));
    assert!(d_quarantine.trace().is_some());
    quarantine.unquarantine("alice");

    // Stage 3 Staleness > 120s.
    clock.set_ms(1_120_001);
    let d_stale = authorizer.authorize(
        &valid_p,
        &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k"),
    )?;
    assert_eq!(d_stale.deny_kind(), Some(DenyKind::Staleness));
    assert!(d_stale.trace().is_some());
    authorizer.record_security_sync();

    // Rate limit check on identical denials: multiple Credential/Staleness denies above deduplicated cleanly.
    let count_before = emitted.lock().len();
    assert_eq!(
        authorizer
            .authorize(
                &valid_p,
                &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
            )?
            .deny_kind(),
        Some(DenyKind::ImplicitDeny)
    );
    assert_eq!(
        authorizer
            .authorize(
                &valid_p,
                &AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k")
            )?
            .deny_kind(),
        Some(DenyKind::ImplicitDeny)
    );
    assert_eq!(emitted.lock().len(), count_before + 1);
    assert_eq!(
        emitted.lock().last().unwrap().event_type,
        "io.gamja.authz.denied"
    );

    // Two-phase lazy resource tags via `needs(...)` callback.
    let loader_calls = AtomicUsize::new(0);
    let loader = |n: &ContextNeeds| -> Result<LazyResourceContext> {
        loader_calls.fetch_add(1, Ordering::AcqRel);
        assert!(n.needs_resource_tags);
        let mut rtags = BTreeMap::new();
        rtags.insert("env".into(), "prod".into());
        Ok(LazyResourceContext {
            resource_tags: rtags,
            ..Default::default()
        })
    };
    let mut req = AuthzRequest::new("s3:GetObject", "arn:aws:s3:::res-bucket/k");
    req.tag_loader = Some(&loader);
    assert_eq!(authorizer.authorize(&valid_p, &req)?, Decision::Allow);
    assert_eq!(loader_calls.load(Ordering::Acquire), 1);

    // Explain + Capabilities (<= 256).
    let explained = authorizer.explain(&valid_p, &req)?;
    assert_eq!(explained.decision, Decision::Allow);
    assert!(!explained.sources.is_empty());

    let caps = authorizer.capabilities(
        &valid_p,
        &[
            req.clone(),
            AuthzRequest::new("s3:DeleteObject", "arn:aws:s3:::res-bucket/k"),
        ],
    )?;
    assert_eq!(caps[0].decision, Decision::Allow);
    assert_eq!(caps[1].decision, Decision::Deny(DenyReason::IMPLICIT_DENY));
    Ok(())
}

#[tokio::test]
async fn web_identity_oidc_tags_300s_ttl_dual_arn_tag_session_and_sigv4_chaining() -> Result<()> {
    let idp = MockOidcIdp::start().await;
    let state = mem_tables();
    let mut cfg = loopback_cfg();
    cfg.providers.oidc = Some(idp.oidc_config_for("sts-client"));
    cfg.providers
        .claim_to_tag
        .insert("department".into(), "dept".into());
    cfg.providers.claim_capture = vec!["groups".into()];

    let auth = Authority::new(state.clone(), cfg).await?;
    let root = ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "eng".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    auth.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "eng".into(),
            name: "tenant-s3".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::data/${aws:PrincipalTag/tenant_id}/*",
                        "Condition": { "StringEquals": { "aws:PrincipalTag/dept": "platform" } }
                    },
                    {
                        "Effect": "Allow",
                        "Action": "sts:AssumeRole",
                        "Resource": "arn:gamja:iam::eng:role/hop2"
                    }
                ]
            })
            .to_string(),
        },
    )?;
    auth.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "eng".into(),
            name: "hop2-pol".into(),
            description: None,
            policy_json: s3_allow("arn:aws:s3:::data/${aws:PrincipalTag/tenant_id}/*"),
        },
    )?;
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "eng".into(),
            name: "deployer".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec!["tenant-s3".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "eng".into(),
            name: "taggable".into(),
            description: None,
            trust_policy_json: trust_all_web(true),
            attached_policies: vec!["tenant-s3".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "eng".into(),
            name: "hop2".into(),
            description: None,
            trust_policy_json: trust_all_web(true),
            attached_policies: vec!["hop2-pol".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let now = idp.now_secs();
    let jwt = idp.sign_claims(&json!({
        "iss": idp.issuer,
        "sub": "deploy-bot",
        "aud": "sts-client",
        "iat": now - 1,
        "exp": now + 900,
        "groups": ["release"],
        "department": "platform",
        "https://aws.amazon.com/source_identity": "ci-run-42",
        "https://aws.amazon.com/tags": {
            "principal_tags": { "tenant_id": "acme" },
            "transitive_tag_keys": ["tenant_id"]
        }
    }));

    // 1. 299s rejected, 300s accepted, > role.max_session_secs (600) clamped to 600s!
    let (identity, token_exp) = auth.verify_external_workload_token(&jwt).await?;
    assert!(matches!(
        auth.issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity: identity.clone(),
            token_exp,
            email_verified: None,
            role_arn: "arn:aws:iam::eng:role/deployer",
            session_name: "s-short",
            duration_seconds: Some(299),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await,
        Err(Error::InvalidArgument(_))
    ));
    let c_clamped = auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity: identity.clone(),
            token_exp,
            email_verified: None,
            role_arn: "arn:aws:iam::eng:role/deployer",
            session_name: "s-300",
            duration_seconds: Some(1_200),
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials;
    assert!(c_clamped.expiration <= now + 601);

    // 2. Evict StsSessionCache to prove `Issued` persists tags/claims/source_identity cleanly!
    auth.sts_cache.invalidate_all();
    assert!(
        auth.authorize(
            &c_clamped.access_key_id,
            Some(&c_clamped.session_token),
            "s3:GetObject",
            "arn:aws:s3:::data/acme/report.json"
        )
        .await?
    );
    assert!(
        !auth
            .authorize(
                &c_clamped.access_key_id,
                Some(&c_clamped.session_token),
                "s3:GetObject",
                "arn:aws:s3:::data/evil/report.json"
            )
            .await?
    );
    let sess = auth
        .signing_session(&c_clamped.access_key_id)
        .await?
        .unwrap();
    let ap = sess.authz_principal().unwrap();
    assert_eq!(ap.source_identity(), Some("ci-run-42"));
    assert_eq!(ap.tags().get("tenant_id").map(String::as_str), Some("acme"));
    assert_eq!(ap.tags().get("dept").map(String::as_str), Some("platform"));

    // 3. Explicit STS `Tags` fail-closed on `deployer` (no `sts:TagSession`) & succeed on `taggable`.
    let explicit_tags = vec![("env".to_owned(), "stage".to_owned())];
    assert!(matches!(
        auth.issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity: identity.clone(),
            token_exp,
            email_verified: None,
            role_arn: "arn:gamja:iam::eng:role/deployer",
            session_name: "s-notag",
            duration_seconds: Some(300),
            session_policy_json: None,
            tags: &explicit_tags,
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await,
        Err(Error::Unauthorized)
    ));
    let tagged = auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: "arn:gamja:iam::eng:role/taggable",
            session_name: "gamja-sess",
            duration_seconds: Some(300),
            session_policy_json: None,
            tags: &explicit_tags,
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials;
    assert!(crate::sts::is_sts_access_key(&tagged.access_key_id));
    let tagged_sess = auth.signing_session(&tagged.access_key_id).await?.unwrap();
    assert_eq!(
        tagged_sess.authz_principal().unwrap().arn(),
        "arn:gamja:sts::eng:assumed-role/taggable/gamja-sess"
    );

    // 4. SigV4 AssumeRole chaining propagates transitive `tenant_id` & `source_identity`, drops non-transitive `dept`.
    let sigv4_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRole")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", "arn:gamja:iam::eng:role/hop2")
        .append_pair("RoleSessionName", "hop2-sess")
        .finish()
        .into_bytes();
    let hdrs = signed_sts_headers(
        &c_clamped.access_key_id,
        c_clamped.secret_access_key.expose_secret(),
        Some(&c_clamped.session_token),
        &sigv4_body,
    );
    let (caller_ak, caller_sess) = auth
        .verify_sigv4_session(
            SigV4Request {
                method: "POST",
                path: "/sts",
                query: "",
                headers: &hdrs,
                body: &sigv4_body,
            },
            "us-east-1",
            &["sts"],
        )
        .await
        .map_err(|_| Error::Unauthorized)?;
    let chained = auth
        .assume_role_with_session(
            &caller_ak,
            &caller_sess,
            AssumeRoleRequest {
                role_arn: "arn:gamja:iam::eng:role/hop2",
                role_session_name: "hop2-sess",
                duration_seconds: Some(300),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(
        chained.assumed_role_arn,
        "arn:gamja:sts::eng:assumed-role/hop2/hop2-sess"
    );
    let chained_sess = auth
        .signing_session(&chained.credentials.access_key_id)
        .await?
        .unwrap();
    let cp = chained_sess.authz_principal().unwrap();
    assert_eq!(cp.source_identity(), Some("ci-run-42"));
    assert_eq!(cp.tags().get("tenant_id").map(String::as_str), Some("acme"));
    assert!(!cp.tags().contains_key("dept"));
    assert!(chained_sess.allows("s3:GetObject", "arn:aws:s3:::data/acme/file")?);
    Ok(())
}

#[test]
fn bootstrap_yaml_idempotent_with_epoch_stamping() -> Result<()> {
    let tmp_dir = tempfile::tempdir()?;
    let tmp_path = tmp_dir.path().join("authz_bootstrap.yaml");
    model::fs::atomic_write(
        &tmp_path,
        br#"
namespaces:
  - namespace: data
    display_name: Data
policies:
  - namespace: data
    name: ro
    policy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action: "s3:GetObject"
          Resource: "arn:aws:s3:::pub/*"
  - namespace: data
    name: scope
    policy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Action: "s3:GetObject"
          Resource: "arn:aws:s3:::pub/scoped/*"
roles:
  - namespace: data
    name: reader
    trust_policy:
      Version: "2012-10-17"
      Statement:
        - Effect: Allow
          Principal: "*"
          Action: "sts:AssumeRoleWithWebIdentity"
    attached_policies:
      - scope
      - ro
    permission_boundary: ro
"#,
        None,
    )?;
    let table = Arc::new(CountingMemTable::default());
    let store = AuthzStore::new(table.into_client(), AuthzQuotas::default())?;
    let root = ActorAuthority::root();
    let r1 = bootstrap_from_file(&store, &tmp_path)?;
    let original = store.get_role("data", "reader")?.unwrap();
    assert!(r1.epoch > 0);
    assert_eq!(r1.roles_applied, 1);
    assert_eq!(original.attached_policies, ["data/scope", "data/ro"]);
    assert_eq!(original.permission_boundary.as_deref(), Some("data/ro"));

    // Arm the write failure hooks: even an attempted durable write must fail the test.
    table.fail_next_write.store(true, Ordering::SeqCst);
    table.fail_next_transact.store(true, Ordering::SeqCst);
    let identical = bootstrap_from_file(&store, &tmp_path)?;

    let mut equivalent = AuthzManifest::from_file(&tmp_path)?;
    equivalent.roles[0].attached_policies = vec![
        " data/scope ".into(),
        "arn:gamja:iam::data:policy/ro".into(),
        "arn:aws:iam::data:policy/scope".into(),
        "ro".into(),
    ];
    equivalent.roles[0].permission_boundary = Some("arn:aws:iam::data:policy/ro".into());
    let data_admin = ActorAuthority {
        caller_namespace: "data".into(),
        is_root_admin: false,
    };
    let canonical = apply_manifest(&store, &data_admin, equivalent.clone())?;
    equivalent.roles[0].attached_policies = ["scope", "ro"]
        .into_iter()
        .cycle()
        .take(MAX_ATTACHED_POLICIES)
        .map(str::to_owned)
        .collect();
    let at_limit = apply_manifest(&store, &root, equivalent.clone())?;

    for report in [identical, canonical, at_limit] {
        assert_eq!(report.epoch, r1.epoch);
        assert_eq!(report.roles_applied, 0);
        assert_eq!(report.skipped_unchanged, 4);
    }
    assert_eq!(store.epoch()?, r1.epoch);
    assert_eq!(store.get_role("data", "reader")?.unwrap(), original);
    assert!(table.fail_next_write.swap(false, Ordering::SeqCst));
    assert!(table.fail_next_transact.swap(false, Ordering::SeqCst));

    // A real attachment change and a real boundary change must each write and bump the epoch.
    equivalent.roles[0].attached_policies = vec![" ro ".into()];
    let attachment_changed = apply_manifest(&store, &root, equivalent.clone())?;
    assert_eq!(attachment_changed.roles_applied, 1);
    assert_eq!(attachment_changed.epoch, r1.epoch + 1);
    let attached = store.get_role("data", "reader")?.unwrap();
    assert_eq!(attached.attached_policies, ["data/ro"]);
    assert_eq!(attached.permission_boundary, original.permission_boundary);

    equivalent.roles[0].permission_boundary = Some("scope".into());
    let boundary_changed = apply_manifest(&store, &root, equivalent.clone())?;
    assert_eq!(boundary_changed.roles_applied, 1);
    assert_eq!(boundary_changed.epoch, attachment_changed.epoch + 1);
    let bounded = store.get_role("data", "reader")?.unwrap();
    assert_eq!(bounded.attached_policies, attached.attached_policies);
    assert_eq!(bounded.permission_boundary.as_deref(), Some("data/scope"));

    equivalent.roles[0].permission_boundary = None;
    let boundary_removed = apply_manifest(&store, &root, equivalent)?;
    assert_eq!(boundary_removed.roles_applied, 1);
    assert_eq!(boundary_removed.epoch, boundary_changed.epoch + 1);
    assert_eq!(
        store
            .get_role("data", "reader")?
            .unwrap()
            .permission_boundary,
        None
    );
    assert_eq!(store.epoch()?, boundary_removed.epoch);
    assert_eq!(store.namespace_count()?, 1);
    Ok(())
}

#[test]
fn bootstrap_role_ref_validation_before_noop() -> Result<()> {
    let table = Arc::new(CountingMemTable::default());
    let store = AuthzStore::new(table.into_client(), AuthzQuotas::default())?;
    let root = ActorAuthority::root();
    let role = ManifestRole {
        namespace: "data".into(),
        name: "reader".into(),
        description: None,
        trust_policy: PolicyDocInput::JsonString(trust_all_web(false)),
        attached_policies: vec!["root/private".into()],
        inline_policy: None,
        permission_boundary: Some("root/private".into()),
        max_session_secs: DEFAULT_SESSION_SECS,
        allow_console_admin: false,
        enabled: true,
    };
    let boundary_only = ManifestRole {
        name: "boundary-reader".into(),
        attached_policies: vec![],
        ..role.clone()
    };
    apply_manifest(
        &store,
        &root,
        AuthzManifest {
            policies: vec![ManifestPolicy {
                namespace: "root".into(),
                name: "private".into(),
                description: None,
                policy: PolicyDocInput::JsonString(s3_allow("arn:aws:s3:::pub/*")),
            }],
            roles: vec![role.clone(), boundary_only.clone()],
            ..Default::default()
        },
    )?;
    let original = store.get_role("data", "reader")?.unwrap();
    let original_boundary = store.get_role("data", "boundary-reader")?.unwrap();
    let epoch = store.epoch()?;
    let apply_role = |actor: &ActorAuthority, role: ManifestRole| {
        apply_manifest(
            &store,
            actor,
            AuthzManifest {
                roles: vec![role],
                ..Default::default()
            },
        )
    };

    table.fail_next_transact.store(true, Ordering::SeqCst);
    // The raw attachment limit is enforced even when all entries normalize to one reference.
    let mut invalid = role.clone();
    invalid.attached_policies = vec!["000000000000/private".into(); MAX_ATTACHED_POLICIES + 1];
    assert!(matches!(
        apply_role(&root, invalid),
        Err(Error::InvalidArgument(_))
    ));

    for reference in [" ", "root/missing"] {
        let mut invalid = role.clone();
        invalid.attached_policies = vec![reference.into()];
        assert!(matches!(
            apply_role(&root, invalid),
            Err(Error::InvalidArgument(_))
        ));
        let mut invalid = role.clone();
        invalid.permission_boundary = Some(reference.into());
        assert!(matches!(
            apply_role(&root, invalid),
            Err(Error::InvalidArgument(_))
        ));
    }

    // Equivalent references still have to satisfy delegation checks.
    let data_admin = ActorAuthority {
        caller_namespace: "data".into(),
        is_root_admin: false,
    };
    let mut equivalent = role.clone();
    equivalent.attached_policies = vec!["000000000000/private".into()];
    equivalent.permission_boundary = Some("arn:aws:iam::000000000000:policy/private".into());
    assert!(matches!(
        apply_role(&data_admin, equivalent),
        Err(Error::Unauthorized)
    ));
    let mut equivalent_boundary = boundary_only.clone();
    equivalent_boundary.permission_boundary = Some("000000000000/private".into());
    assert!(matches!(
        apply_role(&data_admin, equivalent_boundary.clone()),
        Err(Error::Unauthorized)
    ));
    assert_eq!(store.epoch()?, epoch);
    assert_eq!(store.get_role("data", "reader")?.unwrap(), original);
    assert_eq!(
        store.get_role("data", "boundary-reader")?.unwrap(),
        original_boundary
    );
    assert!(table.fail_next_transact.swap(false, Ordering::SeqCst));

    // A dangling but canonically equivalent reference cannot become a successful no-op.
    let deleted_epoch = store.delete_policy(&root, "root", "private")?;
    table.fail_next_transact.store(true, Ordering::SeqCst);
    let mut equivalent_attachment = role;
    equivalent_attachment.attached_policies = vec!["000000000000/private".into()];
    assert!(matches!(
        apply_role(&root, equivalent_attachment),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        apply_role(&root, equivalent_boundary),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(store.epoch()?, deleted_epoch);
    assert_eq!(store.get_role("data", "reader")?.unwrap(), original);
    assert_eq!(
        store.get_role("data", "boundary-reader")?.unwrap(),
        original_boundary
    );
    assert!(table.fail_next_transact.swap(false, Ordering::SeqCst));
    Ok(())
}

#[tokio::test]
async fn http_authz_routes_crud_lint_pagination_actions_explain_and_capabilities() -> Result<()> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = l.local_addr()?;
    drop(l);
    let base = format!("http://{addr}");
    let mut cfg = crate::Config::new(&base)?;
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Strong-Admin-Pass-9876!".into()));
    let auth = Authority::new(mem_tables(), cfg).await?;
    let srv = auth.clone().serve(addr).await?;
    let cli = HttpClient::new(Default::default())?;

    let login = cli
        .send(
            HttpRequest::post(format!("{base}/auth/local/login"))
                .header("origin", &base)?
                .json(&json!({"username":"admin","password":"Strong-Admin-Pass-9876!"}))?,
        )
        .await?;
    assert_eq!(login.status, 200);
    let cookie = login.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let sess: Value = login.json()?;
    let csrf = sess["csrf_token"].as_str().unwrap().to_owned();

    // 1. Create namespace & check actions catalog.
    let ns_put = cli
        .send(
            HttpRequest::put(format!("{base}/auth/v1/authz/namespaces/finance"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({"display_name":"Finance"}))?,
        )
        .await?;
    assert_eq!(ns_put.status, 200);

    let actions = cli
        .send(HttpRequest::get(format!("{base}/auth/v1/authz/actions")).header("cookie", &cookie)?)
        .await?;
    assert_eq!(actions.status, 200);
    let act_json: Value = actions.json()?;
    assert!(!act_json["actions"].as_array().unwrap().is_empty());

    // 2. Policy `?validate=true` rejects invalid IAM action lint error with 400.
    let bad_pol = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/policies/finance/bad?validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({
                "policy_json": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect":"Allow","Action":"unknownsvc:DoThing","Resource":"*"}]
                }
            }))?,
        )
        .await?;
    assert_eq!(bad_pol.status, 400);

    // Valid policies + role.
    for p in ["p1", "p2"] {
        let r = cli
            .send(
                HttpRequest::put(format!("{base}/auth/v1/authz/policies/finance/{p}?validate=true"))
                    .header("origin", &base)?
                    .header("cookie", &cookie)?
                    .header("x-csrf-token", &csrf)?
                    .json(&json!({
                        "policy_json": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::ledger/*"}]
                        }
                    }))?,
            )
            .await?;
        assert_eq!(r.status, 200);
    }
    let page1: Value = cli
        .send(
            HttpRequest::get(format!(
                "{base}/auth/v1/authz/policies?namespace=finance&limit=1"
            ))
            .header("cookie", &cookie)?,
        )
        .await?
        .json()?;
    assert_eq!(page1["items"].as_array().unwrap().len(), 1);
    let cursor = page1["next_cursor"].as_str().unwrap();
    let page2: Value = cli
        .send(
            HttpRequest::get(format!(
                "{base}/auth/v1/authz/policies?namespace=finance&limit=1&cursor={cursor}"
            ))
            .header("cookie", &cookie)?,
        )
        .await?
        .json()?;
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);

    let role_put = cli
        .send(
            HttpRequest::put(format!("{base}/auth/v1/authz/roles/finance/auditor"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({
                    "trust_policy_json": trust_all_web(false),
                    "attached_policies": ["p1"],
                    "max_session_secs": 300
                }))?,
        )
        .await?;
    assert_eq!(role_put.status, 200);

    // 3. Explain + Capabilities.
    let exp_resp: Value = cli
        .send(
            HttpRequest::post(format!("{base}/auth/v1/authz/explain"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({
                    "role_arn": "arn:gamja:iam::finance:role/auditor",
                    "action": "s3:GetObject",
                    "resource": "arn:aws:s3:::ledger/q1.csv"
                }))?,
        )
        .await?
        .json()?;
    assert_eq!(exp_resp["decision"], json!("allow"));

    let caps_resp: Value = cli
        .send(
            HttpRequest::post(format!("{base}/auth/v1/authz/capabilities"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({
                    "role_arn": "arn:gamja:iam::finance:role/auditor",
                    "checks": [
                        {"action":"s3:GetObject","resource":"arn:aws:s3:::ledger/q1.csv"},
                        {"action":"s3:DeleteObject","resource":"arn:aws:s3:::ledger/q1.csv"}
                    ]
                }))?,
        )
        .await?
        .json()?;
    assert_eq!(caps_resp["results"][0]["decision"], json!("allow"));
    assert_eq!(
        caps_resp["results"][1]["decision"]["deny"],
        json!("implicit_deny")
    );

    srv.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn http_authz_simulation_respects_canonical_action_and_resource_scope() -> Result<()> {
    use crate::{
        identity::{Identity, IdentityProvider},
        session::Principal as SessionPrincipal,
    };
    use contracts::iam_actions::{iam, s3};

    let idp = MockOidcIdp::start().await;
    let mut cfg = loopback_cfg();
    cfg.providers.oidc = Some(idp.oidc_config_for("simulation-client"));
    let origin = cfg.network.public_origin.origin().ascii_serialization();
    let auth = Authority::new(mem_tables(), cfg).await?;
    let root = ActorAuthority::root();
    auth.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "simulation".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let target = "arn:gamja:iam::simulation:role/simulation-target";
    let other = "arn:gamja:iam::simulation:role/simulation-reader";
    let resource = "arn:aws:s3:::ledger/q1.csv";
    let simulation_policy = |resource: &str| {
        json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": iam::SIMULATE_PRINCIPAL_POLICY,
                "Resource": resource
            }]
        })
        .to_string()
    };
    for (name, policy) in [
        ("simulation-reader", s3_allow(resource)),
        ("simulation-target", s3_allow(resource)),
        ("simulation-scoped", simulation_policy(target)),
        ("simulation-global", simulation_policy("*")),
    ] {
        auth.authz_store().upsert_role(
            &root,
            UpsertRoleInput {
                namespace: "simulation".into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust_all_web(false),
                attached_policies: vec![],
                inline_policy_json: Some(policy),
                permission_boundary: None,
                max_session_secs: 300,
                allow_console_admin: false,
                enabled: true,
            },
        )?;
    }

    let checks = json!([
        {"action": s3::GET_OBJECT, "resource": resource},
        {"action": s3::DELETE_OBJECT, "resource": resource}
    ]);
    let allowed_results = json!({"results": [
        {"action": s3::GET_OBJECT, "resource": resource, "decision": "allow"},
        {"action": s3::DELETE_OBJECT, "resource": resource, "decision": {"deny": "implicit_deny"}}
    ]});
    // Explain requires the action on `*`; explicit-role capabilities require it on
    // the target ARN. Omitting the role evaluates the caller without that grant.
    for (role, explain_allowed, target_allowed, other_allowed) in [
        ("simulation-reader", false, false, false),
        ("simulation-scoped", false, true, false),
        ("simulation-global", true, true, true),
    ] {
        let session = auth
            .create_session(SessionPrincipal::External {
                identity: Box::new(Identity {
                    provider: IdentityProvider::Oidc,
                    issuer: idp.issuer.clone(),
                    subject: role.into(),
                    ..Identity::default()
                }),
                role_arn: auth
                    .authz_store()
                    .get_role("simulation", role)?
                    .unwrap()
                    .arn(),
            })
            .await?;

        let cases = [
            (
                "explain",
                json!({"role_arn": target, "action": s3::GET_OBJECT, "resource": resource}),
                explain_allowed,
            ),
            (
                "capabilities",
                json!({"role_arn": target, "checks": checks}),
                target_allowed,
            ),
            (
                "capabilities",
                json!({"role_arn": other, "checks": checks}),
                other_allowed,
            ),
        ];
        for (route, body, allowed) in cases.into_iter().chain(
            (role == "simulation-reader")
                .then(|| ("capabilities", json!({"checks": checks}), true)),
        ) {
            let request = Request::post(format!("/auth/v1/authz/{route}"))
                .header("origin", &origin)
                .header("cookie", format!("gamja_session={}", session.cookie))
                .header("x-csrf-token", &session.csrf_token)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body.to_string())))
                .unwrap();
            let response = auth
                .handle_buffered_http_request(
                    request,
                    crate::http::front_door::FrontDoorTransport::direct_plaintext(
                        std::net::Ipv4Addr::LOCALHOST.into(),
                    ),
                )
                .await;
            assert_eq!(
                response.status().as_u16(),
                if allowed { 200 } else { 401 },
                "{role}: {route} {body}"
            );
            let response_body = response.into_body().collect().await.unwrap().to_bytes();
            if !allowed {
                assert_eq!(&response_body[..], b"request denied");
            } else {
                let reply: Value = serde_json::from_slice(&response_body).unwrap();
                if route == "explain" {
                    assert_eq!(reply["decision"], json!("allow"));
                    assert!(reply["sources"].is_array());
                    assert_eq!(reply["sources"][0]["policy_arn"], json!(target));
                    assert_eq!(reply["sources"][0]["hidden"], json!(true));
                    assert!(reply["sources"][0].get("statements").is_none());
                } else {
                    assert_eq!(reply, allowed_results);
                }
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn http_namespace_boundary_put_honors_dry_run_preview() -> Result<()> {
    let l = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = l.local_addr()?;
    drop(l);
    let base = format!("http://{addr}");
    let mut cfg = crate::Config::new(&base)?;
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Strong-Admin-Pass-9876!".into()));
    let auth = Authority::new(mem_tables(), cfg).await?;
    let srv = auth.clone().serve(addr).await?;
    let cli = HttpClient::new(Default::default())?;

    let login = cli
        .send(
            HttpRequest::post(format!("{base}/auth/local/login"))
                .header("origin", &base)?
                .json(&json!({"username":"admin","password":"Strong-Admin-Pass-9876!"}))?,
        )
        .await?;
    assert_eq!(login.status, 200);
    let cookie = login.headers["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let sess: Value = login.json()?;
    let csrf = sess["csrf_token"].as_str().unwrap().to_owned();

    // Create namespace without a boundary.
    let ns_put = cli
        .send(
            HttpRequest::put(format!("{base}/auth/v1/authz/namespaces/finance"))
                .header("origin", &base)?
                .header("cookie", &cookie)?
                .header("x-csrf-token", &csrf)?
                .json(&json!({"display_name":"Finance"}))?,
        )
        .await?;
    assert_eq!(ns_put.status, 200);

    let epoch_before = auth.authz_store().epoch()?;
    assert_eq!(
        auth.authz_store()
            .get_namespace("finance")?
            .unwrap()
            .boundary_policy_json,
        None
    );

    let boundary_v1 = json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::ledger/*"}]
    });

    // 1. Dry-run + validate preview returns lint diagnostics without writing or bumping epoch.
    let dry_valid = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/namespaces/finance/boundary?dry_run=true&validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({ "policy_json": boundary_v1 }))?,
        )
        .await?;
    assert_eq!(dry_valid.status, 200);
    let dry_body: Value = dry_valid.json()?;
    assert_eq!(dry_body["dry_run"], json!(true));
    assert_eq!(dry_body["namespace"], json!("finance"));
    assert_eq!(dry_body["lint"]["valid"], json!(true));
    assert_eq!(auth.authz_store().epoch()?, epoch_before);
    assert_eq!(
        auth.authz_store()
            .get_namespace("finance")?
            .unwrap()
            .boundary_policy_json,
        None
    );

    // 2. Dry-run without validate still skips persistence and returns lint: null.
    let dry_plain = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/namespaces/finance/boundary?dry_run=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({ "policy_json": boundary_v1 }))?,
        )
        .await?;
    assert_eq!(dry_plain.status, 200);
    let dry_plain_body: Value = dry_plain.json()?;
    assert_eq!(dry_plain_body["dry_run"], json!(true));
    assert_eq!(dry_plain_body["lint"], Value::Null);
    assert_eq!(auth.authz_store().epoch()?, epoch_before);
    assert_eq!(
        auth.authz_store()
            .get_namespace("finance")?
            .unwrap()
            .boundary_policy_json,
        None
    );

    // 3. Dry-run + validate rejects invalid policy with 400 and lint diagnostics, leaving state intact.
    let dry_invalid = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/namespaces/finance/boundary?dry_run=true&validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({
                "policy_json": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect":"Allow","Action":"unknownsvc:DoThing","Resource":"*"}]
                }
            }))?,
        )
        .await?;
    assert_eq!(dry_invalid.status, 400);
    let bad_body: Value = dry_invalid.json()?;
    assert_eq!(bad_body["lint"]["valid"], json!(false));
    assert_eq!(auth.authz_store().epoch()?, epoch_before);

    // 4. Normal committed PUT persists the boundary and advances the epoch.
    let commit = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/namespaces/finance/boundary?validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({ "policy_json": boundary_v1 }))?,
        )
        .await?;
    assert_eq!(commit.status, 200);
    let commit_body: Value = commit.json()?;
    assert_eq!(commit_body["lint"]["valid"], json!(true));
    let epoch_after_commit = auth.authz_store().epoch()?;
    assert_eq!(epoch_after_commit, epoch_before + 1);
    let stored_v1 = auth
        .authz_store()
        .get_namespace("finance")?
        .unwrap()
        .boundary_policy_json
        .expect("committed boundary must be stored");

    // 5. Dry-run update over an existing boundary leaves stored boundary and epoch unchanged.
    let boundary_v2 = json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::ledger"}]
    });
    let dry_overwrite = cli
        .send(
            HttpRequest::put(format!(
                "{base}/auth/v1/authz/namespaces/finance/boundary?dry_run=1&validate=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?
            .json(&json!({ "policy_json": boundary_v2 }))?,
        )
        .await?;
    assert_eq!(dry_overwrite.status, 200);
    assert_eq!(auth.authz_store().epoch()?, epoch_after_commit);
    assert_eq!(
        auth.authz_store()
            .get_namespace("finance")?
            .unwrap()
            .boundary_policy_json
            .as_deref(),
        Some(stored_v1.as_str())
    );

    // 6. Unsupported dry_run on DELETE is explicitly rejected without mutating state.
    let dry_delete = cli
        .send(
            HttpRequest::delete(format!(
                "{base}/auth/v1/authz/namespaces/finance/boundary?dry_run=true"
            ))
            .header("origin", &base)?
            .header("cookie", &cookie)?
            .header("x-csrf-token", &csrf)?,
        )
        .await?;
    assert_eq!(dry_delete.status, 400);
    assert_eq!(auth.authz_store().epoch()?, epoch_after_commit);
    assert_eq!(
        auth.authz_store()
            .get_namespace("finance")?
            .unwrap()
            .boundary_policy_json
            .as_deref(),
        Some(stored_v1.as_str())
    );

    srv.shutdown().await?;
    Ok(())
}

fn denial_test_principal(namespace: &str, userid: &str) -> Result<Principal> {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:aws:sts::{namespace}:assumed-role/reader/{userid}"),
        namespace: namespace.into(),
        userid: userid.into(),
        role_name: Some("reader".into()),
        role_session_name: Some(userid.into()),
        source_identity: None,
        issuer: Some("https://idp.example".into()),
        sub: Some(userid.into()),
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(2_000),
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

fn denial_test_authorizer(namespace: &str, emitter: Arc<DenialEmitter>) -> Result<Authorizer> {
    let store = Arc::new(AuthzStore::new(mem_tables(), AuthzQuotas::default())?);
    let root = ActorAuthority::root();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: namespace.into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: namespace.into(),
            name: "reader".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            attached_policies: vec![],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    Ok(Authorizer::new(
        store,
        Arc::new(contracts::QuarantineSet::new()),
        emitter,
        120_000,
        1 << 20,
    )
    .with_clock(Arc::new(MockClock::new(1_000_000))))
}

#[test]
fn denial_emitter_concurrent_identical_denials_emit_once_per_window() -> Result<()> {
    use std::sync::Barrier;

    let emitted = Arc::new(AtomicUsize::new(0));
    let emitted_cb = Arc::clone(&emitted);
    let emitter = Arc::new(DenialEmitter::with_clock(
        Duration::from_secs(60),
        Some(Arc::new(move |_ev: CloudEvent| {
            emitted_cb.fetch_add(1, Ordering::AcqRel);
        })),
        Arc::new(MockClock::new(1_000_000)),
    ));
    let principal = denial_test_principal("ns-denial", "alice")?;

    // 16 barrier-synchronized threads race on identical denials across 16 distinct keys;
    // each key must emit strictly once within the TTL window.
    let threads = 16usize;
    let rounds = 16usize;
    for round in 0..rounds {
        let action = format!("s3:GetObject#{round}");
        let barrier = Barrier::new(threads);
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(|| {
                    barrier.wait();
                    emitter.emit(
                        &principal,
                        &action,
                        "arn:aws:s3:::bucket/k",
                        &DenyReason::IMPLICIT_DENY,
                    );
                });
            }
        });
        assert_eq!(
            emitted.load(Ordering::Acquire),
            round + 1,
            "round {round} must emit at most once"
        );
    }

    // End-to-end Authorizer check: concurrent identical denials all return Deny while emitting once.
    let authz_emitted = Arc::new(AtomicUsize::new(0));
    let authz_emitted_cb = Arc::clone(&authz_emitted);
    let authorizer = denial_test_authorizer(
        "ns-denial",
        Arc::new(DenialEmitter::with_clock(
            Duration::from_secs(60),
            Some(Arc::new(move |_ev: CloudEvent| {
                authz_emitted_cb.fetch_add(1, Ordering::AcqRel);
            })),
            Arc::new(MockClock::new(1_000_000)),
        )),
    )?;

    let authz_barrier = Barrier::new(8);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                authz_barrier.wait();
                let decision = authorizer
                    .authorize(
                        &principal,
                        &AuthzRequest::new("s3:PutObject", "arn:aws:s3:::bucket/k"),
                    )
                    .expect("authorize must succeed");
                assert_eq!(decision.deny_kind(), Some(DenyKind::ImplicitDeny));
                assert!(decision.trace().is_some());
            });
        }
    });
    assert_eq!(authz_emitted.load(Ordering::Acquire), 1);
    Ok(())
}

#[test]
fn denial_emitter_without_sink_skips_limiter_mutation_and_preserves_denials() -> Result<()> {
    let emitter = Arc::new(DenialEmitter::with_clock(
        Duration::from_secs(60),
        None,
        Arc::new(MockClock::new(1_000_000)),
    ));
    let principal = denial_test_principal("ns-sinkless", "bob")?;

    for idx in 0..8 {
        emitter.emit(
            &principal,
            &format!("s3:GetObject#{idx}"),
            "arn:aws:s3:::bucket/k",
            &DenyReason::IMPLICIT_DENY,
        );
    }
    assert_eq!(emitter.limiter_len(), 0);

    let authorizer = denial_test_authorizer("ns-sinkless", Arc::clone(&emitter))?;
    let sinkless_deny = authorizer.authorize(
        &principal,
        &AuthzRequest::new("s3:DeleteObject", "arn:aws:s3:::bucket/k"),
    )?;
    assert_eq!(sinkless_deny.deny_kind(), Some(DenyKind::ImplicitDeny));
    assert!(sinkless_deny.trace().is_some());
    assert_eq!(emitter.limiter_len(), 0);
    Ok(())
}

#[test]
fn denial_emitter_invokes_sink_without_holding_cache_lock() -> Result<()> {
    let principal = denial_test_principal("ns-lockfree", "carol")?;

    let emitter_slot: Arc<Mutex<Option<Arc<DenialEmitter>>>> = Arc::new(Mutex::new(None));
    let emitter_slot_cb = Arc::clone(&emitter_slot);
    let principal_cb = principal.clone();
    let sink_calls = Arc::new(AtomicUsize::new(0));
    let sink_calls_cb = Arc::clone(&sink_calls);

    let emitter = Arc::new(DenialEmitter::with_clock(
        Duration::from_secs(60),
        Some(Arc::new(move |_ev: CloudEvent| {
            sink_calls_cb.fetch_add(1, Ordering::AcqRel);
            let e = emitter_slot_cb
                .lock()
                .clone()
                .expect("emitter registered before emit");
            // Re-entrant emit on the same key must see the admitted entry without deadlocking,
            // and clearing every shard write-locks all shards — proving zero cache locks are held.
            e.emit(
                &principal_cb,
                "s3:GetObject",
                "arn:aws:s3:::bucket/k",
                &DenyReason::IMPLICIT_DENY,
            );
            assert_eq!(e.limiter_len(), 1);
            e.clear_limiter();
            assert_eq!(e.limiter_len(), 0);
        })),
        Arc::new(MockClock::new(1_000_000)),
    ));
    *emitter_slot.lock() = Some(Arc::clone(&emitter));

    emitter.emit(
        &principal,
        "s3:GetObject",
        "arn:aws:s3:::bucket/k",
        &DenyReason::IMPLICIT_DENY,
    );
    assert_eq!(sink_calls.load(Ordering::Acquire), 1);
    Ok(())
}

#[test]
fn authorizer_branch_id_isolation_holds_across_warm_effective_cache() -> Result<()> {
    let tables = mem_tables();
    let store = Arc::new(AuthzStore::new(tables, AuthzQuotas::default())?);
    let actor = ActorAuthority::root();
    store.upsert_namespace(
        &actor,
        UpsertNamespaceInput {
            namespace: "root".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    let branch_a = "stk/01JBRANCH/s3/00";
    let branch_b = "stk/01JBRANCH/s3/01";
    let policy = json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": "arn:gamja:s3:::orders/*",
            "Condition": {
                "StringEquals": { "gamja:BranchId": branch_a }
            }
        }]
    })
    .to_string();
    store.upsert_role(
        &actor,
        UpsertRoleInput {
            namespace: "root".into(),
            name: "branch-reader".into(),
            description: None,
            trust_policy_json: trust_all_web(false),
            inline_policy_json: Some(policy),
            attached_policies: Vec::new(),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let clock = Arc::new(MockClock::new(1_700_000_000_000));
    let authorizer = Authorizer::new(
        Arc::clone(&store),
        Arc::new(contracts::QuarantineSet::new()),
        Arc::new(DenialEmitter::with_clock(
            Duration::from_secs(60),
            None,
            clock.clone(),
        )),
        120_000,
        1024 * 1024,
    )
    .with_clock(clock);

    let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::root:assumed-role/branch-reader/s1".into(),
        namespace: "root".into(),
        userid: "branch-reader:s1".into(),
        role_name: Some("branch-reader".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: Some(2_000_000_000),
        revocation_epoch: Some(0),
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;

    // Warm the EffectiveSetCache with a matching branch Allow.
    let mut req_allow = AuthzRequest::new("s3:GetObject", "arn:gamja:s3:::orders/doc.json");
    req_allow.branch_id = Some(branch_a);
    assert_eq!(
        authorizer.authorize(&principal, &req_allow)?,
        Decision::Allow
    );
    assert!(authorizer.cache().effective_len() >= 1);

    // On the warm cache, absent, main, sibling, and malformed values must all deny.
    for candidate in [None, Some("main"), Some(branch_b), Some("bad branch")] {
        let mut req = AuthzRequest::new("s3:GetObject", "arn:gamja:s3:::orders/doc.json");
        req.branch_id = candidate;
        assert!(
            !authorizer.authorize(&principal, &req)?.is_allow(),
            "warm cache must deny branch_id={candidate:?}"
        );
    }

    // Matching branch continues to allow on the warm cache.
    assert_eq!(
        authorizer.authorize(&principal, &req_allow)?,
        Decision::Allow
    );
    Ok(())
}
