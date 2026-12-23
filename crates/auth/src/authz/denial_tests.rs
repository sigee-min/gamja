//! Observable contracts for `_gamja.auth.denials`: trace capping, overload & clock boundaries,
//! TTL expiry, response byte budgets, cross-account/principal isolation, D2 redaction, and replay.

use super::{
    ActorAuthority, Authorizer, AuthzStore, DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC,
    DENIAL_QUEUE_CAPACITY, DenialEmitter, DenialRecordSink, DenialStoragePort, DenialWriter,
    EnqueueOutcome, ListDenialsQuery, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput,
    denial::denial_owner_id, types::AuthzRequest,
};
use crate::{
    AuthNetworkConfig, Authority, Config,
    http::front_door::FrontDoorTransport,
    identity::{Identity, IdentityProvider, Registration, RegistrationDomain},
    session::Principal as SessionPrincipal,
};
use bytes::Bytes;
use contracts::{
    QuarantineSet, RequestId,
    authz::{
        Arn, AuthMethod, AuthenticatedPrincipalSpec, AuthzQuotas, Decision, DenyKind, DenyReason,
        Effect, EvalStage, EvalTrace, PolicySource, PolicySourceTrace, Principal, PrincipalKind,
        StageOutcome, StatementTrace,
    },
    iam_actions::{iam, s3},
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, PutItemReq, ReturnValues,
        TableKey,
        denial::{AccessDenialRecord, MAX_DENIAL_PAGE_BYTES},
        platform_specs::auth_denials_spec,
    },
};
use contracts_test_support::MemTable;
use http::Request;
use http_body_util::{BodyExt, Full};
use model::{Error, Result, time::ManualClock};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

struct FnStorage<F>(F);
impl<F: Fn(&AccessDenialRecord) -> Result<()> + Send + Sync> DenialStoragePort for FnStorage<F> {
    fn put_denial(&self, record: &AccessDenialRecord) -> Result<()> {
        (self.0)(record)
    }
}

fn mem_tables() -> PlatformTableClient {
    let mem = Arc::new(MemTable::new());
    PlatformTableClient::new(mem.clone(), mem)
}

fn test_principal(ns: &str, role: &str, session: &str, issuer: &str) -> Principal {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:sts::{ns}:assumed-role/{role}/{session}"),
        namespace: ns.to_owned(),
        userid: format!("{role}:{session}"),
        role_name: Some(role.to_owned()),
        role_session_name: Some(session.to_owned()),
        source_identity: None,
        issuer: Some(issuer.to_owned()),
        sub: Some(session.to_owned()),
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcCookie,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap()
}

fn role_principal(ns: &str, role: &str, session: &str) -> Principal {
    test_principal(ns, role, session, "https://idp.test")
}

fn trust_all_policy() -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": { "Federated": "https://idp.test" },
            "Action": ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity"]
        }]
    })
    .to_string()
}

fn seed_ns(store: &AuthzStore, ns: &str) -> Result<()> {
    store.upsert_namespace(
        &ActorAuthority::root(),
        UpsertNamespaceInput {
            namespace: ns.into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    Ok(())
}

fn seed_policy(store: &AuthzStore, ns: &str, name: &str, statements: Value) -> Result<()> {
    store.upsert_policy(
        &ActorAuthority::root(),
        UpsertPolicyInput {
            namespace: ns.into(),
            name: name.into(),
            description: None,
            policy_json: json!({ "Version": "2012-10-17", "Statement": statements }).to_string(),
        },
    )?;
    Ok(())
}

fn seed_role(
    store: &AuthzStore,
    ns: &str,
    name: &str,
    attached: Vec<String>,
    inline: Option<Value>,
) -> Result<()> {
    store.upsert_role(
        &ActorAuthority::root(),
        UpsertRoleInput {
            namespace: ns.into(),
            name: name.into(),
            description: None,
            trust_policy_json: trust_all_policy(),
            attached_policies: attached,
            inline_policy_json: inline
                .map(|s| json!({ "Version": "2012-10-17", "Statement": s }).to_string()),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    Ok(())
}

fn build_authorizer(
    store: Arc<AuthzStore>,
    sink: Arc<dyn DenialRecordSink>,
    clock: Arc<ManualClock>,
) -> Authorizer {
    let emitter = Arc::new(
        DenialEmitter::with_clock(Duration::from_secs(60), None, clock.clone())
            .with_record_sink(sink),
    );
    let authorizer = Authorizer::new(
        store,
        Arc::new(QuarantineSet::new()),
        emitter,
        120_000,
        4 * 1024 * 1024,
    )
    .with_clock(clock);
    authorizer.record_security_sync();
    authorizer
}

fn sample_denial(account: &str, principal_arn: &str, at_ms: u64) -> AccessDenialRecord {
    AccessDenialRecord {
        account: account.to_owned(),
        request_id: RequestId::try_new().unwrap().to_string(),
        at_ms,
        principal_arn: principal_arn.to_owned(),
        owner_id: None,
        action: s3::GET_OBJECT.to_owned(),
        resource: "arn:gamja:s3:::corp-bucket/secret.txt".to_owned(),
        service: "s3".to_owned(),
        deny_reason: DenyKind::ExplicitDeny,
        trace: EvalTrace {
            decision: Decision::Deny(DenyReason::EXPLICIT_DENY),
            deciding_stage: EvalStage::ExplicitDeny,
            sources: vec![PolicySourceTrace {
                source: PolicySource::Identity,
                policy_arn: format!("arn:gamja:iam::{account}:policy/deny-secret"),
                hidden: false,
                statements: vec![StatementTrace {
                    sid: Some("DecidingExplicitDeny".into()),
                    effect: Effect::Deny,
                    action_match: true,
                    resource_match: true,
                    principal_match: None,
                    conditions: Vec::new(),
                    outcome: StageOutcome::Denied,
                }],
            }],
            truncated: false,
        },
        truncated: false,
        source_ip: Some("10.20.0.5".into()),
        context: None,
        ttl: AccessDenialRecord::ttl_for_at_ms(at_ms),
    }
}

#[tokio::test]
async fn writer_drain_timeout_and_sink_failure_preserve_decisions() -> Result<()> {
    // 1. Timed-out drain keeps the background worker alive for a second flush.
    let entered = Arc::new(tokio::sync::Notify::new());
    let (release, recv) = std::sync::mpsc::channel();
    let recv = parking_lot::Mutex::new(recv);
    let entered_cb = Arc::clone(&entered);
    let writer = DenialWriter::spawn(Arc::new(FnStorage(move |_: &AccessDenialRecord| {
        entered_cb.notify_one();
        recv.lock()
            .recv_timeout(Duration::from_secs(5))
            .map_err(Error::backend)
    })));
    assert_eq!(
        writer.try_enqueue(sample_denial("acme", "example", 0)),
        EnqueueOutcome::Queued
    );
    tokio::time::timeout(Duration::from_secs(2), entered.notified())
        .await
        .map_err(Error::backend)?;
    assert!(matches!(
        writer.flush_and_shutdown(Duration::from_millis(5)).await,
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(writer.pending_count(), 1);
    let second = writer.flush_and_shutdown(Duration::from_secs(2));
    tokio::pin!(second);
    assert!(
        tokio::time::timeout(Duration::from_millis(5), &mut second)
            .await
            .is_err()
    );
    release.send(()).map_err(Error::backend)?;
    second.await?;
    assert_eq!(
        (writer.metrics().written_total(), writer.pending_count()),
        (1, 0)
    );

    // 2. Failing denial storage never alters Allow/Deny decisions and records write errors.
    let clock = ManualClock::arc(1_700_000_000_000);
    let store = Arc::new(AuthzStore::new(mem_tables(), AuthzQuotas::default())?);
    seed_ns(&store, "acme")?;
    seed_role(
        &store,
        "acme",
        "reader",
        Vec::new(),
        Some(json!([
            { "Sid": "AllowPublic", "Effect": "Allow", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::corp-bucket/public/*" },
            { "Sid": "DenySecret", "Effect": "Deny", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::corp-bucket/secret/*" }
        ])),
    )?;
    let failing = Arc::new(DenialWriter::spawn_with_config(
        Arc::new(FnStorage(|_: &AccessDenialRecord| {
            Err(Error::Io(std::io::Error::other(
                "simulated denial store outage",
            )))
        })),
        DENIAL_QUEUE_CAPACITY,
        DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC,
        clock.clone(),
    ));
    let authorizer = build_authorizer(store, failing.clone(), clock);
    let principal = role_principal("acme", "reader", "alice");
    assert_eq!(
        authorizer.authorize(
            &principal,
            &AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/public/a.txt")
        )?,
        Decision::Allow
    );
    let deny = authorizer.authorize(
        &principal,
        &AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::corp-bucket/secret/x.txt")
            .with_request_id(RequestId::try_new().unwrap()),
    )?;
    assert_eq!(deny.deny_kind(), Some(DenyKind::ExplicitDeny));
    assert!(deny.trace().is_none());
    assert!(failing.wait_drained(Duration::from_secs(5)).await);
    assert_eq!(
        (
            failing.metrics().write_errors_total(),
            failing.metrics().written_total()
        ),
        (1, 0)
    );
    failing.flush_and_shutdown(Duration::from_secs(5)).await
}

#[tokio::test]
async fn denial_http_isolation_redaction_budget_cursor_and_replay() -> Result<()> {
    let tables = mem_tables();
    let mut cfg = Config::from_network(AuthNetworkConfig::from_parts(
        "http://127.0.0.1:9443",
        true,
        None,
    )?);
    cfg.providers.oidc = Some(crate::OidcConfig::new("https://idp.test", "client-1"));
    cfg.providers.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("Strong-Admin-Pass-9876!".into()));
    let cloud_events = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let events_sink = Arc::clone(&cloud_events);
    cfg.ports.authz_denial_sink = Some(Arc::new(move |ev| events_sink.lock().push(ev)));
    let auth = Authority::new(tables.clone(), cfg).await?;
    auth.publish_registration(0, &auth.active_external_auth())
        .await?;
    let store = auth.authz_store();

    for ns in ["acme", "beta"] {
        seed_ns(store, ns)?;
    }
    let deny_policy_arn = Arn::iam_policy("acme", "alice-s3-policy").to_gamja_arn();
    let hidden_policy_arn = Arn::iam_policy("acme", "corp-hidden-policy").to_gamja_arn();
    seed_policy(
        store,
        "acme",
        "alice-s3-policy",
        json!([
            { "Sid": "ReadOwnPolicy", "Effect": "Allow", "Action": iam::GET_POLICY, "Resource": deny_policy_arn },
            { "Sid": "DenyRestrictedPrefix", "Effect": "Deny", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::corp-bucket/restricted/*", "Condition": { "IpAddress": { "aws:SourceIp": "10.99.0.0/16" } } }
        ]),
    )?;
    seed_policy(
        store,
        "acme",
        "corp-hidden-policy",
        json!([{ "Sid": "SecretInternalRule", "Effect": "Deny", "Action": s3::DELETE_BUCKET, "Resource": "arn:gamja:s3:::corp-bucket" }]),
    )?;
    seed_policy(
        store,
        "acme",
        "denials-only",
        json!([{ "Effect": "Allow", "Action": [iam::GET_ACCESS_DENIAL, iam::LIST_ACCESS_DENIALS], "Resource": Arn::iam_denial("acme", "*").to_gamja_arn() }]),
    )?;
    seed_policy(
        store,
        "acme",
        "denials-and-policies",
        json!([
            { "Effect": "Allow", "Action": [iam::GET_ACCESS_DENIAL, iam::LIST_ACCESS_DENIALS], "Resource": Arn::iam_denial("acme", "*").to_gamja_arn() },
            { "Effect": "Allow", "Action": iam::GET_POLICY, "Resource": "arn:gamja:iam::acme:policy/*" }
        ]),
    )?;
    seed_policy(
        store,
        "beta",
        "beta-wildcard",
        json!([{ "Effect": "Allow", "Action": iam::ALL, "Resource": "*" }]),
    )?;
    for (ns, name, policies) in [
        (
            "acme",
            "alice",
            vec![hidden_policy_arn.clone(), deny_policy_arn.clone()],
        ),
        ("acme", "bob", Vec::new()),
        (
            "acme",
            "auditor-blind",
            vec![Arn::iam_policy("acme", "denials-only").to_gamja_arn()],
        ),
        (
            "acme",
            "auditor-full",
            vec![Arn::iam_policy("acme", "denials-and-policies").to_gamja_arn()],
        ),
        (
            "beta",
            "beta-admin",
            vec![Arn::iam_policy("beta", "beta-wildcard").to_gamja_arn()],
        ),
    ] {
        seed_role(store, ns, name, policies, None)?;
    }
    auth.sync_authz_epoch()?;

    let issued = auth
        .issue_verified_web_identity(crate::sts::VerifiedWebIdentityInput {
            identity: Identity {
                provider: IdentityProvider::Oidc,
                issuer: "https://idp.test".into(),
                subject: "alice-subj".into(),
                registration: Some(Registration::new(RegistrationDomain::Interactive)),
                ..Identity::default()
            },
            token_exp: model::time::now_secs() + 3600,
            email_verified: None,
            role_arn: &Arn::iam_role("acme", "alice").to_gamja_arn(),
            session_name: "sigv4-session-name",
            duration_seconds: None,
            session_policy_json: None,
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?;
    let signing = auth
        .signing_session(&issued.credentials.access_key_id)
        .await?
        .unwrap();
    let alice_principal = signing.authz_principal().unwrap();
    let req_id = RequestId::try_new().unwrap();
    let mut s3_req = AuthzRequest::new(
        s3::GET_OBJECT,
        "arn:gamja:s3:::corp-bucket/restricted/report.pdf",
    )
    .with_request_id(req_id);
    s3_req.source_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 99, 1, 7)));
    assert_eq!(
        auth.authorizer()
            .authorize(alice_principal, &s3_req)?
            .deny_kind(),
        Some(DenyKind::ExplicitDeny)
    );
    assert_eq!(cloud_events.lock().len(), 1);
    assert!(
        !serde_json::to_string(&cloud_events.lock()[0])
            .unwrap()
            .contains("DenyRestrictedPrefix")
    );
    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );

    let login = |ns: &str, role: &str, subject: &str| {
        auth.create_session(SessionPrincipal::External {
            identity: Box::new(Identity {
                provider: IdentityProvider::Oidc,
                issuer: "https://idp.test".into(),
                subject: subject.into(),
                ..Identity::default()
            }),
            role_arn: Arn::iam_role(ns, role).to_gamja_arn(),
        })
    };
    let http_get = |ns: &str, role: &str, subject: &str, uri: String| {
        let auth = auth.clone();
        let fut = login(ns, role, subject);
        Box::pin(async move {
            let session = fut.await?;
            let req = Request::get(&uri)
                .header("cookie", format!("gamja_session={}", session.cookie))
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = auth
                .handle_buffered_http_request(
                    req,
                    FrontDoorTransport::direct_plaintext(Ipv4Addr::LOCALHOST.into()),
                )
                .await;
            let status = resp.status().as_u16();
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            Ok::<(u16, Value), Error>((
                status,
                serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            ))
        })
    };

    // 1. Self-read allowed without IAM perms; D2 redacts unreadable policy; same-subject console reads STS denial.
    let (status, rec) = http_get(
        "acme",
        "alice",
        "alice-subj",
        format!("/auth/v1/denials/{req_id}"),
    )
    .await?;
    assert_eq!(
        (status, &rec["is_owner"], rec.get("owner_id")),
        (200, &json!(true), None)
    );
    assert_eq!(rec["source_ip"], json!("10.99.1.7"));
    let sources = rec["trace"]["sources"].as_array().unwrap();
    let own_src = sources
        .iter()
        .find(|s| s["policy_arn"] == deny_policy_arn)
        .unwrap();
    assert!(
        own_src["statements"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["sid"] == json!("DenyRestrictedPrefix"))
    );
    let hidden_src = sources
        .iter()
        .find(|s| s["policy_arn"] == hidden_policy_arn)
        .unwrap();
    assert_eq!(
        (&hidden_src["hidden"], hidden_src.get("statements")),
        (&json!(true), None)
    );

    let console_alice = role_principal("acme", "alice", "alice-subj");
    let collision = test_principal(
        "acme",
        "alice",
        "sigv4-session-name",
        "https://other-idp.test",
    );
    assert_eq!(collision.arn(), alice_principal.arn());
    assert_eq!(
        auth.list_access_denials(
            Some(&console_alice),
            ListDenialsQuery {
                principal_arn: Some(alice_principal.arn().to_owned()),
                ..Default::default()
            }
        )
        .await?
        .items[0]
            .request_id,
        req_id.to_string()
    );
    assert!(matches!(
        auth.get_access_denial(Some(&collision), &req_id.to_string())
            .await,
        Err(Error::Unauthorized)
    ));

    // 2. Cross-principal denial, auditor D2 trace redaction, and cross-account isolation.
    assert_eq!(
        http_get(
            "acme",
            "bob",
            "bob-subj",
            format!("/auth/v1/denials/{req_id}")
        )
        .await?
        .0,
        401
    );
    assert_eq!(
        http_get(
            "acme",
            "bob",
            "bob-subj",
            format!(
                "/auth/v1/denials?principal_arn={}",
                model::encoding::uri_encode(alice_principal.arn().as_bytes())
            )
        )
        .await?
        .1["items"],
        json!([])
    );
    let (status, blind_rec) = http_get(
        "acme",
        "auditor-blind",
        "blind-subj",
        format!("/auth/v1/denials/{req_id}"),
    )
    .await?;
    assert_eq!((status, &blind_rec["is_owner"]), (200, &json!(false)));
    assert!(
        !blind_rec.to_string().contains("DenyRestrictedPrefix")
            && !blind_rec.to_string().contains("SecretInternalRule")
    );
    let (status, full_rec) = http_get(
        "acme",
        "auditor-full",
        "full-subj",
        format!("/auth/v1/denials/{req_id}"),
    )
    .await?;
    assert_eq!(status, 200);
    assert!(
        full_rec.to_string().contains("DenyRestrictedPrefix")
            && full_rec.to_string().contains("SecretInternalRule")
    );

    assert_eq!(
        http_get(
            "beta",
            "beta-admin",
            "beta-subj",
            format!("/auth/v1/denials/{req_id}")
        )
        .await?
        .0,
        404
    );
    assert_eq!(
        http_get(
            "beta",
            "beta-admin",
            "beta-subj",
            "/auth/v1/denials?account=acme".into()
        )
        .await?
        .0,
        401
    );
    assert!(
        http_get("beta", "beta-admin", "beta-subj", "/auth/v1/denials".into())
            .await?
            .1["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 3. Filtering, cursor pagination, response byte budget, and bounded scan over corrupt foreign rows.
    for (offset_ms, action) in [
        (1_000u64, s3::PUT_OBJECT),
        (2_000, s3::DELETE_OBJECT),
        (3_000, s3::PUT_OBJECT),
    ] {
        let mut r = sample_denial("acme", alice_principal.arn(), 1_900_000_000_000 + offset_ms);
        r.action = action.to_owned();
        r.ttl = AccessDenialRecord::ttl_for_at_ms(model::time::now_ms());
        auth.denial_store().put_denial(&r)?;
    }
    assert_eq!(
        http_get(
            "acme",
            "auditor-full",
            "full-subj",
            "/auth/v1/denials?action=s3:PutObject&since_ms=1900000001500".into()
        )
        .await?
        .1["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let page1 = http_get(
        "acme",
        "auditor-full",
        "full-subj",
        "/auth/v1/denials?limit=2".into(),
    )
    .await?
    .1;
    let next = page1["next_page"].as_str().unwrap();
    let page2 = http_get(
        "acme",
        "auditor-full",
        "full-subj",
        format!("/auth/v1/denials?limit=2&page={next}"),
    )
    .await?
    .1;
    fn page_ids(p: &Value) -> Vec<&str> {
        p["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["request_id"].as_str().unwrap())
            .collect()
    }
    assert!(
        page_ids(&page1).len() == 2
            && page_ids(&page2).len() == 2
            && page_ids(&page1)
                .iter()
                .all(|id| !page_ids(&page2).contains(id))
    );

    // Response byte budget on root account preserves newest-first cursor order.
    let mut big = sample_denial("root", "anonymous", model::time::now_ms());
    big.trace.sources[0].statements[0].sid = Some("repeated".repeat(160_000));
    let expected: Vec<String> = (0..6).rev().map(|i| format!("denial-{i}")).collect();
    for id in &expected {
        big.request_id.clone_from(id);
        auth.denial_store().put_denial(&big)?;
    }
    let (mut query, mut seen) = (ListDenialsQuery::default(), Vec::new());
    for _ in 0..6 {
        let page = auth.list_access_denials(None, query.clone()).await?;
        assert!(serde_json::to_vec(&page).map_err(Error::backend)?.len() <= MAX_DENIAL_PAGE_BYTES);
        seen.extend(page.items.into_iter().map(|r| r.request_id));
        query.page = page.next_page;
        if query.page.is_none() {
            break;
        }
    }
    assert_eq!((seen, query.page), (expected, None));

    // Bounded self-read scan skips foreign rows (including a corrupt foreign trace) and binds cursor to caller.
    for i in 0..20 {
        let mut r = sample_denial("acme", console_alice.arn(), model::time::now_ms());
        r.owner_id = denial_owner_id(&collision);
        r.request_id = format!("Z-foreign-{i:02}");
        auth.denial_store().put_denial(&r)?;
    }
    let table_id = tables.ensure_table(&auth_denials_spec())?;
    let mut corrupt = tables
        .tables()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("acme".into()),
                sk: Some(KeyScalar::String("Z-foreign-19".into())),
            },
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
        })?
        .item
        .unwrap();
    corrupt.insert("trace".into(), AttributeValue::B(vec![0]));
    tables.tables().put_item(&PutItemReq {
        table_id,
        item: corrupt,
        condition: None,
        return_values: ReturnValues::None,
    })?;

    let first = auth
        .list_access_denials(
            Some(&console_alice),
            ListDenialsQuery {
                limit: Some(1),
                ..Default::default()
            },
        )
        .await?;
    let cursor = first.next_page.expect("bounded scan continuation");
    assert!(first.items.is_empty() && cursor.starts_with("c1.") && !cursor.contains("Z-foreign"));
    let q = ListDenialsQuery {
        limit: Some(1),
        page: Some(cursor),
        ..Default::default()
    };
    assert!(matches!(
        auth.list_access_denials(Some(&collision), q.clone()).await,
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(
        auth.list_access_denials(Some(&console_alice), q)
            .await?
            .items[0]
            .request_id,
        req_id.to_string()
    );

    // 4. `own_only` scope validation, local admin has no owner identity, and owner-only replay.
    async fn body_json(resp: http::Response<Full<Bytes>>) -> Value {
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }
    let admin_sess = auth.create_session(SessionPrincipal::LocalAdmin).await?;
    let admin_detail = body_json(
        auth.handle_get_denial("denial-0", &admin_sess.cookie)
            .await?,
    )
    .await;
    assert_eq!(
        (&admin_detail["is_owner"], admin_detail.get("owner_id")),
        (&json!(false), None)
    );
    assert!(matches!(
        auth.handle_list_denials("own_only=true", &admin_sess.cookie)
            .await,
        Err(Error::Unauthorized)
    ));

    let blind_sess = login("acme", "auditor-blind", "blind-subj").await?;
    assert!(matches!(
        auth.handle_list_denials("own_only=1", &blind_sess.cookie)
            .await,
        Err(Error::InvalidArgument(_))
    ));
    let blind_p = role_principal("acme", "auditor-blind", "blind-subj");
    let other_blind = test_principal(
        "acme",
        "auditor-blind",
        "blind-subj",
        "https://other-idp.test",
    );
    for (id, owner) in [("zz2", Some(&other_blind)), ("zz1", Some(&blind_p))] {
        let mut row = sample_denial("acme", blind_p.arn(), model::time::now_ms());
        row.owner_id = owner.and_then(denial_owner_id);
        row.request_id = id.into();
        auth.denial_store().put_denial(&row)?;
    }
    let own_resp = body_json(
        auth.handle_list_denials("limit=1&own_only=true", &blind_sess.cookie)
            .await?,
    )
    .await;
    assert_eq!(own_resp["items"][0]["request_id"], "zz1");

    for (ns, role, sub) in [
        ("acme", "bob", "bob-subj"),
        ("acme", "auditor-full", "audit"),
        ("beta", "beta-admin", "alice-subj"),
    ] {
        let viewer = login(ns, role, sub).await?;
        assert!(matches!(
            auth.replay_access_denial(&viewer.cookie, &viewer.csrf_token, &req_id.to_string())
                .await,
            Err(Error::NotFound)
        ));
    }
    let alice_sess = login("acme", "alice", "alice-subj").await?;
    let written = auth.denial_writer().metrics().written_total();
    let denied = auth
        .replay_access_denial(
            &alice_sess.cookie,
            &alice_sess.csrf_token,
            &req_id.to_string(),
        )
        .await?;
    assert!(
        denied["decision"].get("deny").is_some()
            && !denied.to_string().contains("SecretInternalRule")
    );
    let mut no_ctx = auth
        .get_access_denial(Some(&console_alice), &req_id.to_string())
        .await?
        .unwrap();
    no_ctx.context = None;
    no_ctx.request_id = "no-context".into();
    auth.denial_store().put_denial(&no_ctx)?;
    assert_eq!(
        auth.replay_access_denial(&alice_sess.cookie, &alice_sess.csrf_token, "no-context")
            .await?["unreproduced"],
        json!(["request_context"])
    );
    seed_policy(
        store,
        "acme",
        "alice-s3-policy",
        json!([{ "Effect": "Allow", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::corp-bucket/restricted/report.pdf" }]),
    )?;
    auth.sync_authz_epoch()?;
    let allowed = auth
        .replay_access_denial(
            &alice_sess.cookie,
            &alice_sess.csrf_token,
            &req_id.to_string(),
        )
        .await?;
    assert_eq!(
        (&allowed["decision"], &allowed["unreproduced"]),
        (&json!("allow"), &json!([]))
    );
    assert!(
        auth.denial_writer()
            .wait_drained(Duration::from_secs(5))
            .await
    );
    assert_eq!(auth.denial_writer().metrics().written_total(), written);

    // 5. Stale security sync fails closed.
    auth.last_security_sync_ms.store(0, Ordering::Release);
    assert!(matches!(
        auth.get_access_denial(Some(&console_alice), &req_id.to_string())
            .await,
        Err(Error::Unauthorized)
    ));

    auth.quiesce(Duration::from_secs(5)).await
}
