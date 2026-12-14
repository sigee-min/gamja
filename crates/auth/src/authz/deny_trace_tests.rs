//! Phase D2 deterministic regression tests for `Authorizer` deny-path tracing,
//! allow-path zero re-run, and `POST /auth/v1/authz/explain` policy-read filtering & redaction.

use super::*;
use crate::{
    Authority, OidcConfig,
    identity::{Identity, IdentityProvider},
    session::Principal as SessionPrincipal,
    test_support::{loopback_cfg, mem_tables},
};
use contracts::{
    QuarantineSet,
    authz::{
        Arn, AuthMethod, AuthenticatedPrincipalSpec, AuthzQuotas, ConditionOutcome, ContextNeeds,
        Decision, DenyKind, Effect, EvalStage, PolicySource, Principal, PrincipalKind, Redactable,
        StageOutcome,
    },
    events::CloudEvent,
    iam_actions::{iam, s3, sts},
    security_shield::{QuarantineTarget, QuarantinedPrincipal},
};
use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Bytes};
use model::{Result, time::Clock};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

struct MockClock(AtomicU64);
impl MockClock {
    fn new(ms: u64) -> Self {
        Self(AtomicU64::new(ms))
    }
    fn set_ms(&self, ms: u64) {
        self.0.store(ms, Ordering::Release);
    }
}
impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
}

fn trust_all() -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": [sts::ASSUME_ROLE, sts::ASSUME_ROLE_WITH_WEB_IDENTITY]
        }]
    })
    .to_string()
}

fn role_principal(ns: &str, role: &str, tags: BTreeMap<String, String>) -> Result<Principal> {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:sts::{ns}:assumed-role/{role}/sess-1"),
        namespace: ns.into(),
        userid: format!("{role}:sess-1"),
        role_name: Some(role.into()),
        role_session_name: Some("sess-1".into()),
        source_identity: None,
        issuer: Some("https://idp.example.com".into()),
        sub: Some("alice".into()),
        aud: vec!["gamja".into()],
        tags,
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

#[test]
fn authorize_traces_only_on_deny_and_reports_condition_explicit_and_implicit_denials() -> Result<()>
{
    let tables = mem_tables();
    let store = Arc::new(AuthzStore::new(tables, AuthzQuotas::default())?);
    let root = ActorAuthority::root();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;

    let managed_policy = json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowTaggedRead",
                "Effect": "Allow",
                "Action": s3::GET_OBJECT,
                "Resource": "arn:aws:s3:::data-bucket/*",
                "Condition": {
                    "StringEquals": {
                        "aws:ResourceTag/env": "prod"
                    }
                }
            },
            {
                "Sid": "DenySecretPrefix",
                "Effect": "Deny",
                "Action": s3::GET_OBJECT,
                "Resource": "arn:aws:s3:::data-bucket/secret/*"
            }
        ]
    })
    .to_string();
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "data-access".into(),
            description: None,
            policy_json: managed_policy,
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "reader".into(),
            description: None,
            trust_policy_json: trust_all(),
            attached_policies: vec!["acme/data-access".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3_600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let clock = Arc::new(MockClock::new(1_000_000));
    let quarantine = Arc::new(QuarantineSet::new());
    let events: Arc<Mutex<Vec<CloudEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let denials = Arc::new(DenialEmitter::with_clock(
        Duration::from_secs(60),
        Some(Arc::new(move |ev| events_cb.lock().push(ev))),
        clock.clone(),
    ));
    let authorizer = Authorizer::new(store, quarantine.clone(), denials, 120_000, 1024 * 1024)
        .with_clock(clock.clone());
    let principal = role_principal("acme", "reader", BTreeMap::new())?;

    // 1. Allow path: evaluates ONCE (NoTrace), attaches NO trace.
    let allow_loads = AtomicUsize::new(0);
    let allow_loader = |_: &ContextNeeds| -> Result<LazyResourceContext> {
        allow_loads.fetch_add(1, Ordering::AcqRel);
        Ok(LazyResourceContext {
            resource_tags: BTreeMap::from([("env".into(), "prod".into())]),
            ..Default::default()
        })
    };
    let mut allow_req = AuthzRequest::new(s3::GET_OBJECT, "arn:aws:s3:::data-bucket/ok.txt");
    allow_req.tag_loader = Some(&allow_loader);
    let allow_decision = authorizer.authorize(&principal, &allow_req)?;
    assert_eq!(allow_decision, Decision::Allow);
    assert!(allow_decision.trace().is_none());
    assert_eq!(
        allow_loads.load(Ordering::Acquire),
        1,
        "allow path must not re-run evaluator"
    );

    // 2. Condition failure deny path: reuses prepared context for Recorder and names statement, key, expected, actual.
    let deny_loads = AtomicUsize::new(0);
    let deny_loader = |_: &ContextNeeds| -> Result<LazyResourceContext> {
        deny_loads.fetch_add(1, Ordering::AcqRel);
        Ok(LazyResourceContext {
            resource_tags: BTreeMap::from([("env".into(), "staging".into())]),
            ..Default::default()
        })
    };
    let mut cond_deny_req = AuthzRequest::new(s3::GET_OBJECT, "arn:aws:s3:::data-bucket/ok.txt");
    cond_deny_req.tag_loader = Some(&deny_loader);
    let cond_deny = authorizer.authorize(&principal, &cond_deny_req)?;
    assert_eq!(cond_deny.deny_kind(), Some(DenyKind::ImplicitDeny));
    assert_eq!(
        deny_loads.load(Ordering::Acquire),
        1,
        "deny path must reuse prepared lazy context without invoking tag_loader twice"
    );
    let cond_trace = cond_deny.trace().expect("deny path must attach EvalTrace");
    assert_eq!(cond_trace.deciding_stage, EvalStage::FinalDecision);
    assert!(!cond_trace.truncated);
    let src = &cond_trace.sources[0];
    assert_eq!(src.source, PolicySource::Identity);
    assert_eq!(
        src.policy_arn,
        Arn::iam_policy("acme", "data-access").to_gamja_arn()
    );
    let allow_stmt = src
        .statements
        .iter()
        .find(|s| s.sid.as_deref() == Some("AllowTaggedRead"))
        .expect("AllowTaggedRead traced");
    assert!(allow_stmt.action_match);
    assert!(allow_stmt.resource_match);
    assert_eq!(allow_stmt.conditions.len(), 1);
    assert_eq!(allow_stmt.conditions[0].operator, "StringEquals");
    assert_eq!(allow_stmt.conditions[0].key, "aws:ResourceTag/env");
    assert_eq!(allow_stmt.conditions[0].expected, vec!["prod".to_owned()]);
    assert_eq!(
        allow_stmt.conditions[0].actual,
        Some(Redactable::Value("staging".to_owned()))
    );
    assert_eq!(
        allow_stmt.conditions[0].result,
        ConditionOutcome::NotMatched
    );
    // Denial CloudEvent keeps its existing payload without attaching the raw trace.
    let ev_data = events
        .lock()
        .last()
        .expect("denial event emitted")
        .data
        .clone();
    assert_eq!(ev_data["reason"], json!("implicit_deny"));
    assert!(ev_data.get("trace").is_none());

    // 3. Explicit deny path: names DenySecretPrefix and Identity source.
    let mut explicit_req = AuthzRequest::new(s3::GET_OBJECT, "arn:aws:s3:::data-bucket/secret/k");
    explicit_req.tag_loader = Some(&allow_loader);
    let explicit_deny = authorizer.authorize(&principal, &explicit_req)?;
    assert_eq!(explicit_deny.deny_kind(), Some(DenyKind::ExplicitDeny));
    let explicit_trace = explicit_deny.trace().expect("explicit deny trace");
    assert_eq!(explicit_trace.deciding_stage, EvalStage::ExplicitDeny);
    let denying_stmt = explicit_trace.sources[0]
        .statements
        .iter()
        .find(|s| s.sid.as_deref() == Some("DenySecretPrefix"))
        .expect("DenySecretPrefix traced");
    assert_eq!(denying_stmt.effect, Effect::Deny);
    assert!(denying_stmt.action_match);
    assert!(denying_stmt.resource_match);
    assert_eq!(denying_stmt.outcome, StageOutcome::Denied);

    // 4. Pre-policy stage denials (Quarantine, Staleness) carry their deciding stage in trace.
    quarantine.quarantine(QuarantinedPrincipal {
        target: QuarantineTarget {
            principal_id: "alice".into(),
            reason: "test".into(),
            worm_lock_id: None,
        },
        incident_id: "inc-d2".into(),
        quarantined_at_ms: 100,
        quarantined_by: "test".into(),
    })?;
    let q_deny = authorizer.authorize(
        &principal,
        &AuthzRequest::new(s3::PUT_OBJECT, "arn:aws:s3:::data-bucket/k"),
    )?;
    assert_eq!(q_deny.deny_kind(), Some(DenyKind::Quarantine));
    assert_eq!(
        q_deny.trace().unwrap().deciding_stage,
        EvalStage::Quarantine
    );
    quarantine.unquarantine("alice");

    clock.set_ms(1_120_001);
    let stale_deny = authorizer.authorize(
        &principal,
        &AuthzRequest::new(s3::GET_OBJECT, "arn:aws:s3:::data-bucket/k"),
    )?;
    assert_eq!(stale_deny.deny_kind(), Some(DenyKind::Staleness));
    assert_eq!(
        stale_deny.trace().unwrap().deciding_stage,
        EvalStage::Staleness
    );

    Ok(())
}

#[tokio::test]
async fn http_explain_hides_unreadable_policies_and_redacts_cross_account_conditions() -> Result<()>
{
    let state = mem_tables();
    let mut cfg = loopback_cfg();
    cfg.providers.oidc = Some(OidcConfig::new("https://idp.test", "client-1"));
    let origin = cfg.network.public_origin.origin().ascii_serialization();
    let auth = Authority::new(state, cfg).await?;
    let root = ActorAuthority::root();

    // Target namespace with an SCP/authoring boundary.
    auth.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "ns-target".into(),
            display_name: None,
            description: None,
            boundary_policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "TargetScp",
                            "Effect": "Allow",
                            "Action": "s3:*",
                            "Resource": "arn:aws:s3:::audit-bucket/*"
                        },
                        {
                            "Sid": "TargetScpIamRead",
                            "Effect": "Allow",
                            "Action": [iam::SIMULATE_PRINCIPAL_POLICY, iam::GET_POLICY],
                            "Resource": "*"
                        }
                    ]
                })
                .to_string(),
            ),
        },
    )?;
    auth.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "ns-auditor".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;

    // Two managed policies + one permission boundary + one S3 bucket policy + one inline role policy.
    auth.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "ns-target".into(),
            name: "readable-pol".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "ReadableAllow",
                    "Effect": "Allow",
                    "Action": s3::GET_OBJECT,
                    "Resource": "arn:aws:s3:::audit-bucket/*",
                    "Condition": {
                        "Bool": { "aws:SecureTransport": "true" },
                        "IpAddress": { "aws:SourceIp": "10.0.0.0/8" },
                        "StringEquals": { "aws:PrincipalTag/dept": "sec" }
                    }
                }]
            })
            .to_string(),
        },
    )?;
    auth.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "ns-target".into(),
            name: "secret-pol".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "TopSecretRule",
                    "Effect": "Allow",
                    "Action": s3::PUT_OBJECT,
                    "Resource": "arn:aws:s3:::audit-bucket/private/*"
                }]
            })
            .to_string(),
        },
    )?;
    auth.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "ns-target".into(),
            name: "pb-pol".into(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "PbAllow",
                    "Effect": "Allow",
                    "Action": s3::GET_OBJECT,
                    "Resource": "arn:aws:s3:::audit-bucket/*"
                }]
            })
            .to_string(),
        },
    )?;
    auth.authz_store()
        .record_bucket_owner("audit-bucket", "ns-target", "1:1")?;
    auth.authz_store().put_resource_policy(
        &root,
        UpsertResourcePolicyInput {
            bucket: "audit-bucket".into(),
            authoring_namespace: "ns-target".into(),
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Sid": "BucketRule",
                    "Effect": "Allow",
                    "Principal": { "Gamja": "ns-target" },
                    "Action": s3::GET_OBJECT,
                    "Resource": "arn:aws:s3:::audit-bucket/*"
                }]
            })
            .to_string(),
        },
    )?;
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "ns-target".into(),
            name: "target-role".into(),
            description: None,
            trust_policy_json: trust_all(),
            attached_policies: vec![
                "ns-target/readable-pol".into(),
                "ns-target/secret-pol".into(),
            ],
            inline_policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Sid": "InlineRule",
                        "Effect": "Allow",
                        "Action": s3::GET_OBJECT,
                        "Resource": "arn:aws:s3:::audit-bucket/inline/*"
                    }]
                })
                .to_string(),
            ),
            permission_boundary: Some("ns-target/pb-pol".into()),
            max_session_secs: 300,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let target_role_arn = Arn::iam_role("ns-target", "target-role").to_gamja_arn();
    let readable_arn = Arn::iam_policy("ns-target", "readable-pol").to_gamja_arn();
    let secret_arn = Arn::iam_policy("ns-target", "secret-pol").to_gamja_arn();
    let pb_arn = Arn::iam_policy("ns-target", "pb-pol").to_gamja_arn();
    let bucket_arn = Arn::s3_bucket("audit-bucket").to_gamja_arn();
    let scp_arn = Arn::iam_namespace("ns-target").to_gamja_arn();

    // Viewer 1: same-namespace simulator with NO policy-read grants.
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "ns-target".into(),
            name: "sim-blind".into(),
            description: None,
            trust_policy_json: trust_all(),
            attached_policies: vec![],
            inline_policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": iam::SIMULATE_PRINCIPAL_POLICY,
                        "Resource": "*"
                    }]
                })
                .to_string(),
            ),
            permission_boundary: None,
            max_session_secs: 300,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    // Viewer 2: same-namespace simulator with `iam:GetPolicy` ONLY on `readable-pol`.
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "ns-target".into(),
            name: "sim-partial".into(),
            description: None,
            trust_policy_json: trust_all(),
            attached_policies: vec![],
            inline_policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": iam::SIMULATE_PRINCIPAL_POLICY,
                            "Resource": "*"
                        },
                        {
                            "Effect": "Allow",
                            "Action": iam::GET_POLICY,
                            "Resource": readable_arn
                        }
                    ]
                })
                .to_string(),
            ),
            permission_boundary: None,
            max_session_secs: 300,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    // Viewer 3: cross-namespace auditor with read on `readable-pol`, `target-role` inline,
    // `audit-bucket`, and `ns-target` namespace, but NOT `secret-pol` or `pb-pol`.
    auth.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "ns-auditor".into(),
            name: "cross-auditor".into(),
            description: None,
            trust_policy_json: trust_all(),
            attached_policies: vec![],
            inline_policy_json: Some(
                json!({
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": iam::SIMULATE_PRINCIPAL_POLICY,
                            "Resource": "*"
                        },
                        {
                            "Effect": "Allow",
                            "Action": iam::GET_POLICY,
                            "Resource": readable_arn
                        },
                        {
                            "Effect": "Allow",
                            "Action": iam::GET_ROLE_POLICY,
                            "Resource": target_role_arn
                        },
                        {
                            "Effect": "Allow",
                            "Action": s3::GET_BUCKET_POLICY,
                            "Resource": bucket_arn
                        },
                        {
                            "Effect": "Allow",
                            "Action": iam::GET_NAMESPACE,
                            "Resource": scp_arn
                        }
                    ]
                })
                .to_string(),
            ),
            permission_boundary: None,
            max_session_secs: 300,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let explain_body = json!({
        "role_arn": target_role_arn,
        "action": s3::GET_OBJECT,
        "resource": "arn:aws:s3:::audit-bucket/report.csv",
        "source_ip": IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
        "secure_transport": true,
        "tags": { "dept": "other" }
    });

    let call_explain = |ns: &str, role: &str| {
        let auth = auth.clone();
        let origin = origin.clone();
        let body_str = explain_body.to_string();
        let subject = format!("{ns}-{role}");
        let role_arn = Arn::iam_role(ns, role).to_gamja_arn();
        async move {
            let session = auth
                .create_session(SessionPrincipal::External {
                    identity: Box::new(Identity {
                        provider: IdentityProvider::Oidc,
                        issuer: "https://idp.test".into(),
                        subject,
                        ..Identity::default()
                    }),
                    role_arn,
                })
                .await?;
            let req = Request::post("/auth/v1/authz/explain")
                .header("origin", &origin)
                .header("cookie", format!("gamja_session={}", session.cookie))
                .header("x-csrf-token", &session.csrf_token)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body_str)))
                .unwrap();
            let resp = auth
                .handle_buffered_http_request(
                    req,
                    crate::http::front_door::FrontDoorTransport::direct_plaintext(
                        Ipv4Addr::LOCALHOST.into(),
                    ),
                )
                .await;
            assert_eq!(resp.status().as_u16(), 200);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            Ok::<Value, model::Error>(serde_json::from_slice(&bytes).unwrap())
        }
    };

    let find_src = |reply: &Value, arn: &str| -> Value {
        reply["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["policy_arn"] == arn)
            .cloned()
            .unwrap_or_else(|| panic!("missing source {arn} in {reply}"))
    };

    // Viewer 1 (blind): every source is hidden and zero statements leak.
    let blind = call_explain("ns-target", "sim-blind").await?;
    assert_eq!(blind["decision"], json!("allow"));
    for arn in [
        &readable_arn,
        &secret_arn,
        &target_role_arn,
        &bucket_arn,
        &pb_arn,
        &scp_arn,
    ] {
        let src = find_src(&blind, arn);
        assert_eq!(src["hidden"], json!(true), "expected hidden for {arn}");
        assert!(
            src.get("statements").is_none(),
            "leaked statements for {arn}"
        );
    }
    let blind_raw = blind.to_string();
    assert!(!blind_raw.contains("TopSecretRule"));
    assert!(!blind_raw.contains("ReadableAllow"));
    assert!(!blind_raw.contains("InlineRule"));
    assert!(!blind_raw.contains("BucketRule"));

    // Viewer 2 (same-account partial): readable-pol visible with aws:SourceIp promoted to Value;
    // all other policies hidden.
    let partial = call_explain("ns-target", "sim-partial").await?;
    let readable_same = find_src(&partial, &readable_arn);
    assert!(readable_same.get("hidden").is_none());
    let conds_same = readable_same["statements"][0]["conditions"]
        .as_array()
        .unwrap();
    let ip_same = conds_same
        .iter()
        .find(|c| c["key"] == "aws:SourceIp")
        .unwrap();
    assert_eq!(ip_same["actual"], json!({ "value": "10.1.2.3" }));
    let tls_same = conds_same
        .iter()
        .find(|c| c["key"] == "aws:SecureTransport")
        .unwrap();
    assert_eq!(tls_same["actual"], json!({ "value": "true" }));
    for hidden_arn in [
        &secret_arn,
        &target_role_arn,
        &bucket_arn,
        &pb_arn,
        &scp_arn,
    ] {
        let src = find_src(&partial, hidden_arn);
        assert_eq!(
            src["hidden"],
            json!(true),
            "expected hidden for {hidden_arn}"
        );
        assert!(src.get("statements").is_none());
    }

    // Viewer 3 (cross-account auditor): readable-pol, inline role, bucket policy, and SCP visible,
    // secret-pol and pb-pol hidden, AND aws:SourceIp is redacted cross-account while
    // aws:SecureTransport remains visible!
    let cross = call_explain("ns-auditor", "cross-auditor").await?;
    let readable_cross = find_src(&cross, &readable_arn);
    assert!(readable_cross.get("hidden").is_none());
    let conds_cross = readable_cross["statements"][0]["conditions"]
        .as_array()
        .unwrap();
    let ip_cross = conds_cross
        .iter()
        .find(|c| c["key"] == "aws:SourceIp")
        .unwrap();
    assert_eq!(ip_cross["actual"], json!("redacted"));
    let tls_cross = conds_cross
        .iter()
        .find(|c| c["key"] == "aws:SecureTransport")
        .unwrap();
    assert_eq!(tls_cross["actual"], json!({ "value": "true" }));

    let inline_cross = find_src(&cross, &target_role_arn);
    assert!(inline_cross.get("hidden").is_none());
    assert_eq!(inline_cross["statements"][0]["sid"], json!("InlineRule"));

    let bucket_cross = find_src(&cross, &bucket_arn);
    assert!(bucket_cross.get("hidden").is_none());
    assert_eq!(bucket_cross["statements"][0]["sid"], json!("BucketRule"));

    let scp_cross = find_src(&cross, &scp_arn);
    assert!(scp_cross.get("hidden").is_none());
    assert_eq!(scp_cross["statements"][0]["sid"], json!("TargetScp"));

    for hidden_arn in [&secret_arn, &pb_arn] {
        let src = find_src(&cross, hidden_arn);
        assert_eq!(
            src["hidden"],
            json!(true),
            "expected hidden for {hidden_arn}"
        );
        assert!(src.get("statements").is_none());
    }
    assert!(!cross.to_string().contains("TopSecretRule"));

    Ok(())
}

#[test]
fn denial_cloudevent_sink_omits_trace_statements_and_same_account_values() -> Result<()> {
    let tables = mem_tables();
    let store = Arc::new(AuthzStore::new(tables, AuthzQuotas::default())?);
    let root = ActorAuthority::root();
    store.upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: "acme".into(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;

    let policy_json = json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "RequireCorporateIpAndTeamClaim",
                "Effect": "Allow",
                "Action": s3::GET_OBJECT,
                "Resource": "arn:aws:s3:::corp-bucket/*",
                "Condition": {
                    "IpAddress": { "aws:SourceIp": "10.20.0.0/16" },
                    "StringEquals": {
                        "gamja:claim/department": "security-ops",
                        "gamja:claim/token": "expected-bearer-token"
                    }
                }
            },
            {
                "Sid": "ExplicitDenyRestrictedPrefix",
                "Effect": "Deny",
                "Action": s3::DELETE_OBJECT,
                "Resource": "arn:aws:s3:::corp-bucket/restricted/*"
            }
        ]
    })
    .to_string();
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "acme".into(),
            name: "audit-sensitive".into(),
            description: None,
            policy_json,
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "acme".into(),
            name: "analyst".into(),
            description: None,
            trust_policy_json: trust_all(),
            attached_policies: vec!["acme/audit-sensitive".into()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3_600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    let clock = Arc::new(MockClock::new(1_000_000));
    let events: Arc<Mutex<Vec<CloudEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);
    let denials = Arc::new(DenialEmitter::with_clock(
        Duration::from_secs(60),
        Some(Arc::new(move |ev| events_cb.lock().push(ev))),
        clock.clone(),
    ));
    let authorizer = Authorizer::new(
        store,
        Arc::new(QuarantineSet::new()),
        denials,
        120_000,
        1024 * 1024,
    )
    .with_clock(clock);

    let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::acme:assumed-role/analyst/sess-9".into(),
        namespace: "acme".into(),
        userid: "analyst:sess-9".into(),
        role_name: Some("analyst".into()),
        role_session_name: Some("sess-9".into()),
        source_identity: None,
        issuer: Some("https://idp.example.com".into()),
        sub: Some("bob".into()),
        aud: vec!["gamja".into()],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::from([
            ("department".into(), vec!["finance-payroll".into()]),
            ("token".into(), vec!["raw-secret-bearer-token".into()]),
        ]),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;

    let mut req = AuthzRequest::new(s3::GET_OBJECT, "arn:aws:s3:::corp-bucket/report.csv");
    req.source_ip = Some(IpAddr::V4(Ipv4Addr::new(10, 20, 3, 4)));

    let decision = authorizer.authorize(&principal, &req)?;
    assert_eq!(decision.deny_kind(), Some(DenyKind::ImplicitDeny));
    let internal_trace = decision
        .trace()
        .expect("internal deny result must retain EvalTrace");
    let stmt = internal_trace.sources[0]
        .statements
        .iter()
        .find(|s| s.sid.as_deref() == Some("RequireCorporateIpAndTeamClaim"))
        .expect("internal trace retains evaluated statement");
    assert!(stmt.conditions.iter().any(|c| {
        c.key == "aws:SourceIp" && c.actual == Some(Redactable::SameAccount("10.20.3.4".into()))
    }));
    assert!(stmt.conditions.iter().any(|c| {
        c.key == "gamja:claim/department"
            && c.actual == Some(Redactable::SameAccount("finance-payroll".into()))
    }));
    assert!(
        stmt.conditions
            .iter()
            .any(|c| { c.key == "gamja:claim/token" && c.actual == Some(Redactable::Redacted) })
    );

    let explicit_req = AuthzRequest::new(
        s3::DELETE_OBJECT,
        "arn:aws:s3:::corp-bucket/restricted/item",
    );
    let explicit_decision = authorizer.authorize(&principal, &explicit_req)?;
    assert_eq!(explicit_decision.deny_kind(), Some(DenyKind::ExplicitDeny));
    let explicit_trace = explicit_decision
        .trace()
        .expect("internal explicit deny must retain EvalTrace");
    assert!(
        explicit_trace.sources[0]
            .statements
            .iter()
            .any(|s| s.sid.as_deref() == Some("ExplicitDenyRestrictedPrefix"))
    );

    let emitted = events.lock().clone();
    assert_eq!(emitted.len(), 2);

    let implicit_ev = &emitted[0];
    assert_eq!(
        implicit_ev.data,
        json!({
            "principal_arn": principal.arn(),
            "namespace": "acme",
            "role_name": "analyst",
            "auth_method": "sigv4",
            "action": s3::GET_OBJECT,
            "resource": "arn:aws:s3:::corp-bucket/report.csv",
            "reason": "implicit_deny",
        })
    );
    let implicit_raw = serde_json::to_string(implicit_ev).unwrap();
    for forbidden in [
        "\"trace\"",
        "RequireCorporateIpAndTeamClaim",
        "audit-sensitive",
        "10.20.3.4",
        "finance-payroll",
        "security-ops",
        "expected-bearer-token",
        "raw-secret-bearer-token",
    ] {
        assert!(
            !implicit_raw.contains(forbidden),
            "denial CloudEvent sink must not receive {forbidden}: {implicit_raw}"
        );
    }

    let explicit_ev = &emitted[1];
    assert_eq!(
        explicit_ev.data,
        json!({
            "principal_arn": principal.arn(),
            "namespace": "acme",
            "role_name": "analyst",
            "auth_method": "sigv4",
            "action": s3::DELETE_OBJECT,
            "resource": "arn:aws:s3:::corp-bucket/restricted/item",
            "reason": "explicit_deny",
        })
    );
    let explicit_raw = serde_json::to_string(explicit_ev).unwrap();
    for forbidden in [
        "\"trace\"",
        "ExplicitDenyRestrictedPrefix",
        "audit-sensitive",
    ] {
        assert!(
            !explicit_raw.contains(forbidden),
            "explicit denial CloudEvent sink must not receive {forbidden}: {explicit_raw}"
        );
    }

    Ok(())
}
