use super::*;
use std::{collections::BTreeMap, sync::Arc};

fn base_spec(
    kind: PrincipalKind,
    arn: String,
    ns: &str,
    userid: String,
) -> AuthenticatedPrincipalSpec {
    AuthenticatedPrincipalSpec {
        kind,
        arn,
        namespace: ns.to_owned(),
        userid,
        role_name: None,
        role_session_name: None,
        source_identity: None,
        issuer: None,
        sub: None,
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
    }
}

fn doc(id: &str, ns: &str, kind: PolicyKind, json: &str) -> AuthzDoc {
    AuthzDoc {
        doc_id: id.to_owned(),
        authoring_namespace: ns.to_owned(),
        kind,
        policy: Arc::new(compile_policy(json, kind).unwrap()),
    }
}

fn peer_principal(role: &str, node_id: &str, with_role_name: bool) -> Principal {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        role_name: with_role_name.then(|| role.into()),
        auth_method: AuthMethod::PeerMtls,
        peer_node_id: Some(node_id.into()),
        ..base_spec(
            PrincipalKind::Peer,
            format!("arn:gamja:peer:::{role}/{node_id}"),
            "root",
            format!("{role}/{node_id}"),
        )
    })
    .unwrap()
}

/// Evaluate `effective` with both `NoTrace` and `Recorder`, asserting identical decisions
/// and consistent `EvalTrace::decision`, and return the decision for expected-value checks.
fn eval_both(effective: &EffectiveSet, req: &RequestContext<'_>) -> Decision {
    let d_fast = evaluate(effective, req, &mut NoTrace);
    let mut rec = Recorder::new();
    let d_traced = evaluate(effective, req, &mut rec);
    assert_eq!(
        d_fast, d_traced,
        "NoTrace != Recorder for action={} resource={}",
        req.action, req.resource
    );
    assert_eq!(
        rec.into_eval_trace(d_traced).decision,
        d_fast,
        "EvalTrace::decision != NoTrace for action={} resource={}",
        req.action,
        req.resource
    );
    d_fast
}

#[test]
fn anti_traversal_and_literal_wildcard_substitution_fail_closed() {
    let allow_set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "p1",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/${aws:PrincipalTag/tenant_id}/*"}
            ]}"#,
        )],
        ..Default::default()
    })
    .unwrap();
    let deny_set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "p2",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[
                {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"},
                {"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/${aws:PrincipalTag/tenant_id}/*"}
            ]}"#,
        )],
        ..Default::default()
    })
    .unwrap();

    // Wildcards inside variable values match literally, NEVER glob-expanded.
    let mut star_spec = AuthenticatedPrincipalSpec {
        role_name: Some("r".into()),
        role_session_name: Some("s".into()),
        tags: BTreeMap::from([("tenant_id".into(), "a*b?".into())]),
        auth_method: AuthMethod::SigV4,
        ..base_spec(
            PrincipalKind::RoleSession,
            "arn:gamja:sts::root:assumed-role/r/s".into(),
            "root",
            "r:s".into(),
        )
    };
    let star_p = Principal::authenticated(star_spec.clone()).unwrap();

    assert_eq!(
        eval_both(
            &allow_set,
            &RequestContext::new(&star_p, "s3:GetObject", "arn:aws:s3:::shared/a*b?/k", 100),
        ),
        Decision::Allow
    );
    assert_eq!(
        eval_both(
            &allow_set,
            &RequestContext::new(&star_p, "s3:GetObject", "arn:aws:s3:::shared/axxxbz/k", 100),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );

    // Unsafe/traversal/empty/missing values are Unresolved: Allow refuses, Deny matches fail-closed.
    for bad_tag in ["", ".", "..", "a/../b", "a//b", "/leading", "trailing/"] {
        star_spec.tags.insert("tenant_id".into(), bad_tag.into());
        let p = Principal::authenticated(star_spec.clone()).unwrap();
        assert_eq!(
            eval_both(
                &allow_set,
                &RequestContext::new(&p, "s3:GetObject", "arn:aws:s3:::shared/other/k", 100),
            ),
            Decision::Deny(DenyReason::IMPLICIT_DENY),
            "Allow must reject unsafe tag {bad_tag:?}"
        );
        assert_eq!(
            eval_both(
                &deny_set,
                &RequestContext::new(&p, "s3:GetObject", "arn:aws:s3:::shared/other/k", 100),
            ),
            Decision::Deny(DenyReason::EXPLICIT_DENY),
            "Deny must match fail-closed on unsafe tag {bad_tag:?}"
        );
    }
    star_spec.tags.clear();
    let missing_p = Principal::authenticated(star_spec).unwrap();
    assert_eq!(
        eval_both(
            &allow_set,
            &RequestContext::new(&missing_p, "s3:GetObject", "arn:aws:s3:::shared/k", 100),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
    assert_eq!(
        eval_both(
            &deny_set,
            &RequestContext::new(&missing_p, "s3:GetObject", "arn:aws:s3:::shared/k", 100),
        ),
        Decision::Deny(DenyReason::EXPLICIT_DENY)
    );
}

/// Evaluates `action` on `resource` against the built-in `PEER_POLICIES` entry for `role`
/// through both `NoTrace` and `Recorder` evaluators.
fn builtin_peer_decision(role: &str, action: &str, resource: &str) -> Decision {
    let policy = builtin::peer_policy_for_role_name(role).expect("missing peer policy");
    let set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![AuthzDoc {
            doc_id: format!("peer-{role}"),
            authoring_namespace: "root".into(),
            kind: PolicyKind::Managed,
            policy,
        }],
        ..Default::default()
    })
    .unwrap();
    let peer = peer_principal(role, "n1", true);
    eval_both(&set, &RequestContext::new(&peer, action, resource, 100))
}

fn builtin_peer_allows(role: &str, action: &str, resource: &str) -> bool {
    builtin_peer_decision(role, action, resource).is_allow()
}

#[test]
fn retired_peer_resources_are_not_granted() {
    for spec in builtin::PEER_POLICIES {
        for path in ["/v1/control", "/v1/repl/shard/replicate"] {
            assert!(
                !builtin_peer_allows(
                    spec.role,
                    "peer:RpcInvoke",
                    &format!("arn:gamja:rpc:::{path}")
                ),
                "{} can invoke {path}",
                spec.role
            );
        }
    }
    for role in ["console", "gateway-s3"] {
        for table in ["outbox", "policies", "dlq"] {
            for action in ["peer:PlatformTableRead", "peer:PlatformTableWrite"] {
                assert!(!builtin_peer_allows(
                    role,
                    action,
                    &format!("arn:gamja:platform-table:::service/autorag/_gamja.autorag.{table}")
                ));
            }
        }
    }
}

#[test]
fn stateless_gateways_never_write_auth_sessions_and_only_gateway_table_reaches_user_tables() {
    const SESSIONS: &str = "arn:gamja:platform-table:::service/auth/_gamja.auth.sessions";
    const IDP_DIRECTORY: &str = "arn:gamja:platform-table:::service/idp/_gamja.idp.directory";
    const IDP_OIDC: &str = "arn:gamja:platform-table:::service/idp/_gamja.idp.oidc";
    const SHIELD_QUARANTINE: &str =
        "arn:gamja:platform-table:::service/shield/_gamja.shield.quarantine";
    const TABLE_OP: &str = "arn:gamja:rpc:::/v1/table/op";
    let gateways: Vec<&str> = builtin::PEER_POLICIES
        .iter()
        .map(|spec| spec.role)
        .filter(|role| role.starts_with("gateway-"))
        .collect();
    assert!(
        gateways.len() >= 8,
        "gateway roles missing from PEER_POLICIES"
    );
    for role in gateways {
        let writes_sessions = builtin_peer_allows(role, "peer:PlatformTableWrite", SESSIONS);
        assert!(
            !writes_sessions,
            "{role}: stateless gateways must not write _gamja.auth.sessions"
        );
        if role != "gateway-nfs" {
            assert!(
                builtin_peer_allows(role, "peer:PlatformTableRead", SESSIONS),
                "{role} must keep read-only Authority verification"
            );
        }
        // Real-time revocation (#798) requires every gateway to read SCIM directory, OIDC, and
        // shield quarantine tables without ever receiving write grants to them.
        for ro_table in [IDP_DIRECTORY, IDP_OIDC, SHIELD_QUARANTINE] {
            assert!(
                builtin_peer_allows(role, "peer:PlatformTableRead", ro_table),
                "{role} must allow read-only access to {ro_table} for real-time revocation"
            );
            assert!(
                !builtin_peer_allows(role, "peer:PlatformTableWrite", ro_table),
                "{role} must never write {ro_table}"
            );
        }
        for other in ["idp", "vault", "console", "autopilot"] {
            let res = format!("arn:gamja:platform-table:::service/{other}/_gamja.{other}.t");
            assert!(
                !builtin_peer_allows(role, "peer:PlatformTableWrite", &res),
                "{role} must not write {other} platform tables"
            );
        }
        assert_eq!(
            builtin_peer_allows(role, "peer:RpcInvoke", TABLE_OP),
            role == "gateway-table",
            "{role}: only gateway-table may invoke /v1/table/op"
        );
    }
}
