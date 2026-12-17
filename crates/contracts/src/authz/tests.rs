use super::*;
use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

const ALLOW: Decision = Decision::Allow;
const DENY: Decision = Decision::Deny(DenyReason::IMPLICIT_DENY);
const XDENY: Decision = Decision::Deny(DenyReason::EXPLICIT_DENY);

fn role_principal(ns: &str, role: &str, session: &str) -> Principal {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!("arn:gamja:sts::{ns}:assumed-role/{role}/{session}"),
        namespace: ns.to_owned(),
        userid: format!("{role}:{session}"),
        role_name: Some(role.to_owned()),
        role_session_name: Some(session.to_owned()),
        source_identity: Some("alice@example.com".to_owned()),
        issuer: Some("https://idp.example.com".to_owned()),
        sub: Some("user-123".to_owned()),
        aud: vec!["sts.gamja.internal".to_owned()],
        tags: BTreeMap::from([("tenant_id".to_owned(), "acme".to_owned())]),
        transitive_tag_keys: vec!["tenant_id".to_owned()],
        claims: BTreeMap::from([
            (
                "groups".to_owned(),
                vec!["eng".to_owned(), "data".to_owned()],
            ),
            ("tenant_id".to_owned(), vec!["acme".to_owned()]),
        ]),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(2_000_000_000),
        revocation_epoch: Some(1),
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap()
}

fn doc(id: &str, ns: &str, kind: PolicyKind, json: &str) -> AuthzDoc {
    AuthzDoc {
        doc_id: id.to_owned(),
        authoring_namespace: ns.to_owned(),
        kind,
        policy: Arc::new(compile_policy(json, kind).unwrap()),
    }
}

fn managed_set(id: &str, ns: &str, json: &str) -> EffectiveSet {
    EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(id, ns, PolicyKind::Managed, json)],
        ..Default::default()
    })
    .unwrap()
}

fn peer_principal(role: &str, node_id: &str, with_role_name: bool) -> Principal {
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::Peer,
        arn: format!("arn:gamja:peer:::{role}/{node_id}"),
        namespace: "root".into(),
        userid: format!("{role}/{node_id}"),
        role_name: with_role_name.then(|| role.into()),
        role_session_name: None,
        source_identity: None,
        issuer: None,
        sub: None,
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::PeerMtls,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: Some(node_id.into()),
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

/// Evaluate `trust_policy` with both `NoTrace` and `Recorder`, asserting identical decisions
/// and consistent `EvalTrace::decision`, and return the decision for expected-value checks.
fn eval_trust_both(
    trust_policy: &CompiledPolicy,
    doc_id: &str,
    req: &RequestContext<'_>,
) -> Decision {
    let d_fast = evaluate_trust_policy(trust_policy, doc_id, req, &mut NoTrace);
    let mut rec = Recorder::new();
    let d_traced = evaluate_trust_policy(trust_policy, doc_id, req, &mut rec);
    assert_eq!(
        d_fast, d_traced,
        "NoTrace != Recorder trust decision for doc_id={doc_id} action={} resource={}",
        req.action, req.resource
    );
    assert_eq!(
        rec.into_eval_trace(d_traced).decision,
        d_fast,
        "EvalTrace::decision != NoTrace trust decision for doc_id={doc_id} action={} resource={}",
        req.action,
        req.resource
    );
    d_fast
}

/// Run the entire existing evaluator test corpus through both `NoTrace` and `Recorder`,
/// asserting that each path preserves every expected decision.
pub(super) fn run_existing_evaluator_corpus_both_tracers() {
    anti_traversal_and_literal_wildcard_substitution_fail_closed();
    web_identity_trust_policy_and_principal_matching();
    s3_prefix_dynamodb_leading_keys_boundaries_and_resource_policy_precedence();
    property_notrace_equals_recorder_across_varied_policies_and_requests();
    builtin_peer_policies_match_all_roles_routes_and_state_namespaces();
    email_verified_condition_and_platform_table_peer_policies();
    service_principal_trust_compilation_and_matching();
    iam_passed_to_service_condition_and_lambda_actions_and_arns();
    unified_service_alias_and_registry_scope_matching_across_resource_conditions_and_principal();
    stateless_gateways_never_write_auth_sessions_and_only_gateway_table_reaches_user_tables();
    elasticache_and_kvstore_iam_policies_evaluate_bidirectionally();
}

#[test]
fn dual_aws_and_gamja_arn_parsing_and_formatting() {
    let aws_role = "arn:aws:iam::000000000000:role/reader";
    let gamja_role = "arn:gamja:iam::root:role/reader";
    assert_eq!(
        canonical_role_key(aws_role).unwrap(),
        ("root".into(), "reader".into())
    );
    assert_eq!(
        canonical_role_key(gamja_role).unwrap(),
        ("root".into(), "reader".into())
    );
    assert_eq!(
        format_assumed_role_user_arn(aws_role, "sess-1").unwrap(),
        "arn:aws:sts::000000000000:assumed-role/reader/sess-1"
    );
    assert_eq!(
        format_assumed_role_user_arn(gamja_role, "sess-1").unwrap(),
        "arn:gamja:sts::root:assumed-role/reader/sess-1"
    );

    for valid in [
        "arn:aws:sts::000000000000:assumed-role/r/s",
        "arn:gamja:sts::acme:assumed-role/r/s",
        "arn:gamja:iam::root:static/AKIA123456",
        "arn:gamja:peer:::gateway-s3/gw-01",
        "arn:aws:s3:::my-bucket/dir/file.txt",
        "arn:gamja:s3:::my-bucket",
        "arn:aws:dynamodb:us-east-1:000000000000:table/orders",
        "arn:gamja:vector::acme:index/docs",
        "arn:gamja:registry:us-east-1:root:repository/team/app",
        "arn:gamja:webdav:::share/docs/sub",
        "arn:gamja:volumes::root:volume/vol-1",
        "arn:gamja:platform-table:::service/idp/_gamja.idp.directory",
        "arn:aws:rds-db:us-east-1:000000000000:dbuser:prod-cluster/app_user",
        "arn:gamja:rds-db:us-east-1:acme:dbuser:cluster-1/readonly",
        "arn:aws:rds:us-east-1:000000000000:cluster:prod-cluster",
        "arn:gamja:rds:us-east-1:acme:cluster:cluster-1",
        "arn:aws:rds:us-east-1:000000000000:db:prod-db",
        "arn:gamja:rdb:us-east-1:acme:subgrp:default-sg",
    ] {
        assert!(parse_arn(valid).is_ok(), "failed to parse {valid}");
    }

    for invalid in [
        "not-an-arn",
        "arn:gcp:s3:::bucket",
        "arn:gamja:iam::acme:static/key",
        "arn:aws:s3:::bucket/../secret",
        "arn:gamja:registry:us-east-1:root:repository/../evil",
        "arn:gamja:registry:::repository/team/app",
        "arn:gamja:registry:us-east-1::repository/team/app",
        "arn:gamja:registry::root:repository/team/app",
        "arn:gamja:registry:::catalog",
        "arn:gamja:platform-table:::service/idp",
        "arn:gamja:platform-table:::table/orders",
        "arn:aws:rds-db:us-east-1:000000000000:dbuser:prod-cluster",
        "arn:aws:rds-db:us-east-1:000000000000:dbuser:/app_user",
        "arn:aws:rds-db:us-east-1:000000000000:dbuser:prod-cluster/a/b",
        "arn:aws:rds-db:us-east-1:000000000000:cluster:prod-cluster",
        "arn:aws:rds:us-east-1:000000000000:snapshot:not-supported",
        "arn:aws:rds:us-east-1:000000000000:cluster:",
    ] {
        assert!(parse_arn(invalid).is_err(), "must reject {invalid}");
    }
}

#[test]
fn anti_traversal_and_literal_wildcard_substitution_fail_closed() {
    let allow_pol = compile_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/${aws:PrincipalTag/tenant_id}/*"}
        ]}"#,
        PolicyKind::Managed,
    )
    .unwrap();
    let deny_pol = compile_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"},
            {"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/${aws:PrincipalTag/tenant_id}/*"}
        ]}"#,
        PolicyKind::Managed,
    )
    .unwrap();

    // Wildcards inside variable values match literally, NEVER glob-expanded.
    let mut star_spec = AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::root:assumed-role/r/s".into(),
        namespace: "root".into(),
        userid: "r:s".into(),
        role_name: Some("r".into()),
        role_session_name: Some("s".into()),
        source_identity: None,
        issuer: None,
        sub: None,
        aud: vec![],
        tags: BTreeMap::from([("tenant_id".into(), "a*b?".into())]),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    };
    let star_p = Principal::authenticated(star_spec.clone()).unwrap();
    let allow_set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![AuthzDoc {
            doc_id: "p1".into(),
            authoring_namespace: "root".into(),
            kind: PolicyKind::Managed,
            policy: Arc::new(allow_pol.clone()),
        }],
        ..Default::default()
    })
    .unwrap();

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

    let deny_set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![AuthzDoc {
            doc_id: "p2".into(),
            authoring_namespace: "root".into(),
            kind: PolicyKind::Managed,
            policy: Arc::new(deny_pol),
        }],
        ..Default::default()
    })
    .unwrap();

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
    // Missing tag also fails closed.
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

    // Control characters like NUL or \x1e inside claim/tag values must also fail closed.
    assert!(!vars::is_safe_var_value(
        "a\x00b",
        TemplateContext::PathOrArn
    ));
    assert!(!vars::is_safe_var_value(
        "a\x1eb",
        TemplateContext::PlainValue
    ));
}

#[test]
fn web_identity_trust_policy_and_principal_matching() {
    let trust = compile_policy(
        r#"{
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "AllowGitHubOidc",
              "Effect": "Allow",
              "Principal": { "Federated": "https://token.actions.githubusercontent.com" },
              "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"],
              "Condition": {
                "StringEquals": {
                  "token.actions.githubusercontent.com:sub": "repo:org/app:ref:refs/heads/main",
                  "token.actions.githubusercontent.com:aud": "sts.gamja.internal",
                  "gamja:target_role_name": "deployer"
                },
                "ForAnyValue:StringEquals": {
                  "gamja:claim/groups": ["release-eng"]
                }
              }
            }
          ]
        }"#,
        PolicyKind::RoleTrust,
    )
    .unwrap();

    let gh_p = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::root:assumed-role/oidc-bootstrap/gh".into(),
        namespace: "root".into(),
        userid: "gh".into(),
        role_name: None,
        role_session_name: Some("gh".into()),
        source_identity: None,
        issuer: Some("https://token.actions.githubusercontent.com".into()),
        sub: Some("repo:org/app:ref:refs/heads/main".into()),
        aud: vec!["sts.gamja.internal".into()],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::from([("groups".into(), vec!["release-eng".into()])]),
        auth_method: AuthMethod::OidcBearer,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap();

    let mut recorder = Recorder::new();
    let ok_req = RequestContext::new(&gh_p, "sts:AssumeRoleWithWebIdentity", "*", 100)
        .with_target_role_name(Some("deployer"));
    assert_eq!(
        evaluate_trust_policy(&trust, "trust-1", &ok_req, &mut recorder),
        Decision::Allow
    );
    assert!(!recorder.sources().is_empty());
    assert_eq!(eval_trust_both(&trust, "trust-1", &ok_req), Decision::Allow);

    let wrong_role = RequestContext::new(&gh_p, "sts:AssumeRoleWithWebIdentity", "*", 100)
        .with_target_role_name(Some("admin"));
    assert_eq!(
        eval_trust_both(&trust, "trust-1", &wrong_role),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );

    // Principal: "*" must NEVER match Anonymous; explicit {"Gamja": "anonymous"} matches Anonymous.
    let res_star = compile_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::pub/*"}]}"#,
        PolicyKind::Resource,
    )
    .unwrap();
    let res_anon = compile_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Gamja":"anonymous"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::pub/*"}]}"#,
        PolicyKind::Resource,
    )
    .unwrap();

    let anon = Principal::anonymous();
    let set_star = EffectiveSet::build(EffectiveSetInput {
        resource_policy: Some(AuthzDoc {
            doc_id: "rp-star".into(),
            authoring_namespace: "root".into(),
            kind: PolicyKind::Resource,
            policy: Arc::new(res_star),
        }),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        eval_both(
            &set_star,
            &RequestContext::new(&anon, "s3:GetObject", "arn:aws:s3:::pub/x", 100),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
    assert_eq!(
        eval_both(
            &set_star,
            &RequestContext::new(&gh_p, "s3:GetObject", "arn:aws:s3:::pub/x", 100),
        ),
        Decision::Allow
    );

    let set_anon = EffectiveSet::build(EffectiveSetInput {
        resource_policy: Some(AuthzDoc {
            doc_id: "rp-anon".into(),
            authoring_namespace: "root".into(),
            kind: PolicyKind::Resource,
            policy: Arc::new(res_anon),
        }),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        eval_both(
            &set_anon,
            &RequestContext::new(&anon, "s3:GetObject", "arn:aws:s3:::pub/x", 100),
        ),
        Decision::Allow
    );
}

#[test]
fn s3_prefix_dynamodb_leading_keys_boundaries_and_resource_policy_precedence() {
    let p = role_principal("acme", "tenant-user", "s1");

    // 1. S3 ListBucket with s3:prefix + DynamoDB LeadingKeys + IPv4/IPv6 CIDR + IfExists + lazy needs()
    let pol = doc(
        "tenant-pol",
        "acme",
        PolicyKind::Managed,
        r#"{
          "Version": "2012-10-17",
          "Statement": [
            {
              "Sid": "AllowListPrefix",
              "Effect": "Allow",
              "Action": "s3:ListBucket",
              "Resource": "arn:aws:s3:::shared",
              "Condition": {
                "StringLike": { "s3:prefix": ["${aws:PrincipalTag/tenant_id}/*", "${aws:PrincipalTag/tenant_id}/"] },
                "IpAddress": { "aws:SourceIp": ["10.20.0.0/16", "2001:db8:abcd::/48"] }
              }
            },
            {
              "Sid": "AllowLeadingKeys",
              "Effect": "Allow",
              "Action": ["dynamodb:Query", "dynamodb:GetItem"],
              "Resource": "arn:aws:dynamodb:*:*:table/${aws:PrincipalTag/tenant_id}-*",
              "Condition": {
                "ForAllValues:StringEquals": { "dynamodb:LeadingKeys": ["${aws:PrincipalTag/tenant_id}"] }
              }
            },
            {
              "Sid": "AllowTaggedObj",
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": "arn:aws:s3:::shared/${aws:PrincipalTag/tenant_id}/*",
              "Condition": {
                "StringEqualsIfExists": { "s3:ExistingObjectTag/tier": "hot" }
              }
            }
          ]
        }"#,
    );

    let ns_boundary = doc(
        "acme-boundary",
        "root",
        PolicyKind::Boundary,
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject","dynamodb:Query","dynamodb:GetItem"],"Resource":"*"}
        ]}"#,
    );
    let perm_boundary = doc(
        "perm-boundary",
        "root",
        PolicyKind::Boundary,
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["s3:*","dynamodb:*"],"Resource":"*"}
        ]}"#,
    );
    let session_pol = doc(
        "sess",
        "acme",
        PolicyKind::Session,
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["s3:ListBucket","s3:GetObject","dynamodb:Query"],"Resource":"*"}
        ]}"#,
    );
    let bucket_pol = doc(
        "bucket-pol",
        "root",
        PolicyKind::Resource,
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::public-bucket/*"}
        ]}"#,
    );

    let set = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![pol],
        namespace_boundaries: BTreeMap::from([("acme".into(), ns_boundary)]),
        permission_boundary: Some(perm_boundary),
        session_policy: Some(session_pol),
        resource_policy: Some(bucket_pol),
    })
    .unwrap();

    // Two-phase needs() detects lazy context requirements accurately per action.
    let get_needs = needs(&set, "s3:GetObject");
    assert!(get_needs.needs_existing_object_tags);
    assert!(get_needs.existing_object_tag_keys.contains("tier"));
    assert!(!get_needs.needs_leading_keys);
    let query_needs = needs(&set, "dynamodb:Query");
    assert!(query_needs.needs_leading_keys);
    assert!(!query_needs.needs_existing_object_tags);

    let ip_v4: IpAddr = "10.20.3.4".parse().unwrap();
    let ip_v6: IpAddr = "2001:db8:abcd::42".parse().unwrap();
    let bad_ip: IpAddr = "192.168.1.1".parse().unwrap();

    assert_eq!(
        eval_both(
            &set,
            &RequestContext::new(&p, "s3:ListBucket", "arn:aws:s3:::shared", 100)
                .with_s3_list(Some("acme/logs"), None, None)
                .with_source_ip(Some(ip_v4)),
        ),
        Decision::Allow
    );
    assert_eq!(
        eval_both(
            &set,
            &RequestContext::new(&p, "s3:ListBucket", "arn:aws:s3:::shared", 100)
                .with_s3_list(Some("acme/logs"), None, None)
                .with_source_ip(Some(ip_v6)),
        ),
        Decision::Allow
    );
    assert_eq!(
        eval_both(
            &set,
            &RequestContext::new(&p, "s3:ListBucket", "arn:aws:s3:::shared", 100)
                .with_s3_list(Some("acme/logs"), None, None)
                .with_source_ip(Some(bad_ip)),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );

    // DynamoDB LeadingKeys enforces ForAllValues fail-closed on empty keys.
    let good_keys = vec!["acme".to_owned()];
    let mixed_keys = vec!["acme".to_owned(), "other".to_owned()];
    assert_eq!(
        eval_both(
            &set,
            &RequestContext::new(
                &p,
                "dynamodb:Query",
                "arn:aws:dynamodb:us-east-1:acme:table/acme-orders",
                100
            )
            .with_leading_keys(&good_keys),
        ),
        Decision::Allow
    );
    assert_eq!(
        eval_both(
            &set,
            &RequestContext::new(
                &p,
                "dynamodb:Query",
                "arn:aws:dynamodb:us-east-1:acme:table/acme-orders",
                100
            )
            .with_leading_keys(&mixed_keys),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
    assert_eq!(
        eval_both(
            &set,
            &RequestContext::new(
                &p,
                "dynamodb:Query",
                "arn:aws:dynamodb:us-east-1:acme:table/acme-orders",
                100
            ),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );

    // Session policy narrows dynamodb:GetItem (allowed in identity+boundary, denied by session).
    assert_eq!(
        eval_both(
            &set,
            &RequestContext::new(
                &p,
                "dynamodb:GetItem",
                "arn:aws:dynamodb:us-east-1:acme:table/acme-orders",
                100
            )
            .with_leading_keys(&good_keys),
        ),
        Decision::Deny(DenyReason::SESSION_POLICY)
    );

    // Resource policy ORs with identity Allow for public-bucket, still respecting session policy.
    assert_eq!(
        eval_both(
            &set,
            &RequestContext::new(
                &p,
                "s3:GetObject",
                "arn:aws:s3:::public-bucket/readme.md",
                100
            ),
        ),
        Decision::Allow
    );
    // Resource policy allows s3:GetObject, but session policy only allows s3:GetObject/ListBucket (not PutObject).
    // Also check AuthoringBoundary denial when boundary omits an action.
    let blocked_by_boundary = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "id-put",
            "acme",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}]}"#,
        )],
        namespace_boundaries: BTreeMap::from([(
            "acme".into(),
            doc(
                "bnd",
                "root",
                PolicyKind::Boundary,
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
            ),
        )]),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(
        eval_both(
            &blocked_by_boundary,
            &RequestContext::new(&p, "s3:PutObject", "arn:aws:s3:::shared/k", 100),
        ),
        Decision::Deny(DenyReason::AUTHORING_BOUNDARY)
    );
}

#[test]
fn property_notrace_equals_recorder_across_varied_policies_and_requests() {
    let p_acme = role_principal("acme", "dev", "s1");
    let p_anon = Principal::anonymous();
    let policies = [
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::shared/${aws:PrincipalTag/tenant_id}/*"}]}"#,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"},{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":"iam:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"},"DateLessThan":{"aws:CurrentTime":"2099-01-01T00:00:00Z"}}}]}"#,
    ];
    let actions = [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "iam:CreateRole",
        "dynamodb:Query",
    ];
    let resources = [
        "arn:aws:s3:::shared/acme/file.txt",
        "arn:aws:s3:::shared/other/file.txt",
        "arn:gamja:iam::acme:role/dev",
    ];

    for (pi, pol_json) in policies.iter().enumerate() {
        let set = EffectiveSet::build(EffectiveSetInput {
            identity_docs: vec![doc("id", "acme", PolicyKind::Managed, pol_json)],
            resource_policy: Some(doc(
                "res",
                "root",
                PolicyKind::Resource,
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/acme/*"}]}"#,
            )),
            ..Default::default()
        })
        .unwrap();

        for principal in [&p_acme, &p_anon] {
            for &action in &actions {
                for &resource in &resources {
                    for &tls in &[Some(true), Some(false), None] {
                        let req = RequestContext::new(principal, action, resource, 1_750_000_000)
                            .with_secure_transport(tls);
                        let d_no_trace = evaluate(&set, &req, &mut NoTrace);
                        let mut rec = Recorder::new();
                        let d_rec = evaluate(&set, &req, &mut rec);
                        assert_eq!(
                            d_no_trace, d_rec,
                            "NoTrace != Recorder for policy={pi} action={action} resource={resource}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn compiler_rejects_unknown_actions_keys_oversized_docs_and_lints_cleanly() {
    assert!(compile_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:NotARealAction","Resource":"*"}]}"#,
        PolicyKind::Managed
    ).is_err());
    assert!(compile_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"bogus:Key":"1"}}}]}"#,
        PolicyKind::Managed
    ).is_err());
    assert!(compile_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/${s3:prefix}"}]}"#,
        PolicyKind::Managed
    ).is_err());
    assert!(compile_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","NotPrincipal":{"Gamja":"root"},"Action":"s3:GetObject","Resource":"*"}]}"#,
        PolicyKind::Resource
    ).is_err());
    assert!(compile_policy(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotPrincipal":{"Gamja":"root"},"Action":"s3:GetObject","Resource":"*"}]}"#,
        PolicyKind::Resource
    ).is_err());
    let oversized_session = format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/{}"}}]}}"#,
        "a".repeat(8 * 1024)
    );
    assert!(compile_policy(&oversized_session, PolicyKind::Session).is_err());

    let lint = lint_policy(
        r#"{"Statement":[{"Sid":"Dup","Effect":"Allow","Action":"*","Resource":"*"},{"Sid":"Dup","Effect":"Allow","NotAction":"iam:*","Resource":"*"}]}"#,
        PolicyKind::Managed,
    );
    assert!(lint.valid);
    assert!(lint.issues.iter().any(|i| i.code == "missing_version"));
    assert!(lint.issues.iter().any(|i| i.code == "duplicate_sid"));
    assert!(lint.issues.iter().any(|i| i.code == "wildcard_admin_allow"));
    assert!(lint.issues.iter().any(|i| i.code == "allow_with_negation"));

    assert_eq!(AuthzQuotas::default().max_namespaces, 65_536);
    assert!(validate_namespace("root").is_ok());
    assert!(validate_namespace("tenant-acme-01").is_ok());
    assert!(validate_namespace("InvalidCaps").is_err());
    assert!(validate_namespace("bad_ns").is_err());
    assert!(validate_namespace("").is_err());
}

#[test]
fn builtin_peer_policies_match_all_roles_routes_and_state_namespaces() {
    let roles = [
        "agent",
        "controller",
        "console",
        "gateway-s3",
        "gateway-nfs",
        "gateway-table",
        "gateway-registry",
        "gateway-webdav",
        "csi-node",
        "csi-controller",
        "cli-admin",
    ];
    for role in roles {
        let pol = peer_policy_for_role_name(role).expect("builtin peer policy");
        let set = EffectiveSet::build(EffectiveSetInput {
            identity_docs: vec![AuthzDoc {
                doc_id: format!("builtin-{role}"),
                authoring_namespace: "root".into(),
                kind: PolicyKind::Managed,
                policy: pol,
            }],
            ..Default::default()
        })
        .unwrap();
        let peer = peer_principal(role, "node-1", false);

        // Legacy /v1/state route and peer:State{Read,Write} actions are purged for all roles.
        assert!(
            !eval_both(
                &set,
                &RequestContext::new(&peer, "peer:RpcInvoke", "arn:gamja:rpc:::/v1/state", 100),
            )
            .is_allow(),
            "role={role} must deny purged /v1/state"
        );
        for action in ["peer:StateRead", "peer:StateWrite"] {
            assert!(
                !eval_both(
                    &set,
                    &RequestContext::new(&peer, action, "arn:gamja:state:::identity", 100),
                )
                .is_allow(),
                "role={role} must deny purged {action}"
            );
        }

        // Check Console AgentAdmin conditional opt-in.
        let admin_req_off = RequestContext::new(
            &peer,
            "peer:AgentAdmin",
            "arn:gamja:rpc:::/v1/agent/admin",
            100,
        )
        .with_allow_console_admin(Some(false));
        let admin_req_on = RequestContext::new(
            &peer,
            "peer:AgentAdmin",
            "arn:gamja:rpc:::/v1/agent/admin",
            100,
        )
        .with_allow_console_admin(Some(true));
        let expected_off = matches!(role, "controller" | "cli-admin");
        let expected_on = matches!(role, "controller" | "cli-admin" | "console");
        assert_eq!(
            eval_both(&set, &admin_req_off).is_allow(),
            expected_off,
            "role={role} admin off"
        );
        assert_eq!(
            eval_both(&set, &admin_req_on).is_allow(),
            expected_on,
            "role={role} admin on"
        );
    }
}

#[test]
fn email_verified_condition_and_platform_table_peer_policies() {
    const R: &str = "peer:PlatformTableRead";
    const W: &str = "peer:PlatformTableWrite";

    let trust_pol = compile_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity",
             "Condition":{"Bool":{"gamja:email_verified":"true"}}}
        ]}"#,
        PolicyKind::RoleTrust,
    )
    .unwrap();
    let claim_principal = |claim_val: &str| {
        Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:sts::acme:assumed-role/reader/s2".into(),
            namespace: "acme".into(),
            userid: "reader:s2".into(),
            role_name: Some("reader".into()),
            role_session_name: Some("s2".into()),
            source_identity: None,
            issuer: Some("https://idp.example.com".into()),
            sub: Some("u-1".into()),
            aud: vec![],
            tags: BTreeMap::new(),
            transitive_tag_keys: vec![],
            claims: BTreeMap::from([("email_verified".into(), vec![claim_val.into()])]),
            auth_method: AuthMethod::OidcBearer,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap()
    };
    let p_unverified = role_principal("acme", "reader", "s1");
    let p_claim_true = claim_principal("true");
    let p_claim_false = claim_principal("false");
    for (case, principal, ctx_verified, expected) in [
        ("unverified default", &p_unverified, None, DENY),
        ("ctx email_verified=true", &p_unverified, Some(true), ALLOW),
        ("claim email_verified=true", &p_claim_true, None, ALLOW),
        ("claim email_verified=false", &p_claim_false, None, DENY),
    ] {
        let mut req = RequestContext::new(
            principal,
            "sts:AssumeRoleWithWebIdentity",
            "arn:gamja:iam::acme:role/reader",
            100,
        );
        if let Some(v) = ctx_verified {
            req = req.with_email_verified(Some(v));
        }
        assert_eq!(
            eval_trust_both(&trust_pol, "acme", &req),
            expected,
            "{case}"
        );
    }

    // Verify PEER_POLICIES platform-table ACL matrix across Stage 2 roles through both evaluators.
    const INSPECT: &str = "gamja:InspectPlatformTable";
    let matrix: [(&str, &str, &str, &str, Decision); 31] = [
        ("id-vault", W, "idp", "_gamja.idp.directory", ALLOW),
        ("id-vault", W, "vault", "_gamja.vault.secrets", ALLOW),
        ("id-vault", W, "auth", "_gamja.auth.sessions", ALLOW),
        ("id-vault", R, "s3", "_gamja.s3.multipart", DENY),
        ("id-vault", R, "console", "_gamja.console.owners", DENY),
        ("gateway-table", R, "auth", "_gamja.auth.policies", ALLOW),
        ("gateway-table", R, "shield", "_gamja.shield.events", ALLOW),
        ("gateway-table", W, "auth", "_gamja.auth.sessions", DENY),
        ("gateway-table", W, "auth", "_gamja.auth.policies", DENY),
        (
            "gateway-table",
            W,
            "auth",
            "_gamja.auth.resource_policies",
            DENY,
        ),
        (
            "gateway-table",
            W,
            "shield",
            "_gamja.shield.quarantine",
            DENY,
        ),
        ("gateway-table", R, "console", "_gamja.console.owners", DENY),
        ("gateway-s3", W, "auth", "_gamja.auth.sessions", DENY),
        (
            "gateway-s3",
            W,
            "auth",
            "_gamja.auth.resource_policies",
            ALLOW,
        ),
        ("gateway-s3", W, "auth", "_gamja.auth.policies", DENY),
        ("gateway-s3", W, "shield", "_gamja.shield.quarantine", DENY),
        ("gateway-s3", W, "autorag", "_gamja.autorag.outbox", DENY),
        ("gateway-s3", W, "autorag", "_gamja.autorag.policies", DENY),
        ("gateway-nfs", W, "auth", "_gamja.auth.sessions", DENY),
        ("gateway-nfs", R, "auth", "_gamja.auth.policies", ALLOW),
        ("gateway-sqs", W, "sqs", "_gamja.sqs.queues", ALLOW),
        ("gateway-rdb", W, "rdb", "_gamja.rdb.meta", ALLOW),
        ("autopilot", W, "autopilot", "_gamja.autopilot.state", ALLOW),
        ("console", INSPECT, "idp", "_gamja.idp.directory", ALLOW),
        ("console", R, "registry", "_gamja.registry.tags", ALLOW),
        ("console", W, "registry", "_gamja.registry.tags", DENY),
        ("console", W, "console", "_gamja.console.owners", ALLOW),
        (
            "gateway-function",
            W,
            "function",
            "_gamja.function.functions",
            ALLOW,
        ),
        ("gateway-function", W, "auth", "_gamja.auth.sessions", DENY),
        (
            "gateway-function",
            W,
            "auth",
            "_gamja.auth.resource_policies",
            DENY,
        ),
        (
            "gateway-function",
            R,
            "shield",
            "_gamja.shield.events",
            ALLOW,
        ),
    ];
    let check_table = |role: &str, action: &str, service: &str, table: &str, expected: Decision| {
        let res = format!("arn:gamja:platform-table:::service/{service}/{table}");
        assert_eq!(
            builtin_peer_decision(role, action, &res),
            expected,
            "{role} {action} {service}/{table}"
        );
    };
    for (role, action, service, table, expected) in matrix {
        check_table(role, action, service, table, expected);
    }
    for forbidden in ["idp", "vault", "s3", "registry", "sqs", "rdb"] {
        check_table(
            "gateway-table",
            R,
            forbidden,
            &format!("_gamja.{forbidden}.t"),
            DENY,
        );
    }
    for gw in [
        "gateway-registry",
        "gateway-webdav",
        "gateway-sqs",
        "gateway-rdb",
    ] {
        check_table(gw, R, "auth", "_gamja.auth.sessions", ALLOW);
        check_table(gw, W, "auth", "_gamja.auth.policies", DENY);
        check_table(gw, W, "auth", "_gamja.auth.resource_policies", DENY);
    }
}

#[test]
fn service_principal_trust_compilation_and_matching() {
    let trust = |json: &str| compile_policy(json, PolicyKind::RoleTrust).unwrap();
    let single = trust(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}"#,
    );
    let multi = trust(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":["lambda.amazonaws.com","events.amazonaws.com"]},"Action":"sts:AssumeRole"}]}"#,
    );
    let aws_only = trust(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#,
    );
    let wildcard = trust(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}"#,
    );
    let wildcard_deny = trust(
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"},{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}"#,
    );

    let svc = |name: &str| {
        Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::Service,
            arn: format!("arn:gamja:service:::{name}"),
            namespace: "root".to_owned(),
            userid: name.to_owned(),
            role_name: None,
            role_session_name: None,
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::Service,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap()
    };

    let lambda_svc = svc("lambda.amazonaws.com");
    let events_svc = svc("events.amazonaws.com");
    let other_svc = svc("ec2.amazonaws.com");
    let user = role_principal("root", "dev", "sess-1");

    for (case, policy, principal, expected) in [
        ("single/lambda", &single, &lambda_svc, ALLOW),
        ("single/other", &single, &other_svc, DENY),
        ("single/user", &single, &user, DENY),
        ("multi/events", &multi, &events_svc, ALLOW),
        ("wildcard/lambda", &wildcard, &lambda_svc, DENY),
        ("wildcard_deny/lambda", &wildcard_deny, &lambda_svc, XDENY),
        ("wildcard/user", &wildcard, &user, ALLOW),
        ("aws_only/lambda", &aws_only, &lambda_svc, DENY),
    ] {
        let req = RequestContext::new(
            principal,
            "sts:AssumeRole",
            "arn:gamja:iam::root:role/fn-exec",
            1_700_000_000,
        );
        assert_eq!(eval_trust_both(policy, "trust", &req), expected, "{case}");
    }
}

#[test]
fn iam_passed_to_service_condition_and_lambda_actions_and_arns() {
    for valid in [
        "arn:aws:lambda:us-east-1:000000000000:function:my-fn",
        "arn:aws:lambda:us-east-1:000000000000:function:my-fn:$LATEST",
        "arn:gamja:lambda:us-east-1:acme:function:hello_world:1",
        "arn:gamja:lambda::root:function:worker:prod",
    ] {
        let parsed = parse_arn(valid).unwrap_or_else(|e| panic!("expected valid {valid}: {e}"));
        assert_eq!(parsed.service, "lambda");
    }
    for invalid in [
        "arn:aws:lambda:us-east-1:000000000000:layer:my-layer",
        "arn:aws:lambda:us-east-1:000000000000:function:",
        "arn:aws:lambda:us-east-1:000000000000:function:my-fn:",
        "arn:aws:lambda:us-east-1:000000000000:function:a/b",
        "arn:aws:lambda:us-east-1:000000000000:function:my-fn:1:extra",
    ] {
        assert!(
            parse_arn(invalid).is_err(),
            "expected invalid Lambda ARN {invalid}"
        );
    }

    let effective = managed_set(
        "lambda-dev",
        "root",
        r#"{
          "Version": "2012-10-17",
          "Statement": [
            {
              "Effect": "Allow",
              "Action": [
                "lambda:CreateFunction",
                "lambda:GetFunction",
                "lambda:GetFunctionConfiguration",
                "lambda:ListFunctions",
                "lambda:UpdateFunctionCode",
                "lambda:UpdateFunctionConfiguration",
                "lambda:DeleteFunction",
                "lambda:InvokeFunction",
                "lambda:PublishVersion",
                "lambda:ListVersionsByFunction",
                "lambda:CreateAlias",
                "lambda:GetAlias",
                "lambda:ListAliases",
                "lambda:UpdateAlias",
                "lambda:DeleteAlias",
                "lambda:TagResource",
                "lambda:UntagResource",
                "lambda:ListTags"
              ],
              "Resource": "arn:gamja:lambda:*:root:function:*"
            },
            {
              "Effect": "Allow",
              "Action": "iam:PassRole",
              "Resource": "arn:gamja:iam::root:role/lambda-*",
              "Condition": {
                "StringEquals": { "iam:PassedToService": "lambda.amazonaws.com" }
              }
            }
          ]
        }"#,
    );

    let caller = role_principal("root", "dev", "s1");
    for (svc, expected) in [("lambda.amazonaws.com", ALLOW), ("ec2.amazonaws.com", DENY)] {
        let req = RequestContext::new(
            &caller,
            "iam:PassRole",
            "arn:gamja:iam::root:role/lambda-exec",
            1_700_000_000,
        )
        .with_passed_to_service(Some(svc));
        assert_eq!(eval_both(&effective, &req), expected, "PassRole to {svc}");
    }
}

#[test]
fn canonical_service_alias_ssot_and_typed_constructor_roundtrips() {
    for (aws, gamja) in [
        ("ecr", "registry"),
        ("lambda", "function"),
        ("dynamodb", "table"),
        ("rds", "rdb"),
        ("gamjavector", "vector"),
    ] {
        assert_eq!(canonical_service(aws), gamja);
        assert_eq!(canonical_service(gamja), gamja);
        assert_eq!(canonical_service(&aws.to_ascii_uppercase()), gamja);
        assert_eq!(aws_wire_service(gamja), aws);
        assert_eq!(aws_wire_service(aws), aws);
        assert_eq!(aws_wire_service(&gamja.to_ascii_uppercase()), aws);
    }
    for unchanged in ["s3", "sqs", "iam", "sts", "kms", "secretsmanager", "rds-db"] {
        assert_eq!(canonical_service(unchanged), unchanged);
        assert_eq!(aws_wire_service(unchanged), unchanged);
    }

    let cases = [
        (
            Arn::s3_bucket("my-bucket"),
            "arn:gamja:s3:::my-bucket",
            "arn:aws:s3:::my-bucket",
        ),
        (
            Arn::s3_object("my-bucket", "dir/file.txt"),
            "arn:gamja:s3:::my-bucket/dir/file.txt",
            "arn:aws:s3:::my-bucket/dir/file.txt",
        ),
        (
            Arn::s3_object("my-bucket", "/dir/file.txt"),
            "arn:gamja:s3:::my-bucket//dir/file.txt",
            "arn:aws:s3:::my-bucket//dir/file.txt",
        ),
        (
            Arn::sqs_queue("us-east-1", "000000000000", "orders.fifo"),
            "arn:gamja:sqs:us-east-1:root:orders.fifo",
            "arn:aws:sqs:us-east-1:000000000000:orders.fifo",
        ),
        (
            Arn::table("us-east-1", "root", "orders"),
            "arn:gamja:table:us-east-1:root:table/orders",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders",
        ),
        (
            Arn::function("us-east-1", "root", "my-fn", None),
            "arn:gamja:function:us-east-1:root:function:my-fn",
            "arn:aws:lambda:us-east-1:000000000000:function:my-fn",
        ),
        (
            Arn::function("us-east-1", "acme", "my-fn", Some("prod")),
            "arn:gamja:function:us-east-1:acme:function:my-fn:prod",
            "arn:aws:lambda:us-east-1:acme:function:my-fn:prod",
        ),
        (
            Arn::registry_repo("us-east-1", "root", "team/app"),
            "arn:gamja:registry:us-east-1:root:repository/team/app",
            "arn:aws:ecr:us-east-1:000000000000:repository/team/app",
        ),
        (
            Arn::registry_catalog("us-east-1", "root"),
            "arn:gamja:registry:us-east-1:root:catalog",
            "arn:aws:ecr:us-east-1:000000000000:catalog",
        ),
        (
            Arn::rdb_cluster("us-east-1", "root", "prod-cluster"),
            "arn:gamja:rdb:us-east-1:root:cluster:prod-cluster",
            "arn:aws:rds:us-east-1:000000000000:cluster:prod-cluster",
        ),
        (
            Arn::rdb_dbuser("us-east-1", "root", "prod-cluster", "app_user"),
            "arn:gamja:rds-db:us-east-1:root:dbuser:prod-cluster/app_user",
            "arn:aws:rds-db:us-east-1:000000000000:dbuser:prod-cluster/app_user",
        ),
        (
            Arn::iam_role("root", "reader"),
            "arn:gamja:iam::root:role/reader",
            "arn:aws:iam::000000000000:role/reader",
        ),
        (
            Arn::sts_assumed_role("root", "reader", "sess-1"),
            "arn:gamja:sts::root:assumed-role/reader/sess-1",
            "arn:aws:sts::000000000000:assumed-role/reader/sess-1",
        ),
    ];

    for (built, expected_gamja, expected_aws) in cases {
        assert_eq!(built.to_gamja_arn(), expected_gamja);
        assert_eq!(built.to_aws_arn(), expected_aws);

        let from_gamja = parse_arn(expected_gamja)
            .unwrap_or_else(|e| panic!("failed to parse {expected_gamja}: {e}"));
        let from_aws = parse_arn(expected_aws)
            .unwrap_or_else(|e| panic!("failed to parse {expected_aws}: {e}"));

        assert_eq!(from_gamja.canonical_service(), from_aws.canonical_service());
        assert_eq!(from_gamja.aws_wire_service(), from_aws.aws_wire_service());
        assert_eq!(from_gamja.to_gamja_arn(), expected_gamja);
        assert_eq!(from_aws.to_gamja_arn(), expected_gamja);
        assert_eq!(from_gamja.to_aws_arn(), expected_aws);
        assert_eq!(from_aws.to_aws_arn(), expected_aws);
    }

    // S3 object keys with leading slashes must remain distinct from keys without leading slashes.
    let leading_slash = Arn::s3_object("my-bucket", "/dir/file.txt");
    let no_leading_slash = Arn::s3_object("my-bucket", "dir/file.txt");
    assert_ne!(
        leading_slash.to_gamja_arn(),
        no_leading_slash.to_gamja_arn()
    );
    assert_ne!(leading_slash.to_aws_arn(), no_leading_slash.to_aws_arn());
}

#[test]
fn structural_arn_validation_for_canonical_and_aws_aliased_services() {
    for valid in [
        "arn:aws:ecr:us-east-1:000000000000:repository/team/app",
        "arn:gamja:registry:us-east-1:root:repository/team/app",
        "arn:aws:ecr:us-east-1:000000000000:catalog",
        "arn:gamja:registry:us-east-1:root:catalog",
        "arn:aws:sqs:us-east-1:000000000000:orders",
        "arn:gamja:sqs:us-east-1:root:orders.fifo",
        "arn:gamja:sqs:us-east-1:acme:orders_v2.fifo",
        "arn:gamja:function:us-east-1:root:function:worker",
        "arn:gamja:function:us-east-1:acme:function:worker:$LATEST",
        "arn:aws:lambda:us-east-1:000000000000:function:worker:prod",
        "arn:gamja:table:us-east-1:root:table/orders",
        "arn:gamja:table:us-east-1:root:table/orders/index/by_status",
        "arn:aws:dynamodb:us-east-1:000000000000:table/orders/stream/2025-01-01T00:00:00.000",
        "arn:gamja:rdb:us-east-1:root:cluster:prod",
        "arn:gamja:rdb:us-east-1:acme:db:analytics",
        "arn:aws:rds:us-east-1:000000000000:subgrp:default",
        "arn:aws:gamjavector:us-east-1:000000000000:index/docs",
        "arn:gamja:vector:us-east-1:root:table/docs",
    ] {
        assert!(parse_arn(valid).is_ok(), "expected valid ARN: {valid}");
    }

    for invalid in [
        "arn:aws:ecr:us-east-1:000000000000:repository/",
        "arn:aws:ecr:us-east-1:000000000000:image/app",
        "arn:gamja:registry:us-east-1:root:repository/../evil",
        "arn:gamja:registry:::repository/app",
        "arn:gamja:registry:::catalog",
        "arn:gamja:registry:us-east-1::repository/app",
        "arn:gamja:registry::root:repository/app",
        "arn:aws:ecr:::repository/app",
        "arn:aws:sqs:us-east-1:000000000000:",
        "arn:gamja:sqs:us-east-1:root:bad/queue",
        "arn:gamja:sqs:us-east-1:root:bad:queue",
        "arn:gamja:sqs:us-east-1:root:bad queue",
        "arn:gamja:sqs:us-east-1:root:..",
        "arn:gamja:function:us-east-1:root:layer:my-layer",
        "arn:gamja:function:us-east-1:root:function:",
        "arn:gamja:function:us-east-1:root:function:fn:1:extra",
        "arn:gamja:table:us-east-1:root:table/",
        "arn:gamja:table:us-east-1:root:table/orders/index",
        "arn:gamja:table:us-east-1:root:table/orders/index/gsi1/extra",
        "arn:aws:dynamodb:us-east-1:000000000000:table/orders/other/x",
        "arn:gamja:rdb:us-east-1:root:cluster:",
        "arn:gamja:rdb:us-east-1:root:db:",
        "arn:gamja:rdb:us-east-1:root:subgrp:",
        "arn:gamja:rdb:us-east-1:root:snapshot:s1",
        "arn:gamja:rdb:us-east-1:root:cluster:a/b",
        "arn:aws:gamjavector:us-east-1:000000000000:repo/docs",
    ] {
        assert!(parse_arn(invalid).is_err(), "must reject ARN: {invalid}");
    }
}

#[test]
fn unified_service_alias_and_registry_scope_matching_across_resource_conditions_and_principal() {
    type PolicyRow = (&'static str, &'static str, bool, Decision);
    type PolicyCase<'a> = (&'static str, &'static str, &'a [PolicyRow]);

    const REG_APP: &str = "arn:gamja:registry:us-east-1:root:repository/app";
    const REG_WEST: &str = "arn:gamja:registry:us-west-2:root:repository/app";
    const REG_ACME: &str = "arn:gamja:registry:us-east-1:acme:repository/app";
    const REG_UNSCOPED: &str = "arn:gamja:registry:::repository/app";
    const REG_NO_NS: &str = "arn:gamja:registry:us-east-1::repository/app";
    const REG_NO_REGION: &str = "arn:gamja:registry::root:repository/app";
    const REG_REPO_STAR: &str = "arn:gamja:registry:us-east-1:root:repository/*";
    const REG_STAR: &str = "arn:gamja:registry:us-east-1:root:*";
    const REG_CAT: &str = "arn:gamja:registry:us-east-1:root:catalog";
    const REG_CAT_WEST: &str = "arn:gamja:registry:us-west-2:root:catalog";
    const ECR_APP: &str = "arn:aws:ecr:us-east-1:000000000000:repository/app";
    const ECR_WEST_ACME: &str = "arn:aws:ecr:us-west-2:acme:repository/app";
    const ECR_CAT: &str = "arn:aws:ecr:us-east-1:000000000000:catalog";
    const ECR_CAT_WEST: &str = "arn:aws:ecr:us-west-2:acme:catalog";
    const TBL_PROD: &str = "arn:gamja:table:us-east-1:root:table/prod-orders";
    const DDB_PROD: &str = "arn:aws:dynamodb:us-east-1:000000000000:table/prod-orders";
    const TBL_DEV: &str = "arn:gamja:table:us-east-1:root:table/dev-orders";
    const PULL: &str = "registry:Pull";
    const CAT: &str = "registry:Catalog";

    let caller = role_principal("root", "dev", "s1");

    // 1. All 5 service alias pairs + dual partition + 000000000000 <-> root in Resource, ArnEquals, ArnLike.
    for (action, aws_arn, gamja_arn, mismatch_arn) in [
        (PULL, ECR_APP, REG_APP, REG_WEST),
        (
            "lambda:InvokeFunction",
            "arn:aws:lambda:us-east-1:000000000000:function:worker:prod",
            "arn:gamja:function:us-east-1:root:function:worker:prod",
            "arn:gamja:function:us-east-1:acme:function:worker:prod",
        ),
        (
            "dynamodb:GetItem",
            "arn:aws:dynamodb:us-east-1:000000000000:table/orders",
            "arn:gamja:table:us-east-1:root:table/orders",
            "arn:gamja:table:us-east-1:root:table/other",
        ),
        (
            "rds-data:ExecuteStatement",
            "arn:aws:rds:us-east-1:000000000000:cluster:prod",
            "arn:gamja:rdb:us-east-1:root:cluster:prod",
            "arn:gamja:rdb:us-west-2:root:cluster:prod",
        ),
        (
            "gamjavector:Query",
            "arn:aws:gamjavector:us-east-1:000000000000:index/docs",
            "arn:gamja:vector:us-east-1:root:index/docs",
            "arn:gamja:vector:us-east-1:acme:index/docs",
        ),
    ] {
        assert!(match_arn(aws_arn, gamja_arn, false));
        assert!(match_arn(gamja_arn, aws_arn, false));
        assert!(match_arn(aws_arn, gamja_arn, true));
        assert!(!match_arn(aws_arn, mismatch_arn, true));

        let eff = managed_set(
            "alias-pol",
            "root",
            &format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{action}","Resource":"{aws_arn}","Condition":{{"ArnEquals":{{"aws:ResourceTag/source_arn":"{aws_arn}"}},"ArnLike":{{"aws:ResourceTag/source_arn":"{gamja_arn}"}}}}}}]}}"#
            ),
        );
        for (case, res, tag, expected) in [
            ("alias match", gamja_arn, gamja_arn, ALLOW),
            ("resource mismatch", mismatch_arn, gamja_arn, DENY),
            ("condition mismatch", gamja_arn, mismatch_arn, DENY),
        ] {
            let tags = BTreeMap::from([("source_arn".to_owned(), tag.to_owned())]);
            let req =
                RequestContext::new(&caller, action, res, 1_700_000_000).with_resource_tags(&tags);
            assert_eq!(eval_both(&eff, &req), expected, "{action}/{case}");
        }
    }

    // 2. Registry scope/wildcard/alias match_arn boundary matrix.
    for (pat, cand, wildcard, expected) in [
        (REG_NO_NS, REG_APP, true, false),
        (REG_NO_REGION, REG_APP, true, false),
        ("arn:gamja:registry:::repository/*", REG_APP, true, false),
        (
            "arn:gamja:registry:::repository/*",
            REG_UNSCOPED,
            true,
            false,
        ),
        (REG_REPO_STAR, REG_APP, true, true),
        (REG_REPO_STAR, REG_WEST, true, false),
        (REG_REPO_STAR, REG_ACME, true, false),
        (REG_STAR, REG_APP, true, true),
        (REG_STAR, REG_CAT, true, true),
        (REG_STAR, ECR_APP, true, true),
        (REG_STAR, ECR_CAT, true, true),
        (REG_CAT, REG_CAT, true, true),
        (REG_CAT, ECR_CAT, true, true),
        ("arn:aws:dynamo*:*:*:table/prod-*", TBL_PROD, true, true),
        ("arn:gamja:tab*:*:*:table/prod-*", DDB_PROD, true, true),
        (
            "arn:aws:dynamo*:*:*:table/prod-orders",
            TBL_PROD,
            false,
            false,
        ),
    ] {
        assert_eq!(
            match_arn(pat, cand, wildcard),
            expected,
            "match_arn({pat}, {cand}, {wildcard})"
        );
    }
    for cand in [
        REG_UNSCOPED,
        REG_NO_NS,
        REG_NO_REGION,
        "arn:gamja:registry:::catalog",
        "arn:aws:ecr:::repository/app",
    ] {
        assert!(
            !match_arn("arn:gamja:registry:*:*:repository/app", cand, true),
            "{cand}"
        );
        assert!(!match_arn("arn:gamja:registry:*:*:*", cand, true), "{cand}");
    }
    for pat in [
        "arn:aws:ecr:::repository/app",
        "arn:aws:registry:::repository/app",
        "arn:gamja:ecr:::repository/app",
    ] {
        for cand in [REG_APP, ECR_APP, ECR_WEST_ACME] {
            assert!(!match_arn(pat, cand, true), "{pat} vs {cand}");
        }
    }
    for pat in ["arn:gamja:registry:::catalog", "arn:gamja:registry:::*"] {
        for cand in [REG_CAT, ECR_CAT, ECR_CAT_WEST, REG_APP, ECR_APP] {
            assert!(!match_arn(pat, cand, true), "{pat} vs {cand} (like)");
            assert!(!match_arn(pat, cand, false), "{pat} vs {cand} (exact)");
        }
    }

    // 2b. Policy evaluation matrices (both NoTrace and Recorder evaluators via eval_both).
    let policy_cases: [PolicyCase<'_>; 7] = [
        (
            "explicit-ecr",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:Pull","Resource":"arn:aws:ecr:us-east-1:000000000000:repository/app"}]}"#,
            &[
                (PULL, REG_APP, false, ALLOW),
                (PULL, REG_WEST, false, DENY),
                (PULL, REG_ACME, false, DENY),
                (PULL, REG_UNSCOPED, false, DENY),
            ],
        ),
        (
            "legacy-reg",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:Pull","Resource":"arn:gamja:registry:::repository/app","Condition":{"ArnEquals":{"aws:ResourceTag/source_arn":"arn:gamja:registry:::repository/app"}}}]}"#,
            &[
                (PULL, REG_APP, true, DENY),
                (PULL, ECR_WEST_ACME, true, DENY),
                (PULL, REG_UNSCOPED, true, DENY),
                (PULL, REG_NO_NS, true, DENY),
                (PULL, REG_NO_REGION, true, DENY),
            ],
        ),
        (
            "aws-unscoped-ecr",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:Pull","Resource":"arn:aws:ecr:::repository/app"}]}"#,
            &[
                (PULL, REG_APP, false, DENY),
                (PULL, ECR_APP, false, DENY),
                (PULL, ECR_WEST_ACME, false, DENY),
            ],
        ),
        (
            "unscoped-non-repo-registry",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:*","Resource":["arn:gamja:registry:::catalog","arn:gamja:registry:::*"]}]}"#,
            &[
                (CAT, REG_CAT, false, DENY),
                (CAT, ECR_CAT, false, DENY),
                (CAT, ECR_CAT_WEST, false, DENY),
                (PULL, REG_APP, false, DENY),
                (PULL, ECR_APP, false, DENY),
            ],
        ),
        (
            "scoped-wildcard-registry",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:*","Resource":"arn:gamja:registry:us-east-1:root:*"}]}"#,
            &[
                (PULL, REG_APP, false, ALLOW),
                (CAT, REG_CAT, false, ALLOW),
                (CAT, ECR_CAT, false, ALLOW),
                (CAT, REG_CAT_WEST, false, DENY),
                (CAT, REG_ACME, false, DENY),
            ],
        ),
        (
            "scoped-catalog-registry",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"registry:Catalog","Resource":"arn:gamja:registry:us-east-1:root:catalog"}]}"#,
            &[
                (CAT, REG_CAT, false, ALLOW),
                (CAT, REG_CAT_WEST, false, DENY),
            ],
        ),
        (
            "glob-deny-table",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"},{"Effect":"Deny","Action":"dynamodb:*","Resource":"arn:aws:dynamo*:*:*:table/prod-*"}]}"#,
            &[
                ("dynamodb:DeleteTable", TBL_PROD, false, XDENY),
                ("dynamodb:DeleteTable", DDB_PROD, false, XDENY),
                ("dynamodb:GetItem", TBL_DEV, false, ALLOW),
            ],
        ),
    ];
    for (pol_id, pol_json, rows) in policy_cases {
        let eff = managed_set(pol_id, "root", pol_json);
        for (action, resource, tag_self, expected) in rows {
            let tags = BTreeMap::from([("source_arn".to_owned(), (*resource).to_owned())]);
            let mut req = RequestContext::new(&caller, action, resource, 1_700_000_000);
            if *tag_self {
                req = req.with_resource_tags(&tags);
            }
            assert_eq!(
                eval_both(&eff, &req),
                *expected,
                "{pol_id}/{action}/{resource}"
            );
        }
    }

    // 3. Principal.AWS <-> Principal.Gamja dual-partition & root alias matching.
    let aws_caller = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:aws:sts::000000000000:assumed-role/dev/s1".into(),
        namespace: "root".into(),
        userid: "dev:s1".into(),
        role_name: Some("dev".into()),
        role_session_name: Some("s1".into()),
        source_identity: None,
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap();
    for (id, pol_json, principal) in [
        (
            "res-pol-aws",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::000000000000:role/dev"},"Action":"s3:GetObject","Resource":"arn:aws:s3:::shared/*"}]}"#,
            &caller,
        ),
        (
            "res-pol-gamja",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Gamja":"arn:gamja:sts::root:assumed-role/dev/*"},"Action":"s3:GetObject","Resource":"arn:gamja:s3:::shared/*"}]}"#,
            &aws_caller,
        ),
    ] {
        let eff = EffectiveSet::build(EffectiveSetInput {
            resource_policy: Some(doc(id, "root", PolicyKind::Resource, pol_json)),
            ..Default::default()
        })
        .unwrap();
        let req = RequestContext::new(
            principal,
            "s3:GetObject",
            "arn:gamja:s3:::shared/file.txt",
            1_700_000_000,
        );
        assert_eq!(eval_both(&eff, &req), Decision::Allow, "{id}");
    }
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

#[test]
fn elasticache_kvstore_arn_normalization_and_validation() {
    let parsed =
        parse_arn("arn:aws:elasticache:us-east-1:123456789012:cluster:prod").expect("valid arn");
    assert_eq!(parsed.canonical_service(), "kvstore");
    assert_eq!(parsed.aws_wire_service(), "elasticache");
    assert_eq!(
        parsed.to_gamja_arn(),
        "arn:gamja:kvstore:us-east-1:123456789012:cluster:prod"
    );
    assert_eq!(
        parsed.to_aws_arn(),
        "arn:aws:elasticache:us-east-1:123456789012:cluster:prod"
    );

    // Typed constructors roundtrip cleanly across both partitions.
    let cluster = Arn::kvstore_cluster("us-east-1", "root", "prod");
    assert_eq!(
        cluster.to_gamja_arn(),
        "arn:gamja:kvstore:us-east-1:root:cluster:prod"
    );
    assert_eq!(
        cluster.to_aws_arn(),
        "arn:aws:elasticache:us-east-1:000000000000:cluster:prod"
    );
    let user = Arn::kvstore_user("us-east-1", "acme", "prod", "app");
    assert_eq!(
        user.to_gamja_arn(),
        "arn:gamja:kvstore:us-east-1:acme:user:prod/app"
    );
    assert_eq!(
        user.to_aws_arn(),
        "arn:aws:elasticache:us-east-1:acme:user:prod/app"
    );
    assert_eq!(
        Arn::kvstore_usergroup("us-east-1", "acme", "devs").to_aws_arn(),
        "arn:aws:elasticache:us-east-1:acme:usergroup:devs"
    );
    assert_eq!(
        Arn::kvstore_replication_group("us-east-1", "acme", "rg-1").to_aws_arn(),
        "arn:aws:elasticache:us-east-1:acme:replicationgroup:rg-1"
    );
    assert_eq!(
        Arn::kvstore_snapshot("us-east-1", "acme", "snap-1").to_aws_arn(),
        "arn:aws:elasticache:us-east-1:acme:snapshot:snap-1"
    );

    for valid in [
        "arn:gamja:kvstore:us-east-1:acme:cluster:prod",
        "arn:aws:elasticache:us-east-1:acme:user:prod/app",
        "arn:gamja:kvstore:us-east-1:acme:usergroup:devs",
        "arn:aws:elasticache:us-east-1:acme:replicationgroup:rg-1",
        "arn:gamja:kvstore:us-east-1:acme:snapshot:snap-1",
    ] {
        parse_arn(valid).unwrap_or_else(|e| panic!("expected valid kvstore ARN {valid}: {e}"));
    }

    for invalid in [
        "arn:gamja:kvstore:us-east-1:acme:cluster:",
        "arn:gamja:kvstore:us-east-1:acme:cluster:prod/sub",
        "arn:gamja:kvstore:us-east-1:acme:cluster:..",
        "arn:aws:elasticache:us-east-1:acme:user:prod",
        "arn:aws:elasticache:us-east-1:acme:user:prod/",
        "arn:aws:elasticache:us-east-1:acme:user:/app",
        "arn:aws:elasticache:us-east-1:acme:user:prod/a/b",
        "arn:gamja:kvstore:us-east-1:acme:usergroup:",
        "arn:gamja:kvstore:us-east-1:acme:replicationgroup:../escape",
        "arn:gamja:kvstore:us-east-1:acme:snapshot:",
        "arn:gamja:kvstore:us-east-1:acme:unknown:foo",
    ] {
        assert!(
            parse_arn(invalid).is_err(),
            "expected invalid kvstore ARN to fail closed: {invalid}"
        );
    }
}

#[test]
fn elasticache_and_kvstore_iam_policies_evaluate_bidirectionally() {
    const KV_PROD: &str = "arn:gamja:kvstore:us-east-1:123456789012:cluster:prod";
    const EC_PROD: &str = "arn:aws:elasticache:us-east-1:123456789012:cluster:prod";
    let caller = role_principal("123456789012", "app", "s1");

    let aws_set = managed_set(
        "aws-pol",
        "123456789012",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["elasticache:Connect","elasticache:Describe*"],"Resource":"arn:aws:elasticache:us-east-1:123456789012:cluster:prod"}]}"#,
    );
    let gamja_set = managed_set(
        "gamja-pol",
        "123456789012",
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["kvstore:Connect","kvstore:DescribeClusters"],"Resource":"arn:gamja:kvstore:us-east-1:123456789012:cluster:prod"},{"Effect":"Deny","Action":"elasticache:DeleteCluster","Resource":"arn:aws:elasticache:us-east-1:123456789012:cluster:prod"}]}"#,
    );

    for (case, set, action, resource, expected) in [
        (
            "aws->kv connect",
            &aws_set,
            "kvstore:Connect",
            KV_PROD,
            ALLOW,
        ),
        (
            "aws->kv describe",
            &aws_set,
            "kvstore:DescribeClusters",
            KV_PROD,
            ALLOW,
        ),
        (
            "aws->kv delete",
            &aws_set,
            "kvstore:DeleteCluster",
            KV_PROD,
            DENY,
        ),
        (
            "kv->ec connect",
            &gamja_set,
            "elasticache:Connect",
            EC_PROD,
            ALLOW,
        ),
        (
            "kv->kv explicit deny",
            &gamja_set,
            "kvstore:DeleteCluster",
            KV_PROD,
            XDENY,
        ),
    ] {
        let req = RequestContext::new(&caller, action, resource, 1_700_000_000);
        assert_eq!(eval_both(set, &req), expected, "{case}");
    }
}
