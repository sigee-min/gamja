use super::*;
use std::{collections::BTreeMap, net::IpAddr, sync::Arc};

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
        let peer = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::Peer,
            arn: format!("arn:gamja:peer:::{role}/node-1"),
            namespace: "root".into(),
            userid: format!("{role}/node-1"),
            role_name: None,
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
            peer_node_id: Some("node-1".into()),
        })
        .unwrap();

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
    let trust_pol = compile_policy(
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity",
             "Condition":{"Bool":{"gamja:email_verified":"true"}}}
        ]}"#,
        PolicyKind::RoleTrust,
    )
    .unwrap();
    let p_unverified = role_principal("acme", "reader", "s1");
    assert_eq!(
        eval_trust_both(
            &trust_pol,
            "acme",
            &RequestContext::new(
                &p_unverified,
                "sts:AssumeRoleWithWebIdentity",
                "arn:gamja:iam::acme:role/reader",
                100,
            ),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
    assert_eq!(
        eval_trust_both(
            &trust_pol,
            "acme",
            &RequestContext::new(
                &p_unverified,
                "sts:AssumeRoleWithWebIdentity",
                "arn:gamja:iam::acme:role/reader",
                100,
            )
            .with_email_verified(Some(true)),
        ),
        Decision::Allow
    );

    let mut verified_claims_spec = AuthenticatedPrincipalSpec {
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
        claims: BTreeMap::from([("email_verified".into(), vec!["true".into()])]),
        auth_method: AuthMethod::OidcBearer,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    };
    let p_claim = Principal::authenticated(verified_claims_spec.clone()).unwrap();
    assert_eq!(
        eval_trust_both(
            &trust_pol,
            "acme",
            &RequestContext::new(
                &p_claim,
                "sts:AssumeRoleWithWebIdentity",
                "arn:gamja:iam::acme:role/reader",
                100,
            ),
        ),
        Decision::Allow
    );
    verified_claims_spec
        .claims
        .insert("email_verified".into(), vec!["false".into()]);
    let p_claim_false = Principal::authenticated(verified_claims_spec).unwrap();
    assert_eq!(
        eval_trust_both(
            &trust_pol,
            "acme",
            &RequestContext::new(
                &p_claim_false,
                "sts:AssumeRoleWithWebIdentity",
                "arn:gamja:iam::acme:role/reader",
                100,
            ),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );

    // Verify PEER_POLICIES platform-table ACL matrix across Stage 2 roles.
    let check_peer = |role: &str, action: &str, service: &str, table: &str| -> bool {
        let pol = builtin::peer_policy_for_role_name(role).expect("missing peer policy");
        let set = EffectiveSet::build(EffectiveSetInput {
            identity_docs: vec![AuthzDoc {
                doc_id: format!("peer-{role}"),
                authoring_namespace: "root".into(),
                kind: PolicyKind::Managed,
                policy: pol,
            }],
            ..Default::default()
        })
        .unwrap();
        let peer = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::Peer,
            arn: format!("arn:gamja:peer:::{role}/n1"),
            namespace: "root".into(),
            userid: format!("{role}/n1"),
            role_name: Some(role.into()),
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
            peer_node_id: Some("n1".into()),
        })
        .unwrap();
        let res = format!("arn:gamja:platform-table:::service/{service}/{table}");
        eval_both(&set, &RequestContext::new(&peer, action, &res, 100)).is_allow()
    };

    assert!(check_peer(
        "id-vault",
        "peer:PlatformTableWrite",
        "idp",
        "_gamja.idp.directory"
    ));
    assert!(check_peer(
        "id-vault",
        "peer:PlatformTableWrite",
        "vault",
        "_gamja.vault.secrets"
    ));
    assert!(check_peer(
        "id-vault",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.sessions"
    ));
    assert!(!check_peer(
        "id-vault",
        "peer:PlatformTableRead",
        "s3",
        "_gamja.s3.multipart"
    ));

    assert!(check_peer(
        "gateway-table",
        "peer:PlatformTableRead",
        "auth",
        "_gamja.auth.policies"
    ));
    assert!(check_peer(
        "gateway-table",
        "peer:PlatformTableRead",
        "shield",
        "_gamja.shield.events"
    ));
    assert!(!check_peer(
        "gateway-table",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.sessions"
    ));
    assert!(!check_peer(
        "gateway-table",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.policies"
    ));
    assert!(!check_peer(
        "gateway-table",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.resource_policies"
    ));
    assert!(!check_peer(
        "gateway-table",
        "peer:PlatformTableWrite",
        "shield",
        "_gamja.shield.quarantine"
    ));
    for forbidden in ["idp", "vault", "s3", "registry", "sqs", "rdb"] {
        assert!(
            !check_peer(
                "gateway-table",
                "peer:PlatformTableRead",
                forbidden,
                &format!("_gamja.{forbidden}.t")
            ),
            "gateway-table must have 0 access to {forbidden}"
        );
    }
    assert!(!check_peer(
        "gateway-s3",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.sessions"
    ));
    assert!(check_peer(
        "gateway-s3",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.resource_policies"
    ));
    assert!(!check_peer(
        "gateway-s3",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.policies"
    ));
    assert!(!check_peer(
        "gateway-s3",
        "peer:PlatformTableWrite",
        "shield",
        "_gamja.shield.quarantine"
    ));
    assert!(!check_peer(
        "gateway-s3",
        "peer:PlatformTableWrite",
        "autorag",
        "_gamja.autorag.outbox"
    ));
    assert!(!check_peer(
        "gateway-s3",
        "peer:PlatformTableWrite",
        "autorag",
        "_gamja.autorag.policies"
    ));
    for auth_gw in [
        "gateway-registry",
        "gateway-webdav",
        "gateway-sqs",
        "gateway-rdb",
    ] {
        assert!(
            check_peer(
                auth_gw,
                "peer:PlatformTableRead",
                "auth",
                "_gamja.auth.sessions"
            ),
            "{auth_gw} must read _gamja.auth.sessions for read-only Authority verification"
        );
        assert!(
            !check_peer(
                auth_gw,
                "peer:PlatformTableWrite",
                "auth",
                "_gamja.auth.policies"
            ),
            "{auth_gw} must stay read-only on _gamja.auth.policies"
        );
        assert!(
            !check_peer(
                auth_gw,
                "peer:PlatformTableWrite",
                "auth",
                "_gamja.auth.resource_policies"
            ),
            "{auth_gw} must stay read-only on _gamja.auth.resource_policies"
        );
    }
    assert!(!check_peer(
        "gateway-nfs",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.sessions"
    ));
    assert!(check_peer(
        "gateway-nfs",
        "peer:PlatformTableRead",
        "auth",
        "_gamja.auth.policies"
    ));
    assert!(check_peer(
        "gateway-sqs",
        "peer:PlatformTableWrite",
        "sqs",
        "_gamja.sqs.queues"
    ));
    assert!(check_peer(
        "gateway-rdb",
        "peer:PlatformTableWrite",
        "rdb",
        "_gamja.rdb.meta"
    ));
    assert!(check_peer(
        "autopilot",
        "peer:PlatformTableWrite",
        "autopilot",
        "_gamja.autopilot.state"
    ));
    assert!(check_peer(
        "console",
        "gamja:InspectPlatformTable",
        "idp",
        "_gamja.idp.directory"
    ));
    assert!(check_peer(
        "console",
        "peer:PlatformTableRead",
        "registry",
        "_gamja.registry.tags"
    ));
    assert!(!check_peer(
        "console",
        "peer:PlatformTableWrite",
        "registry",
        "_gamja.registry.tags"
    ));
    assert!(check_peer(
        "console",
        "peer:PlatformTableWrite",
        "console",
        "_gamja.console.owners"
    ));
    assert!(!check_peer(
        "gateway-table",
        "peer:PlatformTableRead",
        "console",
        "_gamja.console.owners"
    ));
    assert!(!check_peer(
        "id-vault",
        "peer:PlatformTableRead",
        "console",
        "_gamja.console.owners"
    ));
    assert!(check_peer(
        "gateway-function",
        "peer:PlatformTableWrite",
        "function",
        "_gamja.function.functions"
    ));
    // #961: id-vault is the only STS session writer; gw-function mints through its peer RPC.
    assert!(!check_peer(
        "gateway-function",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.sessions"
    ));
    assert!(!check_peer(
        "gateway-function",
        "peer:PlatformTableWrite",
        "auth",
        "_gamja.auth.resource_policies"
    ));
    assert!(check_peer(
        "gateway-function",
        "peer:PlatformTableRead",
        "shield",
        "_gamja.shield.events"
    ));
}

#[test]
fn service_principal_trust_compilation_and_matching() {
    let single = compile_policy(
        r#"{
          "Version": "2012-10-17",
          "Statement": [{
            "Effect": "Allow",
            "Principal": { "Service": "lambda.amazonaws.com" },
            "Action": "sts:AssumeRole"
          }]
        }"#,
        PolicyKind::RoleTrust,
    )
    .unwrap();
    let multi = compile_policy(
        r#"{
          "Version": "2012-10-17",
          "Statement": [{
            "Effect": "Allow",
            "Principal": { "Service": ["lambda.amazonaws.com", "events.amazonaws.com"] },
            "Action": "sts:AssumeRole"
          }]
        }"#,
        PolicyKind::RoleTrust,
    )
    .unwrap();
    let aws_only = compile_policy(
        r#"{
          "Version": "2012-10-17",
          "Statement": [{
            "Effect": "Allow",
            "Principal": { "AWS": "*" },
            "Action": "sts:AssumeRole"
          }]
        }"#,
        PolicyKind::RoleTrust,
    )
    .unwrap();

    let wildcard = compile_policy(
        r#"{
          "Version": "2012-10-17",
          "Statement": [{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]
        }"#,
        PolicyKind::RoleTrust,
    )
    .unwrap();

    let wildcard_deny = compile_policy(
        r#"{
          "Version": "2012-10-17",
          "Statement": [
            {"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"},
            {"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}
          ]
        }"#,
        PolicyKind::RoleTrust,
    )
    .unwrap();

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

    let req_lambda = RequestContext::new(
        &lambda_svc,
        "sts:AssumeRole",
        "arn:gamja:iam::root:role/fn-exec",
        1_700_000_000,
    );
    let req_events = RequestContext::new(
        &events_svc,
        "sts:AssumeRole",
        "arn:gamja:iam::root:role/fn-exec",
        1_700_000_000,
    );
    let req_other = RequestContext::new(
        &other_svc,
        "sts:AssumeRole",
        "arn:gamja:iam::root:role/fn-exec",
        1_700_000_000,
    );
    let req_user = RequestContext::new(
        &user,
        "sts:AssumeRole",
        "arn:gamja:iam::root:role/fn-exec",
        1_700_000_000,
    );

    assert_eq!(
        eval_trust_both(&single, "trust", &req_lambda),
        Decision::Allow
    );
    assert_eq!(
        eval_trust_both(&single, "trust", &req_other),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
    assert_eq!(
        eval_trust_both(&single, "trust", &req_user),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
    assert_eq!(
        eval_trust_both(&multi, "trust", &req_events),
        Decision::Allow
    );
    assert_eq!(
        eval_trust_both(&wildcard, "trust", &req_lambda),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
    assert_eq!(
        eval_trust_both(&wildcard_deny, "trust", &req_lambda),
        Decision::Deny(DenyReason::EXPLICIT_DENY)
    );
    assert_eq!(
        eval_trust_both(&wildcard, "trust", &req_user),
        Decision::Allow
    );
    assert_eq!(
        eval_trust_both(&aws_only, "trust", &req_lambda),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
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

    let policy = compile_policy(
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
        PolicyKind::Managed,
    )
    .unwrap();

    let effective = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![AuthzDoc {
            doc_id: "lambda-dev".into(),
            authoring_namespace: "root".into(),
            kind: PolicyKind::Managed,
            policy: Arc::new(policy),
        }],
        namespace_boundaries: BTreeMap::new(),
        permission_boundary: None,
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();

    let caller = role_principal("root", "dev", "s1");
    let allow_pass = RequestContext::new(
        &caller,
        "iam:PassRole",
        "arn:gamja:iam::root:role/lambda-exec",
        1_700_000_000,
    )
    .with_passed_to_service(Some("lambda.amazonaws.com"));
    let deny_pass = RequestContext::new(
        &caller,
        "iam:PassRole",
        "arn:gamja:iam::root:role/lambda-exec",
        1_700_000_000,
    )
    .with_passed_to_service(Some("ec2.amazonaws.com"));

    assert_eq!(eval_both(&effective, &allow_pass), Decision::Allow);
    assert_eq!(
        eval_both(&effective, &deny_pass),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );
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
    let caller = role_principal("root", "dev", "s1");

    // 1. All 5 service alias pairs + dual partition + 000000000000 <-> root in Resource, ArnEquals, ArnLike.
    let alias_cases = [
        (
            "registry:Pull",
            "arn:aws:ecr:us-east-1:000000000000:repository/app",
            "arn:gamja:registry:us-east-1:root:repository/app",
            "arn:gamja:registry:us-west-2:root:repository/app",
        ),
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
    ];

    for (action, aws_arn, gamja_arn, mismatch_arn) in alias_cases {
        // Direct match_arn both directions (ArnEquals + ArnLike modes)
        assert!(match_arn(aws_arn, gamja_arn, false));
        assert!(match_arn(gamja_arn, aws_arn, false));
        assert!(match_arn(aws_arn, gamja_arn, true));
        assert!(!match_arn(aws_arn, mismatch_arn, true));

        // Resource + ArnEquals + ArnLike policy evaluation
        let pol_json = format!(
            r#"{{
              "Version":"2012-10-17",
              "Statement":[{{
                "Effect":"Allow",
                "Action":"{action}",
                "Resource":"{aws_arn}",
                "Condition":{{
                  "ArnEquals":{{"aws:ResourceTag/source_arn":"{aws_arn}"}},
                  "ArnLike":{{"aws:ResourceTag/source_arn":"{gamja_arn}"}}
                }}
              }}]
            }}"#
        );
        let eff = EffectiveSet::build(EffectiveSetInput {
            identity_docs: vec![doc("alias-pol", "root", PolicyKind::Managed, &pol_json)],
            namespace_boundaries: BTreeMap::new(),
            permission_boundary: None,
            session_policy: None,
            resource_policy: None,
        })
        .unwrap();

        let ok_tags = BTreeMap::from([("source_arn".to_owned(), gamja_arn.to_owned())]);
        let bad_tags = BTreeMap::from([("source_arn".to_owned(), mismatch_arn.to_owned())]);

        let ok_req = RequestContext::new(&caller, action, gamja_arn, 1_700_000_000)
            .with_resource_tags(&ok_tags);
        assert_eq!(
            eval_both(&eff, &ok_req),
            Decision::Allow,
            "expected Allow for {aws_arn} <-> {gamja_arn}"
        );

        let bad_res_req = RequestContext::new(&caller, action, mismatch_arn, 1_700_000_000)
            .with_resource_tags(&ok_tags);
        assert_eq!(
            eval_both(&eff, &bad_res_req),
            Decision::Deny(DenyReason::IMPLICIT_DENY),
            "expected Deny for mismatched resource {mismatch_arn}"
        );

        let bad_cond_req = RequestContext::new(&caller, action, gamja_arn, 1_700_000_000)
            .with_resource_tags(&bad_tags);
        assert_eq!(
            eval_both(&eff, &bad_cond_req),
            Decision::Deny(DenyReason::IMPLICIT_DENY),
            "expected Deny for mismatched ArnEquals/ArnLike {mismatch_arn}"
        );
    }

    // 2. Registry region/account isolation vs legacy empty-region/account policies.
    let explicit_eff = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "explicit-ecr",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[{
                "Effect":"Allow",
                "Action":"registry:Pull",
                "Resource":"arn:aws:ecr:us-east-1:000000000000:repository/app"
            }]}"#,
        )],
        namespace_boundaries: BTreeMap::new(),
        permission_boundary: None,
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();

    assert_eq!(
        eval_both(
            &explicit_eff,
            &RequestContext::new(
                &caller,
                "registry:Pull",
                "arn:gamja:registry:us-east-1:root:repository/app",
                1_700_000_000,
            ),
        ),
        Decision::Allow
    );
    for isolated in [
        "arn:gamja:registry:us-west-2:root:repository/app",
        "arn:gamja:registry:us-east-1:acme:repository/app",
        "arn:gamja:registry:::repository/app",
    ] {
        assert_eq!(
            eval_both(
                &explicit_eff,
                &RequestContext::new(&caller, "registry:Pull", isolated, 1_700_000_000),
            ),
            Decision::Deny(DenyReason::IMPLICIT_DENY),
            "explicit ECR policy must reject {isolated}"
        );
    }

    // Legacy unscoped registry policy (`arn:gamja:registry:::repository/...`) must be rejected
    // for both scoped and unscoped runtime ARNs without implicit upgrade.
    let legacy_eff = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "legacy-reg",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[{
                "Effect":"Allow",
                "Action":"registry:Pull",
                "Resource":"arn:gamja:registry:::repository/app",
                "Condition":{"ArnEquals":{"aws:ResourceTag/source_arn":"arn:gamja:registry:::repository/app"}}
            }]}"#,
        )],
        namespace_boundaries: BTreeMap::new(),
        permission_boundary: None,
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();

    for runtime_arn in [
        "arn:gamja:registry:us-east-1:root:repository/app",
        "arn:aws:ecr:us-west-2:acme:repository/app",
        "arn:gamja:registry:::repository/app",
        "arn:gamja:registry:us-east-1::repository/app",
        "arn:gamja:registry::root:repository/app",
    ] {
        let tags = BTreeMap::from([("source_arn".to_owned(), runtime_arn.to_owned())]);
        let req = RequestContext::new(&caller, "registry:Pull", runtime_arn, 1_700_000_000)
            .with_resource_tags(&tags);
        assert_eq!(
            eval_both(&legacy_eff, &req),
            Decision::Deny(DenyReason::IMPLICIT_DENY),
            "legacy unscoped registry policy must reject {runtime_arn}"
        );
    }
    // Unscoped candidates must never match even wildcard-scoped registry patterns.
    for unscoped_cand in [
        "arn:gamja:registry:::repository/app",
        "arn:gamja:registry:us-east-1::repository/app",
        "arn:gamja:registry::root:repository/app",
        "arn:gamja:registry:::catalog",
        "arn:aws:ecr:::repository/app",
    ] {
        assert!(
            !match_arn("arn:gamja:registry:*:*:repository/app", unscoped_cand, true),
            "wildcard-scoped registry pattern must reject unscoped candidate {unscoped_cand}"
        );
        assert!(
            !match_arn("arn:gamja:registry:*:*:*", unscoped_cand, true),
            "wildcard-scoped registry pattern must reject unscoped candidate {unscoped_cand}"
        );
    }

    // Partial-empty registry patterns must NOT bypass region/account isolation.
    assert!(!match_arn(
        "arn:gamja:registry:us-east-1::repository/app",
        "arn:gamja:registry:us-east-1:root:repository/app",
        true,
    ));
    assert!(!match_arn(
        "arn:gamja:registry::root:repository/app",
        "arn:gamja:registry:us-east-1:root:repository/app",
        true,
    ));

    // Strict empty-scope boundary: `arn:aws:ecr:::...`, `arn:aws:registry:::...`, and
    // `arn:gamja:ecr:::...` must NOT bypass region/account isolation.
    for non_legacy_pattern in [
        "arn:aws:ecr:::repository/app",
        "arn:aws:registry:::repository/app",
        "arn:gamja:ecr:::repository/app",
    ] {
        for scoped_runtime_arn in [
            "arn:gamja:registry:us-east-1:root:repository/app",
            "arn:aws:ecr:us-east-1:000000000000:repository/app",
            "arn:aws:ecr:us-west-2:acme:repository/app",
        ] {
            assert!(
                !match_arn(non_legacy_pattern, scoped_runtime_arn, true),
                "{non_legacy_pattern} must not match scoped ARN {scoped_runtime_arn}"
            );
        }
    }
    let aws_unscoped_ecr_eff = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "aws-unscoped-ecr",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[{
                "Effect":"Allow",
                "Action":"registry:Pull",
                "Resource":"arn:aws:ecr:::repository/app"
            }]}"#,
        )],
        namespace_boundaries: BTreeMap::new(),
        permission_boundary: None,
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();
    for scoped_runtime_arn in [
        "arn:gamja:registry:us-east-1:root:repository/app",
        "arn:aws:ecr:us-east-1:000000000000:repository/app",
        "arn:aws:ecr:us-west-2:acme:repository/app",
    ] {
        let req = RequestContext::new(&caller, "registry:Pull", scoped_runtime_arn, 1_700_000_000);
        assert_eq!(
            eval_both(&aws_unscoped_ecr_eff, &req),
            Decision::Deny(DenyReason::IMPLICIT_DENY),
            "empty-scoped AWS ECR policy must reject {scoped_runtime_arn}"
        );
    }

    // Legacy empty-scope registry interoperability only applies to `repository/` resources.
    // Unscoped catalog (`arn:gamja:registry:::catalog`) and whole-resource wildcard
    // (`arn:gamja:registry:::*`) must NOT bypass region/namespace isolation.
    for unscoped_non_repo_pattern in ["arn:gamja:registry:::catalog", "arn:gamja:registry:::*"] {
        for scoped_runtime_arn in [
            "arn:gamja:registry:us-east-1:root:catalog",
            "arn:aws:ecr:us-east-1:000000000000:catalog",
            "arn:aws:ecr:us-west-2:acme:catalog",
            "arn:gamja:registry:us-east-1:root:repository/app",
            "arn:aws:ecr:us-east-1:000000000000:repository/app",
        ] {
            assert!(
                !match_arn(unscoped_non_repo_pattern, scoped_runtime_arn, true),
                "{unscoped_non_repo_pattern} must not match scoped ARN {scoped_runtime_arn}"
            );
            assert!(
                !match_arn(unscoped_non_repo_pattern, scoped_runtime_arn, false),
                "{unscoped_non_repo_pattern} must not exact-match scoped ARN {scoped_runtime_arn}"
            );
        }
    }
    // Legacy `repository/*` wildcard must NOT match scoped or unscoped repository ARNs;
    // ordinary scoped matching allows only matching region + namespace.
    assert!(!match_arn(
        "arn:gamja:registry:::repository/*",
        "arn:gamja:registry:us-east-1:root:repository/app",
        true,
    ));
    assert!(!match_arn(
        "arn:gamja:registry:::repository/*",
        "arn:gamja:registry:::repository/app",
        true,
    ));
    assert!(match_arn(
        "arn:gamja:registry:us-east-1:root:repository/*",
        "arn:gamja:registry:us-east-1:root:repository/app",
        true,
    ));
    assert!(!match_arn(
        "arn:gamja:registry:us-east-1:root:repository/*",
        "arn:gamja:registry:us-west-2:root:repository/app",
        true,
    ));
    assert!(!match_arn(
        "arn:gamja:registry:us-east-1:root:repository/*",
        "arn:gamja:registry:us-east-1:acme:repository/app",
        true,
    ));
    let unscoped_non_repo_eff = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "unscoped-non-repo-registry",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[{
                "Effect":"Allow",
                "Action":"registry:*",
                "Resource":["arn:gamja:registry:::catalog","arn:gamja:registry:::*"]
            }]}"#,
        )],
        namespace_boundaries: BTreeMap::new(),
        permission_boundary: None,
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();
    for (action, scoped_runtime_arn) in [
        (
            "registry:Catalog",
            "arn:gamja:registry:us-east-1:root:catalog",
        ),
        (
            "registry:Catalog",
            "arn:aws:ecr:us-east-1:000000000000:catalog",
        ),
        ("registry:Catalog", "arn:aws:ecr:us-west-2:acme:catalog"),
        (
            "registry:Pull",
            "arn:gamja:registry:us-east-1:root:repository/app",
        ),
        (
            "registry:Pull",
            "arn:aws:ecr:us-east-1:000000000000:repository/app",
        ),
    ] {
        let req = RequestContext::new(&caller, action, scoped_runtime_arn, 1_700_000_000);
        assert_eq!(
            eval_both(&unscoped_non_repo_eff, &req),
            Decision::Deny(DenyReason::IMPLICIT_DENY),
            "unscoped catalog/wildcard registry policy must reject {scoped_runtime_arn}"
        );
    }

    // Explicitly scoped wildcard and catalog patterns still match within their region/namespace.
    for (pattern, runtime_arn) in [
        (
            "arn:gamja:registry:us-east-1:root:*",
            "arn:gamja:registry:us-east-1:root:repository/app",
        ),
        (
            "arn:gamja:registry:us-east-1:root:*",
            "arn:gamja:registry:us-east-1:root:catalog",
        ),
        (
            "arn:gamja:registry:us-east-1:root:*",
            "arn:aws:ecr:us-east-1:000000000000:repository/app",
        ),
        (
            "arn:gamja:registry:us-east-1:root:*",
            "arn:aws:ecr:us-east-1:000000000000:catalog",
        ),
        (
            "arn:gamja:registry:us-east-1:root:catalog",
            "arn:gamja:registry:us-east-1:root:catalog",
        ),
        (
            "arn:gamja:registry:us-east-1:root:catalog",
            "arn:aws:ecr:us-east-1:000000000000:catalog",
        ),
    ] {
        assert!(
            match_arn(pattern, runtime_arn, true),
            "scoped pattern {pattern} must match {runtime_arn}"
        );
    }
    let scoped_wildcard_eff = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "scoped-wildcard-registry",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[{
                "Effect":"Allow",
                "Action":"registry:*",
                "Resource":"arn:gamja:registry:us-east-1:root:*"
            }]}"#,
        )],
        namespace_boundaries: BTreeMap::new(),
        permission_boundary: None,
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();
    for (action, allowed_arn) in [
        (
            "registry:Pull",
            "arn:gamja:registry:us-east-1:root:repository/app",
        ),
        (
            "registry:Catalog",
            "arn:gamja:registry:us-east-1:root:catalog",
        ),
        (
            "registry:Catalog",
            "arn:aws:ecr:us-east-1:000000000000:catalog",
        ),
    ] {
        let req = RequestContext::new(&caller, action, allowed_arn, 1_700_000_000);
        assert_eq!(
            eval_both(&scoped_wildcard_eff, &req),
            Decision::Allow,
            "explicitly scoped wildcard policy must allow {allowed_arn}"
        );
    }
    for denied_arn in [
        "arn:gamja:registry:us-west-2:root:catalog",
        "arn:gamja:registry:us-east-1:acme:repository/app",
    ] {
        let req = RequestContext::new(&caller, "registry:Catalog", denied_arn, 1_700_000_000);
        assert_eq!(
            eval_both(&scoped_wildcard_eff, &req),
            Decision::Deny(DenyReason::IMPLICIT_DENY),
            "explicitly scoped wildcard policy must reject cross-scope {denied_arn}"
        );
    }
    let scoped_catalog_eff = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "scoped-catalog-registry",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[{
                "Effect":"Allow",
                "Action":"registry:Catalog",
                "Resource":"arn:gamja:registry:us-east-1:root:catalog"
            }]}"#,
        )],
        namespace_boundaries: BTreeMap::new(),
        permission_boundary: None,
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();
    assert_eq!(
        eval_both(
            &scoped_catalog_eff,
            &RequestContext::new(
                &caller,
                "registry:Catalog",
                "arn:gamja:registry:us-east-1:root:catalog",
                1_700_000_000,
            ),
        ),
        Decision::Allow
    );
    assert_eq!(
        eval_both(
            &scoped_catalog_eff,
            &RequestContext::new(
                &caller,
                "registry:Catalog",
                "arn:gamja:registry:us-west-2:root:catalog",
                1_700_000_000,
            ),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );

    // 2b. Service-glob patterns match both canonical and AWS-wire service spellings, including in
    // explicit Deny statements paired with a broader Allow.
    assert!(match_arn(
        "arn:aws:dynamo*:*:*:table/prod-*",
        "arn:gamja:table:us-east-1:root:table/prod-orders",
        true,
    ));
    assert!(match_arn(
        "arn:gamja:tab*:*:*:table/prod-*",
        "arn:aws:dynamodb:us-east-1:000000000000:table/prod-orders",
        true,
    ));
    assert!(!match_arn(
        "arn:aws:dynamo*:*:*:table/prod-orders",
        "arn:gamja:table:us-east-1:root:table/prod-orders",
        false,
    ));
    let service_glob_deny_eff = EffectiveSet::build(EffectiveSetInput {
        identity_docs: vec![doc(
            "glob-deny-table",
            "root",
            PolicyKind::Managed,
            r#"{"Version":"2012-10-17","Statement":[
                {
                    "Effect":"Allow",
                    "Action":"dynamodb:*",
                    "Resource":"*"
                },
                {
                    "Effect":"Deny",
                    "Action":"dynamodb:*",
                    "Resource":"arn:aws:dynamo*:*:*:table/prod-*"
                }
            ]}"#,
        )],
        namespace_boundaries: BTreeMap::new(),
        permission_boundary: None,
        session_policy: None,
        resource_policy: None,
    })
    .unwrap();
    for denied_arn in [
        "arn:gamja:table:us-east-1:root:table/prod-orders",
        "arn:aws:dynamodb:us-east-1:000000000000:table/prod-orders",
    ] {
        let req = RequestContext::new(&caller, "dynamodb:DeleteTable", denied_arn, 1_700_000_000);
        assert_eq!(
            eval_both(&service_glob_deny_eff, &req),
            Decision::Deny(DenyReason::EXPLICIT_DENY),
            "service-glob Deny (dynamo*) must explicitly deny {denied_arn}"
        );
    }
    let allowed_dev = RequestContext::new(
        &caller,
        "dynamodb:GetItem",
        "arn:gamja:table:us-east-1:root:table/dev-orders",
        1_700_000_000,
    );
    assert_eq!(
        eval_both(&service_glob_deny_eff, &allowed_dev),
        Decision::Allow
    );

    // 3. Principal.AWS <-> Principal.Gamja dual-partition & root alias matching.
    let res_pol_aws_principal = doc(
        "res-pol-aws",
        "root",
        PolicyKind::Resource,
        r#"{"Version":"2012-10-17","Statement":[{
            "Effect":"Allow",
            "Principal":{"AWS":"arn:aws:iam::000000000000:role/dev"},
            "Action":"s3:GetObject",
            "Resource":"arn:aws:s3:::shared/*"
        }]}"#,
    );
    let res_pol_gamja_principal = doc(
        "res-pol-gamja",
        "root",
        PolicyKind::Resource,
        r#"{"Version":"2012-10-17","Statement":[{
            "Effect":"Allow",
            "Principal":{"Gamja":"arn:gamja:sts::root:assumed-role/dev/*"},
            "Action":"s3:GetObject",
            "Resource":"arn:gamja:s3:::shared/*"
        }]}"#,
    );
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

    for (res_doc, principal) in [
        (res_pol_aws_principal, &caller),
        (res_pol_gamja_principal, &aws_caller),
    ] {
        let eff = EffectiveSet::build(EffectiveSetInput {
            identity_docs: Vec::new(),
            namespace_boundaries: BTreeMap::new(),
            permission_boundary: None,
            session_policy: None,
            resource_policy: Some(res_doc),
        })
        .unwrap();
        let req = RequestContext::new(
            principal,
            "s3:GetObject",
            "arn:gamja:s3:::shared/file.txt",
            1_700_000_000,
        );
        assert_eq!(eval_both(&eff, &req), Decision::Allow);
    }
}

/// Evaluates `action` on `resource` against the built-in `PEER_POLICIES` entry for `role`.
fn builtin_peer_allows(role: &str, action: &str, resource: &str) -> bool {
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
    let peer = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::Peer,
        arn: format!("arn:gamja:peer:::{role}/n1"),
        namespace: "root".into(),
        userid: format!("{role}/n1"),
        role_name: Some(role.into()),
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
        peer_node_id: Some("n1".into()),
    })
    .unwrap();
    eval_both(&set, &RequestContext::new(&peer, action, resource, 100)).is_allow()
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
    let caller = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::123456789012:assumed-role/app/s1".into(),
        namespace: "123456789012".into(),
        userid: "app:s1".into(),
        role_name: Some("app".into()),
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

    let aws_policy_json = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["elasticache:Connect", "elasticache:Describe*"],
                "Resource": "arn:aws:elasticache:us-east-1:123456789012:cluster:prod"
            }
        ]
    }"#;
    let gamja_policy_json = r#"{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["kvstore:Connect", "kvstore:DescribeClusters"],
                "Resource": "arn:gamja:kvstore:us-east-1:123456789012:cluster:prod"
            },
            {
                "Effect": "Deny",
                "Action": "elasticache:DeleteCluster",
                "Resource": "arn:aws:elasticache:us-east-1:123456789012:cluster:prod"
            }
        ]
    }"#;

    let build_set = |id: &str, json: &str| {
        EffectiveSet::build(EffectiveSetInput {
            identity_docs: vec![AuthzDoc {
                doc_id: id.into(),
                authoring_namespace: "123456789012".into(),
                kind: PolicyKind::Managed,
                policy: Arc::new(compile_policy(json, PolicyKind::Managed).unwrap()),
            }],
            ..Default::default()
        })
        .unwrap()
    };

    let aws_set = build_set("aws-pol", aws_policy_json);
    let gamja_set = build_set("gamja-pol", gamja_policy_json);

    // AWS elasticache policy authorizes canonical kvstore requests.
    assert_eq!(
        eval_both(
            &aws_set,
            &RequestContext::new(
                &caller,
                "kvstore:Connect",
                "arn:gamja:kvstore:us-east-1:123456789012:cluster:prod",
                1_700_000_000,
            ),
        ),
        Decision::Allow
    );
    assert_eq!(
        eval_both(
            &aws_set,
            &RequestContext::new(
                &caller,
                "kvstore:DescribeClusters",
                "arn:gamja:kvstore:us-east-1:123456789012:cluster:prod",
                1_700_000_000,
            ),
        ),
        Decision::Allow
    );
    // Unrelated cluster or action is still implicitly denied.
    assert_eq!(
        eval_both(
            &aws_set,
            &RequestContext::new(
                &caller,
                "kvstore:DeleteCluster",
                "arn:gamja:kvstore:us-east-1:123456789012:cluster:prod",
                1_700_000_000,
            ),
        ),
        Decision::Deny(DenyReason::IMPLICIT_DENY)
    );

    // Canonical kvstore policy authorizes AWS elasticache requests, and explicit deny applies cross-alias.
    assert_eq!(
        eval_both(
            &gamja_set,
            &RequestContext::new(
                &caller,
                "elasticache:Connect",
                "arn:aws:elasticache:us-east-1:123456789012:cluster:prod",
                1_700_000_000,
            ),
        ),
        Decision::Allow
    );
    assert_eq!(
        eval_both(
            &gamja_set,
            &RequestContext::new(
                &caller,
                "kvstore:DeleteCluster",
                "arn:gamja:kvstore:us-east-1:123456789012:cluster:prod",
                1_700_000_000,
            ),
        ),
        Decision::Deny(DenyReason::EXPLICIT_DENY)
    );
}
