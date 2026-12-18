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

