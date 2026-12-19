//! Request-context assembly and principal cache-key helpers for [`super::Authorizer`].

use super::types::{AuthzRequest, LazyResourceContext};
use contracts::authz::{Principal, PrincipalKind, RequestContext};

pub(super) fn cache_identity_key(principal: &Principal) -> String {
    match principal.kind() {
        PrincipalKind::RoleSession => format!(
            "role:{}:{}",
            principal.namespace(),
            principal.role_name().unwrap_or("")
        ),
        PrincipalKind::Peer => format!("peer:{}", principal.role_name().unwrap_or("")),
        PrincipalKind::StaticKey => format!("static:{}", principal.arn()),
        PrincipalKind::Service => format!("service:{}", principal.userid()),
        PrincipalKind::Anonymous => "anonymous".to_owned(),
    }
}

pub(super) fn build_request_context<'a>(
    principal: &'a Principal,
    req: &'a AuthzRequest<'a>,
    now_secs: u64,
    lazy: Option<&'a LazyResourceContext>,
) -> RequestContext<'a> {
    let mut ctx = contracts::authz_shared_request!(
        forward RequestContext, req, {
            principal: principal,
            now_secs: now_secs,
            external_id: None,
            target_role_name: None,
        }
    );
    if let Some(l) = lazy {
        if !l.resource_tags.is_empty() {
            ctx.resource_tags = &l.resource_tags;
        }
        if !l.existing_object_tags.is_empty() {
            ctx.existing_object_tags = &l.existing_object_tags;
        }
        if !l.leading_keys.is_empty() {
            ctx.leading_keys = l.leading_keys.as_slice();
        }
    }
    ctx
}

#[test]
fn build_request_context_forwards_shared_fields_and_lazy_overrides() {
    use std::{collections::BTreeMap, net::IpAddr};

    let principal = Principal::anonymous();
    let req_tags = BTreeMap::from([("req".into(), "1".into())]);
    let res_tags = BTreeMap::from([("res".into(), "req".into())]);
    let obj_tags = BTreeMap::from([("obj".into(), "req".into())]);
    let keys = vec!["k-req".to_owned()];
    let ip: IpAddr = "127.0.0.1".parse().unwrap();
    let req = AuthzRequest {
        source_ip: Some(ip),
        source_arn: Some("arn:gamja:s3:::src"),
        source_account: Some("acct"),
        secure_transport: Some(true),
        request_tags: &req_tags,
        resource_tags: &res_tags,
        existing_object_tags: &obj_tags,
        s3_prefix: Some("p/"),
        s3_delimiter: Some("/"),
        s3_max_keys: Some(42),
        leading_keys: &keys,
        passed_to_service: Some("lambda"),
        allow_console_admin: Some(true),
        email_verified: Some(false),
        branch_id: Some("feat"),
        ..AuthzRequest::new("s3:GetObject", "arn:gamja:s3:::b/k")
    };
    let check_base = |ctx: &RequestContext<'_>| {
        assert_eq!(ctx.action, "s3:GetObject");
        assert_eq!(ctx.resource, "arn:gamja:s3:::b/k");
        assert_eq!(ctx.now_secs, 99);
        assert_eq!(ctx.source_ip, Some(ip));
        assert_eq!(ctx.source_arn, Some("arn:gamja:s3:::src"));
        assert_eq!(ctx.source_account, Some("acct"));
        assert_eq!(ctx.secure_transport, Some(true));
        assert_eq!(ctx.request_tags, &req_tags);
        assert_eq!(ctx.s3_prefix, Some("p/"));
        assert_eq!(ctx.s3_delimiter, Some("/"));
        assert_eq!(ctx.s3_max_keys, Some(42));
        assert_eq!(ctx.passed_to_service, Some("lambda"));
        assert_eq!(ctx.allow_console_admin, Some(true));
        assert_eq!(ctx.email_verified, Some(false));
        assert_eq!(ctx.branch_id, Some("feat"));
        assert_eq!(ctx.external_id, None);
        assert_eq!(ctx.target_role_name, None);
    };
    let empty_lazy = LazyResourceContext::default();
    for lazy in [None, Some(&empty_lazy)] {
        let ctx = build_request_context(&principal, &req, 99, lazy);
        check_base(&ctx);
        assert_eq!(ctx.resource_tags, &res_tags);
        assert_eq!(ctx.existing_object_tags, &obj_tags);
        assert_eq!(ctx.leading_keys, keys.as_slice());
    }
    let full_lazy = LazyResourceContext {
        resource_tags: BTreeMap::from([("res".into(), "lazy".into())]),
        existing_object_tags: BTreeMap::from([("obj".into(), "lazy".into())]),
        leading_keys: vec!["k-lazy".to_owned()],
    };
    let ctx = build_request_context(&principal, &req, 99, Some(&full_lazy));
    check_base(&ctx);
    assert_eq!(ctx.resource_tags, &full_lazy.resource_tags);
    assert_eq!(ctx.existing_object_tags, &full_lazy.existing_object_tags);
    assert_eq!(ctx.leading_keys, full_lazy.leading_keys.as_slice());
}
