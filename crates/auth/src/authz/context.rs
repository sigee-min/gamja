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
    let resource_tags = lazy
        .filter(|l| !l.resource_tags.is_empty())
        .map_or(req.resource_tags, |l| &l.resource_tags);
    let existing_object_tags = lazy
        .filter(|l| !l.existing_object_tags.is_empty())
        .map_or(req.existing_object_tags, |l| &l.existing_object_tags);
    let leading_keys = lazy
        .filter(|l| !l.leading_keys.is_empty())
        .map_or(req.leading_keys, |l| l.leading_keys.as_slice());

    RequestContext::new(principal, req.action, req.resource, now_secs)
        .with_source_ip(req.source_ip)
        .with_source_arn(req.source_arn)
        .with_source_account(req.source_account)
        .with_secure_transport(req.secure_transport)
        .with_passed_to_service(req.passed_to_service)
        .with_request_tags(req.request_tags)
        .with_resource_tags(resource_tags)
        .with_existing_object_tags(existing_object_tags)
        .with_s3_list(req.s3_prefix, req.s3_delimiter, req.s3_max_keys)
        .with_leading_keys(leading_keys)
        .with_allow_console_admin(req.allow_console_admin)
        .with_email_verified(req.email_verified)
        .with_branch_id(req.branch_id)
}
