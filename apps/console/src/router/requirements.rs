#![forbid(unsafe_code)]
//! Static IAM route requirement table and `/auth/v1/authz/*` enforcement for `gamja-console`.

#[cfg(feature = "admin")]
use super::requirements_admin::ADMIN_ROUTES;
use super::requirements_routes::SESSION_ROUTES;
#[cfg(feature = "user")]
use super::requirements_user::{STACK_ROUTES, USER_ROUTES};
use contracts::authz::Arn;
use http::Method;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MethodMatch {
    Get,
    Post,
    #[cfg(feature = "admin")]
    Put,
    Patch,
    Delete,
    GetOrPost,
    #[cfg(feature = "user")]
    User(super::user::UserRouteMethod),
}

impl MethodMatch {
    fn matches(self, method: &Method) -> bool {
        match self {
            #[cfg(feature = "user")]
            Self::User(expected) => super::user::UserRouteMethod::from_http(method) == expected,
            Self::Get => *method == Method::GET || *method == Method::HEAD,
            Self::Post => *method == Method::POST,
            #[cfg(feature = "admin")]
            Self::Put => *method == Method::PUT,
            Self::Patch => *method == Method::PATCH,
            Self::Delete => *method == Method::DELETE,
            Self::GetOrPost => {
                *method == Method::GET || *method == Method::HEAD || *method == Method::POST
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PathMatch {
    Exact(&'static str),
    Prefix(&'static str),
    PrefixSuffix(&'static str, &'static str),
    ConsoleUiNonApi,
}

impl PathMatch {
    fn matches(self, path: &str) -> bool {
        match self {
            Self::Exact(exact) => path == exact,
            Self::Prefix(prefix) => path.starts_with(prefix),
            Self::PrefixSuffix(prefix, suffix) => {
                path.starts_with(prefix)
                    && path.ends_with(suffix)
                    && path.len() > prefix.len() + suffix.len()
            }
            Self::ConsoleUiNonApi => {
                path.starts_with("/console/") && !path.starts_with("/console/api/")
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResourceBinding {
    Wildcard,
    FixedArn(&'static str),
    #[cfg(feature = "user")]
    BucketQueryParam,
    TablePathSegment,
    #[cfg(feature = "user")]
    VolumePathSegment,
    HookPathSegment,
    ProjectionPathSegment,
    AutoRagPathSegment,
    #[cfg(feature = "admin")]
    AuthzNsSegment,
    #[cfg(feature = "admin")]
    AuthzNsEntity(&'static str),
    #[cfg(feature = "admin")]
    AuthzBucketSegment,
    #[cfg(feature = "admin")]
    PlatformTableSegment,
    #[cfg(feature = "user")]
    BodyScoped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PolicyCheck {
    Public,
    Authenticated,
    #[cfg(feature = "admin")]
    DynamicAdminOp,
    Require {
        action: &'static str,
        resource: ResourceBinding,
    },
}

#[derive(Clone, Copy, Debug)]
pub(super) struct RouteRule {
    pub(super) method: MethodMatch,
    pub(super) path: PathMatch,
    pub(super) policy: PolicyCheck,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ResolvedRequirement {
    Public,
    Authenticated,
    #[cfg(feature = "admin")]
    DynamicAdminOp,
    Authorize {
        action: &'static str,
        resource: Cow<'static, str>,
    },
    HandlerScoped {
        action: &'static str,
    },
}

pub(super) const fn rule(method: MethodMatch, path: PathMatch, policy: PolicyCheck) -> RouteRule {
    RouteRule {
        method,
        path,
        policy,
    }
}

pub(super) const fn get(path: &'static str, action: &'static str) -> RouteRule {
    exact_r(MethodMatch::Get, path, action, ResourceBinding::Wildcard)
}

pub(super) const fn post(path: &'static str, action: &'static str) -> RouteRule {
    exact_r(MethodMatch::Post, path, action, ResourceBinding::Wildcard)
}

#[cfg(feature = "admin")]
pub(super) const fn put(path: &'static str, action: &'static str) -> RouteRule {
    exact_r(MethodMatch::Put, path, action, ResourceBinding::Wildcard)
}

pub(super) const fn get_post(path: &'static str, action: &'static str) -> RouteRule {
    exact_r(
        MethodMatch::GetOrPost,
        path,
        action,
        ResourceBinding::Wildcard,
    )
}

pub(super) const fn exact_r(
    method: MethodMatch,
    path: &'static str,
    action: &'static str,
    resource: ResourceBinding,
) -> RouteRule {
    rule(
        method,
        PathMatch::Exact(path),
        PolicyCheck::Require { action, resource },
    )
}

pub(super) const fn pfx(method: MethodMatch, p: &'static str, action: &'static str) -> RouteRule {
    rule(
        method,
        PathMatch::Prefix(p),
        PolicyCheck::Require {
            action,
            resource: ResourceBinding::Wildcard,
        },
    )
}

pub(super) const fn psfx(
    method: MethodMatch,
    p: &'static str,
    s: &'static str,
    action: &'static str,
    resource: ResourceBinding,
) -> RouteRule {
    rule(
        method,
        PathMatch::PrefixSuffix(p, s),
        PolicyCheck::Require { action, resource },
    )
}

#[cfg(feature = "user")]
const KV_ROUTES: &[RouteRule] = &[
    rule(
        MethodMatch::Post,
        PathMatch::Exact("/console/api/user/kv/containers"),
        PolicyCheck::Authenticated,
    ),
    rule(
        MethodMatch::Post,
        PathMatch::Exact("/console/api/user/kv/collections"),
        PolicyCheck::Authenticated,
    ),
    rule(
        MethodMatch::Post,
        PathMatch::Exact("/console/api/user/kv/page"),
        PolicyCheck::Authenticated,
    ),
    rule(
        MethodMatch::Post,
        PathMatch::Exact("/console/api/user/kv/item"),
        PolicyCheck::Authenticated,
    ),
];

#[cfg(all(test, feature = "user"))]
#[test]
fn kv_routes_are_exact_authenticated_posts() {
    for rule in KV_ROUTES {
        let PathMatch::Exact(path) = rule.path else {
            panic!("expected exact path")
        };
        assert_eq!(
            resolve_route_requirement(&Method::POST, path, ""),
            Some(ResolvedRequirement::Authenticated)
        );
        for method in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
            assert_eq!(resolve_route_requirement(&method, path, ""), None);
        }
        assert_eq!(
            resolve_route_requirement(&Method::POST, &format!("{path}/extra"), ""),
            None
        );
    }
}

/// Requirement tables compiled into this build: shared session routes plus each enabled surface.
pub(super) const ROUTE_TABLES: &[&[RouteRule]] = &[
    SESSION_ROUTES,
    #[cfg(feature = "user")]
    USER_ROUTES,
    #[cfg(feature = "user")]
    KV_ROUTES,
    #[cfg(feature = "user")]
    STACK_ROUTES,
    #[cfg(feature = "admin")]
    ADMIN_ROUTES,
];

pub(super) fn resolve_route_requirement(
    method: &Method,
    path: &str,
    query: &str,
) -> Option<ResolvedRequirement> {
    for table in ROUTE_TABLES {
        for rule in *table {
            if rule.method.matches(method) && rule.path.matches(path) {
                return Some(resolve_policy(rule.policy, rule.path, path, query));
            }
        }
    }
    None
}

fn resolve_policy(
    policy: PolicyCheck,
    matcher: PathMatch,
    path: &str,
    query: &str,
) -> ResolvedRequirement {
    match policy {
        PolicyCheck::Public => ResolvedRequirement::Public,
        PolicyCheck::Authenticated => ResolvedRequirement::Authenticated,
        #[cfg(feature = "admin")]
        PolicyCheck::DynamicAdminOp => ResolvedRequirement::DynamicAdminOp,
        PolicyCheck::Require { action, resource } => {
            match bind_resource(resource, matcher, path, query) {
                Some(arn) => ResolvedRequirement::Authorize {
                    action,
                    resource: arn,
                },
                None => ResolvedRequirement::HandlerScoped { action },
            }
        }
    }
}

fn bind_resource(
    binding: ResourceBinding,
    matcher: PathMatch,
    path: &str,
    query: &str,
) -> Option<Cow<'static, str>> {
    #[cfg(not(feature = "user"))]
    let _ = query;
    match binding {
        ResourceBinding::Wildcard => Some(Cow::Borrowed("*")),
        ResourceBinding::FixedArn(arn) => Some(Cow::Borrowed(arn)),
        #[cfg(feature = "user")]
        ResourceBinding::BodyScoped | ResourceBinding::VolumePathSegment => None,
        #[cfg(feature = "user")]
        ResourceBinding::BucketQueryParam => {
            let bucket = query_val(query, "bucket")?;
            Some(Cow::Owned(Arn::s3_bucket(bucket).to_gamja_arn()))
        }
        ResourceBinding::TablePathSegment => {
            let table = extract_middle(matcher, path)?;
            Some(Cow::Owned(
                Arn::table("us-east-1", "root", table).to_gamja_arn(),
            ))
        }
        ResourceBinding::HookPathSegment => {
            let id = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:gamja:cluster:::hook/{id}")))
        }
        ResourceBinding::ProjectionPathSegment => {
            let id = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:gamja:storage:::projection/{id}")))
        }
        ResourceBinding::AutoRagPathSegment => {
            let id = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:gamja:storage:::autorag/{id}")))
        }
        #[cfg(feature = "admin")]
        ResourceBinding::AuthzNsSegment => {
            let ns = extract_middle(matcher, path)?;
            Some(Cow::Owned(format!("arn:gamja:iam::{ns}:namespace/{ns}")))
        }
        #[cfg(feature = "admin")]
        ResourceBinding::AuthzNsEntity(kind) => {
            let tail = extract_middle(matcher, path)?;
            let (ns, name) = tail.split_once('/')?;
            Some(Cow::Owned(format!("arn:gamja:iam::{ns}:{kind}/{name}")))
        }
        #[cfg(feature = "admin")]
        ResourceBinding::AuthzBucketSegment => {
            let bucket = extract_middle(matcher, path)?;
            Some(Cow::Owned(Arn::s3_bucket(bucket).to_gamja_arn()))
        }
        #[cfg(feature = "admin")]
        ResourceBinding::PlatformTableSegment => {
            let table = extract_middle(matcher, path)?;
            let arn = table
                .strip_prefix(contracts::table::PLATFORM_TABLE_PREFIX)
                .and_then(|rest| rest.split_once('.'))
                .and_then(|(svc, _)| contracts::table::PlatformService::parse(svc).ok())
                .map_or_else(
                    || format!("arn:gamja:platform-table:::service/invalid/{table}"),
                    |svc| contracts::table::platform_table_arn(svc, table),
                );
            Some(Cow::Owned(arn))
        }
    }
}

fn extract_middle(matcher: PathMatch, path: &str) -> Option<&str> {
    match matcher {
        PathMatch::PrefixSuffix(prefix, suffix) => path
            .strip_prefix(prefix)?
            .strip_suffix(suffix)
            .filter(|s| !s.is_empty()),
        PathMatch::Prefix(prefix) => path.strip_prefix(prefix).filter(|s| !s.is_empty()),
        PathMatch::Exact(_) | PathMatch::ConsoleUiNonApi => None,
    }
}

#[cfg(feature = "user")]
fn query_val<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key && !v.is_empty()).then_some(v)
    })
}

