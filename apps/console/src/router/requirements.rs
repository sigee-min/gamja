#![forbid(unsafe_code)]
//! Shared route-matching and IAM policy-binding primitives for `gamja-console`.
//!
//! Each binary surface (`gamja-console-admin`, `gamja-console-user`) compiles and queries
//! its own isolated route table alongside [`super::requirements_routes::SESSION_ROUTES`];
//! there is no combined runtime registry spanning both binaries.

use contracts::authz::Arn;
use http::Method;
use std::borrow::Cow;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MethodMatch {
    Get,
    #[cfg(feature = "user")]
    GetExact,
    Post,
    #[cfg(feature = "admin")]
    Put,
    Patch,
    Delete,
    #[cfg(feature = "user")]
    GetOrPost,
}

impl MethodMatch {
    pub(super) fn matches(self, method: &Method) -> bool {
        match self {
            Self::Get => *method == Method::GET || *method == Method::HEAD,
            #[cfg(feature = "user")]
            Self::GetExact => *method == Method::GET,
            Self::Post => *method == Method::POST,
            #[cfg(feature = "admin")]
            Self::Put => *method == Method::PUT,
            Self::Patch => *method == Method::PATCH,
            Self::Delete => *method == Method::DELETE,
            #[cfg(feature = "user")]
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
    pub(super) fn matches(self, path: &str) -> bool {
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
pub(super) struct Route<A> {
    pub(super) method: MethodMatch,
    pub(super) path: PathMatch,
    pub(super) policy: PolicyCheck,
    pub(super) action: A,
}

pub(super) type RouteRule = Route<()>;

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

pub(super) const fn req(action: &'static str) -> PolicyCheck {
    req_r(action, ResourceBinding::Wildcard)
}

pub(super) const fn req_r(action: &'static str, resource: ResourceBinding) -> PolicyCheck {
    PolicyCheck::Require { action, resource }
}

pub(super) const fn rule(method: MethodMatch, path: PathMatch, policy: PolicyCheck) -> RouteRule {
    Route {
        method,
        path,
        policy,
        action: (),
    }
}

pub(super) const fn get(path: &'static str, action: &'static str) -> RouteRule {
    rule(MethodMatch::Get, PathMatch::Exact(path), req(action))
}

pub(super) const fn post(path: &'static str, action: &'static str) -> RouteRule {
    rule(MethodMatch::Post, PathMatch::Exact(path), req(action))
}

pub(super) const fn pfx(method: MethodMatch, p: &'static str, action: &'static str) -> RouteRule {
    rule(method, PathMatch::Prefix(p), req(action))
}

macro_rules! define_routes {
    (
        $routes:ident : $action_ty:ty,
        $match_fn:ident,
        $resolve_fn:ident {
            $( $method:ident $path:expr => $policy:expr => $action:expr ),+ $(,)?
        }
    ) => {
        pub(super) const $routes: &[crate::router::requirements::Route<$action_ty>] = &[
            $(
                crate::router::requirements::Route {
                    method: crate::router::requirements::MethodMatch::$method,
                    path: $path,
                    policy: $policy,
                    action: $action,
                }
            ),+
        ];

        pub(super) fn $match_fn<'a>(
            method: &http::Method,
            path: &'a str,
        ) -> Option<(&'static crate::router::requirements::Route<$action_ty>, Option<&'a str>)> {
            crate::router::requirements::match_route($routes, method, path)
        }

        pub(super) fn $resolve_fn(
            method: &http::Method,
            path: &str,
            query: &str,
        ) -> Option<crate::router::requirements::ResolvedRequirement> {
            crate::router::requirements::resolve_requirement($routes, method, path, query)
        }
    };
}
pub(super) use define_routes;

fn find_route<'a, A>(routes: &'a [Route<A>], method: &Method, path: &str) -> Option<&'a Route<A>> {
    routes
        .iter()
        .find(|route| route.method.matches(method) && route.path.matches(path))
}

pub(super) fn match_route<'a, A>(
    routes: &'static [Route<A>],
    method: &Method,
    path: &'a str,
) -> Option<(&'static Route<A>, Option<&'a str>)> {
    find_route(routes, method, path).map(|route| (route, extract_middle(route.path, path)))
}

pub(super) fn resolve_requirement<A>(
    routes: &'static [Route<A>],
    method: &Method,
    path: &str,
    query: &str,
) -> Option<ResolvedRequirement> {
    resolve_in_rules(
        super::requirements_routes::SESSION_ROUTES,
        method,
        path,
        query,
    )
    .or_else(|| resolve_in_rules(routes, method, path, query))
}

fn resolve_in_rules<A>(
    rules: &[Route<A>],
    method: &Method,
    path: &str,
    query: &str,
) -> Option<ResolvedRequirement> {
    find_route(rules, method, path)
        .map(|route| resolve_policy(route.policy, route.path, path, query))
}

pub(super) fn resolve_policy(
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

pub(super) fn extract_middle(matcher: PathMatch, path: &str) -> Option<&str> {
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
