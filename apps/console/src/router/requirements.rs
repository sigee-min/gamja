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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::tests::{collect_rs_files, extract_exact_console_api_routes};
    use contracts::iam_actions::lookup_action;
    use std::path::Path;

    #[test]
    fn every_exact_console_router_route_is_bound_in_static_requirement_table() {
        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut source_files = Vec::new();
        collect_rs_files(&manifest_dir.join("src/router"), &mut source_files);
        source_files.push(manifest_dir.join("src/autopilot_proxy.rs"));

        let mut uncovered = Vec::new();
        for file in source_files {
            if file
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("requirements"))
            {
                continue;
            }
            let content = model::fs::read_text(&file, 4 * 1024 * 1024).unwrap();
            for route in extract_exact_console_api_routes(&content) {
                let any_bound = [
                    Method::GET,
                    Method::POST,
                    Method::PUT,
                    Method::PATCH,
                    Method::DELETE,
                ]
                .into_iter()
                .any(|m| resolve_route_requirement(&m, &route, "").is_some());
                if !any_bound {
                    uncovered.push(format!("{route} ({})", file.display()));
                }
            }
        }
        assert!(
            uncovered.is_empty(),
            "console router exact routes missing from ROUTE_REQUIREMENTS:\n  - {}",
            uncovered.join("\n  - ")
        );
    }

    #[test]
    fn every_static_route_action_exists_in_action_catalog() {
        for rule in ROUTE_TABLES.iter().flat_map(|t| t.iter()) {
            if let PolicyCheck::Require { action, .. } = rule.policy {
                assert!(
                    lookup_action(action).is_some(),
                    "route {:?} references unknown catalog action `{action}`",
                    rule.path
                );
            }
        }
    }

    #[test]
    fn no_api_or_authz_route_resolves_as_public() {
        for path in [
            "/console/api/autopilot/status",
            "/console/api/admin/branches",
            "/console/api/admin/auth/config",
            "/console/api/admin/ops",
            "/console/api/operations",
            "/console/api/user/tables",
            "/console/api/user/catalog",
            "/auth/v1/authz/roles",
            "/auth/v1/authz/capabilities",
            "/auth/v1/static-keys/AKIA1234567890123456",
        ] {
            for method in [
                Method::GET,
                Method::POST,
                Method::PUT,
                Method::PATCH,
                Method::DELETE,
            ] {
                if let Some(res) = resolve_route_requirement(&method, path, "") {
                    assert!(
                        !matches!(res, ResolvedRequirement::Public),
                        "{method} {path} unexpectedly resolved to Public!"
                    );
                }
            }
        }
    }

    #[test]
    fn platform_table_routes_bind_to_inspect_platform_table_arn() {
        assert_eq!(
            resolve_route_requirement(&Method::GET, "/console/api/admin/platform-tables", ""),
            Some(ResolvedRequirement::Authorize {
                action: contracts::iam_actions::gamja::INSPECT_PLATFORM_TABLE,
                resource: Cow::Borrowed("arn:gamja:platform-table:::service/*"),
            })
        );
        assert_eq!(
            resolve_route_requirement(
                &Method::GET,
                "/console/api/admin/platform-tables/_gamja.idp.users",
                ""
            ),
            Some(ResolvedRequirement::Authorize {
                action: contracts::iam_actions::gamja::INSPECT_PLATFORM_TABLE,
                resource: Cow::Borrowed("arn:gamja:platform-table:::service/idp/_gamja.idp.users"),
            })
        );
    }

    #[cfg(feature = "user")]
    #[test]
    fn user_resource_bindings_are_canonical_gamja_and_match_policies_in_either_spelling() {
        let resource = |method: &Method, path: &str, query: &str| match resolve_route_requirement(
            method, path, query,
        ) {
            Some(ResolvedRequirement::Authorize { resource, .. }) => resource.into_owned(),
            other => panic!("{path} must bind an Authorizer resource, got {other:?}"),
        };
        let table = resource(
            &Method::POST,
            "/console/api/user/tables/orders/items/query",
            "",
        );
        assert_eq!(table, "arn:gamja:table:us-east-1:root:table/orders");
        assert_eq!(table, crate::user_tables_ops::table_arn("orders"));
        let bucket = resource(
            &Method::GET,
            "/console/api/user/objects/summary",
            "bucket=data",
        );
        assert_eq!(bucket, "arn:gamja:s3:::data");
        for (pattern, candidate) in [
            (
                "arn:aws:dynamodb:us-east-1:000000000000:table/orders",
                &table,
            ),
            ("arn:aws:dynamodb:*:*:table/orders", &table),
            ("arn:gamja:table:us-east-1:root:table/*", &table),
            ("arn:aws:s3:::data", &bucket),
            ("arn:gamja:s3:::data", &bucket),
        ] {
            assert!(
                contracts::authz::match_arn(pattern, candidate, true),
                "{pattern} must match canonical {candidate}"
            );
        }
        assert!(!contracts::authz::match_arn(
            "arn:aws:dynamodb:us-east-1:000000000000:table/users",
            &table,
            true
        ));
    }

    #[tokio::test]
    async fn patch_static_key_goes_through_delegated_gate() {
        use crate::router::{RouterConfig, gate_delegated_request};
        use auth::{Authority, Config};
        use gateway_kit::security::{DEFAULT_SECURITY_MAX_STALENESS_MS, SecuritySyncTracker};
        use http::Request;
        use std::{
            net::{IpAddr, Ipv4Addr},
            sync::Arc,
        };

        let origin = "https://console.example.test";
        let path = "/auth/v1/static-keys/AKIA1234567890123456";
        assert_eq!(
            resolve_route_requirement(&Method::PATCH, path, ""),
            Some(ResolvedRequirement::Authorize {
                action: "iam:CreateAccessKey",
                resource: Cow::Borrowed("*"),
            })
        );

        let mut auth_cfg = Config::new(origin).unwrap();
        auth_cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let authority = Authority::new(crate::shared::tests::test_tables(), auth_cfg)
            .await
            .unwrap();
        crate::shared::auth_gate::ensure_root_admin_role(&authority)
            .await
            .unwrap();
        let sess = authority
            .local_login(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "admin",
                zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
            )
            .await
            .unwrap();
        let make_cfg = |tracker: SecuritySyncTracker| RouterConfig {
            public_origin: origin.to_owned(),
            security_sync: Arc::new(tracker),
        };
        let authed_req = || {
            Request::builder()
                .method(Method::PATCH)
                .uri(path)
                .header("origin", origin)
                .header("cookie", format!("gamja_session={}", sess.cookie))
                .header("x-csrf-token", &sess.csrf_token)
                .body(())
                .unwrap()
        };

        // Unauthorized caller (fresh sync, no credentials) -> 401.
        let fresh =
            SecuritySyncTracker::new(model::time::now_ms(), DEFAULT_SECURITY_MAX_STALENESS_MS);
        let unauth_req = Request::builder()
            .method(Method::PATCH)
            .uri(path)
            .header("origin", origin)
            .body(())
            .unwrap();
        let err = gate_delegated_request(&authority, &make_cfg(fresh), &unauth_req)
            .await
            .expect_err("unauthenticated PATCH static-key must fail closed");
        assert_eq!(err.status(), 401);

        // Stale security sync -> 401 even with a valid session.
        let stale = SecuritySyncTracker::new(
            model::time::now_ms() - DEFAULT_SECURITY_MAX_STALENESS_MS - 1_000,
            DEFAULT_SECURITY_MAX_STALENESS_MS,
        );
        let err = gate_delegated_request(&authority, &make_cfg(stale), &authed_req())
            .await
            .expect_err("stale security sync on PATCH static-key must fail closed");
        assert_eq!(err.status(), 401);

        // Fresh sync + valid admin session passes the gate.
        let fresh_ok =
            SecuritySyncTracker::new(model::time::now_ms(), DEFAULT_SECURITY_MAX_STALENESS_MS);
        let (auth, _) = gate_delegated_request(&authority, &make_cfg(fresh_ok), &authed_req())
            .await
            .expect("fresh admin session must pass PATCH static-key gate");

        assert!(auth.is_some());

        for path in ["/auth/v1/denials", "/auth/v1/denials/01JEXAMPLE"] {
            assert_eq!(
                resolve_route_requirement(&Method::GET, path, ""),
                Some(ResolvedRequirement::Authenticated)
            );
            let req = Request::get(path)
                .header("cookie", format!("gamja_session={}", sess.cookie))
                .body(())
                .unwrap();
            let stale = SecuritySyncTracker::new(0, DEFAULT_SECURITY_MAX_STALENESS_MS);
            assert_eq!(
                gate_delegated_request(&authority, &make_cfg(stale), &req)
                    .await
                    .expect_err("unsynced security state must block access to denials")
                    .status(),
                401
            );
            let fresh = make_cfg(SecuritySyncTracker::new(
                model::time::now_ms(),
                DEFAULT_SECURITY_MAX_STALENESS_MS,
            ));
            assert!(
                gate_delegated_request(&authority, &fresh, &req)
                    .await
                    .unwrap()
                    .0
                    .is_some()
            );

            let cookie_name = contracts::headers::CONSOLE_SESSION_COOKIE;
            let forged = Request::get(path)
                .header("cookie", format!("{cookie_name}=forged"))
                .body(())
                .unwrap();
            assert_eq!(
                gate_delegated_request(&authority, &fresh, &forged)
                    .await
                    .expect_err("forged session cookies must be rejected on denial routes")
                    .status(),
                401
            );
        }
    }

    #[test]
    fn every_authority_dispatched_route_has_a_requirement_rule() {
        // Every session/self-service route dispatched by `Authority::route` must be bound in
        // `SESSION_ROUTES` (compiled into both `gamja-console-user` and `gamja-console-admin`).
        let session_cases: &[(Method, &str, bool)] = &[
            (Method::GET, "/auth/status", true),
            (Method::POST, "/auth/local/login", true),
            (Method::POST, "/auth/logout", true),
            (Method::GET, "/auth/oidc/start", true),
            (Method::GET, "/auth/oidc/callback", true),
            (Method::GET, "/auth/saml/metadata", true),
            (Method::GET, "/auth/saml/start", true),
            (Method::POST, "/auth/saml/acs", true),
            (Method::GET, "/auth/session", false),
            (Method::POST, "/auth/revoke", false),
            (Method::POST, "/auth/dav/credentials", false),
            (Method::POST, "/auth/v1/authz/capabilities", false),
            (Method::GET, "/auth/v1/static-keys", false),
            (Method::POST, "/auth/v1/static-keys", false),
            (
                Method::GET,
                "/auth/v1/static-keys/AKIA1234567890123456",
                false,
            ),
            (
                Method::PATCH,
                "/auth/v1/static-keys/AKIA1234567890123456",
                false,
            ),
            (
                Method::DELETE,
                "/auth/v1/static-keys/AKIA1234567890123456",
                false,
            ),
        ];
        for (method, path, expect_public) in session_cases {
            let resolved = resolve_route_requirement(method, path, "")
                .unwrap_or_else(|| panic!("{method} {path} missing from ROUTE_TABLES"));
            assert_eq!(
                matches!(resolved, ResolvedRequirement::Public),
                *expect_public,
                "{method} {path} unexpected public={expect_public} classification: {resolved:?}"
            );
        }

        // Every admin-only route dispatched by `Authority::route` + `POST /console/api/operations`.
        #[cfg(feature = "admin")]
        {
            let admin_cases: &[(Method, &str)] = &[
                (Method::POST, "/console/api/operations"),
                (Method::POST, "/auth/admin/disable"),
                (Method::POST, auth::http::SCIM_TOKENS_PATH),
                (Method::POST, auth::http::SCIM_TOKENS_REVOKE_PATH),
                (Method::POST, auth::http::SCIM_USERS_STATUS_PATH),
                (Method::GET, "/auth/v1/authz/actions"),
                (Method::GET, "/auth/v1/authz/namespaces"),
                (Method::POST, "/auth/v1/authz/namespaces"),
                (Method::GET, "/auth/v1/authz/namespaces/ns1"),
                (Method::PUT, "/auth/v1/authz/namespaces/ns1"),
                (Method::DELETE, "/auth/v1/authz/namespaces/ns1"),
                (Method::PUT, "/auth/v1/authz/namespaces/ns1/boundary"),
                (Method::DELETE, "/auth/v1/authz/namespaces/ns1/boundary"),
                (Method::GET, "/auth/v1/authz/policies"),
                (Method::POST, "/auth/v1/authz/policies"),
                (Method::GET, "/auth/v1/authz/policies/ns1/p1"),
                (Method::PUT, "/auth/v1/authz/policies/ns1/p1"),
                (Method::DELETE, "/auth/v1/authz/policies/ns1/p1"),
                (Method::GET, "/auth/v1/authz/roles"),
                (Method::POST, "/auth/v1/authz/roles"),
                (Method::GET, "/auth/v1/authz/roles/ns1/r1"),
                (Method::PUT, "/auth/v1/authz/roles/ns1/r1"),
                (Method::DELETE, "/auth/v1/authz/roles/ns1/r1"),
                (Method::GET, "/auth/v1/authz/resource-policies"),
                (Method::POST, "/auth/v1/authz/resource-policies"),
                (Method::GET, "/auth/v1/authz/resource-policies/bucket-a"),
                (Method::PUT, "/auth/v1/authz/resource-policies/bucket-a"),
                (Method::DELETE, "/auth/v1/authz/resource-policies/bucket-a"),
                (Method::POST, "/auth/v1/authz/explain"),
            ];
            for (method, path) in admin_cases {
                let resolved = resolve_route_requirement(method, path, "")
                    .unwrap_or_else(|| panic!("{method} {path} missing from ADMIN_ROUTES"));
                assert!(
                    !matches!(resolved, ResolvedRequirement::Public),
                    "{method} {path} must not resolve to Public"
                );
            }
        }
    }
}
