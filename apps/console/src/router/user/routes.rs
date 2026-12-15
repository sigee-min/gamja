#![forbid(unsafe_code)]
//! Declarative route tables and path matchers for User Space Wave 2.5 HTTP routes.

use super::UserRouteMethod;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserExactRoute {
    ObjectsCopy,
    ObjectsPresign,
    ObjectsSummary,
    FilesRename,
    RegistryCreateRepo,
    StsCredentials,
    Endpoints,
    EventsStream,
}

pub(super) struct ExactRouteSpec {
    pub(super) method: UserRouteMethod,
    pub(super) path: &'static str,
    pub(super) route: UserExactRoute,
}

pub(super) const EXACT_ROUTES: &[ExactRouteSpec] = &[
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/objects/copy",
        route: UserExactRoute::ObjectsCopy,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/objects/presign",
        route: UserExactRoute::ObjectsPresign,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Get,
        path: "/console/api/user/objects/summary",
        route: UserExactRoute::ObjectsSummary,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/files/rename",
        route: UserExactRoute::FilesRename,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/registry/repositories",
        route: UserExactRoute::RegistryCreateRepo,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Post,
        path: "/console/api/user/sts/credentials",
        route: UserExactRoute::StsCredentials,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Get,
        path: "/console/api/user/endpoints",
        route: UserExactRoute::Endpoints,
    },
    ExactRouteSpec {
        method: UserRouteMethod::Get,
        path: "/console/api/user/events/stream",
        route: UserExactRoute::EventsStream,
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserDomain {
    Tables,
    Volumes,
    Webhooks,
    Branches,
    StackBranches,
    Projections,
    AutoRag,
    Functions,
    Kv,
    Rdb,
}

pub(super) struct DomainRouteSpec {
    pub(super) base_path: &'static str,
    pub(super) prefix: &'static str,
    pub(super) domain: UserDomain,
}

pub(super) const DOMAIN_ROUTES: &[DomainRouteSpec] = &[
    DomainRouteSpec {
        base_path: "/console/api/user/tables",
        prefix: "/console/api/user/tables/",
        domain: UserDomain::Tables,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/volumes",
        prefix: "/console/api/user/volumes/",
        domain: UserDomain::Volumes,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/webhooks",
        prefix: "/console/api/user/webhooks/",
        domain: UserDomain::Webhooks,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/branches",
        prefix: "/console/api/user/branches/",
        domain: UserDomain::Branches,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/stack-branches",
        prefix: "/console/api/user/stack-branches/",
        domain: UserDomain::StackBranches,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/projections",
        prefix: "/console/api/user/projections/",
        domain: UserDomain::Projections,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/autorag",
        prefix: "/console/api/user/autorag/",
        domain: UserDomain::AutoRag,
    },
    DomainRouteSpec {
        base_path: "/console/api/user/rdb",
        prefix: "/console/api/user/rdb/",
        domain: UserDomain::Rdb,
    },
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TablePostSubroute {
    ItemsQuery,
    ItemsPut,
    ItemsUpdate,
    ItemsDelete,
    Delete,
    HybridSearch,
    MultiVecSearch,
}

/// Ordered table POST subroute suffixes (`/items/delete` MUST precede `/delete`).
pub(super) const TABLE_POST_SUBROUTES: &[(&str, TablePostSubroute)] = &[
    ("/items/query", TablePostSubroute::ItemsQuery),
    ("/items/put", TablePostSubroute::ItemsPut),
    ("/items/update", TablePostSubroute::ItemsUpdate),
    ("/items/delete", TablePostSubroute::ItemsDelete),
    ("/delete", TablePostSubroute::Delete),
    ("/hybrid-search", TablePostSubroute::HybridSearch),
    ("/multivec-search", TablePostSubroute::MultiVecSearch),
];

pub(super) fn match_exact_route(method: UserRouteMethod, path: &str) -> Option<UserExactRoute> {
    EXACT_ROUTES
        .iter()
        .find(|spec| spec.method == method && spec.path == path)
        .map(|spec| spec.route)
}

pub(super) fn match_domain_route(path: &str) -> Option<(UserDomain, Option<&str>)> {
    if let Some(operation) = path.strip_prefix("/console/api/user/kv/") {
        return Some((UserDomain::Kv, Some(operation)));
    }
    // Functions only accepts named operations, with no collection handler.
    if let Some(operation) = path.strip_prefix("/console/api/user/functions/") {
        return Some((UserDomain::Functions, Some(operation)));
    }
    DOMAIN_ROUTES.iter().find_map(|spec| {
        if path == spec.base_path {
            Some((spec.domain, None))
        } else {
            path.strip_prefix(spec.prefix)
                .map(|rest| (spec.domain, Some(rest)))
        }
    })
}

pub(super) fn match_suffix_route<'a, T: Copy>(
    rest: &'a str,
    table: &[(&str, T)],
) -> Option<(&'a str, T)> {
    table
        .iter()
        .find_map(|&(suffix, route)| rest.strip_suffix(suffix).map(|id| (id, route)))
}

pub(super) fn extract_segment_between<'a>(
    path: &'a str,
    prefix: &str,
    suffix: &str,
) -> Option<&'a str> {
    if !path.starts_with(prefix) || !path.ends_with(suffix) {
        return None;
    }
    Some(
        path.strip_prefix(prefix)
            .and_then(|s| s.strip_suffix(suffix))
            .unwrap_or(""),
    )
}
