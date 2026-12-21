#![forbid(unsafe_code)]
//! Compiled Admin Console route contract table (`gamja-console-admin`).
//!
//! Each route declares its HTTP method, path matcher, IAM policy requirement, and handler
//! binding once. This module is compiled only when `feature = "admin"` is enabled so admin
//! route literals never enter `gamja-console-user`.

use super::{
    autorag::AutoRagAction as A,
    branch::BranchAction as Br,
    events_hooks::EventsHooksAction as E,
    ops::OpsAction as O,
    requirements::{
        MethodMatch as M, PathMatch as P, PolicyCheck as C, ResolvedRequirement,
        ResourceBinding as B, extract_middle, resolve_in_rules, resolve_policy,
    },
    requirements_routes::SESSION_ROUTES,
};
use crate::console_http::assets::CONSOLE_OPERATIONS_PATH;
use auth::http::{SCIM_TOKENS_PATH, SCIM_TOKENS_REVOKE_PATH, SCIM_USERS_STATUS_PATH};
use contracts::iam_actions::{branch, gamja as gamja_actions, s3 as s3_actions};
use http::Method;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AdminAction {
    Delegated,
    NotFound,
    EventsSse,
    Autopilot,
    UiSnapshot,
    UiClusterSnapshot,
    UiPlacementPreview,
    UiAudit,
    UiOpsPreview,
    UiOpsExecute,
    ShieldStatus,
    ShieldPolicyPut,
    ShieldWormSeal,
    ShieldWormRestore,
    ShieldQuarantine,
    ShieldUnquarantine,
    ProjectionList,
    ProjectionCreate,
    ProjectionDelete,
    Ops(O),
    EventsHooks(E),
    Branch(Br),
    AutoRag(A),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct AdminRoute {
    pub(super) method: M,
    pub(super) path: P,
    pub(super) policy: C,
    pub(super) action: AdminAction,
}

macro_rules! admin_routes {
    ($(
        $method:ident $path:expr => $policy:expr => $action:expr
    ),+ $(,)?) => {
        pub(super) const ADMIN_ROUTES: &[AdminRoute] = &[
            $(
                AdminRoute {
                    method: M::$method,
                    path: $path,
                    policy: $policy,
                    action: $action,
                }
            ),+
        ];
    };
}

const fn req(action: &'static str) -> C {
    C::Require {
        action,
        resource: B::Wildcard,
    }
}

const fn req_r(action: &'static str, resource: B) -> C {
    C::Require { action, resource }
}

use AdminAction::*;

admin_routes! {
    // Core cluster & 2-step guarded admin ops routes.
    Get  P::Exact("/console/api/snapshot")              => req("cluster:Snapshot") => UiSnapshot,
    Get  P::Exact("/console/api/cluster/snapshot")      => req("cluster:Snapshot") => UiClusterSnapshot,
    Post P::Exact(CONSOLE_OPERATIONS_PATH)              => req("cluster:Snapshot") => Delegated,
    Post P::Exact("/console/api/placement/preview")     => req("cluster:Topology") => UiPlacementPreview,
    Get  P::Exact("/console/api/admin/audit")           => req("audit:List")       => UiAudit,
    Post P::Exact("/console/api/admin/ops/preview")     => C::DynamicAdminOp       => UiOpsPreview,
    Post P::Exact("/console/api/admin/ops")             => C::DynamicAdminOp       => UiOpsExecute,
    // Ops, external auth, shield, events, hooks, and autopilot routes.
    Get  P::Exact("/console/api/ops/telemetry")         => req("system:Metrics")    => Ops(O::Telemetry),
    Get  P::Exact("/console/api/ops/doctor")            => req("system:Doctor")     => Ops(O::Doctor),
    Get  P::Exact("/console/api/ops/preflight")         => req("system:Status")     => Ops(O::Preflight),
    Get  P::Exact("/console/api/ops/quotas")            => req("storage:QuotaGet")  => Ops(O::QuotasList),
    Post P::Exact("/console/api/ops/quotas")            => req("storage:QuotaPut")  => Ops(O::QuotasUpsert),
    Get  P::Exact("/console/api/ops/ilm")               => req("storage:IlmGet")    => Ops(O::IlmList),
    Post P::Exact("/console/api/ops/ilm")               => req("storage:IlmPut")    => Ops(O::IlmUpsert),
    Get  P::Exact("/console/api/ops/backups/schedules") => req("system:ConfigGet")  => Ops(O::BackupSchedulesList),
    Post P::Exact("/console/api/ops/backups/schedules") => req("system:ConfigPut")  => Ops(O::BackupSchedulesUpsert),
    Get  P::Exact("/console/api/ops/erasure")           => req("replication:Status") => Ops(O::Erasure),
    Get  P::Exact("/console/api/admin/auth/config")     => req("cluster:ExternalAuthGet") => Ops(O::AuthConfigGet),
    Put  P::Exact("/console/api/admin/auth/config")     => req("cluster:ExternalAuthPut") => Ops(O::AuthConfigPut),
    Post P::Exact("/console/api/admin/auth/oidc/test")  => req("cluster:ExternalAuthPut") => Ops(O::AuthOidcTest),
    Post P::Exact("/console/api/admin/auth/scim/rotate") => req("cluster:ExternalAuthPut") => Ops(O::AuthScimRotate),
    Get  P::Exact("/console/api/admin/shield/status")       => req("shield:Status")       => ShieldStatus,
    // Authorizes shield:PolicyGet, then returns 404 (no GET handler).
    Get  P::Exact("/console/api/admin/shield/policy")       => req("shield:PolicyGet")    => NotFound,
    Post P::Exact("/console/api/admin/shield/policy")       => req("shield:PolicyPut")    => ShieldPolicyPut,
    Post P::Exact("/console/api/admin/shield/worm/seal")    => req("shield:WormSeal")     => ShieldWormSeal,
    Post P::Exact("/console/api/admin/shield/worm/restore") => req("shield:WormRestore")  => ShieldWormRestore,
    Post P::Exact("/console/api/admin/shield/quarantine")   => req("shield:Quarantine")   => ShieldQuarantine,
    Post P::Exact("/console/api/admin/shield/unquarantine") => req("shield:Unquarantine") => ShieldUnquarantine,
    Get  P::Exact("/console/api/events/stream")             => req("cluster:EventsRead")  => EventsSse,
    Get  P::Exact("/console/api/events/outbox")             => req("cluster:EventsRead")  => EventsHooks(E::Outbox),
    Get  P::Exact("/console/api/hooks")                     => req("cluster:HooksManage") => EventsHooks(E::HooksList),
    Post P::Exact("/console/api/hooks")                     => req("cluster:HooksManage") => EventsHooks(E::HooksUpsert),
    Post P::Exact("/console/api/hooks/test")                => req("cluster:HooksManage") => EventsHooks(E::HooksTest),
    Post P::PrefixSuffix("/console/api/hooks/", "/delete")  => req_r("cluster:HooksManage", B::HookPathSegment) => EventsHooks(E::HooksDelete),
    Get  P::Exact("/console/api/hooks/dlq")                 => req("cluster:HooksManage") => EventsHooks(E::HooksDlqList),
    Post P::PrefixSuffix("/console/api/hooks/dlq/", "/replay") => req_r("cluster:HooksManage", B::HookPathSegment) => EventsHooks(E::HooksDlqReplay),
    Get  P::Exact("/console/api/autopilot")                 => req("autopilot:Status")      => Autopilot,
    Get  P::Exact("/console/api/autopilot/status")          => req("autopilot:Status")      => Autopilot,
    Get  P::Exact("/console/api/autopilot/prescriptions")   => req("autopilot:ListActions") => Autopilot,
    Post P::Exact("/console/api/autopilot/decide")          => req("autopilot:Configure")   => Autopilot,
    Post P::Exact("/console/api/autopilot/tickets")         => req("autopilot:ListActions") => Autopilot,
    Post P::Exact("/console/api/autopilot/ask")             => req("autopilot:Status")      => Autopilot,
    Post P::Exact("/console/api/autopilot/mode")            => req("autopilot:Configure")   => Autopilot,
    Post P::PrefixSuffix("/console/api/autopilot/approvals/", "/approve") => req("autopilot:Approve") => Autopilot,
    Post P::PrefixSuffix("/console/api/autopilot/approvals/", "/reject")  => req("autopilot:Reject")  => Autopilot,
    // Admin branches, platform tables, projections, autorag, and table hybrid search routes.
    Get  P::Exact("/console/api/admin/platform-tables")   => req_r(gamja_actions::INSPECT_PLATFORM_TABLE, B::FixedArn("arn:gamja:platform-table:::service/*")) => Ops(O::PlatformTablesList),
    Get  P::Prefix("/console/api/admin/platform-tables/") => req_r(gamja_actions::INSPECT_PLATFORM_TABLE, B::PlatformTableSegment) => Ops(O::PlatformTableInspect),
    Get  P::Exact("/console/api/admin/branches")               => req(branch::LIST_BRANCHES)   => Branch(Br::List),
    Post P::Exact("/console/api/admin/branches")               => req(branch::CREATE_BRANCH)   => Branch(Br::Create),
    Get  P::Exact("/console/api/admin/branches/diff")          => req(branch::DIFF_BRANCH)     => Branch(Br::DiffGet),
    Post P::Exact("/console/api/admin/branches/diff")          => req(branch::DIFF_BRANCH)     => Branch(Br::DiffPost),
    Post P::Exact("/console/api/admin/branches/merge")         => req(branch::MERGE_BRANCH)    => Branch(Br::Merge),
    Post P::Exact("/console/api/admin/branches/delete")        => req(branch::DELETE_BRANCH)   => Branch(Br::Delete),
    Get  P::Exact("/console/api/admin/branches/resolve-as-of") => req(branch::GET_BRANCH)      => Branch(Br::ResolveAsOfGet),
    Post P::Exact("/console/api/admin/branches/resolve-as-of") => req(branch::GET_BRANCH)      => Branch(Br::ResolveAsOfPost),
    Get  P::Exact("/console/api/admin/projections")            => req("storage:ProjectionList")   => ProjectionList,
    Post P::Exact("/console/api/admin/projections")            => req("storage:ProjectionManage") => ProjectionCreate,
    Post P::Exact("/console/api/admin/projections/create")     => req("storage:ProjectionManage") => ProjectionCreate,
    Post P::PrefixSuffix("/console/api/admin/projections/", "/delete") => req_r("storage:ProjectionManage", B::ProjectionPathSegment) => ProjectionDelete,
    Get  P::Exact("/console/api/admin/autorag")                => req("storage:AutoRagList")   => AutoRag(A::List),
    Post P::Exact("/console/api/admin/autorag")                => req("storage:AutoRagManage") => AutoRag(A::Upsert),
    Post P::Exact("/console/api/admin/autorag/create")         => req("storage:AutoRagManage") => AutoRag(A::Upsert),
    Post P::Exact("/console/api/admin/autorag/upsert")         => req("storage:AutoRagManage") => AutoRag(A::Upsert),
    Get  P::Exact("/console/api/admin/autorag/dlq")            => req("storage:AutoRagList")   => AutoRag(A::DlqList),
    Post P::PrefixSuffix("/console/api/admin/autorag/", "/dlq/replay") => req_r("storage:AutoRagManage", B::AutoRagPathSegment) => AutoRag(A::DlqReplay),
    Get  P::PrefixSuffix("/console/api/admin/autorag/", "/dlq")        => req_r("storage:AutoRagList", B::AutoRagPathSegment)   => AutoRag(A::DlqGet),
    Post P::PrefixSuffix("/console/api/admin/autorag/", "/delete")     => req_r("storage:AutoRagManage", B::AutoRagPathSegment) => AutoRag(A::Delete),
    Get  P::Prefix("/console/api/admin/autorag/")                      => req("storage:AutoRagList")   => AutoRag(A::Get),
    Post P::PrefixSuffix("/console/api/tables/", "/hybrid-search")     => req_r("gamjavector:HybridSearch", B::TablePathSegment)      => Ops(O::TableHybridSearch),
    Post P::PrefixSuffix("/console/api/tables/", "/multivec-search")   => req_r("gamjavector:MultiVectorSearch", B::TablePathSegment) => Ops(O::TableMultiVecSearch),
    // Role-only authz administration and external identity admin routes (delegated to Authority).
    Get    P::Exact("/auth/v1/authz/actions")    => req("iam:ListPolicies")   => Delegated,
    Get    P::Exact("/auth/v1/authz/namespaces") => req("iam:ListNamespaces") => Delegated,
    Post   P::Exact("/auth/v1/authz/namespaces") => req("iam:CreateNamespace") => Delegated,
    Put    P::PrefixSuffix("/auth/v1/authz/namespaces/", "/boundary") => req_r("iam:PutNamespaceBoundary", B::AuthzNsSegment)    => Delegated,
    Delete P::PrefixSuffix("/auth/v1/authz/namespaces/", "/boundary") => req_r("iam:DeleteNamespaceBoundary", B::AuthzNsSegment) => Delegated,
    Get    P::PrefixSuffix("/auth/v1/authz/namespaces/", "") => req_r("iam:GetNamespace", B::AuthzNsSegment)    => Delegated,
    Put    P::PrefixSuffix("/auth/v1/authz/namespaces/", "") => req_r("iam:UpdateNamespace", B::AuthzNsSegment) => Delegated,
    Delete P::PrefixSuffix("/auth/v1/authz/namespaces/", "") => req_r("iam:DeleteNamespace", B::AuthzNsSegment) => Delegated,
    Get    P::Exact("/auth/v1/authz/policies") => req("iam:ListPolicies") => Delegated,
    Post   P::Exact("/auth/v1/authz/policies") => req("iam:CreatePolicy") => Delegated,
    Get    P::PrefixSuffix("/auth/v1/authz/policies/", "") => req_r("iam:GetPolicy", B::AuthzNsEntity("policy"))    => Delegated,
    Put    P::PrefixSuffix("/auth/v1/authz/policies/", "") => req_r("iam:UpdatePolicy", B::AuthzNsEntity("policy")) => Delegated,
    Delete P::PrefixSuffix("/auth/v1/authz/policies/", "") => req_r("iam:DeletePolicy", B::AuthzNsEntity("policy")) => Delegated,
    Get    P::Exact("/auth/v1/authz/roles") => req("iam:ListRoles")  => Delegated,
    Post   P::Exact("/auth/v1/authz/roles") => req("iam:CreateRole") => Delegated,
    Get    P::PrefixSuffix("/auth/v1/authz/roles/", "") => req_r("iam:GetRole", B::AuthzNsEntity("role"))    => Delegated,
    Put    P::PrefixSuffix("/auth/v1/authz/roles/", "") => req_r("iam:UpdateRole", B::AuthzNsEntity("role")) => Delegated,
    Delete P::PrefixSuffix("/auth/v1/authz/roles/", "") => req_r("iam:DeleteRole", B::AuthzNsEntity("role")) => Delegated,
    Get    P::Exact("/auth/v1/authz/resource-policies") => req(s3_actions::GET_BUCKET_POLICY) => Delegated,
    Post   P::Exact("/auth/v1/authz/resource-policies") => req(s3_actions::PUT_BUCKET_POLICY) => Delegated,
    Get    P::PrefixSuffix("/auth/v1/authz/resource-policies/", "") => req_r(s3_actions::GET_BUCKET_POLICY, B::AuthzBucketSegment)    => Delegated,
    Put    P::PrefixSuffix("/auth/v1/authz/resource-policies/", "") => req_r(s3_actions::PUT_BUCKET_POLICY, B::AuthzBucketSegment)    => Delegated,
    Delete P::PrefixSuffix("/auth/v1/authz/resource-policies/", "") => req_r(s3_actions::DELETE_BUCKET_POLICY, B::AuthzBucketSegment) => Delegated,
    Post   P::Exact("/auth/v1/authz/explain") => req("iam:SimulatePrincipalPolicy") => Delegated,
    Post   P::Exact(SCIM_TOKENS_PATH)         => req("cluster:ExternalAuthPut")     => Delegated,
    Post   P::Exact(SCIM_TOKENS_REVOKE_PATH)  => req("cluster:ExternalAuthPut")     => Delegated,
    Post   P::Exact(SCIM_USERS_STATUS_PATH)   => req("cluster:ExternalAuthPut")     => Delegated,
    Post   P::Exact("/auth/admin/disable")    => req("cluster:ExternalAuthPut")     => Delegated,
}

pub(super) fn match_admin_route<'a>(
    method: &Method,
    path: &'a str,
) -> Option<(&'static AdminRoute, Option<&'a str>)> {
    ADMIN_ROUTES.iter().find_map(|route| {
        (route.method.matches(method) && route.path.matches(path))
            .then(|| (route, extract_middle(route.path, path)))
    })
}

pub(super) fn resolve_admin_requirement(
    method: &Method,
    path: &str,
    query: &str,
) -> Option<ResolvedRequirement> {
    if let Some(req) = resolve_in_rules(SESSION_ROUTES, method, path, query) {
        return Some(req);
    }
    match_admin_route(method, path)
        .map(|(route, _)| resolve_policy(route.policy, route.path, path, query))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn admin_routes_have_unique_keys_and_reject_user_surface() {
        let mut keys = HashSet::new();
        for route in ADMIN_ROUTES {
            let key = format!("{:?}:{:?}", route.method, route.path);
            assert!(keys.insert(key.clone()), "duplicate admin route {key}");
        }
        // Admin table never resolves user portal routes or unknown admin API routes.
        assert_eq!(
            resolve_admin_requirement(&Method::GET, "/console/api/user/endpoints", ""),
            None
        );
        assert_eq!(
            resolve_admin_requirement(&Method::POST, "/console/api/user/tables", ""),
            None
        );
        assert_eq!(
            resolve_admin_requirement(&Method::GET, "/console/api/admin/unknown", ""),
            None
        );
    }
}
