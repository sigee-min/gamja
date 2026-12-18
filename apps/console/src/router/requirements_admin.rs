#![forbid(unsafe_code)]
//! Compiled Admin Console route contract table (`gamja-console-admin`).
//!
//! Each route declares its HTTP method, path matcher, IAM policy requirement, and handler
//! binding once. This module is compiled only when `feature = "admin"` is enabled so admin
//! route literals never enter `gamja-console-user`.

use super::{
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
pub(super) enum AdminHandler {
    Delegated,
    UiSnapshot,
    UiClusterSnapshot,
    UiPlacementPreview,
    UiAudit,
    UiOpsPreview,
    UiOpsExecute,
    OpsTelemetry,
    OpsDoctor,
    OpsPreflight,
    OpsQuotasList,
    OpsQuotasUpsert,
    OpsIlmList,
    OpsIlmUpsert,
    OpsBackupSchedulesList,
    OpsBackupSchedulesUpsert,
    OpsErasure,
    AuthConfigGet,
    AuthConfigPut,
    AuthOidcTest,
    AuthScimRotate,
    ShieldStatus,
    ShieldPolicyGet,
    ShieldPolicyPut,
    ShieldWormSeal,
    ShieldWormRestore,
    ShieldQuarantine,
    ShieldUnquarantine,
    EventsSse,
    EventsOutbox,
    HooksList,
    HooksUpsert,
    HooksTest,
    HooksDelete,
    HooksDlqList,
    HooksDlqReplay,
    Autopilot,
    PlatformTablesList,
    PlatformTableInspect,
    BranchList,
    BranchCreate,
    BranchDiffGet,
    BranchDiffPost,
    BranchMerge,
    BranchDelete,
    BranchResolveAsOfGet,
    BranchResolveAsOfPost,
    ProjectionList,
    ProjectionCreate,
    ProjectionDelete,
    AutoRagList,
    AutoRagUpsert,
    AutoRagDlqList,
    AutoRagDlqReplay,
    AutoRagDlqGet,
    AutoRagDelete,
    AutoRagGet,
    TableHybridSearch,
    TableMultiVecSearch,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct AdminRoute {
    pub(super) method: M,
    pub(super) path: P,
    pub(super) policy: C,
    pub(super) handler: AdminHandler,
}

macro_rules! admin_routes {
    ($(
        $method:ident $path:expr => $policy:expr => $handler:ident
    ),+ $(,)?) => {
        pub(super) const ADMIN_ROUTES: &[AdminRoute] = &[
            $(
                AdminRoute {
                    method: M::$method,
                    path: $path,
                    policy: $policy,
                    handler: AdminHandler::$handler,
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
    Get  P::Exact("/console/api/ops/telemetry")         => req("system:Metrics")    => OpsTelemetry,
    Get  P::Exact("/console/api/ops/doctor")            => req("system:Doctor")     => OpsDoctor,
    Get  P::Exact("/console/api/ops/preflight")         => req("system:Status")     => OpsPreflight,
    Get  P::Exact("/console/api/ops/quotas")            => req("storage:QuotaGet")  => OpsQuotasList,
    Post P::Exact("/console/api/ops/quotas")            => req("storage:QuotaPut")  => OpsQuotasUpsert,
    Get  P::Exact("/console/api/ops/ilm")               => req("storage:IlmGet")    => OpsIlmList,
    Post P::Exact("/console/api/ops/ilm")               => req("storage:IlmPut")    => OpsIlmUpsert,
    Get  P::Exact("/console/api/ops/backups/schedules") => req("system:ConfigGet")  => OpsBackupSchedulesList,
    Post P::Exact("/console/api/ops/backups/schedules") => req("system:ConfigPut")  => OpsBackupSchedulesUpsert,
    Get  P::Exact("/console/api/ops/erasure")           => req("replication:Status") => OpsErasure,
    Get  P::Exact("/console/api/admin/auth/config")     => req("cluster:ExternalAuthGet") => AuthConfigGet,
    Put  P::Exact("/console/api/admin/auth/config")     => req("cluster:ExternalAuthPut") => AuthConfigPut,
    Post P::Exact("/console/api/admin/auth/oidc/test")  => req("cluster:ExternalAuthPut") => AuthOidcTest,
    Post P::Exact("/console/api/admin/auth/scim/rotate") => req("cluster:ExternalAuthPut") => AuthScimRotate,
    Get  P::Exact("/console/api/admin/shield/status")       => req("shield:Status")       => ShieldStatus,
    Get  P::Exact("/console/api/admin/shield/policy")       => req("shield:PolicyGet")    => ShieldPolicyGet,
    Post P::Exact("/console/api/admin/shield/policy")       => req("shield:PolicyPut")    => ShieldPolicyPut,
    Post P::Exact("/console/api/admin/shield/worm/seal")    => req("shield:WormSeal")     => ShieldWormSeal,
    Post P::Exact("/console/api/admin/shield/worm/restore") => req("shield:WormRestore")  => ShieldWormRestore,
    Post P::Exact("/console/api/admin/shield/quarantine")   => req("shield:Quarantine")   => ShieldQuarantine,
    Post P::Exact("/console/api/admin/shield/unquarantine") => req("shield:Unquarantine") => ShieldUnquarantine,
    Get  P::Exact("/console/api/events/stream")             => req("cluster:EventsRead")  => EventsSse,
    Get  P::Exact("/console/api/events/outbox")             => req("cluster:EventsRead")  => EventsOutbox,
    Get  P::Exact("/console/api/hooks")                     => req("cluster:HooksManage") => HooksList,
    Post P::Exact("/console/api/hooks")                     => req("cluster:HooksManage") => HooksUpsert,
    Post P::Exact("/console/api/hooks/test")                => req("cluster:HooksManage") => HooksTest,
    Post P::PrefixSuffix("/console/api/hooks/", "/delete")  => req_r("cluster:HooksManage", B::HookPathSegment) => HooksDelete,
    Get  P::Exact("/console/api/hooks/dlq")                 => req("cluster:HooksManage") => HooksDlqList,
    Post P::PrefixSuffix("/console/api/hooks/dlq/", "/replay") => req_r("cluster:HooksManage", B::HookPathSegment) => HooksDlqReplay,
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
    Get  P::Exact("/console/api/admin/platform-tables")   => req_r(gamja_actions::INSPECT_PLATFORM_TABLE, B::FixedArn("arn:gamja:platform-table:::service/*")) => PlatformTablesList,
    Get  P::Prefix("/console/api/admin/platform-tables/") => req_r(gamja_actions::INSPECT_PLATFORM_TABLE, B::PlatformTableSegment) => PlatformTableInspect,
    Get  P::Exact("/console/api/admin/branches")               => req(branch::LIST_BRANCHES)   => BranchList,
    Post P::Exact("/console/api/admin/branches")               => req(branch::CREATE_BRANCH)   => BranchCreate,
    Get  P::Exact("/console/api/admin/branches/diff")          => req(branch::DIFF_BRANCH)     => BranchDiffGet,
    Post P::Exact("/console/api/admin/branches/diff")          => req(branch::DIFF_BRANCH)     => BranchDiffPost,
    Post P::Exact("/console/api/admin/branches/merge")         => req(branch::MERGE_BRANCH)    => BranchMerge,
    Post P::Exact("/console/api/admin/branches/delete")        => req(branch::DELETE_BRANCH)   => BranchDelete,
    Get  P::Exact("/console/api/admin/branches/resolve-as-of") => req(branch::GET_BRANCH)      => BranchResolveAsOfGet,
    Post P::Exact("/console/api/admin/branches/resolve-as-of") => req(branch::GET_BRANCH)      => BranchResolveAsOfPost,
    Get  P::Exact("/console/api/admin/projections")            => req("storage:ProjectionList")   => ProjectionList,
    Post P::Exact("/console/api/admin/projections")            => req("storage:ProjectionManage") => ProjectionCreate,
    Post P::Exact("/console/api/admin/projections/create")     => req("storage:ProjectionManage") => ProjectionCreate,
    Post P::PrefixSuffix("/console/api/admin/projections/", "/delete") => req_r("storage:ProjectionManage", B::ProjectionPathSegment) => ProjectionDelete,
    Get  P::Exact("/console/api/admin/autorag")                => req("storage:AutoRagList")   => AutoRagList,
    Post P::Exact("/console/api/admin/autorag")                => req("storage:AutoRagManage") => AutoRagUpsert,
    Post P::Exact("/console/api/admin/autorag/create")         => req("storage:AutoRagManage") => AutoRagUpsert,
    Post P::Exact("/console/api/admin/autorag/upsert")         => req("storage:AutoRagManage") => AutoRagUpsert,
    Get  P::Exact("/console/api/admin/autorag/dlq")            => req("storage:AutoRagList")   => AutoRagDlqList,
    Post P::PrefixSuffix("/console/api/admin/autorag/", "/dlq/replay") => req_r("storage:AutoRagManage", B::AutoRagPathSegment) => AutoRagDlqReplay,
    Get  P::PrefixSuffix("/console/api/admin/autorag/", "/dlq")        => req_r("storage:AutoRagList", B::AutoRagPathSegment)   => AutoRagDlqGet,
    Post P::PrefixSuffix("/console/api/admin/autorag/", "/delete")     => req_r("storage:AutoRagManage", B::AutoRagPathSegment) => AutoRagDelete,
    Get  P::Prefix("/console/api/admin/autorag/")                      => req("storage:AutoRagList")   => AutoRagGet,
    Post P::PrefixSuffix("/console/api/tables/", "/hybrid-search")     => req_r("gamjavector:HybridSearch", B::TablePathSegment)      => TableHybridSearch,
    Post P::PrefixSuffix("/console/api/tables/", "/multivec-search")   => req_r("gamjavector:MultiVectorSearch", B::TablePathSegment) => TableMultiVecSearch,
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
        // Overlapping autorag prefixes resolve in precedence order.
        let (dlq, _) = match_admin_route(&Method::GET, "/console/api/admin/autorag/dlq").unwrap();
        assert_eq!(dlq.handler, AdminHandler::AutoRagDlqList);
        let (item_dlq, seg) =
            match_admin_route(&Method::GET, "/console/api/admin/autorag/p1/dlq").unwrap();
        assert_eq!(item_dlq.handler, AdminHandler::AutoRagDlqGet);
        assert_eq!(seg, Some("p1"));
        let (item, seg) = match_admin_route(&Method::GET, "/console/api/admin/autorag/p1").unwrap();
        assert_eq!(item.handler, AdminHandler::AutoRagGet);
        assert_eq!(seg, Some("p1"));
    }
}
