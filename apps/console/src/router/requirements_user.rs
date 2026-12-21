#![forbid(unsafe_code)]
//! Compiled User Portal (`/console/api/user/*`) route contract table (`gamja-console-user`).
//!
//! Each route declares its HTTP method, path matcher, IAM policy requirement, and handler
//! binding once. This module is compiled only when `feature = "user"` is enabled so user
//! route literals never enter `gamja-console-admin`.

use super::{
    requirements::{
        MethodMatch as M, PathMatch as P, PolicyCheck as C, ResolvedRequirement,
        ResourceBinding as B, extract_middle, resolve_in_rules, resolve_policy,
    },
    requirements_routes::SESSION_ROUTES,
};
use contracts::iam_actions::{
    branch, lambda as lambda_actions, rag, s3 as s3_actions, sts as sts_actions,
};
use http::Method;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StackOperation {
    Create,
    List,
    Get,
    Delete,
    Diff,
    Preview,
    Merge,
    Promote,
    Rollback,
    Points,
    Fork,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UserHandler {
    Delegated,
    Functions(&'static str),
    Endpoints,
    ObjectsSummary,
    ObjectsCopy,
    ObjectsPresign,
    FilesRename,
    RegistryCreateRepo,
    StsCredentials,
    TablesList,
    TablesCreate,
    TableItemsQuery,
    TableItemsPut,
    TableItemsUpdate,
    TableItemsDelete,
    TableDelete,
    TableHybridSearch,
    TableMultiVecSearch,
    VolumesList,
    VolumeSnapshotsList,
    VolumeSnapshotCreate,
    VolumeSnapshotRestore,
    WebhooksList,
    WebhooksUpsert,
    WebhooksTest,
    WebhooksDlqList,
    WebhooksDlqReplay,
    WebhooksDelete,
    ProjectionsList,
    ProjectionsCreate,
    ProjectionsDelete,
    AutoRagList,
    AutoRagProvider(&'static str),
    AutoRagBucket(&'static str),
    AutoRagUpsert,
    AutoRagDlqReplay,
    AutoRagDlqGet,
    AutoRagDelete,
    AutoRagGet,
    EventsStream,
    RdbRoot,
    RdbConfig,
    RdbOp,
    Kv(&'static str),
    StackBranch(StackOperation),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct UserRoute {
    pub(super) method: M,
    pub(super) path: P,
    pub(super) policy: C,
    pub(super) handler: UserHandler,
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

const fn body_scoped(action: &'static str) -> C {
    req_r(action, B::BodyScoped)
}

macro_rules! user_routes {
    ($(
        $method:ident $path:expr => $policy:expr => $handler:expr
    ),+ $(,)?) => {
        pub(super) const USER_ROUTES: &[UserRoute] = &[
            $(
                UserRoute {
                    method: M::$method,
                    path: $path,
                    policy: $policy,
                    handler: $handler,
                }
            ),+
        ];
    };
}

use StackOperation as S;
use UserHandler as H;

user_routes! {
    // Functions: the signed gateway request binds the resource and evaluates role/session intersection.
    Post P::Exact("/console/api/user/functions/list")                    => body_scoped(lambda_actions::LIST_FUNCTIONS)                 => H::Functions("list"),
    Post P::Exact("/console/api/user/functions/invocations/list")        => body_scoped(lambda_actions::LIST_INVOCATIONS)               => H::Functions("invocations/list"),
    Post P::Exact("/console/api/user/functions/invocations/get")         => body_scoped(lambda_actions::GET_INVOCATION)                 => H::Functions("invocations/get"),
    Post P::Exact("/console/api/user/functions/triggers/list")           => body_scoped(lambda_actions::LIST_EVENT_SOURCE_MAPPINGS)     => H::Functions("triggers/list"),
    Post P::Exact("/console/api/user/functions/triggers/create")         => body_scoped(lambda_actions::CREATE_EVENT_SOURCE_MAPPING)    => H::Functions("triggers/create"),
    Post P::Exact("/console/api/user/functions/triggers/enable")         => body_scoped(lambda_actions::UPDATE_EVENT_SOURCE_MAPPING)    => H::Functions("triggers/enable"),
    Post P::Exact("/console/api/user/functions/triggers/disable")        => body_scoped(lambda_actions::UPDATE_EVENT_SOURCE_MAPPING)    => H::Functions("triggers/disable"),
    Post P::Exact("/console/api/user/functions/triggers/delete")         => body_scoped(lambda_actions::DELETE_EVENT_SOURCE_MAPPING)    => H::Functions("triggers/delete"),
    Post P::Exact("/console/api/user/functions/dead-letters/list")       => body_scoped(lambda_actions::LIST_DEAD_LETTERS)              => H::Functions("dead-letters/list"),
    Post P::Exact("/console/api/user/functions/dead-letters/permission") => body_scoped(lambda_actions::REDRIVE_DEAD_LETTERS)           => H::Functions("dead-letters/permission"),
    Post P::Exact("/console/api/user/functions/dead-letters/redrive")    => body_scoped(lambda_actions::REDRIVE_DEAD_LETTERS)           => H::Functions("dead-letters/redrive"),
    Post P::Exact("/console/api/user/functions/triggers/s3")             => body_scoped(s3_actions::GET_BUCKET_NOTIFICATION)            => H::Functions("triggers/s3"),
    // User space exact & delegated collection routes.
    Get       P::Exact("/console/api/user/endpoints")              => req("system:Status")                                  => H::Endpoints,
    GetOrPost P::Exact("/console/api/user/catalog")                => req(s3_actions::LIST_ALL_MY_BUCKETS)                  => H::Delegated,
    Get       P::Exact("/console/api/user/usage")                  => req("storage:Status")                                 => H::Delegated,
    Post      P::Exact("/console/api/user/containers")             => body_scoped(s3_actions::CREATE_BUCKET)                => H::Delegated,
    Get       P::Exact("/console/api/user/objects/summary")        => req_r(s3_actions::GET_BUCKET_LOCATION, B::BucketQueryParam) => H::ObjectsSummary,
    Post      P::Exact("/console/api/user/objects/copy")           => body_scoped(s3_actions::PUT_OBJECT)                   => H::ObjectsCopy,
    Post      P::Exact("/console/api/user/objects/presign")        => body_scoped(s3_actions::GET_OBJECT)                   => H::ObjectsPresign,
    Get       P::Exact("/console/api/user/files/shares")           => req("webdav:List")                                    => H::Delegated,
    Post      P::Exact("/console/api/user/files/rename")           => body_scoped("webdav:Write")                           => H::FilesRename,
    Post      P::Exact("/console/api/user/registry/repositories")  => body_scoped("registry:Push")                          => H::RegistryCreateRepo,
    Post      P::Exact("/console/api/user/sts/credentials")        => req(sts_actions::ASSUME_ROLE)                         => H::StsCredentials,
    // Tables (`/items/delete` MUST precede `/delete`).
    Get  P::Exact("/console/api/user/tables")                                  => req("tables-console:List")                               => H::TablesList,
    Post P::Exact("/console/api/user/tables")                                  => body_scoped("tables-console:Create")                     => H::TablesCreate,
    Post P::PrefixSuffix("/console/api/user/tables/", "/items/query")          => req_r("tables-console:Query", B::TablePathSegment)       => H::TableItemsQuery,
    Post P::PrefixSuffix("/console/api/user/tables/", "/items/put")            => req_r("tables-console:Write", B::TablePathSegment)       => H::TableItemsPut,
    Post P::PrefixSuffix("/console/api/user/tables/", "/items/update")         => req_r("tables-console:Write", B::TablePathSegment)       => H::TableItemsUpdate,
    Post P::PrefixSuffix("/console/api/user/tables/", "/items/delete")         => req_r("tables-console:Write", B::TablePathSegment)       => H::TableItemsDelete,
    Post P::PrefixSuffix("/console/api/user/tables/", "/delete")               => req_r("tables-console:Delete", B::TablePathSegment)      => H::TableDelete,
    Post P::PrefixSuffix("/console/api/user/tables/", "/hybrid-search")        => req_r("gamjavector:HybridSearch", B::TablePathSegment)   => H::TableHybridSearch,
    Post P::PrefixSuffix("/console/api/user/tables/", "/multivec-search")      => req_r("gamjavector:MultiVectorSearch", B::TablePathSegment) => H::TableMultiVecSearch,
    // Volumes.
    Get  P::Exact("/console/api/user/volumes")                        => req("volumes:List")                              => H::VolumesList,
    Get  P::PrefixSuffix("/console/api/user/volumes/", "/snapshots")  => req_r("volumes:Get", B::VolumePathSegment)       => H::VolumeSnapshotsList,
    Post P::PrefixSuffix("/console/api/user/volumes/", "/snapshots")  => req_r("volumes:Snapshot", B::VolumePathSegment)  => H::VolumeSnapshotCreate,
    Post P::PrefixSuffix("/console/api/user/volumes/", "/restore")    => req_r("volumes:Promote", B::VolumePathSegment)   => H::VolumeSnapshotRestore,
    // Webhooks.
    Get  P::Exact("/console/api/user/webhooks")                            => req("cluster:HooksManage")                       => H::WebhooksList,
    Post P::Exact("/console/api/user/webhooks")                            => req("cluster:HooksManage")                       => H::WebhooksUpsert,
    Post P::Exact("/console/api/user/webhooks/test")                       => req("cluster:HooksManage")                       => H::WebhooksTest,
    Get  P::Exact("/console/api/user/webhooks/dlq")                        => req("cluster:HooksManage")                       => H::WebhooksDlqList,
    Post P::PrefixSuffix("/console/api/user/webhooks/dlq/", "/replay")     => req_r("cluster:HooksManage", B::HookPathSegment) => H::WebhooksDlqReplay,
    Post P::PrefixSuffix("/console/api/user/webhooks/", "/delete")         => req_r("cluster:HooksManage", B::HookPathSegment) => H::WebhooksDelete,
    // Projections.
    Get  P::Exact("/console/api/user/projections")                         => req_r("storage:ProjectionList", B::FixedArn("arn:gamja:storage:::projection/*")) => H::ProjectionsList,
    Post P::Exact("/console/api/user/projections")                         => body_scoped("storage:ProjectionManage")          => H::ProjectionsCreate,
    Post P::Exact("/console/api/user/projections/create")                  => body_scoped("storage:ProjectionManage")          => H::ProjectionsCreate,
    Post P::PrefixSuffix("/console/api/user/projections/", "/delete")      => req_r("storage:ProjectionManage", B::ProjectionPathSegment) => H::ProjectionsDelete,
    // Auto-RAG (provider exact routes and `/dlq` suffixes MUST precede bare `/autorag/{id}`).
    Get  P::Exact("/console/api/user/autorag")                             => req_r("storage:AutoRagList", B::FixedArn("arn:gamja:storage:::autorag/*")) => H::AutoRagList,
    Post P::Exact("/console/api/user/autorag/provider/create")             => body_scoped(rag::CREATE)                         => H::AutoRagProvider("create"),
    Post P::Exact("/console/api/user/autorag/provider/get")                => body_scoped(rag::GET)                            => H::AutoRagProvider("get"),
    Post P::Exact("/console/api/user/autorag/provider/list")               => body_scoped(rag::LIST)                           => H::AutoRagProvider("list"),
    Post P::Exact("/console/api/user/autorag/provider/delete")             => body_scoped(rag::DELETE)                         => H::AutoRagProvider("delete"),
    Post P::Exact("/console/api/user/autorag/bucket/get")                  => body_scoped(s3_actions::GET_BUCKET_AUTO_INDEX)     => H::AutoRagBucket("get"),
    Post P::Exact("/console/api/user/autorag/bucket/put")                  => body_scoped(s3_actions::PUT_BUCKET_AUTO_INDEX)     => H::AutoRagBucket("put"),
    Post P::Exact("/console/api/user/autorag/bucket/reconcile")            => body_scoped(s3_actions::PUT_BUCKET_AUTO_INDEX)     => H::AutoRagBucket("reconcile"),
    Post P::Exact("/console/api/user/autorag")                             => body_scoped("storage:AutoRagManage")             => H::AutoRagUpsert,
    Post P::Exact("/console/api/user/autorag/create")                      => body_scoped("storage:AutoRagManage")             => H::AutoRagUpsert,
    Post P::Exact("/console/api/user/autorag/upsert")                      => body_scoped("storage:AutoRagManage")             => H::AutoRagUpsert,
    Post P::PrefixSuffix("/console/api/user/autorag/", "/dlq/replay")      => req_r("storage:AutoRagManage", B::AutoRagPathSegment) => H::AutoRagDlqReplay,
    Get  P::PrefixSuffix("/console/api/user/autorag/", "/dlq")             => req_r("storage:AutoRagList", B::AutoRagPathSegment)   => H::AutoRagDlqGet,
    Post P::PrefixSuffix("/console/api/user/autorag/", "/delete")          => req_r("storage:AutoRagManage", B::AutoRagPathSegment) => H::AutoRagDelete,
    Get  P::PrefixSuffix("/console/api/user/autorag/", "")                 => req_r("storage:AutoRagList", B::AutoRagPathSegment)   => H::AutoRagGet,
    // Delegated S3, WebDAV, resumable upload, and OCI registry prefixes.
    Get  P::Prefix("/console/api/user/files/")    => req("webdav:List")             => H::Delegated,
    Post P::Prefix("/console/api/user/files/")    => req("webdav:Write")            => H::Delegated,
    Get  P::Prefix("/console/api/user/objects/")  => req(s3_actions::LIST_BUCKET)   => H::Delegated,
    Post P::Prefix("/console/api/user/objects/")  => req(s3_actions::PUT_OBJECT)    => H::Delegated,
    Post P::Prefix("/console/api/user/uploads/")  => req(s3_actions::PUT_OBJECT)    => H::Delegated,
    Get  P::Prefix("/console/api/user/registry/") => req("registry:Catalog")        => H::Delegated,
    Post P::Prefix("/console/api/user/registry/") => req("registry:Push")           => H::Delegated,
    // User SSE stream.
    Get  P::Exact("/console/api/user/events/stream") => body_scoped(lambda_actions::GET_FUNCTION) => H::EventsStream,
    // RDB browser.
    Get  P::Exact("/console/api/user/rdb")         => C::Authenticated => H::RdbRoot,
    Get  P::Exact("/console/api/user/rdb/config")  => C::Authenticated => H::RdbConfig,
    Post P::Prefix("/console/api/user/rdb/")       => C::Authenticated => H::RdbOp,
    // KV browser (exact authenticated POST routes).
    Post P::Exact("/console/api/user/kv/containers")  => C::Authenticated => H::Kv("containers"),
    Post P::Exact("/console/api/user/kv/collections") => C::Authenticated => H::Kv("collections"),
    Post P::Exact("/console/api/user/kv/page")        => C::Authenticated => H::Kv("page"),
    Post P::Exact("/console/api/user/kv/item")        => C::Authenticated => H::Kv("item"),
    // Stack branches (`GetExact` keeps HEAD distinct from GET).
    Post     P::Exact("/console/api/user/stack-branches")          => body_scoped(branch::CREATE_BRANCH)       => H::StackBranch(S::Create),
    GetExact P::Exact("/console/api/user/stack-branches")          => body_scoped(branch::LIST_BRANCHES)       => H::StackBranch(S::List),
    GetExact P::Exact("/console/api/user/stack-branches/get")      => body_scoped(branch::GET_BRANCH)          => H::StackBranch(S::Get),
    Post     P::Exact("/console/api/user/stack-branches/delete")   => body_scoped(branch::DELETE_BRANCH)       => H::StackBranch(S::Delete),
    Post     P::Exact("/console/api/user/stack-branches/diff")     => body_scoped(branch::DIFF_BRANCH)         => H::StackBranch(S::Diff),
    Post     P::Exact("/console/api/user/stack-branches/preview")  => body_scoped(branch::MERGE_BRANCH)        => H::StackBranch(S::Preview),
    Post     P::Exact("/console/api/user/stack-branches/merge")    => body_scoped(branch::MERGE_BRANCH)        => H::StackBranch(S::Merge),
    Post     P::Exact("/console/api/user/stack-branches/promote")  => body_scoped(branch::MERGE_BRANCH)        => H::StackBranch(S::Promote),
    Post     P::Exact("/console/api/user/stack-branches/rollback") => body_scoped(branch::ROLLBACK_BRANCH)     => H::StackBranch(S::Rollback),
    Post     P::Exact("/console/api/user/stack-branches/points")   => body_scoped(branch::LIST_RESTORE_POINTS) => H::StackBranch(S::Points),
    Post     P::Exact("/console/api/user/stack-branches/fork")     => body_scoped(branch::CREATE_BRANCH)       => H::StackBranch(S::Fork),
}

pub(super) fn match_user_route<'a>(
    method: &Method,
    path: &'a str,
) -> Option<(&'static UserRoute, Option<&'a str>)> {
    USER_ROUTES.iter().find_map(|route| {
        (route.method.matches(method) && route.path.matches(path))
            .then(|| (route, extract_middle(route.path, path)))
    })
}

pub(super) fn is_user_space_path(path: &str) -> bool {
    USER_ROUTES
        .iter()
        .any(|route| route.handler != UserHandler::Delegated && route.path.matches(path))
}

pub(super) fn resolve_user_requirement(
    method: &Method,
    path: &str,
    query: &str,
) -> Option<ResolvedRequirement> {
    if let Some(req) = resolve_in_rules(SESSION_ROUTES, method, path, query) {
        return Some(req);
    }
    match_user_route(method, path)
        .map(|(route, _)| resolve_policy(route.policy, route.path, path, query))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn kv_routes_are_exact_authenticated_posts() {
        for path in [
            "/console/api/user/kv/containers",
            "/console/api/user/kv/collections",
            "/console/api/user/kv/page",
            "/console/api/user/kv/item",
        ] {
            assert_eq!(
                resolve_user_requirement(&Method::POST, path, ""),
                Some(ResolvedRequirement::Authenticated)
            );
            for method in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
                assert_eq!(resolve_user_requirement(&method, path, ""), None);
            }
            assert_eq!(
                resolve_user_requirement(&Method::POST, &format!("{path}/extra"), ""),
                None
            );
        }
    }

    #[test]
    fn user_routes_have_unique_keys_preserve_precedence_and_exclude_admin_surface() {
        let mut keys = HashSet::new();
        for route in USER_ROUTES {
            let key = format!("{:?}:{:?}", route.method, route.path);
            assert!(keys.insert(key.clone()), "duplicate user route {key}");
        }
        // User table never resolves admin routes.
        assert_eq!(
            resolve_user_requirement(&Method::GET, "/console/api/snapshot", ""),
            None
        );
        assert_eq!(
            resolve_user_requirement(&Method::GET, "/auth/v1/authz/roles", ""),
            None
        );
        // `/items/delete` precedes `/delete`.
        let (items_del, seg) = match_user_route(
            &Method::POST,
            "/console/api/user/tables/orders/items/delete",
        )
        .unwrap();
        assert_eq!(items_del.handler, UserHandler::TableItemsDelete);
        assert_eq!(seg, Some("orders"));
        let (table_del, seg) =
            match_user_route(&Method::POST, "/console/api/user/tables/orders/delete").unwrap();
        assert_eq!(table_del.handler, UserHandler::TableDelete);
        assert_eq!(seg, Some("orders"));
        // Exact object routes precede delegated `/objects/` prefix.
        let (copy, _) = match_user_route(&Method::POST, "/console/api/user/objects/copy").unwrap();
        assert_eq!(copy.handler, UserHandler::ObjectsCopy);
        let (delegated, _) =
            match_user_route(&Method::POST, "/console/api/user/objects/bucket/key").unwrap();
        assert_eq!(delegated.handler, UserHandler::Delegated);
        // Stack branches reject HEAD.
        assert_eq!(
            resolve_user_requirement(&Method::HEAD, "/console/api/user/stack-branches", ""),
            None
        );
        // Bucket Auto-Index routes precede `/autorag/{id}` and expose no DELETE/GET.
        for op in ["get", "put", "reconcile"] {
            let path = format!("/console/api/user/autorag/bucket/{op}");
            assert_eq!(
                match_user_route(&Method::POST, &path).unwrap().0.handler,
                UserHandler::AutoRagBucket(op)
            );
            assert_eq!(resolve_user_requirement(&Method::DELETE, &path, ""), None);
            assert_ne!(
                match_user_route(&Method::GET, &path).map(|(r, _)| r.handler),
                Some(UserHandler::AutoRagBucket(op))
            );
        }
    }
}
