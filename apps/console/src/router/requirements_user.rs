#![forbid(unsafe_code)]
//! Compiled User Portal (`/console/api/user/*`) route contract table (`gamja-console-user`).
//!
//! Each route declares its HTTP method, path matcher, IAM policy requirement, and handler
//! binding once. This module is compiled only when `feature = "user"` is enabled so user
//! route literals never enter `gamja-console-admin`.

use super::{
    codec::{parse_json, parse_query, query_param},
    requirements::{
        MethodMatch as M, PathMatch as P, PolicyCheck as C, ResolvedRequirement,
        ResourceBinding as B, extract_middle, resolve_in_rules, resolve_policy,
    },
    requirements_routes::SESSION_ROUTES,
    user::{
        catalogs::{AutoRagAction as A, ProjectionAction as Pr},
        functions::FunctionOp as F,
        tables::TableAction as T,
        volumes_webhooks::{VolumeAction as V, WebhookAction as W},
    },
};
use contracts::{
    branch_stack::{BranchRequest as Br, ListStackReq, PageReq},
    iam_actions::{branch, lambda as lambda_actions, rag, s3 as s3_actions, sts as sts_actions},
};
use function::{
    aws::{
        esm_router::EVENT_SOURCE_MAPPINGS_PREFIX,
        esm_types::{CreateEventSourceMappingRequest, EventSourceMappingConfiguration},
    },
    dlq::{
        ListDeadLettersRequest, ListDeadLettersResponse, RedriveDeadLettersRequest,
        RedriveDeadLettersResponse,
    },
    history::{
        GetInvocationRequest, InvocationSummary, ListInvocationsRequest, ListInvocationsResponse,
    },
};
use http::Method;
use model::Error;

pub(super) type StackDecoder = fn(&str, &[u8]) -> model::Result<Br>;

fn stack_list(query: &str, _: &[u8]) -> model::Result<Br> {
    let params = parse_query(query)?;
    let limit = query_param(&params, "limit")
        .map(str::parse::<u32>)
        .transpose()
        .map_err(|_| Error::InvalidArgument("stack page limit must be an integer".into()))?;
    Ok(Br::ListBranches(ListStackReq {
        prefix: query_param(&params, "prefix").map(str::to_owned),
        page: PageReq {
            limit,
            cursor: query_param(&params, "cursor").map(str::to_owned),
        },
    }))
}

fn stack_get(query: &str, _: &[u8]) -> model::Result<Br> {
    let params = parse_query(query)?;
    query_param(&params, "name")
        .map(|n| Br::GetBranch(n.to_owned()))
        .ok_or_else(|| Error::InvalidArgument("stack branch name is required".into()))
}

macro_rules! stack_tagged {
    ($pat:pat) => {
        StackBranch(|_, body| {
            let req = parse_json(body)?;
            if matches!(req, $pat) {
                Ok(req)
            } else {
                Err(Error::InvalidArgument("wrong stack operation".into()))
            }
        })
    };
}

#[derive(Clone, Copy)]
pub(super) enum UserAction {
    Delegated,
    NotFound,
    EventsStream,
    Endpoints,
    ObjectsSummary,
    ObjectsCopy,
    ObjectsPresign,
    FilesRename,
    RegistryCreateRepo,
    StsCredentials,
    RdbConfig,
    RdbOp,
    Function(F),
    Kv(&'static str),
    StackBranch(StackDecoder),
    Table(T),
    Volume(V),
    Webhook(W),
    Projection(Pr),
    AutoRag(A),
}

#[derive(Clone, Copy)]
pub(super) struct UserRoute {
    pub(super) method: M,
    pub(super) path: P,
    pub(super) policy: C,
    pub(super) action: UserAction,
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
        $method:ident $path:expr => $policy:expr => $action:expr
    ),+ $(,)?) => {
        pub(super) const USER_ROUTES: &[UserRoute] = &[
            $(
                UserRoute {
                    method: M::$method,
                    path: $path,
                    policy: $policy,
                    action: $action,
                }
            ),+
        ];
    };
}

use UserAction::*;

user_routes! {
    // Functions: the signed gateway request binds the resource and evaluates role/session intersection.
    Post P::Exact("/console/api/user/functions/list")                    => body_scoped(lambda_actions::LIST_FUNCTIONS)                 => Function(F::List),
    Post P::Exact("/console/api/user/functions/invocations/list")        => body_scoped(lambda_actions::LIST_INVOCATIONS)               => Function(F::rpc::<ListInvocationsRequest, ListInvocationsResponse>("/", Some("ListInvocations"))),
    Post P::Exact("/console/api/user/functions/invocations/get")         => body_scoped(lambda_actions::GET_INVOCATION)                 => Function(F::rpc::<GetInvocationRequest, InvocationSummary>("/", Some("GetInvocation"))),
    Post P::Exact("/console/api/user/functions/triggers/list")           => body_scoped(lambda_actions::LIST_EVENT_SOURCE_MAPPINGS)     => Function(F::TriggersList),
    Post P::Exact("/console/api/user/functions/triggers/create")         => body_scoped(lambda_actions::CREATE_EVENT_SOURCE_MAPPING)    => Function(F::rpc::<CreateEventSourceMappingRequest, EventSourceMappingConfiguration>(EVENT_SOURCE_MAPPINGS_PREFIX, None)),
    Post P::Exact("/console/api/user/functions/triggers/enable")         => body_scoped(lambda_actions::UPDATE_EVENT_SOURCE_MAPPING)    => Function(F::TriggerUpdate(Some(true))),
    Post P::Exact("/console/api/user/functions/triggers/disable")        => body_scoped(lambda_actions::UPDATE_EVENT_SOURCE_MAPPING)    => Function(F::TriggerUpdate(Some(false))),
    Post P::Exact("/console/api/user/functions/triggers/delete")         => body_scoped(lambda_actions::DELETE_EVENT_SOURCE_MAPPING)    => Function(F::TriggerUpdate(None)),
    Post P::Exact("/console/api/user/functions/dead-letters/list")       => body_scoped(lambda_actions::LIST_DEAD_LETTERS)              => Function(F::rpc::<ListDeadLettersRequest, ListDeadLettersResponse>("/", Some("ListDeadLetters"))),
    Post P::Exact("/console/api/user/functions/dead-letters/permission") => body_scoped(lambda_actions::REDRIVE_DEAD_LETTERS)           => Function(F::DeadLetterPermission),
    Post P::Exact("/console/api/user/functions/dead-letters/redrive")    => body_scoped(lambda_actions::REDRIVE_DEAD_LETTERS)           => Function(F::rpc::<RedriveDeadLettersRequest, RedriveDeadLettersResponse>("/", Some("RedriveDeadLetters"))),
    Post P::Exact("/console/api/user/functions/triggers/s3")             => body_scoped(s3_actions::GET_BUCKET_NOTIFICATION)            => Function(F::TriggersS3),
    // User space exact & delegated collection routes.
    Get       P::Exact("/console/api/user/endpoints")              => req("system:Status")                                  => Endpoints,
    GetOrPost P::Exact("/console/api/user/catalog")                => req(s3_actions::LIST_ALL_MY_BUCKETS)                  => Delegated,
    Get       P::Exact("/console/api/user/usage")                  => req("storage:Status")                                 => Delegated,
    Post      P::Exact("/console/api/user/containers")             => body_scoped(s3_actions::CREATE_BUCKET)                => Delegated,
    Get       P::Exact("/console/api/user/objects/summary")        => req_r(s3_actions::GET_BUCKET_LOCATION, B::BucketQueryParam) => ObjectsSummary,
    Post      P::Exact("/console/api/user/objects/copy")           => body_scoped(s3_actions::PUT_OBJECT)                   => ObjectsCopy,
    Post      P::Exact("/console/api/user/objects/presign")        => body_scoped(s3_actions::GET_OBJECT)                   => ObjectsPresign,
    Get       P::Exact("/console/api/user/files/shares")           => req("webdav:List")                                    => Delegated,
    Post      P::Exact("/console/api/user/files/rename")           => body_scoped("webdav:Write")                           => FilesRename,
    Post      P::Exact("/console/api/user/registry/repositories")  => body_scoped("registry:Push")                          => RegistryCreateRepo,
    Post      P::Exact("/console/api/user/sts/credentials")        => req(sts_actions::ASSUME_ROLE)                         => StsCredentials,
    // Tables (`/items/delete` MUST precede `/delete`).
    Get  P::Exact("/console/api/user/tables")                                  => req("tables-console:List")                               => Table(T::List),
    Post P::Exact("/console/api/user/tables")                                  => body_scoped("tables-console:Create")                     => Table(T::Create),
    Post P::PrefixSuffix("/console/api/user/tables/", "/items/query")          => req_r("tables-console:Query", B::TablePathSegment)       => Table(T::ItemsQuery),
    Post P::PrefixSuffix("/console/api/user/tables/", "/items/put")            => req_r("tables-console:Write", B::TablePathSegment)       => Table(T::ItemsPut),
    Post P::PrefixSuffix("/console/api/user/tables/", "/items/update")         => req_r("tables-console:Write", B::TablePathSegment)       => Table(T::ItemsUpdate),
    Post P::PrefixSuffix("/console/api/user/tables/", "/items/delete")         => req_r("tables-console:Write", B::TablePathSegment)       => Table(T::ItemsDelete),
    Post P::PrefixSuffix("/console/api/user/tables/", "/delete")               => req_r("tables-console:Delete", B::TablePathSegment)      => Table(T::Delete),
    Post P::PrefixSuffix("/console/api/user/tables/", "/hybrid-search")        => req_r("gamjavector:HybridSearch", B::TablePathSegment)   => Table(T::HybridSearch),
    Post P::PrefixSuffix("/console/api/user/tables/", "/multivec-search")      => req_r("gamjavector:MultiVectorSearch", B::TablePathSegment) => Table(T::MultiVecSearch),
    // Volumes.
    Get  P::Exact("/console/api/user/volumes")                        => req("volumes:List")                              => Volume(V::List),
    Get  P::PrefixSuffix("/console/api/user/volumes/", "/snapshots")  => req_r("volumes:Get", B::VolumePathSegment)       => Volume(V::SnapshotsList),
    Post P::PrefixSuffix("/console/api/user/volumes/", "/snapshots")  => req_r("volumes:Snapshot", B::VolumePathSegment)  => Volume(V::SnapshotCreate),
    Post P::PrefixSuffix("/console/api/user/volumes/", "/restore")    => req_r("volumes:Promote", B::VolumePathSegment)   => Volume(V::SnapshotRestore),
    // Webhooks.
    Get  P::Exact("/console/api/user/webhooks")                            => req("cluster:HooksManage")                       => Webhook(W::List),
    Post P::Exact("/console/api/user/webhooks")                            => req("cluster:HooksManage")                       => Webhook(W::Upsert),
    Post P::Exact("/console/api/user/webhooks/test")                       => req("cluster:HooksManage")                       => Webhook(W::Test),
    Get  P::Exact("/console/api/user/webhooks/dlq")                        => req("cluster:HooksManage")                       => Webhook(W::DlqList),
    Post P::PrefixSuffix("/console/api/user/webhooks/dlq/", "/replay")     => req_r("cluster:HooksManage", B::HookPathSegment) => Webhook(W::DlqReplay),
    Post P::PrefixSuffix("/console/api/user/webhooks/", "/delete")         => req_r("cluster:HooksManage", B::HookPathSegment) => Webhook(W::Delete),
    // Projections.
    Get  P::Exact("/console/api/user/projections")                         => req_r("storage:ProjectionList", B::FixedArn("arn:gamja:storage:::projection/*")) => Projection(Pr::List),
    Post P::Exact("/console/api/user/projections")                         => body_scoped("storage:ProjectionManage")          => Projection(Pr::Create),
    Post P::Exact("/console/api/user/projections/create")                  => body_scoped("storage:ProjectionManage")          => Projection(Pr::Create),
    Post P::PrefixSuffix("/console/api/user/projections/", "/delete")      => req_r("storage:ProjectionManage", B::ProjectionPathSegment) => Projection(Pr::Delete),
    // Auto-RAG (provider exact routes and `/dlq` suffixes MUST precede bare `/autorag/{id}`).
    Get  P::Exact("/console/api/user/autorag")                             => req_r("storage:AutoRagList", B::FixedArn("arn:gamja:storage:::autorag/*")) => AutoRag(A::List),
    Post P::Exact("/console/api/user/autorag/provider/create")             => body_scoped(rag::CREATE)                         => AutoRag(A::Provider("create")),
    Post P::Exact("/console/api/user/autorag/provider/get")                => body_scoped(rag::GET)                            => AutoRag(A::Provider("get")),
    Post P::Exact("/console/api/user/autorag/provider/list")               => body_scoped(rag::LIST)                           => AutoRag(A::Provider("list")),
    Post P::Exact("/console/api/user/autorag/provider/delete")             => body_scoped(rag::DELETE)                         => AutoRag(A::Provider("delete")),
    Post P::Exact("/console/api/user/autorag/bucket/get")                  => body_scoped(s3_actions::GET_BUCKET_AUTO_INDEX)     => AutoRag(A::BucketGet),
    Post P::Exact("/console/api/user/autorag/bucket/put")                  => body_scoped(s3_actions::PUT_BUCKET_AUTO_INDEX)     => AutoRag(A::BucketPut),
    Post P::Exact("/console/api/user/autorag/bucket/reconcile")            => body_scoped(s3_actions::PUT_BUCKET_AUTO_INDEX)     => AutoRag(A::BucketReconcile),
    Post P::Exact("/console/api/user/autorag")                             => body_scoped("storage:AutoRagManage")             => AutoRag(A::Upsert),
    Post P::Exact("/console/api/user/autorag/create")                      => body_scoped("storage:AutoRagManage")             => AutoRag(A::Upsert),
    Post P::Exact("/console/api/user/autorag/upsert")                      => body_scoped("storage:AutoRagManage")             => AutoRag(A::Upsert),
    Post P::PrefixSuffix("/console/api/user/autorag/", "/dlq/replay")      => req_r("storage:AutoRagManage", B::AutoRagPathSegment) => AutoRag(A::DlqReplay),
    Get  P::PrefixSuffix("/console/api/user/autorag/", "/dlq")             => req_r("storage:AutoRagList", B::AutoRagPathSegment)   => AutoRag(A::DlqGet),
    Post P::PrefixSuffix("/console/api/user/autorag/", "/delete")          => req_r("storage:AutoRagManage", B::AutoRagPathSegment) => AutoRag(A::Delete),
    Get  P::PrefixSuffix("/console/api/user/autorag/", "")                 => req_r("storage:AutoRagList", B::AutoRagPathSegment)   => AutoRag(A::Get),
    // Delegated S3, WebDAV, resumable upload, and OCI registry prefixes.
    Get  P::Prefix("/console/api/user/files/")    => req("webdav:List")             => Delegated,
    Post P::Prefix("/console/api/user/files/")    => req("webdav:Write")            => Delegated,
    Get  P::Prefix("/console/api/user/objects/")  => req(s3_actions::LIST_BUCKET)   => Delegated,
    Post P::Prefix("/console/api/user/objects/")  => req(s3_actions::PUT_OBJECT)    => Delegated,
    Post P::Prefix("/console/api/user/uploads/")  => req(s3_actions::PUT_OBJECT)    => Delegated,
    Get  P::Prefix("/console/api/user/registry/") => req("registry:Catalog")        => Delegated,
    Post P::Prefix("/console/api/user/registry/") => req("registry:Push")           => Delegated,
    // User SSE stream.
    Get  P::Exact("/console/api/user/events/stream") => body_scoped(lambda_actions::GET_FUNCTION) => EventsStream,
    // RDB browser.
    Get  P::Exact("/console/api/user/rdb")         => C::Authenticated => NotFound,
    Get  P::Exact("/console/api/user/rdb/config")  => C::Authenticated => RdbConfig,
    Post P::Prefix("/console/api/user/rdb/")       => C::Authenticated => RdbOp,
    // KV browser (exact authenticated POST routes).
    Post P::Exact("/console/api/user/kv/containers")  => C::Authenticated => Kv("containers"),
    Post P::Exact("/console/api/user/kv/collections") => C::Authenticated => Kv("collections"),
    Post P::Exact("/console/api/user/kv/page")        => C::Authenticated => Kv("page"),
    Post P::Exact("/console/api/user/kv/item")        => C::Authenticated => Kv("item"),
    // Stack branches (`GetExact` keeps HEAD distinct from GET).
    Post     P::Exact("/console/api/user/stack-branches")          => body_scoped(branch::CREATE_BRANCH)       => StackBranch(|_, b| parse_json(b).map(Br::CreateBranch)),
    GetExact P::Exact("/console/api/user/stack-branches")          => body_scoped(branch::LIST_BRANCHES)       => StackBranch(stack_list),
    GetExact P::Exact("/console/api/user/stack-branches/get")      => body_scoped(branch::GET_BRANCH)          => StackBranch(stack_get),
    Post     P::Exact("/console/api/user/stack-branches/delete")   => body_scoped(branch::DELETE_BRANCH)       => StackBranch(|_, b| parse_json(b).map(Br::DeleteBranch)),
    Post     P::Exact("/console/api/user/stack-branches/diff")     => body_scoped(branch::DIFF_BRANCH)         => stack_tagged!(Br::DiffBranch(..)),
    Post     P::Exact("/console/api/user/stack-branches/preview")  => body_scoped(branch::MERGE_BRANCH)        => stack_tagged!(Br::PreviewBranch(..)),
    Post     P::Exact("/console/api/user/stack-branches/merge")    => body_scoped(branch::MERGE_BRANCH)        => stack_tagged!(Br::MergeBranch(..)),
    Post     P::Exact("/console/api/user/stack-branches/promote")  => body_scoped(branch::MERGE_BRANCH)        => stack_tagged!(Br::PromoteBranch(_)),
    Post     P::Exact("/console/api/user/stack-branches/rollback") => body_scoped(branch::ROLLBACK_BRANCH)     => stack_tagged!(Br::RollbackBranch { .. }),
    Post     P::Exact("/console/api/user/stack-branches/points")   => body_scoped(branch::LIST_RESTORE_POINTS) => stack_tagged!(Br::ListRestorePoints { .. }),
    Post     P::Exact("/console/api/user/stack-branches/fork")     => body_scoped(branch::CREATE_BRANCH)       => stack_tagged!(Br::CreateBranchFromPoint { .. }),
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
        .any(|route| !matches!(route.action, Delegated) && route.path.matches(path))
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
        assert!(matches!(items_del.action, Table(T::ItemsDelete)));
        assert_eq!(seg, Some("orders"));
        let (table_del, seg) =
            match_user_route(&Method::POST, "/console/api/user/tables/orders/delete").unwrap();
        assert!(matches!(table_del.action, Table(T::Delete)));
        assert_eq!(seg, Some("orders"));
        // Exact object routes precede delegated `/objects/` prefix.
        let (copy, _) = match_user_route(&Method::POST, "/console/api/user/objects/copy").unwrap();
        assert!(matches!(copy.action, ObjectsCopy));
        let (delegated, _) =
            match_user_route(&Method::POST, "/console/api/user/objects/bucket/key").unwrap();
        assert!(matches!(delegated.action, Delegated));
        // Bucket Auto-Index routes precede `/autorag/{id}` and expose no DELETE/GET.
        for (op, expected) in [
            ("get", A::BucketGet),
            ("put", A::BucketPut),
            ("reconcile", A::BucketReconcile),
        ] {
            let path = format!("/console/api/user/autorag/bucket/{op}");
            assert!(matches!(
                match_user_route(&Method::POST, &path).unwrap().0.action,
                AutoRag(a) if a == expected
            ));
            assert_eq!(resolve_user_requirement(&Method::DELETE, &path, ""), None);
            assert!(!matches!(
                match_user_route(&Method::GET, &path).map(|(r, _)| r.action),
                Some(AutoRag(a)) if a == expected
            ));
        }
        let base = "/console/api/user/functions";
        let fns = "list invocations/list invocations/get triggers/list triggers/create \
            triggers/enable triggers/disable triggers/delete dead-letters/list \
            dead-letters/permission dead-letters/redrive triggers/s3";
        let mut got = Vec::new();
        for s in fns.split(' ') {
            let path = format!("{base}/{s}");
            for m in [Method::GET, Method::HEAD, Method::PUT, Method::DELETE] {
                assert_eq!(resolve_user_requirement(&m, &path, ""), None);
            }
            let r = match_user_route(&Method::POST, &path).unwrap().0;
            let C::Require { resource, .. } = r.policy else {
                panic!()
            };
            assert_eq!(resource, B::BodyScoped);
            got.push(r.action);
        }
        let ok = |i: usize, op| matches!(got[i], Function(g) if g == op);
        let post = |i: usize| matches!(got[i], Function(F::Post(_)));
        assert!(ok(0, F::List) && ok(3, F::TriggersList) && ok(5, F::TriggerUpdate(Some(true))));
        assert!(ok(6, F::TriggerUpdate(Some(false))) && ok(7, F::TriggerUpdate(None)));
        assert!(ok(9, F::DeadLetterPermission) && ok(11, F::TriggersS3));
        assert!(post(1) && post(2) && post(4) && post(8) && post(10));
        let n = |p: fn(&UserAction) -> bool| USER_ROUTES.iter().filter(|r| p(&r.action)).count();
        let (fn_n, sb_n) = (
            n(|a| matches!(a, Function(_))),
            n(|a| matches!(a, StackBranch(_))),
        );
        assert_eq!((fn_n, sb_n), (12, 11));
        assert!(resolve_user_requirement(&Method::POST, &format!("{base}/unknown"), "").is_none());
        let rows = r#"POST||CreateBranch||{"name":"s","members":@M,"as_of":{"kind":"latest"}}
GET||ListBranches|prefix=p&limit=5&cursor=c|
GET|/get|GetBranch|name=s|
POST|/delete|DeleteBranch||{"name":"s"}
POST|/diff|DiffBranch||{"DiffBranch":[@S,{"member":0,"cursor":null,"limit":1}]}
POST|/preview|MergeBranch||{"PreviewBranch":[@S,"Promote"]}
POST|/merge|MergeBranch||{"MergeBranch":[@S,{"strategy":"fail_on_conflict","merge_id":"m"}]}
POST|/promote|MergeBranch||{"PromoteBranch":@S}
POST|/rollback|RollbackBranch||{"RollbackBranch":{"members":@M,"request":{"AsOfMs":1}}}
POST|/points|ListRestorePoints||{"ListRestorePoints":{"members":@M,"request":{"page":{"limit":1,"cursor":null}}}}
POST|/fork|CreateBranch||{"CreateBranchFromPoint":{"members":@M,"request":{"destination":"d","point":"p","stack_id":"i"}}}
{"CreateBranch":{"name":"s","members":@M,"as_of":{"kind":"latest"}}}
{"GetBranch":"s"}
{"ListBranches":{"prefix":null,"page":{"limit":null,"cursor":null}}}
{"DeleteBranch":{"name":"s"}}
{"CreateRestorePoint":{"members":@M,"request":{"name":"p","ttl_secs":null}}}
{"DeleteRestorePoint":{"members":@M,"request":{"name":"p","stack_id":"i"}}}"#
            .replace("@S", r#"{"name":"s","members":@M}"#)
            .replace("@M", r#"[{"service":"s3","resource":"b"}]"#);
        let rs: Vec<Vec<_>> = rows.lines().map(|l| l.split('|').collect()).collect();
        for (i, r) in rs[..11].iter().enumerate() {
            let p = format!("/console/api/user/stack-branches{}", r[1]);
            let rt = match_user_route(&r[0].parse().unwrap(), &p).unwrap().0;
            let C::Require { action, resource } = rt.policy else {
                panic!()
            };
            let StackBranch(f) = rt.action else { panic!() };
            let h = resolve_user_requirement(&Method::HEAD, &p, "");
            assert!(
                action == format!("branch:{}", r[2]) && resource == B::BodyScoped && h.is_none()
            );
            let bad = |q, b: &str| f(q, b.as_bytes());
            let got = f(r[3], r[4].as_bytes()).unwrap();
            assert!(match (i, got) {
                (0, Br::CreateBranch(_)) => bad("", rs[11][0]).is_err(),
                (3, Br::DeleteBranch(_)) => bad("", rs[14][0]).is_err(),
                (1, Br::ListBranches(x)) => x.prefix.as_deref() == Some("p") && x.page.limit == Some(5) && x.page.cursor.as_deref() == Some("c") && bad("limit=x", "").is_err(),
                (2, Br::GetBranch(n)) => n == "s" && bad("", "").is_err() && bad("name=", "").is_err(),
                (4.., _) => rs[4..].iter().filter_map(|o| o.last().filter(|v| *v != &r[4])).all(|b| matches!(bad("", b), Err(Error::InvalidArgument(m)) if m == "wrong stack operation")),
                _ => false,
            });
        }
    }
}
