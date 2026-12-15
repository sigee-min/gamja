#![forbid(unsafe_code)]
//! Static User Portal (`/console/api/user/*`) route requirement entries (`gamja-console-user`).

use super::requirements::{
    MethodMatch as M, PathMatch, PolicyCheck, ResourceBinding as B, RouteRule, exact_r, get,
    get_post, pfx, post, psfx, rule,
};
use contracts::iam_actions::{lambda as lambda_actions, s3 as s3_actions, sts as sts_actions};

use super::user::UserRouteMethod;
use contracts::iam_actions::branch;

// Generate both the exhaustive dispatch key and the handler-scoped IAM rules.
// UserRouteMethod keeps HEAD distinct from GET, just as the handler does.
macro_rules! stack_routes {
    ($($op:ident: $method:ident $path:literal => $action:ident),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(super) enum StackOperation { $($op),+ }

        impl StackOperation {
            pub(super) fn resolve(method: UserRouteMethod, path: &str) -> Option<Self> {
                match (method, path) {
                    $((UserRouteMethod::$method, $path) => Some(Self::$op),)+
                    _ => None,
                }
            }
        }

        pub(super) const STACK_ROUTES: &[RouteRule] = &[
            $(exact_r(M::User(UserRouteMethod::$method), $path, branch::$action, B::BodyScoped)),+
        ];
    };
}

stack_routes! {
    Create: Post "/console/api/user/stack-branches" => CREATE_BRANCH,
    List: Get "/console/api/user/stack-branches" => LIST_BRANCHES,
    Get: Get "/console/api/user/stack-branches/get" => GET_BRANCH,
    Delete: Post "/console/api/user/stack-branches/delete" => DELETE_BRANCH,
}

/// User Portal routes, compiled only into `gamja-console-user`.
pub(super) const USER_ROUTES: &[RouteRule] = &[
    // The signed gateway request binds the resource and evaluates the role/session intersection.
    exact_r(
        M::Post,
        "/console/api/user/functions/list",
        lambda_actions::LIST_FUNCTIONS,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/invocations/list",
        lambda_actions::LIST_INVOCATIONS,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/invocations/get",
        lambda_actions::GET_INVOCATION,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/triggers/list",
        lambda_actions::LIST_EVENT_SOURCE_MAPPINGS,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/triggers/create",
        lambda_actions::CREATE_EVENT_SOURCE_MAPPING,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/triggers/enable",
        lambda_actions::UPDATE_EVENT_SOURCE_MAPPING,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/triggers/disable",
        lambda_actions::UPDATE_EVENT_SOURCE_MAPPING,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/triggers/delete",
        lambda_actions::DELETE_EVENT_SOURCE_MAPPING,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/dead-letters/list",
        lambda_actions::LIST_DEAD_LETTERS,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/dead-letters/permission",
        lambda_actions::REDRIVE_DEAD_LETTERS,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/dead-letters/redrive",
        lambda_actions::REDRIVE_DEAD_LETTERS,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/functions/triggers/s3",
        s3_actions::GET_BUCKET_NOTIFICATION,
        B::BodyScoped,
    ),
    // User space routes.
    get("/console/api/user/endpoints", "system:Status"),
    get_post("/console/api/user/catalog", s3_actions::LIST_ALL_MY_BUCKETS),
    get("/console/api/user/usage", "storage:Status"),
    exact_r(
        M::Post,
        "/console/api/user/containers",
        s3_actions::CREATE_BUCKET,
        B::BodyScoped,
    ),
    exact_r(
        M::Get,
        "/console/api/user/objects/summary",
        s3_actions::GET_BUCKET_LOCATION,
        B::BucketQueryParam,
    ),
    exact_r(
        M::Post,
        "/console/api/user/objects/copy",
        s3_actions::PUT_OBJECT,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/objects/presign",
        s3_actions::GET_OBJECT,
        B::BodyScoped,
    ),
    get("/console/api/user/files/shares", "webdav:List"),
    exact_r(
        M::Post,
        "/console/api/user/files/rename",
        "webdav:Write",
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/registry/repositories",
        "registry:Push",
        B::BodyScoped,
    ),
    post(
        "/console/api/user/sts/credentials",
        sts_actions::ASSUME_ROLE,
    ),
    get("/console/api/user/tables", "tables-console:List"),
    exact_r(
        M::Post,
        "/console/api/user/tables",
        "tables-console:Create",
        B::BodyScoped,
    ),
    psfx(
        M::Post,
        "/console/api/user/tables/",
        "/items/query",
        "tables-console:Query",
        B::TablePathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/tables/",
        "/items/put",
        "tables-console:Write",
        B::TablePathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/tables/",
        "/items/update",
        "tables-console:Write",
        B::TablePathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/tables/",
        "/items/delete",
        "tables-console:Write",
        B::TablePathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/tables/",
        "/delete",
        "tables-console:Delete",
        B::TablePathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/tables/",
        "/hybrid-search",
        "gamjavector:HybridSearch",
        B::TablePathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/tables/",
        "/multivec-search",
        "gamjavector:MultiVectorSearch",
        B::TablePathSegment,
    ),
    get("/console/api/user/volumes", "volumes:List"),
    psfx(
        M::Get,
        "/console/api/user/volumes/",
        "/snapshots",
        "volumes:Get",
        B::VolumePathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/volumes/",
        "/snapshots",
        "volumes:Snapshot",
        B::VolumePathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/volumes/",
        "/restore",
        "volumes:Promote",
        B::VolumePathSegment,
    ),
    get_post("/console/api/user/webhooks", "cluster:HooksManage"),
    post("/console/api/user/webhooks/test", "cluster:HooksManage"),
    get("/console/api/user/webhooks/dlq", "cluster:HooksManage"),
    psfx(
        M::Post,
        "/console/api/user/webhooks/dlq/",
        "/replay",
        "cluster:HooksManage",
        B::HookPathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/webhooks/",
        "/delete",
        "cluster:HooksManage",
        B::HookPathSegment,
    ),
    exact_r(
        M::Get,
        "/console/api/user/branches",
        contracts::iam_actions::branch::LIST_BRANCHES,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/branches",
        contracts::iam_actions::branch::CREATE_BRANCH,
        B::BodyScoped,
    ),
    exact_r(
        M::GetOrPost,
        "/console/api/user/branches/diff",
        contracts::iam_actions::branch::DIFF_BRANCH,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/branches/merge",
        contracts::iam_actions::branch::MERGE_BRANCH,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/branches/delete",
        contracts::iam_actions::branch::DELETE_BRANCH,
        B::BodyScoped,
    ),
    exact_r(
        M::GetOrPost,
        "/console/api/user/branches/resolve-as-of",
        contracts::iam_actions::branch::GET_BRANCH,
        B::BodyScoped,
    ),
    exact_r(
        M::Get,
        "/console/api/user/projections",
        "storage:ProjectionList",
        B::FixedArn("arn:gamja:storage:::projection/*"),
    ),
    exact_r(
        M::Post,
        "/console/api/user/projections",
        "storage:ProjectionManage",
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/projections/create",
        "storage:ProjectionManage",
        B::BodyScoped,
    ),
    psfx(
        M::Post,
        "/console/api/user/projections/",
        "/delete",
        "storage:ProjectionManage",
        B::ProjectionPathSegment,
    ),
    exact_r(
        M::Get,
        "/console/api/user/autorag",
        "storage:AutoRagList",
        B::FixedArn("arn:gamja:storage:::autorag/*"),
    ),
    exact_r(
        M::Post,
        "/console/api/user/autorag/provider/create",
        contracts::iam_actions::rag::CREATE,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/autorag/provider/get",
        contracts::iam_actions::rag::GET,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/autorag/provider/list",
        contracts::iam_actions::rag::LIST,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/autorag/provider/delete",
        contracts::iam_actions::rag::DELETE,
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/autorag",
        "storage:AutoRagManage",
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/autorag/create",
        "storage:AutoRagManage",
        B::BodyScoped,
    ),
    exact_r(
        M::Post,
        "/console/api/user/autorag/upsert",
        "storage:AutoRagManage",
        B::BodyScoped,
    ),
    psfx(
        M::Post,
        "/console/api/user/autorag/",
        "/dlq/replay",
        "storage:AutoRagManage",
        B::AutoRagPathSegment,
    ),
    psfx(
        M::Get,
        "/console/api/user/autorag/",
        "/dlq",
        "storage:AutoRagList",
        B::AutoRagPathSegment,
    ),
    psfx(
        M::Post,
        "/console/api/user/autorag/",
        "/delete",
        "storage:AutoRagManage",
        B::AutoRagPathSegment,
    ),
    psfx(
        M::Get,
        "/console/api/user/autorag/",
        "",
        "storage:AutoRagList",
        B::AutoRagPathSegment,
    ),
    pfx(M::Get, "/console/api/user/files/", "webdav:List"),
    pfx(M::Post, "/console/api/user/files/", "webdav:Write"),
    pfx(
        M::Get,
        "/console/api/user/objects/",
        s3_actions::LIST_BUCKET,
    ),
    pfx(
        M::Post,
        "/console/api/user/objects/",
        s3_actions::PUT_OBJECT,
    ),
    pfx(
        M::Post,
        "/console/api/user/uploads/",
        s3_actions::PUT_OBJECT,
    ),
    pfx(M::Get, "/console/api/user/registry/", "registry:Catalog"),
    pfx(M::Post, "/console/api/user/registry/", "registry:Push"),
    exact_r(
        M::Get,
        "/console/api/user/events/stream",
        lambda_actions::GET_FUNCTION,
        B::BodyScoped,
    ),
    rule(
        M::Get,
        PathMatch::Exact("/console/api/user/rdb"),
        PolicyCheck::Authenticated,
    ),
    rule(
        M::Get,
        PathMatch::Exact("/console/api/user/rdb/config"),
        PolicyCheck::Authenticated,
    ),
    rule(
        M::Post,
        PathMatch::Prefix("/console/api/user/rdb/"),
        PolicyCheck::Authenticated,
    ),
];
