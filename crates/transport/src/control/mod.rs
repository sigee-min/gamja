//! Off-path admission for placement and writer changes, plus Slice 5B `ControllerClient`
//! for `gamja-controller:7443` multi-seed quorum HA, enrollment, discovery, tokens, and audit.

/// Compile-time projected controller route metadata.
///
/// Resolving [`contracts::controller::ControllerRoute::path`] and
/// [`contracts::controller::ControllerRoute::replay`] inside a `const` block at each client call
/// site ensures dead-code elimination drops unused route strings (such as admin-only SCIM routes
/// in `gamja-console-user`) instead of linking the full `ControllerRoute::path` match table.
#[derive(Clone, Copy)]
pub(crate) struct RouteTarget {
    pub(crate) path: &'static str,
    pub(crate) replay: contracts::controller::ControllerReplay,
}

macro_rules! ctrl_route {
    ($route:ident) => {
        const {
            let route = contracts::controller::ControllerRoute::$route;
            crate::control::RouteTarget {
                path: route.path(),
                replay: route.replay(),
            }
        }
    };
}

macro_rules! ctrl_json_methods {
    (@items) => {};
    (@items $(#[$meta:meta])* empty $method:ident => $route:ident -> $resp:ty; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self) -> model::Result<$resp> {
            self.call_json_empty(ctrl_route!($route))
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    (@items $(#[$meta:meta])* validated $method:ident($req:ty) => $route:ident -> $resp:ty $(, timeout = $timeout:expr)?; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self, request: &$req) -> model::Result<$resp> {
            request.validate()?;
            let timeout: Option<std::time::Duration> = None $(.or(Some($timeout)))?;
            self.call_json(ctrl_route!($route), request, timeout)
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    (@items $(#[$meta:meta])* raw $method:ident($req:ty) => $route:ident -> $resp:ty; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self, request: &$req) -> model::Result<$resp> {
            self.call_json(ctrl_route!($route), request, None)
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    (@items $(#[$meta:meta])* with_request_id $method:ident($req:ty) => $route:ident -> $resp:ty $(, timeout = $timeout:expr)?; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self, request: &$req, request_id: &str) -> model::Result<$resp> {
            request.validate()?;
            let timeout: Option<std::time::Duration> = None $(.or(Some($timeout)))?;
            self.call_json_with_request_id(ctrl_route!($route), request, request_id, timeout)
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    (@items $(#[$meta:meta])* validated_str $method:ident($field:ident => $req:ident) => $route:ident -> (); $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self, $field: &str) -> model::Result<()> {
            let req = $req { $field: $field.to_owned() };
            req.validate()?;
            let _: serde_json::Value = self.call_json(ctrl_route!($route), &req, None)?;
            Ok(())
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    (@items $(#[$meta:meta])* validated_str $method:ident($field:ident => $req:ident) => $route:ident -> $resp:ty; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self, $field: &str) -> model::Result<$resp> {
            let req = $req { $field: $field.to_owned() };
            req.validate()?;
            self.call_json(ctrl_route!($route), &req, None)
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    (@items $(#[$meta:meta])* binary $method:ident($req:ty) => $route:ident ($enc:path, $dec:path) -> $resp:ty; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self, request: &$req) -> model::Result<$resp> {
            request.validate()?;
            let payload = $enc(request)?;
            self.call_binary(ctrl_route!($route), payload, None, $dec)
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    ($($item:tt)*) => {
        impl crate::control::ControllerClient {
            ctrl_json_methods!(@items $($item)*);
        }
    };
}

mod client;
mod ops;
#[cfg(feature = "table")]
mod platform_tables;
pub mod shield;
#[cfg(feature = "table")]
mod tables;
mod types;

pub use client::{ConsensusPeerClient, ControllerClient};
pub use ops::{
    HookDlqReplayRequest, HookIdRequest, HookTestRequest, OutboxListRequest,
    RebalanceThrottleRecord, RuntimeLimitsReply, ScrubIopsLimitRecord, TelemetryQueryRequest,
    UpgradeTargetRequest,
};
#[cfg(feature = "table")]
pub use platform_tables::{
    ADOPT_PLATFORM_TABLES_PATH, AdoptPlatformTablesReply, AdoptPlatformTablesRequest,
    ENSURE_PLATFORM_TABLE_PATH, EnsurePlatformTableRequest,
};
pub use shield::{
    DeleteWormRequest, QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest,
    UnquarantineReply, UnquarantineRequest,
};
#[cfg(feature = "table")]
pub use tables::{
    CREATE_BOUND_RAG_PATH, CREATE_GENERATION_TABLE_PATH, CreateBoundRagGeneration,
    CreateGenerationTableRequest, CreateTableReply, CreateTableRequest, DROP_BOUND_RAG_PATH,
    DROP_GENERATION_TABLE_PATH, DeleteTableReply, DeleteTableRequest, DescribeTableReply,
    DescribeTableRequest, DropBoundRagGeneration, DropGenerationTableReply,
    DropGenerationTableRequest, ListTablesReply, ListTablesRequest, ListTablesScope,
    PlatformDirectoryReply, RagTableReply, SWAP_TABLE_GENERATION_PATH, SplitPartitionReply,
    SplitPartitionRequest, SwapTableGenerationReply, SwapTableGenerationRequest,
    TABLE_PUBLICATION_PATH, TableDirectoryRequest, TableSelectorRequest, UpdateTableSchemaRequest,
};
pub use types::{
    ErasureStatusReply, GroupPromotionResult, LivenessDeltaReply, PlacementPolicyGetRequest,
    PromotionAuditReply, PromotionAuditRequest, TreePositionReply, TreePositionRequest, read_file,
};
