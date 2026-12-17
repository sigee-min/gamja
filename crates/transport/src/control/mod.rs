//! Off-path admission for placement and writer changes, plus Slice 5B `ControllerClient`
//! for `gamja-controller:7443` multi-seed quorum HA, enrollment, discovery, tokens, and audit.

macro_rules! ctrl_json_methods {
    (@items) => {};
    (@items $(#[$meta:meta])* empty $method:ident => $route:ident -> $resp:ty; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self) -> model::Result<$resp> {
            self.call_json_empty(contracts::controller::ControllerRoute::$route)
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    (@items $(#[$meta:meta])* validated $method:ident($req:ty) => $route:ident -> $resp:ty $(, timeout = $timeout:expr)?; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self, request: &$req) -> model::Result<$resp> {
            request.validate()?;
            let timeout: Option<std::time::Duration> = None $(.or(Some($timeout)))?;
            self.call_json(contracts::controller::ControllerRoute::$route, request, timeout)
        }
        ctrl_json_methods!(@items $($rest)*);
    };
    (@items $(#[$meta:meta])* raw $method:ident($req:ty) => $route:ident -> $resp:ty; $($rest:tt)*) => {
        $(#[$meta])*
        pub fn $method(&self, request: &$req) -> model::Result<$resp> {
            self.call_json(contracts::controller::ControllerRoute::$route, request, None)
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
mod platform_tables;
pub mod shield;
mod tables;
mod types;

pub use client::{ConsensusPeerClient, ControllerClient};
pub use ops::{
    HookDlqReplayRequest, HookIdRequest, HookTestRequest, OutboxListRequest,
    RebalanceThrottleRecord, RuntimeLimitsReply, ScrubIopsLimitRecord, TelemetryQueryRequest,
    UpgradeTargetRequest,
};
pub use platform_tables::{
    ADOPT_PLATFORM_TABLES_PATH, AdoptPlatformTablesReply, AdoptPlatformTablesRequest,
    ENSURE_PLATFORM_TABLE_PATH, EnsurePlatformTableRequest,
};
pub use shield::{
    DeleteWormRequest, QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest,
    UnquarantineReply, UnquarantineRequest,
};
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
