#![forbid(unsafe_code)]
//! Authenticated, bounded `GJRPC01` TCP Mux mTLS adapters (`:7000`),
//! `:7443` HTTPS mTLS controller API, and `:9090` zero-dep Prometheus metrics.

pub mod bootstrap;
pub mod control;
pub mod http_client;
pub mod http_server;
pub mod metrics;
pub(crate) mod rpc;

pub use self::{
    control::{
        ConsensusPeerClient, ControllerClient, DeleteWormRequest, QuarantineRequest,
        RestoreWormReply, RestoreWormRequest, SealWormRequest, UnquarantineReply,
        UnquarantineRequest,
    },
    http_server::{
        COMPACT_HTTP1_MAX_BUF_SIZE, COMPACT_HTTP1_MAX_HEADERS, DEFAULT_HTTP1_HEADER_READ_TIMEOUT,
        DEFAULT_HTTP1_MAX_BUF_SIZE, DEFAULT_HTTP1_MAX_HEADERS, hardened_http1_api_builder,
        hardened_http1_builder, wait_for_shutdown_signal,
    },
    metrics::{
        MAX_METRICS_REPLY_BYTES, MetricsServerHandle, MetricsSnapshot, MetricsSource,
        PROMETHEUS_CONTENT_TYPE, PrometheusEncoder, RpcMetrics, RpcMetricsSnapshot,
        RpcRouteSnapshot, TableRpcMetrics, TableTelemetrySummary, probe_loopback,
        render_prometheus, start_metrics_server,
    },
    rpc::{
        http_json::{
            self, BoxHttpBody, JSON_CONTENT_TYPE, apply_default_security_headers,
            encode_json_bytes, json_response, parse_json_body, parse_optional_json_body,
            read_bounded_body, read_bounded_json,
        },
        runtime::scope_rpc_lifetime,
    },
};

macro_rules! cfg_items {
    ($($meta:meta => { $($item:item)* })*) => {
        $($(#[cfg($meta)] $item)*)*
    };
}
pub(crate) use cfg_items;

#[cfg(feature = "public-client")]
pub mod public_client;

cfg_items! {
    feature = "rpc" => {
        pub mod client;
        pub mod ext_rpc;
        pub mod id_vault_rpc;
        pub mod replication;
        pub mod server;
        #[path = "server/dispatch/slab.rs"]
        pub mod slab_rpc;
        mod wire;
        pub use bootstrap::{
            ActiveBootstrapMode, BootstrapConfig, BootstrapHandle, BootstrapMode, BootstrapSettings,
            ClusterMapState, DEFAULT_K8S_SA_TOKEN_FILE, DEFAULT_PKI_DIR, PinnedCaVerifier,
            PkiMaterial, SharedClusterMap, TlsReloadCallback, agents_to_endpoints, bootstrap,
            pinned_tls_client_config, write_pki_files_atomic,
        };
        pub use client::{
            AgentClient, AgentEndpoint, AgentPool, AgentPoolConfig, CatalogClient, ClientConfig,
            DirectPeerPool, SlabAppendItem, SlabClient,
        };
        pub use ext_rpc::{
            AsyncLiveEventPublisher, LiveEventsClient, LiveEventsRpcExtension,
            LiveEventsRpcHandler, PATH_LIVE_EVENTS_POLL, PATH_LIVE_EVENTS_PUBLISH, ShieldClient,
            ShieldRpcReq, ShieldRpcResp,
            handlers::{ShieldRpcExtension, ShieldRpcHandler},
            unexpected_rpc_reply,
        };
        pub use replication::{ReplicationClient, start_replication, start_replication_tls};
        pub use server::{
            AuthMode, CatalogServices, ControlPlaneServices, ControllerHandler,
            ControllerHttpRequest, ControllerHttpResponse, CustomRouteFuture, CustomRouteHandler,
            DataPlaneServices, ExtensionContext, ExtensionRbacPolicy, ExtensionRoute,
            MAX_EXTENSION_PATH_LEN, MemoryReserve, MultiplexRouter, MultiplexServices,
            MultiplexServicesBuilder, PreboundListener, QosTier, ReplicationPlaneServices,
            RpcServiceExtension, ServerConfig, ServerHandle, start_controller_tls, start_multiplex,
            start_multiplex_tls,
        };
        pub use slab_rpc::{SlabRpcExtension, SlabRpcHandler};
    }
    feature = "table" => {
        pub mod table_2pc;
        pub use client::{DirectoryFetcher, PooledTableClient, TableClient};
        pub use control::{
            ADOPT_PLATFORM_TABLES_PATH, AdoptPlatformTablesReply, AdoptPlatformTablesRequest,
            CREATE_BOUND_RAG_PATH, CREATE_GENERATION_TABLE_PATH, CreateBoundRagGeneration,
            CreateGenerationTableRequest, CreateTableReply, CreateTableRequest, DROP_BOUND_RAG_PATH,
            DROP_GENERATION_TABLE_PATH, DeleteTableReply, DeleteTableRequest, DescribeTableReply,
            DescribeTableRequest, DropBoundRagGeneration, DropGenerationTableReply,
            DropGenerationTableRequest, ENSURE_PLATFORM_TABLE_PATH, EnsurePlatformTableRequest,
            ListTablesReply, ListTablesRequest, ListTablesScope, RagTableReply,
            SWAP_TABLE_GENERATION_PATH, SplitPartitionReply, SplitPartitionRequest,
            SwapTableGenerationReply, SwapTableGenerationRequest, TableDirectoryRequest,
        };
        pub use ext_rpc::{
            AutoRagClient,
            handlers::{AutoRagRpcExtension, AutoRagRpcHandler},
        };
        pub use server::{TableServices, TableSplitPort, authorize_platform_table_peer};
    }
    feature = "object" => {
        pub fn authorize_function_s3_event(peer: Option<&pki::PeerPrincipal>) -> model::Result<()> {
            let caller = peer.ok_or(model::Error::Unauthorized)?;
            server::rbac::authorize_peer_rpc_invoke(
                caller,
                contracts::s3_events::FUNCTION_S3_EVENT_INVOKE_PATH,
            )
        }
        pub use client::{CloneCapabilities, ObjectClient};
        pub use ext_rpc::BranchTableClient;
        pub use server::{ObjectScopeResolver, ObjectServices, start_objects, start_objects_tls};
    }
}

#[cfg(feature = "sqs")]
pub use client::SqsRpcClient;
#[cfg(all(feature = "object", feature = "block"))]
pub use ext_rpc::{
    BranchClient,
    handlers::{BranchRpcExtension, BranchRpcHandler},
};
#[cfg(feature = "files")]
pub use {
    client::FilesClient,
    ext_rpc::{
        ProjectionClient,
        handlers::{ProjectionRpcExtension, ProjectionRpcHandler},
    },
    server::{FilesAdmissionHook, FilesDatasetResolver, FilesServices},
};
#[cfg(feature = "rdb")]
pub use {client::RdbPeerClient, ext_rpc::rdb::RdbRpcExtension};
#[cfg(feature = "block")]
pub use {
    client::{BlockAdminClient, BlockClient},
    server::{BlockAdminPeer, BlockServices, start_block, start_block_tls},
};
