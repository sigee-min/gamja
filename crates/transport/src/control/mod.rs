//! Off-path admission for placement and writer changes, plus Slice 5B `ControllerClient`
//! for `gamja-controller:7443` multi-seed quorum HA, enrollment, discovery, tokens, and audit.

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
    TABLE_PUBLICATION_PATH, TableDirectoryRequest, UpdateTableSchemaRequest,
};
pub use types::{
    ClientSettings, ErasureStatusReply, GroupPromotionResult, LivenessDeltaReply,
    PlacementPolicyGetRequest, PromotionAuditReply, PromotionAuditRequest, Request, TlsFiles,
    TreePositionReply, TreePositionRequest, read_file, read_token,
};

use crate::{
    ServerConfig, ServerHandle,
    client::Connection,
    wire::{Decoder, Encoder},
};
use model::{Error, Result};
use std::{path::Path, sync::Arc};

pub(crate) const PATH: &str = "/v1/control";

pub struct Client(Connection);

impl Client {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = read_file(path, 16 * 1024)?;
        let config: ClientSettings = serde_json::from_slice(&bytes)
            .map_err(|_| Error::InvalidArgument("invalid control client configuration".into()))?;
        Self::connect(&config)
    }

    pub fn connect(settings: &ClientSettings) -> Result<Self> {
        let token = read_token(&settings.token_file)?;
        let tls = settings.tls.as_ref().map(TlsFiles::read).transpose()?;
        let tls = tls
            .as_ref()
            .map(|[ca, cert, key]| pki::tls::client(ca, cert, key))
            .transpose()?;
        Ok(Self(Connection::control(&settings.address, token, tls)?))
    }

    pub fn call(&self, request: &Request) -> Result<()> {
        let bytes = serde_json::to_vec(request).map_err(Error::backend)?;
        let mut encoder = Encoder::request(1);
        encoder.metadata(&bytes)?;
        self.0.message(PATH, encoder, |_| Ok(()))
    }
}

pub(crate) type Handler = dyn Fn(Request) -> Result<()> + Send + Sync;

pub fn start(
    config: ServerConfig,
    tls: Option<&TlsFiles>,
    handler: Arc<Handler>,
) -> Result<ServerHandle> {
    let tls = tls.map(TlsFiles::read).transpose()?;
    let tls = tls
        .as_ref()
        .map(|[ca, cert, key]| pki::tls::server(cert, key, ca))
        .transpose()?;
    if tls.is_none() && !config.bind.ip().is_loopback() {
        return Err(Error::InvalidArgument(
            "non-loopback control RPC requires mTLS".into(),
        ));
    }
    crate::server::start_control(config, tls, handler)
}

pub(crate) fn dispatch(bytes: &[u8], handler: &Handler) -> Result<Vec<u8>> {
    let (command, mut decoder) = Decoder::request(bytes)?;
    if command != 1 {
        return Err(Error::InvalidArgument("unsupported control RPC".into()));
    }
    let request = serde_json::from_slice(&decoder.metadata()?)
        .map_err(|_| Error::InvalidArgument("invalid control RPC".into()))?;
    decoder.finish()?;
    handler(request)?;
    Encoder::response().finish()
}
