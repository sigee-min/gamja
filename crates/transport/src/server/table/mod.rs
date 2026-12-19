//! Server handlers for `/v1/table/op`, `/v1/table/admin`, and `/v1/table/split`
//! using strict `GJTB01` / `GJTBS1` binary framing bounded by `MemoryReserve`.

mod op;
mod platform;
mod split;

use contracts::table::{
    PartitionDirectoryPort, PlatformTableEnsurePort, SplitPurgePage, SplitPurgeReq, SplitSealReq,
    StreamConsumerPort, TableDdlPort, TableId, TablePort, TableScanPort, TableSchema,
    VectorSearchPort,
};
use model::{Error, Result};
use std::{sync::Arc, time::Instant};

pub(super) use op::{admin, op};
pub(super) use platform::{platform_ensure, platform_op};
pub(super) use split::split;

use crate::server::{ResponseBody, ServerState, dispatch::RpcRequest, work};
use hyper::Response;
use model::io::Class;

pub(super) async fn run_table_message(
    request: RpcRequest,
    state: &Arc<ServerState>,
    class: Class,
    max_bytes: usize,
    publication: Option<(Option<pki::PeerRole>, &'static str)>,
    op: impl FnOnce(&ServerState, &TableServices, &[u8]) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let (prepared, bytes) = super::or_reply!(
        work::prepare_message_bounded(request.into_body(), state, class, max_bytes).await
    );
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        if let Some((role, path)) = publication
            && bytes.starts_with(model::binary::Magic::StackRegistryRpcWire.as_bytes())
        {
            return state_c.services.publication(role, path, &bytes);
        }
        let Some(services) = &state_c.services.data.table else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        op(&state_c, services, &bytes)
    })
    .await
}

/// Partition-split and schema-sync maintenance callback port served under `/v1/table/split`.
pub trait TableSplitPort: Send + Sync {
    fn table_publication(&self, _request: &[u8]) -> Result<Vec<u8>> {
        Err(Error::Unauthorized)
    }

    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>>;

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>>;

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)>;

    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize>;

    fn split_gsi(
        &self,
        req: &contracts::table::SplitGsiRequest,
    ) -> Result<contracts::table::SplitGsiReply> {
        let _ = req;
        Err(Error::conflict("GSI split service unavailable"))
    }
    fn seal_split_range(&self, req: &SplitSealReq) -> Result<u64>;

    fn purge_fenced_out_split_range(&self, req: &SplitPurgeReq) -> Result<SplitPurgePage>;

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()>;

    fn drop_table_schema(&self, table_id: TableId) -> Result<()>;
}

/// Table, hybrid vector search, CDC stream, directory, and partition-split services
/// mounted on the `:7000` mTLS multiplex listener (`/v1/table/*`).
#[derive(Clone)]
pub struct TableServices {
    pub table: Arc<dyn TablePort>,
    pub scan: Option<Arc<dyn TableScanPort>>,
    pub vector: Option<Arc<dyn VectorSearchPort>>,
    pub stream: Option<Arc<dyn StreamConsumerPort>>,
    pub directory: Option<Arc<dyn PartitionDirectoryPort>>,
    pub split: Option<Arc<dyn TableSplitPort>>,
    pub platform_ensure: Option<Arc<dyn PlatformTableEnsurePort>>,
    pub gateway_decisions: Option<Arc<dyn contracts::table::decision::DecisionPort>>,
    pub ddl: Option<Arc<dyn TableDdlPort>>,
}

macro_rules! table_builder_and_guards {
    ($($with:ident $(, $require:ident, $msg:literal)? => $field:ident : $trait:ty;)*) => {
        impl TableServices {
            pub fn new(table: Arc<dyn TablePort>) -> Self {
                Self { table, $($field: None,)* }
            }
            pub fn from_ports(
                table: Arc<dyn TablePort>,
                vector: Arc<dyn VectorSearchPort>,
                stream: Arc<dyn StreamConsumerPort>,
            ) -> Self {
                Self::new(table).with_vector(vector).with_stream(stream)
            }
            $(pub fn $with(mut self, v: Arc<$trait>) -> Self { self.$field = Some(v); self })*
        }
        $($(pub(super) fn $require(services: &TableServices) -> Result<&$trait> {
            services.$field.as_deref().ok_or(Error::InvalidArgument($msg.into()))
        })?)*
    };
}

table_builder_and_guards! {
    with_scan, require_scan, "table scan service is not mounted" => scan: dyn TableScanPort;
    with_vector, require_vector, "vector search service is not mounted" => vector: dyn VectorSearchPort;
    with_stream, require_stream, "CDC stream service is not mounted" => stream: dyn StreamConsumerPort;
    with_directory, require_directory, "partition directory service is not mounted" => directory: dyn PartitionDirectoryPort;
    with_split => split: dyn TableSplitPort;
    with_platform_ensure, require_platform_ensure, "platform table ensure service is not mounted" => platform_ensure: dyn PlatformTableEnsurePort;
    with_gateway_decisions => gateway_decisions: dyn contracts::table::decision::DecisionPort;
    with_ddl, require_ddl, "table DDL service is not mounted" => ddl: dyn TableDdlPort;
}

pub(super) fn elapsed_ns_since(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u64::MAX as u128) as u64
}
