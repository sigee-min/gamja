//! Server handlers for `/v1/table/op`, `/v1/table/admin`, and `/v1/table/split`
//! using strict `GJTB01` / `GJTBS1` binary framing bounded by `MemoryReserve`.

mod admin;
mod decision;
mod op;
mod platform;
mod split;

use contracts::table::{
    PartitionDirectoryPort, PlatformTableEnsurePort, SplitPurgePage, SplitPurgeReq, SplitSealReq,
    StreamConsumerPort, TableDdlPort, TableId, TablePort, TableScanPort, TableSchema,
    TableWireVersion, VectorSearchPort,
};
use model::{Error, Result};
use std::{sync::Arc, time::Instant};

pub(super) use admin::admin;
pub(super) use op::op;
pub(super) use platform::{platform_ensure, platform_op};
pub(super) use split::split;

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

impl TableServices {
    pub fn new(table: Arc<dyn TablePort>) -> Self {
        Self {
            table,
            scan: None,
            vector: None,
            stream: None,
            directory: None,
            split: None,
            platform_ensure: None,
            gateway_decisions: None,
            ddl: None,
        }
    }

    pub fn from_ports(
        table: Arc<dyn TablePort>,
        vector: Arc<dyn VectorSearchPort>,
        stream: Arc<dyn StreamConsumerPort>,
    ) -> Self {
        Self {
            table,
            scan: None,
            vector: Some(vector),
            stream: Some(stream),
            directory: None,
            split: None,
            platform_ensure: None,
            gateway_decisions: None,
            ddl: None,
        }
    }

    pub fn with_scan(mut self, scan: Arc<dyn TableScanPort>) -> Self {
        self.scan = Some(scan);
        self
    }

    pub fn with_vector(mut self, vector: Arc<dyn VectorSearchPort>) -> Self {
        self.vector = Some(vector);
        self
    }

    pub fn with_stream(mut self, stream: Arc<dyn StreamConsumerPort>) -> Self {
        self.stream = Some(stream);
        self
    }

    pub fn with_directory(mut self, directory: Arc<dyn PartitionDirectoryPort>) -> Self {
        self.directory = Some(directory);
        self
    }

    pub fn with_split(mut self, split: Arc<dyn TableSplitPort>) -> Self {
        self.split = Some(split);
        self
    }

    pub fn with_platform_ensure(mut self, ensure: Arc<dyn PlatformTableEnsurePort>) -> Self {
        self.platform_ensure = Some(ensure);
        self
    }

    pub fn with_gateway_decisions(
        mut self,
        decisions: Arc<dyn contracts::table::decision::DecisionPort>,
    ) -> Self {
        self.gateway_decisions = Some(decisions);
        self
    }

    pub fn with_ddl(mut self, ddl: Arc<dyn TableDdlPort>) -> Self {
        self.ddl = Some(ddl);
        self
    }
}

pub(super) fn elapsed_ns_since(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u64::MAX as u128) as u64
}

pub(super) fn require_scan(services: &TableServices) -> Result<&dyn TableScanPort> {
    services.scan.as_deref().ok_or(Error::InvalidArgument(
        "table scan service is not mounted".into(),
    ))
}

pub(super) fn require_vector(services: &TableServices) -> Result<&dyn VectorSearchPort> {
    services.vector.as_deref().ok_or(Error::InvalidArgument(
        "vector search service is not mounted".into(),
    ))
}

pub(super) fn require_directory(services: &TableServices) -> Result<&dyn PartitionDirectoryPort> {
    services.directory.as_deref().ok_or(Error::InvalidArgument(
        "partition directory service is not mounted".into(),
    ))
}

pub(super) fn require_stream(services: &TableServices) -> Result<&dyn StreamConsumerPort> {
    services.stream.as_deref().ok_or(Error::InvalidArgument(
        "CDC stream service is not mounted".into(),
    ))
}

pub(super) fn require_platform_ensure(
    services: &TableServices,
) -> Result<&dyn PlatformTableEnsurePort> {
    services
        .platform_ensure
        .as_deref()
        .ok_or(Error::InvalidArgument(
            "platform table ensure service is not mounted".into(),
        ))
}

pub(super) fn require_ddl(services: &TableServices) -> Result<&dyn TableDdlPort> {
    services.ddl.as_deref().ok_or(Error::InvalidArgument(
        "table DDL service is not mounted".into(),
    ))
}

pub(super) fn negotiate_table_wire_version(headers: &hyper::HeaderMap) -> Result<TableWireVersion> {
    let mut values = headers
        .get_all(contracts::headers::TABLE_WIRE_VERSION)
        .iter();
    let Some(first) = values.next() else {
        return Ok(TableWireVersion::V1);
    };
    if values.next().is_some() {
        return Err(Error::InvalidArgument(
            "duplicate x-gamja-table-wire-version header".into(),
        ));
    }
    let raw = first
        .to_str()
        .map_err(|_| Error::InvalidArgument("invalid x-gamja-table-wire-version header".into()))?;
    TableWireVersion::from_header_value(Some(raw))
}
