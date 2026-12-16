//! Binary `:7000` client for `TablePort`, `VectorSearchPort`, `StreamConsumerPort`,
//! `PartitionDirectoryPort`, and `TableSplitPort` (`/v1/table/*`).

use super::{ClientConfig, Connection};
use crate::{server::TableSplitPort, wire::table as table_wire};
use contracts::table::decision::{DecisionPort, DecisionReply, DecisionRequest};
use contracts::table::{
    AbortTransactReq, ApplyGsiBatchReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
    EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
    HybridQueryReq, HybridQueryResp, MAX_PLATFORM_WIRE_FRAME_BYTES, MAX_WIRE_FRAME_BYTES,
    MultiVectorQueryReq, MultiVectorQueryResp, PartitionDirectoryPort, PartitionDirectorySnapshot,
    PartitionRange, PlatformTableEnsurePort, PollCdcReq, PollCdcResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp,
    StreamConsumerPort, TableDdlPort, TableId, TableMetricsSnapshot, TableName, TablePort,
    TableRpcRequest, TableRpcResponse, TableScanPort, TableSchema, TableSchemaUpdate, TableSpec,
    TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq,
    VectorQueryResp, VectorSearchPort, decode_ensure_platform_tables_reply,
    decode_platform_rpc_response, decode_rpc_response, encode_ensure_platform_tables_request,
    encode_platform_rpc_request, encode_rpc_request,
};
use model::{Error, Result};
use std::sync::Arc;

/// Synchronous binary client for `:7000` `/v1/table/{op,admin,split}` and
/// `/v1/platform-table/{rpc,ensure}` endpoints.
#[derive(Clone)]
pub struct TableClient {
    connection: Connection,
    is_platform: bool,
    split_primary: Option<table_wire::SplitPrimary>,
    schema_fences: Arc<[(TableId, u64)]>,
}

impl TableClient {
    pub fn call_branch_table(
        &self,
        req: contracts::table::BranchTableRpcReqRef<'_>,
    ) -> Result<contracts::table::BranchTableRpcResp> {
        crate::BranchTableClient::from_connection(self.connection.clone()).call(req)
    }

    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub fn platform_with_config(config: ClientConfig) -> Result<Self> {
        Ok(Self::with_config(config)?.with_platform())
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            connection,
            is_platform: false,
            split_primary: None,
            schema_fences: Arc::from([]),
        }
    }

    fn with_fences(&self, fences: &[(TableId, u64)]) -> Self {
        let mut cloned = self.clone();
        cloned.schema_fences = Arc::from(fences);
        cloned
    }

    /// Route `TablePort` / `PartitionDirectoryPort` calls exclusively through `QosTier::P0`
    /// `/v1/platform-table/rpc` with `16 MiB` item framing.
    pub fn with_platform(mut self) -> Self {
        self.is_platform = true;
        self
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.connection.shares_transport(&other.connection)
    }

    fn call_op<T: TryFrom<TableRpcResponse, Error = Error>>(
        &self,
        req: &TableRpcRequest,
    ) -> Result<T> {
        let fenced;
        let wire_req = if self.schema_fences.is_empty() {
            req
        } else {
            fenced = TableRpcRequest::Fenced {
                fences: self.schema_fences.to_vec(),
                inner: Box::new(req.clone()),
            };
            &fenced
        };
        let cap = if self.is_platform {
            MAX_PLATFORM_WIRE_FRAME_BYTES
        } else {
            MAX_WIRE_FRAME_BYTES
        };
        let response_limit = match req {
            TableRpcRequest::BatchGet(batch) => batch
                .page_bytes
                .map_or(cap, |grant| cap.min(grant as usize)),
            _ => cap,
        };
        let response = if self.is_platform {
            let payload = encode_platform_rpc_request(wire_req)?;
            let raw = self.connection.raw_binary(
                table_wire::PATH_PLATFORM_RPC,
                payload,
                response_limit,
            )?;
            decode_platform_rpc_response(&raw)
        } else {
            let payload = encode_rpc_request(wire_req)?;
            let raw = self
                .connection
                .raw_binary(table_wire::PATH_OP, payload, response_limit)?;
            decode_rpc_response(&raw)
        }?;
        response.try_into()
    }

    /// Pin split RPCs to the observed primary without modifying the pooled connection.
    pub fn with_split_primary(
        mut self,
        group: contracts::replication::ReplicaGroupId,
        leader: contracts::replication::ReplicaId,
        term: contracts::replication::AuthorityTerm,
    ) -> Self {
        self.split_primary = Some(table_wire::SplitPrimary {
            group,
            leader,
            term,
        });
        self
    }

    fn call_split(
        &self,
        req: &table_wire::TableSplitRequest,
    ) -> Result<table_wire::TableSplitResponse> {
        let payload = table_wire::encode_split_request(req, self.split_primary)?;
        let limit = (self.connection.max_stream_bytes())
            .min(table_wire::MAX_SPLIT_FRAME_BYTES as u64) as usize;
        let raw = self
            .connection
            .raw_binary(table_wire::PATH_SPLIT, payload, limit)?;
        table_wire::decode_split_response(&raw)
    }
}

impl DecisionPort for TableClient {
    fn decision(&self, request: &DecisionRequest) -> model::Result<DecisionReply> {
        if !request.is_valid() {
            return Ok(DecisionReply::Rejected);
        }
        self.call_op(&TableRpcRequest::Decision(request.clone()))
            .map_err(|_| Error::OutcomeUnknown("decision RPC failed".into()))
    }
}

fn unexpected_resp() -> Error {
    Error::Corruption("unexpected table RPC response variant".into())
}

impl TablePort for TableClient {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.call_op(&TableRpcRequest::PutItem(req.clone()))
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.call_op(&TableRpcRequest::GetItem(req.clone()))
    }

    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.call_op(&TableRpcRequest::UpdateItem(req.clone()))
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.call_op(&TableRpcRequest::DeleteItem(req.clone()))
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.call_op(&TableRpcRequest::Query(req.clone()))
    }

    fn batch_get_snapshot(
        &self,
        entry: &contracts::table::BatchGetTableKeys,
    ) -> Result<BatchGetResp> {
        self.batch_get(&BatchGetReq {
            tables: vec![entry.clone()],
            page_bytes: None,
        })
    }

    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.call_op(&TableRpcRequest::BatchGet(req.clone()))
    }

    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.call_op(&TableRpcRequest::BatchWrite(req.clone()))
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.call_op(&TableRpcRequest::TransactWrite(req.clone()))
    }

    fn transact_write_before(&self, req: &TransactWriteReq, before_ms: u64) -> Result<()> {
        self.call_op(&TableRpcRequest::TransactWriteBefore(
            req.clone(),
            before_ms,
        ))
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.call_op(&TableRpcRequest::PrepareTransact(req.clone()))
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.call_op(&TableRpcRequest::CommitTransact(*req))
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.call_op(&TableRpcRequest::AbortTransact(*req))
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.call_op(&TableRpcRequest::GetMetrics(table_id))
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl TableScanPort for TableClient {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp> {
        self.call_op(&TableRpcRequest::Scan(req.clone()))
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl VectorSearchPort for TableClient {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.call_op(&TableRpcRequest::VectorQuery(req.clone()))
    }

    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        let payload = encode_rpc_request(&TableRpcRequest::CompactVectors(req.clone()))?;
        let raw =
            self.connection
                .raw_binary(table_wire::PATH_ADMIN, payload, MAX_WIRE_FRAME_BYTES)?;
        decode_rpc_response(&raw)?.try_into()
    }

    fn hybrid_query(&self, req: &HybridQueryReq) -> Result<HybridQueryResp> {
        self.call_op(&TableRpcRequest::HybridQuery(req.clone()))
    }

    fn multi_vector_query(&self, req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        self.call_op(&TableRpcRequest::MultiVectorQuery(req.clone()))
    }

    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
        Some(Arc::new(self.with_fences(fences)))
    }
}

impl StreamConsumerPort for TableClient {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        self.call_op(&TableRpcRequest::PollCdc(*req))
    }

    fn apply_gsi_batch(&self, req: &ApplyGsiBatchReq) -> Result<()> {
        self.call_op(&TableRpcRequest::ApplyGsiBatch(req.clone()))
    }
}

impl PartitionDirectoryPort for TableClient {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        Ok(*self.call_op::<Box<TableSchema>>(&TableRpcRequest::GetTableSchema(table_id))?)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        Ok(*self
            .call_op::<Box<TableSchema>>(&TableRpcRequest::GetTableSchemaByName(name.clone()))?)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.call_op(&TableRpcRequest::GetDirectory(table_id))
    }

    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        self.call_op(&TableRpcRequest::RouteKey {
            table_id,
            pk_bytes: pk_bytes.to_vec(),
        })
    }
}

impl TableSplitPort for TableClient {
    fn table_publication(&self, request: &[u8]) -> Result<Vec<u8>> {
        match self.call_split(&table_wire::TableSplitRequest::Publication(
            request.to_vec(),
        ))? {
            table_wire::TableSplitResponse::Publication(reply) => Ok(reply),
            _ => Err(unexpected_resp()),
        }
    }

    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        match self.call_split(&table_wire::TableSplitRequest::FindMedianSplitKey {
            table_id,
            start_pk: start_pk.to_vec(),
            end_pk: end_pk.map(<[u8]>::to_vec),
        })? {
            table_wire::TableSplitResponse::MedianSplitKey(key) => Ok(key),
            _ => Err(unexpected_resp()),
        }
    }

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        match self.call_split(&table_wire::TableSplitRequest::ExportRangeSnapshot {
            table_id,
            start_pk: start_pk.to_vec(),
            end_pk: end_pk.map(<[u8]>::to_vec),
        })? {
            table_wire::TableSplitResponse::RangeSnapshot(bytes) => Ok(bytes),
            _ => Err(unexpected_resp()),
        }
    }

    fn export_range_snapshot_page(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
        after_key: Option<&[u8]>,
        max_page_bytes: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        let max_page_bytes = u32::try_from(max_page_bytes.max(1)).unwrap_or(u32::MAX);
        match self.call_split(&table_wire::TableSplitRequest::ExportRangeSnapshotPage {
            table_id,
            start_pk: start_pk.to_vec(),
            end_pk: end_pk.map(<[u8]>::to_vec),
            after_key: after_key.map(<[u8]>::to_vec),
            max_page_bytes,
        })? {
            table_wire::TableSplitResponse::RangeSnapshotPage {
                bytes,
                next_after_key,
            } => Ok((bytes, next_after_key)),
            _ => Err(unexpected_resp()),
        }
    }

    fn import_range_snapshot(&self, bytes: &[u8], op_id: u64) -> Result<usize> {
        match self.call_split(&table_wire::TableSplitRequest::ImportRangeSnapshot {
            bytes: bytes.to_vec(),
            op_id,
        })? {
            table_wire::TableSplitResponse::ImportedRows(rows) => Ok(rows as usize),
            _ => Err(unexpected_resp()),
        }
    }

    fn split_gsi(
        &self,
        req: &contracts::table::SplitGsiRequest,
    ) -> Result<contracts::table::SplitGsiReply> {
        match self.call_split(&table_wire::TableSplitRequest::Gsi(req.clone()))? {
            table_wire::TableSplitResponse::Gsi(reply) => Ok(reply),
            _ => Err(unexpected_resp()),
        }
    }
    fn seal_split_range(&self, req: &contracts::table::SplitSealReq) -> Result<u64> {
        match self.call_split(&table_wire::TableSplitRequest::SealSplitRange(req.clone()))? {
            table_wire::TableSplitResponse::SealedEpoch(epoch) => Ok(epoch),
            _ => Err(unexpected_resp()),
        }
    }

    fn purge_fenced_out_split_range(
        &self,
        req: &contracts::table::SplitPurgeReq,
    ) -> Result<contracts::table::SplitPurgePage> {
        match self.call_split(&table_wire::TableSplitRequest::PurgeFencedOutSplitRange(
            req.clone(),
        ))? {
            table_wire::TableSplitResponse::PurgedPage(page) => Ok(page),
            _ => Err(unexpected_resp()),
        }
    }

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        match self.call_split(&table_wire::TableSplitRequest::SyncTableSchema {
            schema: Box::new(schema.clone()),
        })? {
            table_wire::TableSplitResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    }

    fn drop_table_schema(&self, table_id: TableId) -> Result<()> {
        match self.call_split(&table_wire::TableSplitRequest::DropTableSchema { table_id })? {
            table_wire::TableSplitResponse::Ack => Ok(()),
            _ => Err(unexpected_resp()),
        }
    }
}

impl PlatformTableEnsurePort for TableClient {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        req.validate()?;
        let payload = encode_ensure_platform_tables_request(req)?;
        let raw = self.connection.raw_binary(
            table_wire::PATH_PLATFORM_ENSURE,
            payload,
            MAX_PLATFORM_WIRE_FRAME_BYTES,
        )?;
        decode_ensure_platform_tables_reply(&raw)
    }
}

impl TableDdlPort for TableClient {
    fn update_table_schema(
        &self,
        table_id: TableId,
        expected_schema_version: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema> {
        let schema: Box<TableSchema> = self.call_op(&TableRpcRequest::UpdateTableSchema {
            table_id,
            expected_schema_version,
            update: update.clone(),
        })?;
        if schema.id != table_id {
            return Err(unexpected_resp());
        }
        Ok(*schema)
    }

    fn create_table(&self, spec: &TableSpec) -> Result<TableSchema> {
        spec.validate()?;
        let schema: Box<TableSchema> =
            self.call_op(&TableRpcRequest::CreateTable(Box::new(spec.clone())))?;
        if schema.name != spec.name {
            return Err(unexpected_resp());
        }
        Ok(*schema)
    }

    fn list_tables(&self) -> Result<Vec<TableSchema>> {
        self.call_op(&TableRpcRequest::ListTables)
    }

    fn delete_table(&self, table_id: TableId) -> Result<()> {
        table_id.validate()?;
        self.call_op(&TableRpcRequest::DeleteTable(table_id))
    }
}

use contracts::table::kv_branch::{Binding, KvBranchPort, Operation, Read, Selector};

impl TableClient {
    fn kv_call(&self, operation: Operation, body: Option<TableRpcRequest>) -> Result<Vec<u8>> {
        if !self.is_platform {
            return Err(Error::Unauthorized);
        }
        self.connection.raw_binary(
            table_wire::PATH_PLATFORM_RPC,
            operation.encode(body)?,
            MAX_PLATFORM_WIRE_FRAME_BYTES,
        )
    }
}

impl KvBranchPort for TableClient {
    fn bind(&self, selector: &Selector) -> Result<String> {
        String::from_utf8(self.kv_call(Operation::Bind(selector.clone()), None)?)
            .map_err(Error::backend)
    }
    fn read(&self, binding: &Binding, read: Read) -> Result<TableRpcResponse> {
        decode_platform_rpc_response(
            &self.kv_call(Operation::Read(binding.clone()), read.into_body())?,
        )
    }
    fn transact(&self, binding: &Binding, req: &TransactWriteReq) -> Result<()> {
        let body = TableRpcRequest::TransactWrite(req.clone());
        match decode_platform_rpc_response(
            &self.kv_call(Operation::Transact(binding.clone()), Some(body))?,
        )? {
            TableRpcResponse::Ack => Ok(()),
            _ => Err(Error::corruption("unexpected KV branch commit reply")),
        }
    }
}
