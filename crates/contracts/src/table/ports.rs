//! Hexagonal ports for table CRUD/transactions, vector search, partition routing, and CDC.

use super::{
    dto_gsi::ApplyGsiBatchReq,
    dto_hybrid::{HybridQueryReq, HybridQueryResp, MultiVectorQueryReq, MultiVectorQueryResp},
    expr::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        GetItemReq, GetItemResp, PollCdcReq, PollCdcResp, PrepareTransactReq, PrepareTransactResp,
        PutItemReq, PutItemResp, QueryReq, QueryResp, ScanReq, ScanResp, TableMetricsSnapshot,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp,
    },
    schema::{
        PartitionDirectorySnapshot, PartitionRange, TableId, TableName, TableSchema,
        TableSchemaUpdate, TableSpec,
    },
};
use model::{Error, Result};
use std::sync::Arc;

/// Synchronous local/RPC port for `O(1)` / `O(log N + K)` item CRUD, indexed queries, batches, and 2PC transactions.
///
/// Full-table scans are intentionally isolated in [`TableScanPort`] so operational control and
/// protocol crates cannot issue full-table scans at compile time.
pub trait TablePort: Send + Sync {
    fn kv_branches(&self) -> Option<Arc<dyn super::kv_branch::KvBranchPort>> {
        None
    }
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp>;
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp>;
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp>;
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp>;
    fn query(&self, req: &QueryReq) -> Result<QueryResp>;
    /// Local publication readers must reject unresolved prepared writes on
    /// the same snapshot as the read. Unsupported adapters fail closed.
    fn get_settled_item(&self, _req: &GetItemReq) -> Result<GetItemResp> {
        Err(Error::FeatureNotActive)
    }
    /// Fence the base partition for primary queries and the entire base
    /// table for secondary indexes (prepared inserts have no index row).
    fn query_settled(&self, _req: &QueryReq) -> Result<QueryResp> {
        Err(Error::FeatureNotActive)
    }
    /// Read one table on one snapshot. Never fan out, paginate, or merge
    /// partial responses across snapshots. Unsupported adapters fail closed.
    fn batch_get_snapshot(&self, _entry: &super::BatchGetTableKeys) -> Result<BatchGetResp> {
        Err(Error::FeatureNotActive)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp>;
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp>;
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp>;

    /// Internal exclusive epoch-ms bound. Requires a stable client token.
    /// Success includes replay of an already committed request.
    fn transact_write_before(&self, _req: &TransactWriteReq, _before_ms: u64) -> Result<()> {
        Err(Error::FeatureNotActive)
    }

    /// Authority-only conditional decision CAS. Never exposed as a raw RPC.
    fn put_decision_before(
        &self,
        _req: &PutItemReq,
        _deadline: model::KvCommitDeadline,
    ) -> Result<()> {
        Err(Error::FeatureNotActive)
    }

    /// Two-phase commit prepare hook executed against a single owning partition.
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp>;
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()>;
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()>;

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot>;

    /// Returns a view of this port that fences data-plane operations for the given
    /// `(TableId, incarnation_fingerprint)` pairs, failing closed if the target table's
    /// current [`TableSchema::incarnation_fingerprint`] does not match.
    fn with_schema_fences(&self, _fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        None
    }
}

/// Dedicated full-table `Scan` capability port, injected exclusively into `apps/gw-table`
/// (DynamoDB `Scan` API) and `apps/console` (bounded operator item browser).
pub trait TableScanPort: Send + Sync {
    fn scan(&self, req: &ScanReq) -> Result<ScanResp>;

    /// Returns a view of this scan port that fences scans against the given
    /// `(TableId, incarnation_fingerprint)` pairs.
    fn with_schema_fences(&self, _fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        None
    }
}

/// Vector index search, hybrid sparse+dense search, multi-vector search, and segment compaction port.
pub trait VectorSearchPort: Send + Sync {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp>;
    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp>;

    fn hybrid_query(&self, _req: &HybridQueryReq) -> Result<HybridQueryResp> {
        Err(Error::InvalidArgument(
            "hybrid_query is not supported".into(),
        ))
    }

    fn multi_vector_query(&self, _req: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        Err(Error::InvalidArgument(
            "multi_vector_query is not supported".into(),
        ))
    }

    /// Returns a view of this vector port that fences search operations against the given
    /// `(TableId, incarnation_fingerprint)` pairs.
    fn with_schema_fences(&self, _fences: &[(TableId, u64)]) -> Option<Arc<dyn VectorSearchPort>> {
        None
    }
}

/// Authority for the lifecycle of user table descriptors.
pub trait TableSchemaAuthority: Send + Sync {
    /// Resolve the live user-table incarnation by name from the committed catalog.
    fn resolve_user_schema_by_name(&self, name: &TableName) -> Result<TableSchema>;

    /// Confirm the target incarnation is still committed (the target revision may be pending).
    /// The caller must hold its local DDL lock through the check and installation so a
    /// concurrent schema drop cannot run between them.
    fn authorize_schema_install(&self, target: &TableSchema) -> Result<()>;
}

/// Partition directory and table schema metadata lookup port.
pub trait PartitionDirectoryPort: Send + Sync {
    /// Live primary identity for a replicated decision store. Standalone engines are local.
    fn decision_authority(&self) -> Result<Option<super::decision::DecisionAuthority>> {
        Ok(None)
    }
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema>;
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema>;
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot>;
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange>;

    /// Zero-copy fast check used by `/v1/table/op` (`P1`) to fail closed on `PlatformManaged` tables.
    fn is_platform_managed_table(&self, _table_id: TableId) -> Option<bool> {
        None
    }
}

/// Change-data-capture stream polling, checkpoint acknowledgement, and routed GSI application port.
pub trait StreamConsumerPort: Send + Sync {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp>;

    /// Applies a routed batch of GSI index mutations onto the owning partition.
    fn apply_gsi_batch(&self, _req: &ApplyGsiBatchReq) -> Result<()> {
        Err(Error::InvalidArgument(
            "apply_gsi_batch is not supported".into(),
        ))
    }
}

/// Idempotent `_gamja.<service>.<table>` provisioning port (direct agent & cluster controller).
pub trait PlatformTableEnsurePort: Send + Sync {
    fn ensure_platform_tables(
        &self,
        req: &super::schema::EnsurePlatformTablesRequest,
    ) -> Result<super::schema::EnsurePlatformTablesReply>;
}

/// Direct-agent user-table DDL port (`CreateTable`, `ListTables`, `DeleteTable`) for controller-less topologies.
pub trait TableDdlPort: Send + Sync {
    /// Creates a table from an id-less spec; the port's table catalog assigns the id through
    /// [`TableIdCatalog`](super::TableIdCatalog) and returns the stored schema (#889).
    fn create_table(&self, spec: &TableSpec) -> Result<TableSchema>;
    fn update_table_schema(
        &self,
        table_id: TableId,
        expected_schema_version: u64,
        update: &TableSchemaUpdate,
    ) -> Result<TableSchema>;
    fn list_tables(&self) -> Result<Vec<TableSchema>>;
    fn delete_table(&self, table_id: TableId) -> Result<()>;
}

/// Single canonical table of straight-through unary Table RPC operations shared across
/// `contracts::table::codec`, `transport::TableClient`, and `transport::server::table`.
///
/// Format per entry:
/// `port, method, arg_mode, req_variant, req_ty, resp_variant, resp_ty, op_kind;`
#[macro_export]
macro_rules! for_each_table_op {
    ($cb:ident) => {
        $cb! {
            table, put_item, ref, PutItem, $crate::table::PutItemReq, PutItem, $crate::table::PutItemResp, write;
            table, get_item, ref, GetItem, $crate::table::GetItemReq, GetItem, $crate::table::GetItemResp, read;
            table, update_item, ref, UpdateItem, $crate::table::UpdateItemReq, UpdateItem, $crate::table::UpdateItemResp, write;
            table, delete_item, ref, DeleteItem, $crate::table::DeleteItemReq, DeleteItem, $crate::table::DeleteItemResp, write;
            table, query, ref, Query, $crate::table::QueryReq, Query, $crate::table::QueryResp, read;
            scan, scan, ref, Scan, $crate::table::ScanReq, Scan, $crate::table::ScanResp, read;
            table, batch_get, ref, BatchGet, $crate::table::BatchGetReq, BatchGet, $crate::table::BatchGetResp, read;
            table, batch_write, ref, BatchWrite, $crate::table::BatchWriteReq, BatchWrite, $crate::table::BatchWriteResp, write;
            table, transact_write, ref, TransactWrite, $crate::table::TransactWriteReq, TransactWrite, $crate::table::TransactWriteResp, write;
            table, prepare_transact_item, ref, PrepareTransact, $crate::table::PrepareTransactReq, PrepareTransact, $crate::table::PrepareTransactResp, write;
            table, commit_transact, copy, CommitTransact, $crate::table::CommitTransactReq, Ack, (), write;
            table, abort_transact, copy, AbortTransact, $crate::table::AbortTransactReq, Ack, (), write;
            vector, vector_query, ref, VectorQuery, $crate::table::VectorQueryReq, VectorQuery, $crate::table::VectorQueryResp, vector_full;
            stream, poll_cdc, copy, PollCdc, $crate::table::PollCdcReq, PollCdc, $crate::table::PollCdcResp, read;
            table, table_metrics, val, GetMetrics, $crate::table::TableId, Metrics, $crate::table::TableMetricsSnapshot, read;
            vector, hybrid_query, ref, HybridQuery, $crate::table::HybridQueryReq, HybridQuery, $crate::table::HybridQueryResp, vector_nprobe;
            vector, multi_vector_query, ref, MultiVectorQuery, $crate::table::MultiVectorQueryReq, MultiVectorQuery, $crate::table::MultiVectorQueryResp, vector_none;
            stream, apply_gsi_batch, ref, ApplyGsiBatch, $crate::table::ApplyGsiBatchReq, Ack, (), write_gsi;
        }
    };
}
