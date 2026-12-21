//! Hexagonal ports for table CRUD/transactions, vector search, partition routing, and CDC.

use super::{
    expr::{
        BatchGetResp, CompactVectorsReq, CompactVectorsResp, GetItemReq, GetItemResp, PutItemReq,
        QueryReq, QueryResp, TransactWriteReq,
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
    crate::for_each_table_port_op!(decl, table);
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
    crate::for_each_table_port_op!(decl, scan);

    /// Returns a view of this scan port that fences scans against the given
    /// `(TableId, incarnation_fingerprint)` pairs.
    fn with_schema_fences(&self, _fences: &[(TableId, u64)]) -> Option<Arc<dyn TableScanPort>> {
        None
    }
}

/// Vector index search, hybrid sparse+dense search, multi-vector search, and segment compaction port.
pub trait VectorSearchPort: Send + Sync {
    crate::for_each_table_port_op!(decl, vector);
    fn compact_vectors(&self, req: &CompactVectorsReq) -> Result<CompactVectorsResp>;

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
    crate::for_each_table_port_op!(decl, stream);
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
