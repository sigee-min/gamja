//! Table & Partition JSON-over-mTLS client methods and DTOs for `gamja-controller:7443`.

use crate::control::ControllerClient;
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, MAX_PARTITIONS_PER_TABLE, PartitionDirectorySnapshot,
    PartitionId, PartitionRange, TableGeneration, TableId, TableName, TableSchema,
    TableSchemaAuthority, TableSchemaUpdate, TableSpec, validate_table_selector,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Internal agent view. The ordinary directory decoder reads only the flattened cover.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PlatformDirectoryReply {
    #[serde(flatten)]
    pub directory: PartitionDirectorySnapshot,
    pub binding: contracts::table::PlatformTableIdRecord,
    pub groups: Vec<contracts::controller::ReplicaGroupRecord>,
}

pub const CREATE_BOUND_RAG_PATH: &str = "/v1/ctrl/tables/generation/bound/create";
pub const DROP_BOUND_RAG_PATH: &str = "/v1/ctrl/tables/generation/bound/drop";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBoundRagGeneration {
    pub policy_id: String,
    pub generation: u64,
    pub provider_fingerprint: String,
    pub schema: TableSpec,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DropBoundRagGeneration {
    pub policy_id: String,
    pub generation: u64,
}

/// The Agent's describe response includes the row from the same catalog snapshot.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RagTableReply {
    pub schema: TableSchema,
    pub directory: PartitionDirectorySnapshot,
    pub binding: Option<contracts::table::RagBinding>,
}

impl ControllerClient {
    pub fn create_bound_rag_generation(
        &self,
        req: &CreateBoundRagGeneration,
    ) -> Result<RagTableReply> {
        self.post_json(CREATE_BOUND_RAG_PATH, req, None)
    }
    pub fn drop_bound_rag_generation(&self, req: &DropBoundRagGeneration) -> Result<()> {
        self.post_json(DROP_BOUND_RAG_PATH, req, None)
    }
    pub fn describe_rag_table(&self, request: &DescribeTableRequest) -> Result<RagTableReply> {
        request.validate()?;
        self.query_json("/v1/ctrl/tables/describe", request, None)
    }
}

pub const TABLE_PUBLICATION_PATH: &str = "/v1/ctrl/tables/publication";

impl ControllerClient {
    /// The owner types live in stack, above the transport layer.
    pub fn table_publication<R: serde::de::DeserializeOwned>(
        &self,
        request: &impl Serialize,
    ) -> Result<R> {
        self.post_json(TABLE_PUBLICATION_PATH, request, None)
    }
}

const MAX_LIST_TABLES_LIMIT: usize = 256;

const fn default_initial_partitions() -> usize {
    1
}

const fn default_list_tables_limit() -> usize {
    100
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTableRequest {
    /// Id-less table definition; the controller catalog assigns the `TableId` (#889).
    pub spec: TableSpec,
    #[serde(default = "default_initial_partitions")]
    pub initial_partitions: usize,
}

impl CreateTableRequest {
    pub fn validate(&self) -> Result<()> {
        self.spec.validate()?;
        if self.initial_partitions == 0 || self.initial_partitions > MAX_PARTITIONS_PER_TABLE {
            return Err(Error::InvalidArgument(
                "initial_partitions must be within 1..=4096".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateTableReply {
    pub schema: TableSchema,
    pub directory: PartitionDirectorySnapshot,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeTableRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_id: Option<TableId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_name: Option<String>,
}

impl DescribeTableRequest {
    pub fn by_id(table_id: TableId) -> Self {
        Self {
            table_id: Some(table_id),
            table_name: None,
        }
    }

    pub fn by_name(table_name: impl Into<String>) -> Self {
        Self {
            table_id: None,
            table_name: Some(table_name.into()),
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_table_selector(self.table_id, self.table_name.as_deref())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DescribeTableReply {
    pub schema: TableSchema,
    pub directory: PartitionDirectorySnapshot,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListTablesScope {
    #[default]
    UserOnly,
    PlatformOnly,
    All,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListTablesRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_start_table_name: Option<String>,
    #[serde(default = "default_list_tables_limit")]
    pub limit: usize,
    #[serde(default)]
    pub scope: ListTablesScope,
}

impl Default for ListTablesRequest {
    fn default() -> Self {
        Self {
            exclusive_start_table_name: None,
            limit: default_list_tables_limit(),
            scope: ListTablesScope::UserOnly,
        }
    }
}

impl ListTablesRequest {
    pub fn validate(&self) -> Result<()> {
        if let Some(name) = &self.exclusive_start_table_name {
            TableName::validate_str(name)?;
        }
        if self.limit == 0 || self.limit > MAX_LIST_TABLES_LIMIT {
            return Err(Error::InvalidArgument(
                "list_tables limit must be within 1..=256".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListTablesReply {
    #[serde(default)]
    pub tables: Vec<TableSchema>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_evaluated_table_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteTableRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_id: Option<TableId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_name: Option<String>,
}

impl DeleteTableRequest {
    pub fn by_id(table_id: TableId) -> Self {
        Self {
            table_id: Some(table_id),
            table_name: None,
        }
    }

    pub fn by_name(table_name: impl Into<String>) -> Self {
        Self {
            table_id: None,
            table_name: Some(table_name.into()),
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_table_selector(self.table_id, self.table_name.as_deref())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteTableReply {
    pub deleted: bool,
    pub table_id: TableId,
    pub table_name: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableDirectoryRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_id: Option<TableId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_name: Option<String>,
}

impl TableDirectoryRequest {
    pub fn by_id(table_id: TableId) -> Self {
        Self {
            table_id: Some(table_id),
            table_name: None,
        }
    }

    pub fn by_name(table_name: impl Into<String>) -> Self {
        Self {
            table_id: None,
            table_name: Some(table_name.into()),
        }
    }

    pub fn validate(&self) -> Result<()> {
        validate_table_selector(self.table_id, self.table_name.as_deref())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitPartitionRequest {
    pub table_id: TableId,
    pub partition_id: PartitionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split_key: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_epoch: Option<u64>,
}

impl SplitPartitionRequest {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        self.partition_id.validate()?;
        if let Some(key) = &self.split_key
            && (key.is_empty() || key.len() > contracts::table::MAX_BOUNDARY_BYTES)
        {
            return Err(Error::InvalidArgument(
                "split_key must be within 1..=2048 bytes".into(),
            ));
        }
        if matches!(self.expected_epoch, Some(0)) {
            return Err(Error::InvalidArgument(
                "expected_epoch must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitPartitionReply {
    pub table_id: TableId,
    pub epoch: u64,
    pub split_key: Vec<u8>,
    pub lower_partition: PartitionRange,
    pub upper_partition: PartitionRange,
    pub directory: PartitionDirectorySnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateTableSchemaRequest {
    pub table_id: TableId,
    pub expected_schema_version: u64,
    pub update: TableSchemaUpdate,
}

impl UpdateTableSchemaRequest {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        match &self.update {
            TableSchemaUpdate::SetStreamSpecification(spec) => spec.validate(),
        }
    }
}

/// Internal generation-owner request to create an unbound hidden generation table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGenerationTableRequest {
    pub spec: TableSpec,
    pub generation: TableGeneration,
    #[serde(default = "default_initial_partitions")]
    pub initial_partitions: usize,
}

impl CreateGenerationTableRequest {
    pub fn validate(&self) -> Result<()> {
        self.spec.validate()?;
        self.generation.validate()?;
        if self.initial_partitions == 0 || self.initial_partitions > MAX_PARTITIONS_PER_TABLE {
            return Err(Error::InvalidArgument(
                "initial_partitions must be within 1..=4096".into(),
            ));
        }
        Ok(())
    }
}

/// Internal generation-owner CAS request swapping `table_name: expected_old_table_id -> new_table_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapTableGenerationRequest {
    pub table_name: String,
    pub expected_old_table_id: TableId,
    pub new_table_id: TableId,
}

impl SwapTableGenerationRequest {
    pub fn validate(&self) -> Result<()> {
        TableName::validate_str(&self.table_name)?;
        self.expected_old_table_id.validate()?;
        self.new_table_id.validate()?;
        if self.expected_old_table_id == self.new_table_id {
            return Err(Error::InvalidArgument(
                "generation swap requires distinct old and new TableIds".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwapTableGenerationReply {
    pub schema: TableSchema,
    pub directory: PartitionDirectorySnapshot,
    pub retired_table_id: TableId,
}

/// Internal generation-owner request to drop an unbound (staging or retired) generation table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DropGenerationTableRequest {
    pub table_id: TableId,
}

impl DropGenerationTableRequest {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DropGenerationTableReply {
    pub table_id: TableId,
    pub dropped: bool,
}

pub const CREATE_GENERATION_TABLE_PATH: &str = "/v1/ctrl/tables/generation/create";
pub const SWAP_TABLE_GENERATION_PATH: &str = "/v1/ctrl/tables/generation/swap";
pub const DROP_GENERATION_TABLE_PATH: &str = "/v1/ctrl/tables/generation/drop";
impl ControllerClient {
    pub fn update_table_schema(
        &self,
        req: &UpdateTableSchemaRequest,
    ) -> Result<DescribeTableReply> {
        req.validate()?;
        self.post_json("/v1/ctrl/tables/update", req, None)
    }

    pub fn create_table(&self, request: &CreateTableRequest) -> Result<CreateTableReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/tables/create", request, None)
    }

    pub fn describe_table(&self, request: &DescribeTableRequest) -> Result<DescribeTableReply> {
        let RagTableReply {
            schema, directory, ..
        } = self.describe_rag_table(request)?;
        Ok(DescribeTableReply { schema, directory })
    }

    pub fn list_tables(&self, request: &ListTablesRequest) -> Result<ListTablesReply> {
        request.validate()?;
        self.query_json("/v1/ctrl/tables/list", request, None)
    }

    pub fn delete_table(&self, request: &DeleteTableRequest) -> Result<DeleteTableReply> {
        request.validate()?;
        self.post_json("/v1/ctrl/tables/delete", request, None)
    }

    pub fn platform_directory(&self, id: TableId) -> Result<PlatformDirectoryReply> {
        id.validate()?;
        let reply: PlatformDirectoryReply = self.query_json(
            "/v1/ctrl/tables/directory",
            &TableDirectoryRequest::by_id(id),
            None,
        )?;
        reply.binding.validate()?;
        reply.directory.validate()?;
        if reply.directory.table_id != id || reply.binding.table_id() != id {
            return Err(Error::corruption("platform directory binding mismatch"));
        }
        let mut groups = std::collections::BTreeSet::new();
        for group in &reply.groups {
            if !group.is_quorum_group() || !groups.insert(group.group_id) {
                return Err(Error::resource_exhausted("platform placement unavailable"));
            }
        }
        if reply
            .directory
            .partitions
            .iter()
            .any(|p| p.epoch > reply.directory.epoch || !groups.remove(&p.group_id))
            || !groups.is_empty()
        {
            return Err(Error::resource_exhausted("platform placement unavailable"));
        }
        Ok(reply)
    }

    pub fn table_directory(
        &self,
        request: &TableDirectoryRequest,
    ) -> Result<PartitionDirectorySnapshot> {
        request.validate()?;
        self.query_json("/v1/ctrl/tables/directory", request, None)
    }

    pub fn split_partition(&self, request: &SplitPartitionRequest) -> Result<SplitPartitionReply> {
        request.validate()?;
        self.post_json(
            "/v1/ctrl/tables/split",
            request,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn compact_table_vectors(&self, request: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        request.validate()?;
        self.post_json(
            "/v1/ctrl/tables/compact",
            request,
            Some(Duration::from_secs(30)),
        )
    }

    pub fn create_generation_table(
        &self,
        request: &CreateGenerationTableRequest,
    ) -> Result<CreateTableReply> {
        request.validate()?;
        self.post_json(CREATE_GENERATION_TABLE_PATH, request, None)
    }

    pub fn swap_table_generation(
        &self,
        request: &SwapTableGenerationRequest,
    ) -> Result<SwapTableGenerationReply> {
        request.validate()?;
        self.post_json(SWAP_TABLE_GENERATION_PATH, request, None)
    }

    pub fn drop_generation_table(
        &self,
        request: &DropGenerationTableRequest,
    ) -> Result<DropGenerationTableReply> {
        request.validate()?;
        self.post_json(DROP_GENERATION_TABLE_PATH, request, None)
    }
}

impl TableSchemaAuthority for ControllerClient {
    fn resolve_user_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.describe_table(&DescribeTableRequest::by_name(name.as_str()))
            .map(|reply| reply.schema)
    }

    fn authorize_schema_install(&self, target: &TableSchema) -> Result<()> {
        // DescribeTable is linearizable: reject installs authorized after deletion.
        // Agents reconcile durable local routes if deletion commits after this read.
        let committed = self
            .describe_table(&DescribeTableRequest::by_id(target.id))?
            .schema;
        // An enable/view change can be one pending revision ahead of the
        // advertised catalog. A disable is committed to the catalog first.
        if target.schema_version > committed.schema_version.saturating_add(1) {
            return Err(Error::Conflict("uncommitted table schema revision".into()));
        }
        committed.validate_schema_revision(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::table::{AttributeType, KeyAttribute, KeySchema, TableOwnership};

    #[test]
    fn create_request_is_closed_and_carries_no_id() {
        let req = CreateTableRequest {
            spec: TableSpec {
                name: "orders".into(),
                ownership: TableOwnership::User,
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "pk".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: None,
                },
                lsis: Vec::new(),
                gsis: Vec::new(),
                vector_indexes: Vec::new(),
                sparse_indexes: Vec::new(),
                payload_indexes: Vec::new(),
                multi_vector_indexes: Vec::new(),
                ttl: None,
                throughput: Default::default(),
                created_at_ms: 1,
                incarnation: 1,
                stream_specification: None,
            },
            initial_partitions: 1,
        };
        req.validate().unwrap();
        let raw = serde_json::to_value(&req).unwrap();
        assert_eq!(
            serde_json::from_value::<CreateTableRequest>(raw.clone()).unwrap(),
            req
        );
        let mut legacy = raw.clone();
        legacy["schema"] = legacy["spec"].clone();
        assert!(serde_json::from_value::<CreateTableRequest>(legacy).is_err());
        for field in ["id", "table_id"] {
            let mut raw = raw.clone();
            raw["spec"][field] = 7.into();
            assert!(
                serde_json::from_value::<CreateTableRequest>(raw).is_err(),
                "spec.{field} must be rejected"
            );
        }
    }
}
