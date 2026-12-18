//! Batch, transaction, vector search, metrics, and CDC stream DTOs for Table RPCs.

use super::{
    ensure,
    expr::{
        ConditionExpr, FilterExpr, UpdateExpr, validate_attr_names_map, validate_projection_opt,
    },
    invalid,
    item::{AttributeValue, Item, MAX_ITEM_BYTES, TableKey, validate_item_with_limit},
    schema::{MAX_VECTOR_DIMENSION, PartitionId, TableId, validate_dynamo_identifier},
};
use crate::{binary_serde::skip_none_in_human_readable as skip_none, serde_defaults::default_true};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

pub const MAX_BATCH_GET_ITEMS: usize = 100;
pub const MAX_BATCH_WRITE_ITEMS: usize = 25;
pub const MAX_TRANSACT_WRITE_ITEMS: usize = 100;
pub const MAX_REQ_TOKEN_BYTES: usize = 64;
pub const MAX_VECTOR_TOP_K: usize = 1024;
pub const MAX_VECTOR_NPROBE: usize = 1024;
pub const MAX_VECTOR_OVERSAMPLE: usize = 64;
pub const MAX_CDC_POLL_LIMIT: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TransactId(pub [u8; 16]);

impl TransactId {
    fn from_hash(parts: &[&[u8]]) -> Self {
        let hash = model::ChunkId::from_parts(parts.iter().copied()).0;
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&hash[..16]);
        if raw == [0; 16] {
            raw[0] = 1;
        }
        Self(raw)
    }

    #[cfg(feature = "object")]
    pub fn random() -> Result<Self> {
        let mut raw = [0u8; 16];
        getrandom::fill(&mut raw).map_err(Error::backend)?;
        if raw == [0; 16] {
            raw[0] = 1;
        }
        Ok(Self(raw))
    }

    /// The token selects one decision row regardless of payload or placement.
    pub fn from_client_token(token: &str) -> Self {
        Self::from_token_and_digest(
            "client-token",
            model::ChunkId::from_bytes(token.as_bytes()).0,
        )
    }

    pub fn from_token_and_digest(token: &str, req_digest: [u8; 32]) -> Self {
        let tb = token.as_bytes();
        Self::from_hash(&[
            b"gamja/table/2pc/base_tx/v1",
            &(tb.len() as u32).to_be_bytes(),
            tb,
            &req_digest,
        ])
    }

    pub fn derive_sub_tx_id(self, index: usize) -> Self {
        Self::from_hash(&[
            b"gamja/table/2pc/sub_tx/v1",
            &self.0,
            &(index as u64).to_be_bytes(),
        ])
    }

    pub fn validate(self) -> Result<()> {
        ensure(self.0 != [0; 16], "transaction ID must be nonzero")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BatchGetTableKeys {
    pub table_id: TableId,
    pub keys: Vec<TableKey>,
    pub consistent_read: bool,
    pub projection_expr: Option<String>,
    pub expr_attr_names: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchGetReq {
    /// A router's reserved child frame, including headers and deferred keys.
    /// A child may yield its entire suffix to request more credit from the parent.
    pub page_bytes: Option<u32>,
    pub tables: Vec<BatchGetTableKeys>,
}

impl BatchGetReq {
    pub fn validate(&self) -> Result<()> {
        ensure(
            self.tables.len() <= MAX_BATCH_GET_ITEMS,
            "too many batch get tables",
        )?;
        let mut total = 0usize;
        for entry in &self.tables {
            entry.table_id.validate()?;
            validate_projection_opt(entry.projection_expr.as_deref())?;
            validate_attr_names_map(&entry.expr_attr_names)?;
            entry.keys.iter().try_for_each(TableKey::validate)?;
            total = total
                .checked_add(entry.keys.len())
                .filter(|&n| n <= MAX_BATCH_GET_ITEMS)
                .ok_or_else(|| invalid("batch get exceeds 100 total requested keys"))?;
        }
        ensure(total > 0, "batch get must request at least 1 key")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchGetTableItems {
    pub table_id: TableId,
    pub items: Vec<Item>,
    /// Remaining request suffix. Retry with the original projection and consistency.
    pub unprocessed_keys: Vec<TableKey>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchGetResp {
    pub tables: Vec<BatchGetTableItems>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BatchWriteOp {
    Put(Item),
    Delete(TableKey),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchWriteTableOps {
    pub table_id: TableId,
    pub ops: Vec<BatchWriteOp>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchWriteReq {
    pub tables: Vec<BatchWriteTableOps>,
}

impl BatchWriteOp {
    pub fn validate_with_limit(&self, limit: usize) -> Result<()> {
        match self {
            Self::Put(item) => validate_item_with_limit(item, limit),
            Self::Delete(key) => key.validate(),
        }
    }
}

impl BatchWriteReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.validate_structure()?;
        for op in self.tables.iter().flat_map(|entry| &entry.ops) {
            op.validate_with_limit(max_item_bytes)?;
        }
        Ok(())
    }

    pub fn validate_structure(&self) -> Result<()> {
        let mut total = 0usize;
        for entry in &self.tables {
            entry.table_id.validate()?;
            total = total
                .checked_add(entry.ops.len())
                .filter(|&n| n <= MAX_BATCH_WRITE_ITEMS)
                .ok_or_else(|| invalid("batch write exceeds 25 total operations"))?;
        }
        ensure(total > 0, "batch write must contain at least 1 operation")
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BatchWriteResp {
    pub unprocessed: Vec<BatchWriteTableOps>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum TransactWriteAction {
    ConditionCheck {
        table_id: TableId,
        key: TableKey,
        condition: ConditionExpr,
    },
    Put {
        table_id: TableId,
        item: Item,
        condition: Option<ConditionExpr>,
    },
    Update {
        table_id: TableId,
        key: TableKey,
        update: UpdateExpr,
        condition: Option<ConditionExpr>,
    },
    Delete {
        table_id: TableId,
        key: TableKey,
        condition: Option<ConditionExpr>,
    },
}

impl TransactWriteAction {
    /// Returns the target [`TableId`] for any transactional write action variant.
    #[inline]
    pub const fn table_id(&self) -> TableId {
        match self {
            Self::ConditionCheck { table_id, .. }
            | Self::Put { table_id, .. }
            | Self::Update { table_id, .. }
            | Self::Delete { table_id, .. } => *table_id,
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.table_id().validate()?;
        let cond = match self {
            Self::ConditionCheck { key, condition, .. } => {
                key.validate()?;
                Some(condition)
            }
            Self::Put {
                item, condition, ..
            } => {
                validate_item_with_limit(item, max_item_bytes)?;
                condition.as_ref()
            }
            Self::Update {
                key,
                update,
                condition,
                ..
            } => {
                key.validate()?;
                update.validate_with_limit(max_item_bytes)?;
                condition.as_ref()
            }
            Self::Delete { key, condition, .. } => {
                key.validate()?;
                condition.as_ref()
            }
        };
        cond.map_or(Ok(()), |c| c.validate_with_limit(max_item_bytes))
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TransactWriteReq {
    pub client_request_token: Option<String>,
    /// Prepare jobs and retries share each immutable action with this request.
    pub items: Vec<Arc<TransactWriteAction>>,
}

impl TransactWriteReq {
    /// Move a batch of owned actions into a request without a client token.
    pub fn untokenized(actions: Vec<TransactWriteAction>) -> Self {
        Self {
            client_request_token: None,
            items: actions.into_iter().map(Arc::new).collect(),
        }
    }

    /// Check a live binding after its owner has evaluated retention.
    pub fn check_token_digest(stored: &[u8; 32], requested: &[u8; 32]) -> Result<()> {
        if stored != requested {
            return Err(super::TableConflict::ClientRequestTokenReused.into());
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        if let Some(token) = &self.client_request_token {
            ensure(
                (1..=MAX_REQ_TOKEN_BYTES).contains(&token.len()),
                "client request token must be 1..=64 bytes",
            )?;
        }
        ensure(
            (1..=MAX_TRANSACT_WRITE_ITEMS).contains(&self.items.len()),
            "transact write must contain 1..=100 items",
        )?;
        self.items
            .iter()
            .try_for_each(|a| a.validate_with_limit(max_item_bytes))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactWriteResp {
    pub committed_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PrepareTransactReq {
    pub decision_id: super::decision::DecisionId,
    pub tx_id: TransactId,
    pub partition_id: PartitionId,
    pub action: Arc<TransactWriteAction>,
}

impl PrepareTransactReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.decision_id.transaction.validate()?;
        self.tx_id.validate()?;
        self.partition_id.validate()?;
        self.action.validate_with_limit(max_item_bytes)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareTransactResp {
    pub prepared: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitTransactReq {
    pub decision_id: super::decision::DecisionId,
    pub table_id: TableId,
    pub tx_id: TransactId,
    pub partition_id: PartitionId,
}

impl CommitTransactReq {
    pub fn validate(&self) -> Result<()> {
        self.decision_id.transaction.validate()?;
        self.table_id.validate()?;
        self.tx_id.validate()?;
        self.partition_id.validate()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbortTransactReq {
    pub decision_id: super::decision::DecisionId,
    pub table_id: TableId,
    pub tx_id: TransactId,
    pub partition_id: PartitionId,
}

impl AbortTransactReq {
    pub fn validate(&self) -> Result<()> {
        self.decision_id.transaction.validate()?;
        self.table_id.validate()?;
        self.tx_id.validate()?;
        self.partition_id.validate()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VectorQueryReq {
    pub table_id: TableId,
    pub index_name: String,
    pub partition_key: Option<AttributeValue>,
    pub vector: Vec<f32>,
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub top_k: usize,
    #[serde(with = "crate::binary_serde::opt_usize_u32")]
    pub nprobe: Option<usize>,
    #[serde(with = "crate::binary_serde::opt_usize_u32")]
    pub oversample: Option<usize>,
    pub filter: Option<FilterExpr>,
    pub consistent_read: bool,
    pub include_vector: bool,
    #[serde(default = "default_true")]
    pub include_item: bool,
}

impl VectorQueryReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        validate_dynamo_identifier(
            &self.index_name,
            "vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        self.partition_key
            .as_ref()
            .map_or(Ok(()), AttributeValue::validate)?;
        validate_dense_query_vec(
            &self.vector,
            "query vector dimension must be within 1..=16384",
            "query vector must contain only finite f32 values",
        )?;
        validate_vector_search_bounds(self.top_k, self.nprobe)?;
        if let Some(oversample) = self.oversample {
            ensure(
                (1..=MAX_VECTOR_OVERSAMPLE).contains(&oversample),
                "oversample factor must be within 1..=64",
            )?;
        }
        self.filter.as_ref().map_or(Ok(()), FilterExpr::validate)
    }
}

pub(super) fn validate_dense_query_vec(
    vec: &[f32],
    dim_err: &'static str,
    finite_err: &'static str,
) -> Result<()> {
    ensure(
        (1..=MAX_VECTOR_DIMENSION as usize).contains(&vec.len()),
        dim_err,
    )?;
    ensure(vec.iter().all(|x| x.is_finite()), finite_err)
}

pub(super) fn validate_vector_search_bounds(top_k: usize, nprobe: Option<usize>) -> Result<()> {
    ensure(
        (1..=MAX_VECTOR_TOP_K).contains(&top_k),
        "top_k must be within 1..=1024",
    )?;
    if let Some(nprobe) = nprobe {
        ensure(
            (1..=MAX_VECTOR_NPROBE).contains(&nprobe),
            "nprobe must be within 1..=1024",
        )?;
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VectorSearchHit {
    pub key: TableKey,
    pub item: Option<Item>,
    pub score: f32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VectorQueryResp {
    pub hits: Vec<VectorSearchHit>,
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub probed_lists: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactVectorsReq {
    pub table_id: TableId,
    pub index_name: String,
    pub partition_id: Option<PartitionId>,
}

impl CompactVectorsReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        validate_dynamo_identifier(
            &self.index_name,
            "vector index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        if let Some(pid) = self.partition_id {
            pid.validate()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactVectorsResp {
    pub compacted_vectors: u64,
    pub segment_bytes: u64,
}

pub use crate::ops::table_telemetry::TableMetricsSnapshot;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CdcEventKind {
    Insert,
    Modify,
    Remove,
}

/// Ordered change-data-capture stream event emitted on table item mutations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TableStreamRecord {
    pub table_id: TableId,
    pub partition_id: PartitionId,
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub kind: CdcEventKind,
    pub key: TableKey,
    pub old_image: Option<Item>,
    pub new_image: Option<Item>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PollCdcReq {
    pub table_id: TableId,
    pub partition_id: PartitionId,
    pub after_sequence: u64,
    #[serde(with = "crate::binary_serde::usize_u32")]
    pub limit: usize,
}

impl PollCdcReq {
    pub fn validate(&self) -> Result<()> {
        self.table_id.validate()?;
        self.partition_id.validate()?;
        ensure(
            (1..=MAX_CDC_POLL_LIMIT).contains(&self.limit),
            "poll_cdc limit must be within 1..=1024",
        )
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PollCdcResp {
    pub records: Vec<TableStreamRecord>,
    pub high_watermark: u64,
    #[serde(default)]
    pub stream_generations: Vec<crate::table::schema::StreamGeneration>,
}

/// Optional branch & point-in-time selector wrapping a table RPC request.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableBranchContext {
    #[serde(default, skip_serializing_if = "skip_none")]
    pub branch_name: Option<String>,
    #[serde(default, skip_serializing_if = "skip_none")]
    pub as_of_ms: Option<u64>,
}
