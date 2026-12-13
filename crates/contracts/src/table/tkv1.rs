//! Re-exports of the canonical [`crate::storage`] `TKV1` binary batch codec SSOT for `table` callers.

use crate::auto_rag::{
    AUTO_RAG_CREATION_PREFIX, AUTO_RAG_DIRTY_PREFIX, AUTO_RAG_DLQ_PREFIX, AUTO_RAG_DOC_PREFIX,
    AUTO_RAG_IDX_PREFIX, AUTO_RAG_JOB_PREFIX, AUTO_RAG_POLICY_PREFIX, AUTO_RAG_PUBLICATION_PREFIX,
    AUTO_RAG_STATS_PREFIX, bucket::AUTO_RAG_DISABLED_RESERVATION_PREFIX,
};

pub use crate::storage::{
    KvBatchOp as TableKvOp, OwnedKvBatchOp as OwnedTableKvOp, TKV1_OP_DELETE, TKV1_OP_PUT,
    Tkv1Limits, decode_tkv1_ops, decode_tkv1_owned, decode_tkv1_with, encode_tkv1_ops,
    encode_tkv1_owned,
};

/// Returns `true` when `key` belongs to one of the Auto-RAG metadata/index/DLQ/job keyspaces.
pub fn is_auto_rag_kv_key(key: &[u8]) -> bool {
    key.starts_with(AUTO_RAG_POLICY_PREFIX)
        || key.starts_with(AUTO_RAG_STATS_PREFIX)
        || key.starts_with(AUTO_RAG_PUBLICATION_PREFIX)
        || key.starts_with(AUTO_RAG_IDX_PREFIX)
        || key.starts_with(AUTO_RAG_DLQ_PREFIX)
        || key.starts_with(AUTO_RAG_JOB_PREFIX)
        || key.starts_with(AUTO_RAG_CREATION_PREFIX)
        || key.starts_with(AUTO_RAG_DISABLED_RESERVATION_PREFIX)
        || key.starts_with(AUTO_RAG_DOC_PREFIX)
        || key.starts_with(AUTO_RAG_DIRTY_PREFIX)
}
