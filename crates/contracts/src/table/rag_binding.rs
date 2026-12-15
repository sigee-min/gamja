//! Controller-owned generation binding. Shard catalogs are projections of this row.
use super::{TableGeneration, TableId};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RagGeneration {
    pub generation: u64,
    pub table_id: TableId,
    pub provider_fingerprint: String,
    pub activated_at_ms: Option<u64>,
}

impl RagGeneration {
    pub fn metadata(&self) -> TableGeneration {
        TableGeneration {
            n: self.generation,
            provider_fingerprint: self.provider_fingerprint.clone(),
            activated_at_ms: self.activated_at_ms,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RagBinding {
    pub policy_id: String,
    pub table_name: String,
    pub active: RagGeneration,
    pub pending: Option<RagGeneration>,
    pub retiring: Option<RagGeneration>,
}

impl RagBinding {
    pub fn slots(&self) -> impl Iterator<Item = &RagGeneration> {
        std::iter::once(&self.active)
            .chain(&self.pending)
            .chain(&self.retiring)
    }
}
