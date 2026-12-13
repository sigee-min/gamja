//! Read-side boundary between GSI discovery and base-row ownership.

use contracts::table::{Item, KeyScalar, TableId, TableKey, TableSchema};
use model::Result;

/// A page pins one routing view across all batches, including empty results.
pub trait GsiResolver: Send + Sync {
    fn begin(&self, table: TableId, index: &str, pk: &KeyScalar) -> Result<Box<dyn GsiPage + '_>>;
}

pub struct GsiCandidate {
    pub index: TableKey,
    pub base: TableKey,
}

pub trait GsiPage {
    /// Results are aligned to the original scanner ordinals. Only confirmed misses are None.
    fn resolve(
        &self,
        schema: &TableSchema,
        candidates: &[GsiCandidate],
        local: &dyn Fn(&TableKey) -> Result<Option<Item>>,
    ) -> Result<Vec<Option<Item>>>;
    fn revalidate(&self) -> Result<()>;
}

pub struct LocalGsiResolver;

impl GsiResolver for LocalGsiResolver {
    fn begin(&self, _: TableId, _: &str, _: &KeyScalar) -> Result<Box<dyn GsiPage + '_>> {
        Ok(Box::new(Self))
    }
}

impl GsiPage for LocalGsiResolver {
    fn resolve(
        &self,
        _: &TableSchema,
        candidates: &[GsiCandidate],
        local: &dyn Fn(&TableKey) -> Result<Option<Item>>,
    ) -> Result<Vec<Option<Item>>> {
        candidates
            .iter()
            .map(|candidate| local(&candidate.base))
            .collect()
    }

    fn revalidate(&self) -> Result<()> {
        Ok(())
    }
}
