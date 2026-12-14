//! GSI ownership, query routing, and atomic secondary entry transitions.

use contracts::table::{Item, KeyScalar, TableId, TableKey, TableSchema};
use model::Result;

/// The first key selects the local owner. Branch overlays cannot span owners.
#[derive(Clone, Copy)]
pub enum GsiOwner<'a> {
    Base(&'a TableKey),
    Index(&'a str, &'a KeyScalar),
}

impl GsiOwner<'_> {
    pub fn locate(
        self,
        directory: &contracts::table::PartitionDirectorySnapshot,
    ) -> Result<&contracts::table::PartitionRange> {
        match self {
            Self::Base(key) => directory.locate(&key.encode_partition_key()?),
            Self::Index(index, pk) => directory.locate_gsi(index, &pk.encode_order_key()?),
        }
    }
}

/// A page pins one routing view across all batches, including empty results.
pub trait GsiResolver: Send + Sync {
    fn begin(&self, table: TableId, owner: GsiOwner<'_>) -> Result<Box<dyn GsiPage + '_>>;
}

pub struct GsiCandidate {
    pub index: TableKey,
    pub base: TableKey,
}

pub trait GsiPage {
    /// Remote main batch reads cannot observe a branch snapshot.
    fn require_branch_local(&self, owner: GsiOwner<'_>) -> Result<()>;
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
    fn begin(&self, _: TableId, _: GsiOwner<'_>) -> Result<Box<dyn GsiPage + '_>> {
        Ok(Box::new(Self))
    }
}

impl GsiPage for LocalGsiResolver {
    fn require_branch_local(&self, _: GsiOwner<'_>) -> Result<()> {
        Ok(())
    }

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

impl crate::engine::TableEngine {
    pub(in crate::engine) fn gsi_route(
        &self,
        schema: &TableSchema,
        owner: GsiOwner<'_>,
    ) -> Result<Box<dyn GsiPage + '_>> {
        // Platform indexes share the base row's transaction and placement.
        let resolver = if crate::engine::cdc_gate::has_async_gsi(schema) {
            self.gsi_resolver.as_ref()
        } else {
            &LocalGsiResolver
        };
        resolver.begin(schema.id, owner)
    }
}

/// One synchronous transition for platform and branch indexes. Validate both
/// destinations before staging a move, and refresh projections even on key ties.
pub(in crate::engine) fn project_gsi_entries(
    schema: &TableSchema,
    key: &TableKey,
    old: Option<&Item>,
    new: Option<&Item>,
    check: impl Fn(GsiOwner<'_>) -> Result<()>,
    mut stage: impl FnMut(Vec<u8>, Option<Vec<u8>>) -> Result<()>,
) -> Result<()> {
    use crate::{engine::codec::encode_lsi_value_with_limit, keys};
    for gsi in &schema.gsis {
        let id = keys::deterministic_index_id(&gsi.name);
        let physical = |item: Option<&Item>| -> Result<Option<Vec<u8>>> {
            let Some(item) = item else { return Ok(None) };
            let Some((pk, sk)) = super::extract_gsi_keys(item, gsi)? else {
                return Ok(None);
            };
            check(GsiOwner::Index(&gsi.name, &pk))?;
            keys::gsi_key(schema.id, id, &pk, sk.as_ref(), key).map(Some)
        };
        let old_key = physical(old)?;
        let new_key = physical(new)?;
        if let Some(previous) = old_key
            && new_key.as_ref() != Some(&previous)
        {
            stage(previous, None)?;
        }
        if let (Some(next), Some(item)) = (new_key, new) {
            let projected = super::project_gsi_item(item, schema, gsi);
            stage(
                next,
                Some(encode_lsi_value_with_limit(
                    &projected,
                    schema.max_item_bytes(),
                )?),
            )?;
        }
    }
    Ok(())
}
