//! GSI ownership, query routing, and atomic secondary entry transitions.

use contracts::table::{
    BranchGsiReply, BranchGsiRequest, Item, KeyScalar, PartitionDirectorySnapshot, ReplicaGroupId,
    TableId, TableKey, TableSchema,
};
use model::Result;

/// The first key selects the local owner. Branch deltas follow base ownership.
#[derive(Clone, Copy)]
pub enum GsiOwner<'a> {
    Group(ReplicaGroupId),
    Base(&'a TableKey),
    Index(&'a str, &'a KeyScalar),
}

impl GsiOwner<'_> {
    pub fn locate(
        self,
        directory: &contracts::table::PartitionDirectorySnapshot,
    ) -> Result<&contracts::table::PartitionRange> {
        match self {
            Self::Group(group) => directory
                .partitions
                .iter()
                .find(|p| p.group_id == group)
                .ok_or(model::Error::NotFound),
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
    fn epoch(&self) -> u64;
    fn branch_directory(
        &self,
        engine: &crate::engine::TableEngine,
        table: TableId,
    ) -> Result<PartitionDirectorySnapshot>;
    fn branch_call(
        &self,
        request: &BranchGsiRequest,
        local: &dyn Fn() -> Result<BranchGsiReply>,
    ) -> Result<BranchGsiReply>;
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
    fn epoch(&self) -> u64 {
        1
    }
    fn branch_directory(
        &self,
        engine: &crate::engine::TableEngine,
        table: TableId,
    ) -> Result<PartitionDirectorySnapshot> {
        contracts::table::PartitionDirectoryPort::get_directory(engine, table)
    }
    fn branch_call(
        &self,
        _: &BranchGsiRequest,
        local: &dyn Fn() -> Result<BranchGsiReply>,
    ) -> Result<BranchGsiReply> {
        local()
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

/// One synchronous transition for platform and branch indexes. Refresh projections even on key ties.
pub(in crate::engine) fn project_gsi_entries(
    schema: &TableSchema,
    key: &TableKey,
    old: Option<&Item>,
    new: Option<&Item>,
    mut stage: impl FnMut(Vec<u8>, Option<Vec<u8>>) -> Result<()>,
) -> Result<()> {
    use crate::{engine::codec::encode_lsi_value_with_limit, keys};
    for gsi in &schema.gsis {
        let id = keys::deterministic_index_id(&gsi.name);
        let physical = |(pk, sk): (KeyScalar, Option<KeyScalar>)| {
            keys::gsi_key(schema.id, id, &pk, sk.as_ref(), key)
        };
        // Rows predating the index can have incompatible attributes. They
        // never had a valid membership. Physical encoding errors still fail.
        let old_keys = match old
            .map(|item| super::extract_gsi_keys(item, gsi))
            .transpose()
        {
            Err(model::Error::InvalidArgument(_)) => None,
            result => result?.flatten(),
        };
        let old_key = old_keys.map(physical).transpose()?;
        let new_key = new
            .map(|item| super::extract_gsi_keys(item, gsi))
            .transpose()?
            .flatten()
            .map(physical)
            .transpose()?;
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
