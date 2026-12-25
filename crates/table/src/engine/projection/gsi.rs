//! GSI ownership, query routing, and atomic secondary entry transitions.

use contracts::table::{
    BranchGsiReply, BranchGsiRequest, Item, KeyScalar, PartitionDirectorySnapshot, PartitionRange,
    ReplicaGroupId, TableId, TableKey, TablePort, TableSchema,
};
use model::Result;
use std::sync::Arc;

/// The first key selects the local owner. Branch deltas follow base ownership.
#[derive(Clone, Copy)]
pub enum GsiOwner<'a> {
    Group(ReplicaGroupId),
    Base(&'a TableKey),
    Index(&'a str, &'a KeyScalar),
}

impl GsiOwner<'_> {
    pub fn locate(self, directory: &PartitionDirectorySnapshot) -> Result<&PartitionRange> {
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

pub trait GsiResolver: Send + Sync {
    fn begin(
        &self,
        table: TableId,
        owner: GsiOwner<'_>,
        branch_query: bool,
    ) -> Result<PartitionDirectorySnapshot>;
    fn remote(&self, range: &PartitionRange) -> Result<Option<Arc<dyn TablePort>>>;
    fn branch_call(
        &self,
        owner: &PartitionRange,
        request: &BranchGsiRequest,
        local: &dyn Fn() -> Result<BranchGsiReply>,
    ) -> Result<BranchGsiReply>;
    fn revalidate(&self, dir: &PartitionDirectorySnapshot) -> Result<()>;
}

/// One placement snapshot across all batches, including empty pages.
pub(in crate::engine) struct GsiPage<'a> {
    pub dir: PartitionDirectorySnapshot,
    pub router: Option<&'a dyn GsiResolver>,
}
impl GsiPage<'_> {
    pub fn revalidate(&self) -> Result<()> {
        self.router.map_or(Ok(()), |r| r.revalidate(&self.dir))
    }
}
impl crate::engine::TableEngine {
    pub(in crate::engine) fn gsi_route(
        &self,
        schema: &TableSchema,
        owner: GsiOwner<'_>,
        branch_query: bool,
    ) -> Result<GsiPage<'_>> {
        // Platform indexes share the base row's transaction and placement.
        let router = self
            .gsi_resolver
            .as_deref()
            .filter(|_| schema.has_async_gsi());
        let dir = match router {
            Some(r) => r.begin(schema.id, owner, branch_query)?,
            None => self.single_partition_directory(schema.id),
        };
        Ok(GsiPage { dir, router })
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
