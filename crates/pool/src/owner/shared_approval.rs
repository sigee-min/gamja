//! Durable, exclusive binding of the common approval journal to a Pool root.
use super::{
    Pool,
    format::{self, FORMAT_KEY},
};
use crate::approval::Shared;
use model::{Error, Result};
use std::{path::PathBuf, sync::Arc};
use volume::{
    Address, Limits, Store,
    device::Group,
    journal::{Shard, approval::Checkpoint},
    page::PageRead,
    tree::Tree,
};

const BINDING: &[u8] = b"\x80pool/shared-approval-instance";
const SHARDS: [u16; 2] = [0, 1];

fn decode_binding(bytes: &[u8]) -> Result<u128> {
    let bytes: &[u8; 16] = bytes.try_into().map_err(|_| invalid_binding())?;
    let instance = u128::from_be_bytes(*bytes);
    if instance == 0 {
        return Err(invalid_binding());
    }
    Ok(instance)
}

/// Owns the bound backend and its recovered execution state together.
pub struct SharedPool<D, const SLOTS: usize> {
    pub(crate) pool: Pool,
    pub(crate) shared: Shared<D, SLOTS>,
}

impl<D, const SLOTS: usize> SharedPool<D, SLOTS> {
    pub fn id(&self) -> [u8; 16] {
        self.pool.id()
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    pub fn checkpoint(&self, maximum: usize) -> Result<Checkpoint> {
        self.shared.checkpoint(&self.pool, maximum)
    }

    pub fn drain_for_maintenance(&mut self, timeout: std::time::Duration) -> Result<u64> {
        self.shared.executor.drain(timeout)
    }
}

impl Pool {
    /// Validate the Pool format and shared approval binding in a committed root.
    /// The reader needs only immutable B-tree pages and never opens the serving store.
    pub fn check_committed_shared_binding(root: Address, reader: &impl PageRead) -> Result<()> {
        let tree = Tree::new(Some(root));
        format::check(tree.get(reader, FORMAT_KEY)?.as_deref())?;
        let binding = tree.get(reader, BINDING)?.ok_or_else(|| {
            Error::Corruption("Pool has no committed shared approval binding".into())
        })?;
        decode_binding(&binding)?;
        Ok(())
    }

    pub(crate) fn has_shared_binding_in(store: &Store) -> Result<bool> {
        Ok(store.get(BINDING)?.is_some())
    }

    pub(crate) fn bind_to_shared(&self) -> Result<[Shard; 2]> {
        if Shard::has_binding(&self.store, SHARDS[0])?
            || Shard::has_binding(&self.store, SHARDS[1])?
        {
            return Err(Error::Conflict(
                "Pool already has existing approval shard bindings".into(),
            ));
        }
        Shard::create_embedded_pair_with_binding(
            self.store.block_container(),
            self.store.clone(),
            SHARDS,
            |tx, instance| {
                format::check(tx.get(FORMAT_KEY)?.as_deref())?;
                if tx.get(BINDING)?.is_some() {
                    return Err(Error::Conflict("shared approval binding changed".into()));
                }
                tx.put(BINDING, &instance.to_be_bytes())
            },
        )
    }

    /// Open and replay a Pool with its committed shared approval binding.
    pub fn open_shared<D, const SLOTS: usize>(
        paths: &[PathBuf],
        limits: Limits,
    ) -> Result<SharedPool<D, SLOTS>> {
        let store = Self::open_store(Group::open(paths)?, limits)?;
        super::lifecycle::approve_store_backings(&store)?;
        Self::open_bound_shared(store)
    }

    pub(crate) fn open_bound_shared<D, const SLOTS: usize>(
        store: Arc<Store>,
    ) -> Result<SharedPool<D, SLOTS>> {
        Self::open_bound_shared_with_fabric(store, None)
    }

    pub fn open_bound_shared_with_fabric<D, const SLOTS: usize>(
        store: Arc<Store>,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<SharedPool<D, SLOTS>> {
        if !Self::has_shared_binding_in(&store)? {
            return Err(Error::Conflict(
                "Pool has no shared approval binding".into(),
            ));
        }
        let pool = Self::from_open_store_with_slab(store, fabric)?;
        let instance = pool.shared_binding()?;
        let shared = Shared::recover(&pool, pool.open_shared_lanes(instance)?)?;
        Ok(SharedPool { pool, shared })
    }

    pub(crate) fn shared_binding(&self) -> Result<u128> {
        let value = self.store.get(BINDING)?.ok_or_else(invalid_binding)?;
        decode_binding(&value)
    }

    fn open_shared_lanes(&self, _instance: u128) -> Result<[Shard; 2]> {
        let container = self.store.block_container();
        Ok([
            Shard::open_embedded(container, self.store.clone(), SHARDS[0], true)?,
            Shard::open_embedded(container, self.store.clone(), SHARDS[1], true)?,
        ])
    }

    pub(crate) fn open_settled_lanes(&self, _instance: u128) -> Result<[Shard; 2]> {
        let container = self.store.block_container();
        Ok([
            Shard::open_embedded(container, self.store.clone(), SHARDS[0], false)?,
            Shard::open_embedded(container, self.store.clone(), SHARDS[1], false)?,
        ])
    }
}

fn invalid_binding() -> Error {
    Error::Corruption("invalid shared approval instance binding".into())
}

