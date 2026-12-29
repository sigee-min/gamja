//! Bounded in-memory capacity accounting and tombstone index synchronized with
//! [`PlatformTableCsiStore`] under the single CSI controller ledger lock.

use super::{
    super::store::{
        DELETED_TOMBSTONE_TTL_MS, MAX_DELETED_TOMBSTONES, Phase, PlatformTableCsiStore, Volume,
        select_tombstones_to_purge,
    },
    Control,
};
use contracts::routing::ShardId;
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug)]
struct Tombstone {
    deleted_at_ms: u64,
    lanes: usize,
}

struct AccountingPlan {
    next_allocs: Option<Vec<(String, u64)>>,
    updated_pools: Vec<(String, u64)>,
}

/// Synchronized wrapper over [`PlatformTableCsiStore`] that maintains O(1)
/// per-pool reserved bytes, active volume count, and a bounded deleted
/// tombstone index without full table or witness scans during admission.
pub(super) struct Ledger {
    store: PlatformTableCsiStore,
    volumes: BTreeMap<String, Vec<(String, u64)>>,
    pool_used: BTreeMap<String, u64>,
    tombstones: BTreeMap<String, Tombstone>,
    dirty: BTreeSet<String>,
}

impl Ledger {
    /// Reconcile durable CSI state once at controller startup/restart:
    /// purge expired/overflow tombstones, validate all active routes and
    /// owner-publication witnesses via [`PlatformTableCsiStore::visit`], and
    /// populate the bounded in-memory capacity & tombstone ledgers.
    pub(super) fn open(
        store: PlatformTableCsiStore,
        mut on_active: impl FnMut(&Volume) -> Result<()>,
    ) -> Result<Self> {
        store.purge_deleted(
            model::time::now_ms(),
            DELETED_TOMBSTONE_TTL_MS,
            MAX_DELETED_TOMBSTONES,
        )?;
        let mut ledger = Self {
            store,
            volumes: BTreeMap::new(),
            pool_used: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            dirty: BTreeSet::new(),
        };
        let mut loaded = Vec::new();
        ledger.store.visit(|volume| {
            if volume.phase != Phase::Deleted {
                on_active(&volume)?;
            }
            loaded.push(volume);
            Ok(())
        })?;
        for volume in &loaded {
            let next_allocs = Self::volume_allocations(volume)?;
            let plan = ledger.plan_accounting(&volume.id, next_allocs)?;
            ledger.commit_accounting(&volume.id, plan, Self::record_tombstone(volume));
        }
        Ok(ledger)
    }

    pub(super) fn find(&mut self, id: &str) -> Result<Option<Volume>> {
        let record = self.store.find(id)?;
        if self.dirty.contains(id) {
            self.reconcile_record(id, record.as_ref())?;
        }
        Ok(record)
    }

    pub(super) fn find_verified(&mut self, id: &str) -> Result<Option<Volume>> {
        let record = self.store.find_verified(id)?;
        if self.dirty.contains(id) {
            self.reconcile_record(id, record.as_ref())?;
        }
        Ok(record)
    }

    pub(super) fn active_count(&mut self) -> Result<usize> {
        self.reconcile_dirty()?;
        Ok(self.volumes.len())
    }

    pub(super) fn pool_used(&mut self) -> Result<&BTreeMap<String, u64>> {
        self.reconcile_dirty()?;
        Ok(&self.pool_used)
    }

    pub(super) fn pool_bytes(&mut self, pool: &str) -> Result<u64> {
        self.reconcile_dirty()?;
        Ok(self.pool_used.get(pool).copied().unwrap_or(0))
    }

    pub(super) fn save(&mut self, record: &Volume) -> Result<()> {
        self.reconcile_dirty()?;
        let next_allocs = Self::volume_allocations(record)?;
        let plan = self.plan_accounting(&record.id, next_allocs)?;
        if let Err(err) = self.store.save(record) {
            self.mark_dirty_and_try_reconcile(&record.id);
            return Err(err);
        }
        self.commit_accounting(&record.id, plan, Self::record_tombstone(record));
        Ok(())
    }

    pub(super) fn publish_relocation(
        &mut self,
        record: &Volume,
        lane: usize,
        owner: placement::PublishedOwner,
    ) -> Result<()> {
        self.reconcile_dirty()?;
        let next_allocs = Self::volume_allocations(record)?;
        let plan = self.plan_accounting(&record.id, next_allocs)?;
        if let Err(err) = self.store.publish_relocation(record, lane, owner) {
            self.mark_dirty_and_try_reconcile(&record.id);
            return Err(err);
        }
        self.commit_accounting(&record.id, plan, Self::record_tombstone(record));
        Ok(())
    }

    /// Purge expired or overflow tombstones tracked in memory without issuing
    /// full table range queries.
    pub(super) fn purge_tombstones(
        &mut self,
        now_ms: u64,
        ttl_ms: u64,
        max_tombstones: usize,
    ) -> Result<usize> {
        self.reconcile_dirty()?;
        if self.tombstones.is_empty() {
            return Ok(0);
        }
        let to_purge = select_tombstones_to_purge(
            self.tombstones
                .iter()
                .map(|(id, tombstone)| (tombstone.deleted_at_ms, id.clone(), tombstone.lanes)),
            now_ms,
            ttl_ms,
            max_tombstones,
        );
        for (id, lanes) in &to_purge {
            self.store.delete_tombstone(id, *lanes)?;
            self.tombstones.remove(id);
        }
        Ok(to_purge.len())
    }

    fn volume_allocations(record: &Volume) -> Result<Option<Vec<(String, u64)>>> {
        if record.phase == Phase::Deleted {
            return Ok(None);
        }
        let layout = Control::layout(record)?;
        let staging = record
            .staged_lane_change()
            .map(|change| &change.destination);
        let mut allocs = Vec::with_capacity(record.routes.len() + usize::from(staging.is_some()));
        for route in record.routes.iter().chain(staging) {
            let shard_bytes = layout
                .shard_bytes(ShardId(route.shard))
                .ok_or_else(|| Error::Corruption("CSI volume layout missing shard".into()))?;
            allocs.push((route.pool.clone(), shard_bytes));
        }
        Ok(Some(allocs))
    }

    fn record_tombstone(record: &Volume) -> Option<Tombstone> {
        (record.phase == Phase::Deleted).then_some(Tombstone {
            deleted_at_ms: record.deleted_at_ms.unwrap_or(0),
            lanes: record.routes.len(),
        })
    }

    fn reconcile_record(&mut self, id: &str, record: Option<&Volume>) -> Result<()> {
        let (next_allocs, tombstone) = match record {
            Some(volume) => (
                Self::volume_allocations(volume)?,
                Self::record_tombstone(volume),
            ),
            None => (None, None),
        };
        let plan = self.plan_accounting(id, next_allocs)?;
        self.commit_accounting(id, plan, tombstone);
        self.dirty.remove(id);
        Ok(())
    }

    fn reconcile_volume(&mut self, id: &str) -> Result<()> {
        let record = self.store.find(id)?;
        self.reconcile_record(id, record.as_ref())
    }

    fn mark_dirty_and_try_reconcile(&mut self, id: &str) {
        self.dirty.insert(id.to_owned());
        let _ = self.reconcile_volume(id);
    }

    fn reconcile_dirty(&mut self) -> Result<()> {
        if self.dirty.is_empty() {
            return Ok(());
        }
        let ids: Vec<String> = self.dirty.iter().cloned().collect();
        for id in ids {
            self.reconcile_volume(&id)?;
        }
        Ok(())
    }

    fn plan_accounting(
        &self,
        id: &str,
        next_allocs: Option<Vec<(String, u64)>>,
    ) -> Result<AccountingPlan> {
        let mut deltas: BTreeMap<String, i128> = BTreeMap::new();
        if let Some(old_allocs) = self.volumes.get(id) {
            for (pool, bytes) in old_allocs {
                *deltas.entry(pool.clone()).or_default() -= i128::from(*bytes);
            }
        }
        if let Some(new_allocs) = &next_allocs {
            for (pool, bytes) in new_allocs {
                *deltas.entry(pool.clone()).or_default() += i128::from(*bytes);
            }
        }
        let mut updated_pools: Vec<(String, u64)> = Vec::with_capacity(deltas.len());
        for (pool, delta) in deltas {
            let current = i128::from(self.pool_used.get(&pool).copied().unwrap_or(0));
            let next = current + delta;
            if next < 0 {
                return Err(Error::Corruption("CSI reservations underflow".into()));
            }
            let next_u64 = u64::try_from(next)
                .map_err(|_| Error::Corruption("CSI reservations overflow".into()))?;
            updated_pools.push((pool, next_u64));
        }
        Ok(AccountingPlan {
            next_allocs,
            updated_pools,
        })
    }

    fn commit_accounting(&mut self, id: &str, plan: AccountingPlan, tombstone: Option<Tombstone>) {
        for (pool, next) in plan.updated_pools {
            if next == 0 {
                self.pool_used.remove(&pool);
            } else {
                self.pool_used.insert(pool, next);
            }
        }
        match plan.next_allocs {
            Some(allocs) => {
                self.volumes.insert(id.to_owned(), allocs);
                self.tombstones.remove(id);
            }
            None => {
                self.volumes.remove(id);
                match tombstone {
                    Some(tombstone) => {
                        self.tombstones.insert(id.to_owned(), tombstone);
                    }
                    None => {
                        self.tombstones.remove(id);
                    }
                }
            }
        }
    }
}
