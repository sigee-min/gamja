#![forbid(unsafe_code)]
//! In-memory cache of durable per-dataset byte usage and container name lookups.
//!
//! Durable counters live under `QUOTA_DATASET_BYTES_PREFIX` (`\x82ops/quota/ds_bytes/<u64_be>`)
//! on each dataset's owning shard and are updated atomically inside the owner mutation commit
//! (`crates/metadata`, `crates/filesystem`, and `crates/pool`); their baselines are established
//! by the owning Pool at open. This module NEVER writes durable state: it reads durable counters
//! at startup, on promotion before serving writes, and after each committed mutation.

use super::AgentQuotaRuntime;
use contracts::containers::{Directory, Kind as ContainerKind};
use model::{DatasetId, Error, Result};
use pool::{MicroStoreRouter, QuotaDecision, QuotaReservation, QuotaScope};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Load every durable per-dataset counter (persisted value plus uncheckpointed approval-journal
/// deltas) from all healthy shards. Missing baselines never exist here: each Pool establishes
/// them at open, before journal recovery (`pool::Pool` quota baseline initialization).
fn load_durable_dataset_bytes(
    router: &MicroStoreRouter,
) -> Result<BTreeMap<DatasetId, Arc<AtomicU64>>> {
    let mut seeded = BTreeMap::new();
    for shard in router.healthy_shards() {
        for (dataset, bytes) in shard.durable_dataset_bytes_all()? {
            seeded.insert(dataset, Arc::new(AtomicU64::new(bytes)));
        }
    }
    Ok(seeded)
}

/// Seed in-memory per-dataset logical byte totals on startup from durable counters across all
/// healthy shards.
pub(super) fn seed_durable_dataset_bytes(
    router: &MicroStoreRouter,
) -> Result<BTreeMap<DatasetId, Arc<AtomicU64>>> {
    load_durable_dataset_bytes(router)
}

impl AgentQuotaRuntime {
    pub fn tracked_dataset_bytes(&self, dataset: DatasetId) -> u64 {
        self.dataset_bytes
            .load()
            .get(&dataset)
            .map_or(0, |a| a.load(Ordering::Acquire))
    }

    /// Reload durable per-dataset counters from every installed shard and refresh container
    /// caches and active enforcer usage BEFORE the promoted shard serves writes.
    pub fn reload_durable_counters(&self) -> Result<()> {
        let mut buckets = BTreeMap::new();
        for entry in self.catalog.containers(ContainerKind::Bucket)? {
            buckets.insert(DatasetId(entry.dataset), entry.name);
        }
        let mut shares = BTreeMap::new();
        for entry in self.catalog.containers(ContainerKind::Share)? {
            shares.insert(DatasetId(entry.dataset), entry.name);
        }
        let reloaded = load_durable_dataset_bytes(&self.router)?;
        let _usage = self.usage_gate.write();
        {
            let _cache = self.cache_write.lock();
            self.bucket_cache.store(Arc::new(buckets));
            self.share_cache.store(Arc::new(shares));
        }
        {
            let _bytes = self.dataset_bytes_write.lock();
            self.dataset_bytes.store(Arc::new(reloaded));
        }
        for scope in self.enforcer.active_scopes() {
            let bytes = self.tracked_bytes_for_scope(&scope).unwrap_or(0);
            self.enforcer.set_usage(&scope, bytes, bytes);
        }
        self.stale_datasets.lock().clear();
        Ok(())
    }

    /// Evict a retired dataset from in-memory caches after its durable counter has already been
    /// deleted by the retirement commit batch.
    pub fn evict_dataset(&self, dataset: DatasetId) {
        let _refresh = self.dataset_refresh_locks[(dataset.0 as usize) & 15].lock();
        let _usage = self.usage_gate.read();
        let delta = contracts::ops::signed_usage_delta(0, self.tracked_dataset_bytes(dataset));
        self.settle_scopes(dataset, &[], delta, 0, QuotaReservation::default());
        {
            let _guard = self.dataset_bytes_write.lock();
            let current = self.dataset_bytes.load();
            if current.contains_key(&dataset) {
                let mut next = (**current).clone();
                next.remove(&dataset);
                self.dataset_bytes.store(Arc::new(next));
            }
        }
        {
            let _guard = self.cache_write.lock();
            let buckets = self.bucket_cache.load();
            if buckets.contains_key(&dataset) {
                let mut next = (**buckets).clone();
                next.remove(&dataset);
                self.bucket_cache.store(Arc::new(next));
            }
            let shares = self.share_cache.load();
            if shares.contains_key(&dataset) {
                let mut next = (**shares).clone();
                next.remove(&dataset);
                self.share_cache.store(Arc::new(next));
            }
        }
        self.stale_datasets.lock().remove(&dataset);
    }

    fn set_cached_dataset_bytes(&self, dataset: DatasetId, bytes: u64) {
        if let Some(counter) = self.dataset_bytes.load().get(&dataset) {
            counter.store(bytes, Ordering::Release);
            return;
        }
        let _guard = self.dataset_bytes_write.lock();
        let current = self.dataset_bytes.load();
        if let Some(counter) = current.get(&dataset) {
            counter.store(bytes, Ordering::Release);
        } else {
            let mut next = (**current).clone();
            next.insert(dataset, Arc::new(AtomicU64::new(bytes)));
            self.dataset_bytes.store(Arc::new(next));
        }
    }

    fn read_durable_dataset_bytes(&self, dataset: DatasetId) -> Result<u64> {
        #[cfg(test)]
        if self.inject_refresh_failure.swap(false, Ordering::AcqRel) {
            return Err(Error::Conflict(
                "injected durable quota refresh failure".into(),
            ));
        }
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        Ok(shard.durable_dataset_bytes(dataset)?.unwrap_or(0))
    }

    /// Every scope that has a durable dataset-based seed. These scopes follow the change
    /// in the cached authoritative total, not a caller's estimate of a mutation's growth.
    fn dataset_scopes(&self, dataset: DatasetId) -> BTreeSet<QuotaScope> {
        let tag = format!("dataset-{}", dataset.0);
        let mut scopes = BTreeSet::from([
            QuotaScope::Tenant("*".to_owned()),
            QuotaScope::Tenant(tag.clone()),
            QuotaScope::Bucket(tag.clone()),
            QuotaScope::Volume(tag),
        ]);
        if let Some(name) = self.bucket_cache.load().get(&dataset) {
            scopes.insert(QuotaScope::Bucket(name.clone()));
            scopes.insert(QuotaScope::Tenant(name.clone()));
        }
        if let Some(name) = self.share_cache.load().get(&dataset) {
            scopes.insert(QuotaScope::Volume(name.clone()));
            scopes.insert(QuotaScope::Tenant(name.clone()));
        }
        scopes
    }

    fn settle_scopes(
        &self,
        dataset: DatasetId,
        charged: &[QuotaScope],
        cache_delta: i64,
        mutation_delta: i64,
        mut reservation: QuotaReservation,
    ) {
        if !self.enforcer.has_rules() {
            return;
        }
        let derived = self.dataset_scopes(dataset);
        let all: BTreeSet<_> = derived.iter().chain(charged).collect();
        let mut warned_scope = None;
        for scope in all {
            let delta = if derived.contains(scope) {
                cache_delta
            } else {
                mutation_delta
            };
            let settled = self
                .enforcer
                .settle_usage_delta(scope, delta, delta, &mut reservation);
            if delta > 0
                && warned_scope.is_none()
                && let Some((usage, decision)) = settled
                && !matches!(decision, QuotaDecision::Allow)
            {
                warned_scope = Some((scope, usage.logical_bytes));
            }
        }
        drop(reservation);
        if let Some((scope, used_bytes)) = warned_scope {
            self.soft_warnings_total.fetch_add(1, Ordering::Relaxed);
            model::log::warn(
                "gamja-agent",
                "tenant soft quota threshold reached",
                &[
                    model::log::Field::debug("scope", scope),
                    model::log::Field::u64("dataset", dataset.0),
                    model::log::Field::u64("used_bytes", used_bytes),
                ],
            );
        }
    }

    /// Publish a cache replacement and the exact same change to every dataset-derived
    /// enforcement scope under the admission/sync gate.
    fn publish_usage(
        &self,
        dataset: DatasetId,
        bytes: u64,
        scopes: &[QuotaScope],
        mutation_delta: i64,
        reservation: QuotaReservation,
    ) {
        let previous = self.tracked_dataset_bytes(dataset);
        self.set_cached_dataset_bytes(dataset, bytes);
        self.settle_scopes(
            dataset,
            scopes,
            contracts::ops::signed_usage_delta(bytes, previous),
            mutation_delta,
            reservation,
        );
    }

    pub(super) fn refresh_dataset_cache(&self, dataset: DatasetId, fallback_delta: i64) {
        self.refresh_after_commit(dataset, &[], fallback_delta, QuotaReservation::default());
    }

    /// Settle a committed mutation. A read failure must not change its successful outcome;
    /// keep the estimated total marked stale and prevent enforcing admission or scope
    /// installation until the same ledger has been repaired from the durable counter.
    pub(super) fn refresh_after_commit(
        &self,
        dataset: DatasetId,
        scopes: &[QuotaScope],
        delta: i64,
        reservation: QuotaReservation,
    ) {
        let _refresh = self.dataset_refresh_locks[(dataset.0 as usize) & 15].lock();
        let estimated =
            || contracts::ops::apply_signed_usage_delta(self.tracked_dataset_bytes(dataset), delta);
        match self.read_durable_dataset_bytes(dataset) {
            Ok(committed) => {
                let _usage = self.usage_gate.read();
                // The durable read can already include peers waiting on this stripe.
                // Their holds still count toward admission until they settle.
                let pending = scopes
                    .iter()
                    .any(|scope| self.enforcer.has_other_reservations(scope, &reservation));
                let bytes = if pending { estimated() } else { committed };
                self.publish_usage(dataset, bytes, scopes, delta, reservation);
                if !pending {
                    self.stale_datasets.lock().remove(&dataset);
                }
            }
            Err(err) => {
                // An approximate value must become visible only behind an exclusive gate.
                // Subsequent enforcing admissions either repair it or fail closed.
                let _usage = self.usage_gate.write();
                self.stale_datasets.lock().insert(dataset);
                model::log::warn(
                    "gamja-agent",
                    "durable quota usage refresh failed after a committed mutation",
                    &[
                        model::log::Field::u64("dataset", dataset.0),
                        model::log::Field::display("error", &err),
                    ],
                );
                self.publish_usage(dataset, estimated(), scopes, delta, reservation);
            }
        }
    }

    /// Repair both the dataset cache and active enforcing scope usage. The same
    /// settlement path is used for subsequent successful mutation refreshes.
    pub fn resync_stale_dataset_caches(&self) -> usize {
        let stale: Vec<DatasetId> = self.stale_datasets.lock().iter().copied().collect();
        let mut resynced = 0usize;
        for dataset in stale {
            let _refresh = self.dataset_refresh_locks[(dataset.0 as usize) & 15].lock();
            if !self.stale_datasets.lock().contains(&dataset) {
                continue;
            }
            if let Ok(committed) = self.read_durable_dataset_bytes(dataset) {
                let _usage = self.usage_gate.write();
                self.publish_usage(dataset, committed, &[], 0, QuotaReservation::default());
                self.stale_datasets.lock().remove(&dataset);
                resynced += 1;
            }
        }
        resynced
    }

    /// Acquire the usage gate only when all authoritative totals are fresh. Admission
    /// and controller scope installation must never use an approximate total.
    pub(super) fn lock_fresh_usage(&self) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        let guard = self.usage_gate.read();
        if self.stale_datasets.lock().is_empty() {
            return Ok(guard);
        }
        drop(guard);
        self.resync_stale_dataset_caches();
        let guard = self.usage_gate.read();
        if !self.stale_datasets.lock().is_empty() {
            return Err(Error::ResourceExhausted(
                "durable quota usage is unavailable".into(),
            ));
        }
        Ok(guard)
    }

    pub(super) fn lock_fresh_usage_for_sync(
        &self,
    ) -> Result<parking_lot::RwLockWriteGuard<'_, ()>> {
        self.resync_stale_dataset_caches();
        let guard = self.usage_gate.write();
        if !self.stale_datasets.lock().is_empty() {
            return Err(Error::ResourceExhausted(
                "durable quota usage is unavailable".into(),
            ));
        }
        Ok(guard)
    }

    pub fn stale_dataset_count(&self) -> usize {
        self.stale_datasets.lock().len()
    }

    pub(super) fn resolve_container_name(&self, dataset: DatasetId, is_file: bool) -> String {
        let (cache, kind) = if is_file {
            (&self.share_cache, ContainerKind::Share)
        } else {
            (&self.bucket_cache, ContainerKind::Bucket)
        };
        if let Some(name) = cache.load().get(&dataset) {
            return name.clone();
        }
        if let Ok(entries) = self.catalog.containers(kind) {
            let _guard = self.cache_write.lock();
            let current = cache.load();
            if let Some(name) = current.get(&dataset) {
                return name.clone();
            }
            let mut next = (**current).clone();
            for entry in entries {
                next.insert(DatasetId(entry.dataset), entry.name);
            }
            let resolved = next.get(&dataset).cloned();
            cache.store(Arc::new(next));
            if let Some(name) = resolved {
                return name;
            }
        }
        format!("dataset-{}", dataset.0)
    }

    /// Seed a scope with exactly the datasets whose future cache publications settle it.
    /// In particular, a named tenant scope may match both a bucket and a share.
    pub(super) fn tracked_bytes_for_scope(&self, scope: &QuotaScope) -> Option<u64> {
        let bytes_map = self.dataset_bytes.load();
        let mut total = None::<u64>;
        for (dataset, bytes) in bytes_map.iter() {
            if self.dataset_scopes(*dataset).contains(scope) {
                total = Some(
                    total
                        .unwrap_or(0)
                        .saturating_add(bytes.load(Ordering::Acquire)),
                );
            }
        }
        total
    }
}
