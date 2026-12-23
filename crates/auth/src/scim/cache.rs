//! Epoch-synced cache of directory owner answers and SCIM bearer token hashes.
//!
//! Saves the `StateStore` reads of `scim_enrichment()` and `verify_scim_bearer()` on hot paths
//! while guaranteeing immediate local invalidation on every SCIM mutation and cross-gateway
//! invalidation via `Authority::sync_revocation_epoch()`.

use super::types::ScimEnrichment;
use crate::{
    Authority,
    identity::{DirectoryMark, Identity},
};
use arc_swap::ArcSwapOption;
use model::Result;
use parking_lot::{Mutex, RwLock};
use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Safety TTL for cached SCIM directory snapshots (matches `STS_SESSION_CACHE_TTL`).
/// Local SCIM mutations and remote `sync_revocation_epoch()` bumps invalidate immediately.
pub(crate) const SCIM_DIRECTORY_CACHE_TTL: Duration = Duration::from_secs(5);

struct TokenKeys(Vec<(String, String)>);

impl TokenKeys {
    fn active(slots: Vec<super::idp_store::TokenSlot>) -> Self {
        Self(
            slots
                .into_iter()
                .filter(|s| !s.record.revoked)
                .map(|s| (s.record.hash, s.key))
                .collect(),
        )
    }

    #[cfg(feature = "scim-admin")]
    fn lookup(&self, candidate_hash: &str) -> Option<String> {
        let mut matched = None;
        for (hash, key) in &self.0 {
            if model::crypto::ct_eq(hash.as_bytes(), candidate_hash.as_bytes()) {
                matched = Some(key.clone());
            }
        }
        matched
    }
}

/// The active bearer token hashes and the answers of the one owner resolver, kept for one
/// revocation epoch and TTL. Finding the snapshot is wait-free; reading an answer takes a short
/// lock.
pub(crate) struct CachedScimDirectory {
    epoch: u64,
    loaded_at: Instant,
    owners: Mutex<HashMap<OwnerQuery, Option<ScimEnrichment>>>,
    token_keys: TokenKeys,
}

/// The identity fields the resolver reads for an identity without a tenant.
type OwnerQuery = (
    String,
    String,
    String,
    Option<String>,
    Option<DirectoryMark>,
);
const CACHED_OWNERS: usize = 4096;

impl fmt::Debug for CachedScimDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedScimDirectory")
            .field("epoch", &self.epoch)
            .field("loaded_at", &self.loaded_at)
            .field("owners", &self.owners.lock().len())
            .field("active_tokens", &self.token_keys.0.len())
            .finish()
    }
}

impl CachedScimDirectory {
    fn build(epoch: u64, token_keys: TokenKeys) -> Self {
        Self {
            epoch,
            loaded_at: Instant::now(),
            owners: Mutex::new(HashMap::new()),
            token_keys,
        }
    }

    pub(crate) fn is_fresh(&self, current_epoch: u64, ttl: Duration) -> bool {
        self.is_fresh_at(current_epoch, ttl, Instant::now())
    }

    fn is_fresh_at(&self, current_epoch: u64, ttl: Duration, now: Instant) -> bool {
        self.epoch == current_epoch && now.saturating_duration_since(self.loaded_at) < ttl
    }

    pub(crate) fn owner(&self, identity: &Identity) -> Option<Option<ScimEnrichment>> {
        let query = owner_query(identity);
        self.owners.lock().get(&query).cloned()
    }

    pub(crate) fn remember(&self, identity: &Identity, owner: Option<ScimEnrichment>) {
        let query = owner_query(identity);
        let mut owners = self.owners.lock();
        // A full map starts over, so no identity is left uncached for the rest of the TTL.
        if owners.len() >= CACHED_OWNERS {
            owners.clear();
        }
        owners.insert(query, owner);
    }
}

fn owner_query(identity: &Identity) -> OwnerQuery {
    (
        identity.provider.as_str().to_owned(),
        identity.issuer.clone(),
        identity.subject.clone(),
        identity.email.clone(),
        identity.directory.clone(),
    )
}

pub(crate) struct ScimDirectoryCache {
    snapshot: ArcSwapOption<CachedScimDirectory>,
    refresh_lock: tokio::sync::Mutex<()>,
    generation: AtomicU64,
    /// Coordinates `store_if_current` (shared read) against `invalidate` (exclusive write) so an
    /// in-flight directory load cannot publish stale data after an invalidation completes; never
    /// touched on wait-free `get_fresh` hot-path reads.
    invalidation_gate: RwLock<()>,
}

impl ScimDirectoryCache {
    pub(crate) fn new() -> Self {
        Self {
            snapshot: ArcSwapOption::empty(),
            refresh_lock: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
            invalidation_gate: RwLock::new(()),
        }
    }

    fn effective_ttl(&self) -> Duration {
        SCIM_DIRECTORY_CACHE_TTL
    }

    pub(crate) fn get_fresh(&self, current_epoch: u64) -> Option<Arc<CachedScimDirectory>> {
        let guard = self.snapshot.load();
        let dir = guard.as_ref()?;
        if dir.is_fresh(current_epoch, self.effective_ttl()) {
            Some(Arc::clone(dir))
        } else {
            None
        }
    }

    pub(crate) async fn lock_refresh(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.refresh_lock.lock().await
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(crate) fn store_if_current(
        &self,
        snapshot: Arc<CachedScimDirectory>,
        expected_gen: u64,
        expected_epoch: u64,
        current_epoch: impl FnOnce() -> u64,
    ) {
        if self.generation.load(Ordering::Acquire) != expected_gen {
            return;
        }
        let _gate = self.invalidation_gate.read();
        if self.generation.load(Ordering::Acquire) == expected_gen
            && current_epoch() == expected_epoch
        {
            self.snapshot.store(Some(snapshot));
        }
    }

    pub(crate) fn invalidate(&self) {
        let _gate = self.invalidation_gate.write();
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.snapshot.store(None);
    }
}

impl Authority {
    /// A peer may have loaded the directory after the epoch bump but before
    /// the slot CAS. Only positive hints are usable, and the caller always
    /// verifies the current slot with a consistent point read.
    #[cfg(feature = "scim-admin")]
    pub(super) async fn scim_token_key(&self, candidate: &str) -> Result<Option<String>> {
        if let Some(key) = self.scim_directory().await?.token_keys.lookup(candidate) {
            return Ok(Some(key));
        }
        let key = TokenKeys::active(self.token_slots().await?).lookup(candidate);
        if key.is_some() {
            self.invalidate_scim_cache();
        }
        Ok(key)
    }

    /// Immediately drop the local cached SCIM directory snapshot so the next lookup reloads.
    pub(crate) fn invalidate_scim_cache(&self) {
        self.scim_cache.invalidate();
    }

    /// Return a fresh `CachedScimDirectory` snapshot in O(1) on hit, or coalesce concurrent misses
    /// behind a single-flight `StateStore` load.
    pub(crate) async fn scim_directory(&self) -> Result<Arc<CachedScimDirectory>> {
        let current_epoch = self.local_revocation_epoch();
        if let Some(cached) = self.scim_cache.get_fresh(current_epoch) {
            return Ok(cached);
        }
        let _refresh = self.scim_cache.lock_refresh().await;
        let current_epoch = self.local_revocation_epoch();
        if let Some(cached) = self.scim_cache.get_fresh(current_epoch) {
            return Ok(cached);
        }
        let expected_gen = self.scim_cache.generation();
        let expected_epoch = current_epoch;

        let token_keys = TokenKeys::active(self.token_slots().await?);
        let snapshot = Arc::new(CachedScimDirectory::build(expected_epoch, token_keys));
        self.scim_cache.store_if_current(
            Arc::clone(&snapshot),
            expected_gen,
            expected_epoch,
            || self.local_revocation_epoch(),
        );
        Ok(snapshot)
    }
}
