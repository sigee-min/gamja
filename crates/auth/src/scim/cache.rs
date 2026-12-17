//! Epoch-synced, wait-free `ArcSwapOption` cache for SCIM directory lookups and bearer tokens.
//!
//! Eliminates O(N) serial `StateStore` scans on `scim_enrichment()`, `scim_enrichment_by_id()`,
//! and `verify_scim_bearer()` hot paths while guaranteeing immediate local invalidation on every
//! SCIM mutation and sub-second cross-gateway invalidation via `Authority::sync_revocation_epoch()`.

use super::types::{ScimEnrichment, ScimUserRecord};
use crate::{Authority, identity::Identity};
use arc_swap::ArcSwapOption;
use model::Result;
use parking_lot::RwLock;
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

    #[cfg(any(feature = "scim-admin", test))]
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

/// Immutable point-in-time snapshot of SCIM users and active
/// bearer token hashes for O(1) wait-free lookups on authentication hot paths.
pub(crate) struct CachedScimDirectory {
    epoch: u64,
    loaded_at: Instant,
    users: Vec<Arc<ScimUserRecord>>,
    by_external_id: HashMap<String, usize>,
    by_user_name: HashMap<String, usize>,
    by_email: HashMap<String, usize>,
    token_keys: TokenKeys,
}

impl fmt::Debug for CachedScimDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedScimDirectory")
            .field("epoch", &self.epoch)
            .field("loaded_at", &self.loaded_at)
            .field("users", &self.users.len())
            .field("active_tokens", &self.token_keys.0.len())
            .finish()
    }
}

impl CachedScimDirectory {
    fn build(epoch: u64, users: Vec<ScimUserRecord>, token_keys: TokenKeys) -> Self {
        let len = users.len();
        let mut arc_users = Vec::with_capacity(len);
        let mut by_external_id = HashMap::with_capacity(len);
        let mut by_user_name = HashMap::with_capacity(len);
        let mut by_email = HashMap::with_capacity(len);

        for (idx, user) in users.into_iter().enumerate() {
            if let Some(ext) = &user.external_id {
                by_external_id.entry(ext.clone()).or_insert(idx);
            }
            by_user_name.entry(user.user_name.clone()).or_insert(idx);
            if let Some(email) = &user.email {
                by_email.entry(email.clone()).or_insert(idx);
            }
            arc_users.push(Arc::new(user));
        }

        Self {
            epoch,
            loaded_at: Instant::now(),
            users: arc_users,
            by_external_id,
            by_user_name,
            by_email,
            token_keys,
        }
    }

    pub(crate) fn is_fresh(&self, current_epoch: u64, ttl: Duration) -> bool {
        self.is_fresh_at(current_epoch, ttl, Instant::now())
    }

    fn is_fresh_at(&self, current_epoch: u64, ttl: Duration, now: Instant) -> bool {
        self.epoch == current_epoch && now.saturating_duration_since(self.loaded_at) < ttl
    }

    /// O(1) lookup by `external_id` -> `user_name` -> `email`, preserving exact matching and
    /// active-status semantics of [`super::matches_scim_user`], failing closed if any matching
    /// record is inactive and preserving the highest `revocation_gen` across matches.
    pub(crate) fn enrichment(&self, identity: &Identity) -> Option<ScimEnrichment> {
        let candidates = [
            self.by_external_id.get(identity.subject.as_str()).copied(),
            self.by_user_name.get(identity.subject.as_str()).copied(),
            identity
                .email
                .as_deref()
                .and_then(|email| self.by_email.get(email).copied()),
        ];
        let mut best: Option<ScimEnrichment> = None;
        for idx in candidates.into_iter().flatten() {
            let enrichment = self.enrichment_at(idx);
            if !enrichment.active {
                return Some(enrichment);
            }
            match &mut best {
                Some(current) => {
                    if enrichment.revocation_gen > current.revocation_gen {
                        current.revocation_gen = enrichment.revocation_gen;
                    }
                }
                None => best = Some(enrichment),
            }
        }
        best
    }

    fn enrichment_at(&self, idx: usize) -> ScimEnrichment {
        let user = &self.users[idx];
        // WP2 role-only model: SCIM provisioning is strictly an active/inactive kill-switch
        // and user metadata record; SCIM groups/roles never enrich RBAC permissions.
        ScimEnrichment {
            user_id: user.id.clone(),
            active: user.active,
            revocation_gen: user.revocation_gen,
            display_name: user.display_name.clone(),
            email: user.email.clone(),
            groups: Vec::new(),
            roles: Vec::new(),
        }
    }
}

/// Wait-free `ArcSwapOption` SCIM directory cache with single-flight coalesced refresh and
/// race-free epoch/generation invalidation.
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
    #[cfg(any(feature = "scim-admin", test))]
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

        let users = self.load_all_scim_users().await?;
        let token_keys = TokenKeys::active(self.token_slots().await?);
        let snapshot = Arc::new(CachedScimDirectory::build(
            expected_epoch,
            users,
            token_keys,
        ));
        self.scim_cache.store_if_current(
            Arc::clone(&snapshot),
            expected_gen,
            expected_epoch,
            || self.local_revocation_epoch(),
        );
        Ok(snapshot)
    }
}

