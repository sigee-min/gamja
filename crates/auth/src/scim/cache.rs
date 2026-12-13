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

#[cfg(test)]
const USE_DEFAULT_TTL: u64 = u64::MAX;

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
    #[cfg(test)]
    ttl_override_ns: AtomicU64,
}

impl ScimDirectoryCache {
    pub(crate) fn new() -> Self {
        Self {
            snapshot: ArcSwapOption::empty(),
            refresh_lock: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
            invalidation_gate: RwLock::new(()),
            #[cfg(test)]
            ttl_override_ns: AtomicU64::new(USE_DEFAULT_TTL),
        }
    }

    fn effective_ttl(&self) -> Duration {
        #[cfg(test)]
        {
            let ns = self.ttl_override_ns.load(Ordering::Acquire);
            if ns != USE_DEFAULT_TTL {
                return Duration::from_nanos(ns);
            }
        }
        SCIM_DIRECTORY_CACHE_TTL
    }

    #[cfg(test)]
    pub(crate) fn set_ttl_for_test(&self, ttl: Duration) {
        let ns = u64::try_from(ttl.as_nanos()).unwrap_or(USE_DEFAULT_TTL - 1);
        self.ttl_override_ns
            .store(ns.min(USE_DEFAULT_TTL - 1), Ordering::Release);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config, ScimConfig,
        identity::{Identity, IdentityProvider},
        session::Principal,
    };
    use contracts::{
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            KeyScalar, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
            PlatformTableClient, PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp,
            PutItemReq, PutItemResp, QueryReq, QueryResp, TableId, TableMetricsSnapshot, TableName,
            TablePort, TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq,
            UpdateItemResp,
        },
        test_support::MemTable,
    };
    use http::Method;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    #[derive(Default)]
    struct CountingStore {
        inner: MemTable,
        scim_list_calls: AtomicUsize,
        scim_load_calls: AtomicUsize,
        group_list_calls: AtomicUsize,
        reject_group_queries: AtomicBool,
        reject_epoch: AtomicBool,
        reject_token: AtomicBool,
        before_token_put: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
        token_barrier: RwLock<Option<Arc<std::sync::Barrier>>>,
    }

    impl CountingStore {
        fn scim_list_count(&self) -> usize {
            self.scim_list_calls.load(Ordering::Acquire)
        }

        fn scim_load_count(&self) -> usize {
            self.scim_load_calls.load(Ordering::Acquire)
        }

        fn group_list_count(&self) -> usize {
            self.group_list_calls.load(Ordering::Acquire)
        }

        fn reset_counts(&self) {
            self.scim_list_calls.store(0, Ordering::Release);
            self.scim_load_calls.store(0, Ordering::Release);
            self.group_list_calls.store(0, Ordering::Release);
        }
    }

    fn is_scim_query(req: &QueryReq) -> bool {
        req.index_name.as_deref() == Some("gsi_kind")
            || matches!(
                req.key_condition.expr_attr_values.get(":pk"),
                Some(AttributeValue::S(pk)) if pk == "SCIM_TOKEN"
            )
    }

    impl TablePort for CountingStore {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            if matches!(req.item.get("pk"),Some(AttributeValue::S(pk)) if pk == "SCIM_TOKEN") {
                if let Some(hook) = self.before_token_put.lock().take() {
                    hook();
                }
                if self.reject_token.load(Ordering::Acquire) {
                    return Err(model::Error::ResourceExhausted("write unavailable".into()));
                }
                if let Some(barrier) = self.token_barrier.read().as_ref() {
                    barrier.wait();
                }
            }
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            if let KeyScalar::String(pk) = &req.key.pk
                && (pk.starts_with("USER#") || pk.starts_with("GROUP#") || pk == "SCIM_TOKEN")
            {
                self.scim_load_calls.fetch_add(1, Ordering::AcqRel);
            }
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            if is_scim_query(req) {
                self.scim_list_calls.fetch_add(1, Ordering::AcqRel);
            }
            if req.index_name.as_deref() == Some("gsi_kind")
                && matches!(
                    req.key_condition.expr_attr_values.get(":v"),
                    Some(AttributeValue::S(kind)) if kind == "GROUP"
                )
            {
                self.group_list_calls.fetch_add(1, Ordering::AcqRel);
                if self.reject_group_queries.load(Ordering::Acquire) {
                    return Err(model::Error::ResourceExhausted(
                        "test group query unavailable".into(),
                    ));
                }
            }
            self.inner.query(req)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            if self.reject_epoch.load(Ordering::Acquire) && req.items.iter().any(|action| matches!(action.as_ref(),
                contracts::table::TransactWriteAction::Put { item, .. } if matches!(item.get("full_key"),Some(AttributeValue::S(key)) if key == crate::AUTH_REVOCATION_EPOCH_KEY))) {
                return Err(model::Error::ResourceExhausted("epoch unavailable".into()));
            }
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    impl PartitionDirectoryPort for CountingStore {
        fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
    }

    impl PlatformTableEnsurePort for CountingStore {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    async fn build_authority(store: PlatformTableClient) -> Arc<Authority> {
        with_limit(store, ScimConfig::new().max_tokens).await
    }

    async fn with_limit(store: PlatformTableClient, max_tokens: u64) -> Arc<Authority> {
        let mut cfg = Config::new("https://auth.example.test").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        cfg.providers.scim = ScimConfig {
            enabled: true,
            max_tokens,
            static_bearer_token: None,
            ..ScimConfig::new()
        };
        Authority::new(store, cfg).await.unwrap()
    }

    async fn scim_call(
        auth: &Authority,
        bearer: &str,
        method: Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let bytes = body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default();
        let header = format!("Bearer {bearer}");
        let resp = auth
            .handle_scim(&method, path, "", Some(&header), &bytes)
            .await
            .unwrap();
        let status = resp.status().as_u16();
        let raw = resp.into_body().collect().await.unwrap().to_bytes();
        let json = if raw.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::from_slice(&raw).unwrap()
        };
        (status, json)
    }

    fn identity_for(subject: &str, email: Option<&str>) -> Identity {
        Identity {
            provider: IdentityProvider::Oidc,
            issuer: "https://idp.example.test".into(),
            subject: subject.into(),
            email: email.map(str::to_owned),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn peer_refresh_between_epoch_and_put_cannot_hide_new_bearer() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let client = PlatformTableClient::from_unified(store.clone());
        let auth = with_limit(client.clone(), 1).await;
        let peer = with_limit(client, 1).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let mut previous: Option<(String, String)> = None;
        for name in ["initial", "replacement"] {
            let reader = peer.clone();
            let expected = usize::from(previous.is_some());
            *store.before_token_put.lock() = Some(Box::new(move || {
                assert!(reader.sync_revocation_epoch().unwrap());
                let dir = tokio::runtime::Handle::current()
                    .block_on(reader.scim_directory())
                    .unwrap();
                assert_eq!(dir.token_keys.0.len(), expected);
            }));
            let issued = auth
                .issue_or_rotate_scim_token(
                    &admin.cookie,
                    &admin.csrf_token,
                    name,
                    previous.as_ref().map(|(id, _)| id.as_str()),
                )
                .await?;
            assert!(!peer.sync_revocation_epoch()?);
            let header = format!("Bearer {}", issued.token);
            peer.verify_scim_bearer(Some(&header)).await?;
            if let Some((_, old)) = previous {
                assert!(matches!(
                    peer.verify_scim_bearer(Some(&old)).await,
                    Err(model::Error::Unauthorized)
                ));
            }
            previous = Some((issued.id, header));
        }
        Ok(())
    }

    #[tokio::test]
    async fn rotation_at_capacity_is_atomic_and_survives_restart() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let client = PlatformTableClient::from_unified(store.clone());
        let auth = with_limit(client.clone(), 1).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let (cookie, csrf) = (&admin.cookie, &admin.csrf_token);
        let mut current = auth.issue_scim_token(cookie, csrf, "Juniper/東京").await?;
        let mut retired = Vec::new();
        for i in 0..4 {
            let header = format!("Bearer {}", current.token);
            assert!(matches!(
                auth.issue_scim_token(cookie, csrf, "overflow").await,
                Err(model::Error::ResourceExhausted(_))
            ));
            store.reject_token.store(true, Ordering::Release);
            assert!(matches!(
                auth.issue_or_rotate_scim_token(cookie, csrf, "attempt", Some(&current.id))
                    .await,
                Err(model::Error::ResourceExhausted(_))
            ));
            store.reject_token.store(false, Ordering::Release);
            auth.verify_scim_bearer(Some(&header)).await?;
            assert_eq!(auth.token_slots().await?.len(), 1);
            let old_id = current.id;
            if i % 2 == 0 {
                auth.revoke_scim_token(cookie, csrf, &old_id).await?;
                assert!(auth.token_slots().await?.is_empty());
                current = auth.issue_scim_token(cookie, csrf, "renewed").await?;
            } else {
                current = auth
                    .issue_or_rotate_scim_token(cookie, csrf, "replacement", Some(&old_id))
                    .await?;
            }
            auth.revoke_scim_token(cookie, csrf, &old_id).await?;
            assert!(matches!(
                auth.verify_scim_bearer(Some(&header)).await,
                Err(model::Error::Unauthorized)
            ));
            retired.push(header);
        }
        drop(auth);
        let fresh = with_limit(client, 1).await;
        fresh
            .verify_scim_bearer(Some(&format!("Bearer {}", current.token)))
            .await?;
        for header in retired {
            assert!(matches!(
                fresh.verify_scim_bearer(Some(&header)).await,
                Err(model::Error::Unauthorized)
            ));
        }
        Ok(())
    }

    #[tokio::test]
    async fn concurrent_admission_and_rotation_have_one_winner() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let auth = with_limit(PlatformTableClient::from_unified(store.clone()), 1).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let mut previous: Option<crate::scim::ScimTokenIssued> = None;
        for _ in 0..2 {
            let old_id = previous.as_ref().map(|t| t.id.as_str());
            let issue = |name| {
                auth.issue_or_rotate_scim_token(&admin.cookie, &admin.csrf_token, name, old_id)
            };
            *store.token_barrier.write() = Some(Arc::new(std::sync::Barrier::new(2)));
            let pair = tokio::join!(issue("first"), issue("second"));
            *store.token_barrier.write() = None;
            let winner = match pair {
                (Ok(t), Err(model::Error::Conflict(_)))
                | (Err(model::Error::Conflict(_)), Ok(t)) => t,
                _ => panic!("exactly one writer must win the conditional put"),
            };
            assert_eq!(auth.token_slots().await?.len(), 1);
            auth.verify_scim_bearer(Some(&format!("Bearer {}", winner.token)))
                .await?;
            if let Some(old) = previous {
                assert!(matches!(
                    auth.verify_scim_bearer(Some(&format!("Bearer {}", old.token)))
                        .await,
                    Err(model::Error::Unauthorized)
                ));
            }
            previous = Some(winner);
        }
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_epoch_rejects_stale_positive_and_retries_legacy_cleanup() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let client = PlatformTableClient::from_unified(store.clone());
        let auth = with_limit(client.clone(), 1).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let token = auth
            .issue_scim_token(&admin.cookie, &admin.csrf_token, "source")
            .await?;
        let mut legacy = auth.token_slots().await?.pop().unwrap().record;
        legacy.id = "tok_legacy".into();
        legacy.revoked = true;
        auth.idp_directory.put_token(&legacy.id, &legacy, None)?;
        let peer = with_limit(client.clone(), 1).await;
        let header = format!("Bearer {}", token.token);
        peer.verify_scim_bearer(Some(&header)).await?;
        store.reject_epoch.store(true, Ordering::Release);
        assert!(
            auth.issue_or_rotate_scim_token(
                &admin.cookie,
                &admin.csrf_token,
                "unpublished",
                Some(&token.id)
            )
            .await
            .is_err()
        );
        peer.verify_scim_bearer(Some(&header)).await?;
        assert!(
            auth.revoke_scim_token(&admin.cookie, &admin.csrf_token, &token.id)
                .await
                .is_err()
        );
        assert!(!peer.sync_revocation_epoch()?);
        store.reset_counts();
        assert!(matches!(
            peer.verify_scim_bearer(Some(&header)).await,
            Err(model::Error::Unauthorized)
        ));
        assert_eq!(store.scim_load_count(), 1);
        assert_eq!(store.scim_list_count(), 0);
        assert!(
            auth.issue_scim_token(&admin.cookie, &admin.csrf_token, "blocked")
                .await
                .is_err()
        );
        let pending = auth.token_slots().await?;
        assert_eq!(pending.len(), 2);
        assert!(pending.iter().all(|s| s.record.revoked));
        drop(auth);
        store.reject_epoch.store(false, Ordering::Release);
        let fresh = with_limit(client, 1).await;
        let admin = fresh.create_session(Principal::LocalAdmin).await?;
        let next = fresh
            .issue_scim_token(&admin.cookie, &admin.csrf_token, "restored")
            .await?;
        let slots = fresh.token_slots().await?;
        assert_eq!(slots.len(), 1);
        assert_eq!(slots[0].record.id, next.id);
        assert!(matches!(
            peer.verify_scim_bearer(Some(&header)).await,
            Err(model::Error::Unauthorized)
        ));
        assert!(peer.sync_revocation_epoch()?);
        peer.verify_scim_bearer(Some(&format!("Bearer {}", next.token)))
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn fifty_enrichment_and_bearer_calls_issue_one_directory_load_and_invalidate_immediately()
    -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let client = PlatformTableClient::from_unified(Arc::clone(&store));
        let console = build_authority(client.clone()).await;
        let gateway = build_authority(client).await;

        let admin = console.create_session(Principal::LocalAdmin).await?;
        let token = console
            .issue_scim_token(&admin.cookie, &admin.csrf_token, "okta-prod")
            .await?;
        let bearer_header = format!("Bearer {}", token.token);

        let (status, alice_json) = scim_call(
            &console,
            &token.token,
            Method::POST,
            "/scim/v2/Users",
            Some(serde_json::json!({
                "externalId": "ext-alice",
                "userName": "alice",
                "displayName": "Alice",
                "active": true,
                "emails": [{"value": "alice@corp.test", "primary": true}],
                "groups": [{"value": "direct-grp"}],
                "roles": [{"value": "analyst"}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let alice_id = alice_json["id"].as_str().unwrap().to_owned();

        let (status, bob_json) = scim_call(
            &console,
            &token.token,
            Method::POST,
            "/scim/v2/Users",
            Some(serde_json::json!({
                "userName": "bob",
                "active": false,
                "emails": [{"value": "bob@corp.test", "primary": true}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let _bob_id = bob_json["id"].as_str().unwrap().to_owned();

        let (status, grp_json) = scim_call(
            &console,
            &token.token,
            Method::POST,
            "/scim/v2/Groups",
            Some(serde_json::json!({
                "displayName": "engineering",
                "members": [{"value": alice_id}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let grp_id = grp_json["id"].as_str().unwrap().to_owned();

        // Sync gateway to the post-provisioning epoch before measuring its cache hits.
        assert!(gateway.sync_revocation_epoch()?);
        assert!(!gateway.sync_revocation_epoch()?);

        // 1. Prove 50 consecutive scim_enrichment() + 50 verify_scim_bearer() calls issue one snapshot refresh.
        store.reset_counts();
        for i in 0..50usize {
            let id = match i % 3 {
                0 => identity_for("ext-alice", None),
                1 => identity_for("alice", None),
                _ => identity_for("unmatched-sub", Some("alice@corp.test")),
            };
            let enriched = console.scim_enrichment(&id).await?.unwrap();
            assert!(enriched.active);
            assert_eq!(enriched.user_id, alice_id);
            assert!(enriched.groups.is_empty());
            assert!(enriched.roles.is_empty());

            console.verify_scim_bearer(Some(&bearer_header)).await?;
        }
        // Inactive user lookup still returns Some(active == false) from the same snapshot.
        let bob_enriched = console
            .scim_enrichment(&identity_for("bob", None))
            .await?
            .unwrap();
        assert!(!bob_enriched.active);
        // One load queries users via gsi_kind and tokens via PK, with one consistent read per bearer.
        assert_eq!(store.scim_list_count(), 2);
        assert_eq!(store.group_list_count(), 0);
        assert_eq!(store.scim_load_count(), 50);

        // Warm gateway cache once and verify one read per bearer.
        store.reset_counts();
        for _ in 0..10 {
            let enriched = gateway
                .scim_enrichment(&identity_for("ext-alice", None))
                .await?
                .unwrap();
            assert!(enriched.active);
            assert!(enriched.groups.is_empty());
            gateway.verify_scim_bearer(Some(&bearer_header)).await?;
        }
        assert_eq!(store.scim_list_count(), 2);
        assert_eq!(store.group_list_count(), 0);
        assert_eq!(store.scim_load_count(), 10);

        // 2. Group update on console immediately invalidates local cache AND remote gateway via sync_revocation_epoch().
        let (status, _) = scim_call(
            &console,
            &token.token,
            Method::PATCH,
            &format!("/scim/v2/Groups/{grp_id}"),
            Some(serde_json::json!({
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{ "op": "replace", "path": "displayName", "value": "platform-eng" }]
            })),
        )
        .await;
        assert_eq!(status, 200);

        let local_after_grp = console
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(local_after_grp.groups.is_empty());

        assert!(gateway.sync_revocation_epoch()?);
        let remote_after_grp = gateway
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(remote_after_grp.groups.is_empty());

        // 3. User deactivation immediately invalidates local cache AND remote gateway via sync_revocation_epoch().
        console
            .set_scim_user_active(&admin.cookie, &admin.csrf_token, &alice_id, false)
            .await?;

        let local_deactivated = console
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(!local_deactivated.active);

        assert!(gateway.sync_revocation_epoch()?);
        let remote_deactivated = gateway
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(!remote_deactivated.active);

        // 4. Token revocation immediately invalidates local cache AND remote gateway via sync_revocation_epoch().
        console
            .revoke_scim_token(&admin.cookie, &admin.csrf_token, &token.id)
            .await?;

        assert!(
            console
                .verify_scim_bearer(Some(&bearer_header))
                .await
                .is_err()
        );
        assert!(gateway.sync_revocation_epoch()?);
        assert!(
            gateway
                .verify_scim_bearer(Some(&bearer_header))
                .await
                .is_err()
        );

        // 5. Safety TTL expiry triggers a fresh reload even without an epoch bump.
        store.reset_counts();
        gateway.scim_cache.set_ttl_for_test(Duration::ZERO);
        let reloaded = gateway
            .scim_enrichment(&identity_for("alice", None))
            .await?
            .unwrap();
        assert!(!reloaded.active);
        assert_eq!(store.scim_list_count(), 2);
        assert_eq!(store.group_list_count(), 0);
        assert_eq!(store.scim_load_count(), 0);
        gateway
            .scim_cache
            .set_ttl_for_test(SCIM_DIRECTORY_CACHE_TTL);

        Ok(())
    }

    #[tokio::test]
    async fn group_query_failure_does_not_block_cold_or_expired_role_only_directory() -> Result<()>
    {
        let store = Arc::new(CountingStore::default());
        let auth = build_authority(PlatformTableClient::from_unified(Arc::clone(&store))).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let token = auth
            .issue_scim_token(&admin.cookie, &admin.csrf_token, "group-query-failure")
            .await?;
        let (status, user) = scim_call(
            &auth,
            &token.token,
            Method::POST,
            "/scim/v2/Users",
            Some(serde_json::json!({
                "userName": "alice",
                "displayName": "Alice",
                "active": true,
                "emails": [{"value": "alice@corp.test", "primary": true}],
                "groups": [{"value": "direct-grp"}],
                "roles": [{"value": "analyst"}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let user_id = user["id"].as_str().unwrap();
        let (status, group) = scim_call(
            &auth,
            &token.token,
            Method::POST,
            "/scim/v2/Groups",
            Some(serde_json::json!({
                "displayName": "engineering",
                "members": [{"value": user_id}]
            })),
        )
        .await;
        assert_eq!(status, 201);
        let group_id = group["id"].as_str().unwrap();

        auth.invalidate_scim_cache();
        auth.scim_cache.set_ttl_for_test(Duration::from_secs(3600));
        store.reject_group_queries.store(true, Ordering::Release);
        let identity = identity_for("alice", None);
        let bearer = format!("Bearer {}", token.token);

        // Both a cold load and a forced expiry succeed while group queries fail.
        for expired in [false, true] {
            store.reset_counts();
            if expired {
                auth.scim_cache.set_ttl_for_test(Duration::ZERO);
            }
            let enriched = auth.scim_enrichment(&identity).await?.unwrap();
            assert_eq!(enriched.user_id, user_id);
            assert!(enriched.active);
            assert_eq!(enriched.display_name.as_deref(), Some("Alice"));
            assert_eq!(enriched.email.as_deref(), Some("alice@corp.test"));
            assert!(enriched.groups.is_empty());
            assert!(enriched.roles.is_empty());
            assert_eq!(store.scim_list_count(), 2);
            assert_eq!(store.group_list_count(), 0);
            assert_eq!(store.scim_load_count(), 0);

            // Restore the TTL so the newly loaded snapshot is hot for both callers.
            auth.scim_cache.set_ttl_for_test(Duration::from_secs(3600));
            store.reset_counts();
            assert!(auth.scim_enrichment(&identity).await?.unwrap().active);
            auth.verify_scim_bearer(Some(&bearer)).await?;
            assert_eq!(store.scim_list_count(), 0);
            assert_eq!(store.group_list_count(), 0);
            assert_eq!(store.scim_load_count(), 1);
        }

        // The provisioning endpoint still queries the canonical group directory and
        // propagates the storage error rather than silently dropping group records.
        assert!(matches!(
            auth.handle_scim(&Method::GET, "/scim/v2/Groups", "", Some(&bearer), &[])
                .await,
            Err(model::Error::ResourceExhausted(_))
        ));
        assert_eq!(store.group_list_count(), 1);
        store.reject_group_queries.store(false, Ordering::Release);
        let (status, groups) =
            scim_call(&auth, &token.token, Method::GET, "/scim/v2/Groups", None).await;
        assert_eq!(status, 200);
        assert_eq!(groups["Resources"][0]["id"], group_id);
        assert_eq!(groups["Resources"][0]["members"][0]["value"], user_id);
        assert_eq!(store.group_list_count(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn single_flight_coalesces_concurrent_cold_cache_misses() -> Result<()> {
        let store = Arc::new(CountingStore::default());
        let auth = build_authority(PlatformTableClient::from_unified(Arc::clone(&store))).await;
        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let token = auth
            .issue_scim_token(&admin.cookie, &admin.csrf_token, "concurrent-test")
            .await?;
        let (status, _) = scim_call(
            &auth,
            &token.token,
            Method::POST,
            "/scim/v2/Users",
            Some(serde_json::json!({
                "userName": "carol",
                "active": true
            })),
        )
        .await;
        assert_eq!(status, 201);

        store.reset_counts();
        let bearer = format!("Bearer {}", token.token);
        let mut tasks = Vec::new();
        let start = Arc::new(tokio::sync::Barrier::new(16));
        for i in 0..16usize {
            let auth = Arc::clone(&auth);
            let bearer = bearer.clone();
            let start = Arc::clone(&start);
            tasks.push(tokio::spawn(async move {
                start.wait().await;
                if i % 2 == 0 {
                    let enriched = auth
                        .scim_enrichment(&identity_for("carol", None))
                        .await?
                        .unwrap();
                    assert!(enriched.active);
                } else {
                    auth.verify_scim_bearer(Some(&bearer)).await?;
                }
                Ok::<(), model::Error>(())
            }));
        }
        for task in tasks {
            task.await.unwrap()?;
        }
        // All callers share one refresh. Eight bearers also check durable membership.
        assert_eq!(store.scim_list_count(), 2);
        assert_eq!(store.group_list_count(), 0);
        assert_eq!(store.scim_load_count(), 8);
        Ok(())
    }

    #[test]
    fn cached_directory_preserves_lookup_precedence_role_only_enrichment_and_ttl_bounds() {
        let u1 = ScimUserRecord {
            id: "usr_1".into(),
            external_id: Some("sub-ext".into()),
            user_name: "u1-name".into(),
            display_name: Some("User One".into()),
            email: Some("shared@corp.test".into()),
            active: true,
            groups: vec!["direct".into()],
            roles: vec!["r1".into()],
            revocation_gen: 0,
            updated_at: 1,
        };
        let u2 = ScimUserRecord {
            id: "usr_2".into(),
            external_id: None,
            user_name: "sub-ext".into(),
            display_name: Some("User Two".into()),
            email: Some("u2@corp.test".into()),
            active: true,
            groups: vec![],
            roles: vec![],
            revocation_gen: 0,
            updated_at: 1,
        };
        let dir = CachedScimDirectory::build(
            7,
            vec![u1, u2],
            TokenKeys(vec![("hash-a".into(), "slot".into())]),
        );
        // external_id takes precedence over user_name.
        let by_ext = dir.enrichment(&identity_for("sub-ext", None)).unwrap();
        assert_eq!(by_ext.user_id, "usr_1");
        // SCIM group enrichment is disabled in the role-only authz model.
        assert!(by_ext.groups.is_empty());
        assert!(by_ext.roles.is_empty());
        // Falls back to user_name and email.
        assert_eq!(
            dir.enrichment(&identity_for("u1-name", None))
                .unwrap()
                .user_id,
            "usr_1"
        );
        assert_eq!(
            dir.enrichment(&identity_for("other", Some("u2@corp.test")))
                .unwrap()
                .user_id,
            "usr_2"
        );
        // Exact email matching (case-sensitive, matching matches_scim_user).
        assert!(
            dir.enrichment(&identity_for("other", Some("U2@CORP.TEST")))
                .is_none()
        );
        // Active token hash verification + Debug redaction.
        assert_eq!(dir.token_keys.lookup("hash-a").as_deref(), Some("slot"));
        assert!(dir.token_keys.lookup("hash-b").is_none());
        assert!(!format!("{dir:?}").contains("hash-a"));

        // Deterministic TTL and epoch checks without sleeping.
        let t0 = dir.loaded_at;
        assert!(dir.is_fresh_at(7, SCIM_DIRECTORY_CACHE_TTL, t0 + Duration::from_secs(4)));
        assert!(!dir.is_fresh_at(7, SCIM_DIRECTORY_CACHE_TTL, t0 + Duration::from_secs(5)));
        assert!(!dir.is_fresh_at(8, SCIM_DIRECTORY_CACHE_TTL, t0));
    }
}
