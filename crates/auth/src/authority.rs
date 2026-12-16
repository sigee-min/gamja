//! Runtime identity [`Authority`], sharded login rate-limiter, quarantine checks, and crypto helpers.

mod readonly;

pub use readonly::ReadonlyAuthorityOpen;

use crate::{
    Config, ExternalAuthState, authz, cache, oidc, records, scim, sts,
    table_store::{AuthTable, AuthTableKind},
};
use arc_swap::ArcSwap;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::{
    EnsurePlatformTablesRequest, PlatformTableClient, platform_specs::auth_sessions_spec,
};
use model::{CachePadded, Error, Result};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use std::{
    collections::BTreeSet,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const ATTEMPT_SHARDS: usize = 16;
const TOTAL_ATTEMPTS_CAPACITY: usize = 1024;
const REQUEST_SLOTS: u32 = 8;
const ARGON_SLOTS: u32 = 1;
const HTTP_SLOTS: u32 = 8;
const STATE_SLOTS: u32 = 8;
const CATALOG_SLOTS: u32 = 2;
const FILE_SLOTS: u32 = 2;
const JWT_SLOTS: u32 = 8;

pub(crate) fn attempt_shard_index(ip: IpAddr) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |byte: u64| hash = (hash ^ byte).wrapping_mul(0x0100_0000_01b3);
    match ip {
        IpAddr::V4(v4) => {
            mix(4);
            v4.octets().into_iter().for_each(|b| mix(u64::from(b)));
        }
        IpAddr::V6(v6) => {
            mix(6);
            v6.octets().into_iter().for_each(|b| mix(u64::from(b)));
        }
    }
    ((hash ^ (hash >> 16)) as usize) & (ATTEMPT_SHARDS - 1)
}

pub struct Authority {
    pub(crate) tables: PlatformTableClient,
    pub(crate) records: AuthTable,
    pub(crate) idp_oidc: Arc<oidc::IdpOidcStore>,
    pub(crate) idp_directory: Arc<scim::IdpDirectoryStore>,
    pub(crate) config: Config,
    pub(crate) external_auth: Arc<ArcSwap<ExternalAuthState>>,
    pub(crate) trusted_local_issuers: Arc<RwLock<BTreeSet<String>>>,
    pub(crate) quarantine: Arc<contracts::QuarantineSet>,
    pub(crate) authz_store: Arc<authz::AuthzStore>,
    pub(crate) authorizer: Arc<authz::Authorizer>,
    pub(crate) denials: authz::denial::AuthorityDenials,
    pub(crate) last_security_sync_ms: Arc<AtomicU64>,
    pub(crate) master: Zeroizing<[u8; 32]>,
    pub(crate) policy_gen: u64,
    pub(crate) requests: Arc<Semaphore>,
    pub(crate) argon: Arc<Semaphore>,
    pub(crate) attempts: [CachePadded<Mutex<cache::Attempts>>; ATTEMPT_SHARDS],
    pub(crate) oidc_client: oidc::Client,
    pub(crate) jwks_revision: tokio::sync::RwLock<Option<String>>,
    pub(crate) http_slots: Arc<Semaphore>,
    pub(crate) state_slots: Arc<Semaphore>,
    pub(crate) file_slots: Arc<Semaphore>,
    pub(crate) catalog_slots: Arc<Semaphore>,
    pub(crate) jwt_slots: Arc<Semaphore>,
    pub(crate) sts_cache: sts::StsSessionCache,
    pub(crate) scim_cache: scim::ScimDirectoryCache,
    pub(crate) local_revocation_epoch: Arc<AtomicU64>,
    pub(crate) applied_revocation_epoch: AtomicU64,
    pub(crate) local_authz_epochs: Arc<authz::store::AuthzEpochTracker>,
    pub(crate) applied_authz_epochs: authz::store::AuthzEpochTracker,
    closing: AtomicBool,
}

impl Authority {
    /// Credential-authority boot (id-vault, console): may create the auth master secret on first
    /// start and run configured bootstrap seeding.
    pub async fn new(tables: PlatformTableClient, config: Config) -> Result<Arc<Self>> {
        config.validate()?;
        // A cached table ID says nothing about this caller's write permission.
        let ensure = Arc::clone(tables.ensure());
        tokio::task::spawn_blocking(move || {
            let request = EnsurePlatformTablesRequest {
                tables: vec![auth_sessions_spec()],
            };
            let reply = ensure.ensure_platform_tables(&request)?;
            reply.validate()?;
            let spec = &request.tables[0];
            match reply.tables.as_slice() {
                [entry] if entry.name == spec.name && entry.service == spec.service => Ok(()),
                _ => Err(Error::backend_message(
                    "unexpected auth sessions ensure reply",
                )),
            }
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority admission worker failed".into()))??;
        let records = AuthTable::new(tables.clone(), AuthTableKind::Sessions);
        let (master, policy_gen) = records::initialize(records.clone(), config.limits).await?;
        let auth = Self::assemble(
            tables,
            config,
            records,
            master,
            policy_gen,
            Arc::new(model::time::SystemClock),
        )
        .await?;
        auth.recover_workload_registry().await?;
        Ok(auth)
    }

    async fn assemble(
        tables: PlatformTableClient,
        mut config: Config,
        records: AuthTable,
        master: [u8; 32],
        policy_gen: u64,
        clock: Arc<dyn model::time::Clock>,
    ) -> Result<Arc<Self>> {
        let idp_oidc = Arc::new(oidc::IdpOidcStore::new(
            tables.clone(),
            config.network.allow_insecure_loopback,
        ));
        let idp_directory = Arc::new(scim::IdpDirectoryStore::new(tables.clone()));
        let password = config.providers.bootstrap_admin_password.take();
        let seed_workload_oidc = std::mem::take(&mut config.providers.seed_workload_oidc_issuers);
        let bootstrap_file = config.authz.bootstrap_file.take();
        let oidc_client = oidc::Client::new(config.network.allow_insecure_loopback)?;
        let max_credentials = config.limits.max_credentials;
        let initial_external_auth = Arc::new(ArcSwap::from_pointee(
            config.providers.to_external_auth_state(),
        ));
        let authz_store = Arc::new(authz::AuthzStore::new(tables.clone(), config.authz.quotas)?);
        let quarantine = Arc::new(contracts::QuarantineSet::new());
        let (denials_state, denials) = authz::denial::AuthorityDenials::assemble(
            tables.clone(),
            config.ports.authz_denial_sink.clone(),
            config.ports.authz_denial_record_sink.clone(),
        );
        let last_security_sync_ms = Arc::new(AtomicU64::new(clock.now_ms()));
        let local_revocation_epoch = Arc::new(AtomicU64::new(0));
        let local_authz_epochs = authz_store.local_epochs_handle();
        let trusted_local_issuers = Arc::new(RwLock::new(BTreeSet::new()));
        let issuer_ext = initial_external_auth.clone();
        let issuer_idp_oidc = Arc::clone(&idp_oidc);
        let local_issuers_check = Arc::clone(&trusted_local_issuers);
        let authorizer = Arc::new(
            authz::Authorizer::new(
                authz_store.clone(),
                quarantine.clone(),
                denials,
                config
                    .authz
                    .security_max_staleness_secs
                    .saturating_mul(1_000),
                config.authz.effective_cache_bytes,
            )
            // Install the clock before attaching the shared freshness watermark.
            .with_clock(clock)
            .with_shared_epochs(
                last_security_sync_ms.clone(),
                local_revocation_epoch.clone(),
            )
            .with_authz_epochs(local_authz_epochs.clone())
            .with_fresh_issuer_check(Arc::new(move |issuer, freshness| {
                let norm = issuer.trim_end_matches('/');
                if matches!(norm, "" | "local" | "scim://directory" | "sts") {
                    return true;
                }
                if local_issuers_check.read().contains(norm) {
                    return true;
                }
                let ext = issuer_ext.load();
                let Ok(registry) = issuer_idp_oidc.for_authorization(freshness) else {
                    return false;
                };
                let workload_issuers = &registry.issuers;
                if registry.revision.is_none()
                    && ext.oidc.is_none()
                    && workload_issuers.is_empty()
                    && ext.saml.is_none()
                {
                    return true;
                }
                let matches_oidc = ext
                    .oidc
                    .as_ref()
                    .is_some_and(|o| o.issuer.trim_end_matches('/') == norm);
                let matches_workload = workload_issuers
                    .iter()
                    .any(|w| w.enabled && w.issuer_url.trim_end_matches('/') == norm);
                let matches_saml = ext
                    .saml
                    .as_ref()
                    .is_some_and(|s| s.core.entity_id.trim_end_matches('/') == norm);
                matches_oidc || matches_workload || matches_saml
            })),
        );
        let this = Arc::new(Self {
            tables,
            records,
            idp_oidc,
            idp_directory,
            config,
            external_auth: initial_external_auth,
            trusted_local_issuers,
            quarantine,
            authz_store,
            authorizer,
            denials: denials_state,
            last_security_sync_ms,
            master: Zeroizing::new(master),
            policy_gen,
            requests: Arc::new(Semaphore::new(REQUEST_SLOTS as usize)),
            argon: Arc::new(Semaphore::new(ARGON_SLOTS as usize)),
            attempts: std::array::from_fn(|_| {
                CachePadded::new(Mutex::new(cache::Attempts::with_capacity(
                    TOTAL_ATTEMPTS_CAPACITY / ATTEMPT_SHARDS,
                )))
            }),
            oidc_client,
            jwks_revision: Default::default(),
            http_slots: Arc::new(Semaphore::new(HTTP_SLOTS as usize)),
            state_slots: Arc::new(Semaphore::new(STATE_SLOTS as usize)),
            catalog_slots: Arc::new(Semaphore::new(CATALOG_SLOTS as usize)),
            file_slots: Arc::new(Semaphore::new(FILE_SLOTS as usize)),
            jwt_slots: Arc::new(Semaphore::new(JWT_SLOTS as usize)),
            sts_cache: sts::StsSessionCache::new(max_credentials),
            scim_cache: scim::ScimDirectoryCache::new(),
            local_revocation_epoch,
            applied_revocation_epoch: AtomicU64::new(0),
            local_authz_epochs,
            applied_authz_epochs: authz::store::AuthzEpochTracker::new(),
            closing: AtomicBool::new(false),
        });
        let (cur_policy_epoch, cur_resource_epoch) = this.authz_store.epoch_pair()?;
        this.local_authz_epochs
            .observe_pair(cur_policy_epoch, cur_resource_epoch);
        this.applied_authz_epochs
            .observe_pair(cur_policy_epoch, cur_resource_epoch);
        this.authz_store.verify_no_legacy_rbac_keys()?;
        this.hydrate_boot_revocation_state().await?;
        if !seed_workload_oidc.is_empty() {
            let store = Arc::clone(&this.idp_oidc);

            this.run_state_blocking("idp oidc seed worker failed", move || {
                store.replace_all(&seed_workload_oidc, true)
            })
            .await?;
        }
        if let Some(password) = password {
            this.bootstrap_admin(password).await?;
        }
        if let Some(path) = bootstrap_file {
            authz::bootstrap_from_file(&this.authz_store, &path)?;
        }
        Ok(this)
    }

    /// Derive a domain-separated 32-byte HMAC key from the cluster-persisted auth master secret
    /// so stateless gateway replicas can authenticate cross-pod tokens without pod-local RAM state.
    pub fn derive_domain_key(&self, domain: &[u8]) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(model::crypto::hmac_sha256(&*self.master, domain))
    }

    pub(crate) fn enter(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("authority is draining".into()));
        }
        let permit = Self::try_acquire_slot(&self.requests, "authority request limit reached")?;
        if self.closing.load(Ordering::Acquire) {
            return Err(Error::ResourceExhausted("authority is draining".into()));
        }
        Ok(permit)
    }

    /// Permanently close API admission and wait for real blocking work, including canceled HTTP jobs.
    /// Stop the HTTP listener and maintenance callers before invoking this method.
    pub async fn quiesce(&self, timeout: Duration) -> Result<()> {
        self.closing.store(true, Ordering::Release);
        tokio::time::timeout(timeout, async {
            if let Some(dav) = &self.config.ports.webdav {
                dav.quiesce(timeout).await?;
            }
            let _requests = self.requests.acquire_many(REQUEST_SLOTS).await;
            let _catalog = self.catalog_slots.acquire_many(CATALOG_SLOTS).await;
            let _files = self.file_slots.acquire_many(FILE_SLOTS).await;
            let _state = self.state_slots.acquire_many(STATE_SLOTS).await;
            let _jwt = self.jwt_slots.acquire_many(JWT_SLOTS).await;
            let _argon = self.argon.acquire_many(ARGON_SLOTS).await;
            self.denials.writer.flush_and_shutdown(timeout).await
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("authority workers did not drain before deadline".into())
        })?
    }

    pub(crate) fn signature(&self, domain: &str, message: &[u8]) -> [u8; 32] {
        model::crypto::hmac_sha256_parts(self.master.as_ref(), &[domain.as_bytes(), &[0], message])
    }

    pub(crate) fn verify_signature(&self, domain: &str, message: &[u8], tag: &[u8]) -> bool {
        let expected = self.signature(domain, message);
        model::crypto::ct_eq(&expected, tag)
    }

    fn try_acquire_slot(
        sem: &Arc<Semaphore>,
        busy: &'static str,
    ) -> Result<tokio::sync::OwnedSemaphorePermit> {
        sem.clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted(busy.into()))
    }

    pub(crate) async fn run_state_blocking<T: Send + 'static>(
        &self,
        worker_failed: &'static str,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = Self::try_acquire_slot(&self.state_slots, "authority state workers busy")?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| Error::ResourceExhausted(worker_failed.into()))?
    }

    pub(crate) async fn load(&self, key: String, max: usize) -> Result<Option<Vec<u8>>> {
        let records = self.records.clone();
        self.run_state_blocking("authority state worker failed", move || {
            let bytes = records.load(&key)?;
            if bytes.as_ref().is_some_and(|b| b.len() > max) {
                return Err(Error::Corruption(
                    "authority record exceeds type bound".into(),
                ));
            }
            Ok(bytes)
        })
        .await
    }

    pub(crate) fn check_login_attempt(&self, ip: IpAddr) -> Result<()> {
        self.attempts[attempt_shard_index(ip)].lock().check(ip)
    }

    /// Quarantine a principal in the wait-free `ArcSwap` quarantine set.
    pub fn quarantine_principal(
        &self,
        record: contracts::security_shield::QuarantinedPrincipal,
    ) -> Result<()> {
        self.quarantine.quarantine(record)
    }

    /// Remove a principal from quarantine, returning the prior record if present.
    pub fn unquarantine_principal(
        &self,
        principal_id: &str,
    ) -> Option<contracts::security_shield::QuarantinedPrincipal> {
        self.quarantine.unquarantine(principal_id)
    }

    /// Atomically replace the active quarantine list.
    pub fn replace_quarantine_list(
        &self,
        records: Vec<contracts::security_shield::QuarantinedPrincipal>,
    ) -> Result<()> {
        self.quarantine.replace_list(records)
    }

    /// Return the pure role-only [`authz::AuthzStore`].
    pub fn authz_store(&self) -> &Arc<authz::AuthzStore> {
        &self.authz_store
    }

    /// Return the unified 4-stage [`authz::Authorizer`].
    pub fn authorizer(&self) -> &Arc<authz::Authorizer> {
        &self.authorizer
    }

    /// Acquire a top-level request admission permit while the authority is open.
    pub fn enter_http_request(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        self.enter()
    }

    /// Try to acquire a bounded HTTP concurrency slot.
    pub fn try_acquire_http_slot(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        Self::try_acquire_slot(&self.http_slots, "busy")
    }

    /// Try to acquire a bounded catalog/metadata worker slot.
    pub fn try_acquire_catalog_slot(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        Self::try_acquire_slot(&self.catalog_slots, "catalog workers busy")
    }

    /// Try to acquire a bounded file-transfer worker slot.
    pub fn try_acquire_file_slot(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        Self::try_acquire_slot(&self.file_slots, "file transfers busy")
    }

    /// Configured public origin URL.
    pub fn public_origin(&self) -> &url::Url {
        &self.config.network.public_origin
    }

    /// Optional configured public S3 endpoint advertised to console users.
    pub fn s3_endpoint(&self) -> Option<&str> {
        self.config.network.s3_endpoint.as_deref()
    }

    /// Return `true` when an embedded WebDAV service port is mounted on this authority.
    pub fn webdav_enabled(&self) -> bool {
        self.config.ports.webdav.is_some()
    }

    /// Optional shared memory reservation callback for bounded streaming transfers.
    pub fn memory_reserve(&self) -> Option<&Arc<crate::MemoryReserve>> {
        self.config.ports.memory_reserve.as_ref()
    }

    /// Resolve effective IAM [`crate::user::Access`] for a browser session cookie and optional CSRF token.
    pub async fn resolve_session_access(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<crate::user::Access> {
        self.session_access(cookie, csrf).await
    }

    /// Resolve effective IAM [`crate::user::Access`] and optional external [`crate::identity::Identity`].
    pub async fn resolve_session_access_with_identity(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<(crate::user::Access, Option<crate::identity::Identity>)> {
        self.session_access_with_context(cookie, csrf).await
    }

    /// Resolve optional external [`crate::identity::Identity`] attached to a session cookie.
    pub async fn resolve_session_identity(
        &self,
        cookie: &str,
    ) -> Result<Option<crate::identity::Identity>> {
        self.session_identity(cookie).await
    }

    /// Authenticate a session and require `(action, resource)` permission via `Authorizer`.
    pub async fn require_session_action(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<(String, crate::user::Access)> {
        self.authorize_privileged_action(cookie, csrf, action, resource)
            .await
    }

    /// Fail closed if `principal` (or `owner`) is quarantined against writes.
    pub fn check_principal_write_allowed(
        &self,
        principal: &str,
        owner: Option<&str>,
    ) -> Result<()> {
        self.check_write_allowed(principal, owner)
    }

    /// Fail closed if `principal` (or `owner`) is quarantined against reads.
    pub fn check_principal_read_allowed(&self, principal: &str, owner: Option<&str>) -> Result<()> {
        self.check_read_allowed(principal, owner)
    }

    /// Read all federated Workload OIDC issuers from canonical `_gamja.idp.oidc`.
    pub async fn list_workload_oidc_issuers(
        &self,
    ) -> Result<Vec<contracts::ops::WorkloadOidcIssuerConfig>> {
        let _permit = self.enter()?;
        let store = Arc::clone(&self.idp_oidc);
        self.run_state_blocking("idp oidc list worker failed", move || {
            store.load_from_table()
        })
        .await
    }

    /// Validate and atomically replace all federated Workload OIDC issuers in canonical `_gamja.idp.oidc`,
    /// clearing JWKS caches and bumping the cluster revocation epoch so `gamja-id` picks up changes immediately.
    pub async fn replace_workload_oidc_issuers(
        &self,
        issuers: Vec<contracts::ops::WorkloadOidcIssuerConfig>,
    ) -> Result<Vec<contracts::ops::WorkloadOidcIssuerConfig>> {
        self.replace_admin_issuers(issuers, || async { Err(Error::Unauthorized) })
            .await
    }

    /// Capture the registry preimage *before* asking Controller for the live
    /// primary projection. A competing settings writer must replace this row
    /// first, even if it changes the primary back before our write.
    pub async fn replace_admin_issuers<F, R>(
        &self,
        issuers: Vec<contracts::ops::WorkloadOidcIssuerConfig>,
        read_controller: F,
    ) -> Result<Vec<contracts::ops::WorkloadOidcIssuerConfig>>
    where
        F: FnOnce() -> R,
        R: std::future::Future<Output = Result<contracts::ops::ExternalAuthRuntimeConfig>>,
    {
        let _permit = self.enter()?;
        let store = Arc::clone(&self.idp_oidc);
        self.recover_workload_registry().await?;
        let enrollment = if issuers.iter().any(|i| !i.operator_bindings.is_empty()) {
            let reader = Arc::clone(&store);
            let before = self
                .run_state_blocking("issuer enrollment preimage", move || reader.current())
                .await?;
            if before.as_ref().is_some_and(|r| r.pending) {
                return Err(Error::Conflict("issuer transition pending".into()));
            }
            Some((before, read_controller().await?))
        } else {
            None
        };
        let saved = self
            .run_state_blocking("idp oidc replace worker failed", move || {
                store
                    .replace_fenced(&issuers, false, enrollment)?
                    .ok_or_else(|| Error::corruption("missing OIDC commit"))
            })
            .await?;
        self.recover_workload_registry().await?;
        Ok(saved.issuers)
    }

    /// Return the last security sync timestamp (epoch milliseconds) observed by this authority.
    pub fn last_security_sync_ms(&self) -> u64 {
        self.last_security_sync_ms.load(Ordering::Acquire)
    }

    /// Record a completed composite security-sync pass (quarantine + revocation epoch + authz epoch).
    pub fn record_security_sync_at(&self, now_ms: u64) {
        self.authorizer.record_security_sync_at(now_ms);
    }

    /// Poll `authz/v1/epoch` and invalidate compiled `EffectiveSet` and signing-session caches
    /// whenever the committed authz generation has advanced past the last applied cache
    /// invalidation boundary (even if live authorization or local CAS commits already observed
    /// the newer committed epoch).
    ///
    /// Note: does NOT advance `Authorizer::last_security_sync_ms`; composite security sync
    /// records sync freshness only when quarantine, revocation epoch, and authz epoch all succeed.
    pub fn sync_authz_epoch(&self) -> Result<bool> {
        // A pending publication deliberately has not advanced the epoch yet.
        self.authz_store.sync_publications()?;
        let (remote_policy, remote_resource) = self.authz_store.epoch_pair()?;
        self.local_authz_epochs
            .observe_pair(remote_policy, remote_resource);
        let (committed_policy, committed_resource) = self.local_authz_epochs.load_pair();
        let (applied_policy, applied_resource) = self.applied_authz_epochs.load_pair();
        if committed_policy > applied_policy || committed_resource > applied_resource {
            self.authorizer.invalidate_cache();
            self.sts_cache.invalidate_all();
            let _ = self
                .applied_authz_epochs
                .observe_pair(committed_policy, committed_resource);
            return Ok(true);
        }
        Ok(false)
    }

    /// Wait-free check whether `principal_id` is currently quarantined.
    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        self.quarantine.is_quarantined(principal_id)
    }

    /// Snapshot all currently quarantined principals.
    pub fn list_quarantined(&self) -> Vec<contracts::security_shield::QuarantinedPrincipal> {
        self.quarantine.list()
    }

    /// Control whether quarantined principals are also blocked from read inspection.
    pub fn set_quarantine_block_reads(&self, block: bool) {
        self.quarantine.set_block_reads(block);
    }

    /// Returns `true` when quarantined principals are also blocked from read inspection.
    pub fn quarantine_blocks_reads(&self) -> bool {
        self.quarantine.block_reads()
    }

    /// Enforce that neither `principal_id` nor optional `subject` is quarantined for write/mutation/STS ops.
    pub fn check_write_allowed(&self, principal_id: &str, subject: Option<&str>) -> Result<()> {
        if self.quarantine.is_quarantined(principal_id)
            || subject.is_some_and(|s| self.quarantine.is_quarantined(s))
        {
            return Err(contracts::QuarantineSet::denied_error());
        }
        Ok(())
    }

    pub async fn status(&self) -> Result<Status> {
        let _permit = self.enter()?;
        let admin = self.admin_record().await?;
        let ext = self.external_auth.load();
        Ok(Status {
            oidc_configured: ext.oidc.is_some(),
            oidc_issuer: ext.oidc.as_ref().map(|o| o.issuer.clone()),
            saml_configured: ext.saml.is_some(),
            saml_label: ext.saml.as_ref().and_then(|s| s.core.label.clone()),
            saml_entity_id: ext.saml.as_ref().map(|s| s.core.entity_id.clone()),
            scim_configured: ext.scim.enabled,
            rbac_configured: false,
            rbac_scopes: Vec::new(),
            rbac_revision: None,
            local_admin_initialized: admin.is_some(),
            local_admin_disabled: admin.is_some_and(|a| a.disabled),
        })
    }
}

#[derive(Serialize)]
pub struct Status {
    pub rbac_configured: bool,
    pub rbac_scopes: Vec<String>,
    pub rbac_revision: Option<String>,
    pub oidc_configured: bool,
    pub oidc_issuer: Option<String>,
    pub saml_configured: bool,
    pub saml_label: Option<String>,
    pub saml_entity_id: Option<String>,
    pub scim_configured: bool,
    pub local_admin_initialized: bool,
    pub local_admin_disabled: bool,
}

pub(crate) fn now() -> Result<u64> {
    Ok(model::time::now_secs())
}

pub(crate) fn random(bytes: usize) -> Result<String> {
    let mut value = vec![0; bytes];
    getrandom::fill(&mut value).map_err(Error::backend)?;
    Ok(URL_SAFE_NO_PAD.encode(value))
}

pub(crate) fn digest(bytes: &[u8]) -> [u8; 32] {
    model::crypto::sha256(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[tokio::test]
    async fn open_readonly_never_initializes_auth_state_and_fails_closed_until_seeded() {
        let tables = crate::test_support::mem_tables();
        let cfg = crate::test_support::loopback_cfg;
        for _ in 0..2 {
            let Err(err) = Authority::open_readonly(tables.clone(), cfg()).await else {
                panic!("read-only boot must not create the auth master secret");
            };
            assert!(matches!(err, Error::ResourceExhausted(_)), "{err:?}");
        }
        let mut seeding = cfg();
        seeding.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("correct horse battery".into()));
        assert!(matches!(
            Authority::open_readonly(tables.clone(), seeding).await,
            Err(Error::InvalidArgument(_))
        ));

        let writer = Authority::new(tables.clone(), cfg()).await.unwrap();
        let reader = Authority::open_readonly(tables, cfg()).await.unwrap();
        assert_eq!(*writer.master, *reader.master);
    }

    #[test]
    fn sharded_attempts_rate_limit_padding_and_isolation() {
        assert_eq!(
            std::mem::align_of::<CachePadded<Mutex<cache::Attempts>>>(),
            model::CACHE_LINE_ALIGN
        );
        assert!(
            std::mem::size_of::<CachePadded<Mutex<cache::Attempts>>>() >= model::CACHE_LINE_ALIGN
        );

        let shards: [CachePadded<Mutex<cache::Attempts>>; ATTEMPT_SHARDS] =
            std::array::from_fn(|_| {
                CachePadded::new(Mutex::new(cache::Attempts::with_capacity(
                    TOTAL_ATTEMPTS_CAPACITY / ATTEMPT_SHARDS,
                )))
            });

        let mut seen_shards = HashSet::new();
        for host in 1..=64u8 {
            let ip: IpAddr = format!("10.0.0.{host}").parse().unwrap();
            seen_shards.insert(attempt_shard_index(ip));
        }
        assert!(seen_shards.len() >= 10);

        let ip_a: IpAddr = "192.0.2.10".parse().unwrap();
        let ip_b: IpAddr = "198.51.100.20".parse().unwrap();
        for _ in 0..5 {
            shards[attempt_shard_index(ip_a)]
                .lock()
                .check(ip_a)
                .unwrap();
        }
        assert!(matches!(
            shards[attempt_shard_index(ip_a)].lock().check(ip_a),
            Err(Error::ResourceExhausted(_))
        ));
        // Distinct IP keeps full allowance even across shards.
        for _ in 0..5 {
            shards[attempt_shard_index(ip_b)]
                .lock()
                .check(ip_b)
                .unwrap();
        }
        assert!(matches!(
            shards[attempt_shard_index(ip_b)].lock().check(ip_b),
            Err(Error::ResourceExhausted(_))
        ));
    }

    struct BlockingGate {
        entered: Option<tokio::sync::oneshot::Sender<()>>,
        release: std::sync::mpsc::Receiver<Result<()>>,
    }

    #[derive(Default)]
    struct GatedMemTable {
        inner: contracts::test_support::MemTable,
        query_gate: Mutex<Option<BlockingGate>>,
        commit_gate: Mutex<Option<BlockingGate>>,
        deny_ensure: AtomicBool,
        lose_reply: AtomicBool,
        single_page_item: AtomicBool,
    }

    impl GatedMemTable {
        fn into_client(self: &Arc<Self>) -> PlatformTableClient {
            PlatformTableClient::from_unified(Arc::clone(self))
        }

        fn arm_gate(
            slot: &Mutex<Option<BlockingGate>>,
        ) -> (
            tokio::sync::oneshot::Receiver<()>,
            std::sync::mpsc::Sender<Result<()>>,
        ) {
            let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            *slot.lock() = Some(BlockingGate {
                entered: Some(entered_tx),
                release: release_rx,
            });
            (entered_rx, release_tx)
        }

        fn arm_query(
            &self,
        ) -> (
            tokio::sync::oneshot::Receiver<()>,
            std::sync::mpsc::Sender<Result<()>>,
        ) {
            Self::arm_gate(&self.query_gate)
        }

        fn arm_commit(
            &self,
        ) -> (
            tokio::sync::oneshot::Receiver<()>,
            std::sync::mpsc::Sender<Result<()>>,
        ) {
            Self::arm_gate(&self.commit_gate)
        }

        fn wait_gate(slot: &Mutex<Option<BlockingGate>>) -> Result<()> {
            let Some(mut gate) = slot.lock().take() else {
                return Ok(());
            };
            if let Some(tx) = gate.entered.take() {
                let _ = tx.send(());
            }
            match gate.release.recv() {
                Ok(outcome) => outcome,
                Err(_) => Ok(()),
            }
        }
    }

    impl contracts::table::TablePort for GatedMemTable {
        fn put_item(
            &self,
            req: &contracts::table::PutItemReq,
        ) -> Result<contracts::table::PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(
            &self,
            req: &contracts::table::GetItemReq,
        ) -> Result<contracts::table::GetItemResp> {
            self.inner.get_item(req)
        }
        fn update_item(
            &self,
            req: &contracts::table::UpdateItemReq,
        ) -> Result<contracts::table::UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(
            &self,
            req: &contracts::table::DeleteItemReq,
        ) -> Result<contracts::table::DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &contracts::table::QueryReq) -> Result<contracts::table::QueryResp> {
            let mut req = req.clone();
            if self.single_page_item.load(Ordering::Acquire) {
                req.limit = 1;
            }
            let result = self.inner.query(&req);
            Self::wait_gate(&self.query_gate)?;
            result
        }
        fn batch_get(
            &self,
            req: &contracts::table::BatchGetReq,
        ) -> Result<contracts::table::BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(
            &self,
            req: &contracts::table::BatchWriteReq,
        ) -> Result<contracts::table::BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(
            &self,
            req: &contracts::table::TransactWriteReq,
        ) -> Result<contracts::table::TransactWriteResp> {
            Self::wait_gate(&self.commit_gate)?;
            let reply = self.inner.transact_write(req)?;
            if self.lose_reply.swap(false, Ordering::AcqRel) {
                return Err(Error::OutcomeUnknown("lost transaction response".into()));
            }
            Ok(reply)
        }
        fn prepare_transact_item(
            &self,
            req: &contracts::table::PrepareTransactReq,
        ) -> Result<contracts::table::PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &contracts::table::CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &contracts::table::AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(
            &self,
            table_id: contracts::table::TableId,
        ) -> Result<contracts::table::TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    impl contracts::table::PartitionDirectoryPort for GatedMemTable {
        fn get_table_schema(
            &self,
            table_id: contracts::table::TableId,
        ) -> Result<contracts::table::TableSchema> {
            self.inner.get_table_schema(table_id)
        }
        fn get_table_schema_by_name(
            &self,
            name: &contracts::table::TableName,
        ) -> Result<contracts::table::TableSchema> {
            self.inner.get_table_schema_by_name(name)
        }
        fn get_directory(
            &self,
            table_id: contracts::table::TableId,
        ) -> Result<contracts::table::PartitionDirectorySnapshot> {
            self.inner.get_directory(table_id)
        }
        fn route_key(
            &self,
            table_id: contracts::table::TableId,
            pk_bytes: &[u8],
        ) -> Result<contracts::table::PartitionRange> {
            self.inner.route_key(table_id, pk_bytes)
        }
        fn is_platform_managed_table(&self, table_id: contracts::table::TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }

    impl contracts::table::PlatformTableEnsurePort for GatedMemTable {
        fn ensure_platform_tables(
            &self,
            req: &contracts::table::EnsurePlatformTablesRequest,
        ) -> Result<contracts::table::EnsurePlatformTablesReply> {
            if self.deny_ensure.load(Ordering::Acquire) {
                assert_eq!(req.tables, vec![auth_sessions_spec()]);
                return Err(Error::Unauthorized);
            }
            self.inner.ensure_platform_tables(req)
        }
    }

    #[tokio::test]
    async fn writable_admission_checks_permission_even_with_cached_sessions_id() -> Result<()> {
        let table = Arc::new(GatedMemTable::default());
        let client = table.into_client();
        let cfg = crate::test_support::loopback_cfg;
        Authority::new(client.clone(), cfg()).await?;
        let tid = client.ensure_table(&auth_sessions_spec())?;
        table.deny_ensure.store(true, Ordering::Release);
        assert_eq!(client.ensure_table(&auth_sessions_spec())?, tid);
        assert!(matches!(
            Authority::new(client, cfg()).await,
            Err(Error::Unauthorized)
        ));
        Ok(())
    }

    fn sample_workload_issuer() -> contracts::ops::WorkloadOidcIssuerConfig {
        contracts::ops::WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: "k8s-prod".into(),
            issuer_url: "https://issuer.example.com".into(),
            audiences: vec!["sts.gamja.internal".into()],
            allowed_algorithms: Vec::new(),
            jwks_uri_override: None,
            enabled: true,
        }
    }

    fn custom_issuers(count: usize) -> Vec<contracts::ops::WorkloadOidcIssuerConfig> {
        (0..count)
            .map(|n| contracts::ops::WorkloadOidcIssuerConfig {
                operator_bindings: vec![],
                name: format!("orchard-{n}"),
                issuer_url: format!("https://orchard-{n}.example.org"),
                ..sample_workload_issuer()
            })
            .collect()
    }

    #[tokio::test]
    async fn unversioned_registry_is_adopted_without_reseeding_or_retaining_old_rows() -> Result<()>
    {
        use contracts::table::{
            AttributeValue, PutItemReq, ReturnValues, platform_specs::idp_oidc_spec,
        };
        let table = Arc::new(GatedMemTable::default());
        let client = table.into_client();
        let id = client.ensure_table(&idp_oidc_spec())?;
        let original = sample_workload_issuer();
        client.tables().put_item(&PutItemReq {
            table_id: id,
            item: [
                (
                    "pk".into(),
                    AttributeValue::S(oidc::idp_store::PK_WORKLOAD_OIDC.into()),
                ),
                (
                    "sk".into(),
                    AttributeValue::S(format!("00#{}", original.name)),
                ),
                (
                    "payload".into(),
                    AttributeValue::S(serde_json::to_string(&original).unwrap()),
                ),
            ]
            .into(),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        let mut config = crate::test_support::loopback_cfg();
        config.providers.seed_workload_oidc_issuers = custom_issuers(1);
        let auth = Authority::new(client, config).await?;
        assert_eq!(auth.list_workload_oidc_issuers().await?, vec![original]);
        let next = custom_issuers(3);
        auth.replace_workload_oidc_issuers(next.clone()).await?;
        let reopened =
            Authority::new(table.into_client(), crate::test_support::loopback_cfg()).await?;
        assert_eq!(reopened.list_workload_oidc_issuers().await?, next);
        Ok(())
    }

    #[tokio::test]
    async fn ambiguous_oidc_commit_resolves_only_its_own_revision_across_reopen() -> Result<()> {
        let table = Arc::new(GatedMemTable::default());
        let open = || Authority::new(table.into_client(), crate::test_support::loopback_cfg());
        let auth = open().await?;
        let old = custom_issuers(2);
        auth.replace_workload_oidc_issuers(old.clone()).await?;
        let epoch = auth.local_revocation_epoch();
        let (entered, release) = table.arm_commit();
        let writer = tokio::spawn({
            let auth = auth.clone();
            async move {
                auth.replace_workload_oidc_issuers(vec![sample_workload_issuer()])
                    .await
            }
        });
        entered.await.unwrap();
        release
            .send(Err(Error::OutcomeUnknown("before apply".into())))
            .unwrap();
        assert!(matches!(
            writer.await.unwrap(),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(auth.local_revocation_epoch(), epoch);
        assert_eq!(open().await?.list_workload_oidc_issuers().await?, old);
        table.lose_reply.store(true, Ordering::Release);
        let next = vec![sample_workload_issuer()];
        assert_eq!(
            auth.replace_workload_oidc_issuers(next.clone()).await?,
            next
        );
        assert!(auth.local_revocation_epoch() > epoch);
        assert_eq!(open().await?.list_workload_oidc_issuers().await?, next);
        Ok(())
    }

    #[tokio::test]
    async fn pending_oidc_invalidation_fences_readers_and_empty_registry_survives_seed()
    -> Result<()> {
        let table = Arc::new(GatedMemTable::default());
        let config = || {
            let mut cfg = crate::test_support::loopback_cfg();
            cfg.providers.seed_workload_oidc_issuers = custom_issuers(2);
            cfg
        };
        let auth = Authority::new(table.into_client(), config()).await?;
        let peer =
            Authority::open_readonly(table.into_client(), crate::test_support::loopback_cfg())
                .await?;
        let epoch = auth.local_revocation_epoch();
        assert_eq!(peer.idp_oidc.cached_or_load()?.issuers, custom_issuers(2));
        // Crash after the durable transaction, before clearing JWKS or bumping the epoch.
        auth.idp_oidc.replace_all(&[], false)?;
        drop(auth);
        assert!(peer.idp_oidc.cached_or_load().is_err());
        assert!(peer.list_workload_oidc_issuers().await.is_err());
        let reopened = Authority::new(table.into_client(), config()).await?;
        assert!(reopened.local_revocation_epoch() > epoch);
        assert!(peer.idp_oidc.cached_or_load()?.issuers.is_empty());
        let again = Authority::new(table.into_client(), config()).await?;
        assert_eq!(
            again.local_revocation_epoch(),
            reopened.local_revocation_epoch()
        );
        assert!(again.list_workload_oidc_issuers().await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn stale_oidc_writer_rolls_back_entire_diff_and_late_page_cannot_publish() -> Result<()> {
        let table = Arc::new(GatedMemTable::default());
        let auth = Authority::new(table.into_client(), crate::test_support::loopback_cfg()).await?;
        let peer = Authority::new(table.into_client(), crate::test_support::loopback_cfg()).await?;
        let (entered, release) = table.arm_commit();
        let stale = tokio::spawn({
            let auth = auth.clone();
            async move {
                auth.replace_workload_oidc_issuers(vec![sample_workload_issuer()])
                    .await
            }
        });
        entered.await.unwrap();
        let max = contracts::ops::MAX_WORKLOAD_OIDC_ISSUERS;
        assert!(
            peer.replace_workload_oidc_issuers(custom_issuers(max + 1))
                .await
                .is_err()
        );
        let full = custom_issuers(max);
        peer.replace_workload_oidc_issuers(full.clone()).await?;
        release.send(Ok(())).unwrap();
        assert!(matches!(stale.await.unwrap(), Err(Error::Conflict(_))));
        table.single_page_item.store(true, Ordering::Release);
        assert_eq!(auth.list_workload_oidc_issuers().await?, full);
        let (entered, release) = table.arm_query();
        let loader = tokio::task::spawn_blocking({
            let store = auth.idp_oidc.clone();
            move || store.cached_or_load()
        });
        entered.await.unwrap();
        peer.replace_workload_oidc_issuers(Vec::new()).await?;
        assert!(auth.idp_oidc.cached_or_load()?.issuers.is_empty());
        release.send(Ok(())).unwrap();
        assert!(loader.await.unwrap().is_err());
        assert!(auth.idp_oidc.cached_or_load()?.issuers.is_empty());
        Ok(())
    }

    fn sample_external_identity() -> crate::identity::Identity {
        crate::identity::Identity {
            provider: crate::identity::IdentityProvider::Oidc,
            issuer: "https://issuer.example.com".into(),
            subject: "sub-1".into(),
            ..Default::default()
        }
    }

    fn assert_all_permits_reclaimed(auth: &Authority) {
        assert_eq!(auth.requests.available_permits(), REQUEST_SLOTS as usize);
        assert_eq!(auth.state_slots.available_permits(), STATE_SLOTS as usize);
    }

    #[tokio::test]
    async fn workload_issuer_list_and_replace_reclaim_permits_on_success_error_and_exhaustion() {
        let table = Arc::new(GatedMemTable::default());
        let auth = Authority::new(table.into_client(), crate::test_support::loopback_cfg())
            .await
            .unwrap();

        // Success path for replace + list.
        let saved = auth
            .replace_workload_oidc_issuers(vec![sample_workload_issuer()])
            .await
            .unwrap();
        assert_eq!(saved.len(), 1);
        assert_all_permits_reclaimed(&auth);

        let listed = auth.list_workload_oidc_issuers().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_all_permits_reclaimed(&auth);

        // Error path for list.
        let (entered, release) = table.arm_query();
        let list_fut = tokio::spawn({
            let auth = Arc::clone(&auth);
            async move { auth.list_workload_oidc_issuers().await }
        });
        entered.await.unwrap();
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );
        release
            .send(Err(Error::backend_message("injected list failure")))
            .unwrap();
        assert!(list_fut.await.unwrap().is_err());
        assert_all_permits_reclaimed(&auth);

        // Error path for replace.
        let (entered, release) = table.arm_commit();
        let replace_fut = tokio::spawn({
            let auth = Arc::clone(&auth);
            async move {
                auth.replace_workload_oidc_issuers(vec![sample_workload_issuer()])
                    .await
            }
        });
        entered.await.unwrap();
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );
        release
            .send(Err(Error::backend_message("injected replace failure")))
            .unwrap();
        assert!(replace_fut.await.unwrap().is_err());
        assert_all_permits_reclaimed(&auth);

        // Exercise a cold rebuild so the query gate runs inside the state worker.
        let id = sample_external_identity();
        let (entered, release) = table.arm_query();
        let role_fut = tokio::spawn({
            let auth = Arc::clone(&auth);
            let id = id.clone();
            async move {
                auth.resolve_role_for_external_identity(&id, "sts:AssumeRoleWithWebIdentity")
                    .await
            }
        });
        entered.await.unwrap();
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );
        release
            .send(Err(Error::backend_message("injected role lookup failure")))
            .unwrap();
        assert!(role_fut.await.unwrap().is_err());
        assert_all_permits_reclaimed(&auth);
        assert!(
            auth.resolve_role_for_external_identity(
                &id,
                contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY
            )
            .await
            .unwrap()
            .is_none()
        );
        assert_all_permits_reclaimed(&auth);

        // Exhaustion path: holding all state_slots rejects all three operations without spawning.
        let held = auth
            .state_slots
            .clone()
            .acquire_many_owned(STATE_SLOTS)
            .await
            .unwrap();
        assert!(matches!(
            auth.list_workload_oidc_issuers().await,
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            auth.replace_workload_oidc_issuers(vec![sample_workload_issuer()])
                .await,
            Err(Error::ResourceExhausted(_))
        ));
        assert!(matches!(
            auth.resolve_role_for_external_identity(&id, "sts:AssumeRoleWithWebIdentity")
                .await,
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(auth.requests.available_permits(), REQUEST_SLOTS as usize);
        drop(held);
        assert_all_permits_reclaimed(&auth);
    }

    #[tokio::test]
    async fn cancelling_workload_issuer_list_holds_worker_permit_until_quiesce_drains() {
        let table = Arc::new(GatedMemTable::default());
        let auth = Authority::new(table.into_client(), crate::test_support::loopback_cfg())
            .await
            .unwrap();
        auth.replace_workload_oidc_issuers(vec![sample_workload_issuer()])
            .await
            .unwrap();

        let (entered, release) = table.arm_query();
        let task = tokio::spawn({
            let auth = Arc::clone(&auth);
            async move { auth.list_workload_oidc_issuers().await }
        });
        entered.await.unwrap();
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        task.abort();
        let join_err = task.await.unwrap_err();
        assert!(join_err.is_cancelled());
        // Outer request permit dropped on cancellation, but blocking worker still holds state_slots.
        assert_eq!(auth.requests.available_permits(), REQUEST_SLOTS as usize);
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        assert!(matches!(
            auth.quiesce(Duration::from_millis(50)).await,
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        release.send(Ok(())).unwrap();
        auth.quiesce(Duration::from_secs(2)).await.unwrap();
        assert_all_permits_reclaimed(&auth);
    }

    #[tokio::test]
    async fn cancelling_workload_issuer_replace_holds_worker_permit_until_quiesce_drains() {
        let table = Arc::new(GatedMemTable::default());
        let auth = Authority::new(table.into_client(), crate::test_support::loopback_cfg())
            .await
            .unwrap();

        let (entered, release) = table.arm_commit();
        let task = tokio::spawn({
            let auth = Arc::clone(&auth);
            async move {
                auth.replace_workload_oidc_issuers(vec![sample_workload_issuer()])
                    .await
            }
        });
        entered.await.unwrap();
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        task.abort();
        let join_err = task.await.unwrap_err();
        assert!(join_err.is_cancelled());
        assert_eq!(auth.requests.available_permits(), REQUEST_SLOTS as usize);
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        assert!(matches!(
            auth.quiesce(Duration::from_millis(50)).await,
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        release.send(Ok(())).unwrap();
        auth.quiesce(Duration::from_secs(2)).await.unwrap();
        assert_all_permits_reclaimed(&auth);
    }

    #[tokio::test]
    async fn cancelling_role_lookup_holds_worker_permit_until_quiesce_drains() {
        let table = Arc::new(GatedMemTable::default());
        let auth = Authority::new(table.into_client(), crate::test_support::loopback_cfg())
            .await
            .unwrap();
        let id = sample_external_identity();
        let (entered, release) = table.arm_query();
        let task = tokio::spawn({
            let auth = Arc::clone(&auth);
            async move {
                auth.resolve_role_for_external_identity(&id, "sts:AssumeRoleWithWebIdentity")
                    .await
            }
        });
        entered.await.unwrap();
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        task.abort();
        let join_err = task.await.unwrap_err();
        assert!(join_err.is_cancelled());
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        assert!(matches!(
            auth.quiesce(Duration::from_millis(50)).await,
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(
            auth.state_slots.available_permits(),
            STATE_SLOTS as usize - 1
        );

        release.send(Ok(())).unwrap();
        auth.quiesce(Duration::from_secs(2)).await.unwrap();
        assert_all_permits_reclaimed(&auth);
    }
}
