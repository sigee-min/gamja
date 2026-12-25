//! DIP-clean stateless gateway security synchronization SSOT.
//!
//! Keeps `gateway-kit` decoupled from `auth` while providing one canonical authority for:
//! - loading and applying principal quarantine lists from [`transport::AgentPool`];
//! - running quarantine sync alongside an injected revocation-epoch sync hook so transient
//!   quarantine load failures never short-circuit revocation-epoch invalidation.

use contracts::{
    security_shield::QuarantinedPrincipal,
    shield::{
        SHIELD_QUARANTINE_SCOPE, decode_quarantined_principal, parse_quarantine_revision,
        quarantine_revision_key,
    },
    table::{
        AttributeValue, GetItemReq, KeyCondition, MAX_QUERY_LIMIT, PlatformTableClient, QueryReq,
        TableId, platform_specs::shield_quarantine_spec,
    },
};
use model::{Error, Result, time::now_secs};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::AgentPool;

#[cfg(feature = "authority")]
mod authority;

#[cfg(feature = "sigv4")]
pub use auth::http::front_door::FrontDoorTransport;
#[cfg(feature = "authority")]
pub use authority::{
    GatewayAuthorizer, open_readonly_gateway_authority,
    open_readonly_gateway_authority_with_tables, spawn_authority_security_sync,
    sync_authority_security_state,
};

/// Default interval between stateless gateway security sync ticks (`1s`).
pub const DEFAULT_SECURITY_SYNC_INTERVAL: Duration = Duration::from_secs(1);

/// Default maximum allowable gap between security state syncs (`120s`).
pub const DEFAULT_SECURITY_MAX_STALENESS_MS: u64 =
    model::DEFAULT_SECURITY_MAX_STALENESS_SECS * 1_000;

/// Maximum number of active quarantine records accumulated during a single gateway sync pass.
pub const MAX_QUARANTINE_RECORDS: usize = 16_384;

/// Maximum total encoded bytes accumulated across active quarantine records in a single sync pass (`16 MiB`).
pub const MAX_QUARANTINE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum total rows scanned (including expired/discarded rows) during a single quarantine sync pass.
pub const MAX_QUARANTINE_SCANNED_ROWS: usize = 65_536;

/// Maximum number of query pages fetched during a single quarantine sync pass.
pub const MAX_QUARANTINE_SCAN_PAGES: usize = 64;

/// Explicit memory and scan budgets enforced during quarantine snapshot synchronization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuarantineSyncBudget {
    pub max_records: usize,
    pub max_bytes: usize,
    pub max_scanned_rows: usize,
    pub max_scan_pages: usize,
}

impl Default for QuarantineSyncBudget {
    fn default() -> Self {
        Self {
            max_records: MAX_QUARANTINE_RECORDS,
            max_bytes: MAX_QUARANTINE_BYTES,
            max_scanned_rows: MAX_QUARANTINE_SCANNED_ROWS,
            max_scan_pages: MAX_QUARANTINE_SCAN_PAGES,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QuarantineSyncState {
    table_id: TableId,
    revision: Option<u64>,
    digest: [u8; 32],
    next_expiry_secs: Option<u64>,
}

/// Per-component result status returned from a unified security sync pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecuritySyncStatus {
    pub quarantine_ok: bool,
    pub revocation_ok: bool,
    pub authz_epoch_ok: bool,
}

impl SecuritySyncStatus {
    /// True only when quarantine, revocation epoch, and authz epoch all synchronized cleanly.
    pub const fn all_ok(self) -> bool {
        self.quarantine_ok && self.revocation_ok && self.authz_epoch_ok
    }
}

/// Tracker monitoring gateway security sync freshness (default `120s` threshold)
/// and caching the last-applied quarantine snapshot revision/digest to avoid redundant
/// table scans, decodes, and `QuarantineSet` rebuilds on unchanged 1s ticks.
#[derive(Debug)]
pub struct SecuritySyncTracker {
    synced: AtomicBool,
    last_sync_at_ms: AtomicU64,
    max_staleness_ms: u64,
    quarantine_budget: QuarantineSyncBudget,
    quarantine_state: Mutex<Option<QuarantineSyncState>>,
}

impl SecuritySyncTracker {
    pub fn new(now_ms: u64, max_staleness_ms: u64) -> Self {
        Self {
            synced: AtomicBool::new(now_ms > 0),
            last_sync_at_ms: AtomicU64::new(now_ms),
            max_staleness_ms,
            quarantine_budget: QuarantineSyncBudget::default(),
            quarantine_state: Mutex::new(None),
        }
    }

    /// Create a fail-closed tracker that stays stale until [`Self::record_success`] is called.
    pub fn unsynced(max_staleness_ms: u64) -> Self {
        Self {
            synced: AtomicBool::new(false),
            last_sync_at_ms: AtomicU64::new(0),
            max_staleness_ms,
            quarantine_budget: QuarantineSyncBudget::default(),
            quarantine_state: Mutex::new(None),
        }
    }

    pub fn with_default_staleness(now_ms: u64) -> Self {
        Self::new(now_ms, DEFAULT_SECURITY_MAX_STALENESS_MS)
    }

    /// Override the quarantine record/byte accumulation budgets enforced by tracked sync passes.
    pub const fn with_quarantine_budget(mut self, budget: QuarantineSyncBudget) -> Self {
        self.quarantine_budget = budget;
        self
    }

    pub const fn quarantine_budget(&self) -> QuarantineSyncBudget {
        self.quarantine_budget
    }

    pub fn has_synced(&self) -> bool {
        self.synced.load(Ordering::Acquire)
    }

    pub fn last_sync_at_ms(&self) -> u64 {
        self.last_sync_at_ms.load(Ordering::Acquire)
    }

    pub const fn max_staleness_ms(&self) -> u64 {
        self.max_staleness_ms
    }

    pub fn record_success(&self, now_ms: u64) {
        self.last_sync_at_ms.fetch_max(now_ms, Ordering::AcqRel);
        self.synced.store(true, Ordering::Release);
    }

    /// True if never synced or `now_ms - last_sync_at_ms > max_staleness_ms`.
    pub fn is_stale(&self, now_ms: u64, max_staleness_ms: u64) -> bool {
        if !self.synced.load(Ordering::Acquire) {
            return true;
        }
        now_ms.saturating_sub(self.last_sync_at_ms()) > max_staleness_ms
    }

    /// True if stale against this tracker's configured `max_staleness_ms`.
    pub fn is_stale_configured(&self, now_ms: u64) -> bool {
        self.is_stale(now_ms, self.max_staleness_ms)
    }
}

impl Default for SecuritySyncTracker {
    fn default() -> Self {
        Self::with_default_staleness(model::time::now_ms())
    }
}

/// Open the canonical [`PlatformTableClient`] handle for `auth::Authority`
/// alongside a [`SecuritySyncTracker`] configured with `security_max_staleness_secs` (`#273`).
pub async fn open_gateway_authority<T, Fut>(
    pool: &AgentPool,
    security_max_staleness_secs: u64,
    init: impl FnOnce(PlatformTableClient) -> Fut,
) -> Result<(T, Arc<SecuritySyncTracker>)>
where
    Fut: Future<Output = Result<T>>,
{
    let authority = init(pool.platform_tables()).await?;
    let sync_tracker = Arc::new(SecuritySyncTracker::new(
        model::time::now_ms(),
        security_max_staleness_secs.saturating_mul(1_000),
    ));
    Ok((authority, sync_tracker))
}

fn load_quarantine_revision(
    tables: &PlatformTableClient,
    table_id: TableId,
) -> Result<Option<u64>> {
    let resp = tables.tables().get_item(&GetItemReq {
        table_id,
        key: quarantine_revision_key(),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    })?;
    resp.item
        .as_ref()
        .map(parse_quarantine_revision)
        .transpose()
}

fn sync_quarantine_records_with(
    pool: &AgentPool,
    cache: Option<&Mutex<Option<QuarantineSyncState>>>,
    budget: QuarantineSyncBudget,
    now: u64,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
) -> Result<()> {
    let tables = pool.platform_tables();
    let spec = shield_quarantine_spec();
    let Some(table_id) = tables.resolve_readonly(&spec.name)? else {
        return Ok(());
    };
    let cached = cache.and_then(|slot| *slot.lock());
    let rev_before = load_quarantine_revision(&tables, table_id)?;
    if let (Some(prev), Some(rev)) = (cached, rev_before)
        && prev.table_id == table_id
        && prev.revision == Some(rev)
        && prev.next_expiry_secs.is_none_or(|exp| now < exp)
    {
        return Ok(());
    }

    let mut raw_records: Vec<Vec<u8>> = Vec::new();
    let mut total_bytes: usize = 0;
    let mut scanned_rows: usize = 0;
    let mut scanned_pages: usize = 0;
    let mut next_expiry_secs: Option<u64> = None;
    let mut hasher = blake3::Hasher::new();
    let mut cursor = None;
    loop {
        scanned_pages = scanned_pages.checked_add(1).ok_or_else(|| {
            Error::ResourceExhausted("quarantine snapshot scan page budget exceeded".into())
        })?;
        if scanned_pages > budget.max_scan_pages {
            return Err(Error::ResourceExhausted(
                format!(
                    "quarantine snapshot exceeded scan page budget ({})",
                    budget.max_scan_pages
                )
                .into(),
            ));
        }
        let page = tables.tables().query(&QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "scope = :scope".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":scope".to_owned(),
                    AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
                )]),
            },
            filter: None,
            selection: Default::default(),
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: MAX_QUERY_LIMIT,
            exclusive_start_key: cursor,
        })?;
        for mut item in page.items {
            scanned_rows = scanned_rows.checked_add(1).ok_or_else(|| {
                Error::ResourceExhausted("quarantine snapshot scanned row budget exceeded".into())
            })?;
            if scanned_rows > budget.max_scanned_rows {
                return Err(Error::ResourceExhausted(
                    format!(
                        "quarantine snapshot exceeded scanned row budget ({})",
                        budget.max_scanned_rows
                    )
                    .into(),
                ));
            }
            let ttl_secs = match item.get("ttl_secs") {
                None | Some(AttributeValue::Null) => None,
                Some(AttributeValue::N(ttl)) => {
                    let exp = ttl.parse::<u64>().map_err(|_| {
                        Error::Corruption("invalid ttl_secs in shield quarantine row".into())
                    })?;
                    if exp <= now {
                        continue;
                    }
                    Some(exp)
                }
                Some(_) => {
                    return Err(Error::Corruption(
                        "malformed ttl_secs attribute type in shield quarantine row".into(),
                    ));
                }
            };
            let raw = match item.remove("record") {
                Some(AttributeValue::B(raw)) => raw,
                Some(_) => {
                    return Err(Error::Corruption(
                        "malformed record attribute type in shield quarantine row".into(),
                    ));
                }
                None => {
                    return Err(Error::Corruption(
                        "missing record attribute in shield quarantine row".into(),
                    ));
                }
            };
            let principal_id = match item.get("principal_id") {
                Some(AttributeValue::S(pid)) => pid.as_str(),
                _ => {
                    return Err(Error::Corruption(
                        "missing or malformed principal_id in shield quarantine row".into(),
                    ));
                }
            };
            let next_count = raw_records.len().checked_add(1).ok_or_else(|| {
                Error::ResourceExhausted("quarantine snapshot record budget exceeded".into())
            })?;
            if next_count > budget.max_records {
                return Err(Error::ResourceExhausted(
                    format!(
                        "quarantine snapshot exceeded record budget ({})",
                        budget.max_records
                    )
                    .into(),
                ));
            }
            let next_bytes = total_bytes.checked_add(raw.len()).ok_or_else(|| {
                Error::ResourceExhausted("quarantine snapshot byte budget exceeded".into())
            })?;
            if next_bytes > budget.max_bytes {
                return Err(Error::ResourceExhausted(
                    format!(
                        "quarantine snapshot exceeded byte budget ({} bytes)",
                        budget.max_bytes
                    )
                    .into(),
                ));
            }
            total_bytes = next_bytes;
            if let Some(exp) = ttl_secs {
                next_expiry_secs = Some(next_expiry_secs.map_or(exp, |cur| cur.min(exp)));
            }
            hasher.update(&(principal_id.len() as u64).to_le_bytes());
            hasher.update(principal_id.as_bytes());
            hasher.update(&(raw.len() as u64).to_le_bytes());
            hasher.update(&raw);
            raw_records.push(raw);
        }
        if page.last_evaluated_key.is_none() {
            break;
        }
        cursor = page.last_evaluated_key;
    }

    // Re-read the authoritative revision after pagination to ensure no concurrent write
    // occurred mid-scan before applying or caching the snapshot under `rev_before`.
    let rev_after = load_quarantine_revision(&tables, table_id)?;
    if rev_after != rev_before {
        return Err(Error::Conflict(
            "quarantine snapshot revision changed during sync".into(),
        ));
    }

    let digest = *hasher.finalize().as_bytes();
    let next_state = QuarantineSyncState {
        table_id,
        revision: rev_after,
        digest,
        next_expiry_secs,
    };
    if cached.is_some_and(|prev| prev.table_id == table_id && prev.digest == digest) {
        if let Some(slot) = cache {
            *slot.lock() = Some(next_state);
        }
        return Ok(());
    }

    let mut records = Vec::with_capacity(raw_records.len());
    for raw in &raw_records {
        records.push(decode_quarantined_principal(raw)?);
    }
    apply_quarantine(records)?;
    if let Some(slot) = cache {
        *slot.lock() = Some(next_state);
    }
    Ok(())
}

/// Resiliently synchronize quarantine state, revocation epoch, and authz policy epoch in one pass.
///
/// All three hooks execute unconditionally so a transient failure in one never masks or starves
/// invalidation in the others. Returns the first error encountered, if any.
pub fn sync_security_state(
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
    sync_revocation: impl FnOnce() -> Result<()>,
    sync_authz_epoch: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let quarantine_res = sync_quarantine_records_with(
        pool,
        None,
        QuarantineSyncBudget::default(),
        now_secs(),
        apply_quarantine,
    );
    let revocation_res = sync_revocation();
    let authz_res = sync_authz_epoch();
    quarantine_res.and(revocation_res).and(authz_res)
}

/// Run [`sync_security_state`] and update `tracker` only when all three hooks succeed.
pub fn sync_security_state_tracked(
    tracker: &SecuritySyncTracker,
    pool: &AgentPool,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
    sync_revocation: impl FnOnce() -> Result<()>,
    sync_authz_epoch: impl FnOnce() -> Result<()>,
) -> (SecuritySyncStatus, Result<()>) {
    sync_security_state_tracked_at(
        tracker,
        pool,
        model::time::now_ms(),
        apply_quarantine,
        sync_revocation,
        sync_authz_epoch,
    )
}

fn sync_security_state_tracked_at(
    tracker: &SecuritySyncTracker,
    pool: &AgentPool,
    now_ms: u64,
    apply_quarantine: impl FnOnce(Vec<QuarantinedPrincipal>) -> Result<()>,
    sync_revocation: impl FnOnce() -> Result<()>,
    sync_authz_epoch: impl FnOnce() -> Result<()>,
) -> (SecuritySyncStatus, Result<()>) {
    let quarantine_res = sync_quarantine_records_with(
        pool,
        Some(&tracker.quarantine_state),
        tracker.quarantine_budget,
        now_ms / 1_000,
        apply_quarantine,
    );
    let revocation_res = sync_revocation();
    let authz_res = sync_authz_epoch();
    let status = SecuritySyncStatus {
        quarantine_ok: quarantine_res.is_ok(),
        revocation_ok: revocation_res.is_ok(),
        authz_epoch_ok: authz_res.is_ok(),
    };
    if status.all_ok() {
        tracker.record_success(now_ms);
    }
    (status, quarantine_res.and(revocation_res).and(authz_res))
}
