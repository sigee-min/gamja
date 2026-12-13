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
            projection_expr: None,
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        QuarantineSet,
        shield::{
            delete_quarantine_record_transact, encode_quarantined_principal,
            put_quarantine_record_transact, quarantine_record_item, quarantine_record_key,
        },
        table::{
            AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
            BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp,
            EnsurePlatformTablesReply, EnsurePlatformTablesRequest, GetItemReq, GetItemResp,
            KeyCondition, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange,
            PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq,
            PutItemResp, QueryReq, QueryResp, TableId, TableMetricsSnapshot, TableName, TablePort,
            TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
            platform_specs::shield_quarantine_spec,
        },
        test_support::MemTable,
    };
    use model::Error;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
    };
    use transport::{
        AgentEndpoint, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
        start_multiplex_tls,
    };

    pub(super) struct TestMtls {
        #[cfg(feature = "authority")]
        ca_authority: pki::CaAuthority,
        #[cfg(feature = "authority")]
        now: u64,
        pub(super) ca: Vec<u8>,
        pub(super) srv_cert: Vec<u8>,
        pub(super) srv_key: Vec<u8>,
        pub(super) cli_cert: Vec<u8>,
        pub(super) cli_key: Vec<u8>,
    }

    fn issue_test_leaf(
        ca: &pki::CaAuthority,
        now: u64,
        serial: u64,
        role: pki::PeerRole,
        node_id: &str,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let dns = ["localhost".to_owned()];
        let ips = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
        let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec())?;
        let signed = ca.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        })?;
        Ok((signed.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec()))
    }

    impl TestMtls {
        /// Issue an additional client leaf signed by this fixture CA for `role` / `node_id`.
        #[cfg(feature = "authority")]
        pub(super) fn issue_client(
            &self,
            serial: u64,
            role: pki::PeerRole,
            node_id: &str,
        ) -> Result<(Vec<u8>, Vec<u8>)> {
            issue_test_leaf(&self.ca_authority, self.now, serial, role, node_id)
        }
    }

    pub(super) fn test_mtls() -> Result<TestMtls> {
        let now = pki::now_secs();
        let (mat, ca) = pki::CaAuthority::generate("gateway-kit-sec-test", now)?;
        let (srv_cert, srv_key) = issue_test_leaf(&ca, now, 10, pki::PeerRole::Agent, "agent-1")?;
        let (cli_cert, cli_key) =
            issue_test_leaf(&ca, now, 11, pki::PeerRole::GatewayS3, "gw-s3-1")?;
        Ok(TestMtls {
            #[cfg(feature = "authority")]
            ca_authority: ca,
            #[cfg(feature = "authority")]
            now,
            ca: mat.cert_pem.into_bytes(),
            srv_cert,
            srv_key,
            cli_cert,
            cli_key,
        })
    }

    type QueryHook = Box<dyn FnMut(&MemTable, usize) + Send>;

    #[derive(Default)]
    pub(super) struct ToggleShieldTable {
        inner: MemTable,
        pub(super) fail_queries: AtomicBool,
        #[cfg_attr(not(feature = "authority"), allow(dead_code))]
        pub(super) get_item_error_mode: AtomicU8,
        max_page_size: AtomicUsize,
        query_calls: AtomicUsize,
        pub(super) get_item_calls: AtomicUsize,
        #[cfg(feature = "authority")]
        pub(super) missing_item_read: tokio::sync::Notify,
        saw_non_consistent_read: AtomicBool,
        on_query_hook: Mutex<Option<QueryHook>>,
    }

    impl ToggleShieldTable {
        pub(super) fn set_quarantine_list(&self, list: Vec<QuarantinedPrincipal>) -> Result<()> {
            let spec = shield_quarantine_spec();
            let tid = self
                .inner
                .ensure_platform_tables(&EnsurePlatformTablesRequest { tables: vec![spec] })?
                .tables[0]
                .table_id;
            let existing = self.inner.query(&QueryReq {
                table_id: tid,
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
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: MAX_QUERY_LIMIT,
                exclusive_start_key: None,
            })?;
            for item in existing.items {
                if let Some(AttributeValue::S(pid)) = item.get("principal_id") {
                    self.inner
                        .transact_write(&delete_quarantine_record_transact(tid, pid))?;
                }
            }
            for rec in list {
                self.inner
                    .transact_write(&put_quarantine_record_transact(tid, &rec, None)?)?;
            }
            Ok(())
        }
    }

    impl TablePort for ToggleShieldTable {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.get_item_calls.fetch_add(1, Ordering::AcqRel);
            if !req.consistent_read {
                self.saw_non_consistent_read.store(true, Ordering::Release);
            }
            match self.get_item_error_mode.load(Ordering::Acquire) {
                0 => {
                    let response = self.inner.get_item(req)?;
                    #[cfg(feature = "authority")]
                    if response.item.is_none() {
                        self.missing_item_read.notify_one();
                    }
                    Ok(response)
                }
                1 => Err(Error::backend_message(
                    "transient authority backend failure",
                )),
                2 => Err(Error::Conflict(
                    "follower cannot serve consistent read".into(),
                )),
                #[cfg(feature = "authority")]
                4 => Err(Error::Unauthorized),
                _ => Err(Error::ResourceExhausted(
                    "authority backend unavailable".into(),
                )),
            }
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            let call_no = self.query_calls.fetch_add(1, Ordering::AcqRel) + 1;
            if !req.consistent_read {
                self.saw_non_consistent_read.store(true, Ordering::Release);
            }
            if self.fail_queries.load(Ordering::Acquire) {
                return Err(Error::backend_message("transient shield table failure"));
            }
            let cap = self.max_page_size.load(Ordering::Acquire);
            let resp = if cap > 0 && req.limit > cap {
                let mut capped = req.clone();
                capped.limit = cap;
                self.inner.query(&capped)?
            } else {
                self.inner.query(req)?
            };
            if let Some(hook) = self.on_query_hook.lock().as_mut() {
                hook(&self.inner, call_no);
            }
            Ok(resp)
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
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

    impl PartitionDirectoryPort for ToggleShieldTable {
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
        fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
            self.inner.is_platform_managed_table(table_id)
        }
    }

    impl PlatformTableEnsurePort for ToggleShieldTable {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    pub(super) fn mount_shield_table(shield_table: Arc<ToggleShieldTable>) -> TableServices {
        let mut svc = TableServices::new(Arc::clone(&shield_table) as Arc<dyn TablePort>);
        svc.directory = Some(Arc::clone(&shield_table) as Arc<dyn PartitionDirectoryPort>);
        svc.platform_ensure = Some(shield_table as Arc<dyn PlatformTableEnsurePort>);
        svc
    }

    #[test]
    fn sync_security_state_updates_and_preserves_state_resiliently() -> Result<()> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let quarantine = QuarantineSet::new();

        // 1. Absent quarantine table is a clean no-op.
        sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        )?;
        assert!(!quarantine.is_quarantined("alice"));

        // 2. Populated quarantine row updates target via sync_security_state and revocation hook runs.
        let payload = br#"[{"principal_id":"alice","reason":"ransomware","worm_lock_id":null,"incident_id":"inc-gk-1","quarantined_at_ms":10,"quarantined_by":"controller"}]"#;
        shield_table.set_quarantine_list(serde_json::from_slice(payload).unwrap())?;

        let revocations = AtomicUsize::new(0);
        sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || Ok(()),
        )?;
        assert!(quarantine.is_quarantined("alice"));
        assert_eq!(revocations.load(Ordering::Acquire), 1);

        // 3. Transient quarantine failure preserves last-known quarantine AND still runs revocation.
        shield_table.fail_queries.store(true, Ordering::Release);
        let err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || Ok(()),
        );
        assert!(err.is_err());
        assert!(quarantine.is_quarantined("alice"));
        assert_eq!(revocations.load(Ordering::Acquire), 2);

        // 4. Revocation failure still lets quarantine update succeed and returns Err.
        shield_table.set_quarantine_list(Vec::new())?;
        shield_table.fail_queries.store(false, Ordering::Release);
        let rev_err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || Err(Error::backend_message("transient identity state failure")),
            || Ok(()),
        );
        assert!(rev_err.is_err());
        assert!(!quarantine.is_quarantined("alice"));

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_security_state_runs_all_three_hooks_unconditionally_and_tracks_120s_staleness()
    -> Result<()> {
        let tracker = SecuritySyncTracker::with_default_staleness(10_000);
        assert_eq!(
            tracker.max_staleness_ms(),
            DEFAULT_SECURITY_MAX_STALENESS_MS
        );
        assert!(!tracker.is_stale(130_000, DEFAULT_SECURITY_MAX_STALENESS_MS));
        assert!(tracker.is_stale(130_001, DEFAULT_SECURITY_MAX_STALENESS_MS));

        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let payload = br#"[{"principal_id":"bob","reason":"anomaly","worm_lock_id":null,"incident_id":"inc-gk-2","quarantined_at_ms":1,"quarantined_by":"controller"}]"#;
        shield_table.set_quarantine_list(serde_json::from_slice(payload).unwrap())?;
        let quarantine = QuarantineSet::new();
        let revocations = AtomicUsize::new(0);
        let authz_syncs = AtomicUsize::new(0);

        // Fail quarantine load: revocation and authz_epoch still execute unconditionally.
        shield_table.fail_queries.store(true, Ordering::Release);
        let (status, err) = sync_security_state_tracked(
            &tracker,
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        );
        assert!(err.is_err());
        assert!(!status.quarantine_ok);
        assert!(status.revocation_ok);
        assert!(status.authz_epoch_ok);
        assert!(!status.all_ok());
        assert_eq!(revocations.load(Ordering::Acquire), 1);
        assert_eq!(authz_syncs.load(Ordering::Acquire), 1);
        assert_eq!(tracker.last_sync_at_ms(), 10_000);

        // Fail authz_epoch: quarantine still updates cleanly.
        shield_table.fail_queries.store(false, Ordering::Release);
        let err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Err(Error::backend_message("transient authz epoch failure"))
            },
        );
        assert!(err.is_err());
        assert!(quarantine.is_quarantined("bob"));
        assert_eq!(revocations.load(Ordering::Acquire), 2);
        assert_eq!(authz_syncs.load(Ordering::Acquire), 2);

        // All succeed -> tracker updates timestamp.
        let (status, ok) = sync_security_state_tracked(
            &tracker,
            &pool,
            |records| quarantine.replace_list(records),
            || {
                revocations.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
            || {
                authz_syncs.fetch_add(1, Ordering::AcqRel);
                Ok(())
            },
        );
        ok?;
        assert!(status.all_ok());
        assert!(tracker.last_sync_at_ms() >= 10_000);

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_quarantine_uses_indexed_binary_codec_filters_expired_and_rejects_legacy_json()
    -> Result<()> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let tid = shield_table
            .inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![shield_quarantine_spec()],
            })?
            .tables[0]
            .table_id;

        let active = QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: "active-user".into(),
                reason: "ransomware".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-active".into(),
            quarantined_at_ms: 100,
            quarantined_by: "controller".into(),
        };
        let expired = QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: "expired-user".into(),
                reason: "old".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-expired".into(),
            quarantined_at_ms: 50,
            quarantined_by: "controller".into(),
        };
        shield_table.inner.put_item(&PutItemReq {
            table_id: tid,
            item: quarantine_record_item(&active, Some(now_secs().saturating_add(3600)))?,
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })?;
        shield_table.inner.put_item(&PutItemReq {
            table_id: tid,
            item: quarantine_record_item(&expired, Some(1))?,
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })?;

        let quarantine = QuarantineSet::new();
        sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        )?;
        assert!(quarantine.is_quarantined("active-user"));
        assert!(!quarantine.is_quarantined("expired-user"));

        // Legacy JSON row payload must fail closed with Error::Corruption(_).
        shield_table.inner.put_item(&PutItemReq {
            table_id: tid,
            item: BTreeMap::from([
                (
                    "scope".to_owned(),
                    AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
                ),
                (
                    "principal_id".to_owned(),
                    AttributeValue::S("legacy-json".to_owned()),
                ),
                (
                    "record".to_owned(),
                    AttributeValue::B(serde_json::to_vec(&active).unwrap()),
                ),
            ]),
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })?;
        let err = sync_security_state(
            &pool,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        )
        .unwrap_err();
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected Corruption for legacy JSON quarantine row, got {err:?}"
        );
        assert!(quarantine.is_quarantined("active-user"));

        agent.shutdown()?;
        Ok(())
    }

    fn sample_quarantine(principal: &str, incident: &str) -> QuarantinedPrincipal {
        QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: principal.into(),
                reason: "ransomware-burst".into(),
                worm_lock_id: None,
            },
            incident_id: incident.into(),
            quarantined_at_ms: 100,
            quarantined_by: "controller".into(),
        }
    }

    #[test]
    fn sync_quarantine_multi_page_record_and_byte_overflow_fails_closed_preserving_last_known_set()
    -> Result<()> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let tid = shield_table
            .inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![shield_quarantine_spec()],
            })?
            .tables[0]
            .table_id;

        // Seed initial valid quarantine state ("keep-alice").
        let keep_alice = sample_quarantine("keep-alice", "inc-keep");
        shield_table
            .inner
            .transact_write(&put_quarantine_record_transact(tid, &keep_alice, None)?)?;
        let quarantine = QuarantineSet::new();
        let rec_tracker = SecuritySyncTracker::with_default_staleness(10_000)
            .with_quarantine_budget(QuarantineSyncBudget {
                max_records: 3,
                max_bytes: MAX_QUARANTINE_BYTES,
                ..QuarantineSyncBudget::default()
            });
        let (status, res) = sync_security_state_tracked_at(
            &rec_tracker,
            &pool,
            20_000,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        );
        res?;
        assert!(status.all_ok());
        assert!(quarantine.is_quarantined("keep-alice"));
        assert_eq!(rec_tracker.last_sync_at_ms(), 20_000);

        // Populate 6 more active records (7 total across 4 pages at 2 items/page) to force multi-page pagination.
        shield_table.max_page_size.store(2, Ordering::Release);
        let page1_bytes = encode_quarantined_principal(&keep_alice)?.len()
            + encode_quarantined_principal(&sample_quarantine("p-01", "inc-01"))?.len();
        for idx in 1..=6 {
            let rec = sample_quarantine(&format!("p-{idx:02}"), &format!("inc-{idx:02}"));
            shield_table
                .inner
                .transact_write(&put_quarantine_record_transact(tid, &rec, None)?)?;
        }

        // 1. Multi-page record-count overflow: max_records=3 stops on page 2 (never reads page 3).
        shield_table.query_calls.store(0, Ordering::Release);
        let apply_calls = AtomicUsize::new(0);
        let (status, err) = sync_security_state_tracked_at(
            &rec_tracker,
            &pool,
            30_000,
            |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                quarantine.replace_list(records)
            },
            || Ok(()),
            || Ok(()),
        );
        assert!(
            matches!(err, Err(Error::ResourceExhausted(_))),
            "expected ResourceExhausted on record overflow, got {err:?}"
        );
        assert!(!status.quarantine_ok && !status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            shield_table.query_calls.load(Ordering::Acquire),
            2,
            "pagination must stop immediately on the overflowing page"
        );
        assert!(quarantine.is_quarantined("keep-alice"));
        assert!(!quarantine.is_quarantined("p-01"));
        assert_eq!(rec_tracker.last_sync_at_ms(), 20_000);

        // 2. Multi-page byte-budget overflow: page 1 fits ("keep-alice" + "p-01"), fails on 3rd record (page 2).
        let byte_tracker = SecuritySyncTracker::with_default_staleness(15_000)
            .with_quarantine_budget(QuarantineSyncBudget {
                max_records: 100,
                max_bytes: page1_bytes + 1,
                ..QuarantineSyncBudget::default()
            });
        shield_table.query_calls.store(0, Ordering::Release);
        let (status, err) = sync_security_state_tracked_at(
            &byte_tracker,
            &pool,
            40_000,
            |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                quarantine.replace_list(records)
            },
            || Ok(()),
            || Ok(()),
        );
        assert!(
            matches!(err, Err(Error::ResourceExhausted(_))),
            "expected ResourceExhausted on byte overflow, got {err:?}"
        );
        assert!(!status.quarantine_ok && !status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 0);
        assert_eq!(
            shield_table.query_calls.load(Ordering::Acquire),
            2,
            "byte overflow must stop immediately on page 2"
        );
        assert!(quarantine.is_quarantined("keep-alice"));
        assert!(!quarantine.is_quarantined("p-01"));
        assert_eq!(byte_tracker.last_sync_at_ms(), 15_000);

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_quarantine_skips_unchanged_rebuilds_and_handles_ttl_expiry_and_updates() -> Result<()> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let tid = shield_table
            .inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![shield_quarantine_spec()],
            })?
            .tables[0]
            .table_id;

        let ttl_user = sample_quarantine("ttl-user", "inc-ttl");
        let perm_user = sample_quarantine("perm-user", "inc-perm");
        shield_table
            .inner
            .transact_write(&put_quarantine_record_transact(
                tid,
                &ttl_user,
                Some(2_000),
            )?)?;
        shield_table
            .inner
            .transact_write(&put_quarantine_record_transact(tid, &perm_user, None)?)?;

        let quarantine = QuarantineSet::new();
        let tracker = SecuritySyncTracker::with_default_staleness(900_000);
        let apply_calls = AtomicUsize::new(0);
        let run_at = |now_secs: u64| -> Result<()> {
            let (status, res) = sync_security_state_tracked_at(
                &tracker,
                &pool,
                now_secs * 1_000,
                |records| {
                    apply_calls.fetch_add(1, Ordering::AcqRel);
                    quarantine.replace_list(records)
                },
                || Ok(()),
                || Ok(()),
            );
            res?;
            assert!(status.all_ok());
            Ok(())
        };

        // 1. Initial sync loads both records.
        run_at(1_000)?;
        assert_eq!(shield_table.query_calls.load(Ordering::Acquire), 1);
        assert_eq!(apply_calls.load(Ordering::Acquire), 1);
        assert!(quarantine.is_quarantined("ttl-user"));
        assert!(quarantine.is_quarantined("perm-user"));

        // 2. Repeated unchanged syncs before TTL expiry hit the O(1) revision fast path.
        run_at(1_500)?;
        run_at(1_999)?;
        assert_eq!(shield_table.query_calls.load(Ordering::Acquire), 1);
        assert_eq!(apply_calls.load(Ordering::Acquire), 1);
        assert_eq!(tracker.last_sync_at_ms(), 1_999_000);

        // 3. Once TTL expires (with zero table writes), sync refreshes and evicts ttl-user.
        run_at(2_000)?;
        assert_eq!(shield_table.query_calls.load(Ordering::Acquire), 2);
        assert_eq!(apply_calls.load(Ordering::Acquire), 2);
        assert!(!quarantine.is_quarantined("ttl-user"));
        assert!(quarantine.is_quarantined("perm-user"));

        // 4. Subsequent unchanged sync with no remaining TTLs returns to O(1) fast path.
        run_at(2_001)?;
        assert_eq!(shield_table.query_calls.load(Ordering::Acquire), 2);
        assert_eq!(apply_calls.load(Ordering::Acquire), 2);

        // 5. Adding a new record bumps revision and is picked up promptly.
        let new_user = sample_quarantine("new-user", "inc-new");
        shield_table
            .inner
            .transact_write(&put_quarantine_record_transact(tid, &new_user, None)?)?;
        run_at(2_002)?;
        assert_eq!(shield_table.query_calls.load(Ordering::Acquire), 3);
        assert_eq!(apply_calls.load(Ordering::Acquire), 3);
        assert!(quarantine.is_quarantined("perm-user"));
        assert!(quarantine.is_quarantined("new-user"));

        // 6. Deleting a record bumps revision and removes it promptly.
        shield_table
            .inner
            .transact_write(&delete_quarantine_record_transact(tid, "perm-user"))?;
        run_at(2_003)?;
        assert_eq!(shield_table.query_calls.load(Ordering::Acquire), 4);
        assert_eq!(apply_calls.load(Ordering::Acquire), 4);
        assert!(!quarantine.is_quarantined("perm-user"));
        assert!(quarantine.is_quarantined("new-user"));

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_quarantine_without_revision_row_skips_unchanged_rebuilds_via_digest() -> Result<()> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let tid = shield_table
            .inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![shield_quarantine_spec()],
            })?
            .tables[0]
            .table_id;

        // Direct put_item without revision row still skips rebuilds on unchanged snapshots.
        let rec = sample_quarantine("direct-user", "inc-direct");
        shield_table.inner.put_item(&PutItemReq {
            table_id: tid,
            item: quarantine_record_item(&rec, None)?,
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })?;
        let quarantine = QuarantineSet::new();
        let tracker = SecuritySyncTracker::with_default_staleness(1_000);
        let apply_calls = AtomicUsize::new(0);

        for tick_ms in [2_000, 3_000, 4_000] {
            let (status, res) = sync_security_state_tracked_at(
                &tracker,
                &pool,
                tick_ms,
                |records| {
                    apply_calls.fetch_add(1, Ordering::AcqRel);
                    quarantine.replace_list(records)
                },
                || Ok(()),
                || Ok(()),
            );
            res?;
            assert!(status.all_ok());
        }
        assert_eq!(apply_calls.load(Ordering::Acquire), 1);
        assert!(quarantine.is_quarantined("direct-user"));

        // Direct delete_item changes the digest and updates QuarantineSet.
        shield_table.inner.delete_item(&DeleteItemReq {
            table_id: tid,
            key: quarantine_record_key("direct-user"),
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        })?;
        let (status, res) = sync_security_state_tracked_at(
            &tracker,
            &pool,
            5_000,
            |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                quarantine.replace_list(records)
            },
            || Ok(()),
            || Ok(()),
        );
        res?;
        assert!(status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 2);
        assert!(!quarantine.is_quarantined("direct-user"));

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_quarantine_uses_authoritative_reads_and_rejects_mid_scan_revision_change() -> Result<()>
    {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let tid = shield_table
            .inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![shield_quarantine_spec()],
            })?
            .tables[0]
            .table_id;

        // 1. Seed initial valid state ("keep-alice") and establish cached revision 1.
        shield_table
            .inner
            .transact_write(&put_quarantine_record_transact(
                tid,
                &sample_quarantine("keep-alice", "inc-keep"),
                None,
            )?)?;
        let quarantine = QuarantineSet::new();
        let tracker = SecuritySyncTracker::with_default_staleness(5_000);
        let (status, res) = sync_security_state_tracked_at(
            &tracker,
            &pool,
            10_000,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        );
        res?;
        assert!(status.all_ok());
        assert!(quarantine.is_quarantined("keep-alice"));
        assert!(!shield_table.saw_non_consistent_read.load(Ordering::Acquire));

        // 2. Commit p-01 and p-02 (rev 3) and force 1-row pages; inject a concurrent write (p-03, rev 4)
        //    after page 1 so the paginated scan is torn across revisions.
        for (p, inc) in [("p-01", "inc-01"), ("p-02", "inc-02")] {
            shield_table
                .inner
                .transact_write(&put_quarantine_record_transact(
                    tid,
                    &sample_quarantine(p, inc),
                    None,
                )?)?;
        }
        shield_table.max_page_size.store(1, Ordering::Release);
        shield_table.query_calls.store(0, Ordering::Release);
        *shield_table.on_query_hook.lock() = Some(Box::new(move |inner, call_no| {
            if call_no == 1 {
                let _ = inner.transact_write(
                    &put_quarantine_record_transact(
                        tid,
                        &sample_quarantine("p-03", "inc-03"),
                        None,
                    )
                    .unwrap(),
                );
            }
        }));

        let apply_calls = AtomicUsize::new(0);
        let (status, err) = sync_security_state_tracked_at(
            &tracker,
            &pool,
            20_000,
            |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                quarantine.replace_list(records)
            },
            || Ok(()),
            || Ok(()),
        );
        assert!(
            matches!(err, Err(Error::Conflict(_))),
            "expected Conflict when revision changes mid-scan, got {err:?}"
        );
        assert!(!status.quarantine_ok && !status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 0);
        assert!(quarantine.is_quarantined("keep-alice"));
        assert!(!quarantine.is_quarantined("p-01"));
        assert!(!quarantine.is_quarantined("p-03"));
        assert_eq!(tracker.last_sync_at_ms(), 10_000);

        // 3. Subsequent sync with stable revision 4 applies the complete authoritative snapshot.
        *shield_table.on_query_hook.lock() = None;
        let (status, res) = sync_security_state_tracked_at(
            &tracker,
            &pool,
            30_000,
            |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                quarantine.replace_list(records)
            },
            || Ok(()),
            || Ok(()),
        );
        res?;
        assert!(status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 1);
        for p in ["keep-alice", "p-01", "p-02", "p-03"] {
            assert!(quarantine.is_quarantined(p), "missing {p}");
        }
        assert_eq!(tracker.last_sync_at_ms(), 30_000);
        assert!(
            !shield_table.saw_non_consistent_read.load(Ordering::Acquire),
            "every revision get_item and data query must use consistent_read=true"
        );

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_quarantine_fails_closed_on_malformed_record_and_ttl_attributes() -> Result<()> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let tid = shield_table
            .inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![shield_quarantine_spec()],
            })?
            .tables[0]
            .table_id;

        let keep = sample_quarantine("keep-alice", "inc-keep");
        shield_table
            .inner
            .transact_write(&put_quarantine_record_transact(tid, &keep, None)?)?;
        let quarantine = QuarantineSet::new();
        let tracker = SecuritySyncTracker::with_default_staleness(5_000);
        let (status, res) = sync_security_state_tracked_at(
            &tracker,
            &pool,
            10_000,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        );
        res?;
        assert!(status.all_ok());
        assert!(quarantine.is_quarantined("keep-alice"));

        let valid_raw = encode_quarantined_principal(&sample_quarantine("bad-row", "inc-bad"))?;
        let malformed_cases: Vec<(&str, BTreeMap<String, AttributeValue>)> = vec![
            (
                "missing record attribute",
                BTreeMap::from([
                    (
                        "scope".to_owned(),
                        AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
                    ),
                    (
                        "principal_id".to_owned(),
                        AttributeValue::S("bad-row".to_owned()),
                    ),
                ]),
            ),
            (
                "wrong-type record attribute",
                BTreeMap::from([
                    (
                        "scope".to_owned(),
                        AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
                    ),
                    (
                        "principal_id".to_owned(),
                        AttributeValue::S("bad-row".to_owned()),
                    ),
                    (
                        "record".to_owned(),
                        AttributeValue::S("not-binary".to_owned()),
                    ),
                ]),
            ),
            (
                "wrong-type ttl_secs attribute",
                BTreeMap::from([
                    (
                        "scope".to_owned(),
                        AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
                    ),
                    (
                        "principal_id".to_owned(),
                        AttributeValue::S("bad-row".to_owned()),
                    ),
                    ("record".to_owned(), AttributeValue::B(valid_raw.clone())),
                    (
                        "ttl_secs".to_owned(),
                        AttributeValue::S("9999999999".to_owned()),
                    ),
                ]),
            ),
            (
                "unparseable numeric ttl_secs attribute",
                BTreeMap::from([
                    (
                        "scope".to_owned(),
                        AttributeValue::S(SHIELD_QUARANTINE_SCOPE.to_owned()),
                    ),
                    (
                        "principal_id".to_owned(),
                        AttributeValue::S("bad-row".to_owned()),
                    ),
                    ("record".to_owned(), AttributeValue::B(valid_raw)),
                    ("ttl_secs".to_owned(), AttributeValue::N("-5".to_owned())),
                ]),
            ),
        ];

        for (label, bad_item) in malformed_cases {
            shield_table.inner.transact_write(&TransactWriteReq {
                items: vec![
                    contracts::table::TransactWriteAction::Put {
                        table_id: tid,
                        item: bad_item,
                        condition: None,
                    }
                    .into(),
                    contracts::shield::quarantine_revision_bump_action(tid).into(),
                ],
                client_request_token: None,
            })?;
            let apply_calls = AtomicUsize::new(0);
            let (status, err) = sync_security_state_tracked_at(
                &tracker,
                &pool,
                20_000,
                |records| {
                    apply_calls.fetch_add(1, Ordering::AcqRel);
                    quarantine.replace_list(records)
                },
                || Ok(()),
                || Ok(()),
            );
            assert!(
                matches!(err, Err(Error::Corruption(_))),
                "{label}: expected Corruption, got {err:?}"
            );
            assert!(!status.quarantine_ok && !status.all_ok(), "{label}");
            assert_eq!(apply_calls.load(Ordering::Acquire), 0, "{label}");
            assert!(quarantine.is_quarantined("keep-alice"), "{label}");
            assert!(!quarantine.is_quarantined("bad-row"), "{label}");
            assert_eq!(tracker.last_sync_at_ms(), 10_000, "{label}");
        }

        // Removing the malformed row allows sync to succeed cleanly again.
        shield_table
            .inner
            .transact_write(&delete_quarantine_record_transact(tid, "bad-row"))?;
        let (status, res) = sync_security_state_tracked_at(
            &tracker,
            &pool,
            30_000,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        );
        res?;
        assert!(status.all_ok());
        assert!(quarantine.is_quarantined("keep-alice"));
        assert_eq!(tracker.last_sync_at_ms(), 30_000);

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn sync_quarantine_enforces_scanned_row_and_page_budgets_on_expired_rows() -> Result<()> {
        let shield_table = Arc::new(ToggleShieldTable::default());
        let mtls = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            ))),
            MultiplexServices::default().with_table(mount_shield_table(Arc::clone(&shield_table))),
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(agent.address()),
            AgentPoolConfig::mtls(&mtls.ca, &mtls.cli_cert, &mtls.cli_key)?,
        )?;
        let tid = shield_table
            .inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: vec![shield_quarantine_spec()],
            })?
            .tables[0]
            .table_id;

        // Seed 1 active record ("keep-alice").
        shield_table
            .inner
            .transact_write(&put_quarantine_record_transact(
                tid,
                &sample_quarantine("keep-alice", "inc-keep"),
                None,
            )?)?;
        let quarantine = QuarantineSet::new();
        let row_tracker = SecuritySyncTracker::with_default_staleness(5_000)
            .with_quarantine_budget(QuarantineSyncBudget {
                max_records: 100,
                max_bytes: MAX_QUARANTINE_BYTES,
                max_scanned_rows: 5,
                max_scan_pages: 100,
            });
        let (status, res) = sync_security_state_tracked_at(
            &row_tracker,
            &pool,
            10_000,
            |records| quarantine.replace_list(records),
            || Ok(()),
            || Ok(()),
        );
        res?;
        assert!(status.all_ok());
        assert!(quarantine.is_quarantined("keep-alice"));

        // Populate 8 expired rows (ttl_secs = 1) at 2 rows/page so retained count stays 1,
        // while total scanned rows = 9 across 5 pages.
        shield_table.max_page_size.store(2, Ordering::Release);
        for idx in 1..=8 {
            let rec = sample_quarantine(&format!("exp-{idx:02}"), &format!("inc-exp-{idx:02}"));
            shield_table
                .inner
                .transact_write(&put_quarantine_record_transact(tid, &rec, Some(1))?)?;
        }

        // 1. Scanned-row budget (5) stops immediately on page 3 even though rows are expired.
        shield_table.query_calls.store(0, Ordering::Release);
        let apply_calls = AtomicUsize::new(0);
        let (status, err) = sync_security_state_tracked_at(
            &row_tracker,
            &pool,
            20_000,
            |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                quarantine.replace_list(records)
            },
            || Ok(()),
            || Ok(()),
        );
        assert!(
            matches!(err, Err(Error::ResourceExhausted(_))),
            "expected ResourceExhausted on expired-row scan budget, got {err:?}"
        );
        assert!(!status.quarantine_ok && !status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 0);
        assert_eq!(shield_table.query_calls.load(Ordering::Acquire), 3);
        assert!(quarantine.is_quarantined("keep-alice"));
        assert_eq!(row_tracker.last_sync_at_ms(), 10_000);

        // 2. Scan-page budget (2) stops before fetching page 3 and preserves state & freshness.
        let page_tracker = SecuritySyncTracker::with_default_staleness(15_000)
            .with_quarantine_budget(QuarantineSyncBudget {
                max_records: 100,
                max_bytes: MAX_QUARANTINE_BYTES,
                max_scanned_rows: 100,
                max_scan_pages: 2,
            });
        shield_table.query_calls.store(0, Ordering::Release);
        let (status, err) = sync_security_state_tracked_at(
            &page_tracker,
            &pool,
            30_000,
            |records| {
                apply_calls.fetch_add(1, Ordering::AcqRel);
                quarantine.replace_list(records)
            },
            || Ok(()),
            || Ok(()),
        );
        assert!(
            matches!(err, Err(Error::ResourceExhausted(_))),
            "expected ResourceExhausted on scan-page budget, got {err:?}"
        );
        assert!(!status.quarantine_ok && !status.all_ok());
        assert_eq!(apply_calls.load(Ordering::Acquire), 0);
        assert_eq!(shield_table.query_calls.load(Ordering::Acquire), 2);
        assert!(quarantine.is_quarantined("keep-alice"));
        assert_eq!(page_tracker.last_sync_at_ms(), 15_000);

        agent.shutdown()?;
        Ok(())
    }

    #[test]
    fn unsynced_tracker_is_stale_even_within_staleness_window_until_first_success() {
        let tracker = SecuritySyncTracker::unsynced(120_000);
        assert!(!tracker.has_synced());
        assert_eq!(tracker.last_sync_at_ms(), 0);
        assert!(tracker.is_stale(0, 120_000));
        assert!(tracker.is_stale_configured(0));
        assert!(tracker.is_stale_configured(500));
        assert!(tracker.is_stale_configured(120_000));

        let zero_seeded = SecuritySyncTracker::new(0, 120_000);
        assert!(!zero_seeded.has_synced());
        assert!(zero_seeded.is_stale_configured(500));

        tracker.record_success(1_000);
        assert!(tracker.has_synced());
        assert_eq!(tracker.last_sync_at_ms(), 1_000);
        assert!(!tracker.is_stale_configured(1_000));
        assert!(!tracker.is_stale_configured(121_000));
        assert!(tracker.is_stale_configured(121_001));
    }
}
