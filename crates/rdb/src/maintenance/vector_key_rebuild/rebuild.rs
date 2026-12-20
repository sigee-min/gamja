//! Staged offline copy, canonical `BOUND` TOAST re-pinning, B-tree and vector index rebuild,
//! crash injection, and no-replace atomic publication with checked file and directory `fsync`.

use super::{
    CatalogPin, DEFAULT_MAX_MAPPINGS_PER_SCOPE, ExitCode, InspectionMode, MaintenanceError,
    PublicationStatus, SourcePin, VerifyReport, ensure_distinct_output,
    inspect::{
        IndexEntryKind, InspectionPlan, PlannedMarker, PlannedRow, ScopeKind, ScratchTracker,
        encode_scoped_live, encode_scoped_marker, inspect_snapshot_with_mode,
        scoped_toast_owner_key,
    },
    open_store_readonly, publish_no_replace, resolve_output_path,
    verify::verify_candidate_store,
};
use crate::{
    catalog::IndexMethod,
    expr::prepare_missing_defaults,
    storage::{
        RdbStoreRouter,
        branch_io::scan_prefix_all,
        keys::{RDB_NS_PREFIX, encode_target_order_key, table_row_key, table_row_prefix},
        tuple::{decode_tuple, toast},
    },
    vector_idx::{VectorIndexRegistry, persisted_vector_index_dim},
};
use branch::keys as bkeys;
use contracts::{
    rdb::RdbValue,
    slab::{SlabPort, acquisition::AcquiredExtent},
    storage::{KvBatchOp, KvDurabilityPort, NoopKvDurabilityPort},
};
use model::{ChunkId, fs::sync_dir};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Limits, Store, device::Group};

const KV_BATCH_SIZE: usize = 256;
const MAX_BOUND_PUBLISH_PER_BATCH: usize = 32;
const MIN_DEST_IMAGE_BYTES: u64 = 16 << 20;

/// Deterministic crash-injection points for durability verification tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    DuringRowCopy,
    DuringIndexBuild,
    DuringVerification,
    DuringPublication,
    AfterLinkBeforeDirSync,
}

/// Optional callback invoked right when a [`CrashPoint`] fires (enables hard subprocess aborts
/// with zero Rust destructors in durability tests).
pub type CrashHook = Arc<dyn Fn(CrashPoint) + Send + Sync>;

/// Explicit operator configuration for [`rebuild_store`] and [`rebuild_to_port`].
pub struct RebuildConfig {
    pub source_path: PathBuf,
    pub dest_path: PathBuf,
    pub catalog_path: Option<PathBuf>,
    pub inventory_path: Option<PathBuf>,
    pub report_path: Option<PathBuf>,
    pub expected_pin: SourcePin,
    pub dest_capacity_bytes: Option<u64>,
    pub max_mappings_per_scope: usize,
    pub crash_at: Option<CrashPoint>,
    pub on_crash: Option<CrashHook>,
}

impl RebuildConfig {
    pub fn new(source_path: PathBuf, dest_path: PathBuf, expected_pin: SourcePin) -> Self {
        Self {
            source_path,
            dest_path,
            catalog_path: None,
            inventory_path: None,
            report_path: None,
            expected_pin,
            dest_capacity_bytes: None,
            max_mappings_per_scope: DEFAULT_MAX_MAPPINGS_PER_SCOPE,
            crash_at: None,
            on_crash: None,
        }
    }

    pub(super) fn trigger_crash(&self, point: CrashPoint) -> Result<(), MaintenanceError> {
        if self.crash_at == Some(point) {
            if let Some(hook) = &self.on_crash {
                hook(point);
            }
            return Err(MaintenanceError::new(
                ExitCode::InjectedCrash,
                format!("injected crash at {point:?}"),
            ));
        }
        Ok(())
    }
}

/// Outcome returned after atomic publication of a verified destination generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebuildResult {
    pub verify_report: VerifyReport,
    pub rows_rewritten: u64,
    pub index_entries_rewritten: u64,
    pub vector_indexes_rebuilt: u64,
    pub peak_scratch_bytes: u64,
    pub elapsed_ms: u64,
}

struct StagingRouter {
    store: Arc<Store>,
    durability: Arc<dyn KvDurabilityPort>,
}

impl RdbStoreRouter for StagingRouter {
    fn store_for_shard(&self, _shard_key: &[u8]) -> model::Result<Arc<Store>> {
        Ok(Arc::clone(&self.store))
    }

    fn all_stores(&self) -> Vec<Arc<Store>> {
        vec![Arc::clone(&self.store)]
    }

    fn durability_for_store(&self, _store: &Store) -> model::Result<Arc<dyn KvDurabilityPort>> {
        Ok(Arc::clone(&self.durability))
    }
}

struct PendingBatch<'a> {
    ops: Vec<(Vec<u8>, Vec<u8>)>,
    publish: Vec<AcquiredExtent>,
    pending_guards: Vec<toast::Pending>,
    epoch: Option<u64>,
    scratch: &'a mut ScratchTracker,
    tracked_bytes: u64,
}

impl<'a> PendingBatch<'a> {
    fn new(scratch: &'a mut ScratchTracker) -> Self {
        Self {
            ops: Vec::new(),
            publish: Vec::new(),
            pending_guards: Vec::new(),
            epoch: None,
            scratch,
            tracked_bytes: 0,
        }
    }

    fn push_kv(&mut self, k: Vec<u8>, v: Vec<u8>) {
        let sz = (k.len() + v.len()) as u64;
        self.scratch.add(sz);
        self.tracked_bytes = self.tracked_bytes.saturating_add(sz);
        self.ops.push((k, v));
    }

    fn stage_bound(
        &mut self,
        owner_key: &[u8],
        copied_bytes: &[u8],
        pending: Option<toast::Pending>,
    ) -> Result<(), MaintenanceError> {
        let refs = toast::references(copied_bytes)
            .map_err(|e| MaintenanceError::new(ExitCode::ToastError, format!("TOAST refs: {e}")))?;
        let Some(inc) = refs.incarnation else {
            return Err(MaintenanceError::new(
                ExitCode::ToastError,
                "copied BOUND TOAST row missing incarnation header",
            ));
        };
        if inc.owner != ChunkId::from_bytes(owner_key) {
            return Err(MaintenanceError::new(
                ExitCode::ToastError,
                "copied BOUND TOAST owner mismatch",
            ));
        }
        if self
            .epoch
            .replace(inc.epoch)
            .is_some_and(|e| e != inc.epoch)
        {
            return Err(MaintenanceError::new(
                ExitCode::ToastError,
                "TOAST acquisition authority epoch changed within batch",
            ));
        }
        self.publish.extend(refs.bound());
        if let Some(guard) = pending {
            self.pending_guards.push(guard);
        }
        Ok(())
    }

    fn flush_if_full(
        &mut self,
        store: &Store,
        durability: &dyn KvDurabilityPort,
    ) -> Result<(), MaintenanceError> {
        if self.ops.len() >= KV_BATCH_SIZE {
            self.flush(store, durability)?;
        }
        Ok(())
    }

    fn flush(
        &mut self,
        store: &Store,
        durability: &dyn KvDurabilityPort,
    ) -> Result<(), MaintenanceError> {
        if self.ops.is_empty() {
            return Ok(());
        }
        if self.publish.is_empty() {
            let kv_ops: Vec<KvOp<'_>> = self
                .ops
                .iter()
                .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
                .collect();
            durability.before_write(0).map_err(|e| {
                MaintenanceError::new(classify_io_error(&e), format!("before_write: {e}"))
            })?;
            store
                .commit_kv_ops(&kv_ops, DEFAULT_KV_COMMIT_TIMEOUT)
                .map_err(|e| {
                    MaintenanceError::new(
                        classify_io_error(&e),
                        format!("commit staging batch: {e}"),
                    )
                })?;
            let generation = store.generation().map_err(|e| {
                MaintenanceError::new(classify_io_error(&e), format!("staging generation: {e}"))
            })?;
            durability.after_commit(0, generation).map_err(|e| {
                MaintenanceError::new(classify_io_error(&e), format!("after_commit: {e}"))
            })?;
        } else {
            let port = durability.acquisitions().ok_or_else(|| {
                MaintenanceError::new(
                    ExitCode::ToastError,
                    "row has BOUND TOAST requiring shard acquisition ledger",
                )
            })?;
            let (_, live_epoch) = port.authority().map_err(|e| {
                MaintenanceError::new(ExitCode::ToastError, format!("TOAST authority: {e}"))
            })?;
            if self.epoch != Some(live_epoch) {
                return Err(MaintenanceError::new(
                    ExitCode::ToastError,
                    "stale or mixed TOAST acquisition epoch before commit",
                ));
            }
            let batch_ops: Vec<KvBatchOp<'_>> = self
                .ops
                .iter()
                .map(|(k, v)| KvBatchOp::Put(k.as_slice(), v.as_slice()))
                .collect();
            durability.before_write(0).map_err(|e| {
                MaintenanceError::new(classify_io_error(&e), format!("before_write: {e}"))
            })?;
            // Keep `self.pending_guards` alive across commit_references; on error they drop
            // without calling `published(...)` so unpublished acquisitions are cancelled.
            port.commit_references(live_epoch, &self.publish, &[], &batch_ops)
                .map_err(|e| {
                    MaintenanceError::new(
                        classify_io_error(&e),
                        format!("commit BOUND TOAST references: {e}"),
                    )
                })?;
            let generation = store.generation().map_err(|e| {
                MaintenanceError::new(classify_io_error(&e), format!("staging generation: {e}"))
            })?;
            durability.after_commit(0, generation).map_err(|e| {
                MaintenanceError::new(classify_io_error(&e), format!("after_commit: {e}"))
            })?;
            let published: HashSet<[u8; 32]> = self.publish.iter().map(|e| e.id.token()).collect();
            for guard in &mut self.pending_guards {
                guard.published(&published);
            }
            self.pending_guards.clear();
            self.publish.clear();
            self.epoch = None;
        }
        self.scratch.sub(self.tracked_bytes);
        self.tracked_bytes = 0;
        self.ops.clear();
        Ok(())
    }
}

fn validate_rebuild_paths(
    config: &RebuildConfig,
    staging_path: &Path,
) -> Result<Option<PathBuf>, MaintenanceError> {
    if !config.source_path.exists() {
        return Err(MaintenanceError::new(
            ExitCode::MissingInput,
            format!(
                "source store image not found: {}",
                config.source_path.display()
            ),
        ));
    }
    let src_canon = fs::canonicalize(&config.source_path).map_err(|e| {
        MaintenanceError::new(ExitCode::IoError, format!("canonicalize source: {e}"))
    })?;
    let dst_canon = resolve_output_path(&config.dest_path, "destination")?;
    if dst_canon == src_canon {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            "destination path must differ from source path (in-place rewrite prohibited)",
        ));
    }
    if config.dest_path.exists() || fs::symlink_metadata(&config.dest_path).is_ok() {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            format!(
                "destination already exists (separate empty destination required): {}",
                config.dest_path.display()
            ),
        ));
    }
    if staging_path.exists() || fs::symlink_metadata(staging_path).is_ok() {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            format!(
                "stale staging file exists (remove or inspect before fresh rebuild): {}",
                staging_path.display()
            ),
        ));
    }
    let Some(report_path) = &config.report_path else {
        return Ok(None);
    };
    let mut protected: Vec<&Path> = vec![&config.source_path, &config.dest_path, staging_path];
    if let Some(p) = &config.catalog_path {
        protected.push(p);
    }
    if let Some(p) = &config.inventory_path {
        protected.push(p);
    }
    ensure_distinct_output(report_path, &protected, "verification report")?;
    let report_staging = staging_path_for(report_path);
    protected.push(report_path);
    ensure_distinct_output(&report_staging, &protected, "staging evidence report")?;
    Ok(Some(report_staging))
}

/// Perform an explicit offline staged rebuild from `config.source_path` into the separate
/// empty destination image `config.dest_path`. Never mutates the source image.
pub fn rebuild_store(
    config: &RebuildConfig,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    dest_durability: Option<Arc<dyn KvDurabilityPort>>,
) -> Result<RebuildResult, MaintenanceError> {
    let started = Instant::now();
    if dest_durability
        .as_ref()
        .is_some_and(|d| d.acquisitions().is_some())
    {
        return Err(MaintenanceError::new(
            ExitCode::InvalidInput,
            "destinations with an acquisition ledger must use rebuild_to_port so KV and ledger commits share one store",
        ));
    }

    let staging_path = staging_path_for(&config.dest_path);
    let report_staging = validate_rebuild_paths(config, &staging_path)?;

    let src_file_len = fs::metadata(&config.source_path)
        .map_err(|e| MaintenanceError::new(ExitCode::IoError, format!("stat source: {e}")))?
        .len();
    let dest_capacity = config
        .dest_capacity_bytes
        .unwrap_or_else(|| src_file_len.max(MIN_DEST_IMAGE_BYTES));
    if dest_capacity < MIN_DEST_IMAGE_BYTES {
        return Err(MaintenanceError::new(
            ExitCode::DiskExhausted,
            format!(
                "destination capacity ({dest_capacity} bytes) is below minimum store image size ({MIN_DEST_IMAGE_BYTES} bytes)"
            ),
        ));
    }

    let src_store = open_store_readonly(&config.source_path)?;
    let src_snap = src_store.snapshot().map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("source snapshot: {e}"))
    })?;
    let plan = inspect_snapshot_with_mode(
        &config.expected_pin.source_id,
        src_store.id(),
        &src_snap,
        catalog_pin,
        slab,
        InspectionMode::SourceLegacy,
        config.max_mappings_per_scope,
    )?;
    verify_pin_matches(&config.expected_pin, &plan.pin)?;

    let min_required = plan
        .raw_bytes_scanned
        .saturating_mul(2)
        .saturating_add(4 << 20);
    if dest_capacity < min_required {
        return Err(MaintenanceError::new(
            ExitCode::DiskExhausted,
            format!(
                "destination capacity ({dest_capacity} bytes) insufficient for estimated staged build ({min_required} bytes)"
            ),
        ));
    }

    let staging_group = Group::create_image(&staging_path, dest_capacity).map_err(|e| {
        MaintenanceError::new(
            classify_io_error(&e),
            format!("create staging image ({}): {e}", staging_path.display()),
        )
    })?;
    let staging_store = Arc::new(Store::new(staging_group, Limits::default()).map_err(|e| {
        MaintenanceError::new(classify_io_error(&e), format!("open staging store: {e}"))
    })?);
    let durability: Arc<dyn KvDurabilityPort> =
        dest_durability.unwrap_or_else(|| Arc::new(NoopKvDurabilityPort));

    let mut scratch = ScratchTracker::default();
    scratch.add(plan.peak_scratch_bytes);
    let build_res = build_staged_store(
        config,
        &plan,
        &BuildSource {
            store: &src_store,
            catalog_pin,
            slab,
        },
        BuildTarget {
            store: Arc::clone(&staging_store),
            durability,
            slab,
        },
        &mut scratch,
    );
    let vector_indexes_rebuilt = match build_res {
        Ok(n) => n,
        Err(err) => {
            drop(staging_store);
            if err.code != ExitCode::InjectedCrash {
                let _ = fs::remove_file(&staging_path);
            }
            return Err(err);
        }
    };
    drop(staging_store);

    let reopened = open_store_readonly(&staging_path)?;
    let mut verify_report =
        match verify_candidate_store(&plan, &src_snap, config, &reopened, catalog_pin, slab) {
            Ok(r) => r,
            Err(err) => {
                drop(reopened);
                if err.code != ExitCode::InjectedCrash {
                    let _ = fs::remove_file(&staging_path);
                }
                return Err(err);
            }
        };
    drop(reopened);

    // Persist verified staging evidence separately BEFORE publication (`status=staging_verified`,
    // `publication=pending`) so a failure or crash during publication never claims certification.
    if let Some(rs_path) = &report_staging {
        verify_report.write_to_file(rs_path)?;
    }
    config.trigger_crash(CrashPoint::DuringPublication)?;

    // No-replace atomic publication with checked file and parent directory `fsync`.
    publish_no_replace(&staging_path, &config.dest_path, || {
        config.trigger_crash(CrashPoint::AfterLinkBeforeDirSync)
    })?;

    verify_report.publication_status = PublicationStatus::Published;
    if let Some(report_path) = &config.report_path {
        verify_report.write_to_file(report_path)?;
        if let Some(rs_path) = &report_staging {
            let _ = fs::remove_file(rs_path);
            let parent = rs_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            sync_dir(parent).map_err(|e| {
                MaintenanceError::new(
                    ExitCode::IoError,
                    format!("sync staging evidence parent dir {}: {e}", parent.display()),
                )
            })?;
        }
    }

    Ok(RebuildResult {
        verify_report,
        rows_rewritten: plan.counts.rows_to_rewrite,
        index_entries_rewritten: plan.counts.index_entries_to_rewrite,
        vector_indexes_rebuilt,
        peak_scratch_bytes: scratch.peak(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

/// Reproducible real-port rebuild entry point for destinations backed by a live `Store`,
/// `KvDurabilityPort` (with `AcquisitionPort`), and `SlabPort` (e.g. a multi-shard `SlabFabric`).
/// Shares the exact same build and verification core as [`rebuild_store`].
pub fn rebuild_to_port(
    config: &RebuildConfig,
    catalog_pin: &CatalogPin,
    src_slab: &dyn SlabPort,
    dest_store: Arc<Store>,
    dest_durability: Arc<dyn KvDurabilityPort>,
    dest_slab: &dyn SlabPort,
) -> Result<RebuildResult, MaintenanceError> {
    let started = Instant::now();
    if let Some(report_path) = &config.report_path {
        let mut protected: Vec<&Path> = vec![&config.source_path, &config.dest_path];
        if let Some(p) = &config.catalog_path {
            protected.push(p);
        }
        if let Some(p) = &config.inventory_path {
            protected.push(p);
        }
        ensure_distinct_output(report_path, &protected, "verification report")?;
    }
    let src_store = open_store_readonly(&config.source_path)?;
    if dest_store.id() == src_store.id() {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            "destination port store must differ from source store",
        ));
    }
    let dst_snap = dest_store.snapshot().map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("dest snapshot: {e}"))
    })?;
    let existing = dst_snap
        .scan_prefix(RDB_NS_PREFIX, None, 1)
        .map_err(|e| MaintenanceError::new(ExitCode::IoError, format!("scan dest: {e}")))?;
    if !existing.entries.is_empty() {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            "destination port store is not empty",
        ));
    }
    drop(dst_snap);

    let src_snap = src_store.snapshot().map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("source snapshot: {e}"))
    })?;
    let plan = inspect_snapshot_with_mode(
        &config.expected_pin.source_id,
        src_store.id(),
        &src_snap,
        catalog_pin,
        src_slab,
        InspectionMode::SourceLegacy,
        config.max_mappings_per_scope,
    )?;
    verify_pin_matches(&config.expected_pin, &plan.pin)?;

    let mut scratch = ScratchTracker::default();
    scratch.add(plan.peak_scratch_bytes);
    let vector_indexes_rebuilt = build_staged_store(
        config,
        &plan,
        &BuildSource {
            store: &src_store,
            catalog_pin,
            slab: src_slab,
        },
        BuildTarget {
            store: Arc::clone(&dest_store),
            durability: dest_durability,
            slab: dest_slab,
        },
        &mut scratch,
    )?;
    let mut verify_report = verify_candidate_store(
        &plan,
        &src_snap,
        config,
        &dest_store,
        catalog_pin,
        dest_slab,
    )?;
    config.trigger_crash(CrashPoint::DuringPublication)?;
    verify_report.publication_status = PublicationStatus::Published;
    if let Some(report_path) = &config.report_path {
        verify_report.write_to_file(report_path)?;
    }

    Ok(RebuildResult {
        verify_report,
        rows_rewritten: plan.counts.rows_to_rewrite,
        index_entries_rewritten: plan.counts.index_entries_to_rewrite,
        vector_indexes_rebuilt,
        peak_scratch_bytes: scratch.peak(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

struct BuildSource<'a> {
    store: &'a Store,
    catalog_pin: &'a CatalogPin,
    slab: &'a dyn SlabPort,
}

struct BuildTarget<'a> {
    store: Arc<Store>,
    durability: Arc<dyn KvDurabilityPort>,
    slab: &'a dyn SlabPort,
}

fn build_staged_store(
    config: &RebuildConfig,
    plan: &InspectionPlan,
    src: &BuildSource<'_>,
    dst: BuildTarget<'_>,
    scratch: &mut ScratchTracker,
) -> Result<u64, MaintenanceError> {
    let BuildSource {
        store: src_store,
        catalog_pin,
        slab: src_slab,
    } = *src;
    let BuildTarget {
        store: staging_store,
        durability,
        slab: dest_slab,
    } = dst;
    let mut batch = PendingBatch::new(scratch);
    let mut row_key_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut idx_key_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    // 1. Passthrough metadata and sequences.
    for (k, v) in &plan.passthrough_kv {
        batch.push_kv(k.clone(), v.clone());
        batch.flush_if_full(&staging_store, durability.as_ref())?;
    }
    for (k, v) in &plan.sequences {
        batch.push_kv(k.clone(), v.clone());
        batch.flush_if_full(&staging_store, durability.as_ref())?;
    }
    batch.flush(&staging_store, durability.as_ref())?;

    // Identify scoped owners that contain BOUND TOAST rows (moved and unmoved) so each
    // owner's live/tombstone Op::Put is committed atomically in the exact same
    // `commit_references` batch as its destination pins (source ledgers are never copied).
    let mut available_owners: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut bound_owners: BTreeSet<Vec<u8>> = BTreeSet::new();
    for r in &plan.rows {
        let new_uk = table_row_key(r.root_db_id, r.table_oid, &r.target_pk);
        let owner_key = scoped_toast_owner_key(&r.scope, &new_uk)?;
        if matches!(r.scope, ScopeKind::Main | ScopeKind::Branch(_)) {
            available_owners.insert(owner_key.clone());
        }
        if r.is_bound_toast {
            bound_owners.insert(owner_key);
        }
    }
    for m in &plan.row_markers {
        if matches!(m.scope, ScopeKind::Branch(_)) {
            let new_uk = table_row_key(m.root_db_id, m.table_oid, &m.target_pk);
            available_owners.insert(scoped_toast_owner_key(&m.scope, &new_uk)?);
        }
    }
    if !bound_owners.is_empty() && durability.acquisitions().is_none() {
        return Err(MaintenanceError::new(
            ExitCode::ToastError,
            "row has BOUND TOAST requiring shard acquisition ledger",
        ));
    }
    for owner in &bound_owners {
        if !available_owners.contains(owner) {
            return Err(MaintenanceError::new(
                ExitCode::ToastError,
                "history row with BOUND TOAST has no live scoped owner key in rebuild batch",
            ));
        }
    }

    let mut owner_row_groups: BTreeMap<Vec<u8>, Vec<&PlannedRow>> = BTreeMap::new();
    let mut owner_marker_groups: BTreeMap<Vec<u8>, Vec<&PlannedMarker>> = BTreeMap::new();
    let mut plain_rows: Vec<&PlannedRow> = Vec::new();
    let mut plain_markers: Vec<&PlannedMarker> = Vec::new();
    for r in &plan.rows {
        let new_uk = table_row_key(r.root_db_id, r.table_oid, &r.target_pk);
        let owner_key = scoped_toast_owner_key(&r.scope, &new_uk)?;
        if bound_owners.contains(&owner_key) {
            owner_row_groups.entry(owner_key).or_default().push(r);
        } else {
            plain_rows.push(r);
        }
    }
    for m in &plan.row_markers {
        let new_uk = table_row_key(m.root_db_id, m.table_oid, &m.target_pk);
        let owner_key = scoped_toast_owner_key(&m.scope, &new_uk)?;
        if bound_owners.contains(&owner_key) {
            owner_marker_groups.entry(owner_key).or_default().push(m);
        } else {
            plain_markers.push(m);
        }
    }

    // 2. Write non-BOUND-rebind rows & markers.
    let half_rows = plan.rows.len() / 2;
    let mut written_rows = 0usize;
    for r in plain_rows {
        if written_rows == half_rows && config.crash_at == Some(CrashPoint::DuringRowCopy) {
            batch.flush(&staging_store, durability.as_ref())?;
            config.trigger_crash(CrashPoint::DuringRowCopy)?;
        }
        let old_uk = table_row_key(r.root_db_id, r.table_oid, &r.old_pk);
        let new_uk = table_row_key(r.root_db_id, r.table_oid, &r.target_pk);
        row_key_map.insert(old_uk, new_uk.clone());
        let (full_k, full_v) = encode_scoped_live(&r.scope, &new_uk, &r.raw_tuple)?;
        batch.push_kv(full_k, full_v);
        batch.flush_if_full(&staging_store, durability.as_ref())?;
        written_rows += 1;
    }
    for m in plain_markers {
        let old_uk = table_row_key(m.root_db_id, m.table_oid, &m.old_pk);
        let new_uk = table_row_key(m.root_db_id, m.table_oid, &m.target_pk);
        row_key_map.insert(old_uk, new_uk.clone());
        let (full_k, full_v) = encode_scoped_marker(&m.scope, &new_uk, m.absent)?;
        batch.push_kv(full_k, full_v);
        batch.flush_if_full(&staging_store, durability.as_ref())?;
    }
    batch.flush(&staging_store, durability.as_ref())?;

    // 3. Write each BOUND TOAST owner group (moved and unmoved) in one atomic
    //    `commit_references` batch, holding every `Pending` guard alive until it succeeds.
    for owner_key in &bound_owners {
        let group_rows = owner_row_groups
            .get(owner_key)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let group_markers = owner_marker_groups
            .get(owner_key)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if group_rows.len() + group_markers.len() > KV_BATCH_SIZE {
            return Err(MaintenanceError::new(
                ExitCode::ToastError,
                "single BOUND TOAST owner group exceeds atomic commit_references batch budget",
            ));
        }
        for r in group_rows {
            if written_rows == half_rows && config.crash_at == Some(CrashPoint::DuringRowCopy) {
                config.trigger_crash(CrashPoint::DuringRowCopy)?;
            }
            let old_uk = table_row_key(r.root_db_id, r.table_oid, &r.old_pk);
            let new_uk = table_row_key(r.root_db_id, r.table_oid, &r.target_pk);
            row_key_map.insert(old_uk, new_uk.clone());
            let payload = if r.is_bound_toast {
                if batch.publish.len() >= MAX_BOUND_PUBLISH_PER_BATCH {
                    return Err(MaintenanceError::new(
                        ExitCode::ToastError,
                        "single BOUND TOAST owner group exceeds acquisition publish bound",
                    ));
                }
                let (copied, pending) = toast::copy_row(
                    &r.raw_tuple,
                    Arc::clone(&durability),
                    owner_key,
                )
                .map_err(|e| {
                    MaintenanceError::new(ExitCode::ToastError, format!("rebind TOAST: {e}"))
                })?;
                batch.stage_bound(owner_key, &copied.bytes, pending)?;
                copied.bytes
            } else {
                r.raw_tuple.clone()
            };
            let (full_k, full_v) = encode_scoped_live(&r.scope, &new_uk, &payload)?;
            batch.push_kv(full_k, full_v);
            written_rows += 1;
        }
        for m in group_markers {
            let old_uk = table_row_key(m.root_db_id, m.table_oid, &m.old_pk);
            let new_uk = table_row_key(m.root_db_id, m.table_oid, &m.target_pk);
            row_key_map.insert(old_uk, new_uk.clone());
            let (full_k, full_v) = encode_scoped_marker(&m.scope, &new_uk, m.absent)?;
            batch.push_kv(full_k, full_v);
        }
        batch.flush(&staging_store, durability.as_ref())?;
    }

    // 4. Write rebuilt B-tree secondary indexes across all 4 scopes.
    let crash_after_indexes = (plan.index_entries.len() / 2).max(1);
    for (idx, entry) in plan.index_entries.iter().enumerate() {
        idx_key_map.insert(entry.old_key.clone(), entry.target_key.clone());
        let (full_k, full_v) = match entry.kind {
            IndexEntryKind::Live => {
                encode_scoped_live(&entry.scope, &entry.target_key, &entry.target_pk)?
            }
            IndexEntryKind::Tombstone => {
                encode_scoped_marker(&entry.scope, &entry.target_key, false)?
            }
            IndexEntryKind::Absent => encode_scoped_marker(&entry.scope, &entry.target_key, true)?,
        };
        batch.push_kv(full_k, full_v);
        batch.flush_if_full(&staging_store, durability.as_ref())?;
        if idx + 1 == crash_after_indexes && config.crash_at == Some(CrashPoint::DuringIndexBuild) {
            batch.flush(&staging_store, durability.as_ref())?;
            config.trigger_crash(CrashPoint::DuringIndexBuild)?;
        }
    }
    if config.crash_at == Some(CrashPoint::DuringIndexBuild) {
        batch.flush(&staging_store, durability.as_ref())?;
        config.trigger_crash(CrashPoint::DuringIndexBuild)?;
    }

    // 5. Rebuild HIST_GEN change-index keys with remapped user keys.
    for (&(write_gen, ref old_uk), &kind) in &plan.hist_gen_kinds {
        let target_uk = row_key_map
            .get(old_uk)
            .or_else(|| idx_key_map.get(old_uk))
            .unwrap_or(old_uk);
        let hgen_key = bkeys::branch_hist_gen_key(write_gen, target_uk)
            .map_err(|e| MaintenanceError::new(ExitCode::Internal, format!("hist_gen key: {e}")))?;
        batch.push_kv(hgen_key, kind.encode().to_vec());
        batch.flush_if_full(&staging_store, durability.as_ref())?;
    }
    batch.flush(&staging_store, durability.as_ref())?;
    drop(batch);

    // 6. Rebuild all dependent vector indexes from target tuples using the real durability router.
    let vec_catalog = catalog_pin.vector_index_map();
    let registry = VectorIndexRegistry::with_router(Arc::new(StagingRouter {
        store: Arc::clone(&staging_store),
        durability,
    }));
    let mut rebuilt_vecs = 0u64;
    let dst_snap = staging_store
        .snapshot()
        .map_err(|e| MaintenanceError::new(ExitCode::IoError, format!("staging snapshot: {e}")))?;
    for &(db_id, index_oid) in &plan.vector_index_keys {
        let ix = vec_catalog.get(&(db_id, index_oid)).ok_or_else(|| {
            MaintenanceError::new(ExitCode::SourceUnsafe, "missing vector index catalog entry")
        })?;
        let dim = persisted_vector_index_dim((db_id, index_oid), src_store, src_slab)
            .map_err(|e| {
                MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!("read source vector index dim \"{}\": {e}", ix.name),
                )
            })?
            .ok_or_else(|| {
                MaintenanceError::new(
                    ExitCode::SourceUnsafe,
                    format!("source vector index \"{}\" missing manifest", ix.name),
                )
            })?;
        let root_db_id = catalog_pin.root_of(db_id).unwrap_or(db_id);
        let branch_id = catalog_pin
            .databases
            .iter()
            .find(|d| d.db_id == db_id)
            .and_then(|d| d.branch_id.as_deref());
        let initial = collect_target_vector_entries(
            &dst_snap,
            catalog_pin,
            ix,
            root_db_id,
            branch_id,
            dest_slab,
        )?;
        registry
            .build_index(ix, dim, &initial, None, &staging_store, dest_slab)
            .map_err(|e| {
                MaintenanceError::new(
                    classify_str_error(&e.message),
                    format!("rebuild vector index \"{}\": {}", ix.name, e.message),
                )
            })?;
        rebuilt_vecs = rebuilt_vecs.saturating_add(1);
    }
    Ok(rebuilt_vecs)
}

fn staging_path_for(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".staging");
    PathBuf::from(os)
}

fn verify_pin_matches(expected: &SourcePin, actual: &SourcePin) -> Result<(), MaintenanceError> {
    if expected.store_id_hex != actual.store_id_hex
        || expected.store_generation != actual.store_generation
        || expected.commit_seq != actual.commit_seq
        || expected.main_last_gen != actual.main_last_gen
        || expected.catalog_epoch != actual.catalog_epoch
        || expected.catalog_fingerprint != actual.catalog_fingerprint
        || expected.source_fingerprint != actual.source_fingerprint
    {
        return Err(MaintenanceError::new(
            ExitCode::StaleInventory,
            "source store or catalog drifted since pinned inventory",
        ));
    }
    Ok(())
}

type TargetVectorEntries = Vec<(Vec<u8>, Vec<f32>)>;

fn collect_target_vector_entries(
    dst_snap: &volume::Snapshot,
    catalog_pin: &CatalogPin,
    ix: &crate::catalog::IndexMeta,
    root_db_id: u32,
    branch_id: Option<&str>,
    slab: &dyn SlabPort,
) -> Result<TargetVectorEntries, MaintenanceError> {
    if !matches!(ix.method, IndexMethod::Hnsw | IndexMethod::Spfresh) {
        return Ok(Vec::new());
    }
    let tbl = catalog_pin
        .resolve_table(root_db_id, ix.table_oid, branch_id)
        .ok_or_else(|| {
            MaintenanceError::new(ExitCode::SourceUnsafe, "missing table for vector rebuild")
        })?;
    let col_idx = ix
        .columns
        .first()
        .and_then(|c| tbl.column_index(c))
        .ok_or_else(|| {
            MaintenanceError::new(ExitCode::SourceUnsafe, "vector index column missing")
        })?;
    let col_types = tbl.column_types();
    let missing = prepare_missing_defaults(tbl);
    let prefix = table_row_prefix(root_db_id, ix.table_oid);
    let entries = scan_prefix_all(dst_snap, branch_id, None, &prefix).map_err(|e| {
        MaintenanceError::new(ExitCode::IoError, format!("scan target vec rows: {e}"))
    })?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for (k, v) in entries {
        let vals = decode_tuple(&v, &col_types, &missing, slab).map_err(|e| {
            MaintenanceError::new(ExitCode::ToastError, format!("decode target vec row: {e}"))
        })?;
        let Some(RdbValue::Vector(vec)) = vals.get(col_idx) else {
            continue;
        };
        let pk = if tbl.primary_key_cols.is_empty() {
            k[prefix.len()..].to_vec()
        } else {
            let pk_vals: Vec<RdbValue> = tbl
                .primary_key_cols
                .iter()
                .map(|&i| vals[i].clone())
                .collect();
            encode_target_order_key(&pk_vals)
        };
        if seen.insert(pk.clone()) {
            out.push((pk, vec.clone()));
        }
    }
    Ok(out)
}

fn classify_io_error(err: &model::Error) -> ExitCode {
    if matches!(err, model::Error::ResourceExhausted(_)) {
        return ExitCode::DiskExhausted;
    }
    classify_str_error(&err.to_string())
}

fn classify_str_error(msg: &str) -> ExitCode {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("no space")
        || lower.contains("enospc")
        || lower.contains("exhausted")
        || lower.contains("capacity")
        || lower.contains("out of space")
    {
        ExitCode::DiskExhausted
    } else {
        ExitCode::IoError
    }
}
