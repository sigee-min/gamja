//! Staged offline copy, canonical `BOUND` TOAST re-pinning, B-tree and vector index rebuild,
//! crash injection, and no-replace atomic publication with checked file and directory `fsync`.

mod staging;

use super::{
    CatalogPin, DEFAULT_MAX_MAPPINGS_PER_SCOPE, ExitCode, InspectionMode, MaintenanceError,
    PublicationStatus, SourcePin, VerifyReport, ensure_distinct_output,
    inspect::{InspectionPlan, inspect_snapshot_with_mode},
    open_store_readonly, publish_no_replace, resolve_output_path,
    verify::verify_candidate_store,
};
use crate::storage::keys::RDB_NS_PREFIX;
use contracts::{
    slab::SlabPort,
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use model::fs::sync_dir;
use staging::{BuildSource, BuildTarget, build_staged_store, io_err};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use volume::{Limits, Snapshot, Store, device::Group};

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

impl RebuildResult {
    fn new(
        verify_report: VerifyReport,
        plan: &InspectionPlan,
        vector_indexes_rebuilt: u64,
        peak_scratch_bytes: u64,
        started: Instant,
    ) -> Self {
        Self {
            verify_report,
            rows_rewritten: plan.counts.rows_to_rewrite,
            index_entries_rewritten: plan.counts.index_entries_to_rewrite,
            vector_indexes_rebuilt,
            peak_scratch_bytes,
            elapsed_ms: started.elapsed().as_millis() as u64,
        }
    }
}

fn check_report_path(
    config: &RebuildConfig,
    staging_path: Option<&Path>,
) -> Result<Option<PathBuf>, MaintenanceError> {
    let Some(report_path) = &config.report_path else {
        return Ok(None);
    };
    let mut protected: Vec<&Path> = vec![&config.source_path, &config.dest_path];
    protected.extend(staging_path);
    protected.extend(config.catalog_path.as_deref());
    protected.extend(config.inventory_path.as_deref());
    ensure_distinct_output(report_path, &protected, "verification report")?;
    if staging_path.is_none() {
        return Ok(None);
    }
    let report_staging = staging_path_for(report_path);
    protected.push(report_path);
    ensure_distinct_output(&report_staging, &protected, "staging evidence report")?;
    Ok(Some(report_staging))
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
    check_report_path(config, Some(staging_path))
}

fn preflight_source(
    src_store: &Store,
    config: &RebuildConfig,
    catalog_pin: &CatalogPin,
    src_slab: &dyn SlabPort,
) -> Result<(Snapshot, InspectionPlan), MaintenanceError> {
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
    let expected = &config.expected_pin;
    let actual = &plan.pin;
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
    Ok((src_snap, plan))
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
    let (src_snap, plan) = preflight_source(&src_store, config, catalog_pin, slab)?;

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
        io_err(
            &format!("create staging image ({})", staging_path.display()),
            &e,
        )
    })?;
    let staging_store = Arc::new(
        Store::new(staging_group, Limits::default())
            .map_err(|e| io_err("open staging store", &e))?,
    );
    let durability: Arc<dyn KvDurabilityPort> =
        dest_durability.unwrap_or_else(|| Arc::new(NoopKvDurabilityPort));

    let cleanup = |err: MaintenanceError| {
        if err.code != ExitCode::InjectedCrash {
            let _ = fs::remove_file(&staging_path);
        }
        err
    };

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
    );
    drop(staging_store);
    let (vector_indexes_rebuilt, peak_scratch_bytes) = build_res.map_err(cleanup)?;

    let reopened = open_store_readonly(&staging_path)?;
    let verify_res = verify_candidate_store(&plan, &src_snap, config, &reopened, catalog_pin, slab);
    drop(reopened);
    let mut verify_report = verify_res.map_err(cleanup)?;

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

    Ok(RebuildResult::new(
        verify_report,
        &plan,
        vector_indexes_rebuilt,
        peak_scratch_bytes,
        started,
    ))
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
    check_report_path(config, None)?;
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

    let (src_snap, plan) = preflight_source(&src_store, config, catalog_pin, src_slab)?;

    let (vector_indexes_rebuilt, peak_scratch_bytes) = build_staged_store(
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

    Ok(RebuildResult::new(
        verify_report,
        &plan,
        vector_indexes_rebuilt,
        peak_scratch_bytes,
        started,
    ))
}

fn staging_path_for(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".staging");
    PathBuf::from(os)
}
