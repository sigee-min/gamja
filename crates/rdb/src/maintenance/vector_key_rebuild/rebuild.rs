//! Staged offline copy, B-tree and vector index rebuild, crash injection, and atomic publication.

use super::{
    CatalogPin, DEFAULT_MAX_MAPPINGS_PER_SCOPE, ExitCode, InspectionMode, MaintenanceError,
    SourcePin, VerifyReport,
    inspect::{IndexEntryKind, ScopeKind, check_branch_id, inspect_snapshot_with_mode},
    open_store_readonly,
    verify::verify_candidate_store,
};
use crate::{
    catalog::IndexMethod,
    expr::prepare_missing_defaults,
    storage::{
        branch_io::scan_prefix_all,
        keys::{encode_target_order_key, table_row_key, table_row_prefix},
        tuple::{decode_tuple, toast},
    },
    vector_idx::{VectorIndexRegistry, hydrate_persisted_index},
};
use branch::keys as bkeys;
use contracts::{
    rdb::RdbValue,
    slab::SlabPort,
    storage::{KvDurabilityPort, NoopKvDurabilityPort},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvOp, Limits, Store, device::Group};

const KV_BATCH_SIZE: usize = 256;
const MIN_DEST_IMAGE_BYTES: u64 = 16 << 20;

/// Deterministic crash-injection points for durability verification tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    DuringRowCopy,
    DuringIndexBuild,
    DuringVerification,
    DuringPublication,
}

/// Explicit operator configuration for [`rebuild_store`].
pub struct RebuildConfig {
    pub source_path: PathBuf,
    pub dest_path: PathBuf,
    pub report_path: Option<PathBuf>,
    pub expected_pin: SourcePin,
    pub dest_capacity_bytes: Option<u64>,
    pub max_mappings_per_scope: usize,
    pub crash_at: Option<CrashPoint>,
}

impl RebuildConfig {
    pub fn new(source_path: PathBuf, dest_path: PathBuf, expected_pin: SourcePin) -> Self {
        Self {
            source_path,
            dest_path,
            report_path: None,
            expected_pin,
            dest_capacity_bytes: None,
            max_mappings_per_scope: DEFAULT_MAX_MAPPINGS_PER_SCOPE,
            crash_at: None,
        }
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

/// Perform an explicit offline staged rebuild from `config.source_path` into the separate
/// empty destination `config.dest_path`. Never mutates the source image.
pub fn rebuild_store(
    config: &RebuildConfig,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    dest_durability: Option<Arc<dyn KvDurabilityPort>>,
) -> Result<RebuildResult, MaintenanceError> {
    let started = Instant::now();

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
    let dst_parent = config
        .dest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !dst_parent.exists() {
        return Err(MaintenanceError::new(
            ExitCode::MissingInput,
            format!(
                "destination parent directory does not exist: {}",
                dst_parent.display()
            ),
        ));
    }
    let dst_name = config.dest_path.file_name().ok_or_else(|| {
        MaintenanceError::new(ExitCode::InvalidInput, "destination path has no file name")
    })?;
    let dst_parent_canon = fs::canonicalize(dst_parent).map_err(|e| {
        MaintenanceError::new(ExitCode::IoError, format!("canonicalize dest parent: {e}"))
    })?;
    let dst_canon = dst_parent_canon.join(dst_name);
    if dst_canon == src_canon {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            "destination path must differ from source path (in-place rewrite prohibited)",
        ));
    }
    if config.dest_path.exists() {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            format!(
                "destination already exists (separate empty destination required): {}",
                config.dest_path.display()
            ),
        ));
    }
    let staging_path = staging_path_for(&config.dest_path);
    if staging_path.exists() {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            format!(
                "stale staging file exists (remove or inspect before fresh rebuild): {}",
                staging_path.display()
            ),
        ));
    }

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

    // Open source strictly read-only and re-verify pinned inventory fingerprint.
    let src_store = open_store_readonly(&config.source_path)?;
    let src_snap = src_store.snapshot().map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("source snapshot: {e}"))
    })?;
    let source_id = config.expected_pin.source_id.clone();
    let plan = inspect_snapshot_with_mode(
        &source_id,
        src_store.id(),
        &src_snap,
        catalog_pin,
        slab,
        InspectionMode::SourceLegacy,
        config.max_mappings_per_scope,
    )?;
    verify_pin_matches(&config.expected_pin, &plan.pin)?;

    // Ensure requested capacity can at least fit the planned data with safety margin.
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

    // Create isolated staging image.
    let staging_group = Group::create_image(&staging_path, dest_capacity).map_err(|e| {
        MaintenanceError::new(
            classify_io_error(&e),
            format!("create staging image ({}): {e}", staging_path.display()),
        )
    })?;
    let staging_store = Store::new(staging_group, Limits::default()).map_err(|e| {
        MaintenanceError::new(classify_io_error(&e), format!("open staging store: {e}"))
    })?;

    let durability: Arc<dyn KvDurabilityPort> =
        dest_durability.unwrap_or_else(|| Arc::new(NoopKvDurabilityPort));
    let mut owned_ops: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut row_key_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut idx_key_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    let build_res = (|| -> Result<u64, MaintenanceError> {
        // 1. Passthrough metadata (platform catalog, branch metadata, timestamps, anchors, commit_seq)
        //    and sequences (unchanged).
        for (k, v) in &plan.passthrough_kv {
            owned_ops.push((k.clone(), v.clone()));
            flush_if_full(&staging_store, &mut owned_ops)?;
        }
        for (k, v) in &plan.sequences {
            owned_ops.push((k.clone(), v.clone()));
            flush_if_full(&staging_store, &mut owned_ops)?;
        }

        // 2. Write re-encoded primary rows across all 4 scopes.
        let total_rows = plan.rows.len();
        let half_rows = total_rows / 2;
        for (i, r) in plan.rows.iter().enumerate() {
            if config.crash_at == Some(CrashPoint::DuringRowCopy) && i == half_rows {
                flush_batch(&staging_store, &mut owned_ops)?;
                return Err(MaintenanceError::new(
                    ExitCode::InjectedCrash,
                    "injected crash during staged row copy",
                ));
            }
            let old_user_key = table_row_key(r.root_db_id, r.table_oid, &r.old_pk);
            let new_user_key = table_row_key(r.root_db_id, r.table_oid, &r.target_pk);
            row_key_map.insert(old_user_key, new_user_key.clone());

            let tuple_bytes = if r.is_bound_toast
                && r.target_pk != r.old_pk
                && matches!(r.scope, ScopeKind::Main | ScopeKind::Branch(_))
            {
                if durability.acquisitions().is_none() {
                    return Err(MaintenanceError::new(
                        ExitCode::ToastError,
                        "moved row has BOUND TOAST requiring shard acquisition ledger",
                    ));
                }
                let (copied, _pending) = toast::copy_row(
                    &r.raw_tuple,
                    Arc::clone(&durability),
                    &new_user_key,
                )
                .map_err(|e| {
                    MaintenanceError::new(ExitCode::ToastError, format!("rebind TOAST: {e}"))
                })?;
                copied.bytes
            } else {
                r.raw_tuple.clone()
            };

            let (full_key, full_val) = encode_scoped_live(&r.scope, &new_user_key, &tuple_bytes)?;
            owned_ops.push((full_key, full_val));
            flush_if_full(&staging_store, &mut owned_ops)?;
        }

        // 3. Write resolved tombstones and Absent markers.
        for m in &plan.row_markers {
            let old_user_key = table_row_key(m.root_db_id, m.table_oid, &m.old_pk);
            let new_user_key = table_row_key(m.root_db_id, m.table_oid, &m.target_pk);
            row_key_map.insert(old_user_key, new_user_key.clone());
            let (full_key, full_val) = encode_scoped_marker(&m.scope, &new_user_key, m.absent)?;
            owned_ops.push((full_key, full_val));
            flush_if_full(&staging_store, &mut owned_ops)?;
        }
        flush_batch(&staging_store, &mut owned_ops)?;

        if config.crash_at == Some(CrashPoint::DuringIndexBuild) {
            return Err(MaintenanceError::new(
                ExitCode::InjectedCrash,
                "injected crash during index construction",
            ));
        }

        // 4. Write rebuilt B-tree secondary indexes across all 4 scopes.
        for entry in &plan.index_entries {
            idx_key_map.insert(entry.old_key.clone(), entry.target_key.clone());
            let (full_key, full_val) = match entry.kind {
                IndexEntryKind::Live => {
                    encode_scoped_live(&entry.scope, &entry.target_key, &entry.target_pk)?
                }
                IndexEntryKind::Tombstone => {
                    encode_scoped_marker(&entry.scope, &entry.target_key, false)?
                }
                IndexEntryKind::Absent => {
                    encode_scoped_marker(&entry.scope, &entry.target_key, true)?
                }
            };
            owned_ops.push((full_key, full_val));
            flush_if_full(&staging_store, &mut owned_ops)?;
        }

        // 5. Rebuild HIST_GEN change-index keys with remapped user keys.
        for (&(write_gen, ref old_uk), &kind) in &plan.hist_gen_kinds {
            let target_uk = row_key_map
                .get(old_uk)
                .or_else(|| idx_key_map.get(old_uk))
                .unwrap_or(old_uk);
            let hgen_key = bkeys::branch_hist_gen_key(write_gen, target_uk).map_err(|e| {
                MaintenanceError::new(ExitCode::Internal, format!("hist_gen key: {e}"))
            })?;
            owned_ops.push((hgen_key, kind.encode().to_vec()));
            flush_if_full(&staging_store, &mut owned_ops)?;
        }
        flush_batch(&staging_store, &mut owned_ops)?;

        // 6. Rebuild all dependent vector indexes from target tuples (fresh pk_hash64 & record maps).
        let vec_catalog = catalog_pin.vector_index_map();
        let registry = VectorIndexRegistry::new();
        let mut rebuilt_vecs = 0u64;
        let dst_snap = staging_store.snapshot().map_err(|e| {
            MaintenanceError::new(ExitCode::IoError, format!("staging snapshot: {e}"))
        })?;
        for &(db_id, index_oid) in &plan.vector_index_keys {
            let ix = vec_catalog.get(&(db_id, index_oid)).ok_or_else(|| {
                MaintenanceError::new(ExitCode::SourceUnsafe, "missing vector index catalog entry")
            })?;
            let hydrated = hydrate_persisted_index((db_id, index_oid), &src_store, slab)
                .map_err(|e| {
                    MaintenanceError::new(
                        ExitCode::SourceUnsafe,
                        format!("hydrate source vector index \"{}\": {e}", ix.name),
                    )
                })?
                .ok_or_else(|| {
                    MaintenanceError::new(
                        ExitCode::SourceUnsafe,
                        format!("source vector index \"{}\" missing manifest", ix.name),
                    )
                })?;
            let dim = hydrated.manifest.meta.dim;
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
                slab,
            )?;
            registry
                .build_index(ix, dim, &initial, None, &staging_store, slab)
                .map_err(|e| {
                    MaintenanceError::new(
                        classify_str_error(&e.message),
                        format!("rebuild vector index \"{}\": {}", ix.name, e.message),
                    )
                })?;
            rebuilt_vecs = rebuilt_vecs.saturating_add(1);
        }
        Ok(rebuilt_vecs)
    })();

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

    // Close staging store before isolated reopen verification.
    drop(staging_store);

    if config.crash_at == Some(CrashPoint::DuringVerification) {
        return Err(MaintenanceError::new(
            ExitCode::InjectedCrash,
            "injected crash during verification",
        ));
    }

    // Reopen candidate in isolation and run full verification suite (Step 4).
    let reopened = open_store_readonly(&staging_path)?;
    let dest_id = config.dest_path.display().to_string();
    let verify_report = match verify_candidate_store(
        &plan,
        &src_snap,
        &dest_id,
        &reopened,
        catalog_pin,
        slab,
        config.max_mappings_per_scope,
    ) {
        Ok(r) => r,
        Err(err) => {
            drop(reopened);
            let _ = fs::remove_file(&staging_path);
            return Err(err);
        }
    };
    drop(reopened);

    if let Some(report_path) = &config.report_path {
        verify_report.write_to_file(report_path)?;
    }

    if config.crash_at == Some(CrashPoint::DuringPublication) {
        return Err(MaintenanceError::new(
            ExitCode::InjectedCrash,
            "injected crash during atomic publication",
        ));
    }

    // Step 5: Atomic publication — only a completely verified image is renamed into place.
    fs::rename(&staging_path, &config.dest_path).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!(
                "atomic publish rename {} -> {}: {e}",
                staging_path.display(),
                config.dest_path.display()
            ),
        )
    })?;
    if let Ok(dir) = fs::File::open(dst_parent_canon) {
        let _ = dir.sync_all();
    }

    let peak_scratch_bytes = fs::metadata(&config.dest_path)
        .map(|m| m.len())
        .unwrap_or(dest_capacity);
    Ok(RebuildResult {
        verify_report,
        rows_rewritten: plan.counts.rows_to_rewrite,
        index_entries_rewritten: plan.counts.index_entries_to_rewrite,
        vector_indexes_rebuilt,
        peak_scratch_bytes,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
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

fn flush_if_full(store: &Store, ops: &mut Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), MaintenanceError> {
    if ops.len() >= KV_BATCH_SIZE {
        flush_batch(store, ops)?;
    }
    Ok(())
}

fn flush_batch(store: &Store, ops: &mut Vec<(Vec<u8>, Vec<u8>)>) -> Result<(), MaintenanceError> {
    if ops.is_empty() {
        return Ok(());
    }
    let kv_ops: Vec<KvOp<'_>> = ops
        .iter()
        .map(|(k, v)| KvOp::Put(k.as_slice(), v.as_slice()))
        .collect();
    store
        .commit_kv_ops(&kv_ops, DEFAULT_KV_COMMIT_TIMEOUT)
        .map_err(|e| {
            MaintenanceError::new(classify_io_error(&e), format!("commit staging batch: {e}"))
        })?;
    ops.clear();
    Ok(())
}

fn encode_scoped_live(
    scope: &ScopeKind,
    user_key: &[u8],
    payload: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), MaintenanceError> {
    match scope {
        ScopeKind::Main => Ok((user_key.to_vec(), payload.to_vec())),
        ScopeKind::Branch(b) => {
            let bid = check_branch_id(b)?;
            let k = bkeys::branch_overlay_key(&bid, user_key)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            let v = bkeys::encode_live_value(payload)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, v))
        }
        ScopeKind::MainHist(write_gen) => {
            let k = bkeys::branch_hist_key(user_key, *write_gen)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            let v = bkeys::encode_live_value(payload)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, v))
        }
        ScopeKind::BranchHist(b, write_gen) => {
            let bid = check_branch_id(b)?;
            let k = bkeys::branch_ohist_key(&bid, user_key, *write_gen)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            let v = bkeys::encode_live_value(payload)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, v))
        }
    }
}

fn encode_scoped_marker(
    scope: &ScopeKind,
    user_key: &[u8],
    absent: bool,
) -> Result<(Vec<u8>, Vec<u8>), MaintenanceError> {
    let val = if absent {
        bkeys::encode_absent().to_vec()
    } else {
        bkeys::encode_tombstone().to_vec()
    };
    match scope {
        ScopeKind::Main => Err(MaintenanceError::new(
            ExitCode::Internal,
            "unexpected tombstone/absent marker in Main scope",
        )),
        ScopeKind::Branch(b) => {
            let bid = check_branch_id(b)?;
            let k = bkeys::branch_overlay_key(&bid, user_key)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, val))
        }
        ScopeKind::MainHist(write_gen) => {
            let k = bkeys::branch_hist_key(user_key, *write_gen)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, val))
        }
        ScopeKind::BranchHist(b, write_gen) => {
            let bid = check_branch_id(b)?;
            let k = bkeys::branch_ohist_key(&bid, user_key, *write_gen)
                .map_err(|e| MaintenanceError::new(ExitCode::Internal, e.to_string()))?;
            Ok((k, val))
        }
    }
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
