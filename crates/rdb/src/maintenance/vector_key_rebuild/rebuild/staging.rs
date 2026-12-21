//! Staged rebuild phases and index rebuild execution delegating batching to `staging::batch`.

mod batch;

use super::{
    super::{
        CatalogPin, ExitCode, MaintenanceError,
        inspect::{
            IndexEntryKind, InspectionPlan, PlannedMarker, PlannedRow, ScopeKind, ScratchTracker,
            encode_scoped_live, encode_scoped_marker, scoped_toast_owner_key,
        },
    },
    CrashPoint, RebuildConfig,
};
use crate::{
    catalog::{IndexMeta, IndexMethod},
    expr::prepare_missing_defaults,
    storage::{
        RdbStoreRouter,
        branch_io::scan_prefix_all,
        keys::{encode_target_order_key, table_row_key, table_row_prefix},
        tuple::decode_tuple,
    },
    vector_idx::{VectorIndexRegistry, persisted_vector_index_dim},
};
pub(super) use batch::io_err;
use batch::{KV_BATCH_SIZE, PendingBatch, classify_str_error};
use branch::keys as bkeys;
use contracts::{rdb::RdbValue, slab::SlabPort, storage::KvDurabilityPort};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};
use volume::{Snapshot, Store};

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

pub(super) struct BuildSource<'a> {
    pub(super) store: &'a Store,
    pub(super) catalog_pin: &'a CatalogPin,
    pub(super) slab: &'a dyn SlabPort,
}

pub(super) struct BuildTarget<'a> {
    pub(super) store: Arc<Store>,
    pub(super) durability: Arc<dyn KvDurabilityPort>,
    pub(super) slab: &'a dyn SlabPort,
}

type OwnerGroup<'a> = (
    Vec<(&'a PlannedRow, Vec<u8>)>,
    Vec<(&'a PlannedMarker, Vec<u8>)>,
);

fn row_key_and_owner(
    scope: &ScopeKind,
    root_db_id: u32,
    table_oid: u32,
    pk: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), MaintenanceError> {
    let uk = table_row_key(root_db_id, table_oid, pk);
    let owner = scoped_toast_owner_key(scope, &uk)?;
    Ok((uk, owner))
}

pub(super) fn build_staged_store(
    config: &RebuildConfig,
    plan: &InspectionPlan,
    src: &BuildSource<'_>,
    dst: BuildTarget<'_>,
) -> Result<(u64, u64), MaintenanceError> {
    let mut scratch = ScratchTracker::default();
    scratch.add(plan.peak_scratch_bytes);
    let mut batch = PendingBatch::new(&mut scratch, &dst.store, &dst.durability);
    let mut row_key_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut idx_key_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    // 1. Passthrough metadata and sequences.
    for (k, v) in plan.passthrough_kv.iter().chain(&plan.sequences) {
        batch.enqueue_kv(k.clone(), v.clone())?;
    }
    batch.flush()?;

    // Identify scoped owners that contain BOUND TOAST rows (moved and unmoved) so each
    // owner's live/tombstone Op::Put is committed atomically in the exact same
    // `commit_references` batch as its destination pins (source ledgers are never copied).
    let mut available_owners: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut bound_owners: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut rows_with_owners = Vec::with_capacity(plan.rows.len());
    for r in &plan.rows {
        let (new_uk, owner) = row_key_and_owner(&r.scope, r.root_db_id, r.table_oid, &r.target_pk)?;
        if matches!(r.scope, ScopeKind::Main | ScopeKind::Branch(_)) {
            available_owners.insert(owner.clone());
        }
        if r.is_bound_toast {
            bound_owners.insert(owner.clone());
        }
        rows_with_owners.push((r, new_uk, owner));
    }
    let mut owner_groups: BTreeMap<Vec<u8>, OwnerGroup<'_>> = BTreeMap::new();
    let mut plain_markers: Vec<(&PlannedMarker, Vec<u8>)> = Vec::new();
    for m in &plan.row_markers {
        let (new_uk, owner) = row_key_and_owner(&m.scope, m.root_db_id, m.table_oid, &m.target_pk)?;
        if matches!(m.scope, ScopeKind::Branch(_)) {
            available_owners.insert(owner.clone());
        }
        if bound_owners.contains(&owner) {
            owner_groups.entry(owner).or_default().1.push((m, new_uk));
        } else {
            plain_markers.push((m, new_uk));
        }
    }
    if !bound_owners.is_empty() && dst.durability.acquisitions().is_none() {
        return Err(MaintenanceError::new(
            ExitCode::ToastError,
            "row has BOUND TOAST requiring shard acquisition ledger",
        ));
    }
    if bound_owners.iter().any(|o| !available_owners.contains(o)) {
        return Err(MaintenanceError::new(
            ExitCode::ToastError,
            "history row with BOUND TOAST has no live scoped owner key in rebuild batch",
        ));
    }

    let mut plain_rows: Vec<(&PlannedRow, Vec<u8>)> = Vec::new();
    for (r, new_uk, owner) in rows_with_owners {
        if bound_owners.contains(&owner) {
            owner_groups.entry(owner).or_default().0.push((r, new_uk));
        } else {
            plain_rows.push((r, new_uk));
        }
    }

    // 2. Write non-BOUND-rebind rows & markers.
    let half_rows = plan.rows.len() / 2;
    let mut written_rows = 0usize;
    for (r, new_uk) in plain_rows {
        if written_rows == half_rows && config.crash_at == Some(CrashPoint::DuringRowCopy) {
            batch.flush()?;
            config.trigger_crash(CrashPoint::DuringRowCopy)?;
        }
        let old_uk = table_row_key(r.root_db_id, r.table_oid, &r.old_pk);
        row_key_map.insert(old_uk, new_uk.clone());
        let (full_k, full_v) = encode_scoped_live(&r.scope, &new_uk, &r.raw_tuple)?;
        batch.enqueue_kv(full_k, full_v)?;
        written_rows += 1;
    }
    for (m, new_uk) in plain_markers {
        let old_uk = table_row_key(m.root_db_id, m.table_oid, &m.old_pk);
        row_key_map.insert(old_uk, new_uk.clone());
        let (full_k, full_v) = encode_scoped_marker(&m.scope, &new_uk, m.absent)?;
        batch.enqueue_kv(full_k, full_v)?;
    }
    batch.flush()?;

    // 3. Write each BOUND TOAST owner group (moved and unmoved) in one atomic
    //    `commit_references` batch, holding every `Pending` guard alive until it succeeds.
    for (owner_key, (group_rows, group_markers)) in owner_groups {
        if group_rows.len() + group_markers.len() > KV_BATCH_SIZE {
            return Err(MaintenanceError::new(
                ExitCode::ToastError,
                "single BOUND TOAST owner group exceeds atomic commit_references batch budget",
            ));
        }
        for (r, new_uk) in group_rows {
            if written_rows == half_rows && config.crash_at == Some(CrashPoint::DuringRowCopy) {
                config.trigger_crash(CrashPoint::DuringRowCopy)?;
            }
            let old_uk = table_row_key(r.root_db_id, r.table_oid, &r.old_pk);
            row_key_map.insert(old_uk, new_uk.clone());
            let payload = if r.is_bound_toast {
                batch.stage_bound_copy(&owner_key, &r.raw_tuple)?
            } else {
                r.raw_tuple.clone()
            };
            let (full_k, full_v) = encode_scoped_live(&r.scope, &new_uk, &payload)?;
            batch.push_kv(full_k, full_v);
            written_rows += 1;
        }
        for (m, new_uk) in group_markers {
            let old_uk = table_row_key(m.root_db_id, m.table_oid, &m.old_pk);
            row_key_map.insert(old_uk, new_uk.clone());
            let (full_k, full_v) = encode_scoped_marker(&m.scope, &new_uk, m.absent)?;
            batch.push_kv(full_k, full_v);
        }
        batch.flush()?;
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
        batch.enqueue_kv(full_k, full_v)?;
        if idx + 1 == crash_after_indexes && config.crash_at == Some(CrashPoint::DuringIndexBuild) {
            batch.flush()?;
            config.trigger_crash(CrashPoint::DuringIndexBuild)?;
        }
    }
    if config.crash_at == Some(CrashPoint::DuringIndexBuild) {
        batch.flush()?;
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
        batch.enqueue_kv(hgen_key, kind.encode().to_vec())?;
    }
    batch.flush()?;
    drop(batch);

    // 6. Rebuild all dependent vector indexes from target tuples using the real durability router.
    let vec_catalog = src.catalog_pin.vector_index_map();
    let registry = VectorIndexRegistry::with_router(Arc::new(StagingRouter {
        store: Arc::clone(&dst.store),
        durability: dst.durability,
    }));
    let mut rebuilt_vecs = 0u64;
    let dst_snap = dst
        .store
        .snapshot()
        .map_err(|e| MaintenanceError::new(ExitCode::IoError, format!("staging snapshot: {e}")))?;
    for &(db_id, index_oid) in &plan.vector_index_keys {
        let ix = vec_catalog.get(&(db_id, index_oid)).ok_or_else(|| {
            MaintenanceError::new(ExitCode::SourceUnsafe, "missing vector index catalog entry")
        })?;
        let dim = persisted_vector_index_dim((db_id, index_oid), src.store, src.slab)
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
        let root_db_id = src.catalog_pin.root_of(db_id).unwrap_or(db_id);
        let branch_id = src
            .catalog_pin
            .databases
            .iter()
            .find(|d| d.db_id == db_id)
            .and_then(|d| d.branch_id.as_deref());
        let initial = collect_target_vector_entries(
            &dst_snap,
            src.catalog_pin,
            ix,
            root_db_id,
            branch_id,
            dst.slab,
        )?;
        registry
            .build_index(ix, dim, &initial, None, &dst.store, dst.slab)
            .map_err(|e| {
                MaintenanceError::new(
                    classify_str_error(&e.message),
                    format!("rebuild vector index \"{}\": {}", ix.name, e.message),
                )
            })?;
        rebuilt_vecs = rebuilt_vecs.saturating_add(1);
    }
    Ok((rebuilt_vecs, scratch.peak()))
}

type TargetVectorEntries = Vec<(Vec<u8>, Vec<f32>)>;

fn collect_target_vector_entries(
    dst_snap: &Snapshot,
    catalog_pin: &CatalogPin,
    ix: &IndexMeta,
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
