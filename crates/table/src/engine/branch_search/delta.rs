//! Bounded three-set branch delta collector (`overlay ∪ main drift`), snapshot-keyed cache,
//! and O(k) generation-bounded incremental refresh across snapshot advances.

use super::{BranchSearchBudget, BranchSearchTooLarge};
use crate::{
    engine::{
        codec::{decode_row_from_snapshot, row_is_expired},
        hybrid::{
            cache::resolve_doc_id_from_snap,
            codec::{SparseDocRecord, extract_payload_attrs},
            proj::{ExtractedSparseTerms, extract_sparse_terms},
        },
    },
    keys,
};
use branch::{
    ChangeScanStats, MAX_CHANGE_SCAN_LIMIT, RangeScanner, ScanRange, View, changed_since_counted,
    codec::State,
    keys::{OverlayEntry, branch_hist_key, branch_state_key, decode_overlay_value},
};
use contracts::{
    branch::BranchId,
    slab::SlabPort,
    table::{
        AttributeValue, Item, MultiVectorIndexSpec, PayloadValue, SparseIndexSpec, TableId,
        TableKey, TableSchema, VectorIndexSpec,
    },
};
use model::{ClockCache, Error, Result};
use parking_lot::RwLock;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};
use volume::{Snapshot, Store};

const MAX_CACHED_BRANCH_DELTAS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BranchDeltaCacheKey {
    table_id: TableId,
    chain: Vec<BranchId>,
    overlay_cutoffs: Vec<Option<u64>>,
    as_of_gen: u64,
    scan_start: Vec<u8>,
}

/// Prefix byte bounds (`[start, end)`) for collecting a [`BranchDelta`].
#[derive(Clone, Copy)]
pub(crate) struct DeltaScanPrefix<'a> {
    pub(crate) start: &'a [u8],
    pub(crate) end: Option<&'a [u8]>,
}

/// Parameters for snapshot-consistent [`BranchDeltaCache::get_or_collect`].
#[derive(Clone, Copy)]
pub(crate) struct DeltaCollectReq<'a> {
    pub(crate) snap: &'a Snapshot,
    pub(crate) slab: &'a dyn SlabPort,
    pub(crate) view: &'a View,
    pub(crate) table_id: TableId,
    pub(crate) prefix: DeltaScanPrefix<'a>,
    pub(crate) budget: BranchSearchBudget,
    pub(crate) store: &'a Store,
}

type RowPayloadAttrs = Vec<(String, PayloadValue)>;
type CachedPayloadAttrs = Arc<Vec<RowPayloadAttrs>>;

/// RAII guard marking an in-flight main-trunk COW pre-image commit so incremental drift refresh
/// never advances its safe watermark past a concurrently staging write.
pub(crate) struct BranchPreimageCommitGuard<'a> {
    cache: &'a BranchDeltaCache,
}

impl Drop for BranchPreimageCommitGuard<'_> {
    fn drop(&mut self) {
        self.cache
            .inflight_preimage_commits
            .fetch_sub(1, Ordering::SeqCst);
    }
}

/// Bounded CLOCK cache of snapshot-validated [`BranchDelta`] structures keyed by
/// `(table_id, branch_view_identity, scan_prefix)`.
pub(crate) struct BranchDeltaCache {
    inner: RwLock<ClockCache<BranchDeltaCacheKey, Arc<BranchDelta>>>,
    inflight_preimage_commits: AtomicUsize,
    #[cfg(test)]
    pub(super) after_generation_read: parking_lot::Mutex<Option<Box<GenerationReadHook>>>,
}

#[cfg(test)]
type GenerationReadHook = dyn FnOnce(u64) + Send;

impl BranchDeltaCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: RwLock::new(ClockCache::new(MAX_CACHED_BRANCH_DELTAS)),
            inflight_preimage_commits: AtomicUsize::new(0),
            #[cfg(test)]
            after_generation_read: parking_lot::Mutex::new(None),
        }
    }

    pub(crate) fn purge_table(&self, table_id: TableId) {
        self.inner.write().retain(|k, _| k.table_id != table_id);
    }

    pub(crate) fn begin_preimage_commit(&self) -> BranchPreimageCommitGuard<'_> {
        self.inflight_preimage_commits
            .fetch_add(1, Ordering::SeqCst);
        BranchPreimageCommitGuard { cache: self }
    }

    fn is_incremental_safe(&self, req: DeltaCollectReq<'_>) -> Result<bool> {
        // Read the live generation after checking the guard. A writer could have committed
        // a change tagged at or below the snapshot generation just before dropping its guard.
        Ok(self.inflight_preimage_commits.load(Ordering::SeqCst) == 0
            && self.live_generation(req.store)? == req.snap.generation())
    }

    fn live_generation(&self, store: &Store) -> Result<u64> {
        let generation = store.generation()?;
        #[cfg(test)]
        if let Some(hook) = self.after_generation_read.lock().take() {
            hook(generation);
        }
        Ok(generation)
    }

    pub(crate) fn get_or_collect(&self, req: DeltaCollectReq<'_>) -> Result<Arc<BranchDelta>> {
        let key = BranchDeltaCacheKey {
            table_id: req.table_id,
            chain: req.view.chain.clone(),
            overlay_cutoffs: req.view.overlay_cutoffs.clone(),
            as_of_gen: req.view.as_of_gen,
            scan_start: req.prefix.start.to_vec(),
        };
        let overlay_gens = read_chain_overlay_gens(req.snap, req.view)?;
        let snap_gen = req.snap.generation();
        let cached = self.inner.read().get(&key).cloned();
        if let Some(cached) = cached {
            if cached.snap_gen == snap_gen && cached.overlay_gens == overlay_gens {
                check_budget(cached.exact_rows, req.budget)?;
                return Ok(cached);
            }
            if cached.incremental_safe
                && snap_gen > cached.snap_gen
                && cached.overlay_gens == overlay_gens
            {
                return self.advance_cached(&key, cached, req);
            }
        }
        self.collect_and_insert(&key, req, overlay_gens)
    }

    fn collect_and_insert(
        &self,
        key: &BranchDeltaCacheKey,
        req: DeltaCollectReq<'_>,
        overlay_gens: Vec<u64>,
    ) -> Result<Arc<BranchDelta>> {
        let snap_gen = req.snap.generation();
        let incremental_safe = self.is_incremental_safe(req)?;
        let collected = Arc::new(BranchDelta::collect(req, overlay_gens, incremental_safe)?);
        let mut cache = self.inner.write();
        if let Some(existing) = cache.get(key).cloned()
            && existing.snap_gen == snap_gen
            && existing.overlay_gens == collected.overlay_gens
        {
            check_budget(existing.exact_rows, req.budget)?;
            return Ok(existing);
        }
        if cache.get(key).is_none_or(|existing| {
            existing.snap_gen < snap_gen || existing.overlay_gens != collected.overlay_gens
        }) {
            cache.insert(key.clone(), Arc::clone(&collected));
        }
        Ok(collected)
    }

    fn advance_cached(
        &self,
        cache_key: &BranchDeltaCacheKey,
        existing: Arc<BranchDelta>,
        req: DeltaCollectReq<'_>,
    ) -> Result<Arc<BranchDelta>> {
        check_budget(existing.exact_rows, req.budget)?;
        let base_gen = existing.snap_gen;
        let snap_gen = req.snap.generation();
        let overlay_gens = existing.overlay_gens.clone();

        let (raw_touched, stats) = scan_incremental_drift(req, base_gen, &existing)?;
        let incremental_safe = self.is_incremental_safe(req)?;
        let plan = if raw_touched.is_empty() {
            None
        } else {
            Some(prepare_drift_updates(
                req,
                &existing,
                raw_touched,
                stats,
                incremental_safe,
            )?)
        };
        drop(existing);

        let mut guard = self.inner.write();
        if let Some(current) = guard.get(cache_key).cloned()
            && current.snap_gen == snap_gen
            && current.overlay_gens == overlay_gens
        {
            check_budget(current.exact_rows, req.budget)?;
            return Ok(current);
        }

        let matches_base = guard.get(cache_key).is_some_and(|current| {
            current.snap_gen == base_gen && current.overlay_gens == overlay_gens
        });
        if matches_base && let Some(entry) = guard.remove(cache_key) {
            match (plan, Arc::try_unwrap(entry)) {
                (None, Ok(mut delta)) => {
                    delta.snap_gen = snap_gen;
                    delta.incremental_safe = incremental_safe;
                    delta.drift_scan_stats = stats;
                    delta.drift_preimage_lookups = 0;
                    let updated = Arc::new(delta);
                    guard.insert(cache_key.clone(), Arc::clone(&updated));
                    return Ok(updated);
                }
                (None, Err(shared)) => {
                    let updated =
                        Arc::new(shared.shallow_advance(snap_gen, incremental_safe, stats));
                    guard.insert(cache_key.clone(), Arc::clone(&updated));
                    return Ok(updated);
                }
                (Some(plan), Ok(mut delta))
                    if Arc::strong_count(&delta.shadowed) == 1
                        && Arc::strong_count(&delta.live_rows) == 1 =>
                {
                    apply_prepared_updates(&mut delta, plan);
                    let updated = Arc::new(delta);
                    guard.insert(cache_key.clone(), Arc::clone(&updated));
                    return Ok(updated);
                }
                (Some(_), Ok(delta)) => {
                    guard.insert(cache_key.clone(), Arc::new(delta));
                }
                (Some(_), Err(shared)) => {
                    guard.insert(cache_key.clone(), shared);
                }
            }
        }
        drop(guard);
        self.collect_and_insert(cache_key, req, overlay_gens)
    }
}

/// Live branch row visible in Set 2 (overlay) or Set 3 (as-of-base main drift).
#[derive(Clone)]
pub(crate) struct LiveBranchRow {
    pub(crate) key: TableKey,
    pub(crate) item: Item,
}

/// Contiguous flat `f32` matrix of valid dense vectors across [`BranchDelta::live_rows`].
pub(crate) struct DenseDeltaMatrix {
    vector_attr: String,
    pub(crate) dim: usize,
    pub(crate) live_indices: Vec<usize>,
    pub(crate) vectors: Vec<f32>,
}

impl DenseDeltaMatrix {
    fn index_row(&mut self, idx: usize, item: &Item) {
        if let Some(AttributeValue::V(vec)) = item.get(&self.vector_attr)
            && vec.len() == self.dim
        {
            self.live_indices.push(idx);
            self.vectors.extend_from_slice(vec);
        }
    }
}

/// Pre-computed O(changed rows) sparse corpus delta + mini inverted index over live changed rows.
pub(crate) struct SparseBranchDelta {
    spec: SparseIndexSpec,
    pub(crate) doc_count_delta: i64,
    pub(crate) total_doc_len_delta: i64,
    pub(crate) df_deltas: HashMap<u32, i64>,
    pub(crate) live_doc_lens: Vec<u32>,
    pub(crate) postings: HashMap<u32, Vec<(u32, f32)>>,
}

impl SparseBranchDelta {
    fn add_terms(&mut self, live_idx: Option<usize>, dl: u32, terms: Vec<(u32, f32)>) {
        self.doc_count_delta += 1;
        self.total_doc_len_delta += i64::from(dl);
        if let Some(idx) = live_idx {
            self.live_doc_lens[idx] = dl;
            for (tid, tf) in terms {
                *self.df_deltas.entry(tid).or_insert(0) += 1;
                self.postings.entry(tid).or_default().push((idx as u32, tf));
            }
        } else {
            for (tid, _) in terms {
                *self.df_deltas.entry(tid).or_insert(0) += 1;
            }
        }
    }

    fn subtract_main_doc(&mut self, rec: SparseDocRecord) {
        self.doc_count_delta -= 1;
        self.total_doc_len_delta -= i64::from(rec.doc_len);
        for tid in rec.term_ids {
            *self.df_deltas.entry(tid).or_insert(0) -= 1;
        }
    }
}

/// Indices of rows with token matrices owned by [`BranchDelta::live_rows`].
pub(crate) struct MultiVecDeltaView {
    attribute: String,
    pub(in crate::engine) live_indices: Vec<usize>,
}

impl MultiVecDeltaView {
    pub(in crate::engine) fn tokens<'a>(&self, item: &'a Item) -> Option<&'a [Vec<f32>]> {
        match item.get(&self.attribute) {
            Some(AttributeValue::MultiVector(tokens)) => Some(tokens),
            _ => None,
        }
    }

    fn index_row(&mut self, idx: usize, item: &Item) {
        if self.tokens(item).is_some() {
            self.live_indices.push(idx);
        }
    }
}

/// Absent keys belong to main. A shadowed key either masks main entirely
/// or points directly into the append-only live rows of this snapshot.
pub(super) type ShadowedRows = HashMap<TableKey, Option<usize>>;

/// Record a previously unseen overlay or drift key, including tombstones.
pub(super) fn record_shadowed_row(
    shadowed: &mut ShadowedRows,
    live_rows: &mut Vec<LiveBranchRow>,
    key: TableKey,
    item: Option<Item>,
) -> Option<usize> {
    let ordinal = item.map(|item| {
        let idx = live_rows.len();
        live_rows.push(LiveBranchRow {
            key: key.clone(),
            item,
        });
        idx
    });
    shadowed.insert(key, ordinal);
    ordinal
}

/// Snapshot-consistent Set 2 (overlay) + Set 3 (main drift) materialized within [`BranchSearchBudget`].
pub(crate) struct BranchDelta {
    pub(crate) snap_gen: u64,
    overlay_gens: Vec<u64>,
    incremental_safe: bool,
    pub(crate) exact_rows: usize,
    pub(crate) drift_scan_stats: ChangeScanStats,
    pub(crate) drift_preimage_lookups: u64,
    pub(crate) shadowed: Arc<ShadowedRows>,
    pub(crate) live_rows: Arc<Vec<LiveBranchRow>>,
    dense_matrices: RwLock<HashMap<String, Arc<DenseDeltaMatrix>>>,
    shadowed_doc_ids: RwLock<Option<Arc<HashSet<u32>>>>,
    payload_attrs: RwLock<Option<CachedPayloadAttrs>>,
    sparse_deltas: RwLock<HashMap<String, Arc<SparseBranchDelta>>>,
    multivec_views: RwLock<HashMap<String, Arc<MultiVecDeltaView>>>,
}

impl BranchDelta {
    fn collect(
        req: DeltaCollectReq<'_>,
        overlay_gens: Vec<u64>,
        incremental_safe: bool,
    ) -> Result<Self> {
        let range = ScanRange {
            start_inclusive: req.prefix.start,
            end_exclusive: req.prefix.end,
            after_exclusive: None,
            forward: true,
        };
        let mut shadowed = ShadowedRows::new();
        let mut live_rows: Vec<LiveBranchRow> = Vec::new();

        // Set 2: Overlay rows across the branch ancestor chain (leaf -> oldest ancestor).
        for (branch_id, cutoff) in req.view.chain.iter().zip(req.view.overlay_cutoffs.iter()) {
            let mut scanner = RangeScanner::new_at(req.snap, branch_id, *cutoff, range)?;
            while !scanner.is_exhausted() {
                scanner.ensure_buffered()?;
                let Some((raw_uk, val_opt)) = scanner.head_entry()? else {
                    break;
                };
                let key = keys::decode_row_key(req.table_id, raw_uk)?;
                if !shadowed.contains_key(&key) {
                    check_budget(shadowed.len().saturating_add(1), req.budget)?;
                    let item = val_opt
                        .filter(|raw| !row_is_expired(raw))
                        .map(|raw| decode_row_from_snapshot(req.snap, req.slab, raw))
                        .transpose()?;
                    record_shadowed_row(&mut shadowed, &mut live_rows, key, item);
                }
                scanner.discard_head();
            }
        }

        // Set 3: Main drift since `view.as_of_gen` via generation-ordered `\x82branch_hgen/`.
        let mut drift_preimage_lookups = 0u64;
        let drift_scan_stats =
            scan_drift_since(req, req.view.as_of_gen, |key, raw_key, write_gen| {
                if shadowed.contains_key(&key) {
                    return Ok(());
                }
                check_budget(shadowed.len().saturating_add(1), req.budget)?;
                let preimage =
                    read_hist_preimage(req.snap, req.slab, req.view, &raw_key, write_gen)?;
                drift_preimage_lookups = drift_preimage_lookups.saturating_add(1);
                record_shadowed_row(&mut shadowed, &mut live_rows, key, preimage);
                Ok(())
            })?;

        let exact_rows = shadowed.len();
        Ok(Self {
            snap_gen: req.snap.generation(),
            overlay_gens,
            incremental_safe,
            exact_rows,
            drift_scan_stats,
            drift_preimage_lookups,
            shadowed: Arc::new(shadowed),
            live_rows: Arc::new(live_rows),
            dense_matrices: RwLock::new(HashMap::new()),
            shadowed_doc_ids: RwLock::new(None),
            payload_attrs: RwLock::new(None),
            sparse_deltas: RwLock::new(HashMap::new()),
            multivec_views: RwLock::new(HashMap::new()),
        })
    }

    fn shallow_advance(
        &self,
        snap_gen: u64,
        incremental_safe: bool,
        stats: ChangeScanStats,
    ) -> Self {
        Self {
            snap_gen,
            overlay_gens: self.overlay_gens.clone(),
            incremental_safe,
            exact_rows: self.exact_rows,
            drift_scan_stats: stats,
            drift_preimage_lookups: 0,
            shadowed: Arc::clone(&self.shadowed),
            live_rows: Arc::clone(&self.live_rows),
            dense_matrices: RwLock::new(self.dense_matrices.read().clone()),
            shadowed_doc_ids: RwLock::new(self.shadowed_doc_ids.read().clone()),
            payload_attrs: RwLock::new(self.payload_attrs.read().clone()),
            sparse_deltas: RwLock::new(self.sparse_deltas.read().clone()),
            multivec_views: RwLock::new(self.multivec_views.read().clone()),
        }
    }

    pub(crate) fn dense_matrix(&self, vidx: &VectorIndexSpec) -> Arc<DenseDeltaMatrix> {
        if let Some(existing) = self.dense_matrices.read().get(&vidx.name) {
            return Arc::clone(existing);
        }
        let dim = vidx.dimension as usize;
        let mut matrix = DenseDeltaMatrix {
            vector_attr: vidx.vector_attr.clone(),
            dim,
            live_indices: Vec::with_capacity(self.live_rows.len()),
            vectors: Vec::with_capacity(self.live_rows.len().saturating_mul(dim)),
        };
        for (idx, row) in self.live_rows.iter().enumerate() {
            matrix.index_row(idx, &row.item);
        }
        let built = Arc::new(matrix);
        let mut guard = self.dense_matrices.write();
        Arc::clone(guard.entry(vidx.name.clone()).or_insert(built))
    }

    pub(crate) fn shadowed_doc_ids(
        &self,
        snap: &Snapshot,
        table_id: TableId,
    ) -> Result<Arc<HashSet<u32>>> {
        if let Some(existing) = self.shadowed_doc_ids.read().as_ref() {
            return Ok(Arc::clone(existing));
        }
        let mut ids = HashSet::with_capacity(self.shadowed.len());
        for key in self.shadowed.keys() {
            if let Some(doc_id) = resolve_doc_id_from_snap(snap, table_id, key)? {
                ids.insert(doc_id);
            }
        }
        let built = Arc::new(ids);
        let mut guard = self.shadowed_doc_ids.write();
        Ok(Arc::clone(guard.get_or_insert(built)))
    }

    pub(crate) fn payload_attrs(&self, schema: &TableSchema) -> Result<CachedPayloadAttrs> {
        if let Some(existing) = self.payload_attrs.read().as_ref() {
            return Ok(Arc::clone(existing));
        }
        let mut out = Vec::with_capacity(self.live_rows.len());
        for row in self.live_rows.iter() {
            out.push(extract_payload_attrs(&row.item, schema)?);
        }
        let built = Arc::new(out);
        let mut guard = self.payload_attrs.write();
        Ok(Arc::clone(guard.get_or_insert(built)))
    }

    pub(crate) fn sparse_delta(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &SparseIndexSpec,
        shadowed_doc_ids: &HashSet<u32>,
    ) -> Result<Arc<SparseBranchDelta>> {
        if let Some(existing) = self.sparse_deltas.read().get(&spec.name) {
            return Ok(Arc::clone(existing));
        }
        let sidx_id = keys::deterministic_index_id(&spec.name);
        let mut sd = SparseBranchDelta {
            spec: spec.clone(),
            doc_count_delta: 0,
            total_doc_len_delta: 0,
            df_deltas: HashMap::new(),
            live_doc_lens: vec![0u32; self.live_rows.len()],
            postings: HashMap::new(),
        };

        // Subtract main's current sparse state M(K) for every shadowed key present in main.
        for &doc_id in shadowed_doc_ids {
            let key = keys::sparse_doc_key(table_id, sidx_id, doc_id)?;
            if let Some(rec) = snap.get_with(&key, SparseDocRecord::decode)? {
                sd.subtract_main_doc(rec);
            }
        }

        // Add branch's effective live state V(K) across Set 2 (overlay) + Set 3 (as-of-base drift).
        for (idx, row) in self.live_rows.iter().enumerate() {
            if let Some((dl, terms)) = extract_sparse_terms(spec, Some(&row.item))? {
                sd.add_terms(Some(idx), dl, terms);
            }
        }

        let built = Arc::new(sd);
        let mut guard = self.sparse_deltas.write();
        Ok(Arc::clone(guard.entry(spec.name.clone()).or_insert(built)))
    }

    pub(crate) fn multivec_view(&self, spec: &MultiVectorIndexSpec) -> Arc<MultiVecDeltaView> {
        if let Some(existing) = self.multivec_views.read().get(&spec.name) {
            return Arc::clone(existing);
        }
        let mut view = MultiVecDeltaView {
            attribute: spec.attribute.clone(),
            live_indices: Vec::with_capacity(self.live_rows.len()),
        };
        for (idx, row) in self.live_rows.iter().enumerate() {
            view.index_row(idx, &row.item);
        }
        let built = Arc::new(view);
        let mut guard = self.multivec_views.write();
        Arc::clone(guard.entry(spec.name.clone()).or_insert(built))
    }
}

struct RawTouchedKey {
    key: TableKey,
    raw_key: Vec<u8>,
    first_gen: u64,
    was_shadowed: bool,
}

struct PreparedSparseUpdate {
    index_name: String,
    pre_sparse: Option<ExtractedSparseTerms>,
    cur_sparse: Option<SparseDocRecord>,
}

struct PreparedDriftUpdate {
    key: TableKey,
    was_shadowed: bool,
    preimage: Option<Item>,
    current_doc_id: Option<u32>,
    sparse_updates: Vec<PreparedSparseUpdate>,
}

struct IncrementalRefreshPlan {
    snap_gen: u64,
    incremental_safe: bool,
    stats: ChangeScanStats,
    preimage_lookups: u64,
    need_doc_ids: bool,
    prepared_sparse_names: HashSet<String>,
    updates: Vec<PreparedDriftUpdate>,
}

fn scan_drift_since(
    req: DeltaCollectReq<'_>,
    since_gen: u64,
    mut on_entry: impl FnMut(TableKey, Vec<u8>, u64) -> Result<()>,
) -> Result<ChangeScanStats> {
    let mut stats = ChangeScanStats::default();
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let (page, page_stats) = changed_since_counted(
            req.snap,
            Some(req.prefix.start),
            since_gen,
            cursor.as_deref(),
            MAX_CHANGE_SCAN_LIMIT,
        )?;
        stats.seeks = stats.seeks.saturating_add(page_stats.seeks);
        stats.index_keys_read = stats
            .index_keys_read
            .saturating_add(page_stats.index_keys_read);

        for entry in page.keys {
            if req
                .prefix
                .end
                .is_some_and(|end| entry.key.as_slice() >= end)
            {
                continue;
            }
            let key = keys::decode_row_key(req.table_id, &entry.key)?;
            on_entry(key, entry.key, entry.generation)?;
        }

        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    Ok(stats)
}

fn scan_incremental_drift(
    req: DeltaCollectReq<'_>,
    base_gen: u64,
    existing: &BranchDelta,
) -> Result<(Vec<RawTouchedKey>, ChangeScanStats)> {
    let mut seen: HashSet<TableKey> = HashSet::new();
    let mut touched: Vec<RawTouchedKey> = Vec::new();
    let mut new_shadowed = 0usize;
    let stats = scan_drift_since(req, base_gen, |key, raw_key, first_gen| {
        if !seen.insert(key.clone()) {
            return Ok(());
        }
        let was_shadowed = existing.shadowed.contains_key(&key);
        if !was_shadowed {
            new_shadowed = new_shadowed.saturating_add(1);
            check_budget(existing.exact_rows.saturating_add(new_shadowed), req.budget)?;
        }
        touched.push(RawTouchedKey {
            key,
            raw_key,
            first_gen,
            was_shadowed,
        });
        Ok(())
    })?;
    Ok((touched, stats))
}

fn prepare_drift_updates(
    req: DeltaCollectReq<'_>,
    existing: &BranchDelta,
    raw_touched: Vec<RawTouchedKey>,
    stats: ChangeScanStats,
    incremental_safe: bool,
) -> Result<IncrementalRefreshPlan> {
    let need_doc_ids = existing.shadowed_doc_ids.read().is_some();
    let sparse_specs: Vec<SparseIndexSpec> = existing
        .sparse_deltas
        .read()
        .values()
        .map(|s| s.spec.clone())
        .collect();
    let prepared_sparse_names: HashSet<String> =
        sparse_specs.iter().map(|s| s.name.clone()).collect();
    let resolve_doc = need_doc_ids || !sparse_specs.is_empty();

    let mut preimage_lookups = 0u64;
    let mut updates = Vec::with_capacity(raw_touched.len());
    for item in raw_touched {
        let preimage =
            read_hist_preimage(req.snap, req.slab, req.view, &item.raw_key, item.first_gen)?;
        preimage_lookups = preimage_lookups.saturating_add(1);

        let current_doc_id = if resolve_doc {
            resolve_doc_id_from_snap(req.snap, req.table_id, &item.key)?
        } else {
            None
        };

        let mut sparse_updates = Vec::with_capacity(sparse_specs.len());
        for spec in &sparse_specs {
            let pre_sparse = extract_sparse_terms(spec, preimage.as_ref())?;
            let cur_sparse = match current_doc_id {
                Some(doc_id) => {
                    let sidx_id = keys::deterministic_index_id(&spec.name);
                    let skey = keys::sparse_doc_key(req.table_id, sidx_id, doc_id)?;
                    req.snap.get_with(&skey, SparseDocRecord::decode)?
                }
                None => None,
            };
            sparse_updates.push(PreparedSparseUpdate {
                index_name: spec.name.clone(),
                pre_sparse,
                cur_sparse,
            });
        }

        updates.push(PreparedDriftUpdate {
            key: item.key,
            was_shadowed: item.was_shadowed,
            preimage,
            current_doc_id,
            sparse_updates,
        });
    }

    Ok(IncrementalRefreshPlan {
        snap_gen: req.snap.generation(),
        incremental_safe,
        stats,
        preimage_lookups,
        need_doc_ids,
        prepared_sparse_names,
        updates,
    })
}

fn apply_prepared_updates(delta: &mut BranchDelta, plan: IncrementalRefreshPlan) {
    let shadowed = Arc::make_mut(&mut delta.shadowed);
    let live_rows = Arc::make_mut(&mut delta.live_rows);
    let dense_matrices = delta.dense_matrices.get_mut();
    let shadowed_doc_ids = delta.shadowed_doc_ids.get_mut();
    let payload_attrs = delta.payload_attrs.get_mut();
    let sparse_deltas = delta.sparse_deltas.get_mut();
    let multivec_views = delta.multivec_views.get_mut();

    if !plan.need_doc_ids
        || shadowed_doc_ids
            .as_mut()
            .is_some_and(|arc| Arc::get_mut(arc).is_none())
    {
        *shadowed_doc_ids = None;
    }
    sparse_deltas.retain(|name, arc| {
        plan.prepared_sparse_names.contains(name) && Arc::get_mut(arc).is_some()
    });
    dense_matrices.retain(|_, arc| Arc::get_mut(arc).is_some());
    multivec_views.retain(|_, arc| Arc::get_mut(arc).is_some());

    let mut added_live_row = false;
    for upd in plan.updates {
        if let Some(doc_id) = upd.current_doc_id
            && let Some(ids_arc) = shadowed_doc_ids.as_mut()
            && let Some(ids) = Arc::get_mut(ids_arc)
        {
            ids.insert(doc_id);
        }

        let new_live_idx = if upd.was_shadowed {
            None
        } else {
            if let Some(item) = &upd.preimage {
                let idx = live_rows.len();
                for mat_arc in dense_matrices.values_mut() {
                    if let Some(mat) = Arc::get_mut(mat_arc) {
                        mat.index_row(idx, item);
                    }
                }
                for mv_arc in multivec_views.values_mut() {
                    if let Some(mv) = Arc::get_mut(mv_arc) {
                        mv.index_row(idx, item);
                    }
                }
                added_live_row = true;
            }
            record_shadowed_row(shadowed, live_rows, upd.key, upd.preimage)
        };

        for sp in upd.sparse_updates {
            let Some(sd) = sparse_deltas.get_mut(&sp.index_name).and_then(Arc::get_mut) else {
                continue;
            };
            if let Some(idx) = new_live_idx {
                sd.live_doc_lens.push(0);
                if let Some((dl, terms)) = sp.pre_sparse {
                    sd.add_terms(Some(idx), dl, terms);
                }
            } else if upd.was_shadowed
                && let Some((dl, terms)) = sp.pre_sparse
            {
                // Undo the previous `-M_{G1}(K)` subtraction before subtracting `-M_{G2}(K)`.
                sd.add_terms(None, dl, terms);
            }
            if let Some(rec) = sp.cur_sparse {
                sd.subtract_main_doc(rec);
            }
        }
    }

    if added_live_row {
        *payload_attrs = None;
    }
    delta.snap_gen = plan.snap_gen;
    delta.incremental_safe = plan.incremental_safe;
    delta.exact_rows = shadowed.len();
    delta.drift_scan_stats = plan.stats;
    delta.drift_preimage_lookups = plan.preimage_lookups;
}

fn check_budget(exact_rows: usize, budget: BranchSearchBudget) -> Result<()> {
    if exact_rows > budget.max_exact_rows {
        return Err(BranchSearchTooLarge {
            exact_rows,
            max_exact_rows: budget.max_exact_rows,
        }
        .into());
    }
    Ok(())
}

fn read_hist_preimage(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    _view: &View,
    raw_user_key: &[u8],
    write_gen: u64,
) -> Result<Option<Item>> {
    let hist_key = branch_hist_key(raw_user_key, write_gen)?;
    snap.get_with(&hist_key, |raw| match decode_overlay_value(raw)? {
        OverlayEntry::Live(raw_val) if !row_is_expired(raw_val) => {
            Ok(Some(decode_row_from_snapshot(snap, slab, raw_val)?))
        }
        _ => Ok(None),
    })?
    .ok_or_else(|| {
        Error::Corruption("missing branch history pre-image for change-index entry".into())
    })
}

fn read_chain_overlay_gens(snap: &Snapshot, view: &View) -> Result<Vec<u64>> {
    let mut gens = Vec::with_capacity(view.chain.len());
    for (branch_id, cutoff) in view.chain.iter().zip(view.overlay_cutoffs.iter()) {
        if cutoff.is_some() {
            gens.push(0);
        } else {
            let state_key = branch_state_key(branch_id);
            let last = snap
                .get_with(&state_key, State::decode)?
                .map_or(0, |s| s.last_overlay_gen);
            gens.push(last);
        }
    }
    Ok(gens)
}
