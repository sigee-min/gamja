//! Hybrid filtered vector search across hot `vec_delta` B+Tree entries and SPFresh posting lists.

mod cache;
mod delta;
mod hybrid;
mod list_cache;
mod query;
mod record_maps;
mod rerank;

pub(crate) use cache::{CachedSpfreshIndex, LoadedSearchList, SpfreshIndexGeneration};
pub(crate) use delta::VecDeltaTracker;
pub(crate) use hybrid::DenseHybridQuery;
pub(crate) use query::MainDenseCandidates;

use self::rerank::{AllowIdFn, build_allow_id, resolve_shadowed_ids, resolve_spfresh_key};
use crate::{
    engine::{TableEngine, codec::snapshot_row_is_visible},
    keys,
};
use contracts::table::{KeyScalar, TableId, TableKey};
use model::Result;
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::Ordering as AtomicOrdering},
};
use vector::{
    DocBitset, QuantizerKind, SearchHit, SearchParams, SearchScratch, SpfreshSearchCtx,
    spfresh::{PostingListId, search::search_planned},
};
use volume::Snapshot;

pub(super) struct SpfreshScanSpec<'a> {
    pub(super) table_id: TableId,
    pub(super) vidx_id: u32,
    pub(super) query: &'a [f32],
    pub(super) top_k: usize,
    pub(super) req_nprobe: Option<usize>,
    pub(super) oversample: usize,
    pub(super) filter_multiplier: usize,
    pub(super) target_pk: Option<&'a KeyScalar>,
    pub(super) bitset: Option<Arc<DocBitset>>,
    pub(super) check_visibility: bool,
}

pub(super) struct SpfreshScanResult {
    pub(super) cached: Arc<CachedSpfreshIndex>,
    pub(super) hits: Vec<SearchHit>,
    pub(super) probed: usize,
}

struct SpfreshRunSpec<'a> {
    table_id: TableId,
    vidx_id: u32,
    query: &'a [f32],
    params: SearchParams,
    candidate_lists: Option<&'a [PostingListId]>,
    allow_id: Option<AllowIdFn>,
    check_visibility: bool,
}

impl TableEngine {
    pub(crate) fn get_or_open_spfresh_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        vidx_id: u32,
    ) -> Result<Option<Arc<CachedSpfreshIndex>>> {
        let snap_gen = snap.generation();
        if let Some(cached) = self
            .vector_registry
            .spfresh_indexes()
            .load()
            .get(&(table_id, vidx_id))
            && cached.is_valid_for(
                snap_gen,
                &cache::PostingRoots::read(snap, table_id, vidx_id)?,
            )
        {
            return Ok(Some(Arc::clone(cached)));
        }

        let gen_state = self.spfresh_gen_state(table_id, vidx_id);
        let gen_before = gen_state.epoch.load(AtomicOrdering::Acquire);
        let Some(opened) = CachedSpfreshIndex::open(
            snap,
            self.slab_port().as_ref(),
            table_id,
            vidx_id,
            Arc::clone(&gen_state),
            (gen_before, snap_gen),
            Arc::clone(self.cold_runtime.perf()),
        )?
        else {
            return Ok(None);
        };
        let opened = Arc::new(opened);
        if snap_gen >= gen_state.min_store_gen.load(AtomicOrdering::Acquire)
            && gen_state.epoch.load(AtomicOrdering::Acquire) == gen_before
        {
            let chosen = self.vector_registry.spfresh_indexes().insert_unless(
                (table_id, vidx_id),
                Arc::clone(&opened),
                |existing| existing.is_valid_for(snap_gen, &opened.roots),
            );
            return Ok(Some(chosen));
        }
        Ok(Some(opened))
    }

    pub(super) fn scan_spfresh_index(
        &self,
        snap: &Snapshot,
        spec: SpfreshScanSpec<'_>,
        shadowed: &HashSet<TableKey>,
    ) -> Result<Option<SpfreshScanResult>> {
        let Some(cached) = self.get_or_open_spfresh_index(snap, spec.table_id, spec.vidx_id)?
        else {
            return Ok(None);
        };
        let total_vecs: usize = cached
            .directory
            .entries
            .iter()
            .map(|e| e.count as usize)
            .sum();
        let nlist = cached.directory.entries.len();
        if total_vecs == 0 || nlist == 0 {
            return Ok(None);
        }

        let default_nprobe = nlist.clamp(1, 8);
        let nprobe = spec.req_nprobe.unwrap_or(default_nprobe).min(nlist).max(1);
        let Some(plan) = plan_spfresh_scan(snap, &cached, &spec, shadowed, total_vecs)? else {
            return Ok(None);
        };
        let (hits, probed) = self.run_spfresh_search(
            snap,
            &cached,
            SpfreshRunSpec {
                table_id: spec.table_id,
                vidx_id: spec.vidx_id,
                query: spec.query,
                params: SearchParams {
                    k: plan.search_k,
                    nprobe,
                    oversample: spec.oversample,
                },
                candidate_lists: plan.candidate_lists.as_deref(),
                allow_id: plan.allow_id,
                check_visibility: spec.check_visibility,
            },
        )?;
        Ok(Some(SpfreshScanResult {
            cached,
            hits,
            probed,
        }))
    }

    fn run_spfresh_search(
        &self,
        snap: &Snapshot,
        cached: &CachedSpfreshIndex,
        spec: SpfreshRunSpec<'_>,
    ) -> Result<(Vec<SearchHit>, usize)> {
        let SpfreshRunSpec {
            table_id,
            vidx_id,
            query,
            params,
            candidate_lists,
            allow_id,
            check_visibility,
        } = spec;
        let plan = SpfreshSearchCtx {
            dir: &cached.directory,
            query,
            params,
            candidate_lists,
        }
        .plan()?;
        let slab = self.slab_port().as_ref();
        cached.prefetch_hot_entries(snap, slab, table_id, vidx_id, plan.list_ids())?;

        let loaded_meta: RefCell<HashMap<PostingListId, LoadedSearchList>> =
            RefCell::new(HashMap::with_capacity(plan.list_ids().len()));

        let load_list = |list_id| {
            self.load_search_list_meta(
                snap,
                cached,
                table_id,
                vidx_id,
                list_id,
                &mut loaded_meta.borrow_mut(),
            )
        };
        let rerank_fetch = |targets: &[(PostingListId, usize, u64)], out_f32: &mut [f32]| {
            self.fetch_raw_rerank_vectors(
                (snap, table_id, vidx_id),
                cached,
                &mut loaded_meta.borrow_mut(),
                targets,
                out_f32,
            )
        };
        let (hits, probed, cascade_stats) = if check_visibility {
            // The predicate reads this query's borrowed snapshot while selecting candidates.
            with_fallible_candidate_filter(
                |id| {
                    if allow_id.as_ref().is_some_and(|allow| !allow(id)) {
                        return Ok(false);
                    }
                    let key = resolve_spfresh_key(snap, cached, table_id, vidx_id, id)?;
                    snapshot_row_is_visible(snap, &keys::row_key(table_id, &key)?)
                },
                |visible| {
                    search_planned(
                        plan,
                        visible,
                        load_list,
                        rerank_fetch,
                        &mut SearchScratch::new(),
                    )
                },
            )?
        } else {
            cached
                .microbatch
                .search_planned(plan, allow_id, load_list, rerank_fetch)?
        };

        let perf = self.cold_runtime.perf();
        perf.record_cascade(&cascade_stats);
        if cached.directory.config.quantizer_kind == QuantizerKind::RaBitQ4 && probed > 0 {
            perf.rabitq4_fastscan_queries_total.inc();
        }
        Ok((hits, probed))
    }
}

struct SpfreshScanPlan {
    search_k: usize,
    candidate_lists: Option<Vec<PostingListId>>,
    allow_id: Option<AllowIdFn>,
}

fn plan_spfresh_scan(
    snap: &Snapshot,
    cached: &Arc<CachedSpfreshIndex>,
    spec: &SpfreshScanSpec<'_>,
    shadowed: &HashSet<TableKey>,
    total_vecs: usize,
) -> Result<Option<SpfreshScanPlan>> {
    let bitset = spec.bitset.clone();
    if let Some(pk) = spec.target_pk {
        let pk_ord = pk.encode_order_key()?;
        let Some(pk_entry) = cached.pk_index.get(&pk_ord) else {
            return Ok(None);
        };
        if shadowed.is_empty() {
            let search_k = spec
                .top_k
                .saturating_mul(spec.filter_multiplier)
                .min(pk_entry.vec_ids.len())
                .max(1);
            return Ok(Some(SpfreshScanPlan {
                search_k,
                candidate_lists: Some(pk_entry.lists.clone()),
                allow_id: build_allow_id(cached, Some(pk_ord), None, bitset),
            }));
        }
        let shadowed_ids = resolve_shadowed_ids(snap, spec.table_id, spec.vidx_id, shadowed)?;
        let mut active_count = 0usize;
        let mut active_lists = Vec::with_capacity(pk_entry.lists.len());
        for (&vid, &lid) in pk_entry.vec_ids.iter().zip(&pk_entry.vec_lists) {
            if !shadowed_ids.contains(&vid) {
                active_count += 1;
                active_lists.push(lid);
            }
        }
        if active_count == 0 {
            return Ok(None);
        }
        active_lists.sort_unstable();
        active_lists.dedup();
        let search_k = spec
            .top_k
            .saturating_mul(spec.filter_multiplier)
            .min(active_count)
            .max(1);
        return Ok(Some(SpfreshScanPlan {
            search_k,
            candidate_lists: Some(active_lists),
            allow_id: build_allow_id(cached, Some(pk_ord), Some(shadowed_ids), bitset),
        }));
    }

    if !shadowed.is_empty() && shadowed.len() <= 1024 {
        let shadowed_ids = resolve_shadowed_ids(snap, spec.table_id, spec.vidx_id, shadowed)?;
        let remaining = total_vecs.saturating_sub(shadowed_ids.len());
        if remaining == 0 {
            return Ok(None);
        }
        let search_k = spec
            .top_k
            .saturating_mul(spec.filter_multiplier)
            .min(remaining)
            .max(1);
        return Ok(Some(SpfreshScanPlan {
            search_k,
            candidate_lists: None,
            allow_id: build_allow_id(cached, None, Some(shadowed_ids), bitset),
        }));
    }

    let search_k = spec
        .top_k
        .saturating_mul(spec.filter_multiplier)
        .saturating_add(shadowed.len())
        .min(total_vecs)
        .max(spec.top_k.min(total_vecs));
    Ok(Some(SpfreshScanPlan {
        search_k,
        candidate_lists: None,
        allow_id: build_allow_id(cached, None, None, bitset),
    }))
}

/// Carries snapshot read failures through ranking APIs that take a boolean filter.
pub(crate) fn with_fallible_candidate_filter<T>(
    mut check: impl FnMut(u64) -> Result<bool>,
    search: impl FnOnce(&mut dyn FnMut(u64) -> bool) -> Result<T>,
) -> Result<T> {
    let mut read_error = None;
    let ranked = search(&mut |id| {
        if read_error.is_some() {
            return false;
        }
        match check(id) {
            Ok(visible) => visible,
            Err(error) => {
                read_error = Some(error);
                false
            }
        }
    });
    match read_error {
        Some(error) => Err(error),
        None => ranked,
    }
}
