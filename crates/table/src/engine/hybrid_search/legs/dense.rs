use crate::{
    engine::{
        TableEngine,
        branch_search::{
            TopKEntry, delta::BranchDelta, dense::run_bounded_dense_expansion, push_top_k,
        },
        codec::{SpfreshMapEntry, decode_vec_delta_into, snapshot_row_is_visible},
        hybrid::cache::{CachedPayloadIndex, resolve_doc_key_from_snap},
        hybrid_search::fusion::{DenseLegHits, FilterConstraint, FilterStage, resolve_key},
        vector_search::{CachedSpfreshIndex, DenseCandidateQuery, LoadedSearchList, cmp_table_key},
    },
    keys,
};
use contracts::table::{HybridQueryReq, TableId, TableKey, VectorIndexSpec};
use model::{Error, Result};
use std::{
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
};
use vector::{
    DistanceMetric, DistanceMetricExt,
    spfresh::{PostingListId, VectorRecordId},
};
use volume::Snapshot;

#[allow(clippy::too_many_arguments)]
pub(in crate::engine::hybrid_search) fn run_dense_leg(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    spec: &VectorIndexSpec,
    query: &[f32],
    leg_k: usize,
    nprobe: Option<usize>,
    oversample: usize,
    needs_doc_ids: bool,
    filter: &FilterStage,
    vec_buf: &mut Vec<f32>,
) -> Result<DenseLegHits> {
    let make_req = |bitset| DenseCandidateQuery {
        table_id,
        vidx: spec,
        query,
        top_k: leg_k,
        nprobe,
        oversample,
        filter_multiplier: 1,
        target_pk: None,
        bitset,
    };
    match filter {
        FilterStage::Filtered(state) => match &state.constraint {
            FilterConstraint::ExactIds(matched_ids) => {
                Ok(DenseLegHits::Mapped(score_dense_prefilter_exact(
                    engine,
                    snap,
                    table_id,
                    spec,
                    query,
                    matched_ids,
                    &state.cache,
                    leg_k,
                    vec_buf,
                )?))
            }
            FilterConstraint::Bitmap(bitset) => Ok(DenseLegHits::Mapped(
                engine.search_dense_doc_ids_for_hybrid(
                    snap,
                    make_req(Some(Arc::clone(bitset))),
                    Some(&state.cache),
                )?,
            )),
        },
        FilterStage::Unfiltered if needs_doc_ids => Ok(DenseLegHits::Mapped(
            engine.search_dense_doc_ids_for_hybrid(snap, make_req(None), None)?,
        )),
        FilterStage::Unfiltered => {
            let mut res = engine.collect_dense_candidates(snap, make_req(None))?;
            res.candidates.truncate(leg_k);
            Ok(DenseLegHits::Unmapped(res.candidates))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::engine::hybrid_search) fn run_branch_dense_leg(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &HybridQueryReq,
    spec: &VectorIndexSpec,
    query: &[f32],
    leg_k: usize,
    oversample: usize,
    filter: &FilterStage,
    delta: &BranchDelta,
    delta_mask: Option<&[bool]>,
    shadowed_doc_ids: Option<&HashSet<u32>>,
    vec_buf: &mut Vec<f32>,
) -> Result<Vec<(TableKey, f32)>> {
    let mut combined: Vec<(TableKey, f32)> = Vec::with_capacity(leg_k);

    // Set 1: Main dense candidates.
    if !filter.is_empty_exact() {
        match filter {
            FilterStage::Filtered(state)
                if let FilterConstraint::ExactIds(matched_ids) = &state.constraint =>
            {
                let filtered_ids: Vec<u32> = matched_ids
                    .iter()
                    .copied()
                    .filter(|id| shadowed_doc_ids.is_none_or(|set| !set.contains(id)))
                    .collect();
                if !filtered_ids.is_empty() {
                    for (doc_id, dist) in score_dense_prefilter_exact(
                        engine,
                        snap,
                        req.table_id,
                        spec,
                        query,
                        &filtered_ids,
                        &state.cache,
                        leg_k,
                        vec_buf,
                    )? {
                        if let Some(key) =
                            resolve_key(snap, req.table_id, doc_id as u32, Some(&state.cache))?
                            && !delta.shadowed.contains_key(&key)
                        {
                            combined.push((key, dist));
                        }
                    }
                }
            }
            other => {
                let bitset = other.bitmap();
                let (main_cands, _) =
                    run_bounded_dense_expansion(leg_k, &delta.shadowed, |request_k| {
                        engine.collect_dense_candidates(
                            snap,
                            DenseCandidateQuery {
                                table_id: req.table_id,
                                vidx: spec,
                                query,
                                top_k: request_k,
                                nprobe: req.nprobe,
                                oversample,
                                filter_multiplier: 1,
                                target_pk: None,
                                bitset: bitset.map(Arc::clone),
                            },
                        )
                    })?;
                combined.extend(main_cands.into_iter().map(|(dist, key)| (key, dist)));
            }
        }
    }

    // Set 2 + Set 3: Exact SIMD scoring of changed rows passing payload filter.
    if !delta.live_rows.is_empty() && leg_k > 0 {
        let matrix = delta.dense_matrix(spec);
        let metric = spec.metric;
        let mut heap: BinaryHeap<TopKEntry<false, ()>> = BinaryHeap::with_capacity(leg_k.min(1024));
        for (key, dist) in combined.drain(..) {
            push_top_k(&mut heap, leg_k, dist, || key, || ());
        }
        for (&live_idx, vec_slice) in matrix
            .live_indices
            .iter()
            .zip(matrix.vectors.chunks_exact(matrix.dim))
        {
            if delta_mask.is_some_and(|m| !m[live_idx]) {
                continue;
            }
            let dist = metric.distance(query, vec_slice);
            push_top_k(
                &mut heap,
                leg_k,
                dist,
                || delta.live_rows[live_idx].key.clone(),
                || (),
            );
        }
        return Ok(heap
            .into_sorted_vec()
            .into_iter()
            .map(|e| (e.key, e.score))
            .collect());
    }

    combined.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| cmp_table_key(&a.0, &b.0)));
    combined.truncate(leg_k);
    Ok(combined)
}

/// Scores pre-filtered `matched_ids` directly from `vec_delta` and SPFresh raw extents.
#[allow(clippy::too_many_arguments)]
fn score_dense_prefilter_exact(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    vidx: &VectorIndexSpec,
    query: &[f32],
    matched_ids: &[u32],
    p_cache: &CachedPayloadIndex,
    cap: usize,
    vec_buf: &mut Vec<f32>,
) -> Result<Vec<(u64, f32)>> {
    let vidx_id = keys::deterministic_index_id(&vidx.name);
    let dim = vidx.dimension as usize;
    let metric = vidx.metric;
    let spfresh_opt = engine.get_or_open_spfresh_index(snap, table_id, vidx_id)?;
    let check_visibility = engine
        .get_table_schema_from_snap(snap, table_id)?
        .ttl
        .is_some();
    let check_vec_delta = !engine
        .vec_delta_tracker(table_id, vidx_id)
        .is_clean_empty_at(snap.generation());
    let batch_size = exact_batch_size(dim)?;
    let mut scored = BestDistances::new(cap.min(matched_ids.len()));
    let mut spfresh_pending = Vec::new();
    for batch in matched_ids.chunks(batch_size) {
        spfresh_pending.clear();
        let cached_keys: Vec<Option<TableKey>> = {
            let p_guard = p_cache.state.read();
            batch
                .iter()
                .map(|doc_id| p_guard.doc_to_key.get(doc_id).cloned())
                .collect()
        };
        for (&doc_id, cached_key) in batch.iter().zip(cached_keys) {
            let key = match cached_key {
                Some(k) => k,
                None => match resolve_doc_key_from_snap(snap, table_id, doc_id)? {
                    Some(k) => k,
                    None => continue,
                },
            };
            if check_visibility && !snapshot_row_is_visible(snap, &keys::row_key(table_id, &key)?)?
            {
                continue;
            }
            if check_vec_delta {
                let vd_key = keys::vec_delta_key(table_id, vidx_id, &key)?;
                if let Some(present) = snap.get_with(&vd_key, |raw_vd| {
                    decode_vec_delta_into(raw_vd, dim, vec_buf)
                })? {
                    if present {
                        scored.offer(doc_id.into(), metric.distance(query, vec_buf));
                    }
                    continue;
                }
            }
            if spfresh_opt.is_some() {
                let comp_key = key.encode_composite_key()?;
                let map_key = keys::spfresh_map_key(table_id, vidx_id, &comp_key)?;
                if let Some(entry) = snap.get_with(&map_key, SpfreshMapEntry::decode)? {
                    spfresh_pending.push((u64::from(doc_id), entry.list_id, entry.record_id));
                }
            }
        }

        if !spfresh_pending.is_empty()
            && let Some(cached) = spfresh_opt.as_ref()
        {
            score_spfresh_pending(
                engine,
                snap,
                table_id,
                cached,
                (vidx_id, dim, metric, query),
                &mut spfresh_pending,
                &mut scored,
            )?;
        }
    }
    Ok(scored
        .heap
        .into_sorted_vec()
        .into_iter()
        .map(|hit| (hit.doc, hit.distance))
        .collect())
}

// Bound key clones and pinned lists even for very short vectors.
const MAX_BATCH_IDS: usize = 256;
const RAW_BATCH_BYTES: usize = 1024 * 1024;

fn exact_batch_size(dim: usize) -> Result<usize> {
    (RAW_BATCH_BYTES / size_of::<f32>())
        .checked_div(dim)
        .filter(|&count| count > 0)
        .map(|count| count.min(MAX_BATCH_IDS))
        .ok_or_else(|| Error::InvalidArgument("invalid dense prefilter dimension".into()))
}

struct DenseHit {
    doc: u64,
    distance: f32,
}

impl Ord for DenseHit {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.distance
            .total_cmp(&other.distance)
            .then_with(|| self.doc.cmp(&other.doc))
    }
}
impl PartialOrd for DenseHit {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for DenseHit {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}
impl Eq for DenseHit {}

struct BestDistances {
    heap: BinaryHeap<DenseHit>,
    cap: usize,
}

impl BestDistances {
    fn new(cap: usize) -> Self {
        Self {
            heap: BinaryHeap::new(),
            cap,
        }
    }

    fn offer(&mut self, doc: u64, distance: f32) {
        let hit = DenseHit { doc, distance };
        if self.heap.len() < self.cap {
            self.heap.push(hit);
        } else if let Some(mut worst) = self.heap.peek_mut()
            && hit < *worst
        {
            *worst = hit;
        }
    }
}

fn score_spfresh_pending(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    cached: &CachedSpfreshIndex,
    (vidx_id, dim, metric, query): (u32, usize, DistanceMetric, &[f32]),
    spfresh_pending: &mut [(u64, PostingListId, VectorRecordId)],
    scored: &mut BestDistances,
) -> Result<()> {
    spfresh_pending.sort_unstable_by_key(|&(_, list_id, _)| list_id);
    let mut unique_lists: Vec<PostingListId> =
        Vec::with_capacity(spfresh_pending.len().min(cached.directory.entries.len()));
    for &(_, list_id, _) in spfresh_pending.iter() {
        if unique_lists.last().copied() != Some(list_id) {
            unique_lists.push(list_id);
        }
    }
    cached.prefetch_hot_entries(
        snap,
        engine.slab_port().as_ref(),
        table_id,
        vidx_id,
        &unique_lists,
    )?;

    let mut loaded_meta: HashMap<PostingListId, LoadedSearchList> =
        HashMap::with_capacity(unique_lists.len());
    let mut targets: Vec<(PostingListId, usize, VectorRecordId)> =
        Vec::with_capacity(spfresh_pending.len());
    let mut target_doc_ids: Vec<u64> = Vec::with_capacity(spfresh_pending.len());
    let mut match_scratch = GroupMatchScratch::default();

    let mut group_start = 0;
    while group_start < spfresh_pending.len() {
        let list_id = spfresh_pending[group_start].1;
        let mut group_end = group_start + 1;
        while group_end < spfresh_pending.len() && spfresh_pending[group_end].1 == list_id {
            group_end += 1;
        }
        let group = &spfresh_pending[group_start..group_end];
        let list = engine.load_search_list_meta(
            snap,
            cached,
            table_id,
            vidx_id,
            list_id,
            &mut loaded_meta,
        )?;
        match_list_group_candidates(
            group,
            &list.record_ids,
            &mut match_scratch,
            &mut targets,
            &mut target_doc_ids,
        );
        group_start = group_end;
    }

    if !targets.is_empty() {
        let mut raw_f32 = vec![0.0f32; targets.len() * dim];
        engine.fetch_raw_rerank_vectors(
            (snap, table_id, vidx_id),
            cached,
            &mut loaded_meta,
            &targets,
            &mut raw_f32,
        )?;
        for (&doc_u64, vec_slice) in target_doc_ids.iter().zip(raw_f32.chunks_exact(dim)) {
            scored.offer(doc_u64, metric.distance(query, vec_slice));
        }
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct GroupMatchScratch {
    head: HashMap<VectorRecordId, usize>,
    next_same: Vec<usize>,
    slots: Vec<usize>,
}

const GROUP_LINEAR_MATCH_THRESHOLD: usize = 4;

pub(super) fn match_list_group_candidates(
    group: &[(u64, PostingListId, VectorRecordId)],
    list_record_ids: &[VectorRecordId],
    scratch: &mut GroupMatchScratch,
    targets: &mut Vec<(PostingListId, usize, VectorRecordId)>,
    target_doc_ids: &mut Vec<u64>,
) {
    if group.len() < GROUP_LINEAR_MATCH_THRESHOLD {
        for &(doc_u64, list_id, record_id) in group {
            if let Some(slot) = list_record_ids.iter().position(|&id| id == record_id) {
                targets.push((list_id, slot, record_id));
                target_doc_ids.push(doc_u64);
            }
        }
        return;
    }

    scratch.head.clear();
    scratch.head.reserve(group.len());
    scratch.next_same.clear();
    scratch.next_same.resize(group.len(), usize::MAX);
    scratch.slots.clear();
    scratch.slots.resize(group.len(), usize::MAX);

    for (idx, &(_, _, record_id)) in group.iter().enumerate() {
        if let Some(prev_head) = scratch.head.insert(record_id, idx) {
            scratch.next_same[idx] = prev_head;
        }
    }

    let mut remaining = scratch.head.len();
    for (slot, &rid) in list_record_ids.iter().enumerate() {
        if let Some(mut idx) = scratch.head.remove(&rid) {
            while idx != usize::MAX {
                scratch.slots[idx] = slot;
                idx = scratch.next_same[idx];
            }
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
    }

    for (&(doc_u64, list_id, record_id), &slot) in group.iter().zip(scratch.slots.iter()) {
        if slot != usize::MAX {
            targets.push((list_id, slot, record_id));
            target_doc_ids.push(doc_u64);
        }
    }
}
