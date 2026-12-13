use super::LegExecCtx;
use crate::{
    engine::{
        codec::{SpfreshMapEntry, decode_vec_delta_into, snapshot_row_is_visible},
        hybrid::cache::{CachedPayloadIndex, resolve_doc_key_from_snap},
        hybrid_search::fusion::{DenseLegHits, FilterConstraint, FilterStage},
        vector_search::{CachedSpfreshIndex, DenseHybridQuery, LoadedSearchList},
    },
    keys,
};
use contracts::table::{TableKey, VectorIndexSpec};
use model::{Error, Result};
use std::{
    collections::{BinaryHeap, HashMap},
    sync::Arc,
};
use vector::{
    DistanceMetric, DistanceMetricExt,
    spfresh::{PostingListId, VectorRecordId},
};

pub(in crate::engine::hybrid_search) struct DenseLegInput<'a> {
    pub(in crate::engine::hybrid_search) spec: &'a VectorIndexSpec,
    pub(in crate::engine::hybrid_search) query: &'a [f32],
    pub(in crate::engine::hybrid_search) leg_k: usize,
    pub(in crate::engine::hybrid_search) nprobe: Option<usize>,
    pub(in crate::engine::hybrid_search) oversample: usize,
    pub(in crate::engine::hybrid_search) needs_doc_ids: bool,
}

struct DensePrefilterInput<'a> {
    vidx: &'a VectorIndexSpec,
    query: &'a [f32],
    matched_ids: &'a [u32],
    p_cache: &'a CachedPayloadIndex,
    cap: usize,
}

pub(in crate::engine::hybrid_search) fn run_dense_leg(
    ctx: &LegExecCtx<'_>,
    input: DenseLegInput<'_>,
    filter: &FilterStage,
    vec_buf: &mut Vec<f32>,
) -> Result<DenseLegHits> {
    match filter {
        FilterStage::Filtered(state) => match &state.constraint {
            FilterConstraint::ExactIds(matched_ids) => {
                Ok(DenseLegHits::Mapped(score_dense_prefilter_exact(
                    ctx,
                    DensePrefilterInput {
                        vidx: input.spec,
                        query: input.query,
                        matched_ids,
                        p_cache: &state.cache,
                        cap: input.leg_k,
                    },
                    vec_buf,
                )?))
            }
            FilterConstraint::Bitmap(bitset) => Ok(DenseLegHits::Mapped(
                ctx.engine.search_dense_doc_ids_for_hybrid(
                    ctx.snap,
                    DenseHybridQuery {
                        table_id: ctx.table_id,
                        vidx: input.spec,
                        query: input.query,
                        top_k: input.leg_k,
                        nprobe: input.nprobe,
                        oversample: input.oversample,
                        bitset: Some(Arc::clone(bitset)),
                    },
                    Some(&state.cache),
                )?,
            )),
        },
        FilterStage::Unfiltered => {
            let dense_req = DenseHybridQuery {
                table_id: ctx.table_id,
                vidx: input.spec,
                query: input.query,
                top_k: input.leg_k,
                nprobe: input.nprobe,
                oversample: input.oversample,
                bitset: None,
            };
            if input.needs_doc_ids {
                Ok(DenseLegHits::Mapped(
                    ctx.engine
                        .search_dense_doc_ids_for_hybrid(ctx.snap, dense_req, None)?,
                ))
            } else {
                let raw = ctx.engine.search_dense_for_hybrid(ctx.snap, dense_req)?;
                Ok(DenseLegHits::Unmapped(raw))
            }
        }
    }
}

/// Parameters for scoring a caller-filtered list of payload `matched_ids`.
pub(crate) struct DensePrefilterRequest<'a> {
    pub(crate) table_id: contracts::table::TableId,
    pub(crate) vidx: &'a VectorIndexSpec,
    pub(crate) query: &'a [f32],
    pub(crate) matched_ids: &'a [u32],
    pub(crate) p_cache: &'a CachedPayloadIndex,
    pub(crate) cap: usize,
}

/// Scores a caller-filtered list of payload `matched_ids` directly from `vec_delta` and SPFresh.
pub(crate) fn score_dense_prefilter_exact_for_ids(
    engine: &crate::engine::TableEngine,
    snap: &volume::Snapshot,
    req: DensePrefilterRequest<'_>,
    vec_buf: &mut Vec<f32>,
) -> Result<Vec<(u64, f32)>> {
    let ctx = LegExecCtx {
        engine,
        snap,
        table_id: req.table_id,
    };
    score_dense_prefilter_exact(
        &ctx,
        DensePrefilterInput {
            vidx: req.vidx,
            query: req.query,
            matched_ids: req.matched_ids,
            p_cache: req.p_cache,
            cap: req.cap,
        },
        vec_buf,
    )
}

/// Scores pre-filtered `matched_ids` directly from `vec_delta` and SPFresh raw extents.
fn score_dense_prefilter_exact(
    ctx: &LegExecCtx<'_>,
    input: DensePrefilterInput<'_>,
    vec_buf: &mut Vec<f32>,
) -> Result<Vec<(u64, f32)>> {
    let vidx_id = keys::deterministic_index_id(&input.vidx.name);
    let dim = input.vidx.dimension as usize;
    let metric = input.vidx.metric;
    let spfresh_opt = ctx
        .engine
        .get_or_open_spfresh_index(ctx.snap, ctx.table_id, vidx_id)?;
    let check_visibility = ctx
        .engine
        .get_table_schema_from_snap(ctx.snap, ctx.table_id)?
        .ttl
        .is_some();
    let check_vec_delta = !ctx
        .engine
        .vec_delta_tracker(ctx.table_id, vidx_id)
        .is_clean_empty_at(ctx.snap.generation());
    let batch_size = exact_batch_size(dim)?;
    let mut scored = BestDistances::new(input.cap.min(input.matched_ids.len()));
    let mut spfresh_pending = Vec::new();
    for batch in input.matched_ids.chunks(batch_size) {
        spfresh_pending.clear();
        let cached_keys: Vec<Option<TableKey>> = {
            let p_guard = input.p_cache.state.read();
            batch
                .iter()
                .map(|doc_id| p_guard.doc_to_key.get(doc_id).cloned())
                .collect()
        };
        for (&doc_id, cached_key) in batch.iter().zip(cached_keys) {
            let key = match cached_key {
                Some(k) => k,
                None => match resolve_doc_key_from_snap(ctx.snap, ctx.table_id, doc_id)? {
                    Some(k) => k,
                    None => continue,
                },
            };
            if check_visibility
                && !snapshot_row_is_visible(ctx.snap, &keys::row_key(ctx.table_id, &key)?)?
            {
                continue;
            }
            if check_vec_delta {
                let vd_key = keys::vec_delta_key(ctx.table_id, vidx_id, &key)?;
                if let Some(present) = ctx.snap.get_with(&vd_key, |raw_vd| {
                    decode_vec_delta_into(raw_vd, dim, vec_buf)
                })? {
                    if present {
                        scored.offer(doc_id.into(), metric.distance(input.query, vec_buf));
                    }
                    continue;
                }
            }
            if spfresh_opt.is_some() {
                let comp_key = key.encode_composite_key()?;
                let map_key = keys::spfresh_map_key(ctx.table_id, vidx_id, &comp_key)?;
                if let Some(entry) = ctx.snap.get_with(&map_key, SpfreshMapEntry::decode)? {
                    spfresh_pending.push((u64::from(doc_id), entry.list_id, entry.record_id));
                }
            }
        }

        if !spfresh_pending.is_empty()
            && let Some(cached) = spfresh_opt.as_ref()
        {
            score_spfresh_pending(
                ctx,
                cached,
                SpfreshPendingSpec {
                    vidx_id,
                    dim,
                    metric,
                    query: input.query,
                },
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

#[cfg(test)]
thread_local! {
    static RAW_PEAK: std::cell::Cell<(usize, usize)> = const { std::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
mod tests;

struct SpfreshPendingSpec<'a> {
    vidx_id: u32,
    dim: usize,
    metric: DistanceMetric,
    query: &'a [f32],
}

fn score_spfresh_pending(
    ctx: &LegExecCtx<'_>,
    cached: &CachedSpfreshIndex,
    spec: SpfreshPendingSpec<'_>,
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
        ctx.snap,
        ctx.engine.slab_port().as_ref(),
        ctx.table_id,
        spec.vidx_id,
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
        let list = ctx.engine.load_search_list_meta(
            ctx.snap,
            cached,
            ctx.table_id,
            spec.vidx_id,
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
        let mut raw_f32 = vec![0.0f32; targets.len() * spec.dim];
        #[cfg(test)]
        RAW_PEAK.set(
            RAW_PEAK
                .get()
                .max((targets.len(), size_of_val(raw_f32.as_slice()))),
        );
        ctx.engine.fetch_raw_rerank_vectors(
            (ctx.snap, ctx.table_id, spec.vidx_id),
            cached,
            &mut loaded_meta,
            &targets,
            &mut raw_f32,
        )?;
        for (&doc_u64, vec_slice) in target_doc_ids.iter().zip(raw_f32.chunks_exact(spec.dim)) {
            scored.offer(doc_u64, spec.metric.distance(spec.query, vec_slice));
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
