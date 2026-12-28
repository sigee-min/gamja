//! Batch GEMM SPFresh search execution across coalesced query LUTs.

#![forbid(unsafe_code)]

use std::{collections::BinaryHeap, sync::Arc};

use model::{IntHashMap, int_hash_map_with_capacity};

use super::{
    CentroidDirectory, PostingListId,
    cascade::{
        CascadeListQuery, CascadeStats, DedupMap, FastScanBlockSlice, LaneScoreCtx, OrderedF32,
        RerankContext, RerankWork, SearchQuantizer, Stage1Scratch, ensure_cos_table,
        prepare_l2_residual, rerank_with_early_stopping, score_block_lanes, score_std_list,
        stage1_screen_list,
    },
    list::PostingList,
    loader::validate_posting_list,
    search::{ProbePlan, SearchHit, SearchScratch, search_planned},
};
use crate::{
    DistanceMetric, PreparedQuery, Quantizer, RaBitQ4Quantizer, Result,
    fastscan::{FASTSCAN_BLOCK_LANES, QueryLut4},
    simd,
};

struct QueryState {
    query_norm_sq: f32,
    candidate_cap: usize,
    probed_lists: usize,
    stats: CascadeStats,
    prepared: PreparedQuery,
    s1_upper_heap: BinaryHeap<OrderedF32>,
    dedup_map: DedupMap,
}

pub(super) struct PlannedQuery<'a> {
    pub plan: ProbePlan<'a>,
    pub allow_id: Option<&'a (dyn Fn(u64) -> bool + Sync)>,
}

pub(super) fn execute_plans<L, R>(
    dir: &CentroidDirectory,
    mut plans: Vec<PlannedQuery<'_>>,
    mut load_list: L,
    mut rerank_fetch: R,
) -> Result<Vec<(Vec<SearchHit>, usize, CascadeStats)>>
where
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    dir.config.validate()?;
    if plans.is_empty() {
        return Ok(Vec::new());
    }
    if plans.len() == 1
        && let Some(q) = plans.pop()
    {
        let mut scratch = SearchScratch::new();
        let res = search_planned(
            q.plan,
            |id| q.allow_id.is_none_or(|f| f(id)),
            load_list,
            rerank_fetch,
            &mut scratch,
        )?;
        return Ok(vec![res]);
    }

    let queries = plans.as_slice();
    let dim = dir.config.dim;
    let quantizer = SearchQuantizer::new(&dir.config);
    let is_rabitq4 = quantizer.rabitq4().is_some();

    let mut cos_table = Vec::new();
    if let Some(rq) = quantizer.rabitq4() {
        ensure_cos_table(rq.padded_dim(), &mut cos_table);
    }

    let PreparedBatchQueries {
        states: mut q_states,
        list_assignments: list_to_queries,
        last_use: positions,
    } = prepare_batch_queries(dir, queries, &quantizer)?;
    let mut loaded_lists: IntHashMap<PostingListId, Arc<PostingList>> =
        int_hash_map_with_capacity(positions.len());
    let mut scratch = BatchScratch::new(dim);

    for (pos, (list_id, active_qs)) in list_to_queries.iter().enumerate() {
        let list = if let Some(list) = loaded_lists.get(list_id) {
            Arc::clone(list)
        } else {
            let list = load_list(*list_id)?;
            if !list.is_empty() {
                validate_posting_list(dir, *list_id, &list)?;
            }
            if is_rabitq4 || positions[list_id] > pos {
                loaded_lists.insert(*list_id, Arc::clone(&list));
            }
            list
        };
        if !is_rabitq4 && positions[list_id] == pos {
            loaded_lists.remove(list_id);
        }
        for &qi in active_qs {
            q_states[qi].probed_lists += 1;
        }
        if list.is_empty() {
            continue;
        }

        let target = BatchListTarget {
            metric: dir.config.metric,
            list_id: *list_id,
            list: &list,
            queries,
            active_qs,
        };
        match &quantizer {
            SearchQuantizer::Rabitq4(rq) => {
                score_batch_list_rabitq4(target, rq, &cos_table, &mut q_states, &mut scratch)?;
            }
            SearchQuantizer::Std(sq) => {
                score_batch_list_std(
                    target,
                    sq.as_ref(),
                    &mut q_states,
                    &mut scratch.decode_scratch,
                );
            }
        }
    }

    rerank_batch_queries(
        &BatchRerankCtx {
            dir,
            queries,
            rabitq4: quantizer.rabitq4(),
            loaded_lists: &loaded_lists,
        },
        &mut q_states,
        &mut scratch,
        &mut rerank_fetch,
    )
}

struct BatchScratch {
    query_residual: Vec<f32>,
    s1_candidates: Vec<(f32, usize)>,
    block_masks_batch: Vec<Vec<u32>>,
    centroid_dots: Vec<f32>,
    s1_ran_flags: Vec<bool>,
    active_for_block: Vec<usize>,
    out_u32_batch: Vec<[u32; FASTSCAN_BLOCK_LANES]>,
    decode_scratch: Vec<f32>,
}

impl BatchScratch {
    fn new(dim: usize) -> Self {
        Self {
            query_residual: Vec::with_capacity(dim),
            s1_candidates: Vec::new(),
            block_masks_batch: Vec::new(),
            centroid_dots: Vec::new(),
            s1_ran_flags: Vec::new(),
            active_for_block: Vec::new(),
            out_u32_batch: Vec::new(),
            decode_scratch: Vec::new(),
        }
    }
}

struct PreparedBatchQueries {
    states: Vec<QueryState>,
    list_assignments: Vec<(PostingListId, Vec<usize>)>,
    last_use: IntHashMap<PostingListId, usize>,
}

fn prepare_batch_queries(
    dir: &CentroidDirectory,
    queries: &[PlannedQuery<'_>],
    quantizer: &SearchQuantizer,
) -> Result<PreparedBatchQueries> {
    // Fuse a list only if its scheduled slot follows the preceding probe.
    // A conflicting order needs another scoring slot but shares the same load.
    let mut positions = IntHashMap::default();
    let mut list_to_queries: Vec<(PostingListId, Vec<usize>)> = Vec::new();
    let mut q_states = Vec::with_capacity(queries.len());

    for (qi, q) in queries.iter().enumerate() {
        let mut prepared = PreparedQuery::default();
        if q.plan.ctx.params.k > 0 && !dir.entries.is_empty() {
            quantizer.prepare_query(dir.config.metric, q.plan.ctx.query, &mut prepared)?;
            let mut next = 0;
            for &id in q.plan.list_ids() {
                let pos = match positions.get(&id) {
                    Some(&pos) if pos >= next => pos,
                    _ => {
                        let pos = list_to_queries.len();
                        list_to_queries.push((id, Vec::new()));
                        positions.insert(id, pos);
                        pos
                    }
                };
                list_to_queries[pos].1.push(qi);
                next = pos + 1;
            }
        }
        q_states.push(QueryState {
            query_norm_sq: simd::dot_f32(q.plan.ctx.query, q.plan.ctx.query),
            candidate_cap: super::search::bounded_candidate_cap(
                q.plan.ctx.params.k,
                q.plan.ctx.params.oversample,
            ),
            probed_lists: 0,
            stats: CascadeStats::default(),
            prepared,
            s1_upper_heap: BinaryHeap::new(),
            dedup_map: IntHashMap::default(),
        });
    }
    Ok(PreparedBatchQueries {
        states: q_states,
        list_assignments: list_to_queries,
        last_use: positions,
    })
}

struct BatchListTarget<'a> {
    metric: DistanceMetric,
    list_id: PostingListId,
    list: &'a PostingList,
    queries: &'a [PlannedQuery<'a>],
    active_qs: &'a [usize],
}

fn score_batch_list_rabitq4(
    target: BatchListTarget<'_>,
    rq: &RaBitQ4Quantizer,
    cos_table: &[f32],
    q_states: &mut [QueryState],
    scratch: &mut BatchScratch,
) -> Result<()> {
    let BatchListTarget {
        metric,
        list_id,
        list,
        queries,
        active_qs,
    } = target;
    let active_len = active_qs.len();
    scratch.block_masks_batch.resize_with(active_len, Vec::new);
    scratch.centroid_dots.resize(active_len, 0.0);
    scratch.s1_ran_flags.resize(active_len, false);

    for (a_idx, &qi) in active_qs.iter().enumerate() {
        let q = &queries[qi];
        if metric == DistanceMetric::L2 {
            prepare_l2_residual(
                rq,
                q.plan.ctx.query,
                &list.centroid,
                &mut scratch.query_residual,
                &mut q_states[qi].prepared,
            )?;
        }
        scratch.centroid_dots[a_idx] = simd::dot_f32(q.plan.ctx.query, &list.centroid);
        let mut allow = |id: u64| q.allow_id.is_none_or(|f| f(id));
        let st = &mut q_states[qi];
        let list_query = CascadeListQuery {
            prepared: &st.prepared,
            metric,
            query_norm_sq: st.query_norm_sq,
            centroid_dot_q: scratch.centroid_dots[a_idx],
        };
        let (s1_ran, screened, kept) = stage1_screen_list(
            list,
            list_query,
            st.candidate_cap,
            cos_table,
            &mut allow,
            Stage1Scratch {
                s1_upper_heap: &mut st.s1_upper_heap,
                s1_candidates: &mut scratch.s1_candidates,
                block_masks: &mut scratch.block_masks_batch[a_idx],
            },
        );
        scratch.s1_ran_flags[a_idx] = s1_ran;
        st.stats.stage1_screened += screened;
        st.stats.stage1_kept += kept;
    }

    for block_idx in 0..list.packed_fastscan.len() {
        scratch.active_for_block.clear();
        for (a_idx, masks) in scratch.block_masks_batch[..active_len].iter().enumerate() {
            if masks[block_idx] != 0 {
                scratch.active_for_block.push(a_idx);
            }
        }
        if scratch.active_for_block.is_empty() {
            continue;
        }
        let batch_w = scratch.active_for_block.len();
        scratch
            .out_u32_batch
            .resize(batch_w, [0u32; FASTSCAN_BLOCK_LANES]);
        let lut_refs: Vec<&QueryLut4> = scratch
            .active_for_block
            .iter()
            .map(|&a_idx| &q_states[active_qs[a_idx]].prepared.rabitq4_lut)
            .collect();
        list.packed_fastscan[block_idx]
            .accumulate_batch(&lut_refs, &mut scratch.out_u32_batch[..batch_w]);

        let start_slot = block_idx * FASTSCAN_BLOCK_LANES;
        for (local_i, &a_idx) in scratch.active_for_block.iter().enumerate() {
            let qi = active_qs[a_idx];
            let q = &queries[qi];
            let mut allow = |id: u64| q.allow_id.is_none_or(|f| f(id));
            let st = &mut q_states[qi];
            let scored = score_block_lanes(LaneScoreCtx {
                list,
                block: FastScanBlockSlice {
                    list_id,
                    start_slot,
                    lane_mask: scratch.block_masks_batch[a_idx][block_idx],
                    acc_u32: &scratch.out_u32_batch[local_i],
                },
                query: CascadeListQuery {
                    prepared: &st.prepared,
                    metric,
                    query_norm_sq: st.query_norm_sq,
                    centroid_dot_q: scratch.centroid_dots[a_idx],
                },
                allow_id: (!scratch.s1_ran_flags[a_idx]).then_some(&mut allow),
                dedup_map: &mut st.dedup_map,
            });
            st.stats.stage2_scored += scored;
        }
    }
    Ok(())
}

fn score_batch_list_std(
    target: BatchListTarget<'_>,
    sq: &dyn Quantizer,
    q_states: &mut [QueryState],
    decode_scratch: &mut Vec<f32>,
) {
    let BatchListTarget {
        metric,
        list_id,
        list,
        queries,
        active_qs,
    } = target;
    for &qi in active_qs {
        let q = &queries[qi];
        let st = &mut q_states[qi];
        let mut allow = |id: u64| q.allow_id.is_none_or(|f| f(id));
        st.stats.stage2_scored += score_std_list(
            metric,
            sq,
            &st.prepared,
            list_id,
            list,
            &mut allow,
            decode_scratch,
            &mut st.dedup_map,
        );
    }
}

struct BatchRerankCtx<'a, 'q> {
    dir: &'a CentroidDirectory,
    queries: &'a [PlannedQuery<'q>],
    rabitq4: Option<&'a RaBitQ4Quantizer>,
    loaded_lists: &'a IntHashMap<PostingListId, Arc<PostingList>>,
}

fn rerank_batch_queries<R>(
    ctx: &BatchRerankCtx<'_, '_>,
    q_states: &mut [QueryState],
    scratch: &mut BatchScratch,
    rerank_fetch: &mut R,
) -> Result<Vec<(Vec<SearchHit>, usize, CascadeStats)>>
where
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    let mut work = RerankWork::default();
    let mut results = Vec::with_capacity(ctx.queries.len());

    for (qi, st) in q_states.iter_mut().enumerate() {
        let q = &ctx.queries[qi];
        let rerank_ctx = RerankContext {
            dir: ctx.dir,
            query: q.plan.ctx.query,
            query_norm_sq: st.query_norm_sq,
            k: q.plan.ctx.params.k,
            candidate_cap: st.candidate_cap,
            rabitq4: ctx.rabitq4,
            shared_prepared: &st.prepared,
            loaded_lists: ctx.loaded_lists,
        };
        let hits = rerank_with_early_stopping(
            &rerank_ctx,
            &mut st.dedup_map,
            &mut scratch.query_residual,
            &mut work,
            &mut st.stats,
            rerank_fetch,
        )?;
        results.push((hits, st.probed_lists, st.stats));
    }

    Ok(results)
}
