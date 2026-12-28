//! SPFresh search orchestration, candidate centroid selection, and serial list scoring.

#![forbid(unsafe_code)]

use std::sync::Arc;

use super::super::{
    CentroidDirectory, PostingListId,
    cascade::{
        BlockScanCtx, CascadeListQuery, CascadeStats, RerankContext, SearchQuantizer,
        Stage1Scratch, ensure_cos_table, prepare_l2_residual, rerank_with_early_stopping,
        scan_rabitq4_list_blocks, score_std_list, stage1_screen_list,
    },
    list::PostingList,
    loader::{PostingListLoader, validate_posting_list},
};
use super::{
    ProbePlan,
    parallel::{
        MAX_SEARCH_WORKERS, PARALLEL_MIN_LISTS, PARALLEL_MIN_TOTAL_VECS, ParallelScoreCtx,
        score_rabitq4_lists_parallel,
    },
    scratch::{SearchHit, SearchParams, SearchScratch, bounded_candidate_cap},
};
use crate::{DistanceMetric, RaBitQ4Quantizer, Result, simd};

/// Executes bounded Top-K SPFresh search reading raw rerank vectors directly from the loaded
/// [`Arc<PostingList>`]s, returning `(hits, probed_list_count)`.
pub fn search_spfresh<F, L>(
    dir: &CentroidDirectory,
    query: &[f32],
    params: SearchParams,
    candidate_lists: Option<&[PostingListId]>,
    allow_id: F,
    load_list: L,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
{
    let plan = SpfreshSearchCtx {
        dir,
        query,
        params,
        candidate_lists,
    }
    .plan()?;
    let loader = PostingListLoader::with_capacity(
        dir.config.dim,
        params.nprobe.min(dir.entries.len()),
        load_list,
    );
    let (hits, probed, _) = search_planned(
        plan,
        allow_id,
        |list_id| loader.load(list_id),
        |targets, out_f32| loader.fetch_rerank(targets, out_f32),
        scratch,
    )?;
    Ok((hits, probed))
}

/// Query specification for SPFresh posting-list retrieval.
#[derive(Debug, Clone, Copy)]
pub struct SpfreshSearchCtx<'a> {
    pub dir: &'a CentroidDirectory,
    pub query: &'a [f32],
    pub params: SearchParams,
    pub candidate_lists: Option<&'a [PostingListId]>,
}

impl<'a> SpfreshSearchCtx<'a> {
    /// Creates an unfiltered [`SpfreshSearchCtx`] probing the full directory.
    pub fn new(dir: &'a CentroidDirectory, query: &'a [f32], params: SearchParams) -> Self {
        Self {
            dir,
            query,
            params,
            candidate_lists: None,
        }
    }
}

/// Score exactly the lists chosen by the prefetch plan.
pub fn search_planned<F, L, R>(
    plan: ProbePlan<'_>,
    allow_id: F,
    load_list: L,
    rerank_fetch: R,
    scratch: &mut SearchScratch,
) -> Result<(Vec<SearchHit>, usize, CascadeStats)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    search_spfresh_with_cascade_inner(plan, allow_id, load_list, rerank_fetch, scratch, true)
}

pub(super) fn search_spfresh_with_cascade_inner<F, L, R>(
    plan: ProbePlan<'_>,
    mut allow_id: F,
    mut load_list: L,
    mut rerank_fetch: R,
    scratch: &mut SearchScratch,
    allow_parallel: bool,
) -> Result<(Vec<SearchHit>, usize, CascadeStats)>
where
    F: FnMut(u64) -> bool,
    L: FnMut(PostingListId) -> Result<Arc<PostingList>>,
    R: FnMut(&[(PostingListId, usize, u64)], &mut [f32]) -> Result<()>,
{
    let SpfreshSearchCtx {
        dir, query, params, ..
    } = plan.ctx;
    if plan.list_ids().is_empty() {
        return Ok((Vec::new(), 0, CascadeStats::default()));
    }

    let quantizer = SearchQuantizer::new(&dir.config);
    if let Some(rq) = quantizer.rabitq4() {
        ensure_cos_table(rq.padded_dim(), &mut scratch.stage1.cos_table);
    }
    quantizer.prepare_query(dir.config.metric, query, &mut scratch.query.prepared)?;

    let query_norm_sq = simd::dot_f32(query, query);
    let candidate_cap = bounded_candidate_cap(params.k, params.oversample);
    scratch.rerank.dedup_map.clear();
    scratch.rerank.loaded_lists.clear();
    scratch.stage1.upper_heap.clear();
    let mut probed_lists = 0usize;
    let mut stats = CascadeStats::default();

    let workers = if allow_parallel
        && matches!(quantizer, SearchQuantizer::Rabitq4(_))
        && plan.list_ids().len() >= PARALLEL_MIN_LISTS
    {
        std::thread::available_parallelism()
            .map_or(1, |n| n.get())
            .min(MAX_SEARCH_WORKERS)
    } else {
        1
    };

    if workers > 1
        && let SearchQuantizer::Rabitq4(rq) = &quantizer
    {
        let mut loaded = Vec::with_capacity(plan.list_ids().len());
        let mut total_vecs = 0usize;
        for &list_id in plan.list_ids() {
            let list = load_list(list_id)?;
            probed_lists += 1;
            if list.is_empty() {
                continue;
            }
            validate_posting_list(dir, list_id, &list)?;
            total_vecs = total_vecs.saturating_add(list.len());
            loaded.push((list_id, list));
        }

        if loaded.len() >= PARALLEL_MIN_LISTS && total_vecs >= PARALLEL_MIN_TOTAL_VECS {
            score_rabitq4_lists_parallel(
                ParallelScoreCtx {
                    metric: dir.config.metric,
                    query,
                    query_norm_sq,
                    candidate_cap,
                    rq,
                    lists: &mut loaded,
                    workers,
                },
                &mut allow_id,
                scratch,
                &mut stats,
            )?;
            for (list_id, list) in loaded {
                scratch.rerank.loaded_lists.insert(list_id, list);
            }
        } else {
            let list_ctx = Rabitq4SerialCtx {
                metric: dir.config.metric,
                query,
                query_norm_sq,
                candidate_cap,
                rq: rq.as_ref(),
            };
            for (list_id, list) in loaded {
                score_rabitq4_list_serial(
                    list_ctx,
                    list_id,
                    list,
                    &mut allow_id,
                    scratch,
                    &mut stats,
                )?;
            }
        }
    } else {
        for &list_id in plan.list_ids() {
            let list = load_list(list_id)?;
            probed_lists += 1;
            if list.is_empty() {
                continue;
            }
            validate_posting_list(dir, list_id, &list)?;

            match &quantizer {
                SearchQuantizer::Rabitq4(rq) => {
                    let list_ctx = Rabitq4SerialCtx {
                        metric: dir.config.metric,
                        query,
                        query_norm_sq,
                        candidate_cap,
                        rq: rq.as_ref(),
                    };
                    score_rabitq4_list_serial(
                        list_ctx,
                        list_id,
                        list,
                        &mut allow_id,
                        scratch,
                        &mut stats,
                    )?;
                }
                SearchQuantizer::Std(q) => {
                    stats.stage2_scored += score_std_list(
                        dir.config.metric,
                        q.as_ref(),
                        &scratch.query.prepared,
                        list_id,
                        &list,
                        &mut allow_id,
                        &mut scratch.rerank.decode_scratch,
                        &mut scratch.rerank.dedup_map,
                    );
                }
            }
        }
    }

    let rerank_ctx = RerankContext {
        dir,
        query,
        query_norm_sq,
        k: params.k,
        candidate_cap,
        rabitq4: quantizer.rabitq4(),
        shared_prepared: &scratch.query.prepared,
        loaded_lists: &scratch.rerank.loaded_lists,
    };
    let hits = rerank_with_early_stopping(
        &rerank_ctx,
        &mut scratch.rerank.dedup_map,
        &mut scratch.query.query_residual,
        &mut scratch.rerank.work,
        &mut stats,
        &mut rerank_fetch,
    )?;
    scratch.rerank.loaded_lists.clear();
    Ok((hits, probed_lists, stats))
}

#[derive(Clone, Copy)]
struct Rabitq4SerialCtx<'a> {
    metric: DistanceMetric,
    query: &'a [f32],
    query_norm_sq: f32,
    candidate_cap: usize,
    rq: &'a RaBitQ4Quantizer,
}

fn score_rabitq4_list_serial<F>(
    ctx: Rabitq4SerialCtx<'_>,
    list_id: PostingListId,
    list: Arc<PostingList>,
    allow_id: &mut F,
    scratch: &mut SearchScratch,
    stats: &mut CascadeStats,
) -> Result<()>
where
    F: FnMut(u64) -> bool,
{
    if ctx.metric == DistanceMetric::L2 {
        prepare_l2_residual(
            ctx.rq,
            ctx.query,
            &list.centroid,
            &mut scratch.query.query_residual,
            &mut scratch.query.prepared,
        )?;
    }
    let centroid_dot_q = simd::dot_f32(ctx.query, &list.centroid);
    let list_query = CascadeListQuery {
        prepared: &scratch.query.prepared,
        metric: ctx.metric,
        query_norm_sq: ctx.query_norm_sq,
        centroid_dot_q,
    };
    let (s1_ran, screened, kept) = stage1_screen_list(
        &list,
        list_query,
        ctx.candidate_cap,
        &scratch.stage1.cos_table,
        allow_id,
        Stage1Scratch {
            s1_upper_heap: &mut scratch.stage1.upper_heap,
            s1_candidates: &mut scratch.stage1.candidates,
            block_masks: &mut scratch.stage1.block_masks,
        },
    );
    stats.stage1_screened += screened;
    stats.stage1_kept += kept;
    stats.stage2_scored += scan_rabitq4_list_blocks(BlockScanCtx {
        list: &list,
        list_id,
        block_masks: &scratch.stage1.block_masks,
        query: list_query,
        allow_id: (!s1_ran).then_some(allow_id),
        dedup_map: &mut scratch.rerank.dedup_map,
    });
    scratch.rerank.loaded_lists.insert(list_id, list);
    Ok(())
}
