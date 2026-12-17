//! Branch-adjusted sparse BM25/Dot statistics and three-set Block-Max WAND execution.

use super::{
    cmp_table_key,
    delta::{BranchDelta, SparseBranchDelta},
};
use crate::{
    engine::{
        TableEngine,
        hybrid::cache::{CachedPayloadIndex, CachedSparseIndex, resolve_doc_key_from_snap},
        hybrid_search::{
            HybridSearchScratch, fusion::FilterStage, snapshot_rank_key,
            with_visible_doc_candidates,
        },
        sparse::ops::{SparseScoreMode, wand_search_lists_with_df_and_scratch},
    },
    keys,
};
use contracts::table::{SparseIndexSpec, SparseMetric, TableId, TableKey};
use model::Result;
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use vector::sparse::{PostingList, bm25_idf, bm25_tf, coalesce_sparse_terms_in_place};
use volume::Snapshot;

/// Single branch-adjusted BM25 corpus statistics record shared by main Block-Max WAND
/// and exact overlay/drift scoring within a branch hybrid query.
#[derive(Clone, Debug, PartialEq)]
pub struct BranchBm25Stats {
    pub doc_count: u64,
    pub total_doc_len: u64,
    pub avg_dl: f32,
    pub term_df: HashMap<u32, u64>,
}

impl BranchBm25Stats {
    #[inline]
    pub fn df(&self, term_id: u32) -> u64 {
        self.term_df.get(&term_id).copied().unwrap_or(0)
    }

    pub(crate) fn compute(
        cached: &CachedSparseIndex,
        sparse_delta: &SparseBranchDelta,
        main_lists: &[(u32, f32, Option<Arc<PostingList>>)],
    ) -> Self {
        let doc_count = (cached.doc_count as i64)
            .saturating_add(sparse_delta.doc_count_delta)
            .max(0) as u64;
        let total_doc_len = (cached.total_doc_len as i64)
            .saturating_add(sparse_delta.total_doc_len_delta)
            .max(0) as u64;
        let avg_dl = if doc_count == 0 {
            1.0
        } else {
            (total_doc_len as f64 / doc_count as f64).max(1.0) as f32
        };
        let mut term_df = HashMap::with_capacity(main_lists.len());
        for (tid, _, list_opt) in main_lists {
            let main_df = list_opt.as_ref().map_or(0i64, |l| l.doc_freq as i64);
            let delta_df = sparse_delta.df_deltas.get(tid).copied().unwrap_or(0);
            let adjusted = main_df.saturating_add(delta_df).max(0) as u64;
            term_df.insert(*tid, adjusted);
        }
        Self {
            doc_count,
            total_doc_len,
            avg_dl,
            term_df,
        }
    }
}

pub(super) struct BranchSparseCtx<'a> {
    pub(super) engine: &'a TableEngine,
    pub(super) snap: &'a Snapshot,
    pub(super) table_id: TableId,
    pub(super) spec: &'a SparseIndexSpec,
    pub(super) text_query: Option<&'a str>,
    pub(super) sparse_vector: Option<&'a [(u32, f32)]>,
    pub(super) leg_k: usize,
    pub(super) filter_stage: &'a FilterStage,
    pub(super) delta: &'a BranchDelta,
    pub(super) delta_mask: Option<&'a [bool]>,
    pub(super) shadowed_doc_ids: &'a HashSet<u32>,
}

pub(super) fn run_branch_sparse_leg(
    ctx: BranchSparseCtx<'_>,
    scratch: &mut HybridSearchScratch,
) -> Result<Vec<(TableKey, f32)>> {
    scratch.raw_q.clear();
    if let Some(text) = ctx.text_query {
        for (tid, qtf) in vector::tokenize_unicode_cjk(text) {
            scratch.raw_q.push((tid, qtf as f32));
        }
    }
    if let Some(sv) = ctx.sparse_vector {
        scratch.raw_q.extend_from_slice(sv);
    }
    coalesce_sparse_terms_in_place(&mut scratch.raw_q)?;
    if scratch.raw_q.is_empty() {
        return Ok(Vec::new());
    }

    let cached = ctx
        .engine
        .get_or_open_sparse_index(ctx.snap, ctx.table_id, ctx.spec)?;
    let sparse_delta =
        ctx.delta
            .sparse_delta(ctx.snap, ctx.table_id, ctx.spec, ctx.shadowed_doc_ids)?;
    let sidx_id = keys::deterministic_index_id(&ctx.spec.name);

    let mut main_lists: Vec<(u32, f32, Option<Arc<PostingList>>)> =
        Vec::with_capacity(scratch.raw_q.len());
    for &(tid, qw) in &scratch.raw_q {
        let list =
            cached.get_or_load_posting_list(ctx.engine, ctx.snap, ctx.table_id, sidx_id, tid)?;
        main_lists.push((tid, qw, list));
    }

    let branch_stats = BranchBm25Stats::compute(&cached, &sparse_delta, &main_lists);
    if matches!(cached.metric, SparseMetric::Bm25 { .. }) && branch_stats.doc_count == 0 {
        return Ok(Vec::new());
    }

    let mut combined: Vec<(TableKey, f32)> = Vec::with_capacity(ctx.leg_k);

    // Set 1: Main Block-Max WAND scored with the single branch stats record, skipping shadowed docs.
    if !ctx.filter_stage.is_empty_exact() && cached.doc_count > 0 {
        let mut refs: Vec<(f32, u64, &PostingList)> = Vec::with_capacity(main_lists.len());
        for (tid, qw, list_opt) in &main_lists {
            if let Some(list) = list_opt.as_deref() {
                let eff_df = match cached.metric {
                    SparseMetric::Bm25 { .. } => branch_stats.df(*tid),
                    SparseMetric::DotProduct => list.doc_freq,
                };
                if matches!(cached.metric, SparseMetric::Bm25 { .. }) && eff_df == 0 {
                    continue;
                }
                refs.push((*qw, eff_df, list));
            }
        }
        if !refs.is_empty() {
            let mode = match cached.metric {
                SparseMetric::Bm25 { .. } => SparseScoreMode::Bm25Table {
                    doc_lens: &cached.doc_lens,
                    avg_dl: branch_stats.avg_dl,
                    params: cached.params,
                    num_docs: branch_stats.doc_count,
                },
                SparseMetric::DotProduct => SparseScoreMode::Dot,
            };
            let main_hits =
                with_visible_doc_candidates(ctx.engine, ctx.snap, ctx.table_id, |visible| {
                    wand_search_lists_with_df_and_scratch(
                        &refs,
                        mode,
                        ctx.leg_k,
                        |doc_id| {
                            !ctx.shadowed_doc_ids.contains(&(doc_id as u32))
                                && ctx.filter_stage.allows_doc_id(doc_id)
                                && visible(doc_id)
                        },
                        |doc_id| snapshot_rank_key(ctx.snap, ctx.table_id, doc_id),
                        &mut scratch.keyed_wand,
                    )
                })?;
            for (encoded_key, score) in main_hits {
                let key = keys::decode_composite_table_key(&encoded_key)?;
                combined.push((key, score));
            }
        }
    }

    // Set 2 + Set 3: Exact sparse scoring over changed rows using the EXACT SAME branch stats.
    if !ctx.delta.live_rows.is_empty() && ctx.leg_k > 0 {
        let mut heap: std::collections::BinaryHeap<super::TopKEntry<true, ()>> =
            std::collections::BinaryHeap::with_capacity(ctx.leg_k.min(1024));
        for (key, score) in combined.drain(..) {
            super::push_top_k(&mut heap, ctx.leg_k, score, || key, || ());
        }
        let mut delta_scores = vec![0.0f32; ctx.delta.live_rows.len()];
        let mut touched_indices: Vec<u32> = Vec::new();
        for &(tid, qw, _) in &main_lists {
            if !qw.is_finite() || qw <= 0.0 {
                continue;
            }
            let Some(postings) = sparse_delta.postings.get(&tid) else {
                continue;
            };
            let scale = match cached.metric {
                SparseMetric::Bm25 { .. } => {
                    qw * bm25_idf(branch_stats.df(tid), branch_stats.doc_count)
                }
                SparseMetric::DotProduct => qw,
            };
            if scale <= 0.0 {
                continue;
            }
            for &(live_idx, tf) in postings {
                let idx = live_idx as usize;
                if ctx.delta_mask.is_some_and(|m| !m[idx]) {
                    continue;
                }
                let contrib = match cached.metric {
                    SparseMetric::Bm25 { .. } => {
                        let dl = sparse_delta.live_doc_lens[idx].max(1) as f32;
                        scale * bm25_tf(tf, dl, branch_stats.avg_dl, cached.params)
                    }
                    SparseMetric::DotProduct => scale * tf,
                };
                if delta_scores[idx] == 0.0 && contrib > 0.0 {
                    touched_indices.push(live_idx);
                }
                delta_scores[idx] += contrib;
            }
        }
        for live_idx in touched_indices {
            let idx = live_idx as usize;
            let score = delta_scores[idx];
            if score <= 0.0 {
                continue;
            }
            super::push_top_k(
                &mut heap,
                ctx.leg_k,
                score,
                || ctx.delta.live_rows[idx].key.clone(),
                || (),
            );
        }
        return Ok(heap
            .into_sorted_vec()
            .into_iter()
            .map(|e| (e.key, e.score))
            .collect());
    }

    combined.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| cmp_table_key(&a.0, &b.0)));
    combined.truncate(ctx.leg_k);
    Ok(combined)
}

#[inline]
pub(super) fn resolve_doc_key(
    snap: &Snapshot,
    table_id: TableId,
    doc_id: u32,
    p_cache: Option<&CachedPayloadIndex>,
) -> Result<Option<TableKey>> {
    if let Some(pc) = p_cache
        && let Some(k) = pc.state.read().doc_to_key.get(&doc_id)
    {
        return Ok(Some(k.clone()));
    }
    resolve_doc_key_from_snap(snap, table_id, doc_id)
}
