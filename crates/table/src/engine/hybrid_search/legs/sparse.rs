use crate::{
    engine::{
        TableEngine,
        branch_search::{
            TopKEntry,
            delta::{BranchDelta, SparseBranchDelta},
            push_top_k,
        },
        hybrid::cache::CachedSparseIndex,
        hybrid_search::{
            HybridSearchScratch,
            fusion::{FilterConstraint, FilterStage},
            snapshot_rank_key, with_visible_doc_candidates,
        },
        vector_search::cmp_table_key,
    },
    keys,
};
use contracts::table::{
    HybridQueryReq, MultiVectorIndexSpec, MultiVectorQueryReq, SparseIndexSpec, SparseMetric,
    TableKey,
};
use model::Result;
use std::{
    collections::{BinaryHeap, HashMap, HashSet},
    sync::Arc,
};
use vector::sparse::{
    PostingList, SparseScoreMode, bm25_idf, bm25_tf, coalesce_sparse_terms_in_place,
    wand_search_lists_with_df_and_scratch, wand_search_lists_with_scratch,
};
use volume::Snapshot;

fn prepare_sparse_query_terms(
    text_query: Option<&str>,
    sparse_vector: Option<&[(u32, f32)]>,
    raw_q: &mut Vec<(u32, f32)>,
) -> Result<bool> {
    raw_q.clear();
    if let Some(text) = text_query {
        for (tid, qtf) in vector::tokenize_unicode_cjk(text) {
            raw_q.push((tid, qtf as f32));
        }
    }
    if let Some(sv) = sparse_vector {
        raw_q.extend_from_slice(sv);
    }
    coalesce_sparse_terms_in_place(raw_q)?;
    Ok(!raw_q.is_empty())
}

fn sparse_score_mode(
    cached: &CachedSparseIndex,
    avg_dl: f32,
    num_docs: u64,
) -> SparseScoreMode<'_> {
    match cached.metric {
        SparseMetric::Bm25 { .. } => SparseScoreMode::Bm25Table {
            doc_lens: &cached.doc_lens,
            avg_dl,
            params: cached.params,
            num_docs,
        },
        SparseMetric::DotProduct => SparseScoreMode::Dot,
    }
}

type LoadedSparseTerms = (
    Arc<CachedSparseIndex>,
    Vec<(u32, f32, Option<Arc<PostingList>>)>,
);

fn load_sparse_query_terms(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &HybridQueryReq,
    spec: &SparseIndexSpec,
    raw_q: &mut Vec<(u32, f32)>,
    skip_if_empty: bool,
) -> Result<Option<LoadedSparseTerms>> {
    if !prepare_sparse_query_terms(
        req.text_query.as_deref(),
        req.sparse_vector.as_deref(),
        raw_q,
    )? {
        return Ok(None);
    }
    let cached = engine.get_or_open_sparse_index(snap, req.table_id, spec)?;
    if skip_if_empty && cached.doc_count == 0 {
        return Ok(None);
    }
    let sidx_id = keys::deterministic_index_id(&spec.name);
    let mut lists = Vec::with_capacity(raw_q.len());
    for &(tid, qw) in raw_q.iter() {
        let list = cached.get_or_load_posting_list(engine, snap, req.table_id, sidx_id, tid)?;
        lists.push((tid, qw, list));
    }
    Ok(Some((cached, lists)))
}

pub(in crate::engine::hybrid_search) fn run_sparse_leg(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &HybridQueryReq,
    spec: &SparseIndexSpec,
    top_k: usize,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<Vec<(u64, f32)>> {
    let Some((cached, lists)) =
        load_sparse_query_terms(engine, snap, req, spec, &mut scratch.raw_q, true)?
    else {
        return Ok(Vec::new());
    };

    let refs: Vec<(f32, &PostingList)> = lists
        .iter()
        .filter_map(|(_, qw, list)| list.as_deref().map(|l| (*qw, l)))
        .collect();
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let mode = sparse_score_mode(&cached, cached.avg_doc_len(), cached.doc_count);
    with_visible_doc_candidates(engine, snap, req.table_id, |visible| {
        Ok(wand_search_lists_with_scratch(
            &refs,
            mode,
            top_k,
            |id| filter.allows_doc_id(id) && visible(id),
            &mut scratch.wand,
        ))
    })
}

/// Branch-adjusted BM25 corpus statistics shared by main Block-Max WAND
/// and exact overlay/drift scoring within a branch hybrid query.
struct BranchBm25Stats {
    doc_count: u64,
    avg_dl: f32,
    term_df: HashMap<u32, u64>,
}

impl BranchBm25Stats {
    #[inline]
    fn df(&self, term_id: u32) -> u64 {
        self.term_df.get(&term_id).copied().unwrap_or(0)
    }

    fn compute(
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
            term_df.insert(*tid, main_df.saturating_add(delta_df).max(0) as u64);
        }
        Self {
            doc_count,
            avg_dl,
            term_df,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::engine::hybrid_search) fn run_branch_sparse_leg(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &HybridQueryReq,
    spec: &SparseIndexSpec,
    leg_k: usize,
    filter_stage: &FilterStage,
    delta: &BranchDelta,
    delta_mask: Option<&[bool]>,
    shadowed_doc_ids: &HashSet<u32>,
    scratch: &mut HybridSearchScratch,
) -> Result<Vec<(TableKey, f32)>> {
    let Some((cached, main_lists)) =
        load_sparse_query_terms(engine, snap, req, spec, &mut scratch.raw_q, false)?
    else {
        return Ok(Vec::new());
    };
    let sparse_delta = delta.sparse_delta(snap, req.table_id, spec, shadowed_doc_ids)?;

    let branch_stats = BranchBm25Stats::compute(&cached, &sparse_delta, &main_lists);
    let is_bm25 = matches!(cached.metric, SparseMetric::Bm25 { .. });
    if is_bm25 && branch_stats.doc_count == 0 {
        return Ok(Vec::new());
    }

    let mut combined: Vec<(TableKey, f32)> = Vec::with_capacity(leg_k);

    // Set 1: Main Block-Max WAND scored with the single branch stats record, skipping shadowed docs.
    if !filter_stage.is_empty_exact() && cached.doc_count > 0 {
        let mut refs: Vec<(f32, u64, &PostingList)> = Vec::with_capacity(main_lists.len());
        for (tid, qw, list_opt) in &main_lists {
            if let Some(list) = list_opt.as_deref() {
                let eff_df = if is_bm25 {
                    branch_stats.df(*tid)
                } else {
                    list.doc_freq
                };
                if is_bm25 && eff_df == 0 {
                    continue;
                }
                refs.push((*qw, eff_df, list));
            }
        }
        if !refs.is_empty() {
            let mode = sparse_score_mode(&cached, branch_stats.avg_dl, branch_stats.doc_count);
            let main_hits = with_visible_doc_candidates(engine, snap, req.table_id, |visible| {
                wand_search_lists_with_df_and_scratch(
                    &refs,
                    mode,
                    leg_k,
                    |doc_id| {
                        !shadowed_doc_ids.contains(&(doc_id as u32))
                            && filter_stage.allows_doc_id(doc_id)
                            && visible(doc_id)
                    },
                    |doc_id| snapshot_rank_key(snap, req.table_id, doc_id),
                    &mut scratch.keyed_wand,
                )
            })?;
            for (encoded_key, score) in main_hits {
                let key = keys::decode_composite_table_key(&encoded_key)?;
                combined.push((key, score));
            }
        }
    }

    // Set 2 + Set 3: Exact sparse scoring over changed rows using the exact same branch stats.
    if !delta.live_rows.is_empty() && leg_k > 0 {
        let mut heap: BinaryHeap<TopKEntry<true, ()>> = BinaryHeap::with_capacity(leg_k.min(1024));
        for (key, score) in combined.drain(..) {
            push_top_k(&mut heap, leg_k, score, || key, || ());
        }
        let mut delta_scores = vec![0.0f32; delta.live_rows.len()];
        let mut touched_indices: Vec<u32> = Vec::new();
        for &(tid, qw, _) in &main_lists {
            if !qw.is_finite() || qw <= 0.0 {
                continue;
            }
            let Some(postings) = sparse_delta.postings.get(&tid) else {
                continue;
            };
            let scale = if is_bm25 {
                qw * bm25_idf(branch_stats.df(tid), branch_stats.doc_count)
            } else {
                qw
            };
            if scale <= 0.0 {
                continue;
            }
            for &(live_idx, tf) in postings {
                let idx = live_idx as usize;
                if delta_mask.is_some_and(|m| !m[idx]) {
                    continue;
                }
                let contrib = if is_bm25 {
                    let dl = sparse_delta.live_doc_lens[idx].max(1) as f32;
                    scale * bm25_tf(tf, dl, branch_stats.avg_dl, cached.params)
                } else {
                    scale * tf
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
            push_top_k(
                &mut heap,
                leg_k,
                score,
                || delta.live_rows[idx].key.clone(),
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
    combined.truncate(leg_k);
    Ok(combined)
}

pub(in crate::engine::hybrid_search) fn run_multivec_leg(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &MultiVectorQueryReq,
    spec: &MultiVectorIndexSpec,
    shadowed: Option<&HashSet<u32>>,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<(Vec<(TableKey, f32)>, usize)> {
    let q_refs: Vec<&[f32]> = req.query_vectors.iter().map(Vec::as_slice).collect();
    let exact_ids = match filter {
        FilterStage::Filtered(state) => match &state.constraint {
            FilterConstraint::ExactIds(ids) => Some(ids.iter().copied().map(u64::from)),
            FilterConstraint::Bitmap(_) => None,
        },
        FilterStage::Unfiltered => None,
    };
    let (ranked, index_len) = with_visible_doc_candidates(engine, snap, req.table_id, |visible| {
        engine.with_multivec_index(snap, req.table_id, spec, |index| {
            let hits = index.search_ranked_with_scratch(
                &q_refs,
                req.top_k,
                exact_ids,
                |doc_id| {
                    shadowed.is_none_or(|ids| !ids.contains(&(doc_id as u32)))
                        && filter.allows_doc_id(doc_id)
                        && visible(doc_id)
                },
                |doc_id| snapshot_rank_key(snap, req.table_id, doc_id),
                &mut scratch.multivec,
            )?;
            Ok((hits, index.len()))
        })
    })?;
    let hits = ranked
        .into_iter()
        .map(|(key, score)| Ok((keys::decode_composite_table_key(&key)?, score)))
        .collect::<Result<_>>()?;
    Ok((hits, index_len))
}
