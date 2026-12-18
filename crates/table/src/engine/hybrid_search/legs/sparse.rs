use crate::{
    engine::{
        TableEngine,
        hybrid_search::{
            HybridSearchScratch,
            fusion::{FilterConstraint, FilterStage},
            snapshot_rank_key, with_visible_doc_candidates,
        },
        sparse::ops::{SparseScoreMode, wand_search_lists_with_scratch},
    },
    keys,
};
use contracts::table::{
    HybridQueryReq, MultiVectorIndexSpec, MultiVectorQueryReq, SparseIndexSpec, TableKey,
};
use model::Result;
use std::{collections::HashSet, sync::Arc};
use vector::sparse::{PostingList, coalesce_sparse_terms_in_place};
use volume::Snapshot;

pub(in crate::engine) fn prepare_sparse_query_terms(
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

pub(in crate::engine::hybrid_search) fn run_sparse_leg(
    engine: &TableEngine,
    snap: &Snapshot,
    req: &HybridQueryReq,
    spec: &SparseIndexSpec,
    top_k: usize,
    filter: &FilterStage,
    scratch: &mut HybridSearchScratch,
) -> Result<Vec<(u64, f32)>> {
    if !prepare_sparse_query_terms(
        req.text_query.as_deref(),
        req.sparse_vector.as_deref(),
        &mut scratch.raw_q,
    )? {
        return Ok(Vec::new());
    }

    let cached = engine.get_or_open_sparse_index(snap, req.table_id, spec)?;
    if cached.doc_count == 0 {
        return Ok(Vec::new());
    }

    let sidx_id = keys::deterministic_index_id(&spec.name);
    let mut loaded: Vec<(f32, Arc<PostingList>)> = Vec::with_capacity(scratch.raw_q.len());
    for &(tid, qw) in &scratch.raw_q {
        if let Some(list) =
            cached.get_or_load_posting_list(engine, snap, req.table_id, sidx_id, tid)?
        {
            loaded.push((qw, list));
        }
    }
    if loaded.is_empty() {
        return Ok(Vec::new());
    }

    let refs: Vec<(f32, &PostingList)> =
        loaded.iter().map(|(qw, arc)| (*qw, arc.as_ref())).collect();
    let mode = match cached.metric {
        contracts::table::SparseMetric::Bm25 { .. } => SparseScoreMode::Bm25Table {
            doc_lens: &cached.doc_lens,
            avg_dl: cached.avg_doc_len(),
            params: cached.params,
            num_docs: cached.doc_count,
        },
        contracts::table::SparseMetric::DotProduct => SparseScoreMode::Dot,
    };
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
