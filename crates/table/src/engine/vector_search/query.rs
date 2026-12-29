use super::{DenseCandidateQuery, MainDenseCandidates};
use crate::{
    engine::{
        TableEngine,
        branch_search::{
            TopKEntry, collect_branch_delta,
            delta::{BranchDelta, ShadowedRows},
            push_top_k,
        },
        hybrid_search::{find_vector_spec, fusion::hydrate_main_row_optional},
        projection::{enforce_split_range_snapshot, key_matches_partition},
    },
    expr::CompiledFilter,
};
use contracts::{
    branch::BranchSelector,
    table::{
        Item, KeyScalar, TableKey, TableSchema, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
        VectorSearchHit,
    },
};
use model::{Error, Result};
use std::{collections::BinaryHeap, sync::Arc};
use vector::DistanceMetricExt;

/// Maximum number of bounded candidate-expansion re-queries against main's dense ANN index.
const MAX_MAIN_REQUERIES: usize = 4;

struct ResolvedVectorQuery {
    schema: Arc<TableSchema>,
    snap: Arc<volume::Snapshot>,
    target_pk: Option<KeyScalar>,
}

enum HitOrigin {
    Main(Option<Item>),
    Delta(usize),
}

impl TableEngine {
    pub(crate) fn vector_query_impl(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        self.execute_vector_query(req, None)
    }

    pub(in crate::engine) fn execute_vector_query(
        &self,
        req: &VectorQueryReq,
        branch: Option<&BranchSelector>,
    ) -> Result<VectorQueryResp> {
        req.validate()?;
        let _generation = self.read_posting_generation(req.table_id)?;
        let resolved = self.resolve_vector_query_snapshot(req, branch.is_some())?;
        let vidx = find_vector_spec(&resolved.schema, &req.index_name)?;
        let filter = req
            .filter
            .as_ref()
            .map(CompiledFilter::compile)
            .transpose()?;
        let delta = branch
            .map(|sel| {
                collect_branch_delta(
                    self,
                    &resolved.snap,
                    sel,
                    req.table_id,
                    resolved.target_pk.as_ref(),
                )
            })
            .transpose()?;

        let filter_multiplier = if filter.is_some() { 16 } else { 1 };
        let oversample = req.oversample.unwrap_or(4).max(1);
        let query_main = |top_k, mult| {
            self.collect_dense_candidates(
                &resolved.snap,
                DenseCandidateQuery {
                    table_id: req.table_id,
                    vidx,
                    query: &req.vector,
                    top_k,
                    nprobe: req.nprobe,
                    oversample,
                    filter_multiplier: mult,
                    target_pk: resolved.target_pk.as_ref(),
                    bitset: None,
                },
            )
        };
        let (main_candidates, probed_lists) = match delta.as_deref() {
            Some(delta) => {
                let base_k = req.top_k.saturating_mul(filter_multiplier).max(1);
                run_bounded_dense_expansion(base_k, &delta.shadowed, |request_k| {
                    query_main(request_k, 1)
                })?
            }
            None => {
                let main = query_main(req.top_k, filter_multiplier)?;
                (main.candidates, main.probed_lists)
            }
        };

        let hits = self.materialize_dense_hits(
            &resolved,
            req,
            vidx,
            filter.as_ref(),
            delta.as_deref(),
            main_candidates,
        )?;
        self.record_vector_query(req.table_id);
        Ok(VectorQueryResp { hits, probed_lists })
    }

    fn resolve_vector_query_snapshot(
        &self,
        req: &VectorQueryReq,
        require_branchable: bool,
    ) -> Result<ResolvedVectorQuery> {
        let (schema, snap) = self.open_query_snapshot(
            req.table_id,
            req.consistent_read,
            require_branchable,
            |schema| {
                let vidx = find_vector_spec(schema, &req.index_name)?;
                if req.vector.len() != vidx.dimension as usize {
                    return Err(Error::InvalidArgument(
                        "query vector dimension mismatches vector index".into(),
                    ));
                }
                req.partition_key
                    .as_ref()
                    .map(|pk| {
                        pk.as_key_scalar(schema.key_schema.partition_key.kind)?
                            .encode_order_key()
                    })
                    .transpose()
            },
        )?;
        let target_pk = req
            .partition_key
            .as_ref()
            .map(|pk| pk.as_key_scalar(schema.key_schema.partition_key.kind))
            .transpose()?;
        if let Some(pk) = target_pk.as_ref() {
            enforce_split_range_snapshot(&snap, req.table_id, pk)?;
        }
        Ok(ResolvedVectorQuery {
            schema,
            snap,
            target_pk,
        })
    }

    fn accept_main_candidate(
        &self,
        resolved: &ResolvedVectorQuery,
        req: &VectorQueryReq,
        vidx: &VectorIndexSpec,
        filter: Option<&CompiledFilter<'_>>,
        key: &TableKey,
        hydrate_unfiltered: bool,
    ) -> Result<Option<Option<Item>>> {
        if let Some(pk_filter) = &req.partition_key
            && !key_matches_partition(
                &key.pk,
                pk_filter,
                resolved.schema.key_schema.partition_key.kind,
            )?
        {
            return Ok(None);
        }
        if filter.is_none() && !hydrate_unfiltered {
            return Ok(Some(None));
        }
        let Some(item) = hydrate_main_row_optional(self, &resolved.snap, req.table_id, key)? else {
            return Ok(None);
        };
        if let Some(f) = filter
            && !f.eval(&item)?
        {
            return Ok(None);
        }
        Ok(Some(format_dense_item(item, req, vidx)))
    }

    fn materialize_dense_hits(
        &self,
        resolved: &ResolvedVectorQuery,
        req: &VectorQueryReq,
        vidx: &VectorIndexSpec,
        filter: Option<&CompiledFilter<'_>>,
        delta: Option<&BranchDelta>,
        main_candidates: Vec<(f32, TableKey)>,
    ) -> Result<Vec<VectorSearchHit>> {
        let Some(delta) = delta.filter(|d| !d.live_rows.is_empty()) else {
            let mut hits = Vec::with_capacity(req.top_k);
            for (score, key) in main_candidates {
                let Some(item) = self.accept_main_candidate(
                    resolved,
                    req,
                    vidx,
                    filter,
                    &key,
                    req.include_item,
                )?
                else {
                    continue;
                };
                hits.push(VectorSearchHit { key, item, score });
                if hits.len() >= req.top_k {
                    break;
                }
            }
            return Ok(hits);
        };

        // Merge main candidates with exact branch overlay/drift rows by (score ASC, key ASC).
        let mut heap: BinaryHeap<TopKEntry<false, HitOrigin>> =
            BinaryHeap::with_capacity(req.top_k.min(1024));
        for (score, key) in main_candidates {
            let Some(item) =
                self.accept_main_candidate(resolved, req, vidx, filter, &key, false)?
            else {
                continue;
            };
            push_top_k(
                &mut heap,
                req.top_k,
                score,
                || key,
                || HitOrigin::Main(item),
            );
        }

        score_dense_delta(
            vidx,
            &req.vector,
            delta,
            req.top_k,
            &mut heap,
            |idx| filter.map_or(Ok(true), |f| f.eval(&delta.live_rows[idx].item)),
            HitOrigin::Delta,
        )?;

        let mut hits = Vec::with_capacity(req.top_k);
        for entry in heap.into_sorted_vec() {
            let out_item = match entry.payload {
                HitOrigin::Delta(live_idx) => req
                    .include_item
                    .then(|| delta.live_rows[live_idx].item.clone())
                    .and_then(|item| format_dense_item(item, req, vidx)),
                HitOrigin::Main(item) if item.is_some() || !req.include_item => item,
                HitOrigin::Main(_) => {
                    let Some(item) =
                        hydrate_main_row_optional(self, &resolved.snap, req.table_id, &entry.key)?
                    else {
                        continue;
                    };
                    format_dense_item(item, req, vidx)
                }
            };
            hits.push(VectorSearchHit {
                key: entry.key,
                item: out_item,
                score: entry.score,
            });
            if hits.len() >= req.top_k {
                break;
            }
        }
        Ok(hits)
    }
}

/// Queries main's dense ANN index with identical `nprobe` and bounded candidate expansion:
/// starts at `base_k`, expands to `base_k + shadowed_in_candidates`, at most [`MAX_MAIN_REQUERIES`]
/// re-queries.
pub(in crate::engine) fn run_bounded_dense_expansion<F>(
    base_k: usize,
    shadowed: &ShadowedRows,
    mut query_fn: F,
) -> Result<(Vec<(f32, TableKey)>, usize)>
where
    F: FnMut(usize) -> Result<MainDenseCandidates>,
{
    let mut request_k = base_k.max(1);
    let mut final_candidates = Vec::new();
    let mut final_probed = 0usize;

    for attempt in 0..=MAX_MAIN_REQUERIES {
        let res = query_fn(request_k)?;
        final_probed = res.probed_lists;

        let saturated = res.delta_returned >= request_k || res.spfresh_returned >= request_k;
        let window = res.candidates.len().min(request_k);
        let shadowed_in_window = if shadowed.is_empty() {
            0
        } else {
            res.candidates[..window]
                .iter()
                .filter(|(_, k)| shadowed.contains_key(k))
                .count()
        };
        let unshadowed_in_window = window.saturating_sub(shadowed_in_window);
        let next_k = base_k.saturating_add(shadowed_in_window);

        if !saturated
            || unshadowed_in_window >= base_k
            || attempt == MAX_MAIN_REQUERIES
            || next_k <= request_k
        {
            final_candidates = if shadowed.is_empty() {
                res.candidates
            } else {
                res.candidates
                    .into_iter()
                    .filter(|(_, k)| !shadowed.contains_key(k))
                    .collect()
            };
            break;
        }
        request_k = next_k;
    }

    Ok((final_candidates, final_probed))
}

/// Scores live branch-delta rows against `query` via contiguous SIMD matrix and pushes into `heap`.
pub(in crate::engine) fn score_dense_delta<P>(
    vidx: &VectorIndexSpec,
    query: &[f32],
    delta: &BranchDelta,
    cap: usize,
    heap: &mut BinaryHeap<TopKEntry<false, P>>,
    mut accept: impl FnMut(usize) -> Result<bool>,
    mut payload: impl FnMut(usize) -> P,
) -> Result<()> {
    if delta.live_rows.is_empty() || cap == 0 {
        return Ok(());
    }
    let matrix = delta.dense_matrix(vidx);
    let metric = vidx.metric;
    for (&live_idx, vec_slice) in matrix
        .live_indices
        .iter()
        .zip(matrix.vectors.chunks_exact(matrix.dim))
    {
        if !accept(live_idx)? {
            continue;
        }
        let score = metric.distance(query, vec_slice);
        push_top_k(
            heap,
            cap,
            score,
            || delta.live_rows[live_idx].key.clone(),
            || payload(live_idx),
        );
    }
    Ok(())
}

fn format_dense_item(mut item: Item, req: &VectorQueryReq, vidx: &VectorIndexSpec) -> Option<Item> {
    if !req.include_item {
        return None;
    }
    if !req.include_vector {
        item.remove(&vidx.vector_attr);
    }
    Some(item)
}
