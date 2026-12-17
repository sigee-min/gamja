//! Branch-aware three-set vector search (Dense, Hybrid, and ColBERT Multi-Vector):
//! - Set 1: main ANN / Block-Max WAND / MultiVector index excluding shadowed keys.
//! - Set 2: branch overlay rows (scored exactly; tombstones mask base/ancestors).
//! - Set 3: main drift since base via generation-ordered `\x82branch_hgen/` + `\x82branch_hist/` pre-images.
//! - Fails closed with [`BranchSearchTooLarge`] when `overlay + drift` exceeds [`BranchSearchBudget`].

mod delta;
mod dense;
mod hybrid;
mod sparse;
#[cfg(test)]
mod tests;

pub(crate) use delta::BranchDeltaCache;
pub use sparse::BranchBm25Stats;

use self::delta::{BranchDelta, DeltaCollectReq, DeltaScanPrefix};
use crate::{
    engine::{
        TableEngine,
        branch_view::{is_main_latest_context, selector_from_context},
        codec::{decode_row_from_snapshot, row_is_expired},
        hybrid_search::{
            fusion::FilterStage,
            legs::{LegExecCtx, MultivecLegInput, plan_payload_filter, run_multivec_leg},
            with_hybrid_scratch,
        },
    },
    keys,
};
use branch::{View, is_main_latest_selector};
use contracts::{
    branch::BranchSelector,
    table::{
        ExecutionPath, HybridQueryReq, HybridQueryResp, Item, KeyScalar, MultiVectorQueryReq,
        MultiVectorQueryResp, PayloadPredicate, PayloadValue, QueryPlanInfo, TableBranchContext,
        TableId, TableKey, TableSchema, VectorIndexSpec, VectorQueryReq, VectorQueryResp,
        VectorSearchHit,
    },
};
use model::{Error, Result};
use std::{cmp::Ordering, collections::BinaryHeap, fmt, sync::Arc};
use vector::payload::index::matches_payload_eq;
use volume::Snapshot;

/// Default maximum number of changed rows (`overlay + drift`) scored exactly in branch vector search.
pub const DEFAULT_MAX_EXACT_ROWS: usize = 100_000;

/// Maximum number of bounded candidate-expansion re-queries against main's dense ANN index.
pub const MAX_MAIN_REQUERIES: usize = 4;

/// Exact-scoring budget controlling the maximum `overlay + drift` size for branch vector search.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchSearchBudget {
    pub max_exact_rows: usize,
}

impl Default for BranchSearchBudget {
    fn default() -> Self {
        Self {
            max_exact_rows: DEFAULT_MAX_EXACT_ROWS,
        }
    }
}

/// Fail-closed error returned when a branch's exact-scoring set (`overlay + drift`)
/// exceeds [`BranchSearchBudget::max_exact_rows`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchSearchTooLarge {
    pub exact_rows: usize,
    pub max_exact_rows: usize,
}

impl fmt::Display for BranchSearchTooLarge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "BranchSearchTooLarge: branch exact set ({} changed rows) exceeds budget ({}); \
             run `gamja branch` merge or rebase to reduce branch divergence",
            self.exact_rows, self.max_exact_rows
        )
    }
}

impl std::error::Error for BranchSearchTooLarge {}

impl From<BranchSearchTooLarge> for Error {
    fn from(err: BranchSearchTooLarge) -> Self {
        Error::ResourceExhausted(err.to_string().into())
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static DELTA_ITEM_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl TableEngine {
    pub fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<VectorQueryResp> {
        if is_main_latest_context(ctx) {
            return self.vector_query_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.vector_query_selector(req, Some(&sel))
    }

    pub fn vector_query_selector(
        &self,
        req: &VectorQueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<VectorQueryResp> {
        self.vector_query_selector_with_budget(req, selector, BranchSearchBudget::default())
    }

    pub fn vector_query_selector_with_budget(
        &self,
        req: &VectorQueryReq,
        selector: Option<&BranchSelector>,
        budget: BranchSearchBudget,
    ) -> Result<VectorQueryResp> {
        if is_main_latest_selector(selector) {
            return self.vector_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        dense::execute_dense_branch_query(self, req, sel, budget)
    }

    pub fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<HybridQueryResp> {
        if is_main_latest_context(ctx) {
            return self.hybrid_query_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.hybrid_query_selector(req, Some(&sel))
    }

    pub fn hybrid_query_selector(
        &self,
        req: &HybridQueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<HybridQueryResp> {
        self.hybrid_query_selector_with_budget(req, selector, BranchSearchBudget::default())
    }

    pub fn hybrid_query_selector_with_budget(
        &self,
        req: &HybridQueryReq,
        selector: Option<&BranchSelector>,
        budget: BranchSearchBudget,
    ) -> Result<HybridQueryResp> {
        if is_main_latest_selector(selector) {
            return self.hybrid_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        hybrid::execute_hybrid_branch_query(self, req, sel, budget)
    }

    pub fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<MultiVectorQueryResp> {
        if is_main_latest_context(ctx) {
            return self.multi_vector_query_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.multi_vector_query_selector(req, Some(&sel))
    }

    pub fn multi_vector_query_selector(
        &self,
        req: &MultiVectorQueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<MultiVectorQueryResp> {
        self.multi_vector_query_selector_with_budget(req, selector, BranchSearchBudget::default())
    }

    pub fn multi_vector_query_selector_with_budget(
        &self,
        req: &MultiVectorQueryReq,
        selector: Option<&BranchSelector>,
        budget: BranchSearchBudget,
    ) -> Result<MultiVectorQueryResp> {
        if is_main_latest_selector(selector) {
            return self.multi_vector_query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        execute_multivec_branch_query(self, req, sel, budget)
    }
}

pub(super) fn open_branch_snapshot(
    engine: &TableEngine,
    table_id: TableId,
    consistent_read: bool,
    prepare_fence_pk: impl FnOnce(&TableSchema) -> Result<Option<Vec<u8>>>,
) -> Result<(Arc<TableSchema>, Snapshot)> {
    if consistent_read {
        let schema = engine.get_table_schema(table_id)?;
        schema.require_branchable()?;
        let pk_bytes = prepare_fence_pk(&schema)?;
        engine.bridge.read_fence(table_id, pk_bytes.as_deref())?;
        Ok((schema, engine.store.snapshot()?))
    } else {
        let snap = engine.store.snapshot()?;
        let schema = engine.get_table_schema_from_snap(&snap, table_id)?;
        schema.require_branchable()?;
        prepare_fence_pk(&schema)?;
        Ok((schema, snap))
    }
}

pub(super) fn collect_branch_delta(
    engine: &TableEngine,
    snap: &Snapshot,
    sel: &BranchSelector,
    table_id: TableId,
    target_pk: Option<&KeyScalar>,
    budget: BranchSearchBudget,
) -> Result<Arc<BranchDelta>> {
    let scan_start = match target_pk {
        Some(pk) => keys::row_pk_prefix(table_id, pk)?,
        None => keys::row_prefix(table_id)?,
    };
    let scan_end = keys::prefix_end(&scan_start);
    let view = View::open(snap, sel)?;
    engine
        .vector_registry
        .branch_deltas()
        .get_or_collect(DeltaCollectReq {
            snap,
            slab: engine.slab_port().as_ref(),
            view: &view,
            table_id,
            prefix: DeltaScanPrefix {
                start: &scan_start,
                end: scan_end.as_deref(),
            },
            budget,
            store: &engine.store,
        })
}

pub(super) fn find_vidx<'a>(schema: &'a TableSchema, name: &str) -> Result<&'a VectorIndexSpec> {
    schema
        .vector_indexes
        .iter()
        .find(|v| v.name == name)
        .ok_or(Error::InvalidArgument(
            "vector index not found in table".into(),
        ))
}

fn execute_multivec_branch_query(
    engine: &TableEngine,
    req: &MultiVectorQueryReq,
    sel: &BranchSelector,
    budget: BranchSearchBudget,
) -> Result<MultiVectorQueryResp> {
    req.validate()?;
    let (schema, snap) =
        open_branch_snapshot(engine, req.table_id, req.consistent_read, |_| Ok(None))?;
    let mv_spec = schema
        .multi_vector_indexes
        .iter()
        .find(|m| m.name == req.index_name)
        .ok_or(Error::InvalidArgument(
            "multi-vector index not found in table".into(),
        ))?;
    if req
        .query_vectors
        .iter()
        .any(|tok| tok.len() != mv_spec.dimensions as usize)
    {
        return Err(Error::InvalidArgument(
            "multi-vector query token dimension mismatches index".into(),
        ));
    }

    let delta = collect_branch_delta(engine, &snap, sel, req.table_id, None, budget)?;
    with_hybrid_scratch(|scratch| {
        let filter_stage = match &req.payload_filter {
            Some(predicate) => plan_payload_filter(engine, &snap, &schema, predicate)?,
            None => FilterStage::Unfiltered,
        };
        let mut heap: BinaryHeap<TopKEntry<true>> = BinaryHeap::with_capacity(req.top_k);
        let mut main_index_len = 0usize;

        if !filter_stage.is_empty_exact() {
            let shadowed_doc_ids = delta.shadowed_doc_ids(&snap, req.table_id)?;
            let (main_hits, index_len) = run_multivec_leg(
                &LegExecCtx {
                    engine,
                    snap: &snap,
                    table_id: req.table_id,
                },
                MultivecLegInput {
                    spec: mv_spec,
                    query_vectors: &req.query_vectors,
                    top_k: req.top_k,
                    shadowed: Some(&shadowed_doc_ids),
                },
                &filter_stage,
                scratch,
            )?;
            main_index_len = index_len;
            for (key, score) in main_hits {
                push_top_k(&mut heap, req.top_k, score, || key, || None);
            }
        }

        let mut delta_matched = 0u64;
        if !delta.live_rows.is_empty() {
            let q_refs: Vec<&[f32]> = req.query_vectors.iter().map(Vec::as_slice).collect();
            let payload_attrs = req
                .payload_filter
                .as_ref()
                .map(|_| delta.payload_attrs(&schema))
                .transpose()?;
            let mv_view = delta.multivec_view(mv_spec);
            for &live_idx in &mv_view.live_indices {
                if let (Some(pred), Some(attrs)) = (req.payload_filter.as_ref(), &payload_attrs)
                    && !matches_payload_pred(&attrs[live_idx], pred)
                {
                    continue;
                }
                let row = &delta.live_rows[live_idx];
                let doc_tokens = mv_view.tokens(&row.item).ok_or_else(|| {
                    Error::Corruption("branch MaxSim row missing indexed tokens".into())
                })?;
                delta_matched += 1;
                let d_refs: Vec<&[f32]> = doc_tokens.iter().map(Vec::as_slice).collect();
                let sim = vector::max_sim_metric_exact(&q_refs, &d_refs, mv_spec.metric)?;
                push_top_k(
                    &mut heap,
                    req.top_k,
                    sim,
                    || row.key.clone(),
                    || Some(live_idx),
                );
            }
        }

        let sorted = heap.into_sorted_vec();
        let mut items = Vec::with_capacity(sorted.len());
        for entry in sorted {
            let item = if !req.include_item {
                None
            } else if let Some(idx) = entry.payload {
                #[cfg(test)]
                DELTA_ITEM_CLONES.update(|count| count + 1);
                Some(delta.live_rows[idx].item.clone())
            } else {
                hydrate_main_row_optional(engine, &snap, req.table_id, &entry.key)?
            };
            items.push(VectorSearchHit {
                key: entry.key,
                item,
                score: entry.score,
            });
        }

        let plan = req.explain.then_some(QueryPlanInfo {
            execution_path: ExecutionPath::MultiVectorMaxSim,
            estimated_candidates: filter_stage
                .estimated_candidates()
                .unwrap_or(main_index_len as u64)
                .saturating_add(delta_matched),
            selectivity_bps: filter_stage.selectivity_bps(),
        });
        engine.record_vector_query(req.table_id);
        Ok(MultiVectorQueryResp { items, plan })
    })
}

pub(super) fn hydrate_main_row_optional(
    engine: &TableEngine,
    snap: &Snapshot,
    table_id: TableId,
    key: &TableKey,
) -> Result<Option<Item>> {
    let r_key = keys::row_key(table_id, key)?;
    engine.cold_runtime.perf().record_item_hydration_read();
    snap.get_with(&r_key, |raw| {
        (!row_is_expired(raw))
            .then(|| decode_row_from_snapshot(snap, engine.slab_port().as_ref(), raw))
            .transpose()
    })
    .map(Option::flatten)
}

pub(super) struct TopKEntry<const HIGHER_IS_BETTER: bool, P = Option<usize>> {
    pub score: f32,
    pub key: TableKey,
    pub payload: P,
}

impl<const HIGHER_IS_BETTER: bool, P> TopKEntry<HIGHER_IS_BETTER, P> {
    fn cmp_rank(&self, other: &Self) -> Ordering {
        score_ordering::<HIGHER_IS_BETTER>(self.score, other.score)
            .then_with(|| cmp_table_key(&self.key, &other.key))
    }
}

impl<const HIGHER_IS_BETTER: bool, P> PartialEq for TopKEntry<HIGHER_IS_BETTER, P> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp_rank(other) == Ordering::Equal
    }
}

impl<const HIGHER_IS_BETTER: bool, P> Eq for TopKEntry<HIGHER_IS_BETTER, P> {}

impl<const HIGHER_IS_BETTER: bool, P> PartialOrd for TopKEntry<HIGHER_IS_BETTER, P> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<const HIGHER_IS_BETTER: bool, P> Ord for TopKEntry<HIGHER_IS_BETTER, P> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_rank(other)
    }
}

#[inline]
fn score_ordering<const HIGHER_IS_BETTER: bool>(a: f32, b: f32) -> Ordering {
    if HIGHER_IS_BETTER {
        b.total_cmp(&a)
    } else {
        a.total_cmp(&b)
    }
}

pub(super) fn push_top_k<const HIGHER_IS_BETTER: bool, P>(
    heap: &mut BinaryHeap<TopKEntry<HIGHER_IS_BETTER, P>>,
    top_k: usize,
    score: f32,
    key: impl FnOnce() -> TableKey,
    payload: impl FnOnce() -> P,
) {
    if top_k == 0 {
        return;
    }
    if heap.len() < top_k {
        heap.push(TopKEntry {
            score,
            key: key(),
            payload: payload(),
        });
        return;
    }
    let Some(worst) = heap.peek() else {
        return;
    };
    let score_ord = score_ordering::<HIGHER_IS_BETTER>(score, worst.score);
    if score_ord.is_gt() {
        return;
    }
    let key = key();
    if score_ord
        .then_with(|| cmp_table_key(&key, &worst.key))
        .is_lt()
    {
        heap.pop();
        heap.push(TopKEntry {
            score,
            key,
            payload: payload(),
        });
    }
}

pub(super) fn cmp_table_key(a: &TableKey, b: &TableKey) -> Ordering {
    match (a.pk.encode_order_key(), b.pk.encode_order_key()) {
        (Ok(ap), Ok(bp)) => ap.cmp(&bp).then_with(|| match (&a.sk, &b.sk) {
            (Some(sa), Some(sb)) => match (sa.encode_order_key(), sb.encode_order_key()) {
                (Ok(sa_b), Ok(sb_b)) => sa_b.cmp(&sb_b),
                _ => Ordering::Equal,
            },
            (None, Some(_)) => Ordering::Less,
            (Some(_), None) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        }),
        _ => Ordering::Equal,
    }
}

pub(super) fn matches_payload_pred(
    attrs: &[(String, PayloadValue)],
    pred: &PayloadPredicate,
) -> bool {
    let find = |attribute: &str| attrs.iter().find(|(f, _)| f == attribute).map(|(_, v)| v);
    match pred {
        PayloadPredicate::Eq { attribute, value } => {
            find(attribute).is_some_and(|v| matches_payload_eq(v, value))
        }
        PayloadPredicate::In { attribute, values } => {
            find(attribute).is_some_and(|v| values.iter().any(|q| matches_payload_eq(v, q)))
        }
        PayloadPredicate::Range {
            attribute,
            min,
            max,
        } => matches_range(find(attribute), *min, true, *max, true),
        PayloadPredicate::RangeBounds {
            attribute,
            min,
            min_inclusive,
            max,
            max_inclusive,
        } => matches_range(
            find(attribute),
            *min,
            *min_inclusive,
            *max,
            *max_inclusive,
        ),
        PayloadPredicate::BoolEq { attribute, value } => {
            find(attribute).is_some_and(|v| matches!(v, PayloadValue::Bool(b) if b == value))
        }
        PayloadPredicate::TagContainsAny { attribute, tags } => find(attribute).is_some_and(|v| {
            matches!(v, PayloadValue::TagSet(doc_tags) if doc_tags.iter().any(|t| tags.contains(t)))
        }),
        PayloadPredicate::TagContainsAll { attribute, tags } => find(attribute).is_some_and(|v| {
            matches!(v, PayloadValue::TagSet(doc_tags) if tags.iter().all(|t| doc_tags.contains(t)))
        }),
        PayloadPredicate::And(children) => {
            children.iter().all(|c| matches_payload_pred(attrs, c))
        }
        PayloadPredicate::Or(children) => {
            children.iter().any(|c| matches_payload_pred(attrs, c))
        }
    }
}

fn matches_range(
    value: Option<&PayloadValue>,
    min: Option<f64>,
    min_inclusive: bool,
    max: Option<f64>,
    max_inclusive: bool,
) -> bool {
    value.and_then(PayloadValue::as_f64).is_some_and(|n| {
        let lo_ok = min.is_none_or(|lo| if min_inclusive { n >= lo } else { n > lo });
        let hi_ok = max.is_none_or(|hi| if max_inclusive { n <= hi } else { n < hi });
        lo_ok && hi_ok
    })
}
