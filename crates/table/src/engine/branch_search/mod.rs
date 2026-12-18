//! Branch-aware three-set vector search (Dense, Hybrid, and ColBERT Multi-Vector):
//! - Set 1: main ANN / Block-Max WAND / MultiVector index excluding shadowed keys.
//! - Set 2: branch overlay rows (scored exactly; tombstones mask base/ancestors).
//! - Set 3: main drift since base via generation-ordered `\x82branch_hgen/` + `\x82branch_hist/` pre-images.
//! - Fails closed with [`BranchSearchTooLarge`] when `overlay + drift` exceeds [`BranchSearchBudget`].

pub(in crate::engine) mod delta;
pub(in crate::engine) mod dense;
pub(in crate::engine) mod sparse;
#[cfg(test)]
mod tests;

pub(crate) use delta::BranchDeltaCache;
pub use sparse::BranchBm25Stats;

use self::delta::{BranchDelta, DeltaCollectReq, DeltaScanPrefix};
use crate::{
    engine::{
        TableEngine,
        branch_view::{is_main_latest_context, selector_from_context},
        hybrid_search::fusion::hydrate_main_row_optional,
        vector_search::cmp_table_key,
    },
    keys,
};
use branch::{View, is_main_latest_selector};
use contracts::{
    branch::BranchSelector,
    table::{
        HybridQueryReq, HybridQueryResp, KeyScalar, MultiVectorQueryReq, MultiVectorQueryResp,
        PayloadPredicate, PayloadValue, TableBranchContext, TableId, TableKey, TableSchema,
        VectorQueryReq, VectorQueryResp,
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
    pub(in crate::engine) static DELTA_ITEM_CLONES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn non_main_branch_selector(ctx: Option<&TableBranchContext>) -> Option<BranchSelector> {
    (!is_main_latest_context(ctx)).then(|| ctx.map(selector_from_context).unwrap_or_default())
}

impl TableEngine {
    pub fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<VectorQueryResp> {
        self.vector_query_selector(req, non_main_branch_selector(ctx).as_ref())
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
        self.hybrid_query_selector(req, non_main_branch_selector(ctx).as_ref())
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
        self.execute_hybrid_query(req, Some((sel, budget)))
    }

    pub fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<MultiVectorQueryResp> {
        self.multi_vector_query_selector(req, non_main_branch_selector(ctx).as_ref())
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
        self.execute_multi_vector_query(req, Some((sel, budget)))
    }
}

pub(in crate::engine) fn collect_branch_delta(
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

pub(in crate::engine) fn build_delta_payload_mask(
    delta: &BranchDelta,
    schema: &TableSchema,
    predicate: Option<&PayloadPredicate>,
) -> Result<Option<Vec<bool>>> {
    let Some(pred) = predicate else {
        return Ok(None);
    };
    if delta.live_rows.is_empty() {
        return Ok(Some(Vec::new()));
    }
    let attrs = delta.payload_attrs(schema)?;
    Ok(Some(
        attrs
            .iter()
            .map(|row_attrs| matches_payload_pred(row_attrs, pred))
            .collect(),
    ))
}

pub(in crate::engine) struct TopKEntry<const HIGHER_IS_BETTER: bool, P = Option<usize>> {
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

pub(in crate::engine) fn push_top_k<const HIGHER_IS_BETTER: bool, P>(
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

pub(in crate::engine) fn matches_payload_pred(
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
