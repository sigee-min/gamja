//! Branch-aware three-set vector search (Dense, Hybrid, and ColBERT Multi-Vector):
//! - Set 1: main ANN / Block-Max WAND / MultiVector index excluding shadowed keys.
//! - Set 2: branch overlay rows (scored exactly; tombstones mask base/ancestors).
//! - Set 3: main drift since base via generation-ordered `\x82branch_hgen/` + `\x82branch_hist/` pre-images.
//! - Fails closed with [`BranchSearchTooLarge`] when `overlay + drift` exceeds [`MAX_EXACT_ROWS`].

pub(in crate::engine) mod delta;
pub(in crate::engine) mod dense;
mod predicate;
pub(in crate::engine) mod sparse;

pub(crate) use delta::BranchDeltaCache;

use self::delta::{BranchDelta, DeltaCollectReq, DeltaScanPrefix};
use crate::{
    engine::{
        TableEngine, branch_view::non_main_selector,
        hybrid_search::fusion::hydrate_main_row_optional, vector_search::cmp_table_key,
    },
    keys,
};
use branch::View;
use contracts::{
    branch::BranchSelector,
    table::{
        HybridQueryReq, HybridQueryResp, KeyScalar, MultiVectorQueryReq, MultiVectorQueryResp,
        PayloadPredicate, TableBranchContext, TableId, TableKey, TableSchema, VectorQueryReq,
        VectorQueryResp,
    },
};
use model::{Error, Result};
use std::{cmp::Ordering, collections::BinaryHeap, fmt, sync::Arc};
use volume::Snapshot;

/// Maximum number of changed rows (`overlay + drift`) scored exactly in branch vector search.
pub(super) const MAX_EXACT_ROWS: usize = 100_000;

/// Maximum number of bounded candidate-expansion re-queries against main's dense ANN index.
pub(super) const MAX_MAIN_REQUERIES: usize = 4;

/// Fail-closed error returned when a branch's exact-scoring set (`overlay + drift`)
/// exceeds [`MAX_EXACT_ROWS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BranchSearchTooLarge {
    pub(super) exact_rows: usize,
    pub(super) max_exact_rows: usize,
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

impl TableEngine {
    pub fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<VectorQueryResp> {
        match non_main_selector(ctx) {
            None => self.vector_query_impl(req),
            Some(sel) => dense::execute_dense_branch_query(self, req, &sel),
        }
    }

    pub fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<HybridQueryResp> {
        let sel = non_main_selector(ctx);
        self.execute_hybrid_query(req, sel.as_ref())
    }

    pub fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<MultiVectorQueryResp> {
        let sel = non_main_selector(ctx);
        self.execute_multi_vector_query(req, sel.as_ref())
    }
}

pub(in crate::engine) fn collect_branch_delta(
    engine: &TableEngine,
    snap: &Snapshot,
    sel: &BranchSelector,
    table_id: TableId,
    target_pk: Option<&KeyScalar>,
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
    let mut prepared = predicate::PreparedPredicate::compile(pred);
    Ok(Some(
        attrs
            .iter()
            .map(|row_attrs| prepared.matches(row_attrs))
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
