//! Typed search execution stages for payload pre-filtering,
//! dense SPFresh + `vec_delta`, sparse Block-Max WAND, and ColBERT `MaxSim`.

mod dense;
mod sparse;

pub(crate) use dense::{DensePrefilterRequest, score_dense_prefilter_exact_for_ids};

use super::fusion::{FilterConstraint, FilterStage, PayloadFilterState};
use crate::engine::{TableEngine, hybrid::codec::validate_payload_predicate};
use contracts::table::{PayloadPredicate, TableId, TableSchema};
pub(super) use dense::{DenseLegInput, run_dense_leg};
use model::Result;
pub(in crate::engine) use sparse::{MultivecLegInput, run_multivec_leg};
pub(super) use sparse::{SparseLegInput, run_sparse_leg};
use std::sync::Arc;
use vector::{FilterExecutionPlan, OptimizerConfig, PlannedFilter};
use volume::Snapshot;

pub(in crate::engine) struct LegExecCtx<'a> {
    pub(in crate::engine) engine: &'a TableEngine,
    pub(in crate::engine) snap: &'a Snapshot,
    pub(in crate::engine) table_id: TableId,
}

pub(crate) fn plan_payload_filter(
    engine: &TableEngine,
    snap: &Snapshot,
    schema: &TableSchema,
    predicate: &PayloadPredicate,
) -> Result<FilterStage> {
    validate_payload_predicate(predicate, schema)?;
    let (p_cache, planned) = engine.with_payload_index(snap, schema, |index| {
        vector::plan_filter(index, predicate, OptimizerConfig::default())
    })?;
    let selectivity_bps = planned.selectivity_bps.min(10_000) as u16;
    let estimated_candidates = planned.matched_count as u64;
    let constraint = constraint_from_plan(planned);
    Ok(FilterStage::Filtered(PayloadFilterState {
        cache: p_cache,
        constraint,
        estimated_candidates,
        selectivity_bps,
    }))
}

fn constraint_from_plan(planned: PlannedFilter) -> FilterConstraint {
    match planned.plan {
        FilterExecutionPlan::PreFilterExact => {
            FilterConstraint::ExactIds(planned.into_sorted_ids())
        }
        FilterExecutionPlan::PostFilterIvfBitmap => {
            FilterConstraint::Bitmap(Arc::new(planned.into_bitset()))
        }
    }
}
