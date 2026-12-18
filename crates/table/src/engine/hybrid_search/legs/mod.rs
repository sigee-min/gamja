//! Typed search execution stages for payload pre-filtering,
//! dense SPFresh + `vec_delta`, sparse Block-Max WAND, and ColBERT `MaxSim`.

mod dense;
mod sparse;

use super::fusion::{FilterConstraint, FilterStage, PayloadFilterState};
use crate::engine::{TableEngine, hybrid::codec::validate_payload_predicate};
use contracts::table::{PayloadPredicate, TableSchema};
pub(super) use dense::{run_branch_dense_leg, run_dense_leg};
use model::Result;
pub(in crate::engine) use sparse::prepare_sparse_query_terms;
pub(super) use sparse::{run_multivec_leg, run_sparse_leg};
use std::sync::Arc;
use vector::{FilterExecutionPlan, OptimizerConfig};
use volume::Snapshot;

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
    let constraint = match planned.plan {
        FilterExecutionPlan::PreFilterExact => {
            FilterConstraint::ExactIds(planned.into_sorted_ids())
        }
        FilterExecutionPlan::PostFilterIvfBitmap => {
            FilterConstraint::Bitmap(Arc::new(planned.into_bitset()))
        }
    };
    Ok(FilterStage::Filtered(PayloadFilterState {
        cache: p_cache,
        constraint,
        estimated_candidates,
        selectivity_bps,
    }))
}
