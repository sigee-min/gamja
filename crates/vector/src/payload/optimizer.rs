//! Cost-based query plan optimizer selecting between exact pre-filtering
//! (`PreFilterExact`) and IVF/SPFresh bitmap post-filtering (`PostFilterIvfBitmap`).

#![forbid(unsafe_code)]

use super::{DocBitset, DocIdSet, PayloadIndex, PayloadPredicate};
use crate::{Error, Result};

/// Execution strategy chosen by the cost-based payload filter optimizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterExecutionPlan {
    /// Low selectivity / small candidate set: scan exact matching doc IDs directly.
    PreFilterExact,
    /// High selectivity / large candidate set: probe IVF/SPFresh with O(1) bitmap filtering.
    PostFilterIvfBitmap,
}

/// Threshold configuration controlling [`plan_filter`] strategy selection.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OptimizerConfig {
    /// Selectivity fraction (`matched / total_docs`) strictly below which `PreFilterExact` wins.
    pub prefilter_selectivity_threshold: f64,
    /// Absolute matched document count at or below which `PreFilterExact` wins regardless of fraction.
    pub prefilter_max_docs: usize,
}

impl Default for OptimizerConfig {
    fn default() -> Self {
        Self {
            prefilter_selectivity_threshold: 0.05,
            prefilter_max_docs: 256,
        }
    }
}

impl OptimizerConfig {
    /// Validates threshold bounds fail-closed.
    pub fn validate(&self) -> Result<()> {
        if !self.prefilter_selectivity_threshold.is_finite()
            || !(0.0..=1.0).contains(&self.prefilter_selectivity_threshold)
        {
            return Err(Error::InvalidArgument(
                "prefilter_selectivity_threshold must be in 0.0..=1.0".into(),
            ));
        }
        Ok(())
    }
}

/// Optimizer output containing the chosen execution plan, selectivity metrics, and matching docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedFilter {
    pub plan: FilterExecutionPlan,
    pub matched_count: usize,
    pub total_docs: usize,
    pub selectivity_bps: u32,
    pub matches: DocIdSet,
}

impl PlannedFilter {
    /// Materializes matching document IDs as a dense [`DocBitset`].
    pub fn into_bitset(self) -> DocBitset {
        self.matches.into_bitset()
    }

    /// Returns matching document IDs as a sorted `Vec<u32>`.
    pub fn to_sorted_ids(&self) -> Vec<u32> {
        self.matches.to_sorted_vec()
    }

    /// Consumes the plan, reusing its sorted document ID buffer when present.
    pub fn into_sorted_ids(self) -> Vec<u32> {
        self.matches.into_sorted_vec()
    }
}

/// Evaluates `predicate` against `index`, computes selectivity (`matched / total_docs`),
/// and selects [`FilterExecutionPlan::PreFilterExact`] vs [`FilterExecutionPlan::PostFilterIvfBitmap`].
pub fn plan_filter(
    index: &PayloadIndex,
    predicate: &PayloadPredicate,
    config: OptimizerConfig,
) -> Result<PlannedFilter> {
    config.validate()?;
    let matches = index.evaluate(predicate)?;
    Ok(plan_matches(matches, index.total_docs(), config))
}

fn plan_matches(matches: DocIdSet, total_docs: usize, config: OptimizerConfig) -> PlannedFilter {
    let matched_count = matches.len();
    let selectivity = if total_docs == 0 {
        0.0
    } else {
        (matched_count as f64) / (total_docs as f64)
    };
    let selectivity_bps = ((selectivity * 10_000.0).round().clamp(0.0, 10_000.0)) as u32;

    let plan = if total_docs == 0
        || matched_count <= config.prefilter_max_docs
        || selectivity < config.prefilter_selectivity_threshold
    {
        FilterExecutionPlan::PreFilterExact
    } else {
        FilterExecutionPlan::PostFilterIvfBitmap
    };

    let normalized_matches = match plan {
        FilterExecutionPlan::PreFilterExact => DocIdSet::Sorted(matches.into_sorted_vec()),
        FilterExecutionPlan::PostFilterIvfBitmap => DocIdSet::Bitset(matches.into_bitset()),
    };

    PlannedFilter {
        plan,
        matched_count,
        total_docs,
        selectivity_bps,
        matches: normalized_matches,
    }
}

