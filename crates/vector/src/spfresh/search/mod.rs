//! Bounded Top-K SPFresh search with RaBitQ 1-bit -> 4-bit FastScan cascade,
//! version deduplication, and provable error-bound early-stopping rerank.

#![forbid(unsafe_code)]

mod exec;
mod parallel;
mod scratch;

use super::PostingListId;
use crate::{Error, Result};

pub use exec::{
    SpfreshSearchCtx, search_planned, search_spfresh, search_spfresh_cascade,
    search_spfresh_with_cascade, search_spfresh_with_rerank,
};
pub use scratch::{
    MAX_RERANK_BUFFER_BYTES, MAX_RERANK_CANDIDATES, SearchHit, SearchParams, SearchScratch,
};
pub(crate) use scratch::{bounded_candidate_cap, prepare_rerank_buffers};

/// A validated query bound to an immutable directory (including its metric
/// and revision). Callers can prefetch the IDs but cannot substitute a filter.
pub struct ProbePlan<'a> {
    pub(super) ctx: SpfreshSearchCtx<'a>,
    ids: std::borrow::Cow<'a, [PostingListId]>,
}

impl ProbePlan<'_> {
    /// Probe order is ascending distance, then ascending list ID.
    pub fn list_ids(&self) -> &[PostingListId] {
        &self.ids
    }
}

impl<'a> SpfreshSearchCtx<'a> {
    /// Resolve the candidate set once, before any posting I/O.
    pub fn plan(self) -> Result<ProbePlan<'a>> {
        let dir = self.dir;
        dir.config.validate()?;
        if self.query.len() != dir.config.dim {
            return Err(Error::InvalidArgument("query dimension mismatch".into()));
        }
        let mut plan = ProbePlan {
            ctx: self,
            ids: Default::default(),
        };
        if self.params.k == 0 || dir.entries.is_empty() {
            return Ok(plan);
        }
        if self.params.nprobe == 0 || self.params.oversample == 0 {
            return Err(Error::InvalidArgument(
                "nprobe and oversample must be >= 1".into(),
            ));
        }
        let mut remaining = self
            .candidate_lists
            .map(|ids| ids.iter().copied().collect::<model::IntHashSet<_>>());
        if remaining.as_ref().is_some_and(|ids| ids.is_empty()) {
            return Ok(plan);
        }
        let max_eligible = remaining
            .as_ref()
            .map_or(dir.entries.len(), model::IntHashSet::len);
        let mut distances = Vec::new();
        dir.select_probes(
            self.query,
            self.params.nprobe,
            max_eligible,
            &mut distances,
            |id| remaining.as_mut().is_none_or(|ids| ids.remove(&id)),
        );
        if remaining.is_some_and(|ids| !ids.is_empty()) {
            return Err(Error::InvalidArgument(
                "candidate posting list id not found in directory".into(),
            ));
        }
        plan.ids = distances
            .into_iter()
            .map(|(_, id)| id)
            .collect::<Vec<_>>()
            .into();
        Ok(plan)
    }
}

/// Owned counterpart for requests that wait in the fusion queue. The
/// submitting call keeps the original directory alive until completion.
pub(super) struct QueuedPlan {
    directory: usize,
    revision: u64,
    metric: crate::DistanceMetric,
    query: Vec<f32>,
    params: SearchParams,
    candidates: Option<Vec<PostingListId>>,
    ids: Vec<PostingListId>,
}

impl From<ProbePlan<'_>> for QueuedPlan {
    fn from(plan: ProbePlan<'_>) -> Self {
        let ctx = plan.ctx;
        Self {
            directory: std::ptr::from_ref(ctx.dir).addr(),
            revision: ctx.dir.global_version,
            metric: ctx.dir.config.metric,
            query: ctx.query.to_vec(),
            params: ctx.params,
            candidates: ctx.candidate_lists.map(<[_]>::to_vec),
            ids: plan.ids.into_owned(),
        }
    }
}

impl QueuedPlan {
    pub(super) fn bind<'a>(&'a self, dir: &'a super::CentroidDirectory) -> Result<ProbePlan<'a>> {
        let ctx = SpfreshSearchCtx {
            dir,
            query: &self.query,
            params: self.params,
            candidate_lists: self.candidates.as_deref(),
        };
        // Independent indexes can have equal revision numbers.
        if self.directory != std::ptr::from_ref(dir).addr()
            || self.revision != dir.global_version
            || self.metric != dir.config.metric
        {
            return ctx.plan();
        }
        Ok(ProbePlan {
            ctx,
            ids: (&self.ids[..]).into(),
        })
    }
}
