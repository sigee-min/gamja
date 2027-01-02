//! Bounded Top-K SPFresh search with RaBitQ 1-bit -> 4-bit FastScan cascade,
//! version deduplication, and provable error-bound early-stopping rerank.

#![forbid(unsafe_code)]

mod exec;
mod parallel;
mod scratch;

use super::PostingListId;
use crate::{Error, Result};

pub use exec::{SpfreshSearchCtx, search_planned, search_spfresh};
pub use scratch::{SearchHit, SearchParams, SearchScratch};
pub(crate) use scratch::{bounded_candidate_cap, heap_bytes, vec_bytes};

const SMALL_FILTER_LIMIT: usize = 4;

enum CandidateFilter {
    Small([PostingListId; SMALL_FILTER_LIMIT], usize),
    Large(model::IntHashSet<PostingListId>),
}

impl CandidateFilter {
    fn from_slice(ids: &[PostingListId]) -> Self {
        if ids.len() > SMALL_FILTER_LIMIT {
            return Self::Large(ids.iter().copied().collect());
        }
        let mut buf = [0; SMALL_FILTER_LIMIT];
        let mut len = 0;
        for &id in ids {
            if !buf[..len].contains(&id) {
                buf[len] = id;
                len += 1;
            }
        }
        Self::Small(buf, len)
    }

    fn len(&self) -> usize {
        match self {
            Self::Small(_, len) => *len,
            Self::Large(ids) => ids.len(),
        }
    }

    fn remove(&mut self, id: PostingListId) -> bool {
        match self {
            Self::Small(_, 0) => false,
            Self::Small(ids, len) => {
                let Some(pos) = ids[..*len].iter().position(|&x| x == id) else {
                    return false;
                };
                *len -= 1;
                ids[pos] = ids[*len];
                true
            }
            Self::Large(ids) => !ids.is_empty() && ids.remove(&id),
        }
    }
}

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
        let mut remaining = self.candidate_lists.map(CandidateFilter::from_slice);
        let max_eligible = match remaining.as_ref() {
            Some(ids) if ids.len() == 0 => return Ok(plan),
            Some(ids) => ids.len(),
            None => dir.entries.len(),
        };
        let mut distances = Vec::new();
        dir.select_probes(
            self.query,
            self.params.nprobe,
            max_eligible,
            &mut distances,
            |id| remaining.as_mut().is_none_or(|ids| ids.remove(id)),
        );
        if remaining.is_some_and(|ids| ids.len() != 0) {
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
