//! Phase 1 protocol pre-checks, epoch validation, and failure collection for mutation batches.

use super::{
    super::{Action, Job, Outcome, Reply, Runtime},
    PreparedContext, PreparedMutations, PreparedStage,
};
use model::{
    Error, Result,
    io::{self, Class, trace},
};
use volume::{
    fault::{WritePhase, must_fence},
    journal::approval::{BatchItems, BatchOutcomes, BatchPublication, MAX_BATCH, Receipt},
};

impl Runtime {
    pub(super) fn prepare_mutations(
        &self,
        items: BatchItems<(Receipt, Job)>,
        publication: &BatchPublication<'_>,
        replies: &mut [Option<Reply>; MAX_BATCH],
    ) -> PreparedMutations {
        let mut prepared = PreparedMutations {
            count: items.len(),
            receipts: [None; MAX_BATCH],
            outcomes: std::array::from_fn(|_| None),
            stages: std::array::from_fn(|_| None),
            contexts: std::array::from_fn(|_| None),
            survivor_indices: [0usize; MAX_BATCH],
            survivor_count: 0,
            batch_class: Class::Block,
        };

        let grouped = items.len() > 1;
        for (idx, (receipt, job)) in items.into_iter().enumerate() {
            prepared.receipts[idx] = Some(receipt);
            replies[idx] = Some(job.reply);
            drop(job.queued);
            let class = job.action.class();
            let result = io::with_class(class, || {
                trace::with_trace(job.trace, || {
                    if grouped
                        && matches!(&job.action, Action::TableKvBatch(_, batch, _) if batch.cut_guard.is_some())
                    {
                        return Err(Error::Conflict(
                            "stack cut requires a settled approval batch".into(),
                        ));
                    }
                    self.prepare_mutation_action(job.action, publication, prepared.survivor_count)
                })
            });
            match result {
                Ok((stage, ctx)) => {
                    let s_idx = prepared.survivor_count;
                    if s_idx == 0 {
                        prepared.batch_class = class;
                    }
                    prepared.stages[s_idx] = Some(stage);
                    prepared.contexts[s_idx] = Some(ctx);
                    prepared.survivor_indices[s_idx] = idx;
                    prepared.survivor_count += 1;
                }
                Err(error) => {
                    // Prepare runs before the lane publication is attempted: fence now,
                    // before any survivor publishes, only when the fence policy says so.
                    if must_fence(&error, WritePhase::Admission) {
                        publication.fence_admission(&error);
                    }
                    prepared.outcomes[idx] = Some(Err(error));
                }
            }
        }

        prepared
    }

    fn prepare_mutation_action(
        &self,
        action: Action,
        publication: &BatchPublication<'_>,
        survivor_count: usize,
    ) -> Result<(PreparedStage, PreparedContext)> {
        let pool = &self.bound.pool;
        let shared = &self.bound.shared;
        match action {
            Action::Block(owner, mutation) => mutation
                .prepare_batch(&owner, &shared.block, publication)
                .map(|(stage, ctx)| {
                    (
                        PreparedStage::Block(stage),
                        PreparedContext::Block(owner, ctx),
                    )
                }),
            Action::Files(files, mutation, check, allow_fallback) => mutation
                .prepare_batch_with_fallback(
                    pool,
                    &files,
                    &shared.files,
                    publication,
                    check,
                    allow_fallback,
                )
                .map(|(stage, ctx)| {
                    (
                        PreparedStage::Files(Box::new(stage)),
                        PreparedContext::Files(ctx),
                    )
                }),
            Action::Put(mutation, epoch) => mutation
                .prepare_batch(pool, &shared.objects, publication, survivor_count, epoch)
                .map(|(stage, ctx)| {
                    (
                        PreparedStage::Put(Box::new(stage)),
                        PreparedContext::Put(Box::new(ctx)),
                    )
                }),
            Action::Merge(stage) => Ok((PreparedStage::Merge(stage), PreparedContext::Merge)),
            Action::TableKvBatch(table_id, batch, applied) => {
                crate::approval::table_kv::prepare_batch(&pool.store, table_id, batch, applied).map(
                    |(stage, ctx)| {
                        (
                            PreparedStage::TableKv(Box::new(stage)),
                            PreparedContext::TableKv(ctx),
                        )
                    },
                )
            }
            _ => Err(Error::Corruption(
                "approval command and reservation differ".into(),
            )),
        }
    }
}

pub(super) fn fail_all_mutations(
    items: BatchItems<(Receipt, Job)>,
    replies: &mut [Option<Reply>; MAX_BATCH],
    error: &Error,
) -> BatchOutcomes<Outcome> {
    let mut batch_outcomes = BatchOutcomes::new();
    for (idx, (receipt, job)) in items.into_iter().enumerate() {
        replies[idx] = Some(job.reply);
        drop(job.queued);
        batch_outcomes.push((receipt, Err(error.duplicate())));
    }
    batch_outcomes
}
