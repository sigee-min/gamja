use contracts::table::TransactWriteAction;
use s3s::S3Result;

use super::{
    quota_stripes::{MAX_QUOTA_CAS_RETRIES, build_stripe_add_action, sum_stripes},
    records::*,
};

/// Result of a durable crash-safe quota refund.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RefundOutcome {
    /// This call finalized (deleted/mutated) the target record.
    Completed,
    /// Another concurrent cleaner already finalized the target record.
    AlreadyFinalized,
}

/// Durable record whose quota refund may span multiple `TransactWrite` chunks.
///
/// Every intermediate chunk atomically decrements quota stripes and persists
/// updated [`super::RefundProgress`] on the owning record via a CAS (`rev`)
/// condition. The final chunk atomically decrements any remaining stripes and
/// executes the finalization mutations conditioned on the latest `rev`.
pub(super) trait RefundTarget {
    fn remaining(&self) -> (u64, u64);
    fn finalize_action_count(&self) -> usize;
    fn checkpoint_action(
        &self,
        drained_slots: u64,
        drained_bytes: u64,
    ) -> S3Result<(TransactWriteAction, model::ChunkId)>;
    fn apply_checkpoint(
        &mut self,
        drained_slots: u64,
        drained_bytes: u64,
        next_rev: model::ChunkId,
    );
    fn finalize_actions(&self) -> S3Result<Vec<TransactWriteAction>>;
    fn reload(&mut self) -> S3Result<bool>;
    fn release_in_memory_quota(&self) -> bool {
        true
    }
}

fn plan_refund_stripes(
    stripes: &[(u64, u64); QUOTA_STRIPES],
    mut need_slots: u64,
    mut need_bytes: u64,
) -> Vec<(usize, u64, u64)> {
    let mut order: Vec<usize> = (0..QUOTA_STRIPES).collect();
    order.sort_unstable_by(|&a, &b| {
        stripes[b]
            .1
            .cmp(&stripes[a].1)
            .then_with(|| stripes[b].0.cmp(&stripes[a].0))
    });
    let mut plan = Vec::new();
    for idx in order {
        if need_slots == 0 && need_bytes == 0 {
            break;
        }
        let take_s = stripes[idx].0.min(need_slots);
        let take_b = stripes[idx].1.min(need_bytes);
        if take_s > 0 || take_b > 0 {
            plan.push((idx, take_s, take_b));
            need_slots -= take_s;
            need_bytes -= take_b;
        }
    }
    plan
}

pub(super) fn refund_with_tx_limit<T: RefundTarget>(
    state: &crate::server::State,
    target: &mut T,
    max_tx_items: usize,
) -> S3Result<RefundOutcome> {
    let max_iterations = MAX_QUOTA_CAS_RETRIES + QUOTA_STRIPES * 2;
    let mut conflicts = 0usize;

    for _ in 0..max_iterations {
        if conflicts >= MAX_QUOTA_CAS_RETRIES {
            break;
        }
        let (rem_slots, rem_bytes) = target.remaining();
        let extra_len = target.finalize_action_count();
        if extra_len > max_tx_items {
            return Err(s3s::s3_error!(InternalError));
        }
        let max_stripe_ops_with_extra = max_tx_items - extra_len;

        let plan = if rem_slots == 0 && rem_bytes == 0 {
            Vec::new()
        } else {
            let stripes = read_quota_stripes(&state.s3_tables).map_err(error)?;
            let (total_slots, total_bytes) = sum_stripes(&stripes);
            if total_slots < rem_slots || total_bytes < rem_bytes {
                // A concurrent cleaner may have already refunded or finalized this record
                // after we loaded it and before we read the stripes. Reload to distinguish
                // stale in-memory state from a genuine quota underflow.
                if !target.reload()? {
                    return Ok(RefundOutcome::AlreadyFinalized);
                }
                if target.remaining() != (rem_slots, rem_bytes) {
                    conflicts = 0;
                    continue;
                }
                return Err(s3s::s3_error!(
                    InternalError,
                    "Native multipart quota underflow"
                ));
            }
            plan_refund_stripes(&stripes, rem_slots, rem_bytes)
        };

        let (entries, checkpoint, tail_actions) = if plan.len() > max_stripe_ops_with_extra {
            if max_tx_items < 2 {
                return Err(s3s::s3_error!(InternalError));
            }
            let max_chunk_stripes = max_tx_items - 1;
            let leave_for_final = usize::from(max_stripe_ops_with_extra > 0);
            let chunk_len = max_chunk_stripes
                .min(plan.len().saturating_sub(leave_for_final))
                .max(1);
            let chunk = &plan[..chunk_len];
            let drained_s: u64 = chunk.iter().map(|&(_, s, _)| s).sum();
            let drained_b: u64 = chunk.iter().map(|&(_, _, b)| b).sum();
            let (checkpoint_action, next_rev) = target.checkpoint_action(drained_s, drained_b)?;
            (
                chunk,
                Some((drained_s, drained_b, next_rev)),
                vec![checkpoint_action],
            )
        } else {
            (&plan[..], None, target.finalize_actions()?)
        };

        let mut drained_b = 0u64;
        let mut actions = Vec::with_capacity(entries.len() + tail_actions.len());
        for &(idx, s, b) in entries {
            actions.push(build_stripe_add_action(
                state.s3_tables.multipart,
                idx,
                -(s as i128),
                -(b as i128),
                None,
                None,
            ));
            drained_b += b;
        }
        actions.extend(tail_actions);
        debug_assert!(actions.len() <= max_tx_items);

        let _durable_op = state.quota.begin_durable_op();
        match transact(state, actions) {
            Ok(()) => {
                if let Some((drained_s, drained_b, next_rev)) = checkpoint {
                    target.apply_checkpoint(drained_s, drained_b, next_rev);
                    if target.release_in_memory_quota() && drained_b > 0 {
                        state.quota.release_durable(drained_b);
                    }
                    conflicts = 0;
                    continue;
                }
                if target.release_in_memory_quota() && drained_b > 0 {
                    state.quota.release_durable(drained_b);
                }
                return Ok(RefundOutcome::Completed);
            }
            Err(model::Error::Conflict(_)) => {
                if !target.reload()? {
                    return Ok(RefundOutcome::AlreadyFinalized);
                }
                if target.remaining() != (rem_slots, rem_bytes) {
                    conflicts = 0;
                } else {
                    conflicts += 1;
                }
                continue;
            }
            Err(failure) => return Err(error(failure)),
        }
    }

    Err(s3s::s3_error!(OperationAborted))
}
