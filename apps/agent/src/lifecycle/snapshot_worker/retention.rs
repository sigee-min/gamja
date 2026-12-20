#![forbid(unsafe_code)]
//! Schedule due-window evaluation, durable run-state watermarks, and retention pruning.

use super::{
    AgentSnapshotRuntime, ScheduleEvalContext, SnapshotTickReport, exec::SnapshotCaptureLimits,
};
use crate::lifecycle::dataset::{
    SCHEDULED_SNAPSHOT_SEALED_BY, ScheduleIdentity, to_pool_schedule_policy,
};
use contracts::storage::KvBatchOp;
use model::{Error, Result, binary::read_u64_be};
use pool::{SnapshotRecord, SnapshotScheduleEvaluator, SnapshotSchedulePolicy, WormLockStore};

const SNAP_SCHED_STATE_VERSION_MS: u8 = 2;
const SNAP_SCHED_STATE_LEN: usize = 1 + 8 + 8;

/// Durable per-schedule last-run watermark preventing duplicate runs across restarts/failovers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScheduleRunState {
    last_run_ms: u64,
    last_window_start_ms: u64,
}

impl AgentSnapshotRuntime {
    pub(super) fn evaluate_schedule_target_with_limits(
        &self,
        ctx: &ScheduleEvalContext<'_>,
        report: &mut SnapshotTickReport,
        limits: SnapshotCaptureLimits,
    ) -> Result<()> {
        report.schedules_evaluated += 1;
        let identity = ScheduleIdentity::new(&ctx.schedule.schedule_id, ctx.target.dataset_id);
        let principal = identity.principal_id();
        let interval_ms = ctx.schedule.interval_secs.saturating_mul(1000).max(1);
        let window_start_ms = ctx.now_ms - (ctx.now_ms % interval_ms);
        let durable_state = self.load_run_state(ctx.target.dataset_id, &identity)?;

        let mut records: Vec<SnapshotRecord> = ctx
            .existing_locks
            .iter()
            .filter(|lock| {
                lock.sealed_by == SCHEDULED_SNAPSHOT_SEALED_BY
                    && lock.target.principal_id == principal
            })
            .map(|lock| SnapshotRecord {
                snapshot_id: lock.lock_id.clone(),
                dataset_id: ctx.target.dataset_id.0,
                created_at_ms: lock.sealed_at_ms,
                generation: lock.target.base_generation,
                size_bytes: 0,
            })
            .collect();

        let policy = to_pool_schedule_policy(ctx.schedule, ctx.target.dataset_id);
        let effective_last_ms = [
            ctx.schedule.last_run_ms,
            durable_state.map(|s| s.last_run_ms),
            records.iter().map(|r| r.created_at_ms).max(),
        ]
        .into_iter()
        .flatten()
        .max();

        let (due, _) = SnapshotScheduleEvaluator::is_due(&policy, effective_last_ms, ctx.now_ms)?;
        let snap_id = identity.snapshot_id(window_start_ms);
        let already_ran_window = durable_state
            .is_some_and(|s| s.last_window_start_ms == window_start_ms)
            || records.iter().any(|r| r.snapshot_id == snap_id);

        if due && !already_ran_window {
            match self.create_scheduled_snapshot_with_limits(ctx, &snap_id, &principal, limits) {
                Ok(Some(created)) => {
                    self.save_run_state(
                        ctx.target.dataset_id,
                        &identity,
                        ScheduleRunState {
                            last_run_ms: ctx.now_ms,
                            last_window_start_ms: window_start_ms,
                        },
                    )?;
                    records.push(SnapshotRecord {
                        snapshot_id: created.lock_id,
                        dataset_id: ctx.target.dataset_id.0,
                        created_at_ms: created.sealed_at_ms,
                        generation: created.target.base_generation,
                        size_bytes: 0,
                    });
                    report.snapshots_created += 1;
                }
                Ok(None) => {
                    report.skipped_already_ran += 1;
                }
                Err(err) => {
                    report.snapshots_failed += 1;
                    model::log::error(
                        "gamja-agent",
                        "scheduled WORM snapshot failed; refusing incomplete seal",
                        &[
                            model::log::Field::str("schedule_id", &ctx.schedule.schedule_id),
                            model::log::Field::str("snapshot_id", &snap_id),
                            model::log::Field::str("dataset", &ctx.target.name),
                            model::log::Field::u64("dataset_id", ctx.target.dataset_id.0),
                            model::log::Field::display("error", &err),
                        ],
                    );
                    return Ok(());
                }
            }
        } else if already_ran_window {
            report.skipped_already_ran += 1;
        } else {
            report.skipped_not_due += 1;
        }

        self.prune_retention(ctx.worm, &policy, &records, ctx.now_ms, report)
    }

    fn prune_retention(
        &self,
        worm: &WormLockStore,
        policy: &SnapshotSchedulePolicy,
        records: &[SnapshotRecord],
        now_ms: u64,
        report: &mut SnapshotTickReport,
    ) -> Result<()> {
        let (_, prune_ids) = SnapshotScheduleEvaluator::plan_retention(policy, records, now_ms)?;
        for prune_id in prune_ids {
            match worm.delete_or_expire_worm_lock(&prune_id, now_ms) {
                Ok(_) => {
                    report.snapshots_pruned += 1;
                    model::log::info(
                        "gamja-agent",
                        "scheduled snapshot pruned by retention policy",
                        &[
                            model::log::Field::str("schedule_id", &policy.policy_id),
                            model::log::Field::str("snapshot_id", &prune_id),
                            model::log::Field::u64("dataset_id", policy.dataset_id),
                        ],
                    );
                }
                Err(Error::NotFound) | Err(Error::Unauthorized) => {}
                Err(err) => {
                    model::log::warn(
                        "gamja-agent",
                        "scheduled snapshot retention prune skipped",
                        &[
                            model::log::Field::str("schedule_id", &policy.policy_id),
                            model::log::Field::str("snapshot_id", &prune_id),
                            model::log::Field::display("error", &err),
                        ],
                    );
                }
            }
        }
        Ok(())
    }

    fn load_run_state(
        &self,
        dataset: model::DatasetId,
        identity: &ScheduleIdentity,
    ) -> Result<Option<ScheduleRunState>> {
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        let key = identity.state_key();
        let Some(raw) = shard.get(&key)? else {
            return Ok(None);
        };
        let bytes = raw.as_slice();
        if bytes.len() != SNAP_SCHED_STATE_LEN || bytes[0] != SNAP_SCHED_STATE_VERSION_MS {
            return Err(Error::Corruption(
                "corrupt snapshot schedule run state".into(),
            ));
        }
        let last_run_ms = read_u64_be(&bytes[1..9])?;
        let last_window_start_ms = read_u64_be(&bytes[9..17])?;
        if last_window_start_ms > last_run_ms {
            return Err(Error::Corruption(
                "corrupt snapshot schedule run state".into(),
            ));
        }
        Ok(Some(ScheduleRunState {
            last_run_ms,
            last_window_start_ms,
        }))
    }

    fn save_run_state(
        &self,
        dataset: model::DatasetId,
        identity: &ScheduleIdentity,
        state: ScheduleRunState,
    ) -> Result<()> {
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        let key = identity.state_key();
        let mut buf = [0u8; SNAP_SCHED_STATE_LEN];
        buf[0] = SNAP_SCHED_STATE_VERSION_MS;
        buf[1..9].copy_from_slice(&state.last_run_ms.to_be_bytes());
        buf[9..17].copy_from_slice(&state.last_window_start_ms.to_be_bytes());
        shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Put(&key, &buf)])
    }
}
