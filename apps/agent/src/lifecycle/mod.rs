//! Dedicated approval workers and 2-Tier Asymmetric Replication lifecycle for `gamja-agent`.

mod approval;
mod cluster;
mod dataset;
mod ec;
mod ilm_worker;
mod promote;
mod snapshot_worker;
mod workers;
mod worm_guard;

pub use approval::ApprovalWorkers;
pub use cluster::{ReplicationCluster, ReplicationOpenParams};
pub(crate) use dataset::resolve_target_datasets;
pub use dataset::scheduled_snapshot_id;
pub(crate) use ilm_worker::transition::effective_storage_from_receipt;
pub use ilm_worker::{
    AgentIlmRuntime, IlmStats, IlmTickReport, StorageProfileRegistry, TransitionFaultPoint,
};
pub use promote::{
    AsyncPromotionReporter, BatchPromotionReport, GroupPromotionOutcome, promote_groups_parallel,
};
pub use snapshot_worker::{AgentSnapshotRuntime, SnapshotSchedulerStats, SnapshotTickReport};
pub use workers::{AutoSealWorker, HealerWorker, OrphanGcTickReport, OrphanGcWorker};

use gateway_kit::{ShutdownSignal, TaskSupervisor};
use model::{Error, JitterSchedule, Result, log::Field, time::now_ms};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{sync::Arc, time::Duration};

fn warn(domain: &str, message: &str, err: Error) {
    let fields = [Field::str("worker", domain), Field::display("error", &err)];
    model::log::warn("gamja-agent", message, &fields);
}

fn refresh<T>(
    domain: &str,
    errors: &AtomicU64,
    fetched: Result<Vec<T>>,
    apply: impl FnOnce(&[T]) -> Result<usize>,
) -> bool {
    let (message, error) = match fetched {
        Err(err) => ("controller fetch failed", err),
        Ok(items) => match apply(&items) {
            Ok(_) => return true,
            Err(err) => ("invalid controller snapshot", err),
        },
    };
    errors.fetch_add(1, Ordering::AcqRel);
    warn(domain, message, error);
    false
}

fn schedule(seconds: u64) -> Option<JitterSchedule> {
    (seconds != 0).then(|| JitterSchedule::new_default(Duration::from_secs(seconds)))
}

pub(crate) fn spawn_periodic<R: Send + Sync + 'static, T: 'static>(
    workers: &TaskSupervisor,
    name: &'static str,
    seconds: u64,
    runtime: Arc<R>,
    sync: impl Fn(&R, &ShutdownSignal) -> bool + Send + 'static,
    tick: fn(&R, u64, Option<&ShutdownSignal>) -> Result<T>,
) -> Result<Option<ShutdownSignal>> {
    let Some(mut schedule) = schedule(seconds) else {
        return Ok(None);
    };
    let signal = workers.spawn(name, move |signal| {
        let mut wait = schedule.initial_phase();
        while signal.wait_interval(wait) && !signal.is_stopped() {
            wait = schedule.next_interval();
            sync(&runtime, &signal);
            if signal.is_stopped() {
                break;
            }
            if let Err(err) = tick(&runtime, now_ms(), Some(&signal)) {
                warn(name, "background tick skipped", err);
            }
        }
        Ok(())
    })?;
    Ok(Some(signal))
}

pub(super) fn capture(failure: &mut Option<Error>, result: Result<()>) {
    if let Err(error) = result
        && failure.is_none()
    {
        *failure = Some(error);
    }
}
