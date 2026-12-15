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
#[cfg(test)]
pub(crate) use dataset::ResolvedDataset;
pub(crate) use dataset::resolve_target_datasets;
pub use dataset::scheduled_snapshot_id;
pub use ilm_worker::{AgentIlmRuntime, IlmStats, IlmTickReport};
pub use promote::{
    AsyncPromotionReporter, BatchPromotionReport, GroupPromotionOutcome, promote_groups_parallel,
};
pub use snapshot_worker::{AgentSnapshotRuntime, SnapshotSchedulerStats, SnapshotTickReport};
pub use workers::{AutoSealWorker, HealerWorker, OrphanGcTickReport, OrphanGcWorker};
#[cfg(test)]
pub(crate) use worm_guard::{collect_active_worm_locks, is_worm_protected};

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

#[cfg(test)]
mod periodic_tests {
    use super::*;

    #[test]
    fn independent_intervals_and_disabled_schedule() {
        assert!(schedule(0).is_none());
        let mut ilm = schedule(15).unwrap();
        let snapshots = schedule(30).unwrap();
        let unchanged = snapshots.clone();
        assert_eq!(ilm.base(), Duration::from_secs(15));
        assert_eq!(snapshots.base(), Duration::from_secs(30));
        ilm.initial_phase();
        ilm.next_interval();
        assert_eq!(snapshots, unchanged);
    }

    #[test]
    fn failed_tick_retries_and_shutdown_during_refresh_skips_tick() -> Result<()> {
        let workers = TaskSupervisor::new();
        let (send, recv) = std::sync::mpsc::channel();
        #[derive(Default)]
        struct Counts {
            refreshes: AtomicU64,
            ticks: AtomicU64,
        }
        let counts = Arc::new(Counts::default());
        let signal = spawn_periodic(
            &workers,
            "test",
            1,
            counts.clone(),
            move |count, signal| {
                if count.refreshes.fetch_add(1, Ordering::Relaxed) == 2 {
                    signal.notify_shutdown();
                    send.send(()).unwrap();
                }
                false
            },
            |count, _, signal| {
                signal.unwrap().wake();
                match count.ticks.fetch_add(1, Ordering::Relaxed) + 1 {
                    1 => Err(Error::NotFound),
                    2 => Ok(()),
                    _ => panic!("tick after shutdown"),
                }
            },
        )?
        .unwrap();
        signal.wake();
        recv.recv().unwrap();
        workers.shutdown()?;
        assert_eq!(counts.refreshes.load(Ordering::Relaxed), 3);
        assert_eq!(counts.ticks.load(Ordering::Relaxed), 2);
        Ok(())
    }
}
