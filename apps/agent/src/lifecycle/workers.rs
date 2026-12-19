use super::cluster::ReplicationCluster;
use gateway_kit::{BackgroundWorker, ShutdownSignal, SupervisedWorker, TaskSupervisor};
use model::Result;
use replication::{ReverseScrubReport, SweepPendingDeletesReport};
use std::{sync::Arc, time::Duration};
use volume::budget::{Class as BudgetClass, MemoryBudget, MemoryLease};

const CLUSTER_WORKER_STATE_BYTES: usize = 4096;

/// Combined summary of one orphan shard GC tick (remote `DeleteShard` sweep + local reverse-scrub).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OrphanGcTickReport {
    pub pending_sweep: Option<SweepPendingDeletesReport>,
    pub reverse_scrub: ReverseScrubReport,
}

#[derive(Clone, Copy)]
struct ClusterWorkerSpec {
    name: &'static str,
    tick: fn(&ReplicationCluster) -> Result<()>,
    skip_msg: &'static str,
}

const HEALER_SPEC: ClusterWorkerSpec = ClusterWorkerSpec {
    name: "gamja-repl-healer",
    tick: |cluster| {
        if cluster.require_active_primary().is_err() {
            return Ok(());
        }
        cluster.trigger_reconcile().map(|_| ())
    },
    skip_msg: "self-healer sweep skipped",
};

const ORPHAN_GC_SPEC: ClusterWorkerSpec = ClusterWorkerSpec {
    name: "gamja-orphan-gc",
    tick: |cluster| cluster.try_orphan_gc_tick().map(|_| ()),
    skip_msg: "orphan shard GC tick skipped",
};

const AUTO_SEAL_SPEC: ClusterWorkerSpec = ClusterWorkerSpec {
    name: "gamja-ec-auto-seal",
    tick: |cluster| cluster.try_auto_seal_tick().map(|_| ()),
    skip_msg: "tier-2 auto-seal tick skipped",
};

struct ClusterPeriodicTask {
    spec: ClusterWorkerSpec,
    interval: Duration,
    _lease: MemoryLease,
    cluster: Arc<ReplicationCluster>,
}

impl BackgroundWorker for ClusterPeriodicTask {
    fn name(&self) -> &str {
        self.spec.name
    }

    fn run(self: Box<Self>, signal: ShutdownSignal) -> Result<()> {
        while signal.wait_interval(self.interval) {
            if let Err(err) = (self.spec.tick)(&self.cluster) {
                model::log::warn(
                    "gamja-agent",
                    self.spec.skip_msg,
                    &[model::log::Field::display("error", &err)],
                );
            }
        }
        Ok(())
    }
}

fn spawn_cluster_worker(
    spec: ClusterWorkerSpec,
    cluster: Arc<ReplicationCluster>,
    budget: &MemoryBudget,
    interval: Duration,
) -> Result<SupervisedWorker> {
    let lease = budget.reserve(CLUSTER_WORKER_STATE_BYTES, BudgetClass::General)?;
    SupervisedWorker::spawn_worker(ClusterPeriodicTask {
        spec,
        interval,
        _lease: lease,
        cluster,
    })
}

fn register_cluster_worker(
    spec: ClusterWorkerSpec,
    supervisor: &TaskSupervisor,
    cluster: &Arc<ReplicationCluster>,
    budget: &MemoryBudget,
    interval: Duration,
) -> Result<()> {
    supervisor.register(spawn_cluster_worker(
        spec,
        cluster.clone(),
        budget,
        interval,
    )?);
    Ok(())
}

pub struct HealerWorker(SupervisedWorker);

impl HealerWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        budget: &MemoryBudget,
        interval: Duration,
    ) -> Result<Self> {
        spawn_cluster_worker(HEALER_SPEC, cluster, budget, interval).map(Self)
    }

    pub(crate) fn register(
        supervisor: &TaskSupervisor,
        cluster: &Arc<ReplicationCluster>,
        budget: &MemoryBudget,
        interval: Duration,
    ) -> Result<()> {
        register_cluster_worker(HEALER_SPEC, supervisor, cluster, budget, interval)
    }

    pub fn stop(&mut self) {
        let _ = self.0.shutdown();
    }
}

pub struct AutoSealWorker(SupervisedWorker);

impl AutoSealWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        budget: &MemoryBudget,
        interval: Duration,
    ) -> Result<Self> {
        spawn_cluster_worker(AUTO_SEAL_SPEC, cluster, budget, interval).map(Self)
    }

    pub(crate) fn register(
        supervisor: &TaskSupervisor,
        cluster: &Arc<ReplicationCluster>,
        budget: &MemoryBudget,
        interval: Duration,
    ) -> Result<()> {
        register_cluster_worker(AUTO_SEAL_SPEC, supervisor, cluster, budget, interval)
    }

    pub fn stop(&mut self) {
        let _ = self.0.shutdown();
    }
}

pub struct OrphanGcWorker(SupervisedWorker);

impl OrphanGcWorker {
    pub fn start(
        cluster: Arc<ReplicationCluster>,
        budget: &MemoryBudget,
        interval: Duration,
    ) -> Result<Self> {
        spawn_cluster_worker(ORPHAN_GC_SPEC, cluster, budget, interval).map(Self)
    }

    pub(crate) fn register(
        supervisor: &TaskSupervisor,
        cluster: &Arc<ReplicationCluster>,
        budget: &MemoryBudget,
        interval: Duration,
    ) -> Result<()> {
        register_cluster_worker(ORPHAN_GC_SPEC, supervisor, cluster, budget, interval)
    }

    pub fn stop(&mut self) {
        let _ = self.0.shutdown();
    }
}
