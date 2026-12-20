use super::super::{
    admin::AgentAdminService, microstore_routing::MicroStoreTableRouter, quota::AgentQuotaRuntime,
    shield::AgentShieldRuntime, slab::SlabPlane, tree::TreeSyncState,
};
use crate::lifecycle::AgentIlmRuntime;
use contracts::{
    controller::ControlDomainRevisions,
    table::{TableId, TableSchema},
};
use gateway_kit::{ShutdownSignal, WaitOutcome};
use model::{Error, JitterSchedule, Result};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use transport::{ControllerClient, DescribeTableRequest, SharedClusterMap, TableSplitPort};

/// Initial per-domain sync completion flags seeded from agent startup bootstrap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::runtime) struct ControlSyncInit {
    pub(in crate::runtime) topology: bool,
    pub(in crate::runtime) limits: bool,
    pub(in crate::runtime) policy: bool,
    pub(in crate::runtime) quota: bool,
    pub(in crate::runtime) shield: bool,
}

/// Lock-free mailbox connecting pure-liveness `heartbeat-loop` to isolated `control-sync-loop`.
pub(in crate::runtime) struct ControlSyncMailbox {
    desired_topology: AtomicU64,
    desired_limits: AtomicU64,
    desired_policy: AtomicU64,
    desired_quota: AtomicU64,
    desired_shield: AtomicU64,
    topology_synced_once: AtomicBool,
    limits_synced_once: AtomicBool,
    policy_synced_once: AtomicBool,
    quota_synced_once: AtomicBool,
    shield_synced_once: AtomicBool,
}

impl ControlSyncMailbox {
    pub(in crate::runtime) fn after_bootstrap(
        desired: ControlDomainRevisions,
        init: ControlSyncInit,
    ) -> (Self, ControlDomainRevisions) {
        // Bootstrap reconciles routes before the heartbeat. Repeat that pass
        // for the advertised revision, even if the revision is zero.
        let mailbox = Self::new(
            desired,
            ControlSyncInit {
                topology: false,
                ..init
            },
        );
        let applied = ControlDomainRevisions {
            topology: 0,
            limits: if init.limits { desired.limits } else { 0 },
            policy: if init.policy { desired.policy } else { 0 },
            quota: if init.quota { desired.quota } else { 0 },
            shield: if init.shield { desired.shield } else { 0 },
            hooks: 0,
        };
        (mailbox, applied)
    }

    pub(super) fn new(initial: ControlDomainRevisions, init: ControlSyncInit) -> Self {
        Self {
            desired_topology: AtomicU64::new(initial.topology),
            desired_limits: AtomicU64::new(initial.limits),
            desired_policy: AtomicU64::new(initial.policy),
            desired_quota: AtomicU64::new(initial.quota),
            desired_shield: AtomicU64::new(initial.shield),
            topology_synced_once: AtomicBool::new(init.topology),
            limits_synced_once: AtomicBool::new(init.limits),
            policy_synced_once: AtomicBool::new(init.policy),
            quota_synced_once: AtomicBool::new(init.quota),
            shield_synced_once: AtomicBool::new(init.shield),
        }
    }

    /// Publish controller-advertised domain revisions without blocking.
    ///
    /// Returns `true` if and only if at least one agent-tracked domain revision advanced.
    pub(super) fn publish(&self, revs: ControlDomainRevisions) -> bool {
        let mut advanced = false;
        advanced |= self
            .desired_topology
            .fetch_max(revs.topology, Ordering::AcqRel)
            < revs.topology;
        advanced |= self.desired_limits.fetch_max(revs.limits, Ordering::AcqRel) < revs.limits;
        advanced |= self.desired_policy.fetch_max(revs.policy, Ordering::AcqRel) < revs.policy;
        advanced |= self.desired_quota.fetch_max(revs.quota, Ordering::AcqRel) < revs.quota;
        advanced |= self.desired_shield.fetch_max(revs.shield, Ordering::AcqRel) < revs.shield;
        advanced
    }

    pub(super) fn desired(&self) -> ControlDomainRevisions {
        ControlDomainRevisions {
            topology: self.desired_topology.load(Ordering::Acquire),
            limits: self.desired_limits.load(Ordering::Acquire),
            policy: self.desired_policy.load(Ordering::Acquire),
            quota: self.desired_quota.load(Ordering::Acquire),
            shield: self.desired_shield.load(Ordering::Acquire),
            hooks: 0,
        }
    }

    pub(super) fn synced_flags(&self) -> ControlSyncInit {
        ControlSyncInit {
            topology: self.topology_synced_once.load(Ordering::Acquire),
            limits: self.limits_synced_once.load(Ordering::Acquire),
            policy: self.policy_synced_once.load(Ordering::Acquire),
            quota: self.quota_synced_once.load(Ordering::Acquire),
            shield: self.shield_synced_once.load(Ordering::Acquire),
        }
    }

    pub(super) fn mark_topology_synced(&self) {
        self.topology_synced_once.store(true, Ordering::Release);
    }

    pub(super) fn mark_limits_synced(&self) {
        self.limits_synced_once.store(true, Ordering::Release);
    }

    pub(super) fn mark_policy_synced(&self) {
        self.policy_synced_once.store(true, Ordering::Release);
    }

    pub(super) fn mark_quota_synced(&self) {
        self.quota_synced_once.store(true, Ordering::Release);
    }

    pub(super) fn mark_shield_synced(&self) {
        self.shield_synced_once.store(true, Ordering::Release);
    }
}

pub(in crate::runtime) trait ControlSyncBackend: Send + 'static {
    fn sync_topology(&mut self) -> bool;
    fn sync_limits(&mut self) -> bool;
    fn sync_policy(&mut self) -> bool;
    fn sync_quota(&mut self) -> bool;
    fn sync_shield(&mut self) -> bool;
    fn sync_ilm(&mut self) -> bool;
}

pub(super) struct LiveControlSyncBackend {
    pub(super) controller: ControllerClient,
    pub(super) admin: Arc<AgentAdminService>,
    pub(super) tree_state: Arc<TreeSyncState>,
    pub(super) slab_plane: Arc<SlabPlane>,
    pub(super) table_router: Arc<MicroStoreTableRouter>,
    pub(super) quota: Arc<AgentQuotaRuntime>,
    pub(super) shield: Arc<AgentShieldRuntime>,
    pub(super) ilm: Arc<AgentIlmRuntime>,
    pub(super) cluster_map: SharedClusterMap,
}

impl ControlSyncBackend for LiveControlSyncBackend {
    fn sync_topology(&mut self) -> bool {
        sync_topology_from_cluster_map(
            &self.controller,
            &self.cluster_map,
            &self.tree_state,
            &self.slab_plane,
            &self.table_router,
        )
    }

    fn sync_limits(&mut self) -> bool {
        sync_runtime_limits(&self.controller, &self.admin)
    }

    fn sync_policy(&mut self) -> bool {
        sync_placement_policy(&self.controller, &self.admin)
    }

    fn sync_quota(&mut self) -> bool {
        self.quota.sync_from_controller(&self.controller)
    }

    fn sync_shield(&mut self) -> bool {
        self.shield.sync_from_controller(&self.controller)
    }

    fn sync_ilm(&mut self) -> bool {
        self.ilm.sync_from_controller(&self.controller)
    }
}

/// One non-blocking incremental `/v1/ctrl/watch-delta` sync of the shared [`SharedClusterMap`],
/// then apply the locally materialized topology and reconcile any lagging local user table schemas.
pub(super) fn sync_topology_from_cluster_map(
    controller: &ControllerClient,
    cluster_map: &SharedClusterMap,
    tree_state: &TreeSyncState,
    slab_plane: &SlabPlane,
    table_router: &MicroStoreTableRouter,
) -> bool {
    if cluster_map.sync(controller, 0).is_err() {
        return false;
    }
    let Some(view) = cluster_map.snapshot() else {
        return false;
    };
    tree_state.sync_from_agents(&view.agents);
    slab_plane.sync_from_agents(
        &view.agents,
        Some(&view.unavailable_replicas),
        view.revision,
    );
    sync_local_table_schemas(controller, table_router)
}

/// Reconcile locally hosted writable user tables against the controller's committed catalog so
/// a newly promoted primary or restarted agent converges even if a push RPC was missed.
pub(super) fn sync_local_table_schemas(
    controller: &ControllerClient,
    table_router: &MicroStoreTableRouter,
) -> bool {
    reconcile_table_schemas(table_router, |id| {
        controller
            .describe_table(&DescribeTableRequest::by_id(id))
            .map(|reply| reply.schema)
    })
}

pub(in crate::runtime) fn reconcile_table_schemas(
    table_router: &MicroStoreTableRouter,
    describe: impl Fn(TableId) -> Result<TableSchema>,
) -> bool {
    let mut all_ok = true;
    for id in table_router.writable_pinned_table_ids() {
        if let Err(err) = reconcile_table_schema(table_router, id, &describe) {
            model::log::warn(
                "gamja-agent",
                "failed to reconcile local table schema with controller",
                &[
                    model::log::Field::display("table_id", &id),
                    model::log::Field::display("error", &err),
                ],
            );
            all_ok = false;
        }
    }
    all_ok
}

fn reconcile_table_schema(
    table_router: &MicroStoreTableRouter,
    id: TableId,
    describe: &impl Fn(TableId) -> Result<TableSchema>,
) -> Result<()> {
    let local = match table_router.get_table_schema(id) {
        Ok(schema) if schema.is_platform_managed() => return Ok(()),
        Ok(schema) => Some(schema),
        Err(Error::NotFound) => None,
        Err(err) => return Err(err),
    };
    match describe(id) {
        Ok(remote)
            if local.is_some_and(|local| {
                remote.incarnation == local.incarnation
                    && remote.schema_version > local.schema_version
            }) =>
        {
            table_router.sync_table_schema(&remote)
        }
        Ok(_) => Ok(()),
        Err(Error::NotFound) => table_router.drop_deleted_user_table(id),
        Err(err) => Err(err),
    }
}

pub(super) struct ControlSyncLoopContext<B: ControlSyncBackend> {
    pub(super) backend: B,
    pub(super) mailbox: Arc<ControlSyncMailbox>,
    pub(super) initial_applied: ControlDomainRevisions,
    pub(super) initial_ilm_synced: bool,
    pub(super) retry_interval: Duration,
    pub(super) fallback_interval: Duration,
    pub(super) ilm_refresh_interval: Duration,
}

struct IlmSyncState {
    synced: bool,
    applied_policy_rev: u64,
    next_refresh: Option<Instant>,
    schedule: JitterSchedule,
}

impl IlmSyncState {
    fn new(initial_synced: bool, applied_policy_rev: u64, mut schedule: JitterSchedule) -> Self {
        Self {
            synced: initial_synced,
            applied_policy_rev: if initial_synced {
                applied_policy_rev
            } else {
                0
            },
            next_refresh: initial_synced.then(|| Instant::now() + schedule.next_interval()),
            schedule,
        }
    }

    fn needs_sync(&self, desired_policy_rev: u64, now: Instant) -> bool {
        !self.synced
            || desired_policy_rev > self.applied_policy_rev
            || self.next_refresh.is_none_or(|due| now >= due)
    }
}

fn sync_ilm_if_due<B: ControlSyncBackend>(
    backend: &mut B,
    mailbox: &ControlSyncMailbox,
    ilm: &mut IlmSyncState,
    signal: &ShutdownSignal,
) -> bool {
    if signal.is_stopped() {
        return false;
    }
    let desired_policy_rev = mailbox.desired().policy;
    if !ilm.needs_sync(desired_policy_rev, Instant::now()) {
        return false;
    }
    if backend.sync_ilm() {
        ilm.synced = true;
        ilm.applied_policy_rev = desired_policy_rev;
        ilm.next_refresh = Some(Instant::now() + ilm.schedule.next_interval());
        false
    } else {
        true
    }
}

pub(super) fn control_sync_loop<B: ControlSyncBackend>(
    ctx: ControlSyncLoopContext<B>,
    signal: ShutdownSignal,
) {
    let retry_schedule = JitterSchedule::new_default(ctx.retry_interval);
    let fallback_schedule = JitterSchedule::new_default(ctx.fallback_interval);
    let ilm_schedule = JitterSchedule::new_default(ctx.ilm_refresh_interval);
    control_sync_loop_with_schedules(ctx, retry_schedule, fallback_schedule, ilm_schedule, signal);
}

fn control_sync_loop_with_schedules<B: ControlSyncBackend>(
    mut ctx: ControlSyncLoopContext<B>,
    mut retry_schedule: JitterSchedule,
    mut fallback_schedule: JitterSchedule,
    ilm_schedule: JitterSchedule,
    signal: ShutdownSignal,
) {
    let mut applied = ctx.initial_applied;
    let mut ilm = IlmSyncState::new(
        ctx.initial_ilm_synced,
        ctx.mailbox.desired().policy,
        ilm_schedule,
    );
    let mut first_fallback = true;
    loop {
        if signal.is_stopped() {
            break;
        }
        let mut any_failed =
            sync_dirty_domains(&mut ctx.backend, &ctx.mailbox, &mut applied, &signal);
        any_failed |= sync_ilm_if_due(&mut ctx.backend, &ctx.mailbox, &mut ilm, &signal);
        if signal.is_stopped() {
            break;
        }
        if !any_failed
            && (has_unapplied_advance(&ctx.mailbox, &applied)
                || ilm.needs_sync(ctx.mailbox.desired().policy, Instant::now()))
        {
            continue;
        }
        let mut wait_dur = if any_failed {
            retry_schedule.next_interval()
        } else if first_fallback {
            first_fallback = false;
            fallback_schedule.initial_phase()
        } else {
            fallback_schedule.next_interval()
        };
        if !any_failed && let Some(next_ilm) = ilm.next_refresh {
            wait_dur = wait_dur.min(next_ilm.saturating_duration_since(Instant::now()));
        }
        match signal.wait_timeout(wait_dur) {
            WaitOutcome::Shutdown => break,
            WaitOutcome::Woken | WaitOutcome::TimedOut => {}
        }
    }
}

fn has_unapplied_advance(mailbox: &ControlSyncMailbox, applied: &ControlDomainRevisions) -> bool {
    let desired = mailbox.desired();
    let synced = mailbox.synced_flags();
    (desired.topology > applied.topology || !synced.topology)
        || (desired.limits > applied.limits || !synced.limits)
        || (desired.policy > applied.policy || !synced.policy)
        || (desired.quota > applied.quota || !synced.quota)
        || (desired.shield > applied.shield || !synced.shield)
}

pub(in crate::runtime) fn sync_dirty_domains<B: ControlSyncBackend>(
    backend: &mut B,
    mailbox: &ControlSyncMailbox,
    applied: &mut ControlDomainRevisions,
    signal: &ShutdownSignal,
) -> bool {
    let desired = mailbox.desired();
    let synced = mailbox.synced_flags();
    let mut any_failed = false;

    if (desired.topology > applied.topology || !synced.topology) && !signal.is_stopped() {
        if backend.sync_topology() {
            applied.topology = desired.topology;
            mailbox.mark_topology_synced();
        } else {
            any_failed = true;
        }
    }
    if (desired.limits > applied.limits || !synced.limits) && !signal.is_stopped() {
        if backend.sync_limits() {
            applied.limits = desired.limits;
            mailbox.mark_limits_synced();
        } else {
            any_failed = true;
        }
    }
    if (desired.policy > applied.policy || !synced.policy) && !signal.is_stopped() {
        if backend.sync_policy() {
            applied.policy = desired.policy;
            mailbox.mark_policy_synced();
        } else {
            any_failed = true;
        }
    }
    if (desired.quota > applied.quota || !synced.quota) && !signal.is_stopped() {
        if backend.sync_quota() {
            applied.quota = desired.quota;
            mailbox.mark_quota_synced();
        } else {
            any_failed = true;
        }
    }
    if (desired.shield > applied.shield || !synced.shield) && !signal.is_stopped() {
        if backend.sync_shield() {
            applied.shield = desired.shield;
            mailbox.mark_shield_synced();
        } else {
            any_failed = true;
        }
    }

    any_failed
}

pub(super) fn sync_runtime_limits(
    controller: &ControllerClient,
    admin: &AgentAdminService,
) -> bool {
    let Ok(limits) = controller.get_runtime_limits() else {
        return false;
    };
    let scrub_limit = limits
        .scrub_iops_limits
        .iter()
        .find(|r| r.target_node_id == admin.node_id())
        .map(|r| r.iops_limit);
    admin.set_scrub_iops_limit(scrub_limit);

    let throttle_mbps =
        resolve_rebalance_throttle_mbps(&limits.rebalance_throttles, admin.node_id());
    admin.set_rebalance_throttle_mbps(throttle_mbps);
    true
}

pub(super) fn resolve_rebalance_throttle_mbps(
    throttles: &[transport::control::RebalanceThrottleRecord],
    node_id: &str,
) -> Option<u32> {
    throttles
        .iter()
        .find(|r| r.target == node_id)
        .or_else(|| throttles.iter().find(|r| r.target == "cluster"))
        .map(|r| r.mbps)
}

pub(super) fn sync_placement_policy(
    controller: &ControllerClient,
    admin: &AgentAdminService,
) -> bool {
    let Ok(record) = controller.get_placement_policy(None) else {
        return false;
    };
    match replication::placement_policy_from_record(&record) {
        Ok(policy) => admin
            .set_placement_policy(policy)
            .inspect_err(|err| {
                model::log::warn(
                    "gamja-agent",
                    "failed to apply controller placement policy",
                    &[
                        model::log::Field::str("policy_id", &record.policy_id),
                        model::log::Field::display("error", err),
                    ],
                );
            })
            .is_ok(),
        Err(err) => {
            model::log::warn(
                "gamja-agent",
                "ignoring invalid controller placement policy record; preserving last-known-good",
                &[
                    model::log::Field::str("policy_id", &record.policy_id),
                    model::log::Field::display("error", &err),
                ],
            );
            false
        }
    }
}
