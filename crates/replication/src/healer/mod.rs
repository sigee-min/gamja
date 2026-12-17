//! Tier 2 goal-state `SlabFabric` self-healing reconciler with 3 explicit safety brakes:
//!
//! 1. **Max Down-Node Ratio Circuit Breaker** (`max_unhealthy_node_bps`): aborts the sweep
//!    immediately before any repair traffic if cluster unhealthy node ratio exceeds the limit.
//! 2. **Grace Window** (`grace_window_secs`): suppresses replacement of unreachable/missing
//!    shards until the window elapses, while healing confirmed online BLAKE3 bit-rot IMMEDIATELY.
//! 3. **Repair Bandwidth Throttle** (`max_repair_bytes_per_sec`): token-bucket byte ceiling
//!    preserving foreground p99 latency isolation by charging attempted shard payload writes.

mod probe;
mod repair;
mod snapshot;
mod throttle;

use super::{
    OrphanShardGc,
    slab::{SlabFabric, StripeRecord},
};
use contracts::{
    replication::{BrakeReason, ReconcilePolicy, ReconcileReport, ReplicaId, StripeHealth},
    slab::{SlabId, SlabLoc},
};
use model::{BandwidthBucket, Result};
use parking_lot::Mutex;
use probe::{SlabProbe, count_cluster_nodes, probe_slab};
use repair::{
    HealAssignment, PlanSlabInput, PushedSlab, plan_slab_assignments, reconstruct_and_push_slab,
};
use snapshot::SweepSnapshot;
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicU32},
};

const MAX_TRACKED_UNHEALTHY: usize = 4096;

pub use model::time::{Clock, SystemClock};
pub use throttle::{REBALANCE_BYTES_PER_MBPS, RebalanceThrottle};

struct ReconcileSlabCtx<'a> {
    snapshot: &'a SweepSnapshot,
    placement_policy: &'a placement::PlacementPolicy,
    now_ms: u64,
}

#[derive(Clone, Copy, Debug)]
struct GraceObservation {
    first_seen_ms: u64,
    last_seen_ms: u64,
    epoch: u64,
}

pub(super) struct HealerState {
    first_unhealthy_seen: BTreeMap<(SlabId, u8), GraceObservation>,
    sweep_epoch: u64,
    pass_clean_from_start: bool,
    bucket: BandwidthBucket,
    scan_cursor: Option<SlabId>,
    last_report: Option<ReconcileReport>,
}

/// Bounded Tier 2 `SlabFabric` self-healing reconciler enforcing all 3 operational safety brakes.
pub struct SelfHealer {
    fabric: Arc<SlabFabric>,
    orphan_gc: Arc<OrphanShardGc>,
    policy: ReconcilePolicy,
    clock: Arc<dyn Clock>,
    rebalance_throttle: RebalanceThrottle,
    sweep_lock: Mutex<()>,
    state: Mutex<HealerState>,
}

impl SelfHealer {
    pub fn new(
        fabric: Arc<SlabFabric>,
        orphan_gc: Arc<OrphanShardGc>,
        policy: ReconcilePolicy,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        policy.validate()?;
        let bucket = BandwidthBucket::with_clock(
            policy.max_repair_bytes_per_sec,
            policy.max_repair_bytes_per_sec,
            Arc::clone(&clock),
        );
        let rebalance_throttle = RebalanceThrottle::uncapped(Arc::clone(&clock));
        Ok(Self {
            fabric,
            orphan_gc,
            policy,
            clock,
            rebalance_throttle,
            sweep_lock: Mutex::new(()),
            state: Mutex::new(HealerState {
                first_unhealthy_seen: BTreeMap::new(),
                sweep_epoch: 0,
                pass_clean_from_start: false,
                bucket,
                scan_cursor: None,
                last_report: None,
            }),
        })
    }

    pub fn with_system_clock(
        fabric: Arc<SlabFabric>,
        orphan_gc: Arc<OrphanShardGc>,
        policy: ReconcilePolicy,
    ) -> Result<Self> {
        Self::new(fabric, orphan_gc, policy, Arc::new(SystemClock))
    }

    /// Inject the canonical [`OrphanShardGc`] authority used to schedule relocated orphan deletes.
    pub fn with_orphan_gc(mut self, orphan_gc: Arc<OrphanShardGc>) -> Self {
        self.orphan_gc = orphan_gc;
        self
    }

    /// Configure the grace window (in milliseconds) on the owned [`OrphanShardGc`] instance.
    pub fn with_orphan_delete_grace_ms(mut self, grace_ms: u64) -> Result<Self> {
        let mut cfg = self.orphan_gc.config();
        cfg.grace_window_ms = grace_ms;
        self.orphan_gc = Arc::new(crate::OrphanShardGc::new(
            Arc::clone(self.orphan_gc.state()),
            cfg,
        )?);
        Ok(self)
    }

    /// Attach a live dynamic rebalance throttle cap in MB/s (`0` = uncapped).
    pub fn with_rebalance_throttle(mut self, limit_mbps: Arc<AtomicU32>) -> Self {
        self.rebalance_throttle = RebalanceThrottle::new(limit_mbps, Arc::clone(&self.clock));
        self
    }

    pub fn fabric(&self) -> &Arc<SlabFabric> {
        &self.fabric
    }

    pub fn orphan_delete_grace_ms(&self) -> u64 {
        self.orphan_gc.config().grace_window_ms
    }

    pub fn orphan_gc(&self) -> &Arc<OrphanShardGc> {
        &self.orphan_gc
    }

    pub fn policy(&self) -> &ReconcilePolicy {
        &self.policy
    }

    pub fn last_report(&self) -> Option<ReconcileReport> {
        self.state.lock().last_report.clone()
    }

    /// Inspect one slab's current shard health without modifying any state.
    pub fn inspect_slab_health(&self, slab_id: SlabId) -> Result<StripeHealth> {
        let stripes = self.fabric.directory().slab_stripes(slab_id);
        let Some(first) = stripes.first() else {
            return Err(model::Error::NotFound);
        };
        let snapshot = SweepSnapshot::capture(&self.fabric)?;
        let probe = probe_slab(
            &self.fabric,
            slab_id,
            &stripes,
            &snapshot,
            self.policy.verify_checksums_on_scrub,
        )?;
        if probe.corrupt_online.is_empty() && probe.missing_or_unreachable.is_empty() {
            return Ok(StripeHealth::Healthy);
        }
        if first.header.profile.is_recoverable(&probe.present)? {
            Ok(StripeHealth::Degraded {
                missing_shards: probe.missing_or_unreachable,
                corrupt_shards: probe.corrupt_online,
                recoverable: true,
            })
        } else {
            Ok(StripeHealth::Unrecoverable {
                missing_shards: probe.missing_or_unreachable,
                corrupt_shards: probe.corrupt_online,
            })
        }
    }

    /// Execute one bounded self-healing sweep tick against `self.fabric`.
    pub fn sweep(&self) -> Result<ReconcileReport> {
        let _sweep = self.sweep_lock.lock();
        let mut report = ReconcileReport::default();
        // One immutable topology + liveness snapshot drives brakes, probing, planning, and
        // candidate acceptance for this whole tick.
        let snapshot = SweepSnapshot::capture(&self.fabric)?;

        // Safety Brake #1: Max Down-Node Ratio Circuit Breaker (before any shard reads).
        let (unhealthy_nodes, total_nodes) = count_cluster_nodes(snapshot.targets());
        if self
            .policy
            .exceeds_unhealthy_ratio(unhealthy_nodes, total_nodes)
        {
            report.brake_triggered = Some(BrakeReason::ClusterUnhealthyRatioExceeded {
                unhealthy_nodes,
                total_nodes,
                limit_bps: self.policy.max_unhealthy_node_bps,
            });
            self.record_last_report(&report);
            return Ok(report);
        }

        let now_ms = self.clock.now_ms();
        let active = self.fabric.active_slab_id();
        let (slab_ids, mut ends_pass) = self.fetch_next_slab_batch();
        if slab_ids.is_empty() {
            self.finish_pass();
            self.record_last_report(&report);
            return Ok(report);
        }

        let placement_policy = self.fabric.placement_policy();
        let ctx = ReconcileSlabCtx {
            snapshot: &snapshot,
            placement_policy: &placement_policy,
            now_ms,
        };
        let mut first_probe_error = None;
        for slab_id in slab_ids {
            let outcome = if slab_id == active {
                // Skip the accumulating slab to avoid racing active writes.
                self.mark_pass_incomplete();
                Ok(false)
            } else {
                self.sweep_slab(slab_id, &ctx, &mut report, &mut first_probe_error)
            };
            if matches!(outcome, Ok(true)) {
                // Retry the slab whose repair was braked before moving past it.
                ends_pass = false;
                break;
            }
            // A reconciliation error aborts the tick after the examined slab.
            self.state.lock().scan_cursor = Some(slab_id);
            outcome?;
        }
        if ends_pass {
            self.finish_pass();
        }
        if let Some(err) = first_probe_error {
            return Err(err);
        }

        self.record_last_report(&report);
        Ok(report)
    }

    fn fetch_next_slab_batch(&self) -> (Vec<SlabId>, bool) {
        let scan_after = {
            let mut state = self.state.lock();
            state.bucket.refill();
            self.rebalance_throttle.refill();
            if state.scan_cursor.is_none() {
                state.sweep_epoch = state.sweep_epoch.saturating_add(1);
                state.pass_clean_from_start = true;
            }
            state.scan_cursor
        };

        let limit = self.policy.max_stripes_per_sweep;
        // One lookahead ID distinguishes a full final page from a page with work after it.
        let mut batch = self.fabric.directory().list_slab_ids(scan_after, limit + 1);
        let ends_pass = batch.len() <= limit;
        batch.truncate(limit);
        (batch, ends_pass)
    }

    fn mark_pass_incomplete(&self) {
        self.state.lock().pass_clean_from_start = false;
    }

    fn sweep_slab(
        &self,
        slab_id: SlabId,
        ctx: &ReconcileSlabCtx<'_>,
        report: &mut ReconcileReport,
        first_probe_error: &mut Option<model::Error>,
    ) -> Result<bool> {
        let stripes = self.fabric.directory().slab_stripes(slab_id);
        if stripes.is_empty() {
            self.clear_slab_grace_windows(slab_id);
            return Ok(false);
        }
        report.stripes_scanned += 1;
        let probe = match probe_slab(
            &self.fabric,
            slab_id,
            &stripes,
            ctx.snapshot,
            self.policy.verify_checksums_on_scrub,
        ) {
            Ok(probe) => probe,
            Err(err) => {
                self.mark_pass_incomplete();
                first_probe_error.get_or_insert(err);
                return Ok(false);
            }
        };
        self.reconcile_slab(slab_id, &stripes, &probe, ctx, report)
            .inspect_err(|_| self.mark_pass_incomplete())
    }

    fn reconcile_slab(
        &self,
        slab_id: SlabId,
        stripes: &[Arc<StripeRecord>],
        probe: &SlabProbe,
        ctx: &ReconcileSlabCtx<'_>,
        report: &mut ReconcileReport,
    ) -> Result<bool> {
        let first = &stripes[0];
        let location = Arc::clone(&first.location);
        let profile = first.header.profile;
        self.clear_healthy_grace_windows(slab_id, location.shards.len(), probe);

        if probe.corrupt_online.is_empty() && probe.missing_or_unreachable.is_empty() {
            report.stripes_healthy += 1;
            return Ok(false);
        }
        if !profile.is_recoverable(&probe.present)? {
            report.stripes_unrecoverable += 1;
            return Ok(false);
        }
        report.stripes_degraded += 1;

        // Safety Brake #2: Grace Window (bypassed for confirmed online BLAKE3 bit-rot).
        let (eligible_missing, grace_suppressed) =
            self.filter_grace_window(slab_id, &probe.missing_or_unreachable, ctx.now_ms);
        if probe.corrupt_online.is_empty() && eligible_missing.is_empty() {
            if grace_suppressed && report.brake_triggered.is_none() {
                report.brake_triggered = Some(BrakeReason::GraceWindowPending);
            }
            return Ok(false);
        }

        // Safety Brake #3: Repair Bandwidth Token Bucket.
        let shard_bytes_sum: u64 = stripes
            .iter()
            .map(|s| u64::from(s.header.shard_bytes))
            .sum();
        let total_eligible = probe.corrupt_online.len() + eligible_missing.len();
        let needed_bytes = (total_eligible as u64).saturating_mul(shard_bytes_sum);
        if !self.has_bandwidth_budget(needed_bytes) {
            report.brake_triggered = Some(BrakeReason::BandwidthBudgetExhausted);
            return Ok(true);
        }

        let epoch = self.fabric.cas_index().epoch().max(1);
        let assignments = match plan_slab_assignments(&PlanSlabInput {
            snapshot: ctx.snapshot,
            policy: ctx.placement_policy,
            location: &location,
            shard_bytes: shard_bytes_sum,
            epoch,
            probe,
            eligible_missing: &eligible_missing,
        })? {
            Ok(plan) => plan,
            Err(brake) => {
                if report.brake_triggered.is_none() {
                    report.brake_triggered = Some(brake);
                }
                return Ok(false);
            }
        };
        if assignments.is_empty() {
            return Ok(false);
        }

        let Some(pushed) = reconstruct_and_push_slab(
            &self.fabric,
            slab_id,
            stripes,
            probe,
            &assignments,
            |bytes| self.charge_write_attempt(bytes),
        )?
        else {
            return Ok(false);
        };
        let repaired_shards = pushed.repaired_shards;
        let corrupt_healed = pushed.corrupt_healed;
        let repaired_bytes = pushed.repaired_bytes;

        if !self.commit_repaired_slab(slab_id, shard_bytes_sum, &location, &assignments, pushed)? {
            return Ok(false);
        }
        report.stripes_repaired += 1;
        report.shards_repaired += repaired_shards;
        report.corrupt_shards_healed += corrupt_healed;
        report.bytes_repaired = report.bytes_repaired.saturating_add(repaired_bytes);
        Ok(false)
    }

    fn clear_slab_grace_windows(&self, slab_id: SlabId) {
        self.state
            .lock()
            .first_unhealthy_seen
            .retain(|&(id, _), _| id != slab_id);
    }

    fn finish_pass(&self) {
        let mut state = self.state.lock();
        if state.pass_clean_from_start {
            let completed_epoch = state.sweep_epoch;
            state
                .first_unhealthy_seen
                .retain(|_, obs| obs.epoch >= completed_epoch);
        }
        state.scan_cursor = None;
    }

    fn clear_healthy_grace_windows(&self, slab_id: SlabId, total_shards: usize, probe: &SlabProbe) {
        let mut state = self.state.lock();
        for idx in 0..total_shards {
            if probe.present.get(idx).copied().unwrap_or(false) {
                state.first_unhealthy_seen.remove(&(slab_id, idx as u8));
            }
        }
    }

    fn filter_grace_window(
        &self,
        slab_id: SlabId,
        missing_or_unreachable: &[u8],
        now_ms: u64,
    ) -> (Vec<u8>, bool) {
        let mut eligible_missing = Vec::new();
        let mut grace_suppressed = false;
        let mut state = self.state.lock();
        let epoch = state.sweep_epoch;
        for &idx in missing_or_unreachable {
            let key = (slab_id, idx);
            let first_seen = if let Some(obs) = state.first_unhealthy_seen.get_mut(&key) {
                obs.last_seen_ms = now_ms;
                obs.epoch = epoch;
                obs.first_seen_ms
            } else {
                // Capacity eviction removes one entry. Only a completed pass can prune by epoch.
                if state.first_unhealthy_seen.len() >= MAX_TRACKED_UNHEALTHY
                    && let Some(evict_key) = state
                        .first_unhealthy_seen
                        .iter()
                        .min_by_key(|(_, obs)| (obs.epoch, obs.last_seen_ms, obs.first_seen_ms))
                        .map(|(&k, _)| k)
                {
                    state.first_unhealthy_seen.remove(&evict_key);
                }
                state.first_unhealthy_seen.insert(
                    key,
                    GraceObservation {
                        first_seen_ms: now_ms,
                        last_seen_ms: now_ms,
                        epoch,
                    },
                );
                now_ms
            };
            let elapsed_secs = now_ms.saturating_sub(first_seen) / 1000;
            if elapsed_secs >= self.policy.grace_window_secs {
                eligible_missing.push(idx);
            } else {
                grace_suppressed = true;
            }
        }
        (eligible_missing, grace_suppressed)
    }

    fn has_bandwidth_budget(&self, needed_bytes: u64) -> bool {
        self.state.lock().bucket.can_spend(needed_bytes)
            && self.rebalance_throttle.can_spend(needed_bytes)
    }

    fn charge_write_attempt(&self, bytes: u64) {
        let mut state = self.state.lock();
        state.bucket.refill();
        state.bucket.spend(bytes);
        self.rebalance_throttle.spend(bytes);
    }

    fn commit_repaired_slab(
        &self,
        slab_id: SlabId,
        shard_bytes: u64,
        old_location: &SlabLoc,
        assignments: &[HealAssignment],
        pushed: PushedSlab,
    ) -> Result<bool> {
        if !self
            .fabric
            .commit_healed_slab(slab_id, pushed.new_location, pushed.new_stripes)?
        {
            return Ok(false);
        }

        let relocated: Vec<(u8, ReplicaId)> = assignments
            .iter()
            .map(|a| (a.shard_idx, a.replica))
            .collect();
        self.orphan_gc.enqueue_relocated_shards(
            slab_id,
            shard_bytes,
            old_location,
            &relocated,
            self.clock.now_ms(),
        )?;

        let mut state = self.state.lock();
        for assignment in assignments {
            state
                .first_unhealthy_seen
                .remove(&(slab_id, assignment.shard_idx));
        }
        Ok(true)
    }

    fn record_last_report(&self, report: &ReconcileReport) {
        self.state.lock().last_report = Some(report.clone());
    }
}
