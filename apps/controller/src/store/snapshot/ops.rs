use super::{PersistentMap, delta_helpers::apply_arc_map_delta};
use crate::store::{HookRegistration, HookTarget, MAX_OUTBOX_EVENTS};
use contracts::{
    events::{HookDlqEntry, HookEventSummary, OutboxEventRecord},
    ops::{BucketProfileBinding, IlmPolicy, SnapshotSchedule, StorageProfile, TenantQuota},
};
use std::sync::Arc;
use transport::control::{RebalanceThrottleRecord, ScrubIopsLimitRecord};

// Bound diagnostic previews in both delta and cold-load indexes. Raw replay
// reads the complete error and event from the authoritative row.
pub(super) fn summary(
    mut entry: HookDlqEntry<HookEventSummary>,
) -> Arc<HookDlqEntry<HookEventSummary>> {
    model::text::truncate_utf8_in_place(&mut entry.last_error, 4096);
    entry.last_error.shrink_to_fit();
    Arc::new(entry)
}

/// Operational policies, event outbox/hooks, and runtime limits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct OpsSnapshot {
    pub(in crate::store) hook_batch: PersistentMap<u64, Arc<OutboxEventRecord>>,
    pub(in crate::store) outbox: PersistentMap<u64, Arc<OutboxEventRecord>>,
    pub(in crate::store) enabled_hooks: usize,
    pub(in crate::store) hooks: PersistentMap<Arc<str>, Arc<HookRegistration>>,
    pub(in crate::store) hook_outcomes: PersistentMap<HookTarget, ()>,
    pub(in crate::store) hook_dlq: PersistentMap<Arc<str>, Arc<HookDlqEntry<HookEventSummary>>>,
    pub(in crate::store) dlq_order: PersistentMap<Arc<str>, Arc<str>>,
    pub(in crate::store) dlq_bytes: usize,
    pub(in crate::store) quotas: PersistentMap<Arc<str>, Arc<TenantQuota>>,
    pub(in crate::store) ilm_policies: PersistentMap<Arc<str>, Arc<IlmPolicy>>,
    pub(in crate::store) storage_profiles: PersistentMap<Arc<str>, Arc<StorageProfile>>,
    pub(in crate::store) bucket_profile_bindings:
        PersistentMap<Arc<str>, Arc<BucketProfileBinding>>,
    pub(in crate::store) snapshot_schedules: PersistentMap<Arc<str>, Arc<SnapshotSchedule>>,
    pub(in crate::store) scrub_iops_limits: PersistentMap<Arc<str>, Arc<ScrubIopsLimitRecord>>,
    pub(in crate::store) rebalance_throttles: PersistentMap<Arc<str>, Arc<RebalanceThrottleRecord>>,
}

/// Incremental operational state mutations from a transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::store) struct OpsSnapshotDelta {
    pub(in crate::store) pinned: Vec<Arc<OutboxEventRecord>>,
    pub(in crate::store) outbox_events: Vec<OutboxEventRecord>,
    pub(in crate::store) hook_changes: Vec<(String, Option<HookRegistration>)>,
    pub(in crate::store) hook_outcomes: Vec<HookTarget>,
    pub(in crate::store) completed_through: u64,
    pub(in crate::store) dlq_changes: Vec<(String, Option<HookDlqEntry<HookEventSummary>>)>,
    pub(in crate::store) dlq_bytes: Option<usize>,
    pub(in crate::store) upsert_quotas: Vec<TenantQuota>,
    pub(in crate::store) upsert_ilm_policies: Vec<IlmPolicy>,
    pub(in crate::store) upsert_storage_profiles: Vec<StorageProfile>,
    pub(in crate::store) delete_storage_profiles: Vec<String>,
    pub(in crate::store) upsert_bucket_bindings: Vec<BucketProfileBinding>,
    pub(in crate::store) upsert_snapshot_schedules: Vec<SnapshotSchedule>,
    pub(in crate::store) upsert_scrub_iops: Vec<ScrubIopsLimitRecord>,
    pub(in crate::store) upsert_rebalance_throttles: Vec<RebalanceThrottleRecord>,
}

impl OpsSnapshotDelta {
    pub(in crate::store) fn merge(&mut self, other: Self) {
        self.pinned.extend(other.pinned);
        self.outbox_events.extend(other.outbox_events);
        self.hook_changes.extend(other.hook_changes);
        self.hook_outcomes.extend(other.hook_outcomes);
        self.completed_through = self.completed_through.max(other.completed_through);
        self.dlq_bytes = other.dlq_bytes.or(self.dlq_bytes);
        self.dlq_changes.extend(other.dlq_changes);
        self.upsert_quotas.extend(other.upsert_quotas);
        self.upsert_ilm_policies.extend(other.upsert_ilm_policies);
        self.upsert_storage_profiles
            .extend(other.upsert_storage_profiles);
        self.delete_storage_profiles
            .extend(other.delete_storage_profiles);
        self.upsert_bucket_bindings
            .extend(other.upsert_bucket_bindings);
        self.upsert_snapshot_schedules
            .extend(other.upsert_snapshot_schedules);
        self.upsert_scrub_iops.extend(other.upsert_scrub_iops);
        self.upsert_rebalance_throttles
            .extend(other.upsert_rebalance_throttles);
    }
}

impl OpsSnapshot {
    pub(in crate::store) fn apply_delta(&mut self, delta: OpsSnapshotDelta) {
        for evt in delta.outbox_events {
            let seq = evt.seq;
            self.outbox.insert(seq, Arc::new(evt));
            while self.outbox.len() > MAX_OUTBOX_EVENTS {
                self.outbox.pop_first();
            }
        }
        for (id, next) in delta.hook_changes {
            let previous = if let Some(next) = next {
                self.enabled_hooks += usize::from(next.hook.enabled);
                self.hooks.insert(id.into(), Arc::new(next))
            } else {
                self.hooks.remove(id.as_str())
            };
            self.enabled_hooks -= usize::from(previous.is_some_and(|r| r.hook.enabled));
        }
        for rec in delta.pinned {
            self.hook_batch.insert(rec.seq, rec);
        }
        while self
            .hook_batch
            .first_key_value()
            .is_some_and(|(seq, _)| *seq <= delta.completed_through)
        {
            self.hook_batch.pop_first();
        }
        for target in delta.hook_outcomes {
            self.hook_outcomes.insert(target, ());
        }
        while self
            .hook_outcomes
            .first_key_value()
            .is_some_and(|(t, _)| t.seq <= delta.completed_through)
        {
            self.hook_outcomes.pop_first();
        }
        if let Some(bytes) = delta.dlq_bytes {
            self.dlq_bytes = bytes;
        }
        for (id, value) in delta.dlq_changes {
            if let Some(prev) = self.hook_dlq.remove(id.as_str()) {
                self.dlq_order
                    .remove(format!("{}/{id}", prev.hook_id).as_str());
            }
            if let Some(entry) = value {
                let id: Arc<str> = id.into();
                self.dlq_order
                    .insert(format!("{}/{id}", entry.hook_id).into(), id.clone());
                self.hook_dlq.insert(id, summary(entry));
            }
        }
        apply_arc_map_delta(&mut self.quotas, delta.upsert_quotas, Vec::new(), |q| {
            q.tenant_id.as_str()
        });
        apply_arc_map_delta(
            &mut self.ilm_policies,
            delta.upsert_ilm_policies,
            Vec::new(),
            |p| p.policy_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.storage_profiles,
            delta.upsert_storage_profiles,
            delta.delete_storage_profiles,
            |p| p.profile_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.bucket_profile_bindings,
            delta.upsert_bucket_bindings,
            Vec::new(),
            |b| b.bucket_incarnation.as_str(),
        );
        apply_arc_map_delta(
            &mut self.snapshot_schedules,
            delta.upsert_snapshot_schedules,
            Vec::new(),
            |s| s.schedule_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.scrub_iops_limits,
            delta.upsert_scrub_iops,
            Vec::new(),
            |r| r.target_node_id.as_str(),
        );
        apply_arc_map_delta(
            &mut self.rebalance_throttles,
            delta.upsert_rebalance_throttles,
            Vec::new(),
            |r| r.target.as_str(),
        );
    }
}
