use super::ControllerStore;
use super::snapshot::PersistentMap;
use contracts::{
    events::{HookConfig, HookDlqEntry, HookUpsertRequest, OutboxEventRecord},
    ops::{
        ClusterFeatureGate, ExternalAuthConfig, ExternalAuthRuntimeConfig, IlmPolicy,
        SnapshotSchedule, TenantQuota,
    },
    security_shield::{QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply, WormLockRecord},
};
use model::{Error, Result};
use std::sync::Arc;
use transport::control::RuntimeLimitsReply;
#[cfg(test)]
use transport::control::ScrubIopsLimitRecord;

impl ControllerStore {
    pub fn subscribe_outbox(&self) -> tokio::sync::broadcast::Receiver<OutboxEventRecord> {
        self.outbox_tx.subscribe()
    }

    /// Return the Raft-persisted monotonic webhook outbox dispatch cursor.
    pub fn outbox_dispatch_cursor(&self) -> u64 {
        self.snapshot.load().topology.meta.outbox_dispatch_cursor
    }

    /// Look up a recently committed outbox record by its `CloudEvent` id (O(1) tail scan).
    pub fn find_outbox_event_by_id(&self, event_id: &str) -> Option<Arc<OutboxEventRecord>> {
        self.snapshot
            .load()
            .ops
            .outbox
            .rev_values()
            .find(|rec| rec.event.id == event_id)
            .cloned()
    }

    /// Return `true` if at least one enabled webhook is configured in the replicated store.
    pub fn has_enabled_hooks(&self) -> bool {
        self.snapshot
            .load()
            .ops
            .hooks
            .values()
            .any(|h| h.hook.enabled)
    }

    pub fn list_outbox_events(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Result<Vec<Arc<OutboxEventRecord>>> {
        let snap = self.snapshot.load();
        Ok(snap
            .ops
            .outbox
            .range_from(&(since_seq.saturating_add(1)))
            .map(|(_, rec)| rec)
            .filter(|rec| rec.seq > since_seq)
            .take(limit)
            .cloned()
            .collect())
    }

    pub fn replay_outbox_events(
        &self,
        from_seq: u64,
        to_seq: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Arc<OutboxEventRecord>>> {
        let snap = self.snapshot.load();
        Ok(snap
            .ops
            .outbox
            .range_from(&from_seq)
            .map(|(_, rec)| rec)
            .take_while(|rec| to_seq.is_none_or(|max_seq| rec.seq <= max_seq))
            .take(limit)
            .cloned()
            .collect())
    }

    pub fn list_newest_outbox_events(
        &self,
        since_seq: u64,
        limit: usize,
    ) -> Vec<Arc<OutboxEventRecord>> {
        newest_outbox_window(&self.snapshot.load().ops.outbox, since_seq, limit)
    }

    pub fn list_hooks(&self) -> Result<Vec<HookConfig>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .hooks
            .values()
            .map(|h| h.hook.to_masked_config())
            .collect())
    }

    pub fn get_hook_internal(&self, hook_id: &str) -> Result<Option<Arc<HookUpsertRequest>>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .hooks
            .get(hook_id)
            .map(|r| Arc::new(r.hook.clone())))
    }

    pub fn list_hook_dlq(&self) -> Result<Vec<Arc<HookDlqEntry>>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .hook_dlq
            .values()
            .cloned()
            .collect())
    }

    pub fn get_hook_dlq(&self, entry_id: &str) -> Result<Option<Arc<HookDlqEntry>>> {
        Ok(self.snapshot.load().ops.hook_dlq.get(entry_id).cloned())
    }

    pub fn list_tenant_quotas(&self) -> Result<Vec<Arc<TenantQuota>>> {
        Ok(self.snapshot.load().ops.quotas.values().cloned().collect())
    }

    pub fn list_ilm_policies(&self) -> Result<Vec<Arc<IlmPolicy>>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .ilm_policies
            .values()
            .cloned()
            .collect())
    }

    pub fn list_snapshot_schedules(&self) -> Result<Vec<Arc<SnapshotSchedule>>> {
        Ok(self
            .snapshot
            .load()
            .ops
            .snapshot_schedules
            .values()
            .cloned()
            .collect())
    }

    pub(crate) fn upgrade_snapshot(&self) -> (super::AgentsSnapshot, Arc<ClusterFeatureGate>) {
        let snap = self.snapshot.load();
        (
            super::AgentsSnapshot::new(snap.topology.agents_sorted.clone()),
            snap.topology.effective_gate(),
        )
    }

    pub fn feature_gate(&self) -> Arc<ClusterFeatureGate> {
        Arc::clone(&self.snapshot.load().topology.feature_gate)
    }

    #[cfg(test)]
    pub fn external_auth_internal(&self) -> Arc<super::commands::StoredExternalAuthConfig> {
        Arc::clone(&self.snapshot.load().security.external_auth)
    }

    pub fn external_auth_config(&self) -> ExternalAuthConfig {
        self.snapshot
            .load()
            .security
            .external_auth
            .to_masked_config()
    }

    pub fn external_auth_runtime_config(&self) -> ExternalAuthRuntimeConfig {
        self.snapshot
            .load()
            .security
            .external_auth
            .to_runtime_config()
    }

    pub fn shield_policy(&self) -> Arc<ShieldPolicy> {
        Arc::clone(&self.snapshot.load().security.shield_policy)
    }

    pub fn get_worm_lock(&self, lock_id: &str) -> Result<Arc<WormLockRecord>> {
        self.snapshot
            .load()
            .security
            .worm_locks
            .get(lock_id)
            .cloned()
            .ok_or(Error::NotFound)
    }

    pub fn get_quarantined_principal(
        &self,
        principal_id: &str,
    ) -> Option<Arc<QuarantinedPrincipal>> {
        self.snapshot
            .load()
            .security
            .quarantined_principals
            .get(principal_id)
            .cloned()
    }

    pub fn shield_status(&self) -> ShieldStatusReply {
        let snap = self.snapshot.load();
        ShieldStatusReply {
            policy_revision: snap.topology.meta.shield_policy_revision,
            policy: (*snap.security.shield_policy).clone(),
            active_worm_locks: snap
                .security
                .worm_locks
                .values()
                .map(|l| (**l).clone())
                .collect(),
            quarantined_principals: snap
                .security
                .quarantined_principals
                .values()
                .map(|q| (**q).clone())
                .collect(),
            suspected_alerts_total: snap.security.shield_suspected_alerts_total,
        }
    }

    #[cfg(test)]
    pub fn get_scrub_iops_limit(&self, target_node_id: &str) -> Option<Arc<ScrubIopsLimitRecord>> {
        self.snapshot
            .load()
            .ops
            .scrub_iops_limits
            .get(target_node_id)
            .cloned()
    }

    pub fn runtime_limits(&self) -> RuntimeLimitsReply {
        let snap = self.snapshot.load();
        RuntimeLimitsReply {
            scrub_iops_limits: snap
                .ops
                .scrub_iops_limits
                .values()
                .map(|r| (**r).clone())
                .collect(),
            rebalance_throttles: snap
                .ops
                .rebalance_throttles
                .values()
                .map(|r| (**r).clone())
                .collect(),
        }
    }
}

fn newest_outbox_window(
    outbox: &PersistentMap<u64, Arc<OutboxEventRecord>>,
    since_seq: u64,
    limit: usize,
) -> Vec<Arc<OutboxEventRecord>> {
    let mut events: Vec<_> = outbox
        .rev_values()
        .take_while(|rec| rec.seq > since_seq)
        .take(limit)
        .cloned()
        .collect();
    events.reverse();
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::events::{CloudEvent, EventSeverity};

    #[test]
    fn newest_outbox_window_is_bounded_and_ascending_across_sequence_gaps() {
        let mut outbox = PersistentMap::default();
        assert!(newest_outbox_window(&outbox, 0, 16).is_empty());

        for seq in (2..=80).step_by(2) {
            let event = CloudEvent::new(
                seq.to_string(),
                "controller",
                "io.gamja.test",
                seq,
                "node",
                EventSeverity::Info,
                serde_json::Value::Null,
            );
            outbox.insert(
                seq,
                Arc::new(OutboxEventRecord {
                    seq,
                    created_at_ms: seq,
                    event,
                }),
            );
        }

        let sequences = |since_seq| {
            newest_outbox_window(&outbox, since_seq, 16)
                .iter()
                .map(|rec| rec.seq)
                .collect::<Vec<_>>()
        };
        assert_eq!(sequences(0), (50..=80).step_by(2).collect::<Vec<_>>());
        assert_eq!(sequences(77), [78, 80]);
        assert!(sequences(80).is_empty());
    }
}
