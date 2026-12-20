#![forbid(unsafe_code)]
//! ILM action execution (CAS expiration and cold-tier marker durability) for [`AgentIlmRuntime`].

use super::{AgentIlmRuntime, COLD_MARKER_LEN, IlmTickReport, ilm_cold_marker_key};
use crate::lifecycle::{dataset::ResolvedDataset, worm_guard::RetentionView};
use contracts::{ops::IlmPolicy, storage::KvBatchOp};
use model::{DatasetId, Error, ObjectCondition, ObjectVersion, Result};
use pool::{WormRetentionFence, quota_ilm::is_internal_system_key};
use std::collections::BTreeMap;

impl AgentIlmRuntime {
    /// Delete planned expirations whose retention state is still unprotected at approval time.
    ///
    /// The plan's retention decision is never trusted at execution. Each delete is approved under
    /// the shared [`WormRetentionFence`]: all mounted shards must hold write authority, and
    /// `retention` is re-read when a seal, a role change, or a shard attachment advanced its
    /// epoch. The key is re-checked against it and the delete commits before the fence drops.
    /// Object Lock metadata (legal hold, retain-until) is bound to the evaluated version through
    /// the `ObjectCondition::Version` delete, so any retention rewrite since evaluation conflicts.
    /// Mixed authority or a lock read failure fails the rest of the batch closed.
    pub(super) fn execute_expirations(
        &self,
        policy: &IlmPolicy,
        target: &ResolvedDataset,
        actions: &[pool::IlmPlannedAction],
        versions: &BTreeMap<String, ObjectVersion>,
        retention: &mut RetentionView,
        report: &mut IlmTickReport,
    ) -> Result<()> {
        for action in actions {
            if is_internal_system_key(action.key.as_bytes()) {
                report.skipped_internal += 1;
                continue;
            }
            let Some(&version) = versions.get(&action.key) else {
                continue;
            };
            let fence = WormRetentionFence::enter();
            if retention.protects(&fence, &self.router, target, &action.key)? {
                report.skipped_worm += 1;
                continue;
            }
            match self.objects.delete_object(
                target.dataset_id,
                &action.key,
                ObjectCondition::Version(version),
            ) {
                Ok(()) => {
                    let _ = self.delete_cold_marker(target.dataset_id, &action.key);
                    report.expired_objects += 1;
                    report.expired_bytes = report.expired_bytes.saturating_add(action.size_bytes);
                    model::log::info(
                        "gamja-agent",
                        "ilm object expired and deleted",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("rule_id", &action.rule_id),
                            model::log::Field::str("dataset", &target.name),
                            model::log::Field::u64("dataset_id", target.dataset_id.0),
                            model::log::Field::str("key", &action.key),
                            model::log::Field::u64("age_days", action.age_days),
                            model::log::Field::u64("size_bytes", action.size_bytes),
                        ],
                    );
                }
                Err(Error::Conflict(_)) | Err(Error::NotFound) => {
                    report.skipped_conflict += 1;
                }
                Err(err) => {
                    model::log::warn(
                        "gamja-agent",
                        "ilm expire deletion skipped due to storage error",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("key", &action.key),
                            model::log::Field::display("error", &err),
                        ],
                    );
                }
            }
            drop(fence);
        }
        Ok(())
    }

    fn verify_live_bucket_instance(
        &self,
        target: &ResolvedDataset,
    ) -> Result<Option<contracts::containers::BucketInstance>> {
        use crate::lifecycle::dataset::ResolvedContainer;
        use contracts::containers::Directory;
        match target.container {
            ResolvedContainer::Share => Ok(None),
            ResolvedContainer::Bucket(planned) => {
                if planned.dataset != target.dataset_id {
                    return Err(Error::Conflict(
                        format!(
                            "planned bucket '{}' dataset mismatch (target {}, instance {})",
                            target.name, target.dataset_id.0, planned.dataset.0
                        )
                        .into(),
                    ));
                }
                let live = self.catalog.bucket_instance(&target.name)?;
                if live != planned {
                    return Err(Error::Conflict(
                        format!(
                            "bucket '{}' identity changed between selection and execution (planned {}:{}:{}, live {}:{}:{})",
                            target.name,
                            planned.dataset.0,
                            planned.revision,
                            planned.owner_generation,
                            live.dataset.0,
                            live.revision,
                            live.owner_generation,
                        )
                        .into(),
                    ));
                }
                Ok(Some(live))
            }
        }
    }

    pub(super) fn execute_transitions(
        &self,
        policy: &IlmPolicy,
        target: &ResolvedDataset,
        actions: &[pool::IlmPlannedAction],
        versions: &BTreeMap<String, ObjectVersion>,
        now_ms: u64,
        report: &mut IlmTickReport,
    ) {
        use contracts::ops::IlmAction;
        for action in actions {
            if is_internal_system_key(action.key.as_bytes()) {
                report.skipped_internal += 1;
                continue;
            }
            let Some(&version) = versions.get(&action.key) else {
                continue;
            };
            let bucket_instance = match self.verify_live_bucket_instance(target) {
                Ok(instance) => instance,
                Err(err) => {
                    report.failed_transitions += 1;
                    model::log::warn(
                        "gamja-agent",
                        "ilm cold-tier transition rejected: bucket identity verification failed",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("rule_id", &action.rule_id),
                            model::log::Field::str("dataset", &target.name),
                            model::log::Field::u64("dataset_id", target.dataset_id.0),
                            model::log::Field::str("key", &action.key),
                            model::log::Field::display("error", &err),
                        ],
                    );
                    continue;
                }
            };
            let explicit_dest = policy
                .rules
                .iter()
                .find(|r| r.id == action.rule_id)
                .and_then(|r| match &r.action {
                    IlmAction::TransitionCold {
                        target_profile_id: Some(id),
                        target_profile_revision,
                        ..
                    } => Some((id.as_str(), *target_profile_revision)),
                    _ => None,
                });
            let dest_profile = match self
                .profiles
                .resolve_ilm_cold_destination(bucket_instance, explicit_dest)
            {
                Ok(p) => p,
                Err(err) => {
                    report.failed_transitions += 1;
                    model::log::warn(
                        "gamja-agent",
                        "ilm cold-tier transition rejected: no valid destination profile",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("rule_id", &action.rule_id),
                            model::log::Field::str("key", &action.key),
                            model::log::Field::display("error", &err),
                        ],
                    );
                    continue;
                }
            };
            if let Err(err) = self.execute_single_transition(
                super::transition::TransitionContext {
                    policy_id: &policy.policy_id,
                    rule_id: &action.rule_id,
                    target,
                    key: &action.key,
                    expected_version: version,
                    dest_profile: &dest_profile,
                    age_days: action.age_days,
                    now_ms,
                },
                report,
            ) {
                report.failed_transitions += 1;
                model::log::warn(
                    "gamja-agent",
                    "ilm physical cold-tier transition failed without reporting success",
                    &[
                        model::log::Field::str("policy_id", &policy.policy_id),
                        model::log::Field::str("rule_id", &action.rule_id),
                        model::log::Field::str("key", &action.key),
                        model::log::Field::str("profile_id", &dest_profile.profile_id),
                        model::log::Field::display("error", &err),
                    ],
                );
            }
        }
    }

    pub(super) fn write_cold_marker(
        &self,
        dataset: DatasetId,
        key: &str,
        version: ObjectVersion,
        now_ms: u64,
    ) -> Result<()> {
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        let marker_key = ilm_cold_marker_key(dataset, key);
        let mut payload = [0u8; COLD_MARKER_LEN];
        payload[..32].copy_from_slice(&version.0);
        payload[32..40].copy_from_slice(&now_ms.to_be_bytes());
        shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Put(&marker_key, &payload)])
    }

    fn delete_cold_marker(&self, dataset: DatasetId, key: &str) -> Result<()> {
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        let marker_key = ilm_cold_marker_key(dataset, key);
        shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Delete(&marker_key)])
    }
}
