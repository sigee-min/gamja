#![forbid(unsafe_code)]
//! Bounded batch scanning and ILM policy evaluation for [`AgentIlmRuntime`].

use super::{AgentIlmRuntime, IlmTickReport, STORAGE_CLASS_META_KEY};
use crate::lifecycle::{
    dataset::{ResolvedDataset, resolve_target_datasets},
    worm_guard::{RetentionView, is_worm_protected, resolve_object_created_at_ms},
};
use contracts::{
    object_meta::{self, ObjectMeta},
    ops::IlmPolicy,
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, ObjectVersion, Result};
use pool::{IlmObject, IlmPlan, IlmStorageClass, quota_ilm::is_internal_system_key};
use std::collections::{BTreeMap, BTreeSet};

struct PreparedBatch {
    plan: IlmPlan,
    versions: BTreeMap<String, ObjectVersion>,
}

impl AgentIlmRuntime {
    /// Execute one bounded deterministic ILM sweep at `now_ms`, honoring optional `signal`.
    pub fn tick_at(&self, now_ms: u64, signal: Option<&ShutdownSignal>) -> Result<IlmTickReport> {
        let mut report = IlmTickReport::default();
        if self.pool_runtime.is_follower() {
            return Ok(report);
        }

        let policies = self.policies.load();
        if policies.is_empty() {
            self.cursors.clear();
            self.counters.record_tick(now_ms, &report);
            return Ok(report);
        }

        let mut retention = RetentionView::read(&self.router, now_ms)?;
        let mut active_keys: BTreeSet<(String, u64)> = BTreeSet::new();
        let mut stopped = false;
        for policy in policies.iter() {
            if signal.is_some_and(ShutdownSignal::is_stopped) {
                stopped = true;
                break;
            }
            if policy.validate().is_err() || policy.rules.is_empty() {
                continue;
            }
            let targets = resolve_target_datasets(self.catalog.as_ref(), &policy.dataset)?;
            if targets.is_empty() {
                continue;
            }
            report.policies_evaluated += 1;
            for target in &targets {
                if signal.is_some_and(ShutdownSignal::is_stopped) {
                    stopped = true;
                    break;
                }
                if self.evaluate_target_batch(
                    policy,
                    target,
                    &mut retention,
                    now_ms,
                    &mut report,
                )? {
                    active_keys.insert((policy.policy_id.clone(), target.dataset_id.0));
                }
            }
            if stopped {
                break;
            }
        }

        if !stopped {
            self.cursors.retain(|k, _| active_keys.contains(k));
        }

        self.counters.record_tick(now_ms, &report);
        Ok(report)
    }

    fn evaluate_target_batch(
        &self,
        policy: &IlmPolicy,
        target: &ResolvedDataset,
        retention: &mut RetentionView,
        now_ms: u64,
        report: &mut IlmTickReport,
    ) -> Result<bool> {
        let Some(PreparedBatch { plan, versions }) = self.prepare_target_batch(
            policy,
            target,
            retention,
            now_ms,
            report,
            |dataset, key, version| self.is_marked_cold(dataset, key, version),
        )?
        else {
            return Ok(false);
        };

        self.execute_expirations(
            policy,
            target,
            &plan.to_expire,
            &versions,
            retention,
            report,
        )?;
        self.execute_transitions(policy, target, &plan.to_cold, &versions, now_ms, report);
        Ok(true)
    }

    /// Prepare a complete page before publishing its next cursor. Durable transition markers
    /// are consulted only after the evaluator has selected the winning action for each object.
    fn prepare_target_batch(
        &self,
        policy: &IlmPolicy,
        target: &ResolvedDataset,
        retention: &RetentionView,
        now_ms: u64,
        report: &mut IlmTickReport,
        mut read_marker: impl FnMut(DatasetId, &str, ObjectVersion) -> Result<bool>,
    ) -> Result<Option<PreparedBatch>> {
        let cursor_key = (policy.policy_id.clone(), target.dataset_id.0);
        let mut after = self.cursors.get(&cursor_key).flatten();

        let mut listed = Vec::with_capacity(self.batch_size.min(contracts::MAX_OBJECT_BATCH));
        while listed.len() < self.batch_size {
            let page_limit = (self.batch_size - listed.len()).min(contracts::MAX_OBJECT_BATCH);
            let page =
                match self
                    .objects
                    .list_objects(target.dataset_id, "", after.as_deref(), page_limit)
                {
                    Ok(page) => page,
                    Err(Error::NotFound) => return Ok(None),
                    Err(err) => return Err(err),
                };
            listed.extend(page.objects);
            after = page.next_cursor;
            if after.is_none() {
                break;
            }
        }
        let mut candidates: Vec<IlmObject> = Vec::with_capacity(listed.len());
        let mut candidate_versions = Vec::with_capacity(listed.len());

        for obj in listed {
            report.objects_scanned += 1;
            if is_internal_system_key(obj.key.as_bytes()) {
                report.skipped_internal += 1;
                continue;
            }
            let decoded_meta = match object_meta::decode(&obj.application_metadata) {
                Ok(meta) => meta,
                Err(err) => {
                    report.skipped_worm += 1;
                    model::log::warn(
                        "gamja-agent",
                        "ilm object skipped due to unreadable metadata",
                        &[
                            model::log::Field::str("policy_id", &policy.policy_id),
                            model::log::Field::str("dataset", &target.name),
                            model::log::Field::u64("dataset_id", target.dataset_id.0),
                            model::log::Field::str("key", &obj.key),
                            model::log::Field::display("error", &err),
                        ],
                    );
                    continue;
                }
            };
            if is_worm_protected(
                target,
                &obj.key,
                decoded_meta.as_ref(),
                retention.planning_locks(),
                now_ms,
            ) {
                report.skipped_worm += 1;
                continue;
            }
            let Some(created_at_ms) = resolve_object_created_at_ms(&obj, decoded_meta.as_ref())
            else {
                report.skipped_untracked += 1;
                continue;
            };
            let storage_class = metadata_storage_class(decoded_meta.as_ref());
            candidate_versions.push(obj.version);
            candidates.push(IlmObject {
                dataset_id: obj.dataset_id.0,
                key: obj.key,
                created_at_ms,
                size_bytes: obj.size,
                storage_class,
            });
        }

        let target_shard = self.router.shard_for_dataset_healthy(target.dataset_id)?;
        if target_shard.runtime().is_follower()
            || target_shard.is_fenced()
            || target_shard.is_draining()
        {
            return Ok(None);
        }
        let mut plan = target_shard.evaluate_ilm(&policy.rules, &candidates, now_ms)?;
        report.skipped_internal += plan.skipped_internal;

        // The version travels alongside its candidate without a second key allocation.
        // Only winners have their keys copied by the pure evaluator; move those original
        // candidate identities into the execution map rather than cloning them again.
        let versions: BTreeMap<_, _> = candidates
            .into_iter()
            .zip(candidate_versions)
            .map(|(candidate, version)| (candidate.key, version))
            .collect();

        let mut pending = Vec::with_capacity(plan.to_cold.len());
        for action in plan.to_cold {
            let version = versions.get(&action.key).ok_or_else(|| {
                Error::Corruption("ILM transition has no candidate version".into())
            })?;
            if !read_marker(DatasetId(action.dataset_id), &action.key, *version)? {
                pending.push(action);
            }
        }
        plan.to_cold = pending;
        self.cursors.insert(cursor_key, after);
        Ok(Some(PreparedBatch { plan, versions }))
    }
}

fn metadata_storage_class(meta: Option<&ObjectMeta>) -> IlmStorageClass {
    if meta.is_some_and(|meta| {
        meta.metadata.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case(STORAGE_CLASS_META_KEY) && v.eq_ignore_ascii_case("cold")
        })
    }) {
        IlmStorageClass::Cold
    } else {
        IlmStorageClass::Hot
    }
}

