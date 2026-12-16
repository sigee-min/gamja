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

#[cfg(test)]
#[path = "cold_marker_tests.rs"]
mod cold_marker_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Catalog;
    use contracts::{
        containers::{Create, Directory, Kind, UploadActivity},
        ops::{IlmAction as WireIlmAction, IlmRule as WireIlmRule},
    };
    use model::{DatasetId, ObjectCondition};
    use std::sync::Arc;

    fn test_policy(policy_id: &str, dataset: &str) -> IlmPolicy {
        IlmPolicy {
            policy_id: policy_id.into(),
            dataset: dataset.into(),
            rules: vec![WireIlmRule {
                id: "expire-old".into(),
                prefix: "logs/".into(),
                action: WireIlmAction::Expire { after_days: 30 },
                enabled: true,
            }],
            updated_at_ms: 1_700_000_000_000,
        }
    }

    #[test]
    fn tick_prunes_deleted_policy_and_bucket_cursors_while_preserving_active_ones() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("ilm-cursor-prune.img");
        drop(pool::Pool::create_image(
            &image,
            16 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            volume::Limits::default(),
        )?);
        struct NoUploads;
        impl UploadActivity for NoUploads {
            fn has_pending(&self, _: DatasetId) -> model::Result<bool> {
                Ok(false)
            }
        }
        let uploads = Arc::new(NoUploads);
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(owner.clone())?);
        let catalog = Catalog::open(
            owner.clone(),
            Arc::clone(&router),
            &toml::from_str("devices = []").unwrap(),
            None,
            uploads,
        )?;
        let objects = owner.pool().offline_user_objects();
        let runtime = AgentIlmRuntime::new(
            router,
            owner.runtime().clone(),
            catalog.clone(),
            objects.clone(),
            2,
        );

        let keep = catalog.create(Create {
            kind: Kind::Bucket,
            name: "keep".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let ephemeral = catalog.create(Create {
            kind: Kind::Bucket,
            name: "ephemeral".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;

        // Populate 3 keys per bucket so batch_size=2 yields an active pagination cursor.
        for i in 0..3 {
            let key = format!("data/obj-{i}.bin");
            objects.put_object_bytes(
                DatasetId(keep.dataset),
                &key,
                b"v",
                ObjectCondition::Missing,
                b"",
            )?;
            objects.put_object_bytes(
                DatasetId(ephemeral.dataset),
                &key,
                b"v",
                ObjectCondition::Missing,
                b"",
            )?;
        }

        let p_all = test_policy("p-all", "*");
        let p_temp = test_policy("p-temp", "ephemeral");
        runtime.sync_policies(&[p_all.clone(), p_temp])?;

        let now_ms = 1_700_000_000_000;
        runtime.tick_at(now_ms, None)?;

        assert_eq!(runtime.cursors.len(), 3);
        assert!(
            runtime
                .cursors
                .get(&("p-all".into(), keep.dataset))
                .is_some()
        );
        assert!(
            runtime
                .cursors
                .get(&("p-all".into(), ephemeral.dataset))
                .is_some()
        );
        assert!(
            runtime
                .cursors
                .get(&("p-temp".into(), ephemeral.dataset))
                .is_some()
        );
        assert!(
            runtime
                .cursors
                .get(&("p-all".into(), keep.dataset))
                .flatten()
                .is_some(),
            "active bucket should retain a pagination cursor after first partial batch"
        );

        // Remove all objects from `ephemeral` and delete the bucket; also inject a stale entry
        // directly to confirm `tick_at` prunes keys not covered by active policies/datasets.
        for i in 0..3 {
            objects.delete_object(
                DatasetId(ephemeral.dataset),
                &format!("data/obj-{i}.bin"),
                ObjectCondition::Any,
            )?;
        }
        catalog.delete(Kind::Bucket, "ephemeral", ephemeral.revision)?;
        runtime
            .cursors
            .insert(("ghost-policy".into(), 9999), Some("stale".into()));

        // Keep wildcard `p-all` active (only `keep` remains in catalog) and drop `p-temp`.
        runtime.sync_policies(&[p_all])?;
        // Re-inject a stale cursor for a deleted policy to verify `tick_at` itself prunes it too.
        runtime
            .cursors
            .insert(("deleted-policy".into(), 8888), Some("stale".into()));

        runtime.tick_at(now_ms, None)?;

        assert_eq!(
            runtime.cursors.len(),
            1,
            "stale policy and deleted bucket cursors must be pruned"
        );
        assert!(
            runtime
                .cursors
                .get(&("p-all".into(), keep.dataset))
                .is_some()
        );

        // When no policies remain active, the next tick clears all cursors.
        runtime.sync_policies(&[])?;
        runtime
            .cursors
            .insert(("orphan".into(), keep.dataset), Some("stale".into()));
        runtime.tick_at(now_ms, None)?;
        assert!(runtime.cursors.is_empty());
        assert!(runtime.cursors.capacity() >= super::super::MAX_ILM_CURSORS);

        Ok(())
    }

    #[test]
    fn tick_propagates_catalog_errors_without_wiping_cursors_and_preserves_valid_empty_selectors()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("ilm-catalog-err.img");
        drop(pool::Pool::create_image(
            &image,
            16 << 20,
            volume::Limits::default(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            &[image],
            volume::Limits::default(),
        )?);
        struct NoUploads;
        impl UploadActivity for NoUploads {
            fn has_pending(&self, _: DatasetId) -> model::Result<bool> {
                Ok(false)
            }
        }
        let uploads = Arc::new(NoUploads);
        let router = Arc::new(pool::MicroStoreRouter::for_primary_owner(owner.clone())?);
        let catalog = Catalog::open(
            owner.clone(),
            Arc::clone(&router),
            &toml::from_str("devices = []").unwrap(),
            None,
            uploads,
        )?;
        let objects = owner.pool().offline_user_objects();
        let runtime = AgentIlmRuntime::new(
            router,
            owner.runtime().clone(),
            catalog.clone(),
            objects.clone(),
            2,
        );

        let active = catalog.create(Create {
            kind: Kind::Bucket,
            name: "active".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        for i in 0..3 {
            objects.put_object_bytes(
                DatasetId(active.dataset),
                &format!("data/obj-{i}.bin"),
                b"v",
                ObjectCondition::Missing,
                b"",
            )?;
        }

        let p_active = test_policy("p-active", "active");
        let p_missing = test_policy("p-missing", "missing-bucket");
        runtime.sync_policies(&[p_active, p_missing.clone()])?;

        let now_ms = 1_700_000_000_000;
        let report = runtime.tick_at(now_ms, None)?;
        assert_eq!(report.policies_evaluated, 1);
        assert_eq!(runtime.stats().ticks_total, 1);
        assert!(
            runtime
                .cursors
                .get(&("p-active".into(), active.dataset))
                .flatten()
                .is_some(),
            "active bucket should hold a pagination cursor before catalog fault"
        );

        // Corrupt the CatalogKv control row in volume::Store to trigger Error::Corruption.
        let control_key = b"\x81pool/protocol/v1/\x0acontainers\0control";
        let original = owner
            .raw_store()
            .snapshot()?
            .get(control_key)?
            .expect("catalog control row must exist")
            .to_vec();
        let mut corrupted = original.clone();
        corrupted[0] ^= 0xFF;
        owner
            .raw_store()
            .transaction_wait(std::time::Duration::from_secs(2), |tx| {
                tx.put(control_key, &corrupted)
            })?;

        let err = runtime.tick_at(now_ms + 1_000, None).unwrap_err();
        assert!(
            matches!(err, Error::Corruption(_)),
            "expected catalog Corruption error, got {err:?}"
        );
        assert_eq!(
            runtime.stats().ticks_total,
            1,
            "failed catalog resolution must not increment ticks_total"
        );
        assert!(
            runtime
                .cursors
                .get(&("p-active".into(), active.dataset))
                .flatten()
                .is_some(),
            "failed catalog resolution must preserve active pagination cursors"
        );

        // Restore catalog control row and verify valid empty selector returns Ok(report)
        // while pruning cursors for removed policies.
        owner
            .raw_store()
            .transaction_wait(std::time::Duration::from_secs(2), |tx| {
                tx.put(control_key, &original)
            })?;
        runtime.sync_policies(&[p_missing])?;
        let empty_report = runtime.tick_at(now_ms + 2_000, None)?;
        assert_eq!(empty_report.policies_evaluated, 0);
        assert_eq!(runtime.stats().ticks_total, 2);
        assert!(runtime.cursors.is_empty());

        Ok(())
    }
}
