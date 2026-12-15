//! Validate a legacy policy before borrowing its existing table.

use super::{bucket_toggle::unowned_table, runtime::AutoRagRuntime};
use contracts::{
    auto_rag::{
        AutoRagPolicy, BucketAutoIndexJobRecord, PutBucketAutoIndexReq,
        auto_index_legacy_table_not_owned, bucket_auto_index_policy_id,
    },
    table::TableSchema,
};
use model::{Result, time::now_ms};
use std::sync::atomic::Ordering;
use table::auto_rag::validate_rag_target;

impl AutoRagRuntime {
    pub(super) fn disable_borrowed_bucket(
        &self,
        req: &PutBucketAutoIndexReq,
        existing_policy: Option<AutoRagPolicy>,
        target_table: &str,
        epoch: &mut u64,
    ) -> Result<()> {
        if req.provider_id.is_some() {
            return Err(auto_index_legacy_table_not_owned(target_table));
        }
        self.remove_bucket_policy(
            &bucket_auto_index_policy_id(&req.bucket)?,
            existing_policy,
            epoch,
        )?;
        self.zero_egress_worker().delete_bucket_job(&req.bucket)
    }

    pub(super) fn remove_bucket_policy(
        &self,
        id: &str,
        mut observed: Option<AutoRagPolicy>,
        epoch: &mut u64,
    ) -> Result<()> {
        let worker = self.zero_egress_worker();
        // Disable ingest before bounded cleanup, then delete only that revision.
        if let Some(policy) = observed.as_ref().filter(|p| p.enabled) {
            let mut disabled = policy.clone();
            disabled.enabled = false;
            disabled.updated_at_ms = now_ms();
            if let Some(binding) = &policy.binding {
                disabled.binding = Some(binding.next_revision()?);
            }
            worker.replace_policy(&disabled, Some(policy))?;
            observed = Some(disabled);
            *epoch = epoch.saturating_add(1);
            self.policy_epoch.store(*epoch, Ordering::Release);
        }
        worker.delete_observed(id, observed.as_ref())?;
        *epoch = epoch.saturating_add(1);
        self.policy_epoch.store(*epoch, Ordering::Release);
        Ok(())
    }

    pub(super) fn trusted_legacy_policy(
        &self,
        policy: &AutoRagPolicy,
        requested_provider: Option<&str>,
    ) -> Result<AutoRagPolicy> {
        let mut trusted = policy.clone();
        if requested_provider.is_some() && requested_provider != policy.provider_id.as_deref() {
            return Err(auto_index_legacy_table_not_owned(&policy.target_table));
        }
        self.bind_provider(&mut trusted, true)?;
        if policy.provider_dims != trusted.provider_dims {
            return Err(auto_index_legacy_table_not_owned(&policy.target_table));
        }
        trusted.validate()?;
        Ok(trusted)
    }

    pub(super) fn adopt_legacy_bucket_job(
        &self,
        policy: &AutoRagPolicy,
        schema: &TableSchema,
    ) -> Result<BucketAutoIndexJobRecord> {
        if schema.name != policy.target_table
            || schema.is_platform_managed()
            || validate_rag_target(schema, policy).is_err()
        {
            return Err(unowned_table(&policy.target_table));
        }
        Ok(BucketAutoIndexJobRecord {
            bucket: policy.source_bucket.clone(),
            policy_id: policy.policy_id.clone(),
            target_table: policy.target_table.clone(),
            active_generation: 0,
            active_table_id: schema.id,
            owned: false,
            activated_at: 0,
            active_provider_fingerprint: policy.provider_fingerprint(),
            backfill_cursor_after_key: None,
            backfill_done: false,
            backfill_indexed: 0,
            backfill_pending: 0,
            backfill_failed: 0,
            pending_generation: None,
            retiring_generations: Vec::new(),
            last_reconciled_ms: None,
            updated_at_ms: policy.updated_at_ms,
        })
    }
}
