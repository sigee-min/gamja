#![forbid(unsafe_code)]
//! Controller quota snapshot synchronization for [`AgentQuotaRuntime`].

use super::{AgentQuotaRuntime, parse_quota_scope};
use contracts::{
    containers::{Directory, Kind},
    ops::TenantQuota,
};
use model::{DatasetId, Result};
use pool::{QuotaRule, QuotaScope};
use std::{collections::BTreeSet, sync::Arc};
use transport::ControllerClient;

impl AgentQuotaRuntime {
    /// Atomically replace active quota rules from a controller `TenantQuota` snapshot.
    ///
    /// Existing byte counters and unchanged token buckets are preserved for retained scopes;
    /// newly added scopes matching an existing container are seeded from tracked dataset usage.
    pub fn sync_from_quotas(&self, quotas: &[TenantQuota]) -> Result<usize> {
        let mut mapped: Vec<(QuotaScope, QuotaRule)> = Vec::with_capacity(quotas.len());
        for quota in quotas {
            quota.validate()?;
            let scope = parse_quota_scope(&quota.tenant_id);
            let rule = quota.limits.to_pool_rule();
            rule.validate()?;
            mapped.push((scope, rule));
        }

        let buckets = self.catalog.containers(Kind::Bucket)?;
        let shares = self.catalog.containers(Kind::Share)?;
        let _usage = self.lock_fresh_usage_for_sync()?;
        {
            let _cache = self.cache_write.lock();
            let mut bucket_names = (**self.bucket_cache.load()).clone();
            let mut share_names = (**self.share_cache.load()).clone();
            bucket_names.extend(
                buckets
                    .into_iter()
                    .map(|entry| (DatasetId(entry.dataset), entry.name)),
            );
            share_names.extend(
                shares
                    .into_iter()
                    .map(|entry| (DatasetId(entry.dataset), entry.name)),
            );
            self.bucket_cache.store(Arc::new(bucket_names));
            self.share_cache.store(Arc::new(share_names));
        }
        let existing: BTreeSet<QuotaScope> = self.enforcer.active_scopes().into_iter().collect();
        let ts = self.now_ms();
        self.enforcer.sync_rules(&mapped, ts)?;
        for (scope, _) in &mapped {
            if !existing.contains(scope)
                && let Some(bytes) = self.tracked_bytes_for_scope(scope)
                && bytes > 0
            {
                self.enforcer.set_usage(scope, bytes, bytes);
            }
        }
        Ok(mapped.len())
    }

    /// Pull the latest `TenantQuota` rules from `gamja-controller`.
    ///
    /// Fail-safe on transient outages or invalid payloads: preserves all last-known rules
    /// untouched and returns `false` so the caller retries on the next tick.
    pub fn sync_from_controller(&self, controller: &ControllerClient) -> bool {
        let quotas = match controller.list_tenant_quotas() {
            Ok(q) => q,
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "controller quota sync failed; preserving last-known rules",
                    &[model::log::Field::display("error", &err)],
                );
                return false;
            }
        };
        match self.sync_from_quotas(&quotas) {
            Ok(_) => true,
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "controller quota snapshot invalid; preserving last-known rules",
                    &[model::log::Field::display("error", &err)],
                );
                false
            }
        }
    }
}
