//! Translate controller rules for the mounted storage authority.
use crate::catalog::Catalog;
use contracts::ops::TenantQuota;
use model::Result;
use pool::{MicroStoreRouter, QuotaEnforcer, QuotaScope, quota_ilm::Publication};
use std::sync::Arc;
use transport::ControllerClient;

/// Tenant limits bind to the verified owner. Resource limits require an explicit resource prefix.
pub fn parse_quota_scope(tenant_id: &str) -> QuotaScope {
    if let Some(bucket) = tenant_id.strip_prefix("bucket:")
        && !bucket.is_empty()
    {
        return QuotaScope::Bucket(bucket.to_owned());
    }
    if let Some(vol) = tenant_id
        .strip_prefix("volume:")
        .or_else(|| tenant_id.strip_prefix("share:"))
        && !vol.is_empty()
    {
        return QuotaScope::Volume(vol.to_owned());
    }
    if let Some(tenant) = tenant_id.strip_prefix("tenant:")
        && !tenant.is_empty()
        && tenant != "*"
    {
        return QuotaScope::Tenant(tenant.to_owned());
    }
    QuotaScope::Tenant(tenant_id.to_owned())
}

pub struct AgentQuotaRuntime(Arc<Publication>);

impl AgentQuotaRuntime {
    pub fn new(router: Arc<MicroStoreRouter>, catalog: Arc<Catalog>) -> Result<Self> {
        Publication::mount(&router, catalog).map(Self)
    }
    pub fn enforcer(&self) -> &Arc<QuotaEnforcer> {
        self.0.enforcer()
    }
    pub fn reload_durable_counters(&self) -> Result<()> {
        self.0.reload_durable_counters()
    }
    pub fn hard_rejections_total(&self) -> u64 {
        self.0.hard_rejections_total()
    }
    pub fn soft_warnings_total(&self) -> u64 {
        self.0.soft_warnings_total()
    }
    pub fn sync_from_quotas(&self, quotas: &[TenantQuota]) -> Result<usize> {
        let mut rules = Vec::with_capacity(quotas.len());
        for quota in quotas {
            quota.validate()?;
            rules.push((
                parse_quota_scope(&quota.tenant_id),
                quota.limits.to_pool_rule(),
            ));
        }
        self.0.activate(&rules)?;
        Ok(rules.len())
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
