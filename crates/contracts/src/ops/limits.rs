#![forbid(unsafe_code)]
//! Hardware-derived zero-knob runtime limits and tenant quota contracts.

use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Hardware-derived zero-knob runtime resource limits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZeroKnobLimits {
    pub effective_ram_bytes: u64,
    pub page_cache_bytes: u64,
    pub write_buffer_bytes: u64,
    pub metadata_cache_bytes: u64,
    pub worker_threads: usize,
    pub io_queues: usize,
    pub max_concurrent_rebalance: usize,
    pub scrub_iops_limit: u64,
    pub max_open_files: u64,
}

/// Deterministically derive safe node resource budgets from host & cgroup hardware limits.
pub fn compute_zero_knob_limits(
    total_ram_bytes: u64,
    cpu_cores: usize,
    nvme_disks: usize,
    cgroup_ram_limit_bytes: Option<u64>,
) -> ZeroKnobLimits {
    let effective_ram_bytes = match cgroup_ram_limit_bytes {
        Some(limit) if total_ram_bytes == 0 => limit,
        Some(limit) => total_ram_bytes.min(limit),
        None => total_ram_bytes,
    };
    let page_cache_bytes = effective_ram_bytes / 100 * 40;
    let write_buffer_bytes = effective_ram_bytes / 100 * 15;
    let metadata_cache_bytes = effective_ram_bytes / 100 * 10;

    let cores = cpu_cores.clamp(1, 128);
    let disks = nvme_disks.max(1);
    let io_queues = disks
        .saturating_mul(2)
        .min(cores.saturating_mul(4))
        .clamp(1, 256);
    let max_concurrent_rebalance = disks.min(cores).clamp(1, 32);
    let scrub_iops_limit = (disks as u64).saturating_mul(500).clamp(100, 20_000);
    let max_open_files = (disks as u64).saturating_mul(2048).clamp(1024, 262_144);

    ZeroKnobLimits {
        effective_ram_bytes,
        page_cache_bytes,
        write_buffer_bytes,
        metadata_cache_bytes,
        worker_threads: cores,
        io_queues,
        max_concurrent_rebalance,
        scrub_iops_limit,
        max_open_files,
    }
}

/// Capacity, IOPS, bandwidth, and warning-threshold quota limits parameterized by limit
/// representation (`Option<u64>` for optional pool enforcement rules, `u64` for wire DTOs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaRule<T = Option<u64>> {
    pub soft_bytes: T,
    pub hard_bytes: T,
    pub max_iops: T,
    pub max_bandwidth_bps: T,
    pub warn_at_pct: u8,
}

impl QuotaRule<Option<u64>> {
    /// Validate optional capacity and rate-limit bounds for pool quota enforcement.
    pub fn validate(&self) -> Result<()> {
        if self.warn_at_pct == 0 || self.warn_at_pct > 100 {
            return Err(Error::InvalidArgument(
                "quota warn_at_pct must be in 1..=100".into(),
            ));
        }
        if let (Some(soft), Some(hard)) = (self.soft_bytes, self.hard_bytes)
            && soft > hard
        {
            return Err(Error::InvalidArgument(
                "quota soft_bytes cannot exceed hard_bytes".into(),
            ));
        }
        if self.max_iops == Some(0) {
            return Err(Error::InvalidArgument("quota max_iops must be >= 1".into()));
        }
        if self.max_bandwidth_bps == Some(0) {
            return Err(Error::InvalidArgument(
                "quota max_bandwidth_bps must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

impl QuotaRule<u64> {
    /// Validate concrete tenant quota bounds.
    pub fn validate(&self) -> Result<()> {
        if self.soft_bytes > self.hard_bytes {
            return Err(Error::InvalidArgument(
                "tenant quota soft_bytes cannot exceed hard_bytes".into(),
            ));
        }
        if self.warn_at_pct > 100 {
            return Err(Error::InvalidArgument(
                "tenant quota warn_at_pct must be <= 100".into(),
            ));
        }
        Ok(())
    }

    /// Convert a concrete wire quota rule into a pool enforcement rule.
    ///
    /// Zero-valued byte or rate fields represent unbounded limits (`None`).
    /// `warn_at_pct == 0` is normalized to `100` so soft-limit warnings trigger
    /// upon reaching `soft_bytes` (or `hard_bytes` if `soft_bytes == 0`).
    pub fn to_pool_rule(&self) -> QuotaRule<Option<u64>> {
        QuotaRule {
            soft_bytes: (self.soft_bytes > 0).then_some(self.soft_bytes),
            hard_bytes: (self.hard_bytes > 0).then_some(self.hard_bytes),
            max_iops: (self.max_iops > 0).then_some(self.max_iops),
            max_bandwidth_bps: (self.max_bandwidth_bps > 0).then_some(self.max_bandwidth_bps),
            warn_at_pct: if self.warn_at_pct == 0 {
                100
            } else {
                self.warn_at_pct.min(100)
            },
        }
    }
}

crate::deny_unknown_flattened! {
    /// Per-tenant capacity, IOPS, and bandwidth enforcement quota.
    pub struct TenantQuota(TenantQuotaWire, "TenantQuotaWire") {
        @field pub tenant_id: String,
        #[serde(flatten)] @field #[serde(flatten)] pub limits: QuotaRule<u64>,
    }
}

impl TenantQuota {
    pub fn validate(&self) -> Result<()> {
        if self.tenant_id.is_empty() || self.tenant_id.len() > 128 {
            return Err(Error::InvalidArgument("invalid tenant_id".into()));
        }
        self.limits.validate()
    }
}
