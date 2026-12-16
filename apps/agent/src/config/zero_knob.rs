use super::AgentConfig;
use contracts::ops::{ZeroKnobLimits, compute_zero_knob_limits};

/// Resolved Zero-Knob agent runtime tuning parameters (with optional explicit overrides).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroKnobRuntimeTuning {
    pub hardware: ZeroKnobLimits,
    pub max_connections: usize,
    pub memtable_budget_bytes: u64,
    pub wal_group_commit_max: usize,
    pub scrub_iops_cap: u64,
    pub background_worker_threads: usize,
}

/// Resolve Zero-Knob startup defaults from host/cgroup hardware and explicit config overrides.
pub fn resolve_zero_knob_limits(
    config: &AgentConfig,
    limits: &volume::Limits,
) -> ZeroKnobRuntimeTuning {
    let sys_mem = model::sys_mem::detect();
    let total_ram_bytes = sys_mem
        .host_total_bytes
        .filter(|&b| b > 0)
        .unwrap_or(limits.memory_bytes as u64);
    let cgroup_ram_limit_bytes = config
        .limits
        .memory_bytes
        .map(|b| b as u64)
        .or(sys_mem.cgroup_limit_bytes);
    let cpu_cores = std::thread::available_parallelism().map_or(1, |n| n.get());
    let nvme_disks = config
        .datasets
        .devices
        .len()
        .max(config.storage.microstore_disks.len())
        .max(1);

    resolve_zero_knob_limits_from(
        total_ram_bytes,
        cpu_cores,
        nvme_disks,
        cgroup_ram_limit_bytes,
        config,
        limits,
    )
}

/// Deterministic Zero-Knob resolver for testing hardware/cgroup/override combinations.
pub fn resolve_zero_knob_limits_from(
    total_ram_bytes: u64,
    cpu_cores: usize,
    nvme_disks: usize,
    cgroup_ram_limit_bytes: Option<u64>,
    config: &AgentConfig,
    limits: &volume::Limits,
) -> ZeroKnobRuntimeTuning {
    let hw = compute_zero_knob_limits(
        total_ram_bytes,
        cpu_cores,
        nvme_disks,
        cgroup_ram_limit_bytes,
    );

    let overrides = config.storage.zero_knob_overrides();

    let max_connections = overrides
        .max_connections
        .unwrap_or_else(|| hw.io_queues.saturating_mul(16).clamp(64, 1024));

    let memtable_budget_bytes = overrides
        .memtable_budget_bytes
        .or_else(|| config.limits.max_write_bytes.map(|b| b as u64))
        .unwrap_or_else(|| hw.write_buffer_bytes.max(limits.max_write_bytes as u64));

    let wal_group_commit_max = overrides
        .wal_group_commit_max
        .or(config.limits.max_write_operations)
        .unwrap_or_else(|| {
            hw.io_queues
                .saturating_mul(64)
                .clamp(64, limits.max_write_operations.max(64))
        });

    let scrub_iops_cap = overrides.scrub_iops_cap.unwrap_or(hw.scrub_iops_limit);

    let background_worker_threads = overrides
        .background_worker_threads
        .unwrap_or_else(|| hw.worker_threads.clamp(1, 32));

    ZeroKnobRuntimeTuning {
        hardware: hw,
        max_connections,
        memtable_budget_bytes,
        wal_group_commit_max,
        scrub_iops_cap,
        background_worker_threads,
    }
}
