//! Local P2 telemetry sampling backed by `<state_dir>/telemetry.ring` (32 MiB ceiling)
//! and `_gamja_ops` (`b"\x82ops/{1m,5m,1h}/..."`) rollups without blocking P0/P1 I/O.

use crate::config::AgentConfig;
use model::{Result, time::now_ms};
use pool::{
    DownsampleReport, MicroStoreRouter, MicroStoreShard, TelemetryRingBuffer, TelemetryRollupStore,
    TelemetrySample,
};
use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

/// Non-blocking P2 telemetry engine wrapping `TelemetryRingBuffer` + `TelemetryRollupStore`,
/// aggregating IO, memory, transaction, and disk capacity metrics strictly across `MicroStoreRouter` shards.
pub struct AgentTelemetryEngine {
    router: Arc<MicroStoreRouter>,
    ring: Arc<TelemetryRingBuffer>,
    rollups: Arc<TelemetryRollupStore>,
}

impl AgentTelemetryEngine {
    pub fn open(config: &AgentConfig, router: Arc<MicroStoreRouter>) -> Result<Self> {
        let state_dir = resolve_telemetry_state_dir(config);
        let ring = Arc::new(TelemetryRingBuffer::open(&state_dir)?);
        let rollups = Arc::new(router.primary_shard().telemetry_rollup_store(ring.clone()));
        Ok(Self {
            router,
            ring,
            rollups,
        })
    }

    pub fn ring(&self) -> &Arc<TelemetryRingBuffer> {
        &self.ring
    }

    fn unique_shards(&self) -> Vec<Arc<MicroStoreShard>> {
        let mut seen = BTreeSet::new();
        let mut shards = Vec::new();
        for shard in self.router.shards().iter() {
            if seen.insert(shard.store_id()) {
                shards.push(Arc::clone(shard));
            }
        }
        shards
    }

    /// Sample non-blocking store/memory/disk metrics across all shards and flush/downsample into
    /// `_gamja_ops` or `telemetry.ring`.
    pub fn sample_once(&self) -> Result<DownsampleReport> {
        self.sample_at(now_ms())
    }

    /// Deterministic sampling entry point at caller-provided `now_ms`.
    pub fn sample_at(&self, now_ms: u64) -> Result<DownsampleReport> {
        let mut reads = 0u64;
        let mut writes = 0u64;
        let mut read_bytes = 0u64;
        let mut write_bytes = 0u64;
        let mut errors = 0u64;
        let mem_used_bytes = self.router.memory_budget().telemetry().used_bytes;
        let mut cache_hits = 0u64;
        let mut transactions = 0u64;
        let mut disk_total_bytes = 0u64;
        let mut disk_used_bytes = 0u64;

        for shard in self.unique_shards() {
            let io = shard.telemetry();
            let mem = shard.memory_telemetry();
            let activity = shard.activity();
            reads = reads.saturating_add(io.reads);
            writes = writes.saturating_add(io.writes);
            read_bytes = read_bytes.saturating_add(io.read_bytes);
            write_bytes = write_bytes.saturating_add(io.write_bytes);
            errors = errors.saturating_add(io.errors);
            cache_hits = cache_hits.saturating_add(mem.cache.hits_total);
            transactions = transactions.saturating_add(activity.transactions as u64);
            if let Ok(stats) = shard.nonblocking_probe_stats() {
                for dev in stats.devices {
                    disk_total_bytes = disk_total_bytes.saturating_add(dev.capacity);
                    disk_used_bytes =
                        disk_used_bytes.saturating_add(dev.committed_tail.min(dev.capacity));
                }
            }
        }
        let disk_available_bytes = disk_total_bytes.saturating_sub(disk_used_bytes);

        let samples = [
            TelemetrySample::point("agent.io.reads", now_ms, reads),
            TelemetrySample::point("agent.io.writes", now_ms, writes),
            TelemetrySample::point("agent.io.read_bytes", now_ms, read_bytes),
            TelemetrySample::point("agent.io.write_bytes", now_ms, write_bytes),
            TelemetrySample::point("agent.io.errors", now_ms, errors),
            TelemetrySample::point("agent.memory.used_bytes", now_ms, mem_used_bytes),
            TelemetrySample::point("agent.memory.cache_hits", now_ms, cache_hits),
            TelemetrySample::point("agent.store.transactions", now_ms, transactions),
            TelemetrySample::point("agent.disk.total_bytes", now_ms, disk_total_bytes),
            TelemetrySample::point("agent.disk.used_bytes", now_ms, disk_used_bytes),
            TelemetrySample::point("agent.disk.available_bytes", now_ms, disk_available_bytes),
        ];
        for sample in samples {
            self.rollups.record_sample(sample)?;
        }
        self.rollups.downsample_and_prune(now_ms)
    }
}

/// Resolve `<state_dir>` for `telemetry.ring`:
/// 1. Explicit `metadata_directory` if configured (`<metadata_directory>/telemetry.ring`),
/// 2. Parent of `replication.catchup_directory` if writable,
/// 3. Per-device-stem `.telemetry` sibling directory when using image files,
/// 4. Per-node tempdir fallback for raw block devices (`/dev/*`).
fn resolve_telemetry_state_dir(config: &AgentConfig) -> PathBuf {
    if let Some(dir) = &config.datasets.metadata_directory {
        return dir.clone();
    }
    if let Some(repl) = &config.replication
        && let Some(parent) = repl.catchup_directory.parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.to_path_buf();
    }
    if let Some(dev0) = config.datasets.devices.first()
        && !dev0.starts_with("/dev")
        && let Some(parent) = dev0.parent()
        && !parent.as_os_str().is_empty()
    {
        let stem = dev0
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("node");
        return parent.join(format!("{stem}.telemetry"));
    }
    let safe_node: String = config
        .identity
        .node_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    std::env::temp_dir().join(format!("gamja-agent-{safe_node}"))
}
