//! Local P2 telemetry sampling backed by `<state_dir>/telemetry.ring` (32 MiB ceiling)
//! and `_gamja_ops` (`b"\x82ops/{1m,5m,1h}/..."`) rollups without blocking P0/P1 I/O.

use crate::config::AgentConfig;
use contracts::storage_telemetry::{IoTelemetryCounters, StoreActivity};
use model::{Result, time::now_ms};
use pool::{
    DownsampleReport, MicroStoreRouter, MicroStoreShard, TelemetryRingBuffer, TelemetryRollupStore,
    TelemetrySample,
};
use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

/// Pure point-in-time shard telemetry counters before cross-shard reduction or formatting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::runtime) struct ShardTelemetrySample {
    pub io: IoTelemetryCounters,
    pub cache: volume::CacheTelemetry,
    pub activity: StoreActivity,
    pub reusable_free_segments: u64,
    pub capacity_bytes: u64,
    pub committed_bytes: u64,
}

/// Read one shard's telemetry snapshot without blocking writer locks.
/// Uses `devices` verbatim when provided to preserve snapshot consistency; otherwise probes via
/// `nonblocking_probe_stats()` and treats probe errors as missing device samples.
pub(in crate::runtime) fn read_shard_sample(
    shard: &MicroStoreShard,
    devices: Option<&[volume::device::DeviceStats]>,
    include_reusable: bool,
) -> ShardTelemetrySample {
    let owned = if devices.is_none() {
        shard.nonblocking_probe_stats().ok().map(|s| s.devices)
    } else {
        None
    };
    let slice = devices.or(owned.as_deref()).unwrap_or(&[]);
    let (capacity_bytes, committed_bytes) = slice.iter().fold((0u64, 0u64), |(cap, used), dev| {
        (
            cap.saturating_add(dev.capacity),
            used.saturating_add(dev.committed_tail.min(dev.capacity)),
        )
    });
    ShardTelemetrySample {
        io: shard.telemetry().io,
        cache: shard.memory_telemetry().cache,
        activity: shard.activity(),
        reusable_free_segments: if include_reusable {
            shard.reusable_free_segments()
        } else {
            0
        },
        capacity_bytes,
        committed_bytes,
    }
}

/// Pure saturating reduction across shard snapshots.
/// Preserves the first shard's `io.latency` histogram verbatim and ANDs `activity.draining`.
pub(in crate::runtime) fn aggregate_shard_samples(
    samples: &[ShardTelemetrySample],
) -> ShardTelemetrySample {
    let Some((first, rest)) = samples.split_first() else {
        return ShardTelemetrySample::default();
    };
    let mut total = *first;
    for s in rest {
        let (ti, si) = (&mut total.io, &s.io);
        ti.reads = ti.reads.saturating_add(si.reads);
        ti.writes = ti.writes.saturating_add(si.writes);
        ti.read_bytes = ti.read_bytes.saturating_add(si.read_bytes);
        ti.write_bytes = ti.write_bytes.saturating_add(si.write_bytes);
        ti.errors = ti.errors.saturating_add(si.errors);
        let (tc, sc) = (&mut total.cache, &s.cache);
        tc.small_entries = tc.small_entries.saturating_add(sc.small_entries);
        tc.main_entries = tc.main_entries.saturating_add(sc.main_entries);
        tc.ghost_entries = tc.ghost_entries.saturating_add(sc.ghost_entries);
        tc.hits_total = tc.hits_total.saturating_add(sc.hits_total);
        tc.misses_total = tc.misses_total.saturating_add(sc.misses_total);
        tc.promotions_total = tc.promotions_total.saturating_add(sc.promotions_total);
        let (ta, sa) = (&mut total.activity, &s.activity);
        ta.transactions = ta.transactions.saturating_add(sa.transactions);
        ta.journal_appends = ta.journal_appends.saturating_add(sa.journal_appends);
        ta.journal_waiters = ta.journal_waiters.saturating_add(sa.journal_waiters);
        ta.read_views = ta.read_views.saturating_add(sa.read_views);
        ta.write_waiters = ta.write_waiters.saturating_add(sa.write_waiters);
        ta.draining &= sa.draining;
        total.reusable_free_segments = total
            .reusable_free_segments
            .saturating_add(s.reusable_free_segments);
        total.capacity_bytes = total.capacity_bytes.saturating_add(s.capacity_bytes);
        total.committed_bytes = total.committed_bytes.saturating_add(s.committed_bytes);
    }
    total
}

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
        let samples: Vec<ShardTelemetrySample> = self
            .unique_shards()
            .into_iter()
            .map(|shard| read_shard_sample(&shard, None, false))
            .collect();
        let totals = aggregate_shard_samples(&samples);
        let mem_used_bytes = self.router.memory_budget().telemetry().used_bytes;
        let disk_available_bytes = totals.capacity_bytes.saturating_sub(totals.committed_bytes);

        let samples = [
            TelemetrySample::point("agent.io.reads", now_ms, totals.io.reads),
            TelemetrySample::point("agent.io.writes", now_ms, totals.io.writes),
            TelemetrySample::point("agent.io.read_bytes", now_ms, totals.io.read_bytes),
            TelemetrySample::point("agent.io.write_bytes", now_ms, totals.io.write_bytes),
            TelemetrySample::point("agent.io.errors", now_ms, totals.io.errors),
            TelemetrySample::point("agent.memory.used_bytes", now_ms, mem_used_bytes),
            TelemetrySample::point("agent.memory.cache_hits", now_ms, totals.cache.hits_total),
            TelemetrySample::point(
                "agent.store.transactions",
                now_ms,
                totals.activity.transactions as u64,
            ),
            TelemetrySample::point("agent.disk.total_bytes", now_ms, totals.capacity_bytes),
            TelemetrySample::point("agent.disk.used_bytes", now_ms, totals.committed_bytes),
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
