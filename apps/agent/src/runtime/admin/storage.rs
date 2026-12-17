use super::AgentAdminService;
use crate::config::encode_hex;
use contracts::agent::{
    AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome, DeviceOpRequest,
    DeviceTelemetry, DiskGcStats, ElasticMemoryStats, IoTelemetryCounters, MaintenanceKind,
    NodeState, OnlineGcReport, OnlineGcRequest, StoreActivity,
};
use model::{Error, Result};
use std::path::Path;
use std::time::{Duration, Instant};

const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_DRAIN_TIMEOUT_MS: u64 = 3_600_000;

impl AgentAdminService {
    pub(super) fn build_telemetry(&self) -> Result<AgentTelemetry> {
        let primary = self.microstore_router.primary_shard();
        self.build_telemetry_with_stats(primary.probe_stats()?)
    }

    pub(in crate::runtime) fn heartbeat_status(&self) -> Result<AgentStatus> {
        let primary = self.microstore_router.primary_shard();
        Ok(self
            .build_telemetry_with_stats(primary.nonblocking_probe_stats()?)?
            .status)
    }

    fn build_telemetry_with_stats(&self, stats: volume::device::Stats) -> Result<AgentTelemetry> {
        let primary = self.microstore_router.primary_shard();
        let mut mem = primary.memory_telemetry();
        mem.budget = self.microstore_router.memory_budget().telemetry();
        let mut activity = primary.activity();
        let mut io_raw = primary.telemetry();
        let gc_snap = self.housekeeping.online_gc_snapshot();
        let mut reusable_free = primary.reusable_free_segments();
        let repl_status = self.replication.as_ref().map(|r| r.status()).transpose()?;

        let (devices, mut capacity_bytes, mut committed_bytes) =
            collect_device_telemetry(stats.devices);
        let primary_id = primary.store_id();
        for shard in self.microstore_router.shards().iter() {
            if shard.store_id() == primary_id {
                continue;
            }
            let s_io = shard.telemetry();
            let s_mem = shard.memory_telemetry();
            let s_act = shard.activity();
            io_raw.reads = io_raw.reads.saturating_add(s_io.reads);
            io_raw.writes = io_raw.writes.saturating_add(s_io.writes);
            io_raw.read_bytes = io_raw.read_bytes.saturating_add(s_io.read_bytes);
            io_raw.write_bytes = io_raw.write_bytes.saturating_add(s_io.write_bytes);
            io_raw.errors = io_raw.errors.saturating_add(s_io.errors);
            mem.cache.small_entries = mem
                .cache
                .small_entries
                .saturating_add(s_mem.cache.small_entries);
            mem.cache.main_entries = mem
                .cache
                .main_entries
                .saturating_add(s_mem.cache.main_entries);
            mem.cache.ghost_entries = mem
                .cache
                .ghost_entries
                .saturating_add(s_mem.cache.ghost_entries);
            mem.cache.hits_total = mem.cache.hits_total.saturating_add(s_mem.cache.hits_total);
            mem.cache.misses_total = mem
                .cache
                .misses_total
                .saturating_add(s_mem.cache.misses_total);
            mem.cache.promotions_total = mem
                .cache
                .promotions_total
                .saturating_add(s_mem.cache.promotions_total);
            activity.transactions = activity.transactions.saturating_add(s_act.transactions);
            activity.journal_appends = activity
                .journal_appends
                .saturating_add(s_act.journal_appends);
            activity.journal_waiters = activity
                .journal_waiters
                .saturating_add(s_act.journal_waiters);
            activity.read_views = activity.read_views.saturating_add(s_act.read_views);
            activity.write_waiters = activity.write_waiters.saturating_add(s_act.write_waiters);
            activity.draining &= s_act.draining;
            reusable_free = reusable_free.saturating_add(shard.reusable_free_segments());
            if let Ok(s_stats) = shard.nonblocking_probe_stats() {
                for dev in s_stats.devices {
                    capacity_bytes = capacity_bytes.saturating_add(dev.capacity);
                    committed_bytes =
                        committed_bytes.saturating_add(dev.committed_tail.min(dev.capacity));
                }
            }
        }
        let all_fenced = self.microstore_router.all_shards_fenced()
            || (self.microstore_router.shards().len() == 1 && stats.fenced)
            || repl_status.as_ref().is_some_and(|r| r.fenced);
        let any_fenced = self.microstore_router.any_shard_fenced() || stats.fenced;
        let current_state = self.current_node_state();
        let node_state = if all_fenced {
            NodeState::Fenced
        } else if any_fenced && current_state == NodeState::Active {
            NodeState::Degraded
        } else {
            current_state
        };
        let repl_view = self.resolve_replication_view(repl_status.as_ref());

        let status = AgentStatus {
            replica_id: self.replica_id,
            pool_id: self.pool_id_hex.clone(),
            node_id: self.node_id.clone(),
            rack: self.rack.clone(),
            node_state,
            role: repl_view.role,
            group_id: repl_view.group_id,
            last_term: repl_view.last_term,
            last_order: repl_view.last_order,
            committed_order: repl_view.committed_order,
            applied_order: repl_view.applied_order,
            generation: stats.generation,
            uptime_secs: self.started.elapsed().as_secs(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            disk: build_disk_gc_stats(
                capacity_bytes,
                committed_bytes,
                reusable_free,
                stats.append_only,
                &gc_snap,
            ),
            memory: build_elastic_memory_stats(&mem),
            replication: repl_status,
            activity: StoreActivity {
                transactions: activity.transactions,
                journal_appends: activity.journal_appends,
                journal_waiters: activity.journal_waiters,
                read_views: activity.read_views,
                write_waiters: activity.write_waiters,
                draining: activity.draining || node_state == NodeState::Draining,
            },
            rpc_addr: (**self.rpc_addr.load()).clone(),
            metrics_addr: self.metrics_addr.load().as_deref().cloned(),
            in_flight_maintenance: self.maintenance.snapshot(),
        };
        let io = IoTelemetryCounters {
            reads: io_raw.reads,
            writes: io_raw.writes,
            read_bytes: io_raw.read_bytes,
            write_bytes: io_raw.write_bytes,
            errors: io_raw.errors,
            latency: io_raw.latency,
        };
        Ok(AgentTelemetry {
            status,
            io_counter_epoch: self.io_counter_epoch,
            io,
            devices,
            table: None,
        })
    }

    pub(super) fn trigger_online_gc_inner(
        &self,
        request: OnlineGcRequest,
    ) -> Result<OnlineGcReport> {
        request.validate()?;
        if self.microstore_router.all_shards_fenced() {
            return Err(Error::Conflict("storage store is fenced".into()));
        }
        let _maint = (!request.dry_run).then(|| self.maintenance.enter(MaintenanceKind::OnlineGc));
        self.housekeeping.run_gc_once(request)
    }

    pub(super) fn analyze_capacity_inner(&self) -> Result<CapacityAnalysisDto> {
        let primary = self.microstore_router.primary_shard();
        let stats = primary.pool().blob().stats_with_check(|| Ok(()))?;
        let captured_at_ms = model::time::now_ms();
        Ok(CapacityAnalysisDto {
            allocated_extent_bytes: stats.space.allocated_extent_bytes,
            reusable_extent_bytes: stats.space.reusable_extent_bytes,
            unallocated_extent_bytes: stats.space.unallocated_extent_bytes,
            reserved_bytes: stats.space.reserved_bytes,
            captured_at_ms,
            generation: stats.generation,
            unique_logical_bytes: stats.logical_chunk_bytes,
            stored_payload_bytes: stats.stored_chunk_bytes,
            manifest_references: stats.manifest_references,
            unique_chunks: stats.unique_chunks,
            referenced_logical_bytes: stats.referenced_logical_bytes,
            metadata_record_bytes: stats.metadata_record_bytes,
        })
    }

    pub(super) fn device_op_inner(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        let primary = self.microstore_router.primary_shard();
        match request {
            DeviceOpRequest::Grow {
                device,
                capacity_bytes,
            } => {
                let generation = if let Some(cap) = capacity_bytes {
                    primary.grow_online_image(device, cap)?
                } else {
                    primary.grow_online_device(device)?
                };
                primary.pool().blob().refresh_slab_capacity();
                Ok(DeviceOpOutcome {
                    detail: format!("Device {device} expanded at generation {generation}"),
                    analysis: None,
                    submitted: false,
                })
            }
            DeviceOpRequest::Join {
                candidate,
                capacity_bytes,
            } => {
                let path = self
                    .join_candidates
                    .get(candidate)
                    .ok_or(Error::InvalidArgument(
                        "candidate index is not configured".into(),
                    ))?;
                let id = if let Some(cap) = capacity_bytes {
                    if path.exists() {
                        return Err(Error::Conflict("image creation requires a new path".into()));
                    }
                    primary.join_online_image(path, cap)?
                } else {
                    primary.join_online_blank_device(path)?
                };
                primary.pool().blob().refresh_slab_capacity();
                Ok(DeviceOpOutcome {
                    detail: format!("Device {id} joined from {}", path.display()),
                    analysis: None,
                    submitted: false,
                })
            }
            DeviceOpRequest::Drain { device, timeout_ms } => match device {
                Some(device) => self.evacuate_device(device, timeout_ms),
                None => self.drain_node(timeout_ms),
            },
            DeviceOpRequest::Replace {
                device,
                candidate,
                capacity_bytes,
            } => self.replace_device(device, candidate, capacity_bytes),
            DeviceOpRequest::Remove { device } => self.evacuate_device(device, None),
        }
    }

    fn replace_device(
        &self,
        device: u32,
        candidate: usize,
        capacity_bytes: Option<u64>,
    ) -> Result<DeviceOpOutcome> {
        self.replace_device_with_timeout(device, candidate, capacity_bytes, DEFAULT_DRAIN_TIMEOUT)
    }

    pub fn replace_device_with_timeout(
        &self,
        device: u32,
        candidate: usize,
        capacity_bytes: Option<u64>,
        timeout: Duration,
    ) -> Result<DeviceOpOutcome> {
        let path = self
            .join_candidates
            .get(candidate)
            .ok_or(Error::InvalidArgument(
                "replacement candidate is not approved".into(),
            ))?;
        let primary = self.microstore_router.primary_shard();
        if primary.is_fenced() {
            return Err(Error::Conflict("storage store is fenced".into()));
        }
        primary.owner.validate_device_replacement(device)?;
        let devices = primary.stats()?.devices;
        let old_path = devices
            .iter()
            .find(|d| d.id == device)
            .map(|d| d.path.clone())
            .ok_or(Error::NotFound)?;
        if capacity_bytes.is_some() && path.exists() {
            return Err(Error::Conflict(
                "replacement image creation requires a new path".into(),
            ));
        }
        if capacity_bytes.is_none() && !path.exists() {
            return Err(Error::NotFound);
        }
        if devices.iter().any(|d| d.path == *path) {
            return Err(Error::Conflict(
                "replacement target is already a member".into(),
            ));
        }

        let prev_state = self.current_node_state();
        let was_draining = primary.is_draining();
        let restore_if_safe = || {
            if !was_draining && !primary.is_draining() && !primary.is_fenced() {
                self.set_state_local(prev_state);
            }
        };

        let _maint = self.maintenance.enter(MaintenanceKind::Rebalance);
        self.set_state_local(NodeState::Draining);
        let Some(deadline) = Instant::now().checked_add(timeout) else {
            restore_if_safe();
            return Err(Error::InvalidArgument("drain timeout overflow".into()));
        };
        let runtime = primary.runtime();
        if let Err(err) = runtime.settle_pending(|| {
            if Instant::now() >= deadline {
                return Err(Error::ResourceExhausted(
                    "device replacement checkpoint exceeded drain timeout".into(),
                ));
            }
            Ok(runtime.pending_status()?.total > 0)
        }) {
            restore_if_safe();
            return Err(err);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            restore_if_safe();
            return Err(Error::ResourceExhausted(
                "device replacement exceeded drain timeout".into(),
            ));
        }
        if let Err(err) = primary.drain(remaining) {
            if !was_draining && !primary.is_draining() && !primary.is_fenced() {
                self.set_state_local(prev_state);
                return Err(err);
            }
            if primary.is_fenced() {
                self.set_state_local(NodeState::Fenced);
            }
            return Err(annotate_drained_replace_error(
                err,
                primary.is_fenced(),
                &old_path,
                path,
            ));
        }

        let stats =
            match primary
                .pool()
                .replace_device(device, path, capacity_bytes, |_copied, _total| {
                    if Instant::now() >= deadline {
                        return Err(Error::ResourceExhausted(
                            "device replacement exceeded drain timeout".into(),
                        ));
                    }
                    Ok(())
                }) {
                Ok(stats) => stats,
                Err(err) => {
                    if primary.is_fenced() {
                        self.set_state_local(NodeState::Fenced);
                    }
                    return Err(annotate_drained_replace_error(
                        err,
                        primary.is_fenced(),
                        &old_path,
                        path,
                    ));
                }
            };
        Ok(DeviceOpOutcome {
            detail: format!(
                "Device {device} replaced with {} at generation {} ({} bytes copied); node remains Draining — update backing-path config (devices / GAMJA_DEVICES) to replace fenced {} with {} before restarting to resume serving",
                stats.target.display(),
                stats.generation,
                stats.copied_bytes,
                old_path.display(),
                stats.target.display(),
            ),
            analysis: None,
            submitted: true,
        })
    }

    fn drain_node(&self, timeout_ms: Option<u64>) -> Result<DeviceOpOutcome> {
        let timeout = parse_drain_timeout(timeout_ms)?;
        if self.microstore_router.all_shards_fenced() {
            return Err(Error::Conflict("storage store is fenced".into()));
        }
        self.set_state_local(NodeState::Draining);
        let detail = if let Some(ms) = timeout_ms {
            let mut max_gen = 0u64;
            for shard in self.microstore_router.healthy_shards() {
                max_gen = max_gen.max(shard.drain(timeout)?);
            }
            format!("Agent drained at generation {max_gen} (timeout_ms={ms})")
        } else {
            "Agent transitioned to draining state".into()
        };
        Ok(DeviceOpOutcome {
            detail,
            analysis: None,
            submitted: true,
        })
    }

    fn evacuate_device(&self, device: u32, timeout_ms: Option<u64>) -> Result<DeviceOpOutcome> {
        let timeout = parse_drain_timeout(timeout_ms)?;
        let primary = self.microstore_router.primary_shard();
        if primary.is_fenced() {
            return Err(Error::Conflict("storage store is fenced".into()));
        }
        let devices = primary.stats()?.devices;
        if device == 0 {
            return Err(Error::InvalidArgument(
                "control member 0 requires replacement rather than evacuation".into(),
            ));
        }
        if !devices.iter().any(|d| d.id == device) {
            return Err(Error::NotFound);
        }
        if devices.len() < 2 {
            return Err(Error::Conflict(
                "cannot evacuate the sole storage member".into(),
            ));
        }

        let _maint = self.maintenance.enter(MaintenanceKind::Rebalance);
        self.set_state_local(NodeState::Draining);
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| Error::InvalidArgument("drain timeout overflow".into()))?;
        let runtime = primary.runtime();
        runtime.settle_pending(|| {
            if Instant::now() >= deadline {
                return Err(Error::ResourceExhausted(
                    "device evacuation checkpoint exceeded drain timeout".into(),
                ));
            }
            Ok(runtime.pending_status()?.total > 0)
        })?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(Error::ResourceExhausted(
                "device evacuation exceeded drain timeout".into(),
            ));
        }
        primary.drain(remaining)?;

        let stats = pool::evacuation::remove_with_limit_mbps(
            primary.pool(),
            device,
            self.rebalance_throttle_mbps(),
            |_copied, _total| {
                if Instant::now() >= deadline {
                    return Err(Error::ResourceExhausted(
                        "device evacuation exceeded drain timeout".into(),
                    ));
                }
                Ok(())
            },
        )?;
        primary.pool().blob().refresh_slab_capacity();
        Ok(DeviceOpOutcome {
            detail: format!(
                "Device {device} evacuated and removed at generation {} ({} chunks, {} bytes relocated across {} rows)",
                stats.generation, stats.copied_chunks, stats.copied_bytes, stats.rows
            ),
            analysis: None,
            submitted: true,
        })
    }
}

fn annotate_drained_replace_error(
    err: Error,
    fenced: bool,
    old_path: &Path,
    new_path: &Path,
) -> Error {
    let recovery = if fenced || matches!(err, Error::OutcomeUnknown(_)) {
        format!(
            "backing store is fenced or replacement outcome is ambiguous; inspect member state for old {} and replacement {} — if replacement committed/fenced the old member, update backing-path config (devices / GAMJA_DEVICES) to replace {} with {} before restarting agent and running cluster recovery",
            old_path.display(),
            new_path.display(),
            old_path.display(),
            new_path.display(),
        )
    } else {
        "node remains in Draining state with a drained backing store; retry replacement or restart agent to reopen storage".to_string()
    };
    let msg = format!("{err} ({recovery})");
    match err {
        Error::ResourceExhausted(_) => Error::ResourceExhausted(msg.into()),
        Error::Conflict(_) => Error::Conflict(msg.into()),
        Error::InvalidArgument(_) => Error::InvalidArgument(msg.into()),
        Error::OutcomeUnknown(_) => Error::OutcomeUnknown(msg.into()),
        _ => Error::Conflict(msg.into()),
    }
}

fn parse_drain_timeout(timeout_ms: Option<u64>) -> Result<Duration> {
    match timeout_ms {
        None => Ok(DEFAULT_DRAIN_TIMEOUT),
        Some(0) => Err(Error::InvalidArgument(
            "drain timeout_ms must be greater than zero".into(),
        )),
        Some(ms) if ms > MAX_DRAIN_TIMEOUT_MS => Err(Error::InvalidArgument(
            format!("drain timeout_ms exceeds maximum ({MAX_DRAIN_TIMEOUT_MS})").into(),
        )),
        Some(ms) => Ok(Duration::from_millis(ms)),
    }
}

fn device_state_label(observed_capacity: u64, capacity: u64) -> &'static str {
    if observed_capacity == 0 {
        "unreachable"
    } else if observed_capacity < capacity {
        "shrunk"
    } else if observed_capacity > capacity {
        "growth_detected"
    } else {
        "ready"
    }
}

fn collect_device_telemetry(
    raw_devices: Vec<volume::device::DeviceStats>,
) -> (Vec<DeviceTelemetry>, u64, u64) {
    let mut capacity_bytes = 0u64;
    let mut committed_bytes = 0u64;
    let mut devices = Vec::with_capacity(raw_devices.len());
    for d in raw_devices {
        capacity_bytes = capacity_bytes.saturating_add(d.capacity);
        committed_bytes = committed_bytes.saturating_add(d.committed_tail.min(d.capacity));
        devices.push(DeviceTelemetry {
            id: d.id,
            uuid: encode_hex(&d.uuid),
            path: Some(d.path.to_string_lossy().into_owned()),
            error: d.probe_error,
            kind: if d.image { "image" } else { "block" }.into(),
            state: device_state_label(d.observed_capacity, d.capacity).into(),
            capacity_bytes: d.capacity,
            observed_capacity_bytes: d.observed_capacity,
            committed_bytes: d.committed_tail,
            pending_bytes: d.append_tail.saturating_sub(d.committed_tail),
            logical_sector_bytes: d.logical_sector,
            physical_sector_bytes: d.physical_sector,
        });
    }
    (devices, capacity_bytes, committed_bytes)
}

fn build_disk_gc_stats(
    capacity_bytes: u64,
    committed_bytes: u64,
    reusable_free: u64,
    append_only: bool,
    gc_snap: &pool::gc::OnlineGcSnapshot,
) -> DiskGcStats {
    DiskGcStats {
        capacity_bytes,
        committed_bytes,
        reusable_bytes: reusable_free.saturating_mul(volume::SEGMENT_BYTES),
        unallocated_bytes: capacity_bytes.saturating_sub(committed_bytes),
        append_only,
        oldest_pinned_snapshot_age_secs: gc_snap.oldest_pinned_snapshot_age_secs,
        pending_free_segments: gc_snap.pending_free_segments,
        gc_runs_total: gc_snap.runs_total,
        gc_reclaimed_bytes_total: gc_snap.reclaimed_bytes_total,
        gc_adaptive_threshold_percent: gc_snap.adaptive_threshold_tier.live_ratio_threshold_pct(),
    }
}

fn build_elastic_memory_stats(mem: &volume::MemoryTelemetry) -> ElasticMemoryStats {
    ElasticMemoryStats {
        budget_bytes: mem.budget.budget_bytes,
        used_bytes: mem.budget.used_bytes,
        peak_bytes: mem.budget.peak_bytes,
        cache_bytes: mem.budget.cache_bytes,
        rss_bytes: process_rss_bytes(),
        s3_fifo_small_entries: mem.cache.small_entries,
        s3_fifo_main_entries: mem.cache.main_entries,
        s3_fifo_ghost_entries: mem.cache.ghost_entries,
        s3_fifo_hits_total: mem.cache.hits_total,
        s3_fifo_misses_total: mem.cache.misses_total,
        s3_fifo_promotions_total: mem.cache.promotions_total,
        elastic_reclaims_total: mem.budget.elastic_reclaims_total,
        elastic_reclaimed_bytes_total: mem.budget.elastic_reclaimed_bytes_total,
        memory_denials_total: mem.budget.memory_denials_total,
    }
}

#[cfg(target_os = "linux")]
fn process_rss_bytes() -> Option<u64> {
    use std::io::Read;
    let mut value = String::new();
    std::fs::File::open("/proc/self/status")
        .ok()?
        .take(16 * 1024)
        .read_to_string(&mut value)
        .ok()?;
    let line = value.lines().find(|line| line.starts_with("VmRSS:"))?;
    let mut parts = line.split_whitespace();
    parts.next()?;
    let kib = parts.next()?.parse::<u64>().ok()?;
    if parts.next()? != "kB" {
        return None;
    }
    kib.checked_mul(1024)
}

#[cfg(not(target_os = "linux"))]
fn process_rss_bytes() -> Option<u64> {
    None
}

