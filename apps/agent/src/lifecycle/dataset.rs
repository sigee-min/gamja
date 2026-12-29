#![forbid(unsafe_code)]
//! Shared dataset resolution and constants for `gamja-agent` ILM & snapshot lifecycle workers.

use contracts::{
    containers::{BucketInstance, Container, Directory, Kind as ContainerKind},
    ops::{SNAP_SCHED_STATE_PREFIX, SnapshotSchedule},
};
use model::{DatasetId, Result};
use pool::SnapshotSchedulePolicy;
use std::collections::BTreeMap;

/// Sealed-by identity written on scheduled snapshots so retention pruning and ILM WORM-lock checks
/// cleanly distinguish scheduled point-in-time snapshots from compliance/security WORM locks.
pub(crate) const SCHEDULED_SNAPSHOT_SEALED_BY: &str = "gamja-snapshot-scheduler";

/// Container kind and identity carried from the selected catalog entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolvedContainer {
    Bucket(BucketInstance),
    Share,
}

/// Resolved local catalog container targeted by an `IlmPolicy` or `SnapshotSchedule`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedDataset {
    pub(crate) name: String,
    pub(crate) dataset_id: DatasetId,
    pub(crate) container: ResolvedContainer,
}

impl ResolvedDataset {
    fn from_container(c: &Container) -> Result<Self> {
        let container = match c.kind {
            ContainerKind::Bucket => ResolvedContainer::Bucket(c.bucket_instance()?),
            ContainerKind::Share => ResolvedContainer::Share,
        };
        Ok(Self {
            name: c.name.clone(),
            dataset_id: DatasetId(c.dataset),
            container,
        })
    }
}

/// Resolve a controller policy `dataset` selector against active local `Catalog` containers.
///
/// Supported selector forms:
/// - `"*"`: every active local bucket
/// - `"bucket:<name>"`: active bucket matching `<name>`
/// - `"share:<name>"` / `"volume:<name>"`: active share matching `<name>`
/// - `"dataset-<id>"` / `"dataset:<id>"`: active container with numeric dataset `<id>`
/// - plain `"<name>"`: matching bucket, else matching share, else numeric dataset `<id>`
pub(crate) fn resolve_target_datasets(
    catalog: &(impl Directory + ?Sized),
    selector: &str,
) -> Result<Vec<ResolvedDataset>> {
    let buckets = catalog.containers(ContainerKind::Bucket)?;
    let shares = catalog.containers(ContainerKind::Share)?;
    resolve_from_containers(&buckets, &shares, selector)
}

pub(crate) fn resolve_from_containers(
    buckets: &[Container],
    shares: &[Container],
    selector: &str,
) -> Result<Vec<ResolvedDataset>> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut by_dataset: BTreeMap<u64, Result<ResolvedDataset>> = BTreeMap::new();

    if trimmed == "*" {
        for c in buckets {
            by_dataset
                .entry(c.dataset)
                .or_insert_with(|| ResolvedDataset::from_container(c));
        }
        return by_dataset.into_values().collect();
    }

    if let Some(bucket) = trimmed.strip_prefix("bucket:") {
        insert_matching_name(&mut by_dataset, buckets, bucket);
        return by_dataset.into_values().collect();
    }

    if let Some(share) = trimmed
        .strip_prefix("share:")
        .or_else(|| trimmed.strip_prefix("volume:"))
    {
        insert_matching_name(&mut by_dataset, shares, share);
        return by_dataset.into_values().collect();
    }

    if let Some(raw_id) = trimmed
        .strip_prefix("dataset-")
        .or_else(|| trimmed.strip_prefix("dataset:"))
        && let Ok(id) = raw_id.parse::<u64>()
    {
        insert_matching_dataset(&mut by_dataset, buckets, shares, id);
        return by_dataset.into_values().collect();
    }

    insert_matching_name(&mut by_dataset, buckets, trimmed);
    if by_dataset.is_empty() {
        insert_matching_name(&mut by_dataset, shares, trimmed);
    }
    if by_dataset.is_empty()
        && let Ok(id) = trimmed.parse::<u64>()
    {
        insert_matching_dataset(&mut by_dataset, buckets, shares, id);
    }
    by_dataset.into_values().collect()
}

fn insert_matching_name(
    out: &mut BTreeMap<u64, Result<ResolvedDataset>>,
    containers: &[Container],
    name: &str,
) {
    if name.is_empty() {
        return;
    }
    for c in containers {
        if c.name == name {
            out.entry(c.dataset)
                .or_insert_with(|| ResolvedDataset::from_container(c));
        }
    }
}

fn insert_matching_dataset(
    out: &mut BTreeMap<u64, Result<ResolvedDataset>>,
    buckets: &[Container],
    shares: &[Container],
    dataset_id: u64,
) {
    for c in buckets.iter().chain(shares.iter()) {
        if c.dataset == dataset_id {
            out.entry(c.dataset)
                .or_insert_with(|| ResolvedDataset::from_container(c));
            return;
        }
    }
}

/// Canonical, byte-safe identity for one `(schedule_id, dataset_id)` pair.
///
/// Pre-release cutover: unversioned `\x82ops/snap_sched/<raw>` state keys and `schedule:<raw>`
/// locks are intentionally neither parsed, attributed, migrated, nor pruned; they remain untouched
/// while post-cutover schedules start fresh under the versioned namespace below. Snapshot IDs use
/// absolute window start in milliseconds (`-t<ms>ms`) so interval edits cannot reuse old
/// `-w<ordinal>` IDs or collide across intervals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScheduleIdentity(String);

impl ScheduleIdentity {
    pub(crate) fn new(schedule_id: &str, dataset_id: DatasetId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"gamja-snap-sched-v1\0");
        hasher.update(&dataset_id.0.to_be_bytes());
        hasher.update(&(schedule_id.len() as u64).to_be_bytes());
        hasher.update(schedule_id.as_bytes());
        let digest = hasher.finalize().to_hex();
        Self(format!("v1-ds{}-{}", dataset_id.0, digest.as_str()))
    }

    pub(crate) fn state_key(&self) -> Vec<u8> {
        // Leading 0xFF byte cannot appear in any pre-cutover UTF-8 state key.
        let mut out = Vec::with_capacity(SNAP_SCHED_STATE_PREFIX.len() + 1 + self.0.len());
        out.extend_from_slice(SNAP_SCHED_STATE_PREFIX);
        out.push(0xFF);
        out.extend_from_slice(self.0.as_bytes());
        out
    }

    pub(crate) fn principal_id(&self) -> String {
        // Distinct `schedule-v1:` prefix cannot alias any pre-cutover `schedule:` lock,
        // and the ASCII digest stays <= 102 bytes (within `MAX_SHIELD_ID_BYTES = 128`).
        format!("schedule-v1:{}", self.0)
    }

    pub(crate) fn snapshot_id(&self, window_start_ms: u64) -> String {
        scheduled_snapshot_id(&self.0, window_start_ms)
    }
}

/// Deterministically derive a path-safe, collision-resistant snapshot/lock ID (`<= 128` bytes)
/// for `(schedule_key, window_start_ms)` using absolute window start in milliseconds.
pub fn scheduled_snapshot_id(schedule_key: &str, window_start_ms: u64) -> String {
    let prefix: String = schedule_key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let digest = blake3::hash(schedule_key.as_bytes()).to_hex();
    let tag = &digest.as_str()[..16];
    format!("sched-{prefix}-{tag}-t{window_start_ms}ms")
}

pub(crate) fn bounded_scope(target: &ResolvedDataset) -> String {
    let candidate = format!("bucket:{}", target.name);
    if candidate.len() <= 256 {
        candidate
    } else {
        format!("dataset:{}", target.dataset_id.0)
    }
}

pub(crate) fn bounded_reason(schedule_id: &str) -> String {
    let candidate = format!("scheduled snapshot ({schedule_id})");
    if candidate.len() <= 256 {
        candidate
    } else {
        let prefix: String = schedule_id.chars().take(180).collect();
        format!("scheduled snapshot ({prefix})")
    }
}

pub(crate) fn to_pool_schedule_policy(
    schedule: &SnapshotSchedule,
    dataset_id: DatasetId,
) -> SnapshotSchedulePolicy {
    let max_age_secs = (schedule.max_age_secs > 0).then_some(schedule.max_age_secs);
    let keep_last = if schedule.keep_last == 0 {
        usize::MAX
    } else {
        schedule.keep_last
    };
    SnapshotSchedulePolicy {
        policy_id: schedule.schedule_id.clone(),
        dataset_id: dataset_id.0,
        interval_secs: schedule.interval_secs,
        keep_last,
        max_age_secs,
        enabled: schedule.enabled,
    }
}
