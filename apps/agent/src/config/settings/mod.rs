mod parse;
mod validate;

pub use parse::{
    BlockConfig, ClusterConfig, EcSettings, GcSettings, MemoryLimits, NfsRootConfig, StaticTlsPem,
};

use super::domains::{StoragePlacementSettings, StorageZeroKnobOverrides};
use placement::{MediaClass, TierRole};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};

const fn default_one_shard() -> usize {
    1
}

/// Per-disk specification for Micro-Store linear scaling (`[storage.microstore_disks]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MicroStoreDiskSettings {
    pub disk_id: String,
    pub control_path: PathBuf,
    #[serde(default)]
    pub devices: Vec<PathBuf>,
    #[serde(default)]
    pub media_class: MediaClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_role: Option<TierRole>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shards_override: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing_devices: Vec<String>,
}

/// Validated per-disk topology metadata exposed to the agent runtime by stable `disk_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskTopologyMetadata {
    pub disk_id: String,
    pub media_class: MediaClass,
    pub disk_class: Option<String>,
    pub tier_role: Option<TierRole>,
    pub labels: BTreeMap<String, String>,
    pub backing_devices: Vec<String>,
}

/// Storage engine tuning parameters for `gamja-agent`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSettings {
    #[serde(default)]
    pub journal_wait_ms: u64,
    #[serde(default)]
    pub media_class: MediaClass,
    #[serde(default = "default_one_shard")]
    pub nvme_shards_per_disk: usize,
    #[serde(default = "default_one_shard")]
    pub ssd_shards_per_disk: usize,
    #[serde(default)]
    pub microstore_disks: Vec<MicroStoreDiskSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier_role: Option<TierRole>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_affinity: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memtable_budget_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wal_group_commit_max: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scrub_iops_cap: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_worker_threads: Option<usize>,
}

impl Default for StorageSettings {
    fn default() -> Self {
        Self {
            journal_wait_ms: 0,
            media_class: MediaClass::default(),
            nvme_shards_per_disk: 1,
            ssd_shards_per_disk: 1,
            microstore_disks: Vec::new(),
            zone: None,
            tier_role: None,
            labels: BTreeMap::new(),
            primary_affinity: None,
            max_connections: None,
            memtable_budget_bytes: None,
            wal_group_commit_max: None,
            scrub_iops_cap: None,
            background_worker_threads: None,
        }
    }
}

impl StorageSettings {
    /// Snapshot the placement metadata domain (`media_class`, `zone`, `tier_role`, `labels`, `primary_affinity`).
    pub fn placement(&self) -> StoragePlacementSettings {
        StoragePlacementSettings {
            media_class: self.media_class,
            zone: self.zone.clone(),
            tier_role: self.tier_role,
            labels: self.labels.clone(),
            primary_affinity: self.primary_affinity,
        }
    }

    /// Snapshot the optional explicit Zero-Knob runtime tuning overrides.
    pub const fn zero_knob_overrides(&self) -> StorageZeroKnobOverrides {
        StorageZeroKnobOverrides {
            max_connections: self.max_connections,
            memtable_budget_bytes: self.memtable_budget_bytes,
            wal_group_commit_max: self.wal_group_commit_max,
            scrub_iops_cap: self.scrub_iops_cap,
            background_worker_threads: self.background_worker_threads,
        }
    }

    pub fn build_microstore_config(
        &self,
        limits: volume::Limits,
        runtime_profile: volume::StoreRuntimeProfile,
    ) -> pool::MicroStoreConfig {
        pool::MicroStoreConfig {
            limits,
            runtime_profile,
            nvme_shards_per_disk: self.nvme_shards_per_disk,
            ssd_shards_per_disk: self.ssd_shards_per_disk,
        }
    }

    pub fn resolve_microstore_disks(&self, devices: &[PathBuf]) -> Vec<pool::DiskSpec> {
        if !self.microstore_disks.is_empty() {
            return self
                .microstore_disks
                .iter()
                .map(|d| pool::DiskSpec {
                    disk_id: d.disk_id.clone(),
                    control_path: d.control_path.clone(),
                    devices: d.devices.clone(),
                    media_class: d.media_class,
                    shards_override: d.shards_override,
                })
                .collect();
        }
        devices
            .iter()
            .enumerate()
            .map(|(idx, path)| pool::DiskSpec {
                disk_id: format!("disk-{idx:02}"),
                control_path: path.clone(),
                devices: Vec::new(),
                media_class: self.media_class,
                shards_override: None,
            })
            .collect()
    }

    /// Expose validated per-disk topology metadata keyed by stable `disk_id`.
    pub fn disk_metadata_by_id(&self) -> BTreeMap<String, DiskTopologyMetadata> {
        self.microstore_disks
            .iter()
            .map(|d| {
                (
                    d.disk_id.clone(),
                    DiskTopologyMetadata {
                        disk_id: d.disk_id.clone(),
                        media_class: d.media_class,
                        disk_class: d.disk_class.clone(),
                        tier_role: d.tier_role,
                        labels: d.labels.clone(),
                        backing_devices: d.backing_devices.clone(),
                    },
                )
            })
            .collect()
    }

    /// Look up validated per-disk topology metadata by stable `disk_id`.
    pub fn disk_metadata(&self, disk_id: &str) -> Option<DiskTopologyMetadata> {
        self.microstore_disks
            .iter()
            .find(|d| d.disk_id == disk_id)
            .map(|d| DiskTopologyMetadata {
                disk_id: d.disk_id.clone(),
                media_class: d.media_class,
                disk_class: d.disk_class.clone(),
                tier_role: d.tier_role,
                labels: d.labels.clone(),
                backing_devices: d.backing_devices.clone(),
            })
    }

    pub fn media_class_str(&self) -> &'static str {
        match self.media_class {
            MediaClass::Nvme => "nvme",
            MediaClass::Ssd => "ssd",
            MediaClass::Hdd => "hdd",
        }
    }

    pub fn tier_role_str(&self) -> Option<&'static str> {
        self.tier_role.map(|r| match r {
            TierRole::Hot => "hot",
            TierRole::Cold => "cold",
            TierRole::Hybrid => "hybrid",
        })
    }
}
