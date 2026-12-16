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
    pub shards_override: Option<usize>,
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

    /// Apply a cohesive [`StoragePlacementSettings`] block.
    pub fn with_placement(mut self, placement: StoragePlacementSettings) -> Self {
        self.media_class = placement.media_class;
        self.zone = placement.zone;
        self.tier_role = placement.tier_role;
        self.labels = placement.labels;
        self.primary_affinity = placement.primary_affinity;
        self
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

    /// Apply a cohesive [`StorageZeroKnobOverrides`] block.
    pub const fn with_zero_knob_overrides(mut self, overrides: StorageZeroKnobOverrides) -> Self {
        self.max_connections = overrides.max_connections;
        self.memtable_budget_bytes = overrides.memtable_budget_bytes;
        self.wal_group_commit_max = overrides.wal_group_commit_max;
        self.scrub_iops_cap = overrides.scrub_iops_cap;
        self.background_worker_threads = overrides.background_worker_threads;
        self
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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::secret::REDACTED;
    use zeroize::Zeroizing;

    #[test]
    fn cluster_config_and_static_tls_pem_debug_redact_secrets() {
        let cluster = ClusterConfig {
            controller_seeds: vec!["https://127.0.0.1:7443".into()],
            join_token: Some("gjt1.cluster.secret.token".into()),
            pki_dir: PathBuf::from("/var/lib/gamja/pki"),
            dns_names: vec!["agent-1".into()],
            ip_addrs: vec!["127.0.0.1".into()],
            renew_before_secs: 600,
        };
        let cluster_dbg = format!("{cluster:?}");
        assert!(cluster_dbg.contains(REDACTED));
        assert!(!cluster_dbg.contains("gjt1.cluster.secret.token"));

        let tls = StaticTlsPem {
            ca: Zeroizing::new(b"CA-CERT".to_vec()),
            cert: Zeroizing::new(b"NODE-CERT".to_vec()),
            key: Zeroizing::new(b"BEGIN PRIVATE KEY SUPER SECRET".to_vec()),
        };
        let tls_dbg = format!("{tls:?}");
        assert!(tls_dbg.contains(REDACTED));
        assert!(!tls_dbg.contains("SUPER SECRET"));
    }
}
