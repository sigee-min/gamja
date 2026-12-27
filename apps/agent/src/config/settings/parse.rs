//! Serde-parsed subsystem configuration blocks and builders for `gamja-agent`.

use crate::block::ColdSettings;
use contracts::secret::REDACTED;
use gateway_kit::default_true;
use model::Result;
use pki::DEFAULT_RENEW_BEFORE_SECS;
use serde::{Deserialize, Serialize};
use std::{fmt, path::PathBuf, time::Duration};
use zeroize::Zeroizing;

const fn default_gc_interval_secs() -> u64 {
    60
}
const fn default_gc_bandwidth_mib_s() -> u64 {
    64
}
const fn default_gc_snapshot_pin_ttl_secs() -> u64 {
    volume::DEFAULT_SNAPSHOT_PIN_TTL.as_secs()
}
const fn default_gc_high_pressure_pin_ttl_secs() -> u64 {
    volume::DEFAULT_HIGH_PRESSURE_PIN_TTL.as_secs()
}
const fn default_scrub_interval_secs() -> u64 {
    300
}
const fn default_ec_auto_seal_interval_secs() -> u64 {
    60
}
const fn default_ec_orphan_grace_secs() -> u64 {
    replication::DEFAULT_ORPHAN_GRACE_WINDOW_MS / 1000
}
const fn default_ec_orphan_scrub_interval_secs() -> u64 {
    60
}
const fn default_renew_before() -> u64 {
    DEFAULT_RENEW_BEFORE_SECS
}

/// Tier 2 asynchronous erasure auto-sealing & orphan shard GC configuration (`[ec]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EcSettings {
    /// Enable asynchronous background Tier 2 auto-sealing of closed immutable segments.
    /// Automatically skips cleanly with zero errors when healthy disjoint domains are insufficient.
    #[serde(default = "default_true")]
    pub auto_seal_enabled: bool,
    /// Periodic background auto-sealing sweep interval in seconds (`0` disables timer).
    #[serde(default = "default_ec_auto_seal_interval_secs")]
    pub auto_seal_interval_secs: u64,
    /// Grace window in seconds before deleting queued shards.
    #[serde(default = "default_ec_orphan_grace_secs")]
    pub orphan_grace_secs: u64,
    /// Periodic background orphan shard sweep & local reverse-scrub interval in seconds (`0` disables timer).
    #[serde(default = "default_ec_orphan_scrub_interval_secs")]
    pub orphan_scrub_interval_secs: u64,
}

impl Default for EcSettings {
    fn default() -> Self {
        Self {
            auto_seal_enabled: true,
            auto_seal_interval_secs: default_ec_auto_seal_interval_secs(),
            orphan_grace_secs: default_ec_orphan_grace_secs(),
            orphan_scrub_interval_secs: default_ec_orphan_scrub_interval_secs(),
        }
    }
}

impl EcSettings {
    pub const fn orphan_grace_ms(&self) -> u64 {
        self.orphan_grace_secs.saturating_mul(1000)
    }
}

/// Online background GC & snapshot pin starvation guard configuration (`[gc]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GcSettings {
    /// Periodic background GC sweep interval in seconds (`0` disables timer; RPC stays enabled).
    #[serde(default = "default_gc_interval_secs")]
    pub interval_secs: u64,
    /// Maximum background compaction bandwidth ceiling in MiB/s.
    #[serde(default = "default_gc_bandwidth_mib_s")]
    pub bandwidth_mib_s: u64,
    /// Snapshot pin TTL in seconds under normal disk usage (`< 90%`).
    #[serde(default = "default_gc_snapshot_pin_ttl_secs")]
    pub snapshot_pin_ttl_secs: u64,
    /// Tightened snapshot pin TTL in seconds under high disk usage (`>= 90%`).
    #[serde(default = "default_gc_high_pressure_pin_ttl_secs")]
    pub high_pressure_pin_ttl_secs: u64,
    /// Periodic background `P2` bit-rot scrubber interval in seconds (`0` disables timer).
    #[serde(default = "default_scrub_interval_secs")]
    pub scrub_interval_secs: u64,
}

impl Default for GcSettings {
    fn default() -> Self {
        Self {
            interval_secs: default_gc_interval_secs(),
            bandwidth_mib_s: default_gc_bandwidth_mib_s(),
            snapshot_pin_ttl_secs: default_gc_snapshot_pin_ttl_secs(),
            high_pressure_pin_ttl_secs: default_gc_high_pressure_pin_ttl_secs(),
            scrub_interval_secs: default_scrub_interval_secs(),
        }
    }
}

impl GcSettings {
    pub fn to_online_gc_config(&self) -> pool::gc::OnlineGcConfig {
        pool::gc::OnlineGcConfig {
            max_bytes_per_sec: self.bandwidth_mib_s.saturating_mul(1024 * 1024),
            snapshot_pin_ttl: Duration::from_secs(self.snapshot_pin_ttl_secs),
            high_pressure_pin_ttl: Duration::from_secs(self.high_pressure_pin_ttl_secs),
            ..pool::gc::OnlineGcConfig::default()
        }
    }
}

/// Optional memory/cache limit overrides (auto-sized from system memory when omitted).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryLimits {
    pub memory_bytes: Option<usize>,
    pub cache_bytes: Option<usize>,
    pub max_read_views: Option<usize>,
    pub max_write_waiters: Option<usize>,
    pub max_write_operations: Option<usize>,
    pub max_write_bytes: Option<usize>,
    pub max_result_bytes: Option<usize>,
    pub max_transfer_bytes: Option<usize>,
}

impl MemoryLimits {
    pub fn build(&self) -> Result<volume::Limits> {
        let mut limits = match self.memory_bytes {
            Some(bytes) => volume::Limits::for_memory_budget(bytes)?,
            None => volume::Limits::from_system(),
        };
        macro_rules! field {
            ($name:ident) => {
                if let Some(value) = self.$name {
                    limits.$name = value;
                }
            };
        }
        field!(cache_bytes);
        field!(max_read_views);
        field!(max_write_waiters);
        field!(max_write_operations);
        field!(max_write_bytes);
        field!(max_result_bytes);
        field!(max_transfer_bytes);
        limits.validate()?;
        Ok(limits)
    }
}

/// Cluster-mode enrollment and discovery settings (`GAMJA_CONTROLLER` + `GAMJA_JOIN_TOKEN`).
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterConfig {
    pub controller_seeds: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "contracts::secret::serialize_option_exposed"
    )]
    pub join_token: Option<contracts::SecretString>,
    pub pki_dir: PathBuf,
    #[serde(default)]
    pub dns_names: Vec<String>,
    #[serde(default)]
    pub ip_addrs: Vec<String>,
    #[serde(default = "default_renew_before")]
    pub renew_before_secs: u64,
}

/// Optional root NFS dataset seeded into the agent catalog.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NfsRootConfig {
    pub dataset: u64,
    #[serde(default)]
    pub create: bool,
    #[serde(default)]
    pub read_only: bool,
    pub root_mode: Option<u32>,
    pub root_uid: Option<u32>,
    pub root_gid: Option<u32>,
}

/// Block owner shard settings mounted on `:7000` (`/v1/block*`).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BlockConfig {
    #[serde(default)]
    pub shard: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_writer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold: Option<ColdSettings>,
    #[serde(default)]
    pub standalone_attachment_recovery: bool,
}

pub struct StaticTlsPem {
    pub ca: Zeroizing<Vec<u8>>,
    pub cert: Zeroizing<Vec<u8>>,
    pub key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for StaticTlsPem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticTlsPem")
            .field("ca_len", &self.ca.len())
            .field("cert_len", &self.cert.len())
            .field("key", &REDACTED)
            .finish()
    }
}
