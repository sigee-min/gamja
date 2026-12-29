//! Validation invariants for `gamja-agent` subsystem settings.

use super::{BlockConfig, ClusterConfig, EcSettings, GcSettings, NfsRootConfig, StorageSettings};
use crate::config::{
    domains::{
        validate_disk_class, validate_disk_id, validate_disk_labels, validate_storage_placement,
    },
    helpers::{parse_hex16, validate_backing_devices},
};
use model::{Error, Result};
use placement::TierRole;
use std::{collections::BTreeSet, net::IpAddr, path::PathBuf};

impl EcSettings {
    pub fn validate(&self) -> Result<()> {
        if self.auto_seal_interval_secs > 86_400
            || !(1..=86_400).contains(&self.reclaim_interval_secs)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent Tier 2 EC auto-seal or reclaim settings".into(),
            ));
        }
        Ok(())
    }
}

impl GcSettings {
    pub fn validate(&self) -> Result<()> {
        if self.interval_secs > 86_400
            || !(1..=4096).contains(&self.bandwidth_mib_s)
            || !(1..=86_400).contains(&self.snapshot_pin_ttl_secs)
            || self.high_pressure_pin_ttl_secs == 0
            || self.high_pressure_pin_ttl_secs > self.snapshot_pin_ttl_secs
            || self.scrub_interval_secs > 86_400
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-agent online GC or scrub settings".into(),
            ));
        }
        Ok(())
    }
}

impl StorageSettings {
    pub fn validate(&self) -> Result<()> {
        if self.nvme_shards_per_disk == 0
            || self.nvme_shards_per_disk > 64
            || self.ssd_shards_per_disk == 0
            || self.ssd_shards_per_disk > 64
        {
            return Err(Error::InvalidArgument(
                "micro-store shards per disk must be within 1..=64".into(),
            ));
        }
        validate_storage_placement(self.zone.as_deref(), self.primary_affinity)?;
        if self.tier_role == Some(TierRole::Cold) {
            return Err(Error::InvalidArgument(
                "dedicated cold tier_role cannot be exposed to unqualified writes before policy enforcement (#3686)".into(),
            ));
        }
        if self.microstore_disks.len() > 32 {
            return Err(Error::InvalidArgument(
                "storage.microstore_disks cannot exceed 32 entries".into(),
            ));
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_paths = BTreeSet::new();
        for disk in &self.microstore_disks {
            validate_disk_id(&disk.disk_id)?;
            if !seen_ids.insert(disk.disk_id.as_str()) {
                return Err(Error::InvalidArgument(
                    format!("duplicate microstore disk_id `{}`", disk.disk_id).into(),
                ));
            }
            if disk.control_path.as_os_str().is_empty() {
                return Err(Error::InvalidArgument(
                    format!("empty control_path for disk `{}`", disk.disk_id).into(),
                ));
            }
            if !seen_paths.insert(disk.control_path.as_path()) {
                return Err(Error::InvalidArgument(
                    format!(
                        "duplicate device path `{}` across microstore_disks",
                        disk.control_path.display()
                    )
                    .into(),
                ));
            }
            for member in &disk.devices {
                if member.as_os_str().is_empty() {
                    return Err(Error::InvalidArgument(
                        format!("empty member path for disk `{}`", disk.disk_id).into(),
                    ));
                }
                if member != &disk.control_path && !seen_paths.insert(member.as_path()) {
                    return Err(Error::InvalidArgument(
                        format!(
                            "duplicate device path `{}` across microstore_disks",
                            member.display()
                        )
                        .into(),
                    ));
                }
            }
            if let Some(class) = disk.disk_class.as_deref() {
                validate_disk_class(class)?;
            }
            if disk.tier_role == Some(TierRole::Cold) {
                return Err(Error::InvalidArgument(
                    format!(
                        "disk `{}` has dedicated cold tier_role which cannot be exposed to unqualified writes before policy enforcement (#3686)",
                        disk.disk_id
                    )
                    .into(),
                ));
            }
            if let Some(shards) = disk.shards_override
                && !(1..=64).contains(&shards)
            {
                return Err(Error::InvalidArgument(
                    "micro-store shards_override must be within 1..=64".into(),
                ));
            }
            validate_disk_labels(&disk.labels)?;
            validate_backing_devices(&disk.backing_devices)?;
        }
        self.zero_knob_overrides().validate()
    }

    pub(crate) fn validate_against_datasets(
        &self,
        _devices: &[PathBuf],
        join_candidates: &[PathBuf],
    ) -> Result<()> {
        if self.microstore_disks.is_empty() || join_candidates.is_empty() {
            return Ok(());
        }
        let candidates: BTreeSet<&PathBuf> = join_candidates.iter().collect();
        for disk in &self.microstore_disks {
            if candidates.contains(&disk.control_path)
                || disk.devices.iter().any(|p| candidates.contains(p))
            {
                return Err(Error::InvalidArgument(
                    format!(
                        "microstore disk `{}` overlaps join_candidates",
                        disk.disk_id
                    )
                    .into(),
                ));
            }
        }
        Ok(())
    }
}

impl ClusterConfig {
    pub fn validate(&self) -> Result<()> {
        if self.controller_seeds.is_empty() {
            return Err(Error::InvalidArgument(
                "cluster.controller_seeds must not be empty".into(),
            ));
        }
        if !self.pki_dir.is_absolute() {
            return Err(Error::InvalidArgument(
                "cluster.pki_dir must be an absolute path".into(),
            ));
        }
        for ip in &self.ip_addrs {
            ip.parse::<IpAddr>()
                .map_err(|e| Error::invalid_input("invalid IP in cluster.ip_addrs", e))?;
        }
        Ok(())
    }
}

impl NfsRootConfig {
    pub fn validate(&self) -> Result<()> {
        contracts::authz::quota::validate_namespace(&self.tenant)?;
        if self.dataset == u64::MAX || self.root_mode.is_some_and(|m| m > 0o7777) {
            return Err(Error::InvalidArgument("invalid nfs_root settings".into()));
        }
        Ok(())
    }
}

impl BlockConfig {
    pub fn validate(&self) -> Result<()> {
        if let Some(writer) = &self.local_writer {
            parse_hex16(writer)?;
        }
        if let Some(admin) = &self.admin_identity {
            parse_hex16(admin)?;
        }
        if let Some(cold) = &self.cold {
            cold.resolve()?;
        }
        Ok(())
    }
}
