//! Local device-probe configuration loader (`gamja storage inspect-devices <config.toml>`).

use crate::decode_hex;
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::Deserialize;
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeviceConfig {
    #[serde(default)]
    pub(super) devices: Vec<PathBuf>,
    #[serde(default)]
    expected_pool_id: Option<String>,
    #[serde(default)]
    join_candidates: Vec<PathBuf>,
    #[serde(default)]
    console: Option<DeviceConsoleSection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceConsoleSection {
    #[serde(default)]
    join_candidates: Vec<PathBuf>,
}

impl DeviceConfig {
    pub(super) fn read(path: &Path) -> Result<Self> {
        let raw = model::fs::read_text(path, MAX_CONFIG_BYTES)?;
        let mut cfg: Self = toml::from_str(&raw)
            .map_err(|e| Error::invalid_input("invalid storage TOML configuration", e))?;
        if cfg.devices.is_empty() || cfg.devices.len() > 32 {
            return Err(Error::InvalidArgument(
                "storage configuration requires 1..=32 devices".into(),
            ));
        }
        let canonical = path.canonicalize()?;
        let base = canonical.parent().unwrap_or(Path::new("/"));
        for dev in &mut cfg.devices {
            *dev = resolve_path(base, dev);
        }
        for cand in &mut cfg.join_candidates {
            *cand = resolve_path(base, cand);
        }
        if let Some(console) = &mut cfg.console {
            for cand in &mut console.join_candidates {
                *cand = resolve_path(base, cand);
            }
        }
        Ok(cfg)
    }

    pub(super) fn inspection_paths(&self) -> Vec<PathBuf> {
        // Preserve configured device entries, including repetitions, for inspection.
        let mut paths = self.devices.clone();
        let mut seen: HashSet<_> = self.devices.iter().collect();
        let candidates = self.join_candidates.iter().chain(
            self.console
                .iter()
                .flat_map(|section| &section.join_candidates),
        );
        paths.extend(candidates.filter(|&path| seen.insert(path)).cloned());
        paths
    }

    pub(super) fn expected_group(&self) -> Result<Option<[u8; 16]>> {
        self.expected_pool_id
            .as_deref()
            .map(|hex| decode_hex::<16>(hex, "expected_pool_id must be 32 hex chars"))
            .transpose()
    }
}

fn resolve_path(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}
