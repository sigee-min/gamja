//! Cohesive domain sub-configurations for [`super::ConsoleConfig`].

use super::types::{
    default_history_samples, default_interval_secs, default_max_pending_upload_bytes,
    default_max_upload_bytes, default_max_upload_sessions, default_nfs_host, default_nfs_port,
    default_upload_ttl_secs,
};
use model::{Error, Result};

/// Advertised protocol gateway endpoints and optional Autopilot proxy coordinates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleEndpointsConfig {
    pub s3_endpoint: Option<String>,
    pub table_endpoint: Option<String>,
    pub webdav_endpoint: Option<String>,
    pub nfs_public_host: String,
    pub nfs_public_port: u16,
    pub registry_endpoint: Option<String>,
    pub rdb_endpoint: Option<String>,
    pub function_endpoint: Option<String>,
    pub rdb_region: Option<String>,
    pub autopilot_url: Option<String>,
}

impl Default for ConsoleEndpointsConfig {
    fn default() -> Self {
        Self {
            s3_endpoint: None,
            table_endpoint: None,
            webdav_endpoint: None,
            nfs_public_host: default_nfs_host(),
            nfs_public_port: default_nfs_port(),
            registry_endpoint: None,
            rdb_endpoint: None,
            function_endpoint: None,
            rdb_region: None,
            autopilot_url: None,
        }
    }
}

impl ConsoleEndpointsConfig {
    pub fn validate(&self) -> Result<()> {
        validate_autopilot_settings(self.autopilot_url.as_deref())
    }
}

/// Resumable console upload byte caps, concurrency, and TTL bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleUploadLimits {
    pub max_upload_bytes: u64,
    pub max_pending_upload_bytes: u64,
    pub max_upload_sessions: usize,
    pub upload_ttl_seconds: u64,
}

impl Default for ConsoleUploadLimits {
    fn default() -> Self {
        Self {
            max_upload_bytes: default_max_upload_bytes(),
            max_pending_upload_bytes: default_max_pending_upload_bytes(),
            max_upload_sessions: default_max_upload_sessions(),
            upload_ttl_seconds: default_upload_ttl_secs(),
        }
    }
}

impl ConsoleUploadLimits {
    pub fn validate(&self) -> Result<()> {
        validate_upload_limits(
            self.max_upload_bytes,
            self.max_pending_upload_bytes,
            self.max_upload_sessions,
            self.upload_ttl_seconds,
        )
    }
}

/// Telemetry polling cadence and ring history depth for `gamja-console`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleTelemetryConfig {
    pub interval_seconds: u64,
    pub history_samples: usize,
}

impl Default for ConsoleTelemetryConfig {
    fn default() -> Self {
        Self {
            interval_seconds: default_interval_secs(),
            history_samples: default_history_samples(),
        }
    }
}

impl ConsoleTelemetryConfig {
    pub fn validate(&self) -> Result<()> {
        if !(1..=60).contains(&self.interval_seconds) || !(1..=120).contains(&self.history_samples)
        {
            return Err(Error::InvalidArgument(
                "invalid gamja-console resource or sampling bounds".into(),
            ));
        }
        Ok(())
    }
}

pub(super) fn validate_upload_limits(
    max_upload_bytes: u64,
    max_pending_upload_bytes: u64,
    max_upload_sessions: usize,
    upload_ttl_seconds: u64,
) -> Result<()> {
    if max_upload_bytes == 0
        || max_pending_upload_bytes < max_upload_bytes
        || !(1..=8192).contains(&max_upload_sessions)
        || !(60..=30 * 86_400).contains(&upload_ttl_seconds)
    {
        return Err(Error::InvalidArgument(
            "invalid gamja-console resource or sampling bounds".into(),
        ));
    }
    Ok(())
}

pub(super) fn validate_autopilot_settings(autopilot_url: Option<&str>) -> Result<()> {
    if let Some(url) = autopilot_url {
        super::autopilot_target::parse_autopilot_url(url)?;
    }
    Ok(())
}
