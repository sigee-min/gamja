//! Typed constraints shared by controller admission, Raft apply and replica planners.
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Preferred failure-domain spread granularity for multi-member placement.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "lowercase")]
pub enum FailureDomain {
    Zone,
    #[default]
    Rack,
    Node,
    Device,
}

impl FailureDomain {
    /// Canonical lowercase wire representation (`"zone"`, `"rack"`, `"node"`, `"device"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zone => "zone",
            Self::Rack => "rack",
            Self::Node => "node",
            Self::Device => "device",
        }
    }

    /// Parse a failure domain case-insensitively (`"zone"`, `"rack"`, `"node"`, `"host"`, `"device"`).
    ///
    /// Fails closed on unknown or empty values.
    pub fn parse_str(value: &str) -> Result<Self> {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("zone") {
            Ok(Self::Zone)
        } else if trimmed.eq_ignore_ascii_case("rack") {
            Ok(Self::Rack)
        } else if trimmed.eq_ignore_ascii_case("node") || trimmed.eq_ignore_ascii_case("host") {
            Ok(Self::Node)
        } else if trimmed.eq_ignore_ascii_case("device") {
            Ok(Self::Device)
        } else {
            Err(Error::InvalidArgument(
                format!(
                    "unsupported placement policy failure_domain '{value}' (expected zone, rack, node, host, or device)"
                )
                .into(),
            ))
        }
    }
}

impl std::str::FromStr for FailureDomain {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_str(s)
    }
}

/// Physical storage medium class for tier-aware placement.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "lowercase")]
pub enum MediaClass {
    Nvme,
    #[default]
    Ssd,
    Hdd,
}

impl MediaClass {
    /// Canonical lowercase wire representation (`"nvme"`, `"ssd"`, `"hdd"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Nvme => "nvme",
            Self::Ssd => "ssd",
            Self::Hdd => "hdd",
        }
    }

    /// Parse a storage media class case-insensitively (`"nvme"`, `"ssd"`, `"hdd"`).
    ///
    /// Fails closed on unknown or empty values.
    pub fn parse_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("nvme") {
            Ok(Self::Nvme)
        } else if value.eq_ignore_ascii_case("ssd") {
            Ok(Self::Ssd)
        } else if value.eq_ignore_ascii_case("hdd") {
            Ok(Self::Hdd)
        } else {
            Err(Error::InvalidArgument(
                format!("unknown media_class `{value}` (expected nvme, ssd, or hdd)").into(),
            ))
        }
    }
}

impl std::str::FromStr for MediaClass {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_str(s)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct PlacementConstraints<'a> {
    pub failure_domain: Option<FailureDomain>,
    pub required_zone: Option<&'a str>,
    pub preferred_media_class: Option<MediaClass>,
}
