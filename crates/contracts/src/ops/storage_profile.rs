#![forbid(unsafe_code)]
//! Typed, revisioned storage profile and bucket-incarnation binding contracts.

use crate::{
    controller::DISK_CLASS_LABEL_KEY,
    replication::{ErasureScheme, MAX_SHARDS_PER_STRIPE, valid_domain_id},
    serde_defaults::default_true,
    validation::validate_bucket_name,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Explicit single-node data-loss risk statement surfaced in validation, CLI, status, and docs.
pub const COLD_RF1_RISK_STATEMENT: &str = "RF1 stores a single unmirrored copy on one disk/node; a disk or node failure can make data unavailable or permanently lost; RF1 is not a backup.";

/// Maximum byte length of a `storage_profile` identifier.
pub const MAX_STORAGE_PROFILE_ID_BYTES: usize = 128;

/// Maximum required tag entries allowed on a [`StorageProfile`].
pub const MAX_PROFILE_REQUIRED_TAGS: usize = 32;

/// Minimum required free capacity probe (64 KiB stripe alignment) when checking eligibility.
pub const MIN_PROFILE_PROBE_BYTES: u64 = 64 * 1024;

/// Target tier role for a [`StorageProfile`] (mirrors `placement::TierRole` without upward deps).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum StorageTier {
    Hot,
    #[default]
    Hybrid,
    Cold,
}

impl StorageTier {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Hybrid => "hybrid",
            Self::Cold => "cold",
        }
    }

    pub fn parse_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("hot") {
            Ok(Self::Hot)
        } else if value.eq_ignore_ascii_case("hybrid") {
            Ok(Self::Hybrid)
        } else if value.eq_ignore_ascii_case("cold") {
            Ok(Self::Cold)
        } else {
            Err(Error::InvalidArgument(
                format!("unknown storage tier `{value}` (expected hot, hybrid, or cold)").into(),
            ))
        }
    }
}

impl std::str::FromStr for StorageTier {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_str(s)
    }
}

/// Typed durability and coding policy carried by a [`StorageProfile`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum StorageProtectionPolicy {
    /// Adaptive erasure coding scaling with eligible distinct node count (never degrades to
    /// `Single` on multi-node deployments).
    #[default]
    Adaptive,
    /// Full replicated copies (`factor == 3` for HA RF3; `factor == 1` allowed ONLY for Cold with
    /// explicit [`ColdRf1RiskAcknowledgement`]).
    Replicated { factor: u8, write_quorum: u8 },
    /// Explicit Reed-Solomon or LRC erasure coding with straggler-tolerant write quorum.
    Erasure {
        scheme: ErasureScheme,
        write_quorum: u8,
    },
}

impl StorageProtectionPolicy {
    /// Canonical human/wire label summarizing this coding policy.
    #[must_use]
    pub fn coding_label(self) -> String {
        match self {
            Self::Adaptive => "adaptive".to_owned(),
            Self::Replicated {
                factor: 1,
                write_quorum: 1,
            } => "rf1-cold-ack".to_owned(),
            Self::Replicated {
                factor,
                write_quorum,
            } => format!("rf{factor}(q={write_quorum})"),
            Self::Erasure {
                scheme:
                    ErasureScheme::Rs {
                        data_shards,
                        parity_shards,
                    },
                write_quorum,
            } => format!("rs({data_shards},{parity_shards})(q={write_quorum})"),
            Self::Erasure {
                scheme:
                    ErasureScheme::Lrc {
                        data_shards,
                        local_parities,
                        global_parities,
                    },
                write_quorum,
            } => format!("lrc({data_shards},{local_parities},{global_parities})(q={write_quorum})"),
        }
    }

    /// Number of distinct healthy hosts/disks required to satisfy this policy.
    #[must_use]
    pub const fn min_distinct_nodes(self) -> usize {
        match self {
            Self::Adaptive => 1,
            Self::Replicated { factor, .. } => factor as usize,
            Self::Erasure { scheme, .. } => scheme.total_shards(),
        }
    }

    /// Number of simultaneous node/disk failures guaranteed tolerable immediately at write ACK.
    #[must_use]
    pub const fn durability_at_ack(self) -> u8 {
        match self {
            Self::Adaptive => 1,
            Self::Replicated {
                factor: 1,
                write_quorum: _,
            } => 0,
            Self::Replicated {
                factor,
                write_quorum,
            } => {
                // Majority overlap means losing up to `factor - 1` or `write_quorum - 1`:
                // conservative surviving-copy guarantee before background repair is `write_quorum - 1`.
                let _ = factor;
                write_quorum.saturating_sub(1)
            }
            Self::Erasure {
                scheme,
                write_quorum,
            } => write_quorum.saturating_sub(scheme.data_shards() as u8),
        }
    }

    /// True if and only if this policy is explicit single-copy RF1.
    #[must_use]
    pub const fn is_rf1(self) -> bool {
        matches!(self, Self::Replicated { factor: 1, .. })
    }

    /// Effective write quorum for durable admission.
    #[must_use]
    pub const fn effective_write_quorum(self) -> u8 {
        match self {
            Self::Adaptive => 0,
            Self::Replicated { write_quorum, .. } | Self::Erasure { write_quorum, .. } => {
                write_quorum
            }
        }
    }
}

/// Mandatory explicit acknowledgement for Cold-only RF1 profiles.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColdRf1RiskAcknowledgement {
    pub acknowledged: bool,
    pub accepted_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_at_ms: Option<u64>,
}

impl ColdRf1RiskAcknowledgement {
    pub fn validate(&self) -> Result<()> {
        if !self.acknowledged {
            return Err(Error::InvalidArgument(
                format!(
                    "Cold RF1 requires explicit risk acknowledgement (acknowledged=true): {COLD_RF1_RISK_STATEMENT}"
                )
                .into(),
            ));
        }
        if self.accepted_by.is_empty()
            || self.accepted_by.len() > 128
            || !self
                .accepted_by
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(Error::InvalidArgument(
                "Cold RF1 risk acknowledgement requires a valid accepted_by principal".into(),
            ));
        }
        Ok(())
    }
}

/// Canonical revisioned storage profile stored in controller ops state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageProfile {
    pub profile_id: String,
    pub revision: u64,
    pub disk_class: String,
    #[serde(default)]
    pub required_tags: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub strict_tier: bool,
    pub tier_role: StorageTier,
    pub protection: StorageProtectionPolicy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rf1_risk_ack: Option<ColdRf1RiskAcknowledgement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_distinct_nodes: Option<u8>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl StorageProfile {
    /// Validate profile schema, tier rules, RF/EC factors, write quorum, and RF1 acknowledgement.
    pub fn validate(&self) -> Result<()> {
        if self.profile_id.len() > MAX_STORAGE_PROFILE_ID_BYTES
            || !valid_domain_id(&self.profile_id)
        {
            return Err(Error::InvalidArgument("invalid storage profile_id".into()));
        }
        if self.revision == 0 {
            return Err(Error::InvalidArgument(
                "storage profile revision must be >= 1".into(),
            ));
        }
        if !valid_domain_id(&self.disk_class) {
            return Err(Error::InvalidArgument(
                "storage profile disk_class must be a valid non-empty identifier".into(),
            ));
        }
        if self.required_tags.len() > MAX_PROFILE_REQUIRED_TAGS {
            return Err(Error::InvalidArgument(
                "storage profile required_tags exceeds 32 entries".into(),
            ));
        }
        for (k, v) in &self.required_tags {
            if !valid_domain_id(k) || !valid_domain_id(v) {
                return Err(Error::InvalidArgument(
                    "invalid storage profile required_tags entry".into(),
                ));
            }
        }
        if let Some(existing) = self.required_tags.get(DISK_CLASS_LABEL_KEY)
            && existing != &self.disk_class
        {
            return Err(Error::InvalidArgument(
                "storage profile required_tags[disk_class] disagrees with disk_class field".into(),
            ));
        }
        if let Some(min_nodes) = self.min_distinct_nodes
            && (min_nodes == 0 || usize::from(min_nodes) > MAX_SHARDS_PER_STRIPE)
        {
            return Err(Error::InvalidArgument(
                "storage profile min_distinct_nodes out of bounds".into(),
            ));
        }

        match self.protection {
            StorageProtectionPolicy::Adaptive => {
                if self.rf1_risk_ack.is_some() {
                    return Err(Error::InvalidArgument(
                        "rf1_risk_ack is only valid for explicit Cold RF1 profiles".into(),
                    ));
                }
            }
            StorageProtectionPolicy::Replicated {
                factor,
                write_quorum,
            } => {
                if factor == 0 || usize::from(factor) > MAX_SHARDS_PER_STRIPE {
                    return Err(Error::InvalidArgument(
                        "replicated factor must be within 1..=MAX_SHARDS_PER_STRIPE".into(),
                    ));
                }
                if factor == 1 {
                    if self.tier_role != StorageTier::Cold {
                        return Err(Error::InvalidArgument(
                            format!(
                                "RF1 is permitted only for tier_role=cold payloads; got {}: {COLD_RF1_RISK_STATEMENT}",
                                self.tier_role.as_str()
                            )
                            .into(),
                        ));
                    }
                    if write_quorum != 1 {
                        return Err(Error::InvalidArgument(
                            "Cold RF1 requires write_quorum == 1".into(),
                        ));
                    }
                    let ack = self.rf1_risk_ack.as_ref().ok_or_else(|| {
                        Error::InvalidArgument(
                            format!(
                                "Cold RF1 requires explicit rf1_risk_ack: {COLD_RF1_RISK_STATEMENT}"
                            )
                            .into(),
                        )
                    })?;
                    ack.validate()?;
                } else {
                    if self.rf1_risk_ack.is_some() {
                        return Err(Error::InvalidArgument(
                            "rf1_risk_ack is only valid for explicit Cold RF1 profiles".into(),
                        ));
                    }
                    let min_q = (factor / 2) + 1;
                    if write_quorum < min_q || write_quorum > factor {
                        return Err(Error::InvalidArgument(
                            format!(
                                "replicated RF{factor} requires write_quorum in {min_q}..={factor}"
                            )
                            .into(),
                        ));
                    }
                }
            }
            StorageProtectionPolicy::Erasure {
                scheme,
                write_quorum,
            } => {
                if self.rf1_risk_ack.is_some() {
                    return Err(Error::InvalidArgument(
                        "rf1_risk_ack is only valid for explicit Cold RF1 profiles".into(),
                    ));
                }
                scheme.validate()?;
                let k = scheme.data_shards() as u8;
                let total = scheme.total_shards() as u8;
                let min_q = k.saturating_add(1).min(total);
                if write_quorum < min_q || write_quorum > total {
                    return Err(Error::InvalidArgument(
                        format!(
                            "erasure scheme requires write_quorum in {min_q}..={total} (data_shards={k})"
                        )
                        .into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// True when this profile is an explicitly acknowledged Cold RF1 policy.
    #[must_use]
    pub fn is_explicit_cold_rf1(&self) -> bool {
        self.tier_role == StorageTier::Cold
            && self.protection.is_rf1()
            && self
                .rf1_risk_ack
                .as_ref()
                .is_some_and(|ack| ack.acknowledged)
    }

    /// Minimum distinct healthy hosts required for this profile.
    #[must_use]
    pub fn required_distinct_nodes(&self) -> usize {
        self.protection
            .min_distinct_nodes()
            .max(self.min_distinct_nodes.map_or(0, usize::from))
    }

    /// Required label map passed directly into `PlacementPolicy::required_labels`.
    #[must_use]
    pub fn to_placement_labels(&self) -> BTreeMap<String, String> {
        let mut labels = self.required_tags.clone();
        labels.insert(DISK_CLASS_LABEL_KEY.to_owned(), self.disk_class.clone());
        labels
    }

    /// Guaranteed simultaneous node failures tolerated immediately at write ACK.
    #[must_use]
    pub const fn durability_at_ack(&self) -> u8 {
        self.protection.durability_at_ack()
    }
}

/// Request to create or update a revisioned [`StorageProfile`] with optimistic concurrency.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageProfileUpsertRequest {
    /// Expected current persisted revision (`0` when creating a new profile).
    pub expected_revision: u64,
    pub profile: StorageProfile,
}

impl StorageProfileUpsertRequest {
    pub fn validate(&self) -> Result<()> {
        self.profile.validate()?;
        if self.profile.revision != self.expected_revision.saturating_add(1) {
            return Err(Error::InvalidArgument(
                "storage profile revision must equal expected_revision + 1".into(),
            ));
        }
        Ok(())
    }
}

/// Request to delete a [`StorageProfile`] if unreferenced by bindings and ILM policies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageProfileDeleteRequest {
    pub profile_id: String,
    pub expected_revision: u64,
}

impl StorageProfileDeleteRequest {
    pub fn validate(&self) -> Result<()> {
        if self.profile_id.len() > MAX_STORAGE_PROFILE_ID_BYTES
            || !valid_domain_id(&self.profile_id)
        {
            return Err(Error::InvalidArgument("invalid storage profile_id".into()));
        }
        if self.expected_revision == 0 {
            return Err(Error::InvalidArgument(
                "delete expected_revision must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

/// Request to inspect a single [`StorageProfile`] by ID.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageProfileGetRequest {
    pub profile_id: String,
}

impl StorageProfileGetRequest {
    pub fn validate(&self) -> Result<()> {
        if self.profile_id.len() > MAX_STORAGE_PROFILE_ID_BYTES
            || !valid_domain_id(&self.profile_id)
        {
            return Err(Error::InvalidArgument("invalid storage profile_id".into()));
        }
        Ok(())
    }
}

/// Default storage profile binding attached to a verified bucket incarnation
/// (`<dataset_id>:<revision>`), never to a reusable bucket name alone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BucketProfileBinding {
    pub bucket_name: String,
    pub bucket_incarnation: String,
    pub dataset_id: u64,
    pub owner_generation: u64,
    pub profile_id: String,
    pub profile_revision: u64,
    pub binding_revision: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl BucketProfileBinding {
    pub fn validate(&self) -> Result<()> {
        validate_bucket_name(&self.bucket_name)?;
        if self.dataset_id == 0 {
            return Err(Error::InvalidArgument(
                "bucket profile binding dataset_id must be >= 1".into(),
            ));
        }
        let expected_prefix = format!("{}:", self.dataset_id);
        let rev_part = self
            .bucket_incarnation
            .strip_prefix(&expected_prefix)
            .ok_or_else(|| {
                Error::InvalidArgument(
                    "bucket_incarnation must match '<dataset_id>:<revision>'".into(),
                )
            })?;
        if rev_part.is_empty() || rev_part.parse::<u64>().is_err() {
            return Err(Error::InvalidArgument(
                "bucket_incarnation revision suffix must be a valid u64".into(),
            ));
        }
        if self.profile_id.len() > MAX_STORAGE_PROFILE_ID_BYTES
            || !valid_domain_id(&self.profile_id)
        {
            return Err(Error::InvalidArgument("invalid storage profile_id".into()));
        }
        if self.profile_revision == 0 || self.binding_revision == 0 {
            return Err(Error::InvalidArgument(
                "profile_revision and binding_revision must be >= 1".into(),
            ));
        }
        Ok(())
    }
}

/// Request to bind or update a bucket incarnation's default [`StorageProfile`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageProfileBindRequest {
    pub expected_binding_revision: u64,
    pub binding: BucketProfileBinding,
}

impl StorageProfileBindRequest {
    pub fn validate(&self) -> Result<()> {
        self.binding.validate()?;
        if self.binding.binding_revision != self.expected_binding_revision.saturating_add(1) {
            return Err(Error::InvalidArgument(
                "binding_revision must equal expected_binding_revision + 1".into(),
            ));
        }
        Ok(())
    }
}
