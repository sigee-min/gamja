//! Placement policies, storage media classes, and tier roles.

use crate::valid_id;
use contracts::replication::ErasurePolicy;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) use contracts::controller::FailureDomain;
pub use contracts::controller::MediaClass;

fn is_auto_erasure_policy(policy: &ErasurePolicy) -> bool {
    matches!(policy, ErasurePolicy::Auto)
}

/// Intended workload tier role for a replica target or placement policy.
#[derive(
    Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "lowercase")]
pub enum TierRole {
    Hot,
    Cold,
    #[default]
    Hybrid,
}

impl TierRole {
    /// Canonical lowercase wire representation (`"hot"`, `"hybrid"`, `"cold"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hot => "hot",
            Self::Hybrid => "hybrid",
            Self::Cold => "cold",
        }
    }

    /// Parse a storage tier role case-insensitively (`"hot"`, `"hybrid"`, `"cold"`).
    ///
    /// Fails closed on unknown or empty values.
    pub(crate) fn parse_str(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("hot") {
            Ok(Self::Hot)
        } else if value.eq_ignore_ascii_case("hybrid") {
            Ok(Self::Hybrid)
        } else if value.eq_ignore_ascii_case("cold") {
            Ok(Self::Cold)
        } else {
            Err(Error::InvalidArgument(
                format!("unknown tier_role `{value}` (expected hot, hybrid, or cold)").into(),
            ))
        }
    }
}

impl std::str::FromStr for TierRole {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_str(s)
    }
}

/// Default primary election affinity weight (`0..=100`).
pub fn default_primary_affinity() -> u8 {
    100
}

/// Policy constraints and preferences evaluated during hierarchical placement.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlacementPolicy {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub required_labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub preferred_labels: BTreeMap<String, String>,
    #[serde(default)]
    pub primary_affinity_min: u8,
    #[serde(default)]
    pub strict_tier: bool,
    #[serde(default)]
    pub target_tier: TierRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_domain: Option<FailureDomain>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_media_class: Option<MediaClass>,
    #[serde(default, skip_serializing_if = "is_auto_erasure_policy")]
    pub erasure_policy: ErasurePolicy,
}

impl PlacementPolicy {
    /// Whether a target's tier role is eligible, independently of media preference.
    /// Strict policies require an exact role match. Non-strict policies exclude
    /// dedicated `Cold` disks unless `target_tier == Cold` or `disk_class` is
    /// explicitly required, preventing default hot/metadata/quorum traffic from
    /// spilling into Cold tiers.
    #[must_use]
    #[inline]
    pub(crate) fn allows_tier(&self, role: TierRole) -> bool {
        if self.strict_tier {
            role == self.target_tier
        } else {
            !(role == TierRole::Cold
                && self.target_tier != TierRole::Cold
                && !self
                    .required_labels
                    .contains_key(contracts::controller::DISK_CLASS_LABEL_KEY))
        }
    }

    /// Construct the single canonical [`PlacementPolicy`] corresponding to a validated
    /// [`contracts::ops::StorageProfile`]. Used identically by controller admission, foreground
    /// writes, ILM transitions, repair, rebalance, and compaction.
    pub fn from_storage_profile(profile: &contracts::ops::StorageProfile) -> Result<Self> {
        profile.validate()?;
        let target_tier = match profile.tier_role {
            contracts::ops::StorageTier::Hot => TierRole::Hot,
            contracts::ops::StorageTier::Hybrid => TierRole::Hybrid,
            contracts::ops::StorageTier::Cold => TierRole::Cold,
        };
        let erasure_policy = match profile.protection {
            contracts::ops::StorageProtectionPolicy::Adaptive
            | contracts::ops::StorageProtectionPolicy::Replicated { .. } => ErasurePolicy::Auto,
            contracts::ops::StorageProtectionPolicy::Erasure { scheme, .. } => {
                ErasurePolicy::Manual(scheme)
            }
        };
        let policy = Self {
            required_labels: profile.to_placement_labels(),
            preferred_labels: BTreeMap::new(),
            primary_affinity_min: 0,
            strict_tier: profile.strict_tier,
            target_tier,
            required_zone: None,
            failure_domain: None,
            preferred_media_class: None,
            erasure_policy,
        };
        policy.validate()?;
        Ok(policy)
    }

    /// Validate policy bounds and label key/value identifiers.
    pub fn validate(&self) -> Result<()> {
        if self.primary_affinity_min > 100 {
            return Err(Error::InvalidArgument(
                "primary_affinity_min must be within 0..=100".into(),
            ));
        }
        for (key, value) in &self.required_labels {
            if !valid_id(key) || !valid_id(value) {
                return Err(Error::InvalidArgument(
                    "invalid placement policy required_labels entry".into(),
                ));
            }
        }
        for (key, value) in &self.preferred_labels {
            if !valid_id(key) || !valid_id(value) {
                return Err(Error::InvalidArgument(
                    "invalid placement policy preferred_labels entry".into(),
                ));
            }
        }
        if let Some(zone) = &self.required_zone
            && !valid_id(zone)
        {
            return Err(Error::InvalidArgument(
                "invalid placement policy required_zone".into(),
            ));
        }
        if let ErasurePolicy::Manual(scheme) = self.erasure_policy {
            scheme.validate()?;
        }
        Ok(())
    }
}

#[inline]
pub(crate) fn compute_label_bloom(labels: &BTreeMap<String, String>) -> u64 {
    let mut bloom = 0u64;
    for (k, v) in labels {
        let h1 = crate::rank::hash64_bytes(0x4c42_4c31, k.as_bytes());
        let h2 = crate::rank::hash64_bytes(h1, v.as_bytes());
        bloom |= (1u64 << (h1 & 63)) | (1u64 << ((h2 >> 6) & 63));
    }
    bloom
}

#[inline]
pub(crate) fn matches_required_labels(
    target: &crate::replication::ReplicaTarget,
    policy: &PlacementPolicy,
) -> bool {
    policy
        .required_labels
        .iter()
        .all(|(k, v)| target.labels.get(k) == Some(v))
}

#[inline]
pub(crate) fn matches_required_attributes(
    target: &crate::replication::ReplicaTarget,
    policy: &PlacementPolicy,
) -> bool {
    policy
        .required_zone
        .as_deref()
        .is_none_or(|zone| target.zone.as_deref() == Some(zone))
        && matches_required_labels(target, policy)
}

#[inline]
pub(crate) fn count_preferred_matches(
    target: &crate::replication::ReplicaTarget,
    policy: &PlacementPolicy,
) -> usize {
    if policy.preferred_labels.is_empty() || target.labels.is_empty() {
        return 0;
    }
    policy
        .preferred_labels
        .iter()
        .filter(|(k, v)| target.labels.get(*k) == Some(*v))
        .count()
}

#[inline]
pub(crate) const fn tier_bit(media: MediaClass, role: TierRole) -> u16 {
    let r = match role {
        TierRole::Hot => 0,
        TierRole::Hybrid => 1,
        TierRole::Cold => 2,
    };
    let m = match media {
        MediaClass::Nvme => 0,
        MediaClass::Ssd => 1,
        MediaClass::Hdd => 2,
    };
    1u16 << (r * 3 + m)
}

#[inline]
pub(crate) const fn tier_priority_rank(
    media: MediaClass,
    role: TierRole,
    target_tier: TierRole,
    preferred_media: Option<MediaClass>,
) -> u8 {
    if let Some(pref_media) = preferred_media {
        let rr = match (target_tier, role) {
            (TierRole::Hot, TierRole::Hot)
            | (TierRole::Hybrid, TierRole::Hybrid)
            | (TierRole::Cold, TierRole::Cold) => 0,
            (TierRole::Hot, TierRole::Hybrid)
            | (TierRole::Cold, TierRole::Hybrid)
            | (TierRole::Hybrid, TierRole::Hot) => 3,
            _ => 6,
        };
        let mr = if matches!(
            (pref_media, media),
            (MediaClass::Nvme, MediaClass::Nvme)
                | (MediaClass::Ssd, MediaClass::Ssd)
                | (MediaClass::Hdd, MediaClass::Hdd)
        ) {
            0
        } else {
            match (pref_media, media) {
                (MediaClass::Nvme, MediaClass::Ssd)
                | (MediaClass::Hdd, MediaClass::Ssd)
                | (MediaClass::Ssd, MediaClass::Nvme) => 1,
                _ => 2,
            }
        };
        return rr + mr;
    }
    match target_tier {
        TierRole::Hybrid => 0,
        TierRole::Hot => {
            let rr = match role {
                TierRole::Hot => 0,
                TierRole::Hybrid => 3,
                TierRole::Cold => 6,
            };
            let mr = match media {
                MediaClass::Nvme => 0,
                MediaClass::Ssd => 1,
                MediaClass::Hdd => 2,
            };
            rr + mr
        }
        TierRole::Cold => {
            let rr = match role {
                TierRole::Cold => 0,
                TierRole::Hybrid => 3,
                TierRole::Hot => 6,
            };
            let mr = match media {
                MediaClass::Hdd => 0,
                MediaClass::Ssd => 1,
                MediaClass::Nvme => 2,
            };
            rr + mr
        }
    }
}

pub(crate) fn build_tier_passes(
    policy: &PlacementPolicy,
    root_tier_mask: u16,
) -> ([u16; 9], usize) {
    // Group eligible inventory bits by the same priority used by fallback.
    // Hybrid without an explicit media preference has rank zero for every media
    // class, so its eligible bits share one pass without introducing media bias.
    let mut passes = [0u16; 9];
    for role in [TierRole::Hot, TierRole::Hybrid, TierRole::Cold] {
        if !policy.allows_tier(role) {
            continue;
        }
        for media in [MediaClass::Nvme, MediaClass::Ssd, MediaClass::Hdd] {
            let mask = tier_bit(media, role) & root_tier_mask;
            let rank = tier_priority_rank(
                media,
                role,
                policy.target_tier,
                policy.preferred_media_class,
            );
            passes[usize::from(rank)] |= mask;
        }
    }
    let mut len = 0;
    for mask in std::mem::take(&mut passes) {
        if mask != 0 {
            passes[len] = mask;
            len += 1;
        }
    }
    (passes, len)
}

pub(crate) struct SmallSet<T: Copy + PartialEq, const CAP: usize> {
    buf: [T; CAP],
    len: usize,
    overflow: Vec<T>,
}

impl<T: Copy + PartialEq, const CAP: usize> SmallSet<T, CAP> {
    pub(crate) fn new(zero: T) -> Self {
        Self {
            buf: [zero; CAP],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn contains(&self, val: &T) -> bool {
        self.buf[..self.len].contains(val) || self.overflow.contains(val)
    }

    #[inline]
    pub(crate) fn insert(&mut self, val: T) {
        if !self.contains(&val) {
            if self.len < CAP {
                self.buf[self.len] = val;
                self.len += 1;
            } else {
                self.overflow.push(val);
            }
        }
    }
}

pub(crate) struct SmallCounters {
    buf: [(u32, u16); 4],
    len: usize,
    overflow: Vec<(u32, u16)>,
}

impl SmallCounters {
    pub(crate) fn new() -> Self {
        Self {
            buf: [(0, 0); 4],
            len: 0,
            overflow: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn bump(&mut self, id: u32) {
        for e in self.buf[..self.len]
            .iter_mut()
            .chain(self.overflow.iter_mut())
        {
            if e.0 == id {
                e.1 = e.1.saturating_add(1);
                return;
            }
        }
        if self.len < 4 {
            self.buf[self.len] = (id, 1);
            self.len += 1;
        } else {
            self.overflow.push((id, 1));
        }
    }

    #[inline]
    pub(crate) fn load(&self, id: u32) -> usize {
        self.buf[..self.len]
            .iter()
            .chain(self.overflow.iter())
            .find_map(|&(eid, c)| (eid == id).then_some(usize::from(c)))
            .unwrap_or(0)
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0 && self.overflow.is_empty()
    }

    #[inline]
    pub(crate) fn min_load(&self, total_domains: usize) -> usize {
        if self.len + self.overflow.len() < total_domains {
            return 0;
        }
        self.buf[..self.len]
            .iter()
            .chain(self.overflow.iter())
            .map(|&(_, c)| usize::from(c))
            .min()
            .unwrap_or(0)
    }
}

pub(crate) struct SelectionState {
    pub(crate) excluded: SmallSet<u32, 4>,
    pub(crate) nodes: SmallSet<u32, 4>,
    pub(crate) devices: SmallSet<u32, 8>,
    pub(crate) zones: SmallCounters,
    pub(crate) racks: SmallCounters,
}

impl SelectionState {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            excluded: SmallSet::new(0),
            nodes: SmallSet::new(0),
            devices: SmallSet::new(0),
            zones: SmallCounters::new(),
            racks: SmallCounters::new(),
        }
    }
}
