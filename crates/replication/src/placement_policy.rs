//! Single Source of Truth converter from Controller [`PlacementPolicyRecord`] to live
//! [`placement::PlacementPolicy`] evaluated by Tier 2 auto-sealing and self-healing planners.

use contracts::controller::PlacementPolicyRecord;
use model::Result;
use placement::{MediaClass, PlacementPolicy, TierRole};

/// Convert a Controller [`PlacementPolicyRecord`] into a validated [`PlacementPolicy`].
///
/// Conversion rules:
/// - Validates `record` (including `erasure_policy` bounds when [`ErasurePolicy::Manual`]).
/// - `failure_domain`: parses `"zone" | "rack" | "node" | "host" | "device"` (case-insensitive)
///   into [`PlacementPolicy::failure_domain`].
/// - `required_zone`: stores the trimmed zone identifier in [`PlacementPolicy::required_zone`].
/// - `preferred_media_class`: parses `"nvme" | "ssd" | "hdd"` into
///   [`PlacementPolicy::preferred_media_class`] and maps `"nvme"` -> [`TierRole::Hot`],
///   `"ssd"` -> [`TierRole::Hybrid`], `"hdd"` -> [`TierRole::Cold`] (non-strict preference).
/// - `erasure_policy`: stores [`ErasurePolicy`] directly on [`PlacementPolicy::erasure_policy`].
pub fn placement_policy_from_record(record: &PlacementPolicyRecord) -> Result<PlacementPolicy> {
    let constraints = record.validated_constraints()?;
    Ok(PlacementPolicy {
        failure_domain: constraints.failure_domain,
        required_zone: constraints.required_zone.map(str::to_owned),
        preferred_media_class: constraints.preferred_media_class,
        target_tier: match constraints.preferred_media_class {
            Some(MediaClass::Nvme) => TierRole::Hot,
            Some(MediaClass::Ssd) => TierRole::Hybrid,
            Some(MediaClass::Hdd) => TierRole::Cold,
            None => TierRole::default(),
        },
        erasure_policy: record.erasure_policy,
        ..PlacementPolicy::default()
    })
}

