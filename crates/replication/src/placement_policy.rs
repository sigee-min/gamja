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

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::replication::{ErasurePolicy, ErasureScheme};
    use model::Error;
    use placement::FailureDomain;

    fn base_record() -> PlacementPolicyRecord {
        PlacementPolicyRecord {
            policy_id: "default".to_owned(),
            ..PlacementPolicyRecord::default()
        }
    }

    #[test]
    fn converts_failure_domain_required_zone_media_class_and_erasure_policy() -> Result<()> {
        let rec = PlacementPolicyRecord {
            policy_id: "default".to_owned(),
            erasure_policy: ErasurePolicy::Manual(ErasureScheme::RS_4_2),
            tier1_replicas: Some(3),
            failure_domain: Some("Zone".to_owned()),
            required_zone: Some("us-east-1a".to_owned()),
            preferred_media_class: Some("NVMe".to_owned()),
            single_node_disk_ec: false,
            updated_at_ms: 42,
        };
        let policy = placement_policy_from_record(&rec)?;
        assert!(policy.required_labels.is_empty());
        assert!(policy.preferred_labels.is_empty());
        assert_eq!(policy.required_zone.as_deref(), Some("us-east-1a"));
        assert_eq!(policy.failure_domain, Some(FailureDomain::Zone));
        assert_eq!(policy.preferred_media_class, Some(MediaClass::Nvme));
        assert_eq!(
            policy.erasure_policy,
            ErasurePolicy::Manual(ErasureScheme::RS_4_2)
        );
        assert_eq!(policy.target_tier, TierRole::Hot);
        assert!(!policy.strict_tier);

        // Cold HDD + LRC scheme
        let cold_rec = PlacementPolicyRecord {
            policy_id: "archive".to_owned(),
            erasure_policy: ErasurePolicy::Manual(ErasureScheme::LRC_12_2_2),
            failure_domain: Some("rack".to_owned()),
            required_zone: None,
            preferred_media_class: Some("hdd".to_owned()),
            ..PlacementPolicyRecord::default()
        };
        let cold = placement_policy_from_record(&cold_rec)?;
        assert_eq!(cold.target_tier, TierRole::Cold);
        assert!(cold.required_labels.is_empty());
        assert!(cold.preferred_labels.is_empty());
        assert_eq!(cold.required_zone, None);
        assert_eq!(cold.failure_domain, Some(FailureDomain::Rack));
        assert_eq!(cold.preferred_media_class, Some(MediaClass::Hdd));
        assert_eq!(
            cold.erasure_policy,
            ErasurePolicy::Manual(ErasureScheme::LRC_12_2_2)
        );

        // Auto + SSD defaults
        let ssd_rec = PlacementPolicyRecord {
            preferred_media_class: Some("ssd".to_owned()),
            ..base_record()
        };
        let ssd = placement_policy_from_record(&ssd_rec)?;
        assert_eq!(ssd.target_tier, TierRole::Hybrid);
        assert_eq!(ssd.preferred_media_class, Some(MediaClass::Ssd));
        assert_eq!(ssd.erasure_policy, ErasurePolicy::Auto);
        Ok(())
    }

    #[test]
    fn rejects_invalid_failure_domain_media_class_zone_and_manual_scheme() {
        let bad_domain = PlacementPolicyRecord {
            failure_domain: Some("planet".to_owned()),
            ..base_record()
        };
        assert!(matches!(
            placement_policy_from_record(&bad_domain),
            Err(Error::InvalidArgument(_))
        ));

        let bad_media = PlacementPolicyRecord {
            preferred_media_class: Some("tape".to_owned()),
            ..base_record()
        };
        assert!(matches!(
            placement_policy_from_record(&bad_media),
            Err(Error::InvalidArgument(_))
        ));

        let bad_zone = PlacementPolicyRecord {
            required_zone: Some("bad zone/with spaces".to_owned()),
            ..base_record()
        };
        assert!(matches!(
            placement_policy_from_record(&bad_zone),
            Err(Error::InvalidArgument(_))
        ));

        let bad_scheme = PlacementPolicyRecord {
            erasure_policy: ErasurePolicy::Manual(ErasureScheme::Rs {
                data_shards: 0,
                parity_shards: 1,
            }),
            ..base_record()
        };
        assert!(matches!(
            placement_policy_from_record(&bad_scheme),
            Err(Error::InvalidArgument(_))
        ));
    }
}
