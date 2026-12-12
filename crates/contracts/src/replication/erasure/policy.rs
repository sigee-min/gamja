//! Zero-knob Tier 2 erasure-coding selection policy and durability downgrade guard.

use super::ErasureScheme;
use serde::{Deserialize, Serialize};

/// Zero-knob Tier 2 erasure-coding selection policy.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErasurePolicy {
    /// Automatically scale Tier 1 replication factor and Tier 2 erasure scheme with cluster size.
    #[default]
    Auto,
    /// Operator-pinned Tier 2 erasure scheme override.
    Manual(ErasureScheme),
}

impl std::str::FromStr for ErasurePolicy {
    type Err = model::Error;

    fn from_str(raw: &str) -> model::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "rs_2_1" | "rs(2,1)" => Ok(Self::Manual(ErasureScheme::RS_2_1)),
            "rs_4_2" | "rs(4,2)" => Ok(Self::Manual(ErasureScheme::RS_4_2)),
            "rs_8_2" | "rs(8,2)" => Ok(Self::Manual(ErasureScheme::RS_8_2)),
            "lrc_12_2_2" | "lrc(12,2,2)" => Ok(Self::Manual(ErasureScheme::LRC_12_2_2)),
            _ => Err(model::Error::InvalidArgument(
                "invalid erasure policy, expected auto, RS(2,1), RS(4,2), RS(8,2) or LRC(12,2,2)"
                    .into(),
            )),
        }
    }
}

/// Deterministic resolution of Tier 1 replica factor and Tier 2 erasure coding scheme.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoSchemeResolution {
    pub tier1_replicas: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier2_scheme: Option<ErasureScheme>,
    pub single_node_disk_ec: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_blocked_reason: Option<String>,
    pub next_upgrade_hint: String,
}

const fn scheme_durability_rank(scheme: Option<ErasureScheme>) -> (usize, usize) {
    match scheme {
        None => (0, 0),
        Some(s) => (s.guaranteed_tolerable_losses(), s.parity_shards()),
    }
}

fn format_next_upgrade_hint(healthy_nodes: usize, policy: ErasurePolicy) -> String {
    if matches!(policy, ErasurePolicy::Manual(_)) {
        return "manual erasure policy active (automatic tier upgrades disabled)".to_owned();
    }
    match healthy_nodes {
        0..=2 => {
            let need = 3 - healthy_nodes;
            format!(
                "add {need} more healthy node(s) (need 3) to enable RS(2,1) Tier 2 erasure coding"
            )
        }
        3..=5 => {
            let need = 6 - healthy_nodes;
            format!("add {need} more healthy node(s) (need 6) to upgrade from RS(2,1) to RS(4,2)")
        }
        6..=9 => {
            let need = 10 - healthy_nodes;
            format!("add {need} more healthy node(s) (need 10) to upgrade from RS(4,2) to RS(8,2)")
        }
        10..=15 => {
            let need = 16 - healthy_nodes;
            format!(
                "add {need} more healthy node(s) (need 16) to upgrade from RS(8,2) to LRC(12,2,2)"
            )
        }
        _ => "at maximum Tier 2 efficiency tier LRC(12,2,2)".to_owned(),
    }
}

/// Resolve Tier 1 replication factor and Tier 2 erasure scheme without manual tuning knobs,
/// enforcing a fail-closed guard against silent durability downgrades.
pub fn resolve_scheme(
    policy: ErasurePolicy,
    healthy_nodes: usize,
    single_node_backing_devices: usize,
    single_node_disk_ec: bool,
    current_tier2_floor: Option<ErasureScheme>,
) -> AutoSchemeResolution {
    let (tier1_replicas, resolved_scheme, used_single_node_disk_ec) = match policy {
        ErasurePolicy::Auto => match healthy_nodes {
            0 => (0, None, false),
            1 => {
                if single_node_disk_ec && single_node_backing_devices >= 4 {
                    let scheme = if single_node_backing_devices >= 6 {
                        ErasureScheme::RS_4_2
                    } else {
                        ErasureScheme::RS_2_1
                    };
                    (1, Some(scheme), true)
                } else {
                    (1, None, false)
                }
            }
            2 => (2, None, false),
            3..=5 => (3, Some(ErasureScheme::RS_2_1), false),
            6..=9 => (3, Some(ErasureScheme::RS_4_2), false),
            10..=15 => (3, Some(ErasureScheme::RS_8_2), false),
            _ => (3, Some(ErasureScheme::LRC_12_2_2), false),
        },
        ErasurePolicy::Manual(scheme) => {
            let tier1 = healthy_nodes.min(3);
            let used_disk_ec = healthy_nodes == 1
                && single_node_disk_ec
                && single_node_backing_devices >= scheme.total_shards();
            (tier1, Some(scheme), used_disk_ec)
        }
    };

    let next_upgrade_hint = format_next_upgrade_hint(healthy_nodes, policy);
    let floor_rank = scheme_durability_rank(current_tier2_floor);
    let resolved_rank = scheme_durability_rank(resolved_scheme);

    if let Some(floor) = current_tier2_floor
        && floor_rank > resolved_rank
    {
        return AutoSchemeResolution {
            tier1_replicas,
            tier2_scheme: None,
            single_node_disk_ec: false,
            upgrade_blocked_reason: Some(format!(
                "fail-closed downgrade guard: current Tier 2 floor {floor:?} \
                 (tolerable_losses={}, parity={}) exceeds resolved {resolved_scheme:?} \
                 (tolerable_losses={}, parity={}) with {healthy_nodes} healthy node(s); \
                 holding new segment sealing",
                floor.guaranteed_tolerable_losses(),
                floor.parity_shards(),
                resolved_rank.0,
                resolved_rank.1,
            )),
            next_upgrade_hint,
        };
    }

    AutoSchemeResolution {
        tier1_replicas,
        tier2_scheme: resolved_scheme,
        single_node_disk_ec: used_single_node_disk_ec,
        upgrade_blocked_reason: None,
        next_upgrade_hint,
    }
}
