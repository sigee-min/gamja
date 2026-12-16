//! Hard Rust-enforced 3-Tier Policy Gate evaluation and tool-call parsing.

use super::{
    ActionDescriptor, ActionId, ActionTier, DEFAULT_WORM_RETAIN_SECS, MAX_REBALANCE_MBPS,
    MAX_SCRUB_IOPS, MIN_REBALANCE_MBPS, MIN_SCRUB_IOPS, Tier0Tool, Tier1Action, Tier2Action,
    lookup_descriptor_by_normalized, registry::ToolRegistry,
};

/// Result of evaluating a proposed LLM tool call through [`PolicyGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyDecision {
    ExecuteTier0(Tier0Tool),
    ExecuteTier1(Tier1Action),
    SuppressedByMaintenance {
        action_name: String,
        reason: String,
    },
    DeniedBounds {
        action_name: String,
        reason: String,
    },
    ForbiddenDataRead {
        tool_name: String,
        reason: String,
    },
    RequiresHumanApproval {
        action: Tier2Action,
        blast_radius: String,
        rollback_hint: String,
    },
}

/// Single fail-closed maintenance-conflict gate driven by [`ActionDescriptor::requires_maintenance_guard`].
pub fn check_maintenance_gate(
    desc: &ActionDescriptor,
    action_name: &str,
    maintenance_active: bool,
) -> Result<(), String> {
    if maintenance_active && desc.requires_maintenance_guard {
        return Err(format!(
            "action '{action_name}' suppressed during active maintenance window"
        ));
    }
    Ok(())
}

/// Hard Rust-enforced 3-Tier Policy Gate (`Forbidden -> Tier 0 -> Tier 1 -> Tier 2 fail-closed`).
pub struct PolicyGate;

impl PolicyGate {
    /// Classify and validate an LLM tool call before any runtime execution can happen.
    pub fn evaluate(
        name: &str,
        args: &serde_json::Value,
        maintenance_active: bool,
    ) -> PolicyDecision {
        let norm = normalize_name(name);
        if ToolRegistry::is_forbidden_normalized(&norm) {
            return PolicyDecision::ForbiddenDataRead {
                tool_name: name.to_owned(),
                reason: format!(
                    "data-body read tool '{name}' is explicitly forbidden at the tool registry level"
                ),
            };
        }

        let Some(desc) = lookup_descriptor_by_normalized(&norm) else {
            return gate_tier2(
                Tier2Action::UnrecognizedAction {
                    raw_name: name.to_owned(),
                    raw_args: args.clone(),
                },
                maintenance_active,
            );
        };

        match desc.tier {
            ActionTier::Tier0ReadOnly => match try_parse_tier0(desc.id, args) {
                Ok(t0) => PolicyDecision::ExecuteTier0(t0),
                Err(reason) => PolicyDecision::DeniedBounds {
                    action_name: desc.wire_name.to_owned(),
                    reason,
                },
            },
            ActionTier::Tier1SafeAutonomous => match try_parse_tier1(desc.id, args) {
                Ok(t1) => gate_tier1(t1, maintenance_active),
                Err(reason) => PolicyDecision::DeniedBounds {
                    action_name: desc.wire_name.to_owned(),
                    reason,
                },
            },
            ActionTier::Tier2HumanApprovalRequired => match try_parse_tier2(desc.id, args) {
                Ok(tier2) => gate_tier2(tier2, maintenance_active),
                Err(reason) => PolicyDecision::DeniedBounds {
                    action_name: desc.wire_name.to_owned(),
                    reason,
                },
            },
        }
    }
}

fn args_object(
    args: &serde_json::Value,
) -> Result<&serde_json::Map<String, serde_json::Value>, String> {
    args.as_object()
        .ok_or_else(|| "arguments must be a JSON object".to_owned())
}

fn try_parse_tier0(id: ActionId, args: &serde_json::Value) -> Result<Tier0Tool, String> {
    let obj = args_object(args)?;
    match id {
        ActionId::GetClusterHealth => Ok(Tier0Tool::GetClusterHealth),
        ActionId::GetNodeMetrics => Ok(Tier0Tool::GetNodeMetrics {
            node_id: opt_str_checked(obj, "node_id")?,
        }),
        ActionId::GetScrubStatus => Ok(Tier0Tool::GetScrubStatus {
            target: opt_str_any_checked(obj, &["target", "pool_or_node"])?,
        }),
        ActionId::ExplainPlacement => Ok(Tier0Tool::ExplainPlacement {
            key_or_group: req_str(obj, "key_or_group")?,
        }),
        ActionId::ListLogMetadata => {
            let node_id = opt_str_checked(obj, "node_id")?;
            let limit = match opt_u64(obj, "limit")? {
                None => None,
                Some(n) if (1..=100).contains(&n) => Some(n as usize),
                Some(n) => {
                    return Err(format!("ListLogMetadata limit {n} out of bounds 1..=100"));
                }
            };
            Ok(Tier0Tool::ListLogMetadata { node_id, limit })
        }
        _ => Err("unsupported Tier-0 action".to_owned()),
    }
}

fn try_parse_tier1(id: ActionId, args: &serde_json::Value) -> Result<Tier1Action, String> {
    let obj = args_object(args)?;
    match id {
        ActionId::AdjustScrubIops => {
            let node_id = req_str(obj, "node_id")?;
            let raw_limit = req_u64(obj, "iops_limit")?;
            let iops_limit = u32::try_from(raw_limit).map_err(|_| {
                format!(
                    "AdjustScrubIops iops_limit {raw_limit} out of bounds {MIN_SCRUB_IOPS}..={MAX_SCRUB_IOPS}"
                )
            })?;
            Ok(Tier1Action::AdjustScrubIops {
                node_id,
                iops_limit,
            })
        }
        ActionId::SetRebalanceThrottle => {
            let target = req_str_any(obj, &["target", "cluster_or_zone"])?;
            let raw_mbps = req_u64(obj, "mbps")?;
            let mbps = u32::try_from(raw_mbps).map_err(|_| {
                format!(
                    "SetRebalanceThrottle mbps {raw_mbps} out of bounds {MIN_REBALANCE_MBPS}..={MAX_REBALANCE_MBPS}"
                )
            })?;
            Ok(Tier1Action::SetRebalanceThrottle { target, mbps })
        }
        ActionId::PromoteHealthyStandby => Ok(Tier1Action::PromoteHealthyStandby {
            group_id: req_str(obj, "group_id")?,
            standby_replica_id: req_str(obj, "standby_replica_id")?,
        }),
        ActionId::AcknowledgeResolvedAlert => Ok(Tier1Action::AcknowledgeResolvedAlert {
            incident_id: req_str(obj, "incident_id")?,
            reason: opt_description(obj, "reason", String::new)?,
        }),
        ActionId::SealWormSnapshot => Ok(Tier1Action::SealWormSnapshot {
            scope: req_str(obj, "scope")?,
            snapshot_id: req_str(obj, "snapshot_id")?,
            base_generation: req_u64(obj, "base_generation")?,
            retain_secs: opt_u64(obj, "retain_secs")?.unwrap_or(DEFAULT_WORM_RETAIN_SECS),
            principal_id: req_str(obj, "principal_id")?,
            reason: opt_description(obj, "reason", || "ransomware suspected".to_owned())?,
        }),
        ActionId::QuarantinePrincipal => Ok(Tier1Action::QuarantinePrincipal {
            principal_id: req_str(obj, "principal_id")?,
            incident_id: req_str(obj, "incident_id")?,
            worm_lock_id: opt_str_checked(obj, "worm_lock_id")?,
            reason: opt_description(obj, "reason", || "ransomware suspected".to_owned())?,
        }),
        _ => Err("unsupported Tier-1 action".to_owned()),
    }
}

fn gate_tier1(action: Tier1Action, maintenance_active: bool) -> PolicyDecision {
    if let Err(reason) = action.validate_bounds() {
        return PolicyDecision::DeniedBounds {
            action_name: action.name().to_owned(),
            reason,
        };
    }
    if let Err(reason) =
        check_maintenance_gate(action.descriptor(), action.name(), maintenance_active)
    {
        return PolicyDecision::SuppressedByMaintenance {
            action_name: action.name().to_owned(),
            reason,
        };
    }
    PolicyDecision::ExecuteTier1(action)
}

fn gate_tier2(action: Tier2Action, maintenance_active: bool) -> PolicyDecision {
    if let Err(reason) =
        check_maintenance_gate(action.descriptor(), action.name(), maintenance_active)
    {
        return PolicyDecision::SuppressedByMaintenance {
            action_name: action.name().to_owned(),
            reason,
        };
    }
    PolicyDecision::RequiresHumanApproval {
        blast_radius: action.blast_radius(),
        rollback_hint: action.rollback_hint(),
        action,
    }
}

fn try_parse_tier2(id: ActionId, args: &serde_json::Value) -> Result<Tier2Action, String> {
    let obj = args_object(args)?;
    let reason = opt_description(obj, "reason", || "proposed by autopilot".to_owned())?;
    match id {
        ActionId::DecommissionNode => Ok(Tier2Action::DecommissionNode {
            node_id: req_str(obj, "node_id")?,
            reason,
        }),
        ActionId::ForceFailover => Ok(Tier2Action::ForceFailover {
            group_id: req_str(obj, "group_id")?,
            target_replica_id: req_str(obj, "target_replica_id")?,
            reason,
        }),
        ActionId::DeleteBucketOrVolume => Ok(Tier2Action::DeleteBucketOrVolume {
            target: req_str_any(obj, &["target", "bucket", "volume"])?,
            reason,
        }),
        ActionId::ChangeErasurePolicy => Ok(Tier2Action::ChangeErasurePolicy {
            target: req_str(obj, "target")?,
            policy: req_str(obj, "policy")?,
            reason,
        }),
        ActionId::DrainRack => Ok(Tier2Action::DrainRack {
            rack_id: req_str(obj, "rack_id")?,
            reason,
        }),
        ActionId::UpgradeCommit => Ok(Tier2Action::UpgradeCommit {
            target_version: req_str(obj, "target_version")?,
            reason,
        }),
        ActionId::RestoreWormSnapshot => Ok(Tier2Action::RestoreWormSnapshot {
            lock_id: req_str(obj, "lock_id")?,
            target_scope: req_str(obj, "target_scope")?,
            target_generation: req_u64(obj, "target_generation")?,
            reason,
        }),
        _ => Err("unsupported Tier-2 action".to_owned()),
    }
}

pub(crate) fn normalize_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for (idx, ch) in name.trim().chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 && !out.ends_with('_') {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else if ch == '-' {
            out.push('_');
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

fn parse_non_blank_str(key: &str, val: &serde_json::Value) -> Result<String, String> {
    let Some(raw) = val.as_str() else {
        return Err(format!("argument '{key}' must be a string"));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("argument '{key}' must not be blank"));
    }
    Ok(trimmed.to_owned())
}

fn req_str(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<String, String> {
    let Some(val) = obj.get(key) else {
        return Err(format!("missing required argument '{key}'"));
    };
    parse_non_blank_str(key, val)
}

fn req_str_any(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Result<String, String> {
    for &key in keys {
        if let Some(val) = obj.get(key)
            && !val.is_null()
        {
            return parse_non_blank_str(key, val);
        }
    }
    Err(format!("missing required argument '{}'", keys[0]))
}

fn opt_str_checked(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<String>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    parse_non_blank_str(key, val).map(Some)
}

fn opt_str_any_checked(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
) -> Result<Option<String>, String> {
    for &key in keys {
        if let Some(val) = obj.get(key)
            && !val.is_null()
        {
            return parse_non_blank_str(key, val).map(Some);
        }
    }
    Ok(None)
}

fn opt_description(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    default: impl FnOnce() -> String,
) -> Result<String, String> {
    let Some(val) = obj.get(key) else {
        return Ok(default());
    };
    if val.is_null() {
        return Ok(default());
    }
    let Some(raw) = val.as_str() else {
        return Err(format!("argument '{key}' must be a string"));
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(default())
    } else {
        Ok(trimmed.to_owned())
    }
}

fn req_u64(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<u64, String> {
    let Some(val) = obj.get(key) else {
        return Err(format!("missing required argument '{key}'"));
    };
    val.as_u64()
        .ok_or_else(|| format!("argument '{key}' must be a non-negative integer"))
}

fn opt_u64(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<u64>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_u64()
        .map(Some)
        .ok_or_else(|| format!("argument '{key}' must be a non-negative integer"))
}
