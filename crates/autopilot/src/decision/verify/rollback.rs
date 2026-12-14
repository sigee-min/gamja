//! Post-action Tier-1 telemetry verification and compensatory rollback.

use crate::{
    decision::{
        engine::{PrescriptionStatus, VerificationCheck, VerificationOutcome},
        features::ClusterFeatureVector,
        types::RuleEvalContext,
    },
    policy::{
        ActionTier, MAX_REBALANCE_MBPS, MAX_SCRUB_IOPS, MIN_REBALANCE_MBPS, MIN_SCRUB_IOPS,
        Tier1Action,
    },
};

pub(in crate::decision) async fn verify_and_maybe_rollback(
    ctx: &mut RuleEvalContext<'_>,
    action: &Tier1Action,
    rollback: Option<&Tier1Action>,
) -> (PrescriptionStatus, VerificationOutcome, u64) {
    let check_res = ctx.backend.verify_tier1(action, ctx.features).await;
    let failure_reason = match check_res {
        Ok(VerificationCheck {
            passed: true,
            reason,
        }) => {
            let seq = ctx.append_audit(
                ActionTier::Tier0ReadOnly,
                format!("verify:{}", action.name()),
                "verified_passed",
            );
            return (
                PrescriptionStatus::Executed,
                VerificationOutcome::Passed { detail: reason },
                seq,
            );
        }
        Ok(VerificationCheck {
            passed: false,
            reason,
        }) => reason,
        Err(err) => format!("post-action verification error: {err}"),
    };

    let exec_ctx =
        crate::playbooks::ExecutionContext::new(ctx.actor, ctx.actor, failure_reason.as_str());
    let result = match ctx.dispatch.as_deref_mut() {
        Some(gate) => match gate.reserve(rollback.unwrap_or(action), true) {
            Ok(()) => {
                let result = ctx
                    .backend
                    .execute_rollback(action, rollback, &failure_reason, &exec_ctx)
                    .await;
                gate.blocked = result.is_err();
                result
            }
            Err(e) => Err(e),
        },
        None => {
            ctx.backend
                .execute_rollback(action, rollback, &failure_reason, &exec_ctx)
                .await
        }
    };
    match result {
        Ok(_) => {
            let seq = ctx.append_audit(
                ActionTier::Tier1SafeAutonomous,
                format!("rollback:{}", action.name()),
                "rolled_back",
            );
            (
                PrescriptionStatus::RolledBack,
                VerificationOutcome::RolledBack {
                    reason: failure_reason,
                },
                seq,
            )
        }
        Err(rb_err) => {
            let seq = ctx.append_audit(
                ActionTier::Tier1SafeAutonomous,
                format!("rollback:{}", action.name()),
                "rollback_failed",
            );
            (
                PrescriptionStatus::Failed,
                VerificationOutcome::RollbackFailed {
                    reason: failure_reason,
                    rollback_error: rb_err,
                },
                seq,
            )
        }
    }
}

/// Evaluate post-action Tier-0 health & metrics JSON snapshots against `pre_features` for regressions.
pub fn verify_post_action_snapshot(
    pre: &ClusterFeatureVector,
    health: &serde_json::Value,
    metrics: &serde_json::Value,
) -> VerificationCheck {
    for val in [health, metrics] {
        if val
            .get("regressed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("post-action telemetry reported regression")
                .to_owned();
            return VerificationCheck {
                passed: false,
                reason,
            };
        }
        if val.get("verification_passed").and_then(|v| v.as_bool()) == Some(false) {
            let reason = val
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("post-action verification_passed=false")
                .to_owned();
            return VerificationCheck {
                passed: false,
                reason,
            };
        }
    }

    let mut post = ClusterFeatureVector::default();
    post.merge_json(health);
    post.merge_json(metrics);

    if post.offline_nodes > pre.offline_nodes {
        return VerificationCheck {
            passed: false,
            reason: format!(
                "offline_nodes regressed from {} to {}",
                pre.offline_nodes, post.offline_nodes
            ),
        };
    }
    if post.sub_quorum_groups > pre.sub_quorum_groups {
        return VerificationCheck {
            passed: false,
            reason: format!(
                "sub_quorum_groups regressed from {} to {}",
                pre.sub_quorum_groups, post.sub_quorum_groups
            ),
        };
    }
    if post.degraded_nodes > pre.degraded_nodes {
        return VerificationCheck {
            passed: false,
            reason: format!(
                "degraded_nodes regressed from {} to {}",
                pre.degraded_nodes, post.degraded_nodes
            ),
        };
    }
    if pre.p99_latency_ms > 0
        && u128::from(post.p99_latency_ms) * 2 > u128::from(pre.p99_latency_ms) * 3
    {
        return VerificationCheck {
            passed: false,
            reason: format!(
                "p99_latency_ms regressed from {}ms to {}ms",
                pre.p99_latency_ms, post.p99_latency_ms
            ),
        };
    }

    VerificationCheck {
        passed: true,
        reason: "post-action telemetry verified without regression".to_owned(),
    }
}

pub(in crate::decision) fn default_compensatory_rollback(
    action: &Tier1Action,
) -> Option<Tier1Action> {
    match action {
        Tier1Action::AdjustScrubIops { node_id, .. } => Some(Tier1Action::AdjustScrubIops {
            node_id: node_id.clone(),
            iops_limit: 1_000_u32.clamp(MIN_SCRUB_IOPS, MAX_SCRUB_IOPS),
        }),
        Tier1Action::SetRebalanceThrottle { target, .. } => {
            Some(Tier1Action::SetRebalanceThrottle {
                target: target.clone(),
                mbps: 200_u32.clamp(MIN_REBALANCE_MBPS, MAX_REBALANCE_MBPS),
            })
        }
        Tier1Action::PromoteHealthyStandby { .. }
        | Tier1Action::AcknowledgeResolvedAlert { .. }
        | Tier1Action::SealWormSnapshot { .. }
        | Tier1Action::QuarantinePrincipal { .. } => None,
    }
}
