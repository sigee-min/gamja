//! Direct mTLS agent execution for guarded admin ops strictly in controller-less `DirectAgent` mode.

use super::executor::ExecutionOutcome;
use contracts::{
    agent::AgentAdmin,
    controller::{AdminOpKind, validate_node_id},
};
use model::{Error, Result};
use serde::Serialize;
use transport::AgentPool;

pub(super) fn execute_direct_agent(pool: &AgentPool, op: AdminOpKind) -> Result<ExecutionOutcome> {
    let (ok, outcome, detail, payload_json) = match op {
        AdminOpKind::IssueJoinToken(_) | AdminOpKind::RevokeJoinToken { .. } => {
            return Err(Error::InvalidArgument(
                "join token management requires gamja-controller".into(),
            ));
        }
        AdminOpKind::SetNodeState {
            target_node_id,
            request,
        } => run_agent_op(
            pool,
            &target_node_id,
            |c| c.set_node_state(request),
            |state| format!("node state transitioned to {}", state.as_str()),
        )?,
        AdminOpKind::TriggerOnlineGc {
            target_node_id,
            request,
        } => run_agent_op(
            pool,
            &target_node_id,
            |c| c.trigger_online_gc(request),
            |report| {
                format!(
                    "online gc ran={} reclaimed_bytes={}",
                    report.ran, report.reclaimed_bytes
                )
            },
        )?,
        AdminOpKind::TriggerReconcile { target_node_id } => run_agent_op(
            pool,
            &target_node_id,
            |c| c.trigger_reconcile(),
            |report| {
                format!(
                    "reconcile scanned={} repaired={}",
                    report.stripes_scanned, report.stripes_repaired
                )
            },
        )?,
        AdminOpKind::PlannedStepDown {
            target_node_id,
            request,
        } => run_agent_op(
            pool,
            &target_node_id,
            |c| c.planned_step_down(request),
            |reply| {
                format!(
                    "fenced_term={} final_order={}",
                    reply.fenced_term, reply.final_order
                )
            },
        )?,
        AdminOpKind::PromoteTerm {
            target_node_id,
            request,
        } => run_agent_op(
            pool,
            &target_node_id,
            |c| c.promote_term(request),
            |reply| {
                format!(
                    "promoted leader={} term={} durable_order={}",
                    reply.leader, reply.term, reply.durable_order
                )
            },
        )?,
        AdminOpKind::SealSegment {
            target_node_id,
            request,
        } => run_agent_op(
            pool,
            &target_node_id,
            |c| c.seal_segment(request),
            |report| format!("sealed segments={}", report.segments_sealed),
        )?,
        AdminOpKind::DeviceOp {
            target_node_id,
            request,
        } => run_agent_op(
            pool,
            &target_node_id,
            |c| c.device_op(request),
            |res| res.detail.clone(),
        )?,
        AdminOpKind::AdjustScrubIops { .. }
        | AdminOpKind::SetRebalanceThrottle { .. }
        | AdminOpKind::DrainRack { .. } => {
            return Err(Error::InvalidArgument(
                "cluster-wide scrub/rebalance/rack control requires gamja-controller".into(),
            ));
        }
    };

    Ok(ExecutionOutcome::Direct {
        ok,
        outcome,
        detail,
        payload_json,
        controller_audit_head: None,
    })
}

fn run_agent_op<T: Serialize>(
    pool: &AgentPool,
    target_node_id: &str,
    call: impl FnOnce(&dyn AgentAdmin) -> Result<T>,
    ok_detail: impl FnOnce(&T) -> String,
) -> Result<(bool, String, String, Option<String>)> {
    validate_node_id(target_node_id)?;
    let client = match pool.agent_client_for(target_node_id) {
        Ok(client) => client,
        Err(Error::NotFound) => pool.agent_client()?,
        Err(err) => return Err(err),
    };
    Ok(match client.call_for_node(target_node_id, call) {
        Ok(val) => (
            true,
            "ok".to_owned(),
            ok_detail(&val),
            serde_json::to_string(&val).ok(),
        ),
        Err(err) => (false, "failed".to_owned(), err.to_string(), None),
    })
}
