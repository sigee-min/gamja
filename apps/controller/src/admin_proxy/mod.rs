//! Guarded administrative operation executor (`POST /v1/ctrl/admin/execute`).
//!
//! Executes controller-local or `gamja-agent:7000/v1/agent/admin` mutations and guarantees
//! every executed operation is recorded in the quorum-committed BLAKE3 hash-chained audit log.

mod agent;
mod ops;

pub(crate) use agent::{
    build_agent_client_with_timeout, parse_agent_addr, record_after_effect_with,
    settle_after_effect,
};

use crate::{
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::ApplyOutcome,
};
use contracts::controller::{AdminOpKind, AdminOpReply, AdminOpRequest, PeerRole};
use model::{ChunkId, Error};
use pki::{PeerPrincipal, now_ms};

pub(super) struct AdminOpMeta {
    pub(super) now_ms: u64,
    pub(super) actor: String,
    pub(super) on_behalf_of: String,
    pub(super) actor_role: PeerRole,
    pub(super) action: String,
    pub(super) target: String,
    pub(super) confirmation_digest: Option<String>,
    pub(super) dedup: Option<(String, [u8; 32])>,
}

impl AdminOpMeta {
    pub(super) fn audit(
        &self,
        outcome: impl Into<String>,
        detail: impl Into<String>,
    ) -> AuditInput {
        let base_detail = detail.into();
        let detail = if self.on_behalf_of.is_empty() {
            base_detail
        } else if base_detail.is_empty() {
            format!("on_behalf_of={}", self.on_behalf_of)
        } else {
            format!("{base_detail} (on_behalf_of={})", self.on_behalf_of)
        };
        AuditInput {
            timestamp_ms: self.now_ms,
            actor: self.actor.clone(),
            actor_role: self.actor_role,
            action: self.action.clone(),
            target: self.target.clone(),
            confirmation_digest: self.confirmation_digest.clone(),
            outcome: outcome.into(),
            detail,
        }
    }
}

/// Failure returned by [`execute_admin_op`], keeping explicit `403` role refusals
/// distinct from consensus/storage proposal errors.
pub(crate) enum AdminExecuteError {
    Forbidden(&'static str),
    Propose(ProposeError),
}

impl From<ProposeError> for AdminExecuteError {
    fn from(err: ProposeError) -> Self {
        Self::Propose(err)
    }
}

impl From<Error> for AdminExecuteError {
    fn from(err: Error) -> Self {
        Self::Propose(ProposeError::Other(err))
    }
}

/// Execute a guarded administrative operation on the active controller leader
/// (`Validate -> Authorize -> Execute -> Audit/Event`) with optional `request_id` deduplication.
pub(crate) fn execute_admin_op(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: AdminOpRequest,
    request_id: Option<String>,
) -> std::result::Result<AdminOpReply, AdminExecuteError> {
    // 1. Validate
    req.validate()?;
    if let Some(ref rid) = request_id {
        contracts::controller::validate_request_id(rid)?;
    }
    // 2. Authorize (before leader check, dedup lookup, token generation, or proposal)
    if let AdminOpKind::IssueJoinToken(ref spec) = req.op {
        crate::api_pki::authorize_join_token_issue(caller.role, spec.role)
            .map_err(AdminExecuteError::Forbidden)?;
    }
    let _ = consensus.require_leader()?;
    let dedup = match request_id {
        Some(rid) => {
            let bytes = serde_json::to_vec(&req).map_err(Error::backend)?;
            let digest = ChunkId::from_bytes(&bytes).0;
            if let Some(cached) = consensus.store().get_client_dedup(&rid)? {
                if cached.request_digest != digest {
                    return Err(ProposeError::Other(Error::Conflict(
                        "request_id already used for a different request".into(),
                    ))
                    .into());
                }
                match cached.outcome {
                    ApplyOutcome::Rejected { kind, message } => {
                        return Err(ProposeError::Other(kind.into_error(message)).into());
                    }
                    ApplyOutcome::Ok {
                        audit: Some(entry), ..
                    } if !matches!(req.op, AdminOpKind::IssueJoinToken(_)) => {
                        return Ok(AdminOpReply {
                            ok: true,
                            audit_seq: entry.seq,
                            audit_hash: entry.entry_hash,
                            outcome: "ok".into(),
                            detail: entry.detail,
                            payload_json: cached.reply_json,
                        });
                    }
                    _ => {
                        return Err(ProposeError::Other(Error::Conflict(
                            "request_id already applied".into(),
                        ))
                        .into());
                    }
                }
            }
            Some((rid, digest))
        }
        None => None,
    };
    let meta = AdminOpMeta {
        now_ms: now_ms(),
        actor: caller.node_id().to_owned(),
        on_behalf_of: req.on_behalf_of.trim().to_owned(),
        actor_role: caller.role,
        action: req.op.action_name().to_owned(),
        target: req.op.target_label(),
        confirmation_digest: Some(req.confirmation_digest.clone()),
        dedup,
    };

    // 3. Execute -> 4. Audit
    match req.op {
        AdminOpKind::IssueJoinToken(spec) => ops::handle_issue_join_token(consensus, &meta, spec),
        AdminOpKind::RevokeJoinToken { token_id } => {
            Ok(ops::handle_revoke_join_token(consensus, &meta, token_id)?)
        }
        AdminOpKind::SetNodeState { .. }
        | AdminOpKind::TriggerOnlineGc { .. }
        | AdminOpKind::TriggerReconcile { .. }
        | AdminOpKind::PlannedStepDown { .. }
        | AdminOpKind::SealSegment { .. }
        | AdminOpKind::DeviceOp { .. } => Ok(agent::handle_agent_rpc_op(consensus, &meta, req.op)?),
        AdminOpKind::PromoteTerm {
            target_node_id,
            request,
        } => Ok(agent::handle_promote_term(
            consensus,
            &meta,
            &target_node_id,
            request,
        )?),
        AdminOpKind::AdjustScrubIops {
            target_node_id,
            iops_limit,
        } => Ok(ops::handle_adjust_scrub_iops(
            consensus,
            &meta,
            target_node_id,
            iops_limit,
        )?),
        AdminOpKind::SetRebalanceThrottle { target, mbps } => Ok(
            ops::handle_set_rebalance_throttle(consensus, &meta, target, mbps)?,
        ),
        AdminOpKind::DrainRack { rack_id, reason } => {
            Ok(ops::handle_drain_rack(consensus, &meta, rack_id, reason)?)
        }
    }
}
