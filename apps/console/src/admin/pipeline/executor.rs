//! 5-stage guarded admin execution pipeline (`Validate -> Preview -> Authorize -> Execute -> Audit`).

use super::{ConfirmationSigner, DirectAuditRing, direct::execute_direct_agent};
use crate::{
    admin::ops::{
        AdminOpExecuteRequest, AdminOpPreviewReply, CONFIRMATION_TTL_SECS, ConsoleAdminOp,
        admin_op_sha256_hex, admin_op_to_controller, validate_admin_op,
    },
    encode_hex,
    shared::now_secs,
    table_admin,
};
use contracts::controller::{AdminOpReply, AdminOpRequest, validate_cluster_id};
use model::{Error, Result};
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use transport::{AgentPool, ControllerClient};

/// Stage 1 output: validated operation + canonical metadata.
struct ValidatedOp {
    op: ConsoleAdminOp,
    action: &'static str,
    target: String,
    cmd_hash: String,
}

/// Stage 4 output: unified execution result ready for audit recording.
pub(super) enum ExecutionOutcome {
    ControllerRecorded(AdminOpReply),
    Direct {
        ok: bool,
        outcome: String,
        detail: String,
        payload_json: Option<String>,
        controller_audit_head: Option<(u64, [u8; 32])>,
    },
}

pub(in crate::admin) struct GuardedOpPipeline<'a> {
    pub(in crate::admin) signer: &'a ConfirmationSigner,
    pub(in crate::admin) pool: &'a AgentPool,
    pub(in crate::admin) controller: Option<&'a ControllerClient>,
    pub(in crate::admin) direct_audit: &'a Mutex<DirectAuditRing>,
}

impl GuardedOpPipeline<'_> {
    /// Preview path: `Validate -> Preview`.
    pub(in crate::admin) fn run_preview(
        &self,
        actor: &str,
        session_id: &str,
        op: ConsoleAdminOp,
    ) -> Result<AdminOpPreviewReply> {
        let validated = Self::validate(op)?;
        self.preview(actor, session_id, validated)
    }

    /// Execute path: `Validate -> Authorize -> Execute -> Audit`.
    pub(in crate::admin) fn run_execute(
        &self,
        actor: &str,
        session_id: &str,
        req: AdminOpExecuteRequest,
    ) -> Result<AdminOpReply> {
        let validated = Self::validate(req.op)?;
        self.authorize(
            actor,
            session_id,
            &validated,
            &req.confirm_target,
            &req.confirmation_token,
        )?;
        let outcome = self.execute(actor, &validated)?;
        self.audit(actor, &validated, outcome)
    }

    fn validate(op: ConsoleAdminOp) -> Result<ValidatedOp> {
        validate_admin_op(&op)?;
        let action = op.action_name();
        let target = op.target_label();
        let cmd_hash = admin_op_sha256_hex(&op)?;
        Ok(ValidatedOp {
            op,
            action,
            target,
            cmd_hash,
        })
    }

    fn preview(
        &self,
        actor: &str,
        session_id: &str,
        validated: ValidatedOp,
    ) -> Result<AdminOpPreviewReply> {
        let cluster = self.cluster_binding()?;
        let expires_at = now_secs().saturating_add(CONFIRMATION_TTL_SECS);
        let token =
            self.signer
                .sign(session_id, actor, &validated.cmd_hash, &cluster, expires_at)?;
        Ok(AdminOpPreviewReply {
            impact: validated.op.impact(),
            target: validated.target.clone(),
            expected_confirmation: validated.target,
            confirmation_token: token,
            confirmation_digest: validated.cmd_hash,
            expires_at,
            ttl_seconds: CONFIRMATION_TTL_SECS,
        })
    }

    fn authorize(
        &self,
        actor: &str,
        session_id: &str,
        validated: &ValidatedOp,
        confirm_target: &str,
        confirmation_token: &str,
    ) -> Result<()> {
        if confirm_target != validated.target {
            return Err(Error::InvalidArgument(
                "confirmation target does not match requested administrative operation".into(),
            ));
        }
        let (signed_cluster, tag, expires_at) =
            self.signer
                .verify(session_id, actor, &validated.cmd_hash, confirmation_token)?;
        if signed_cluster != self.cluster_binding()? {
            return Err(Error::Unauthorized);
        }
        if matches!(validated.op, ConsoleAdminOp::ReplPromote { .. }) {
            self.signer.consume_promotion(tag, expires_at)?;
        }
        Ok(())
    }

    /// Where the operation would go now: a digest of the configured controller's current
    /// cluster name and CA, or `direct` without a controller. A failed or unusable lookup is
    /// an error, never `direct`.
    fn cluster_binding(&self) -> Result<String> {
        let Some(controller) = self.controller else {
            return Ok("direct".into());
        };
        let unavailable = || Error::backend_message("controller cluster identity unavailable");
        let snapshot = controller.cluster_snapshot().map_err(|_| unavailable())?;
        if validate_cluster_id(&snapshot.cluster_id).is_err() || snapshot.ca_sha256_pin == [0; 32] {
            return Err(unavailable());
        }
        let mut identity = Sha256::new();
        identity.update(snapshot.cluster_id.as_bytes());
        identity.update(b"\0");
        identity.update(snapshot.ca_sha256_pin);
        Ok(encode_hex(&identity.finalize()))
    }

    fn execute(&self, actor: &str, validated: &ValidatedOp) -> Result<ExecutionOutcome> {
        match &validated.op {
            ConsoleAdminOp::TableSplitPartition {
                table,
                partition_id,
                split_key_hex,
                expected_epoch,
            } => {
                let reply = table_admin::execute_split(
                    self.controller,
                    table,
                    *partition_id,
                    split_key_hex.as_deref(),
                    *expected_epoch,
                )?;
                Ok(ExecutionOutcome::ControllerRecorded(reply))
            }
            ConsoleAdminOp::TableCompactVectors {
                table,
                index_name,
                partition_id,
            } => {
                let res = table_admin::execute_compact(
                    self.controller,
                    self.pool,
                    table,
                    index_name,
                    *partition_id,
                )?;
                Ok(ExecutionOutcome::Direct {
                    ok: res.ok,
                    outcome: res.outcome,
                    detail: res.detail,
                    payload_json: res.payload_json,
                    controller_audit_head: res.controller_audit_head,
                })
            }
            _ => {
                let controller_op = admin_op_to_controller(&validated.op)?;
                if let Some(controller) = self.controller {
                    let reply = controller.admin_execute(&AdminOpRequest {
                        on_behalf_of: actor.to_owned(),
                        confirmation_digest: validated.cmd_hash.clone(),
                        op: controller_op,
                    })?;
                    return Ok(ExecutionOutcome::ControllerRecorded(reply));
                }
                execute_direct_agent(self.pool, controller_op)
            }
        }
    }

    fn audit(
        &self,
        actor: &str,
        validated: &ValidatedOp,
        result: ExecutionOutcome,
    ) -> Result<AdminOpReply> {
        match result {
            ExecutionOutcome::ControllerRecorded(reply) => Ok(reply),
            ExecutionOutcome::Direct {
                ok,
                outcome,
                detail,
                payload_json,
                controller_audit_head: Some((audit_seq, audit_hash)),
            } => Ok(AdminOpReply {
                ok,
                audit_seq,
                audit_hash,
                outcome,
                detail,
                payload_json,
            }),
            ExecutionOutcome::Direct {
                ok,
                outcome,
                detail,
                payload_json,
                controller_audit_head: None,
            } => {
                let entry = self.direct_audit.lock().append(
                    actor.to_owned(),
                    validated.action.to_owned(),
                    validated.target.clone(),
                    validated.cmd_hash.clone(),
                    outcome,
                    detail,
                );
                Ok(AdminOpReply {
                    ok,
                    audit_seq: entry.seq,
                    audit_hash: entry.entry_hash,
                    outcome: entry.outcome,
                    detail: entry.detail,
                    payload_json,
                })
            }
        }
    }
}
