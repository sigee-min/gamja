#![forbid(unsafe_code)]
//! Shared Raft quorum-guard and audit-record context for
//! synchronous control-plane services (`svc::shield`).

use crate::{
    audit::AuditInput,
    consensus::ReadConsistency,
    planes::DurableControlPlane,
    store::{ApplyOutcome, ControllerCommand, ControllerStore},
};
use contracts::controller::PeerRole;
use model::Result;
use std::sync::Arc;

/// Shared Raft consensus and audit actor context for control-plane catalog services,
/// scoped strictly to [`DurableControlPlane`] with zero coupling to ephemeral runtime state.
pub(crate) struct ControllerServiceCtx<'a> {
    durable: &'a dyn DurableControlPlane,
    actor: String,
    actor_role: PeerRole,
}

impl<'a> ControllerServiceCtx<'a> {
    pub(crate) fn new(
        durable: &'a dyn DurableControlPlane,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            durable,
            actor: actor.into(),
            actor_role,
        }
    }

    pub(crate) fn actor(&self) -> &str {
        &self.actor
    }

    pub(crate) fn store(&self) -> &Arc<ControllerStore> {
        self.durable.store()
    }

    pub(crate) fn require_leader(&self) -> Result<()> {
        self.durable.require_leader()?;
        Ok(())
    }

    pub(crate) fn require_read(&self, consistency: ReadConsistency) -> Result<()> {
        self.durable.require_read(consistency)?;
        Ok(())
    }

    pub(crate) fn propose(&self, command: ControllerCommand) -> Result<ApplyOutcome> {
        Ok(self.durable.propose(command)?)
    }

    pub(crate) fn audit(
        &self,
        now_ms: u64,
        action: &str,
        target: &str,
        detail: String,
    ) -> AuditInput {
        build_ok_audit(&self.actor, self.actor_role, now_ms, action, target, detail)
    }
}

pub(crate) fn build_ok_audit(
    actor: &str,
    actor_role: PeerRole,
    now_ms: u64,
    action: &str,
    target: &str,
    detail: String,
) -> AuditInput {
    AuditInput {
        timestamp_ms: now_ms,
        actor: actor.to_owned(),
        actor_role,
        action: action.to_owned(),
        target: target.to_owned(),
        confirmation_digest: None,
        outcome: "ok".to_owned(),
        detail,
    }
}

