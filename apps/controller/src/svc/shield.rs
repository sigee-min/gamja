//! Control-plane Ransomware Shield & WORM Retention Lock service backed by [`ConsensusEngine`].

use crate::{
    admin_proxy::parse_agent_addr,
    audit::AuditInput,
    consensus::{ConsensusEngine, ReadConsistency},
    store::{ControllerCommand, RestoreWormSnapshotCmd},
};
use contracts::{
    controller::{AgentRecord, PeerRole},
    security_shield::{
        MAX_WORM_RETAIN_SECS, QuarantinedPrincipal, ShieldPolicyReply, ShieldPolicyUpdate,
        ShieldStatusReply, WormLockRecord, derive_worm_lock_id, validate_path_safe_id,
    },
};
use model::{Error, Result, time::now_ms};
use std::{sync::Arc, time::Duration};
use transport::{
    QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest, ShieldRpcReq,
    UnquarantineReply,
};

const WORM_AGENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Synchronous control-plane Ransomware Shield & WORM lock service backed by controller Raft state.
pub struct ShieldService<'a> {
    consensus: &'a ConsensusEngine,
    actor: String,
    actor_role: PeerRole,
}

impl<'a> ShieldService<'a> {
    pub fn new(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            consensus,
            actor: actor.into(),
            actor_role,
        }
    }

    fn audit(&self, ts: u64, action: &str, target: &str, detail: String) -> AuditInput {
        AuditInput::ok(ts, &self.actor, self.actor_role, action, target, detail)
    }

    fn call_worm_agents(&self, agents: &[Arc<AgentRecord>], req: &ShieldRpcReq) -> Result<()> {
        for agent in agents {
            let addr = parse_agent_addr(&agent.rpc_addr)?;
            self.consensus
                .peer_pool()
                .shield_client(addr, WORM_AGENT_TIMEOUT)?
                .call(req)?;
        }
        Ok(())
    }

    /// Fetch the unified Ransomware Shield status (policy, WORM locks, quarantine list, alert counter).
    pub fn status(&self) -> Result<ShieldStatusReply> {
        self.consensus.require_read(ReadConsistency::Linearizable)?;
        Ok(self.consensus.store().shield_status())
    }

    /// Update the persisted Ransomware Shield policy across controller quorum.
    pub fn update_policy(&self, update: ShieldPolicyUpdate) -> Result<ShieldPolicyReply> {
        let policy = update.policy;
        policy.validate()?;
        self.consensus.require_leader()?;
        let audit = self.audit(
            now_ms(),
            "shield_policy_update",
            "shield-policy",
            format!(
                "enabled={} auto_worm={} auto_quarantine={}",
                policy.enabled, policy.auto_worm_freeze, policy.auto_quarantine_principal
            ),
        );
        let outcome = self
            .consensus
            .propose(ControllerCommand::UpsertShieldPolicy {
                expected_policy_revision: update.expected_policy_revision,
                policy: Box::new(policy.clone()),
                audit: Box::new(audit),
            })?;
        outcome.into_shield_policy_reply(policy)
    }

    /// Seal a fail-closed immutable WORM snapshot lock across controller quorum.
    pub fn seal_worm_snapshot(&self, req: &SealWormRequest) -> Result<WormLockRecord> {
        req.validate()?;
        self.consensus.require_leader()?;
        let now_ms = now_ms();
        let sealed_at_ms = req.sealed_at_ms.unwrap_or(now_ms);
        let retain_until_ms = match req.retain_until_ms {
            Some(ts) => ts,
            None => sealed_at_ms
                .checked_add(req.retain_secs.saturating_mul(1_000))
                .ok_or(Error::InvalidArgument(
                    "worm retain_until_ms overflow".into(),
                ))?,
        };
        if retain_until_ms < sealed_at_ms
            || retain_until_ms.saturating_sub(sealed_at_ms) > MAX_WORM_RETAIN_SECS * 1_000
        {
            return Err(Error::InvalidArgument(
                "worm retain_until_ms exceeds retention bounds".into(),
            ));
        }
        let lock_id = match &req.lock_id {
            Some(id) => id.clone(),
            None => derive_worm_lock_id(req.target.base_generation, &req.target.snapshot_id),
        };
        let sealed_by = req.sealed_by.clone().unwrap_or_else(|| self.actor.clone());
        let lock = WormLockRecord {
            lock_id: lock_id.clone(),
            target: req.target.clone(),
            retain_until_ms,
            sealed_at_ms,
            sealed_by,
        };
        lock.validate()?;
        if self.consensus.store().get_worm_lock(&lock_id).is_ok() {
            return Err(Error::Conflict(
                format!("WORM lock '{lock_id}' already exists and is immutable").into(),
            ));
        }
        let agents = super::online_storage_agents(self.consensus, "WORM", "seal")?;
        let agent_req = SealWormRequest {
            lock_id: Some(lock.lock_id.clone()),
            target: lock.target.clone(),
            retain_secs: req.retain_secs,
            sealed_at_ms: Some(lock.sealed_at_ms),
            retain_until_ms: Some(lock.retain_until_ms),
            sealed_by: Some(lock.sealed_by.clone()),
        };
        self.call_worm_agents(&agents, &ShieldRpcReq::WormSeal(agent_req))?;
        let audit = self.audit(
            now_ms,
            "shield_worm_seal",
            &lock.lock_id,
            format!(
                "scope={} snap={} gen={} retain_until_ms={}",
                lock.target.scope,
                lock.target.snapshot_id,
                lock.target.base_generation,
                lock.retain_until_ms
            ),
        );
        self.consensus
            .propose(ControllerCommand::SealWormSnapshot {
                lock: Box::new(lock),
                audit: Box::new(audit),
            })?
            .into_result()?;
        self.consensus
            .store()
            .get_worm_lock(&lock_id)
            .map(|l| (*l).clone())
    }

    /// Execute verified WORM restoration on online storage agents before auditing in controller quorum.
    pub fn restore_worm_snapshot(&self, req: &RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        self.consensus.require_leader()?;
        let lock = (*self.consensus.store().get_worm_lock(&req.lock_id)?).clone();
        let target_scope = req
            .target_scope
            .clone()
            .unwrap_or_else(|| lock.target.scope.clone());
        let target_generation = req.target_generation.unwrap_or(lock.target.base_generation);
        let reason = req
            .reason
            .clone()
            .unwrap_or_else(|| "operator-approved WORM snapshot restore".to_owned());
        let agents = super::online_storage_agents(self.consensus, "WORM", "restore")?;
        self.call_worm_agents(&agents, &ShieldRpcReq::WormRestore(req.clone()))?;
        let now_ms = now_ms();
        let audit = self.audit(
            now_ms,
            "shield_worm_restore",
            &lock.lock_id,
            format!("target_scope={target_scope} target_gen={target_generation}"),
        );
        self.consensus
            .propose(ControllerCommand::RestoreWormSnapshot(Box::new(
                RestoreWormSnapshotCmd {
                    lock_id: lock.lock_id.clone(),
                    target_scope: target_scope.clone(),
                    target_generation,
                    reason,
                    now_ms,
                    audit,
                },
            )))?
            .into_result()?;
        Ok(RestoreWormReply {
            restored: true,
            lock,
            target_scope,
            target_generation,
            restored_at_ms: now_ms,
        })
    }

    /// Delete/expire an immutable WORM snapshot lock ONLY when server `now_ms >= retain_until_ms`
    /// and after online storage agents delete/expire the lock cleanly.
    pub fn delete_worm_lock(&self, lock_id: &str) -> Result<WormLockRecord> {
        validate_path_safe_id(lock_id, "invalid worm lock_id")?;
        self.consensus.require_leader()?;
        let prior = (*self.consensus.store().get_worm_lock(lock_id)?).clone();
        let now_ms = now_ms();
        if !prior.can_expire_at(now_ms) {
            return Err(Error::Unauthorized);
        }
        let agents = super::online_storage_agents(self.consensus, "WORM", "delete")?;
        self.call_worm_agents(
            &agents,
            &ShieldRpcReq::WormDelete {
                lock_id: lock_id.to_owned(),
            },
        )?;
        let audit = self.audit(
            now_ms,
            "shield_worm_delete",
            lock_id,
            format!("retain_until_ms={} now_ms={now_ms}", prior.retain_until_ms),
        );
        self.consensus
            .propose(ControllerCommand::DeleteWormSnapshot {
                lock_id: lock_id.to_owned(),
                now_ms,
                audit: Box::new(audit),
            })?
            .into_result()?;
        Ok(prior)
    }

    /// Quarantine an offending principal across controller quorum.
    pub fn quarantine_principal(&self, req: &QuarantineRequest) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        self.consensus.require_leader()?;
        let now_ms = now_ms();
        let incident_id = req
            .incident_id
            .clone()
            .unwrap_or_else(|| format!("inc-{now_ms}"));
        let quarantined_by = req
            .quarantined_by
            .clone()
            .unwrap_or_else(|| self.actor.clone());
        let record = QuarantinedPrincipal {
            target: req.target.clone(),
            incident_id,
            quarantined_at_ms: now_ms,
            quarantined_by,
        };
        record.validate()?;
        let audit = self.audit(
            now_ms,
            "shield_quarantine",
            &record.target.principal_id,
            format!(
                "incident={} reason={}",
                record.incident_id, record.target.reason
            ),
        );
        self.consensus
            .propose(ControllerCommand::QuarantinePrincipal {
                record: Box::new(record.clone()),
                audit: Box::new(audit),
            })?
            .into_result()?;
        Ok(record)
    }

    /// Release a quarantined principal across controller quorum.
    pub fn unquarantine_principal(&self, principal_id: &str) -> Result<UnquarantineReply> {
        if principal_id.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "principal_id must be non-empty".into(),
            ));
        }
        self.consensus.require_leader()?;
        let existing = (*self
            .consensus
            .store()
            .get_quarantined_principal(principal_id)
            .ok_or(Error::NotFound)?)
        .clone();
        let now_ms = now_ms();
        let audit = self.audit(
            now_ms,
            "shield_unquarantine",
            principal_id,
            format!("released principal from incident {}", existing.incident_id),
        );
        self.consensus
            .propose(ControllerCommand::UnquarantinePrincipal {
                principal_id: principal_id.to_owned(),
                now_ms,
                audit: Box::new(audit),
            })?
            .into_result()?;
        Ok(UnquarantineReply {
            unquarantined: true,
            principal: existing,
        })
    }
}
