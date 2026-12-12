//! Control-plane Ransomware Shield & WORM Retention Lock service backed by [`ConsensusEngine`].

use crate::{
    admin_proxy::parse_agent_addr,
    consensus::ConsensusEngine,
    service_ctx::ControllerServiceCtx,
    store::{ControllerCommand, RestoreWormSnapshotCmd},
};
use contracts::{
    controller::{AgentRecord, PeerRole},
    security_shield::{
        MAX_WORM_RETAIN_SECS, QuarantinedPrincipal, ShieldPolicyReply, ShieldPolicyUpdate,
        ShieldStatusReply, WormLockRecord, derive_worm_lock_id, validate_path_safe_id,
    },
};
use model::{
    Error, Result,
    time::{Clock, SystemClock},
};
use std::{sync::Arc, time::Duration};
use transport::{
    QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest, ShieldClient,
    ShieldRpcReq, UnquarantineReply,
};

const WORM_AGENT_TIMEOUT: Duration = Duration::from_secs(30);

/// Storage-plane WORM execution port invoked by [`ShieldService`] against online storage agents.
pub trait WormStorageExecutor: Send + Sync {
    fn seal_worm(&self, agents: &[Arc<AgentRecord>], req: &SealWormRequest) -> Result<()>;
    fn restore_worm(&self, agents: &[Arc<AgentRecord>], req: &RestoreWormRequest) -> Result<()>;
    fn delete_worm(&self, agents: &[Arc<AgentRecord>], lock_id: &str) -> Result<()>;
}

struct MtlsWormExecutor<'a> {
    consensus: &'a ConsensusEngine,
}

impl<'a> MtlsWormExecutor<'a> {
    fn new(consensus: &'a ConsensusEngine) -> Self {
        Self { consensus }
    }

    fn shield_client(&self, agent: &AgentRecord) -> Result<ShieldClient> {
        let addr = parse_agent_addr(&agent.rpc_addr)?;
        self.consensus
            .peer_pool()
            .shield_client(addr, WORM_AGENT_TIMEOUT)
    }
}

impl WormStorageExecutor for MtlsWormExecutor<'_> {
    fn seal_worm(&self, agents: &[Arc<AgentRecord>], req: &SealWormRequest) -> Result<()> {
        for agent in agents {
            self.shield_client(agent)?
                .call(&ShieldRpcReq::WormSeal(req.clone()))?;
        }
        Ok(())
    }

    fn restore_worm(&self, agents: &[Arc<AgentRecord>], req: &RestoreWormRequest) -> Result<()> {
        for agent in agents {
            self.shield_client(agent)?
                .call(&ShieldRpcReq::WormRestore(req.clone()))?;
        }
        Ok(())
    }

    fn delete_worm(&self, agents: &[Arc<AgentRecord>], lock_id: &str) -> Result<()> {
        for agent in agents {
            self.shield_client(agent)?.call(&ShieldRpcReq::WormDelete {
                lock_id: lock_id.to_owned(),
            })?;
        }
        Ok(())
    }
}

/// Synchronous control-plane Ransomware Shield & WORM lock service backed by controller Raft state.
pub struct ShieldService<'a> {
    ctx: ControllerServiceCtx<'a>,
    consensus: &'a ConsensusEngine,
    worm_executor: Option<Arc<dyn WormStorageExecutor>>,
    clock: Arc<dyn Clock>,
}

impl<'a> ShieldService<'a> {
    pub fn new(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
    ) -> Self {
        Self {
            ctx: ControllerServiceCtx::new(consensus, actor, actor_role),
            consensus,
            worm_executor: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// Construct a [`ShieldService`] with an explicit [`WormStorageExecutor`] port.
    #[cfg(test)]
    pub fn with_worm_executor(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
        worm_executor: Arc<dyn WormStorageExecutor>,
    ) -> Self {
        Self::with_worm_executor_and_clock(
            consensus,
            actor,
            actor_role,
            worm_executor,
            Arc::new(SystemClock),
        )
    }

    /// Construct a [`ShieldService`] with explicit [`WormStorageExecutor`] and [`Clock`] ports.
    #[cfg(test)]
    pub fn with_worm_executor_and_clock(
        consensus: &'a ConsensusEngine,
        actor: impl Into<String>,
        actor_role: PeerRole,
        worm_executor: Arc<dyn WormStorageExecutor>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            ctx: ControllerServiceCtx::new(consensus, actor, actor_role),
            consensus,
            worm_executor: Some(worm_executor),
            clock,
        }
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_ms()
    }

    fn execute_worm_seal(&self, agents: &[Arc<AgentRecord>], req: &SealWormRequest) -> Result<()> {
        match &self.worm_executor {
            Some(exec) => exec.seal_worm(agents, req),
            None => MtlsWormExecutor::new(self.consensus).seal_worm(agents, req),
        }
    }

    fn execute_worm_restore(
        &self,
        agents: &[Arc<AgentRecord>],
        req: &RestoreWormRequest,
    ) -> Result<()> {
        match &self.worm_executor {
            Some(exec) => exec.restore_worm(agents, req),
            None => MtlsWormExecutor::new(self.consensus).restore_worm(agents, req),
        }
    }

    fn execute_worm_delete(&self, agents: &[Arc<AgentRecord>], lock_id: &str) -> Result<()> {
        match &self.worm_executor {
            Some(exec) => exec.delete_worm(agents, lock_id),
            None => MtlsWormExecutor::new(self.consensus).delete_worm(agents, lock_id),
        }
    }

    /// Fetch the unified Ransomware Shield status (policy, WORM locks, quarantine list, alert counter).
    pub fn status(&self) -> Result<ShieldStatusReply> {
        self.ctx
            .require_read(crate::consensus::ReadConsistency::Linearizable)?;
        Ok(self.ctx.store().shield_status())
    }

    /// Update the persisted Ransomware Shield policy across controller quorum.
    pub fn update_policy(&self, update: ShieldPolicyUpdate) -> Result<ShieldPolicyReply> {
        let policy = update.policy;
        policy.validate()?;
        self.ctx.require_leader()?;
        let now_ms = self.now_ms();
        let audit = self.ctx.audit(
            now_ms,
            "shield_policy_update",
            "shield-policy",
            format!(
                "enabled={} auto_worm={} auto_quarantine={}",
                policy.enabled, policy.auto_worm_freeze, policy.auto_quarantine_principal
            ),
        );
        let outcome = self.ctx.propose(ControllerCommand::UpsertShieldPolicy {
            expected_policy_revision: update.expected_policy_revision,
            policy: Box::new(policy.clone()),
            audit: Box::new(audit),
        })?;
        outcome.into_shield_policy_reply(policy)
    }

    /// Seal a fail-closed immutable WORM snapshot lock across controller quorum.
    pub fn seal_worm_snapshot(&self, req: &SealWormRequest) -> Result<WormLockRecord> {
        req.validate()?;
        self.ctx.require_leader()?;
        let now_ms = self.now_ms();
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
        let sealed_by = req
            .sealed_by
            .clone()
            .unwrap_or_else(|| self.ctx.actor().to_owned());
        let lock = WormLockRecord {
            lock_id: lock_id.clone(),
            target: req.target.clone(),
            retain_until_ms,
            sealed_at_ms,
            sealed_by,
        };
        lock.validate()?;
        if self.ctx.store().get_worm_lock(&lock_id).is_ok() {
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
        self.execute_worm_seal(&agents, &agent_req)?;
        let audit = self.ctx.audit(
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
        let outcome = self.ctx.propose(ControllerCommand::SealWormSnapshot {
            lock: Box::new(lock),
            audit: Box::new(audit),
        })?;
        outcome.into_result()?;
        self.ctx
            .store()
            .get_worm_lock(&lock_id)
            .map(|l| (*l).clone())
    }

    /// Execute verified WORM restoration on online storage agents before auditing in controller quorum.
    pub fn restore_worm_snapshot(&self, req: &RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        self.ctx.require_leader()?;
        let lock = (*self.ctx.store().get_worm_lock(&req.lock_id)?).clone();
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
        self.execute_worm_restore(&agents, req)?;
        let now_ms = self.now_ms();
        let audit = self.ctx.audit(
            now_ms,
            "shield_worm_restore",
            &lock.lock_id,
            format!("target_scope={target_scope} target_gen={target_generation}"),
        );
        let outcome = self
            .ctx
            .propose(ControllerCommand::RestoreWormSnapshot(Box::new(
                RestoreWormSnapshotCmd {
                    lock_id: lock.lock_id.clone(),
                    target_scope: target_scope.clone(),
                    target_generation,
                    reason,
                    now_ms,
                    audit,
                },
            )))?;
        outcome.into_result()?;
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
        self.ctx.require_leader()?;
        let prior = (*self.ctx.store().get_worm_lock(lock_id)?).clone();
        let now_ms = self.now_ms();
        if !prior.can_expire_at(now_ms) {
            return Err(Error::Unauthorized);
        }
        let agents = super::online_storage_agents(self.consensus, "WORM", "delete")?;
        self.execute_worm_delete(&agents, lock_id)?;
        let audit = self.ctx.audit(
            now_ms,
            "shield_worm_delete",
            lock_id,
            format!("retain_until_ms={} now_ms={now_ms}", prior.retain_until_ms),
        );
        let outcome = self.ctx.propose(ControllerCommand::DeleteWormSnapshot {
            lock_id: lock_id.to_owned(),
            now_ms,
            audit: Box::new(audit),
        })?;
        outcome.into_result()?;
        Ok(prior)
    }

    /// Quarantine an offending principal across controller quorum.
    pub fn quarantine_principal(&self, req: &QuarantineRequest) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        self.ctx.require_leader()?;
        let now_ms = self.now_ms();
        let incident_id = req
            .incident_id
            .clone()
            .unwrap_or_else(|| format!("inc-{now_ms}"));
        let quarantined_by = req
            .quarantined_by
            .clone()
            .unwrap_or_else(|| self.ctx.actor().to_owned());
        let record = QuarantinedPrincipal {
            target: req.target.clone(),
            incident_id,
            quarantined_at_ms: now_ms,
            quarantined_by,
        };
        record.validate()?;
        let audit = self.ctx.audit(
            now_ms,
            "shield_quarantine",
            &record.target.principal_id,
            format!(
                "incident={} reason={}",
                record.incident_id, record.target.reason
            ),
        );
        let outcome = self.ctx.propose(ControllerCommand::QuarantinePrincipal {
            record: Box::new(record.clone()),
            audit: Box::new(audit),
        })?;
        outcome.into_result()?;
        Ok(record)
    }

    /// Release a quarantined principal across controller quorum.
    pub fn unquarantine_principal(&self, principal_id: &str) -> Result<UnquarantineReply> {
        if principal_id.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "principal_id must be non-empty".into(),
            ));
        }
        self.ctx.require_leader()?;
        let existing = (*self
            .ctx
            .store()
            .get_quarantined_principal(principal_id)
            .ok_or(Error::NotFound)?)
        .clone();
        let now_ms = self.now_ms();
        let audit = self.ctx.audit(
            now_ms,
            "shield_unquarantine",
            principal_id,
            format!("released principal from incident {}", existing.incident_id),
        );
        let outcome = self.ctx.propose(ControllerCommand::UnquarantinePrincipal {
            principal_id: principal_id.to_owned(),
            now_ms,
            audit: Box::new(audit),
        })?;
        outcome.into_result()?;
        Ok(UnquarantineReply {
            unquarantined: true,
            principal: existing,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ControllerNode,
        config::{ControllerConfig, init_cluster},
    };
    use contracts::{
        agent::NodeState,
        replication::{ReplicaGroupId, ReplicaId, ReplicaRole},
        security_shield::WormLockTarget,
    };
    use parking_lot::Mutex;
    use transport::PreboundListener;

    fn start_test_controller(root: &std::path::Path) -> ControllerNode {
        let listener = PreboundListener::bind_loopback_ephemeral(false).unwrap();
        let port = listener.addr().port();
        let cfg: ControllerConfig = serde_json::from_str(&format!(
            r#"{{"cluster_id":"shield-unit","group_id":"{}","replica_id":"{}","node_id":"ctrl-1","bind":"127.0.0.1:{port}","advertise_addr":"https://127.0.0.1:{port}","metrics_bind":"127.0.0.1:0","state_dir":{},"peers":[],"cert_dns_names":["localhost"],"cert_ip_addrs":["127.0.0.1"]}}"#,
            ReplicaGroupId([1; 16]).to_hex(),
            ReplicaId([1; 16]).to_hex(),
            serde_json::to_string(&root.join("ctrl-1")).unwrap(),
        ))
        .unwrap();
        init_cluster(std::slice::from_ref(&cfg)).unwrap();
        ControllerNode::start_with_listener(cfg, Some(listener)).unwrap()
    }

    fn register_agent(node: &ControllerNode, id: u8, node_id: &str, state: NodeState) {
        let mut rep = [0u8; 16];
        rep[15] = id;
        let rec = AgentRecord {
            replica_id: ReplicaId(rep),
            pool_id: ReplicaId(rep).to_hex(),
            node_id: node_id.into(),
            rack: "rack-a".into(),
            rpc_addr: format!("127.0.0.1:{}", 17000 + u16::from(id)),
            metrics_addr: None,
            role: ReplicaRole::Primary,
            node_state: state,
            last_heartbeat_ms: model::time::now_ms(),
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
        };
        node.consensus()
            .propose(ControllerCommand::UpsertAgent {
                record: Box::new(rec),
            })
            .unwrap()
            .into_result()
            .unwrap();
    }

    #[derive(Default)]
    struct MockWormExecutor {
        calls: Mutex<Vec<String>>,
        fail_seal: Mutex<Option<String>>,
        fail_restore: Mutex<Option<String>>,
        fail_delete: Mutex<Option<String>>,
    }

    impl WormStorageExecutor for MockWormExecutor {
        fn seal_worm(&self, agents: &[Arc<AgentRecord>], req: &SealWormRequest) -> Result<()> {
            self.calls.lock().push(format!(
                "seal:{}:{}",
                req.lock_id.as_deref().unwrap_or(""),
                agents.len()
            ));
            if let Some(msg) = self.fail_seal.lock().clone() {
                return Err(Error::resource_exhausted(msg));
            }
            Ok(())
        }

        fn restore_worm(
            &self,
            agents: &[Arc<AgentRecord>],
            req: &RestoreWormRequest,
        ) -> Result<()> {
            self.calls
                .lock()
                .push(format!("restore:{}:{}", req.lock_id, agents.len()));
            if let Some(msg) = self.fail_restore.lock().clone() {
                return Err(Error::Corruption(msg.into()));
            }
            Ok(())
        }

        fn delete_worm(&self, agents: &[Arc<AgentRecord>], lock_id: &str) -> Result<()> {
            self.calls
                .lock()
                .push(format!("delete:{lock_id}:{}", agents.len()));
            if let Some(msg) = self.fail_delete.lock().clone() {
                return Err(Error::resource_exhausted(msg));
            }
            Ok(())
        }
    }

    fn seal_req(
        lock_id: &str,
        sealed_at_ms: Option<u64>,
        retain_until_ms: Option<u64>,
    ) -> SealWormRequest {
        SealWormRequest {
            lock_id: Some(lock_id.into()),
            target: WormLockTarget {
                scope: "bucket:finance".into(),
                snapshot_id: "snap-1".into(),
                branch_id: None,
                base_generation: 42,
                principal_id: "user:mallory".into(),
                reason: "ransomware".into(),
            },
            retain_secs: 3600,
            sealed_at_ms,
            retain_until_ms,
            sealed_by: Some("admin".into()),
        }
    }

    #[test]
    fn worm_operations_fail_closed_without_online_agents_or_on_agent_error() {
        let dir = tempfile::tempdir().unwrap();
        let node = start_test_controller(dir.path());
        let exec = Arc::new(MockWormExecutor::default());
        let svc = ShieldService::with_worm_executor(
            node.consensus(),
            "cli-admin",
            PeerRole::CliAdmin,
            exec.clone(),
        );

        // 1. No registered agents -> seal fails closed and commits nothing.
        assert!(matches!(
            svc.seal_worm_snapshot(&seal_req("worm-1", None, None)),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(svc.status().unwrap().active_worm_locks.is_empty());
        assert!(exec.calls.lock().is_empty());

        // 2. Only fenced/maintenance agents -> still fails closed.
        register_agent(&node, 1, "agent-fenced", NodeState::Fenced);
        assert!(matches!(
            svc.seal_worm_snapshot(&seal_req("worm-1", None, None)),
            Err(Error::ResourceExhausted(_))
        ));

        // 3. Active agent + failing seal -> fails closed, nothing committed in Raft.
        register_agent(&node, 2, "agent-active", NodeState::Active);
        *exec.fail_seal.lock() = Some("storage disk full".into());
        assert!(matches!(
            svc.seal_worm_snapshot(&seal_req("worm-1", None, None)),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(svc.status().unwrap().active_worm_locks.is_empty());

        // 4. Succeeding seal commits lock after storage execution.
        *exec.fail_seal.lock() = None;
        let sealed = svc
            .seal_worm_snapshot(&seal_req("worm-1", None, None))
            .unwrap();
        assert_eq!(sealed.lock_id, "worm-1");
        assert_eq!(svc.status().unwrap().active_worm_locks.len(), 1);

        // 5. Failing storage restore MUST fail closed (never lie restored: true).
        *exec.fail_restore.lock() = Some("blake3 mismatch".into());
        assert!(matches!(
            svc.restore_worm_snapshot(&RestoreWormRequest {
                lock_id: "worm-1".into(),
                target_scope: None,
                target_generation: None,
                reason: None,
            }),
            Err(Error::Corruption(_))
        ));

        // 6. Succeeding storage restore commits audit and returns restored: true.
        *exec.fail_restore.lock() = None;
        let reply = svc
            .restore_worm_snapshot(&RestoreWormRequest {
                lock_id: "worm-1".into(),
                target_scope: None,
                target_generation: None,
                reason: Some("approved".into()),
            })
            .unwrap();
        assert!(reply.restored && reply.lock.lock_id == "worm-1");

        // 7. Early delete fails closed with Unauthorized BEFORE calling agent.
        let calls_before = exec.calls.lock().len();
        assert!(matches!(
            svc.delete_worm_lock("worm-1"),
            Err(Error::Unauthorized)
        ));
        assert_eq!(exec.calls.lock().len(), calls_before);

        // 8. Expired lock delete fails closed when storage rejects, then succeeds when storage succeeds.
        svc.seal_worm_snapshot(&seal_req("worm-exp", Some(1_000), Some(2_000)))
            .unwrap();
        *exec.fail_delete.lock() = Some("agent unreachable".into());
        assert!(matches!(
            svc.delete_worm_lock("worm-exp"),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(node.store().get_worm_lock("worm-exp").is_ok());

        *exec.fail_delete.lock() = None;
        let deleted = svc.delete_worm_lock("worm-exp").unwrap();
        assert_eq!(deleted.lock_id, "worm-exp");
        assert!(matches!(
            node.store().get_worm_lock("worm-exp"),
            Err(Error::NotFound)
        ));

        drop(svc);
        node.shutdown().unwrap();
    }

    #[test]
    fn delayed_two_agent_worm_retry_aligns_controller_and_agent_deadlines() {
        use std::collections::BTreeMap;
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

        struct ManualClock(AtomicU64);
        impl Clock for ManualClock {
            fn now_ms(&self) -> u64 {
                self.0.load(Ordering::SeqCst)
            }
        }

        struct TwoAgentRetryExecutor {
            fail_agent2: AtomicBool,
            agent_deadlines: Mutex<BTreeMap<String, u64>>,
        }
        impl WormStorageExecutor for TwoAgentRetryExecutor {
            fn seal_worm(&self, agents: &[Arc<AgentRecord>], req: &SealWormRequest) -> Result<()> {
                let retain_until_ms = req
                    .retain_until_ms
                    .expect("controller sets retain_until_ms");
                for agent in agents {
                    if agent.node_id == "agent-2" && self.fail_agent2.load(Ordering::SeqCst) {
                        return Err(Error::Corruption(
                            "agent-2 catalog resolution failed".into(),
                        ));
                    }
                    let mut deadlines = self.agent_deadlines.lock();
                    if let Some(&existing) = deadlines.get(&agent.node_id)
                        && retain_until_ms < existing
                    {
                        return Err(Error::Conflict("cannot shorten WORM retention".into()));
                    }
                    deadlines.insert(agent.node_id.clone(), retain_until_ms);
                }
                Ok(())
            }
            fn restore_worm(
                &self,
                _agents: &[Arc<AgentRecord>],
                _req: &RestoreWormRequest,
            ) -> Result<()> {
                Ok(())
            }
            fn delete_worm(&self, agents: &[Arc<AgentRecord>], _lock_id: &str) -> Result<()> {
                let mut deadlines = self.agent_deadlines.lock();
                for agent in agents {
                    deadlines.remove(&agent.node_id);
                }
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let node = start_test_controller(dir.path());
        register_agent(&node, 1, "agent-1", NodeState::Active);
        register_agent(&node, 2, "agent-2", NodeState::Active);

        let clock = Arc::new(ManualClock(AtomicU64::new(10_000)));
        let exec = Arc::new(TwoAgentRetryExecutor {
            fail_agent2: AtomicBool::new(true),
            agent_deadlines: Mutex::new(BTreeMap::new()),
        });
        let svc = ShieldService::with_worm_executor_and_clock(
            node.consensus(),
            "cli-admin",
            PeerRole::CliAdmin,
            exec.clone(),
            clock.clone(),
        );

        // Attempt 1 at t0 = 10_000: agent-1 seals with t0 + 3600s, agent-2 fails catalog resolution.
        let req = seal_req("worm-delayed-2a", None, None);
        assert!(matches!(
            svc.seal_worm_snapshot(&req),
            Err(Error::Corruption(_))
        ));
        assert!(svc.status().unwrap().active_worm_locks.is_empty());
        assert_eq!(
            exec.agent_deadlines.lock().get("agent-1").copied(),
            Some(3_610_000)
        );
        assert_eq!(exec.agent_deadlines.lock().get("agent-2").copied(), None);

        // Advance clock to t1 = 12_500 > t0, recover agent-2, and retry with the same lock_id + duration.
        clock.0.store(12_500, Ordering::SeqCst);
        exec.fail_agent2.store(false, Ordering::SeqCst);
        let committed = svc.seal_worm_snapshot(&req).unwrap();
        assert_eq!(committed.sealed_at_ms, 12_500);
        assert_eq!(committed.retain_until_ms, 3_612_500);
        assert_eq!(
            exec.agent_deadlines.lock().get("agent-1").copied(),
            Some(3_612_500)
        );
        assert_eq!(
            exec.agent_deadlines.lock().get("agent-2").copied(),
            Some(3_612_500)
        );

        // Early deletion at t0 + duration (3_610_000) fails closed; deletion at t1 + duration succeeds.
        clock.0.store(3_610_000, Ordering::SeqCst);
        assert!(matches!(
            svc.delete_worm_lock("worm-delayed-2a"),
            Err(Error::Unauthorized)
        ));
        clock.0.store(3_612_500, Ordering::SeqCst);
        let deleted = svc.delete_worm_lock("worm-delayed-2a").unwrap();
        assert_eq!(deleted.retain_until_ms, 3_612_500);

        drop(svc);
        node.shutdown().unwrap();
    }
}
