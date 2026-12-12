#![forbid(unsafe_code)]
//! Admin Ransomware Shield & WORM Lock Console service.
//!
//! Delegates persistence through [`ShieldBackend`] (`ControllerShieldBackend` for
//! Controller Raft persistence vs fail-closed `UnavailableShieldBackend` when no
//! controller is configured), and immediately mirrors quarantine updates into local
//! `Authority::replace_quarantine_list` (`ArcSwap`) so Console & gateways enforce
//! `403` rejections instantaneously.

use crate::shared::{controller_unavailable, proxy_transport::ProxyTransport};
use auth::Authority;
use contracts::security_shield::{
    QuarantinedPrincipal, ShieldPolicyReply, ShieldPolicyUpdate, ShieldStatusReply, WormLockRecord,
};
use model::Result;
use std::{future::Future, pin::Pin, sync::Arc};
use transport::{
    ControllerClient, QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest,
    UnquarantineReply, UnquarantineRequest,
};

pub type ShieldFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Domain port abstracting Controller Raft persistence vs fail-closed unavailable backend.
pub trait ShieldBackend: Send + Sync {
    fn status(&self) -> ShieldFuture<'_, ShieldStatusReply>;
    fn update_policy(&self, update: ShieldPolicyUpdate) -> ShieldFuture<'_, ShieldPolicyReply>;
    fn seal_worm(&self, req: SealWormRequest, actor: String) -> ShieldFuture<'_, WormLockRecord>;
    fn restore_worm(&self, req: RestoreWormRequest) -> ShieldFuture<'_, RestoreWormReply>;
    fn quarantine(
        &self,
        req: QuarantineRequest,
        actor: String,
    ) -> ShieldFuture<'_, (QuarantinedPrincipal, Option<Vec<QuarantinedPrincipal>>)>;
    fn unquarantine(
        &self,
        req: UnquarantineRequest,
    ) -> ShieldFuture<'_, (UnquarantineReply, Option<Vec<QuarantinedPrincipal>>)>;
}

/// Controller-backed Ransomware Shield strategy forwarding mutations to `ControllerClient`.
pub struct ControllerShieldBackend {
    controller: ControllerClient,
}

impl ControllerShieldBackend {
    pub fn new(controller: ControllerClient) -> Self {
        Self { controller }
    }
}

impl ShieldBackend for ControllerShieldBackend {
    fn status(&self) -> ShieldFuture<'_, ShieldStatusReply> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("shield status worker failed", move || {
                ctrl.shield_status()
            })
            .await
        })
    }

    fn update_policy(&self, update: ShieldPolicyUpdate) -> ShieldFuture<'_, ShieldPolicyReply> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("shield policy worker failed", move || {
                ctrl.shield_update_policy(&update)
            })
            .await
        })
    }

    fn seal_worm(
        &self,
        mut req: SealWormRequest,
        actor: String,
    ) -> ShieldFuture<'_, WormLockRecord> {
        let ctrl = self.controller.clone();
        if req.sealed_by.is_none() {
            req.sealed_by = Some(actor);
        }
        Box::pin(async move {
            ProxyTransport::run_blocking("shield worm seal worker failed", move || {
                ctrl.shield_seal_worm(&req)
            })
            .await
        })
    }

    fn restore_worm(&self, req: RestoreWormRequest) -> ShieldFuture<'_, RestoreWormReply> {
        let ctrl = self.controller.clone();
        Box::pin(async move {
            ProxyTransport::run_blocking("shield worm restore worker failed", move || {
                ctrl.shield_restore_worm(&req)
            })
            .await
        })
    }

    fn quarantine(
        &self,
        mut req: QuarantineRequest,
        actor: String,
    ) -> ShieldFuture<'_, (QuarantinedPrincipal, Option<Vec<QuarantinedPrincipal>>)> {
        let ctrl = self.controller.clone();
        if req.quarantined_by.is_none() {
            req.quarantined_by = Some(actor);
        }
        Box::pin(async move {
            ProxyTransport::run_blocking("shield quarantine worker failed", move || {
                let rec = ctrl.shield_quarantine(&req)?;
                let list = ctrl.shield_status().ok().map(|s| s.quarantined_principals);
                Ok((rec, list))
            })
            .await
        })
    }

    fn unquarantine(
        &self,
        req: UnquarantineRequest,
    ) -> ShieldFuture<'_, (UnquarantineReply, Option<Vec<QuarantinedPrincipal>>)> {
        let ctrl = self.controller.clone();
        let principal_id = req.principal_id;
        Box::pin(async move {
            ProxyTransport::run_blocking("shield unquarantine worker failed", move || {
                let reply = ctrl.shield_unquarantine(&principal_id)?;
                let list = ctrl.shield_status().ok().map(|s| s.quarantined_principals);
                Ok((reply, list))
            })
            .await
        })
    }
}

/// Fail-closed Ransomware Shield backend used when no cluster controller is configured.
#[derive(Default)]
pub struct UnavailableShieldBackend;

impl ShieldBackend for UnavailableShieldBackend {
    fn status(&self) -> ShieldFuture<'_, ShieldStatusReply> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn update_policy(&self, _update: ShieldPolicyUpdate) -> ShieldFuture<'_, ShieldPolicyReply> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn seal_worm(&self, _req: SealWormRequest, _actor: String) -> ShieldFuture<'_, WormLockRecord> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn restore_worm(&self, _req: RestoreWormRequest) -> ShieldFuture<'_, RestoreWormReply> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn quarantine(
        &self,
        _req: QuarantineRequest,
        _actor: String,
    ) -> ShieldFuture<'_, (QuarantinedPrincipal, Option<Vec<QuarantinedPrincipal>>)> {
        Box::pin(async { Err(controller_unavailable()) })
    }

    fn unquarantine(
        &self,
        _req: UnquarantineRequest,
    ) -> ShieldFuture<'_, (UnquarantineReply, Option<Vec<QuarantinedPrincipal>>)> {
        Box::pin(async { Err(controller_unavailable()) })
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryShieldState {
    policy: contracts::security_shield::ShieldPolicy,
    policy_revision: u64,
    worm_locks: std::collections::BTreeMap<String, WormLockRecord>,
    quarantined: std::collections::BTreeMap<String, QuarantinedPrincipal>,
    suspected_alerts_total: u64,
}

/// Test-only in-memory Ransomware Shield strategy.
#[cfg(test)]
#[derive(Default)]
pub struct InMemoryShieldBackend {
    state: parking_lot::Mutex<InMemoryShieldState>,
}

#[cfg(test)]
impl ShieldBackend for InMemoryShieldBackend {
    fn status(&self) -> ShieldFuture<'_, ShieldStatusReply> {
        let guard = self.state.lock();
        let res = Ok(ShieldStatusReply {
            policy: guard.policy.clone(),
            policy_revision: guard.policy_revision,
            active_worm_locks: guard.worm_locks.values().cloned().collect(),
            quarantined_principals: guard.quarantined.values().cloned().collect(),
            suspected_alerts_total: guard.suspected_alerts_total,
        });
        Box::pin(async move { res })
    }

    fn update_policy(&self, update: ShieldPolicyUpdate) -> ShieldFuture<'_, ShieldPolicyReply> {
        let mut guard = self.state.lock();
        if update.expected_policy_revision != guard.policy_revision {
            return Box::pin(async { Err(model::Error::Conflict("stale policy".into())) });
        }
        guard.policy = update.policy.clone();
        guard.policy_revision += 1;
        let reply = ShieldPolicyReply {
            policy: update.policy,
            policy_revision: guard.policy_revision,
        };
        Box::pin(async move { Ok(reply) })
    }

    fn seal_worm(&self, req: SealWormRequest, actor: String) -> ShieldFuture<'_, WormLockRecord> {
        let res = (|| {
            let sealed_at_ms = req.sealed_at_ms.unwrap_or_else(crate::shared::now_ms);
            let retain_until_ms = req.retain_until_ms.unwrap_or_else(|| {
                sealed_at_ms.saturating_add(req.retain_secs.saturating_mul(1_000))
            });
            let lock_id = req.lock_id.clone().unwrap_or_else(|| {
                let raw = format!(
                    "worm-{}-{}",
                    req.target.base_generation, req.target.snapshot_id
                );
                if raw.len() <= contracts::security_shield::MAX_SHIELD_ID_BYTES {
                    raw
                } else {
                    raw[..contracts::security_shield::MAX_SHIELD_ID_BYTES].to_owned()
                }
            });
            let record = WormLockRecord {
                lock_id: lock_id.clone(),
                target: req.target,
                retain_until_ms,
                sealed_at_ms,
                sealed_by: req.sealed_by.unwrap_or(actor),
            };
            record.validate()?;
            let mut guard = self.state.lock();
            if guard.worm_locks.contains_key(&lock_id) {
                return Err(model::Error::Conflict(
                    format!("WORM lock '{lock_id}' already exists and is immutable").into(),
                ));
            }
            guard.worm_locks.insert(lock_id, record.clone());
            Ok(record)
        })();
        Box::pin(async move { res })
    }

    fn restore_worm(&self, req: RestoreWormRequest) -> ShieldFuture<'_, RestoreWormReply> {
        let res = (|| {
            let guard = self.state.lock();
            let lock = guard
                .worm_locks
                .get(&req.lock_id)
                .cloned()
                .ok_or(model::Error::NotFound)?;
            let target_scope = req
                .target_scope
                .unwrap_or_else(|| lock.target.scope.clone());
            let target_generation = req.target_generation.unwrap_or(lock.target.base_generation);
            Ok(RestoreWormReply {
                restored: true,
                lock,
                target_scope,
                target_generation,
                restored_at_ms: crate::shared::now_ms(),
            })
        })();
        Box::pin(async move { res })
    }

    fn quarantine(
        &self,
        req: QuarantineRequest,
        actor: String,
    ) -> ShieldFuture<'_, (QuarantinedPrincipal, Option<Vec<QuarantinedPrincipal>>)> {
        let res = (|| {
            let ts = crate::shared::now_ms();
            let record = QuarantinedPrincipal {
                target: req.target,
                incident_id: req.incident_id.unwrap_or_else(|| format!("inc-{ts}")),
                quarantined_at_ms: ts,
                quarantined_by: req.quarantined_by.unwrap_or(actor),
            };
            record.validate()?;
            let mut guard = self.state.lock();
            guard
                .quarantined
                .insert(record.target.principal_id.clone(), record.clone());
            let list = guard.quarantined.values().cloned().collect();
            Ok((record, Some(list)))
        })();
        Box::pin(async move { res })
    }

    fn unquarantine(
        &self,
        req: UnquarantineRequest,
    ) -> ShieldFuture<'_, (UnquarantineReply, Option<Vec<QuarantinedPrincipal>>)> {
        let res = (|| {
            let mut guard = self.state.lock();
            let prior = guard
                .quarantined
                .remove(&req.principal_id)
                .ok_or(model::Error::NotFound)?;
            let list = guard.quarantined.values().cloned().collect();
            Ok((
                UnquarantineReply {
                    unquarantined: true,
                    principal: prior,
                },
                Some(list),
            ))
        })();
        Box::pin(async move { res })
    }
}

/// Admin-only Console service managing Ransomware Shield policy, WORM locks, and principal quarantine.
pub struct ConsoleShieldService {
    authority: Arc<Authority>,
    backend: Arc<dyn ShieldBackend>,
}

impl ConsoleShieldService {
    pub fn new(authority: Arc<Authority>, controller: Option<ControllerClient>) -> Self {
        let backend: Arc<dyn ShieldBackend> = match controller {
            Some(ctrl) => Arc::new(ControllerShieldBackend::new(ctrl)),
            None => Arc::new(UnavailableShieldBackend),
        };
        Self::with_backend(authority, backend)
    }

    pub fn with_backend(authority: Arc<Authority>, backend: Arc<dyn ShieldBackend>) -> Self {
        Self { authority, backend }
    }

    /// Fetch unified shield status and synchronize local `Authority::replace_quarantine_list`.
    pub async fn status(&self) -> Result<ShieldStatusReply> {
        let reply = self.backend.status().await?;
        self.authority
            .replace_quarantine_list(reply.quarantined_principals.clone())?;
        Ok(reply)
    }

    /// Update the cluster Ransomware Shield policy.
    pub async fn update_policy(&self, update: ShieldPolicyUpdate) -> Result<ShieldPolicyReply> {
        update.policy.validate()?;
        self.backend.update_policy(update).await
    }

    /// Seal a fail-closed immutable WORM snapshot lock.
    pub async fn seal_worm(&self, req: SealWormRequest, actor: &str) -> Result<WormLockRecord> {
        req.validate()?;
        self.backend.seal_worm(req, actor.to_owned()).await
    }

    /// Trigger a verified WORM snapshot restoration.
    pub async fn restore_worm(&self, req: RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        self.backend.restore_worm(req).await
    }

    /// Quarantine a principal and immediately mirror the update into `Authority`.
    pub async fn quarantine(
        &self,
        req: QuarantineRequest,
        actor: &str,
    ) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        let (record, maybe_list) = self.backend.quarantine(req, actor.to_owned()).await?;
        if let Some(list) = maybe_list {
            self.authority.replace_quarantine_list(list)?;
        } else {
            self.authority.quarantine_principal(record.clone())?;
        }
        Ok(record)
    }

    /// Release a principal from quarantine and immediately mirror the update into `Authority::replace_quarantine_list`.
    pub async fn unquarantine(&self, req: UnquarantineRequest) -> Result<UnquarantineReply> {
        req.validate()?;
        let principal_id = req.principal_id.clone();
        let (reply, maybe_list) = self.backend.unquarantine(req).await?;
        if let Some(list) = maybe_list {
            self.authority.replace_quarantine_list(list)?;
        } else {
            let _ = self.authority.unquarantine_principal(&principal_id);
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::{error_mapper::ConsoleErrorMapper, tests::test_tables};
    use http::StatusCode;
    use model::Error;

    #[tokio::test]
    async fn in_memory_shield_backend_lifecycle_and_quarantine_mirror() -> Result<()> {
        let mut cfg = auth::Config::new("http://127.0.0.1:8080")?;
        cfg.network.allow_insecure_loopback = true;
        let authority = Authority::new(test_tables(), cfg).await?;
        let svc = ConsoleShieldService::with_backend(
            Arc::clone(&authority),
            Arc::new(InMemoryShieldBackend::default()),
        );

        let seal: SealWormRequest = serde_json::from_str(
            r#"{"lock_id":"worm-1","scope":"bucket:docs","snapshot_id":"snap-1","base_generation":3,"retain_secs":3600,"principal_id":"alice","reason":"test"}"#,
        )
        .unwrap();
        let locked = svc.seal_worm(seal.clone(), "admin").await?;
        assert_eq!(locked.lock_id, "worm-1");
        assert!(matches!(
            svc.seal_worm(seal, "admin").await,
            Err(Error::Conflict(_))
        ));

        let restored = svc
            .restore_worm(
                serde_json::from_str(r#"{"lock_id":"worm-1","reason":"verify"}"#).unwrap(),
            )
            .await?;
        assert!(restored.restored && restored.target_generation == 3);

        let qreq: QuarantineRequest =
            serde_json::from_str(r#"{"principal_id":"alice","reason":"burst"}"#).unwrap();
        svc.quarantine(qreq, "admin").await?;
        assert!(authority.is_quarantined("alice"));
        assert_eq!(svc.status().await?.quarantined_principals.len(), 1);

        svc.unquarantine(serde_json::from_str(r#"{"principal_id":"alice"}"#).unwrap())
            .await?;
        assert!(!authority.is_quarantined("alice"));
        Ok(())
    }

    #[tokio::test]
    async fn shield_without_controller_fails_closed_with_503() -> Result<()> {
        let mut cfg = auth::Config::new("http://127.0.0.1:8080")?;
        cfg.network.allow_insecure_loopback = true;
        let authority = Authority::new(test_tables(), cfg).await?;
        let svc = ConsoleShieldService::new(Arc::clone(&authority), None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        let seal: SealWormRequest = serde_json::from_str(
            r#"{"lock_id":"worm-1","scope":"bucket:docs","snapshot_id":"snap-1","base_generation":3,"retain_secs":3600,"principal_id":"alice","reason":"test"}"#,
        )
        .unwrap();
        let restore: RestoreWormRequest =
            serde_json::from_str(r#"{"lock_id":"worm-1","reason":"verify"}"#).unwrap();
        let qreq: QuarantineRequest =
            serde_json::from_str(r#"{"principal_id":"alice","reason":"burst"}"#).unwrap();
        let ureq: UnquarantineRequest =
            serde_json::from_str(r#"{"principal_id":"alice"}"#).unwrap();

        assert!(is_503(svc.status().await.unwrap_err()));
        assert!(is_503(
            svc.update_policy(ShieldPolicyUpdate {
                expected_policy_revision: 0,
                policy: Default::default()
            })
            .await
            .unwrap_err()
        ));
        assert!(is_503(svc.seal_worm(seal, "admin").await.unwrap_err()));
        assert!(is_503(svc.restore_worm(restore).await.unwrap_err()));
        assert!(is_503(svc.quarantine(qreq, "admin").await.unwrap_err()));
        assert!(is_503(svc.unquarantine(ureq).await.unwrap_err()));
        assert!(!authority.is_quarantined("alice"));
        Ok(())
    }

    struct StatusFailingQuarantineBackend;

    impl ShieldBackend for StatusFailingQuarantineBackend {
        fn status(&self) -> ShieldFuture<'_, ShieldStatusReply> {
            Box::pin(async { Err(Error::ResourceExhausted("transient status outage".into())) })
        }

        fn update_policy(
            &self,
            _update: ShieldPolicyUpdate,
        ) -> ShieldFuture<'_, ShieldPolicyReply> {
            Box::pin(async { Err(Error::ResourceExhausted("unused".into())) })
        }

        fn seal_worm(
            &self,
            _req: SealWormRequest,
            _actor: String,
        ) -> ShieldFuture<'_, WormLockRecord> {
            Box::pin(async { Err(Error::ResourceExhausted("unused".into())) })
        }

        fn restore_worm(&self, _req: RestoreWormRequest) -> ShieldFuture<'_, RestoreWormReply> {
            Box::pin(async { Err(Error::ResourceExhausted("unused".into())) })
        }

        fn quarantine(
            &self,
            req: QuarantineRequest,
            actor: String,
        ) -> ShieldFuture<'_, (QuarantinedPrincipal, Option<Vec<QuarantinedPrincipal>>)> {
            let record = QuarantinedPrincipal {
                target: req.target,
                incident_id: req.incident_id.unwrap_or_else(|| "inc-c".into()),
                quarantined_at_ms: crate::shared::now_ms(),
                quarantined_by: req.quarantined_by.unwrap_or(actor),
            };
            // Simulate `ctrl.shield_quarantine` succeeding while follow-up `ctrl.shield_status` fails.
            Box::pin(async move { Ok((record, None)) })
        }

        fn unquarantine(
            &self,
            _req: UnquarantineRequest,
        ) -> ShieldFuture<'_, (UnquarantineReply, Option<Vec<QuarantinedPrincipal>>)> {
            Box::pin(async { Err(Error::ResourceExhausted("unused".into())) })
        }
    }

    #[tokio::test]
    async fn quarantine_preserves_existing_principals_when_status_refresh_fails() -> Result<()> {
        let mut cfg = auth::Config::new("http://127.0.0.1:8080")?;
        cfg.network.allow_insecure_loopback = true;
        let authority = Authority::new(test_tables(), cfg).await?;

        for (principal, inc) in [("alice", "inc-a"), ("bob", "inc-b")] {
            authority.quarantine_principal(QuarantinedPrincipal {
                target: contracts::security_shield::QuarantineTarget {
                    principal_id: principal.into(),
                    reason: "pre-existing".into(),
                    worm_lock_id: None,
                },
                incident_id: inc.into(),
                quarantined_at_ms: 1_700_000_000_000,
                quarantined_by: "admin".into(),
            })?;
        }
        assert!(authority.is_quarantined("alice") && authority.is_quarantined("bob"));

        let svc = ConsoleShieldService::with_backend(
            Arc::clone(&authority),
            Arc::new(StatusFailingQuarantineBackend),
        );
        let qreq: QuarantineRequest =
            serde_json::from_str(r#"{"principal_id":"charlie","reason":"burst"}"#).unwrap();
        let rec = svc.quarantine(qreq, "admin").await?;
        assert_eq!(rec.target.principal_id, "charlie");

        // Pre-existing principals A & B MUST remain quarantined alongside newly added C!
        assert!(authority.is_quarantined("alice"));
        assert!(authority.is_quarantined("bob"));
        assert!(authority.is_quarantined("charlie"));
        assert_eq!(authority.list_quarantined().len(), 3);
        Ok(())
    }
}
