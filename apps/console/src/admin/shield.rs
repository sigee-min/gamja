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

