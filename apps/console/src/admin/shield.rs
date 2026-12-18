#![forbid(unsafe_code)]
//! Admin Ransomware Shield & WORM Lock Console service.
//!
//! Persists mutations through `Option<ControllerClient>` (fail-closed when no controller is
//! configured), and immediately mirrors quarantine updates into local
//! `Authority::replace_quarantine_list` (`ArcSwap`) so Console & gateways enforce
//! `403` rejections instantaneously.

use crate::shared::{controller_unavailable, run_blocking};
use auth::Authority;
use contracts::security_shield::{
    QuarantinedPrincipal, ShieldPolicyReply, ShieldPolicyUpdate, ShieldStatusReply, WormLockRecord,
};
use model::Result;
use std::sync::Arc;
use transport::{
    ControllerClient, QuarantineRequest, RestoreWormReply, RestoreWormRequest, SealWormRequest,
    UnquarantineReply, UnquarantineRequest,
};

/// Admin-only Console service managing Ransomware Shield policy, WORM locks, and principal quarantine.
pub struct ConsoleShieldService {
    authority: Arc<Authority>,
    controller: Option<ControllerClient>,
}

impl ConsoleShieldService {
    pub fn new(authority: Arc<Authority>, controller: Option<ControllerClient>) -> Self {
        Self {
            authority,
            controller,
        }
    }

    async fn run_controller<T, F>(&self, label: &'static str, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(ControllerClient) -> Result<T> + Send + 'static,
    {
        let ctrl = self.controller.clone().ok_or_else(controller_unavailable)?;
        run_blocking(label, move || f(ctrl)).await
    }

    /// Fetch unified shield status and synchronize local `Authority::replace_quarantine_list`.
    pub async fn status(&self) -> Result<ShieldStatusReply> {
        let reply = self
            .run_controller("shield status worker failed", |c| c.shield_status())
            .await?;
        self.authority
            .replace_quarantine_list(reply.quarantined_principals.clone())?;
        Ok(reply)
    }

    /// Update the cluster Ransomware Shield policy.
    pub async fn update_policy(&self, update: ShieldPolicyUpdate) -> Result<ShieldPolicyReply> {
        update.policy.validate()?;
        self.run_controller("shield policy worker failed", move |c| {
            c.shield_update_policy(&update)
        })
        .await
    }

    /// Seal a fail-closed immutable WORM snapshot lock.
    pub async fn seal_worm(&self, mut req: SealWormRequest, actor: &str) -> Result<WormLockRecord> {
        req.validate()?;
        if req.sealed_by.is_none() {
            req.sealed_by = Some(actor.to_owned());
        }
        self.run_controller("shield worm seal worker failed", move |c| {
            c.shield_seal_worm(&req)
        })
        .await
    }

    /// Trigger a verified WORM snapshot restoration.
    pub async fn restore_worm(&self, req: RestoreWormRequest) -> Result<RestoreWormReply> {
        req.validate()?;
        self.run_controller("shield worm restore worker failed", move |c| {
            c.shield_restore_worm(&req)
        })
        .await
    }

    /// Quarantine a principal and immediately mirror the update into `Authority`.
    pub async fn quarantine(
        &self,
        mut req: QuarantineRequest,
        actor: &str,
    ) -> Result<QuarantinedPrincipal> {
        req.validate()?;
        if req.quarantined_by.is_none() {
            req.quarantined_by = Some(actor.to_owned());
        }
        let (record, maybe_list) = self
            .run_controller("shield quarantine worker failed", move |c| {
                let rec = c.shield_quarantine(&req)?;
                let list = c.shield_status().ok().map(|s| s.quarantined_principals);
                Ok((rec, list))
            })
            .await?;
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
        let principal_id = req.principal_id;
        let principal_for_rpc = principal_id.clone();
        let (reply, maybe_list) = self
            .run_controller("shield unquarantine worker failed", move |c| {
                let reply = c.shield_unquarantine(&principal_for_rpc)?;
                let list = c.shield_status().ok().map(|s| s.quarantined_principals);
                Ok((reply, list))
            })
            .await?;
        if let Some(list) = maybe_list {
            self.authority.replace_quarantine_list(list)?;
        } else {
            let _ = self.authority.unquarantine_principal(&principal_id);
        }
        Ok(reply)
    }
}
