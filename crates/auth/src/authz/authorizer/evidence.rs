//! Live stack authorization uses the exact epoch preimages guarded at publication.
use super::{Authorizer, AuthzRequest, EvalSnapshot, Principal, VerificationFreshness};
use model::{Error, Result};
use std::{cell::OnceCell, sync::atomic::Ordering};

impl Authorizer {
    /// Allow `req` on live evidence sampled at `now_ms`. Returns whether the decision
    /// is proven independent of the clock, and when its security sync goes stale.
    pub(crate) fn authorize_stack_at(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        policy: Option<u64>,
        resource: Option<u64>,
        now_ms: u64,
    ) -> Result<(bool, u64)> {
        let snapshot = EvalSnapshot {
            policy_epoch: policy.unwrap_or_default(),
            resource_epoch: resource.unwrap_or_default(),
            now_ms,
            issuer_active: OnceCell::new(),
        };
        let sync = self.last_security_sync_ms.load(Ordering::Acquire);
        let (decision, _, time_independent) = self.authorize_at(
            principal,
            req,
            VerificationFreshness::LiveControlPlane,
            &snapshot,
        )?;
        if !decision.is_allow() {
            return Err(Error::Unauthorized);
        }
        let stale_at = if self.max_staleness_ms == 0 {
            u64::MAX
        } else {
            sync.saturating_add(self.max_staleness_ms).saturating_add(1)
        };
        Ok((time_independent, stale_at))
    }
}
