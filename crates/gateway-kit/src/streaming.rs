use crate::{PlaneClass, PlaneIsolation, PlaneRejection};
use contracts::stream_admission::{Handoff, Permit, PlaneAdmissionHook, PlaneThrottleError};
use std::sync::Arc;

/// Shared by the S3 and Registry composition roots. Protocol crates see only the hook.
pub struct Adapter(pub Arc<PlaneIsolation>);

fn throttle(err: PlaneRejection) -> PlaneThrottleError {
    PlaneThrottleError {
        retry_after_secs: err.retry_after_secs,
    }
}

impl PlaneAdmissionHook for Adapter {
    fn try_acquire_preauth(&self) -> Result<Handoff, PlaneThrottleError> {
        let pre = self.0.try_acquire_preauth().map_err(throttle)?;
        Ok(Box::new(move |control| {
            pre.handoff(if control {
                PlaneClass::Control
            } else {
                PlaneClass::Data
            })
            .map(|permit| Box::new(permit) as Permit)
            .map_err(throttle)
        }))
    }
}

/// Role sessions cache the revocation generation, not the original signing key.
/// Reject stale sessions and check quarantine directly before sensitive operations.
#[cfg(feature = "authority")]
pub async fn verify_role(
    authority: &Arc<auth::Authority>,
    session: &Arc<auth::http::role_session::CachedRoleSession>,
) -> model::Result<()> {
    let auth = authority.clone();
    let session = session.clone();
    authority
        .run_authz_blocking(move || {
            auth.sync_revocation_epoch()?;
            if auth.local_revocation_epoch() != session.revocation_epoch
                || session.expires_at <= model::time::now_secs()
            {
                return Err(model::Error::Unauthorized);
            }
            if auth.check_quarantine_live(
                &[
                    &session.principal_id,
                    session.subject.as_deref().unwrap_or_default(),
                ],
                model::time::now_secs(),
            )? {
                return Err(contracts::QuarantineSet::denied_error());
            }
            Ok(())
        })
        .await
}
