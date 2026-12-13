//! Pure Controller `:7443` mTLS execution for `gamja shield`.

use super::{parse::PolicyUpdates, present_policy, present_status};
use crate::{output::OutputFormat, remote::ConnectionFlags};
use model::Result;
use serde_json::json;
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest};

pub(super) fn status(conn: &ConnectionFlags, out_fmt: OutputFormat) -> Result<()> {
    present_status(out_fmt, &conn.connect_controller()?.shield_status()?)
}

pub(super) fn policy(
    conn: &ConnectionFlags,
    updates: &PolicyUpdates,
    out_fmt: OutputFormat,
) -> Result<()> {
    let client = conn.connect_controller()?;
    let observed = client.shield_status()?;
    let mut policy = observed.policy;
    if updates.has_any() {
        updates.apply_to(&mut policy);
        policy.validate()?;
        policy = client
            .shield_update_policy(&contracts::security_shield::ShieldPolicyUpdate {
                expected_policy_revision: observed.policy_revision,
                policy,
            })?
            .policy;
    }
    present_policy(out_fmt, &policy)
}

pub(super) fn worm_list(conn: &ConnectionFlags, out_fmt: OutputFormat) -> Result<()> {
    let st = conn.connect_controller()?.shield_status()?;
    out_fmt.present(&json!({ "active_worm_locks": st.active_worm_locks }))
}

pub(super) fn quarantine(
    conn: &ConnectionFlags,
    req: &QuarantineRequest,
    out_fmt: OutputFormat,
) -> Result<()> {
    out_fmt.present(&conn.connect_controller()?.shield_quarantine(req)?)
}

pub(super) fn unquarantine(
    conn: &ConnectionFlags,
    principal_id: &str,
    out_fmt: OutputFormat,
) -> Result<()> {
    out_fmt.present(
        &conn
            .connect_controller()?
            .shield_unquarantine(principal_id)?,
    )
}

pub(super) fn worm_seal(
    conn: &ConnectionFlags,
    req: &SealWormRequest,
    out_fmt: OutputFormat,
) -> Result<()> {
    out_fmt.present(&conn.connect_controller()?.shield_seal_worm(req)?)
}

pub(super) fn worm_restore(
    conn: &ConnectionFlags,
    req: &RestoreWormRequest,
    out_fmt: OutputFormat,
) -> Result<()> {
    out_fmt.present(&conn.connect_controller()?.shield_restore_worm(req)?)
}
