//! Ransomware Shield & WORM Retention Lock CLI:
//! `gamja shield {status, policy, quarantine, unquarantine, worm-list, worm-seal, worm-restore}`
//! strictly over Controller `:7443` mTLS (`ControllerClient`).

mod parse;

use crate::{
    extract_subcommand,
    output::{OutputFormat, write_grid, write_section_title},
    remote::ConnectionFlags,
};
use contracts::security_shield::{ShieldPolicy, ShieldPolicyUpdate, ShieldStatusReply};
use model::{Error, Result};
use parse::{ShieldCommand, apply_policy_edits, parse_command};
use serde_json::json;
use std::{borrow::Cow, ffi::OsString};

pub const SHIELD_USAGE: &str = "Usage:
  gamja shield status [--json]
  gamja shield policy [--enabled <bool>] [--ratio-floor <f64>] [--min-ops <n>] [--min-bytes <n>] [--window-secs <n>] [--auto-worm <bool>] [--auto-quarantine <bool>] [--retain-secs <n>] [--exempt-principals <csv>] [--add-exempt-principal <id>] [--remove-exempt-principal <id>] [--exempt-buckets <csv>] [--add-exempt-bucket <name>] [--remove-exempt-bucket <name>] [--json]
  gamja shield quarantine --principal <id> --reason <text> [--incident <id>] [--worm-lock-id <id>] [--json]
  gamja shield unquarantine <principal_id> [--json]
  gamja shield worm-list [--json]
  gamja shield worm-seal --scope <scope> --snapshot-id <id> [--generation <n>] [--retain-secs <secs>] [--principal <id>] [--reason <text>] [--lock-id <id>] [--json]
  gamja shield worm-restore <lock_id> [--scope <scope>] [--generation <n>] [--reason <text>] [--json]

Target Flags (Controller mTLS):
  --controller <https://host:7443> --pki-dir <dir>   Connect directly to controller (or GAMJA_CONTROLLER)";

pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let Some((sub_str, rest, effective_fmt)) = extract_subcommand(args, SHIELD_USAGE, format)?
    else {
        return Ok(());
    };
    let (out_fmt, cmd) = parse_command(conn, &sub_str, &rest, effective_fmt)?;
    let client = conn.connect_controller()?;
    match cmd {
        ShieldCommand::Status => present_status(out_fmt, &client.shield_status()?),
        ShieldCommand::Policy(edits) => {
            let observed = client.shield_status()?;
            let mut policy = observed.policy;
            if !edits.is_empty() {
                apply_policy_edits(&edits, &mut policy);
                policy.validate()?;
                policy = client
                    .shield_update_policy(&ShieldPolicyUpdate {
                        expected_policy_revision: observed.policy_revision,
                        policy,
                    })?
                    .policy;
            }
            present_policy(out_fmt, &policy)
        }
        ShieldCommand::WormList => {
            let st = client.shield_status()?;
            out_fmt.present(&json!({ "active_worm_locks": st.active_worm_locks }))
        }
        ShieldCommand::Quarantine(req) => out_fmt.present(&client.shield_quarantine(&req)?),
        ShieldCommand::Unquarantine(id) => out_fmt.present(&client.shield_unquarantine(&id)?),
        ShieldCommand::WormSeal(req) => out_fmt.present(&client.shield_seal_worm(&req)?),
        ShieldCommand::WormRestore(req) => out_fmt.present(&client.shield_restore_worm(&req)?),
    }
}

fn policy_fields(p: &ShieldPolicy) -> [[Cow<'_, str>; 2]; 10] {
    let b = |v: bool| Cow::Borrowed(if v { "true" } else { "false" });
    let list = |xs: &[String]| {
        if xs.is_empty() {
            Cow::Borrowed("(none)")
        } else {
            Cow::Owned(xs.join(", "))
        }
    };
    [
        ("enabled", b(p.enabled)),
        (
            "compression_ratio_floor",
            p.compression_ratio_floor.to_string().into(),
        ),
        ("min_burst_ops", p.min_burst_ops.to_string().into()),
        ("min_burst_bytes", p.min_burst_bytes.to_string().into()),
        ("window_secs", p.window_secs.to_string().into()),
        ("auto_worm_freeze", b(p.auto_worm_freeze)),
        ("auto_quarantine_principal", b(p.auto_quarantine_principal)),
        ("worm_retain_secs", p.worm_retain_secs.to_string().into()),
        ("exempt_principals", list(&p.exempt_principals)),
        ("exempt_buckets", list(&p.exempt_buckets)),
    ]
    .map(|(k, v)| [Cow::Borrowed(k), v])
}

fn present_policy(out_fmt: OutputFormat, policy: &ShieldPolicy) -> Result<()> {
    if out_fmt != OutputFormat::Table {
        return out_fmt.present(policy);
    }
    let mut out = String::new();
    write_grid(
        &mut out,
        &["FIELD", "VALUE"],
        policy_fields(policy).as_flattened(),
    );
    println!("{out}");
    Ok(())
}

fn present_status(out_fmt: OutputFormat, reply: &ShieldStatusReply) -> Result<()> {
    if out_fmt != OutputFormat::Table {
        return out_fmt.present(reply);
    }
    let (locks, qs) = (&reply.active_worm_locks, &reply.quarantined_principals);
    let mut rows = Vec::with_capacity(13);
    rows.push([
        "suspected_alerts_total".into(),
        reply.suspected_alerts_total.to_string().into(),
    ]);
    rows.extend(policy_fields(&reply.policy));
    rows.push(["active_worm_locks".into(), locks.len().to_string().into()]);
    rows.push(["quarantined_principals".into(), qs.len().to_string().into()]);
    let mut out = String::new();
    write_grid(&mut out, &["FIELD", "VALUE"], rows.as_flattened());
    if !locks.is_empty() {
        write_section_title(&mut out, "active_worm_locks");
        let h = ["LOCK_ID", "SCOPE", "SNAPSHOT_ID", "GEN", "PRINCIPAL"];
        let rows: Vec<_> = locks
            .iter()
            .map(|l| {
                let t = &l.target;
                [
                    Cow::Borrowed(l.lock_id.as_str()),
                    t.scope.as_str().into(),
                    t.snapshot_id.as_str().into(),
                    t.base_generation.to_string().into(),
                    t.principal_id.as_str().into(),
                ]
            })
            .collect();
        write_grid(&mut out, &h, rows.as_flattened());
    }
    if !qs.is_empty() {
        write_section_title(&mut out, "quarantined_principals");
        let h = ["PRINCIPAL", "INCIDENT", "WORM_LOCK", "REASON"];
        let rows: Vec<_> = qs
            .iter()
            .map(|q| {
                let t = &q.target;
                [
                    Cow::Borrowed(t.principal_id.as_str()),
                    q.incident_id.as_str().into(),
                    t.worm_lock_id.as_deref().unwrap_or("-").into(),
                    t.reason.as_str().into(),
                ]
            })
            .collect();
        write_grid(&mut out, &h, rows.as_flattened());
    }
    println!("{out}");
    Ok(())
}

fn usage_err() -> Error {
    Error::InvalidArgument(SHIELD_USAGE.into())
}
