//! Ransomware Shield & WORM Retention Lock CLI:
//! `gamja shield {status, policy, quarantine, unquarantine, worm-list, worm-seal, worm-restore}`
//! strictly over Controller `:7443` mTLS (`ControllerClient`).

mod parse;

use crate::{
    extract_subcommand,
    output::{OutputFormat, format_aligned_grid},
    remote::ConnectionFlags,
};
use contracts::security_shield::{ShieldPolicy, ShieldPolicyUpdate, ShieldStatusReply};
use model::{Error, Result};
use parse::{ShieldCommand, apply_policy_edits, parse_command};
use serde_json::json;
use std::ffi::OsString;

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

fn kv_grid(rows: &[Vec<String>]) -> String {
    format_aligned_grid(&["FIELD".to_owned(), "VALUE".to_owned()], rows)
}

fn append_section(out: &mut String, title: &str, headers: &[&str], rows: Vec<Vec<String>>) {
    if rows.is_empty() {
        return;
    }
    let hdrs: Vec<String> = headers.iter().map(|&h| h.to_owned()).collect();
    out.push_str(title);
    out.push_str(&format_aligned_grid(&hdrs, &rows));
}

fn policy_table_rows(p: &ShieldPolicy) -> Vec<Vec<String>> {
    let list = |xs: &[String]| {
        if xs.is_empty() {
            "(none)".to_owned()
        } else {
            xs.join(", ")
        }
    };
    [
        ("enabled", p.enabled.to_string()),
        (
            "compression_ratio_floor",
            p.compression_ratio_floor.to_string(),
        ),
        ("min_burst_ops", p.min_burst_ops.to_string()),
        ("min_burst_bytes", p.min_burst_bytes.to_string()),
        ("window_secs", p.window_secs.to_string()),
        ("auto_worm_freeze", p.auto_worm_freeze.to_string()),
        (
            "auto_quarantine_principal",
            p.auto_quarantine_principal.to_string(),
        ),
        ("worm_retain_secs", p.worm_retain_secs.to_string()),
        ("exempt_principals", list(&p.exempt_principals)),
        ("exempt_buckets", list(&p.exempt_buckets)),
    ]
    .into_iter()
    .map(|(k, v)| vec![k.to_owned(), v])
    .collect()
}

fn present_policy(out_fmt: OutputFormat, policy: &ShieldPolicy) -> Result<()> {
    if out_fmt == OutputFormat::Table {
        println!("{}", kv_grid(&policy_table_rows(policy)));
        Ok(())
    } else {
        out_fmt.present(policy)
    }
}

fn present_status(out_fmt: OutputFormat, reply: &ShieldStatusReply) -> Result<()> {
    if out_fmt != OutputFormat::Table {
        return out_fmt.present(reply);
    }
    let mut rows = vec![vec![
        "suspected_alerts_total".to_owned(),
        reply.suspected_alerts_total.to_string(),
    ]];
    rows.extend(policy_table_rows(&reply.policy));
    rows.push(vec![
        "active_worm_locks".to_owned(),
        reply.active_worm_locks.len().to_string(),
    ]);
    rows.push(vec![
        "quarantined_principals".to_owned(),
        reply.quarantined_principals.len().to_string(),
    ]);
    let mut out = kv_grid(&rows);
    append_section(
        &mut out,
        "\n\n[active_worm_locks]\n",
        &["LOCK_ID", "SCOPE", "SNAPSHOT_ID", "GEN", "PRINCIPAL"],
        reply
            .active_worm_locks
            .iter()
            .map(|l| {
                vec![
                    l.lock_id.clone(),
                    l.target.scope.clone(),
                    l.target.snapshot_id.clone(),
                    l.target.base_generation.to_string(),
                    l.target.principal_id.clone(),
                ]
            })
            .collect(),
    );
    append_section(
        &mut out,
        "\n\n[quarantined_principals]\n",
        &["PRINCIPAL", "INCIDENT", "WORM_LOCK", "REASON"],
        reply
            .quarantined_principals
            .iter()
            .map(|q| {
                vec![
                    q.target.principal_id.clone(),
                    q.incident_id.clone(),
                    q.target.worm_lock_id.as_deref().unwrap_or("-").to_owned(),
                    q.target.reason.clone(),
                ]
            })
            .collect(),
    );
    println!("{out}");
    Ok(())
}

fn usage_err() -> Error {
    Error::InvalidArgument(SHIELD_USAGE.into())
}
