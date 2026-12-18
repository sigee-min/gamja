//! Ransomware Shield & WORM Retention Lock CLI:
//! `gamja shield {status, policy, quarantine, unquarantine, worm-list, worm-seal, worm-restore}`
//! strictly over Controller `:7443` mTLS (`ControllerClient`).

mod parse;
mod remote;

use crate::{
    extract_subcommand,
    output::{OutputFormat, format_aligned_grid},
    remote::ConnectionFlags,
};
use contracts::security_shield::{ShieldPolicy, ShieldStatusReply};
use model::{Error, Result};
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
    match sub_str.as_str() {
        "status" => cmd_status(conn, &rest, effective_fmt),
        "policy" => cmd_policy(conn, &rest, effective_fmt),
        "quarantine" => cmd_quarantine(conn, &rest, effective_fmt),
        "unquarantine" => cmd_unquarantine(conn, &rest, effective_fmt),
        "worm-list" => cmd_worm_list(conn, &rest, effective_fmt),
        "worm-seal" => cmd_worm_seal(conn, &rest, effective_fmt),
        "worm-restore" => cmd_worm_restore(conn, &rest, effective_fmt),
        _ => Err(Error::InvalidArgument(SHIELD_USAGE.into())),
    }
}

pub(super) use model::time::now_ms;

fn effective_output_format(json_flag: bool, format: OutputFormat) -> OutputFormat {
    if json_flag {
        OutputFormat::Json
    } else {
        format
    }
}

fn cmd_status(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let json_flag = parse::parse_common_flags(args)?;
    let out_fmt = effective_output_format(json_flag, format);
    remote::status(conn, out_fmt)
}

fn cmd_policy(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (json_flag, updates) = parse::parse_policy_args(args)?;
    let out_fmt = effective_output_format(json_flag, format);
    remote::policy(conn, &updates, out_fmt)
}

fn cmd_worm_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let json_flag = parse::parse_common_flags(args)?;
    let out_fmt = effective_output_format(json_flag, format);
    remote::worm_list(conn, out_fmt)
}

fn cmd_quarantine(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (json_flag, req) = parse::parse_quarantine_args(conn, args)?;
    let out_fmt = effective_output_format(json_flag, format);
    remote::quarantine(conn, &req, out_fmt)
}

fn cmd_unquarantine(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (json_flag, principal_id) = parse::parse_unquarantine_args(args)?;
    let out_fmt = effective_output_format(json_flag, format);
    remote::unquarantine(conn, &principal_id, out_fmt)
}

fn cmd_worm_seal(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (json_flag, req) = parse::parse_worm_seal_args(conn, args)?;
    let out_fmt = effective_output_format(json_flag, format);
    remote::worm_seal(conn, &req, out_fmt)
}

fn cmd_worm_restore(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (json_flag, req) = parse::parse_worm_restore_args(args)?;
    let out_fmt = effective_output_format(json_flag, format);
    remote::worm_restore(conn, &req, out_fmt)
}

fn format_exempt_list(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".to_owned()
    } else {
        items.join(", ")
    }
}

fn policy_table_rows(policy: &ShieldPolicy) -> Vec<Vec<String>> {
    vec![
        vec!["enabled".to_owned(), policy.enabled.to_string()],
        vec![
            "compression_ratio_floor".to_owned(),
            policy.compression_ratio_floor.to_string(),
        ],
        vec!["min_burst_ops".to_owned(), policy.min_burst_ops.to_string()],
        vec![
            "min_burst_bytes".to_owned(),
            policy.min_burst_bytes.to_string(),
        ],
        vec!["window_secs".to_owned(), policy.window_secs.to_string()],
        vec![
            "auto_worm_freeze".to_owned(),
            policy.auto_worm_freeze.to_string(),
        ],
        vec![
            "auto_quarantine_principal".to_owned(),
            policy.auto_quarantine_principal.to_string(),
        ],
        vec![
            "worm_retain_secs".to_owned(),
            policy.worm_retain_secs.to_string(),
        ],
        vec![
            "exempt_principals".to_owned(),
            format_exempt_list(&policy.exempt_principals),
        ],
        vec![
            "exempt_buckets".to_owned(),
            format_exempt_list(&policy.exempt_buckets),
        ],
    ]
}

pub(super) fn present_policy(out_fmt: OutputFormat, policy: &ShieldPolicy) -> Result<()> {
    if out_fmt == OutputFormat::Table {
        print_policy_table(policy);
        Ok(())
    } else {
        out_fmt.present(policy)
    }
}

fn print_policy_table(policy: &ShieldPolicy) {
    let rows = policy_table_rows(policy);
    println!(
        "{}",
        format_aligned_grid(&["FIELD".to_owned(), "VALUE".to_owned()], &rows)
    );
}

pub(super) fn present_status(out_fmt: OutputFormat, reply: &ShieldStatusReply) -> Result<()> {
    if out_fmt == OutputFormat::Table {
        print_status_table(reply);
        Ok(())
    } else {
        out_fmt.present(reply)
    }
}

fn print_status_table(reply: &ShieldStatusReply) {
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
    let mut out = format_aligned_grid(&["FIELD".to_owned(), "VALUE".to_owned()], &rows);
    if !reply.active_worm_locks.is_empty() {
        let lock_rows: Vec<Vec<String>> = reply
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
            .collect();
        out.push_str("\n\n[active_worm_locks]\n");
        out.push_str(&format_aligned_grid(
            &[
                "LOCK_ID".to_owned(),
                "SCOPE".to_owned(),
                "SNAPSHOT_ID".to_owned(),
                "GEN".to_owned(),
                "PRINCIPAL".to_owned(),
            ],
            &lock_rows,
        ));
    }
    if !reply.quarantined_principals.is_empty() {
        let quar_rows: Vec<Vec<String>> = reply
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
            .collect();
        out.push_str("\n\n[quarantined_principals]\n");
        out.push_str(&format_aligned_grid(
            &[
                "PRINCIPAL".to_owned(),
                "INCIDENT".to_owned(),
                "WORM_LOCK".to_owned(),
                "REASON".to_owned(),
            ],
            &quar_rows,
        ));
    }
    println!("{out}");
}
