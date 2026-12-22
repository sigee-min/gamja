//! CLI flag parsing and single-source policy patch binding for `gamja shield`.

use super::usage_err;
use crate::{ArgCursor, output::OutputFormat, remote::ConnectionFlags};
use contracts::security_shield::{QuarantineTarget, ShieldPolicy, WormLockTarget};
use model::{
    Error, Result,
    text::{csv_entries, push_unique},
    time::now_ms,
};
use std::ffi::OsString;
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest, UnquarantineRequest};

#[derive(Clone, Copy)]
pub(super) enum ListField {
    Principals,
    Buckets,
}

#[derive(Clone, Copy)]
pub(super) enum ListOp {
    Replace,
    Add,
    Remove,
}

macro_rules! policy_edits {
    (
        scalars { $($sflag:literal => $var:ident, $field:ident: $ty:ty, $parse:path, $smsg:literal);* $(;)? }
        lists { $($lflag:literal => $lf:ident, $op:ident, $lmsg:literal);* $(;)? }
    ) => {
        pub(super) enum PolicyEdit<'a> {
            $($var($ty),)*
            List(ListField, ListOp, &'a str),
        }

        fn parse_policy_flag<'a>(flag: &str, c: &mut ArgCursor<'a>) -> Result<PolicyEdit<'a>> {
            match flag {
                $($sflag => $parse(c, concat!($sflag, " requires ", $smsg)).map(PolicyEdit::$var),)*
                $($lflag => parse_list_edit(ListField::$lf, ListOp::$op, c, concat!($lflag, " requires ", $lmsg)),)*
                _ => Err(usage_err()),
            }
        }

        pub(super) fn apply_policy_edits(edits: &[PolicyEdit<'_>], policy: &mut ShieldPolicy) {
            let (mut replaces, mut has_add, mut has_remove) = ([None; 2], false, false);
            for edit in edits {
                match *edit {
                    $(PolicyEdit::$var(v) => policy.$field = v,)*
                    PolicyEdit::List(f, ListOp::Replace, csv) => replaces[f as usize] = Some(csv),
                    PolicyEdit::List(_, ListOp::Add, _) => has_add = true,
                    PolicyEdit::List(_, ListOp::Remove, _) => has_remove = true,
                }
            }
            fn list_mut(p: &mut ShieldPolicy, f: ListField) -> &mut Vec<String> {
                match f {
                    ListField::Principals => &mut p.exempt_principals,
                    ListField::Buckets => &mut p.exempt_buckets,
                }
            }
            for (f, csv) in [(ListField::Principals, replaces[0]), (ListField::Buckets, replaces[1])] {
                if let Some(csv) = csv {
                    let list = list_mut(policy, f);
                    list.clear();
                    for entry in csv_entries(csv) {
                        push_unique(list, entry);
                    }
                }
            }
            if has_add {
                for edit in edits {
                    if let PolicyEdit::List(f, ListOp::Add, item) = *edit {
                        let list = list_mut(policy, f);
                        let trimmed = item.trim();
                        if trimmed.is_empty() { list.push(item.to_owned()); } else { push_unique(list, trimmed); }
                    }
                }
            }
            if has_remove {
                for edit in edits {
                    if let PolicyEdit::List(f, ListOp::Remove, item) = *edit {
                        let trimmed = item.trim();
                        list_mut(policy, f).retain(|existing| existing != trimmed);
                    }
                }
            }
        }
    };
}

policy_edits! {
    scalars {
        "--enabled" => Enabled, enabled: bool, next_bool, "true or false";
        "--ratio-floor" => RatioFloor, compression_ratio_floor: f64, ArgCursor::next_num, "a float";
        "--min-ops" => MinOps, min_burst_ops: u32, ArgCursor::next_num, "a u32";
        "--min-bytes" => MinBytes, min_burst_bytes: u64, ArgCursor::next_num, "a u64";
        "--window-secs" => WindowSecs, window_secs: u64, ArgCursor::next_num, "seconds";
        "--auto-worm" => AutoWorm, auto_worm_freeze: bool, next_bool, "true or false";
        "--auto-quarantine" => AutoQuarantine, auto_quarantine_principal: bool, next_bool, "true or false";
        "--retain-secs" => RetainSecs, worm_retain_secs: u64, ArgCursor::next_num, "seconds";
    }
    lists {
        "--exempt-principals" => Principals, Replace, "a comma-separated list";
        "--add-exempt-principal" => Principals, Add, "a principal_id";
        "--remove-exempt-principal" => Principals, Remove, "a principal_id";
        "--exempt-buckets" => Buckets, Replace, "a comma-separated list";
        "--add-exempt-bucket" => Buckets, Add, "a bucket name";
        "--remove-exempt-bucket" => Buckets, Remove, "a bucket name";
    }
}

pub(super) enum ShieldCommand<'a> {
    Status,
    Policy(Vec<PolicyEdit<'a>>),
    WormList,
    Quarantine(QuarantineRequest),
    Unquarantine(String),
    WormSeal(SealWormRequest),
    WormRestore(RestoreWormRequest),
}

pub(super) fn parse_command<'a>(
    conn: &ConnectionFlags,
    sub: &str,
    args: &'a [OsString],
    format: OutputFormat,
) -> Result<(OutputFormat, ShieldCommand<'a>)> {
    let (json_flag, cmd) = match sub {
        "status" => (
            parse_flags(args, |_, _| Err(usage_err()))?,
            ShieldCommand::Status,
        ),
        "policy" => {
            let mut edits = Vec::with_capacity(args.len() / 2);
            let j = parse_flags(args, |flag, c| {
                edits.push(parse_policy_flag(flag, c)?);
                Ok(())
            })?;
            (j, ShieldCommand::Policy(edits))
        }
        "worm-list" => (
            parse_flags(args, |_, _| Err(usage_err()))?,
            ShieldCommand::WormList,
        ),
        "quarantine" => {
            parse_quarantine_args(conn, args).map(|(j, r)| (j, ShieldCommand::Quarantine(r)))?
        }
        "unquarantine" => {
            parse_unquarantine_args(args).map(|(j, id)| (j, ShieldCommand::Unquarantine(id)))?
        }
        "worm-seal" => {
            parse_worm_seal_args(conn, args).map(|(j, r)| (j, ShieldCommand::WormSeal(r)))?
        }
        "worm-restore" => {
            parse_worm_restore_args(args).map(|(j, r)| (j, ShieldCommand::WormRestore(r)))?
        }
        _ => return Err(usage_err()),
    };
    Ok((
        if json_flag {
            OutputFormat::Json
        } else {
            format
        },
        cmd,
    ))
}

fn parse_flags<'a>(
    args: &'a [OsString],
    mut on_flag: impl FnMut(&'a str, &mut ArgCursor<'a>) -> Result<()>,
) -> Result<bool> {
    let (mut json_flag, mut cursor) = (false, ArgCursor::new(args));
    while let Some(flag) = cursor.next_flag()? {
        if flag == "--json" {
            json_flag = true;
        } else {
            on_flag(flag, &mut cursor)?;
        }
    }
    Ok(json_flag)
}

fn next_bool(c: &mut ArgCursor<'_>, err: &'static str) -> Result<bool> {
    model::env::parse_bool(c.next_str(err)?).ok_or_else(|| Error::InvalidArgument(err.into()))
}

fn parse_list_edit<'a>(
    field: ListField,
    op: ListOp,
    c: &mut ArgCursor<'a>,
    err: &'static str,
) -> Result<PolicyEdit<'a>> {
    let v = c.next_str(err)?;
    if matches!(op, ListOp::Remove) && v.trim().is_empty() {
        return Err(Error::InvalidArgument(err.into()));
    }
    Ok(PolicyEdit::List(field, op, v))
}

fn bind_target(slot: &mut Option<String>, value: String) -> Result<()> {
    if slot.is_some() {
        return Err(usage_err());
    }
    *slot = Some(value);
    Ok(())
}

fn take_positional(flag: &str, slot: &mut Option<String>) -> Result<()> {
    if flag.starts_with('-') {
        Err(usage_err())
    } else {
        bind_target(slot, flag.to_owned())
    }
}

fn parse_quarantine_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(bool, QuarantineRequest)> {
    let (mut principal_id, mut reason, mut incident_id, mut worm_lock_id) =
        (None, None, None, None);
    let json_flag = parse_flags(args, |flag, c| {
        match flag {
            "--principal" => bind_target(
                &mut principal_id,
                c.next_string("--principal requires a principal_id")?,
            )?,
            "--reason" => reason = Some(c.next_string("--reason requires a reason")?),
            "--incident" => {
                incident_id = Some(c.next_string("--incident requires an incident_id")?)
            }
            "--worm-lock-id" => {
                worm_lock_id = Some(c.next_string("--worm-lock-id requires a lock_id")?)
            }
            other => return take_positional(other, &mut principal_id),
        }
        Ok(())
    })?;
    let req = QuarantineRequest {
        target: QuarantineTarget {
            principal_id: principal_id.ok_or(Error::InvalidArgument(
                "shield quarantine requires --principal <id>".into(),
            ))?,
            reason: reason.unwrap_or_else(|| "quarantined by gamja cli".to_owned()),
            worm_lock_id,
        },
        incident_id,
        quarantined_by: Some(conn.operator_actor()),
    };
    req.validate()?;
    Ok((json_flag, req))
}

fn parse_unquarantine_args(args: &[OsString]) -> Result<(bool, String)> {
    let mut principal_id = None;
    let json_flag = parse_flags(args, |flag, c| match flag {
        "--principal" => bind_target(
            &mut principal_id,
            c.next_string("--principal requires a principal_id")?,
        ),
        other => take_positional(other, &mut principal_id),
    })?;
    let principal_id = principal_id.ok_or(Error::InvalidArgument(
        "shield unquarantine requires <principal_id>".into(),
    ))?;
    UnquarantineRequest {
        principal_id: principal_id.clone(),
    }
    .validate()?;
    Ok((json_flag, principal_id))
}

fn parse_worm_seal_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(bool, SealWormRequest)> {
    let (mut lock_id, mut scope, mut snapshot_id, mut principal_id, mut reason) =
        (None, None, None, None, None);
    let (mut generation, mut retain_secs) = (1u64, 86_400u64);
    let json_flag = parse_flags(args, |flag, c| {
        match flag {
            "--lock-id" => lock_id = Some(c.next_string("--lock-id requires a lock_id")?),
            "--scope" => scope = Some(c.next_string("--scope requires a scope")?),
            "--snapshot-id" => snapshot_id = Some(c.next_string("--snapshot-id requires an id")?),
            "--generation" => generation = c.next_num("--generation requires a u64")?,
            "--retain-secs" => retain_secs = c.next_num("--retain-secs requires seconds")?,
            "--principal" => {
                principal_id = Some(c.next_string("--principal requires a principal_id")?)
            }
            "--reason" => reason = Some(c.next_string("--reason requires a reason")?),
            _ => return Err(usage_err()),
        }
        Ok(())
    })?;
    let req = SealWormRequest {
        lock_id,
        target: WormLockTarget {
            scope: scope.ok_or(Error::InvalidArgument(
                "shield worm-seal requires --scope <scope>".into(),
            ))?,
            snapshot_id: snapshot_id.unwrap_or_else(|| format!("worm-snap-{}", now_ms())),
            branch_id: None,
            base_generation: generation,
            principal_id: principal_id.unwrap_or_else(|| conn.operator_actor()),
            reason: reason.unwrap_or_else(|| "operator-initiated WORM seal".to_owned()),
        },
        retain_secs,
        sealed_at_ms: None,
        retain_until_ms: None,
        sealed_by: Some(conn.operator_actor()),
    };
    req.validate()?;
    Ok((json_flag, req))
}

fn parse_worm_restore_args(args: &[OsString]) -> Result<(bool, RestoreWormRequest)> {
    let (mut lock_id, mut target_scope, mut target_generation, mut reason) =
        (None, None, None, None);
    let json_flag = parse_flags(args, |flag, c| {
        match flag {
            "--lock-id" => {
                bind_target(&mut lock_id, c.next_string("--lock-id requires a lock_id")?)?
            }
            "--scope" => target_scope = Some(c.next_string("--scope requires a scope")?),
            "--generation" => target_generation = Some(c.next_num("--generation requires a u64")?),
            "--reason" => reason = Some(c.next_string("--reason requires a reason")?),
            other => return take_positional(other, &mut lock_id),
        }
        Ok(())
    })?;
    let req = RestoreWormRequest {
        lock_id: lock_id.ok_or(Error::InvalidArgument(
            "shield worm-restore requires <lock_id>".into(),
        ))?,
        target_scope,
        target_generation,
        reason,
    };
    req.validate()?;
    Ok((json_flag, req))
}
