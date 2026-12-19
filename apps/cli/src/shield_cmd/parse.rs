//! CLI flag parsing and policy update helpers for `gamja shield`.

use super::{SHIELD_USAGE, now_ms};
use crate::{ArgCursor, remote::ConnectionFlags};
use contracts::security_shield::{QuarantineTarget, ShieldPolicy, WormLockTarget};
use model::{Error, Result};
use std::ffi::OsString;
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest, UnquarantineRequest};

#[derive(Default)]
pub(super) struct PolicyUpdates {
    enabled: Option<bool>,
    compression_ratio_floor: Option<f64>,
    min_burst_ops: Option<u32>,
    min_burst_bytes: Option<u64>,
    window_secs: Option<u64>,
    auto_worm_freeze: Option<bool>,
    auto_quarantine_principal: Option<bool>,
    worm_retain_secs: Option<u64>,
    exempt_principals_replace: Option<String>,
    exempt_principals_add: Vec<String>,
    exempt_principals_remove: Vec<String>,
    exempt_buckets_replace: Option<String>,
    exempt_buckets_add: Vec<String>,
    exempt_buckets_remove: Vec<String>,
}

impl PolicyUpdates {
    pub(super) fn has_any(&self) -> bool {
        self.enabled.is_some()
            || self.compression_ratio_floor.is_some()
            || self.min_burst_ops.is_some()
            || self.min_burst_bytes.is_some()
            || self.window_secs.is_some()
            || self.auto_worm_freeze.is_some()
            || self.auto_quarantine_principal.is_some()
            || self.worm_retain_secs.is_some()
            || self.exempt_principals_replace.is_some()
            || !self.exempt_principals_add.is_empty()
            || !self.exempt_principals_remove.is_empty()
            || self.exempt_buckets_replace.is_some()
            || !self.exempt_buckets_add.is_empty()
            || !self.exempt_buckets_remove.is_empty()
    }

    pub(super) fn apply_to(&self, policy: &mut ShieldPolicy) {
        if let Some(v) = self.enabled {
            policy.enabled = v;
        }
        if let Some(v) = self.compression_ratio_floor {
            policy.compression_ratio_floor = v;
        }
        if let Some(v) = self.min_burst_ops {
            policy.min_burst_ops = v;
        }
        if let Some(v) = self.min_burst_bytes {
            policy.min_burst_bytes = v;
        }
        if let Some(v) = self.window_secs {
            policy.window_secs = v;
        }
        if let Some(v) = self.auto_worm_freeze {
            policy.auto_worm_freeze = v;
        }
        if let Some(v) = self.auto_quarantine_principal {
            policy.auto_quarantine_principal = v;
        }
        if let Some(v) = self.worm_retain_secs {
            policy.worm_retain_secs = v;
        }
        apply_list_updates(
            &mut policy.exempt_principals,
            self.exempt_principals_replace.as_deref(),
            &self.exempt_principals_add,
            &self.exempt_principals_remove,
        );
        apply_list_updates(
            &mut policy.exempt_buckets,
            self.exempt_buckets_replace.as_deref(),
            &self.exempt_buckets_add,
            &self.exempt_buckets_remove,
        );
    }
}

fn parse_shield_flags(
    args: &[OsString],
    mut on_flag: impl FnMut(&str, &mut ArgCursor<'_>) -> Result<()>,
) -> Result<bool> {
    let mut json_flag = false;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if flag == "--json" {
            json_flag = true;
        } else {
            on_flag(flag, &mut cursor)?;
        }
    }
    Ok(json_flag)
}

fn next_bool(cursor: &mut ArgCursor<'_>, err: &'static str) -> Result<bool> {
    model::env::parse_bool(cursor.next_str(err)?).ok_or(Error::InvalidArgument(err.into()))
}

pub(super) fn parse_common_flags(args: &[OsString]) -> Result<bool> {
    parse_shield_flags(args, |_, _| {
        Err(Error::InvalidArgument(SHIELD_USAGE.into()))
    })
}

pub(super) fn parse_policy_args(args: &[OsString]) -> Result<(bool, PolicyUpdates)> {
    let mut u = PolicyUpdates::default();
    let json_flag = parse_shield_flags(args, |flag, c| {
        match flag {
            "--enabled" => u.enabled = Some(next_bool(c, "--enabled requires true or false")?),
            "--ratio-floor" => {
                u.compression_ratio_floor = Some(c.next_num("--ratio-floor requires a float")?);
            }
            "--min-ops" => u.min_burst_ops = Some(c.next_num("--min-ops requires a u32")?),
            "--min-bytes" => u.min_burst_bytes = Some(c.next_num("--min-bytes requires a u64")?),
            "--window-secs" => u.window_secs = Some(c.next_num("--window-secs requires seconds")?),
            "--auto-worm" => {
                u.auto_worm_freeze = Some(next_bool(c, "--auto-worm requires true or false")?);
            }
            "--auto-quarantine" => {
                u.auto_quarantine_principal =
                    Some(next_bool(c, "--auto-quarantine requires true or false")?);
            }
            "--retain-secs" => {
                u.worm_retain_secs = Some(c.next_num("--retain-secs requires seconds")?);
            }
            "--exempt-principals" => {
                u.exempt_principals_replace =
                    Some(c.next_string("--exempt-principals requires a comma-separated list")?);
            }
            "--add-exempt-principal" => {
                u.exempt_principals_add
                    .push(c.next_string("--add-exempt-principal requires a principal_id")?);
            }
            "--remove-exempt-principal" => {
                u.exempt_principals_remove
                    .push(c.next_string("--remove-exempt-principal requires a principal_id")?);
            }
            "--exempt-buckets" => {
                u.exempt_buckets_replace =
                    Some(c.next_string("--exempt-buckets requires a comma-separated list")?);
            }
            "--add-exempt-bucket" => {
                u.exempt_buckets_add
                    .push(c.next_string("--add-exempt-bucket requires a bucket name")?);
            }
            "--remove-exempt-bucket" => {
                u.exempt_buckets_remove
                    .push(c.next_string("--remove-exempt-bucket requires a bucket name")?);
            }
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
        }
        Ok(())
    })?;
    Ok((json_flag, u))
}

pub(super) fn parse_quarantine_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(bool, QuarantineRequest)> {
    let (mut principal_id, mut reason, mut incident_id, mut worm_lock_id) =
        (None, None, None, None);
    let json_flag = parse_shield_flags(args, |flag, c| {
        match flag {
            "--principal" => {
                principal_id = Some(c.next_string("--principal requires a principal_id")?)
            }
            "--reason" => reason = Some(c.next_string("--reason requires a reason")?),
            "--incident" => {
                incident_id = Some(c.next_string("--incident requires an incident_id")?)
            }
            "--worm-lock-id" => {
                worm_lock_id = Some(c.next_string("--worm-lock-id requires a lock_id")?)
            }
            other if !other.starts_with('-') && principal_id.is_none() => {
                principal_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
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

pub(super) fn parse_unquarantine_args(args: &[OsString]) -> Result<(bool, String)> {
    let mut principal_id: Option<String> = None;
    let json_flag = parse_shield_flags(args, |flag, c| {
        match flag {
            "--principal" => {
                principal_id = Some(c.next_string("--principal requires a principal_id")?)
            }
            other if !other.starts_with('-') && principal_id.is_none() => {
                principal_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
        }
        Ok(())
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

pub(super) fn parse_worm_seal_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(bool, SealWormRequest)> {
    let (mut lock_id, mut scope, mut snapshot_id, mut principal_id, mut reason) =
        (None, None, None, None, None);
    let (mut generation, mut retain_secs) = (1u64, 86_400u64);
    let json_flag = parse_shield_flags(args, |flag, c| {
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
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
        }
        Ok(())
    })?;
    let ts = now_ms();
    let req = SealWormRequest {
        lock_id,
        target: WormLockTarget {
            scope: scope.ok_or(Error::InvalidArgument(
                "shield worm-seal requires --scope <scope>".into(),
            ))?,
            snapshot_id: snapshot_id.unwrap_or_else(|| format!("worm-snap-{ts}")),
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

pub(super) fn parse_worm_restore_args(args: &[OsString]) -> Result<(bool, RestoreWormRequest)> {
    let (mut lock_id, mut target_scope, mut target_generation, mut reason) =
        (None, None, None, None);
    let json_flag = parse_shield_flags(args, |flag, c| {
        match flag {
            "--lock-id" => lock_id = Some(c.next_string("--lock-id requires a lock_id")?),
            "--scope" => target_scope = Some(c.next_string("--scope requires a scope")?),
            "--generation" => target_generation = Some(c.next_num("--generation requires a u64")?),
            "--reason" => reason = Some(c.next_string("--reason requires a reason")?),
            other if !other.starts_with('-') && lock_id.is_none() => {
                lock_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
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

fn parse_csv_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn apply_list_updates(
    list: &mut Vec<String>,
    replace: Option<&str>,
    add: &[String],
    remove: &[String],
) {
    if let Some(csv) = replace {
        *list = parse_csv_list(csv);
    }
    for item in add {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            list.push(item.clone());
        } else if !list.iter().any(|existing| existing == trimmed) {
            list.push(trimmed.to_owned());
        }
    }
    for item in remove {
        let trimmed = item.trim();
        list.retain(|existing| existing != trimmed);
    }
}
