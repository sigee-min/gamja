//! Lifecycle & governance CLI commands: `backup`, `quota`, `ilm`, and `upgrade`.

use crate::{ArgCursor, output::OutputFormat, remote::ConnectionFlags, text};
use contracts::{
    ops::{IlmAction, IlmPolicy, IlmRule, QuotaRule, SnapshotSchedule, TenantQuota},
    validation::MAX_CONFIG_BYTES,
};
use model::{Error, Result, time::now_ms};
use pool::{
    BackupObjectInput, IncrementalBackupEngine, PitrTarget, backup::DEFAULT_BACKUP_BLOCK_SIZE,
};
use serde_json::json;
use std::{
    ffi::OsString,
    fs::{self, File},
    io::{BufWriter, Read, Write},
    path::{Component, Path, PathBuf},
};

const MAX_BACKUP_OBJECT_BYTES: usize = 64 * 1024 * 1024;

const BACKUP_USAGE: &str = "Usage:
  gamja backup run --backup-dir <dir> --snapshot-id <id> --input <dir> [--base <base-id>] [--dataset-id <n>] [--block-size <bytes>]
  gamja backup verify --backup-dir <dir> <snapshot-id>
  gamja backup restore --backup-dir <dir> (--snapshot-id <id> | --timestamp-ms <ms>) --out <target-dir>
  gamja backup schedule list
  gamja backup schedule set --id <id> --dataset <ds> --interval-secs <n> --keep-last <n> [--max-age-secs <n>] [--disabled]";

const QUOTA_USAGE: &str = "Usage:
  gamja quota list
  gamja quota set <tenant-id> --soft-bytes <n> --hard-bytes <n> [--max-iops <n>] [--max-bandwidth-bps <n>] [--warn-at-pct <pct>]";

const ILM_USAGE: &str = "Usage:
  gamja ilm list
  gamja ilm set <policy-id> --dataset <ds> (--rule <id>:<prefix>:cold=<days>|expire=<days> ... | --file <policy.json>)";

const UPGRADE_USAGE: &str = "Usage:
  gamja upgrade plan --target-version <ver>
  gamja upgrade verify --target-version <ver>";

pub fn run_backup(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    match args {
        [sub, rest @ ..] if sub == "run" => cmd_backup_run(rest, format),
        [sub, rest @ ..] if sub == "verify" => cmd_backup_verify(rest, format),
        [sub, rest @ ..] if sub == "restore" => cmd_backup_restore(rest, format),
        [sub, rest @ ..] if sub == "schedule" => cmd_backup_schedule(conn, rest, format),
        _ => Err(Error::InvalidArgument(BACKUP_USAGE.into())),
    }
}

fn cmd_backup_run(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut snapshot_id: Option<String> = None;
    let mut base_id: Option<String> = None;
    let mut input_dir: Option<PathBuf> = None;
    let mut dataset_id: u64 = 1;
    let mut block_size: usize = DEFAULT_BACKUP_BLOCK_SIZE;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--backup-dir" => backup_dir = Some(cursor.next_path("--backup-dir requires a path")?),
            "--snapshot-id" => {
                snapshot_id = Some(cursor.next_string("--snapshot-id requires an id")?);
            }
            "--base" => base_id = Some(cursor.next_string("--base requires a snapshot id")?),
            "--input" => input_dir = Some(cursor.next_path("--input requires a directory")?),
            "--dataset-id" => dataset_id = cursor.next_num("--dataset-id requires a u64")?,
            "--block-size" => block_size = cursor.next_num("--block-size requires bytes")?,
            _ => return Err(Error::InvalidArgument(BACKUP_USAGE.into())),
        }
    }

    let backup_dir = backup_dir.ok_or(Error::InvalidArgument(
        "backup run requires --backup-dir".into(),
    ))?;
    let snapshot_id = snapshot_id.ok_or(Error::InvalidArgument(
        "backup run requires --snapshot-id".into(),
    ))?;
    let input_dir =
        input_dir.ok_or(Error::InvalidArgument("backup run requires --input".into()))?;
    let entries = collect_backup_entries(&input_dir)?;
    let engine = IncrementalBackupEngine::open(&backup_dir, block_size)?;
    let objects = entries.into_iter().map(|entry| {
        let reader = BoundedFileReader::open(&entry.path, MAX_BACKUP_OBJECT_BYTES)?;
        Ok(BackupObjectInput {
            dataset_id,
            key: entry.key,
            generation: 1,
            payload: reader,
        })
    });
    let manifest = engine.create_backup(&snapshot_id, base_id.as_deref(), now_ms(), objects)?;
    format.present(&manifest)
}

fn cmd_backup_verify(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut snapshot_id: Option<String> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--backup-dir" => backup_dir = Some(cursor.next_path("--backup-dir requires a path")?),
            other if snapshot_id.is_none() => snapshot_id = Some(other.to_owned()),
            _ => return Err(Error::InvalidArgument(BACKUP_USAGE.into())),
        }
    }
    let backup_dir = backup_dir.ok_or(Error::InvalidArgument(
        "backup verify requires --backup-dir".into(),
    ))?;
    let snapshot_id = snapshot_id.ok_or(Error::InvalidArgument(
        "backup verify requires <snapshot-id>".into(),
    ))?;
    let engine = IncrementalBackupEngine::open(&backup_dir, DEFAULT_BACKUP_BLOCK_SIZE)?;
    let report = engine.verify_backup(&snapshot_id)?;
    format.present(&json!({
        "snapshot_id": report.snapshot_id,
        "valid": true,
        "verified_snapshots": report.verified_snapshots,
        "verified_chunks": report.verified_chunks,
        "verified_bytes": report.verified_bytes,
    }))
}

fn cmd_backup_restore(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut snapshot_id: Option<String> = None;
    let mut timestamp_ms: Option<u64> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--backup-dir" => backup_dir = Some(cursor.next_path("--backup-dir requires a path")?),
            "--snapshot-id" => {
                snapshot_id = Some(cursor.next_string("--snapshot-id requires an id")?);
            }
            "--timestamp-ms" => {
                timestamp_ms = Some(cursor.next_num("--timestamp-ms requires epoch ms")?);
            }
            "--out" => out_dir = Some(cursor.next_path("--out requires a directory")?),
            _ => return Err(Error::InvalidArgument(BACKUP_USAGE.into())),
        }
    }
    let backup_dir = backup_dir.ok_or(Error::InvalidArgument(
        "backup restore requires --backup-dir".into(),
    ))?;
    let out_dir = out_dir.ok_or(Error::InvalidArgument(
        "backup restore requires --out".into(),
    ))?;
    let target = match (snapshot_id, timestamp_ms) {
        (Some(id), None) => PitrTarget::SnapshotId(id),
        (None, Some(ts)) => PitrTarget::TimestampMs(ts),
        _ => {
            return Err(Error::InvalidArgument(
                "backup restore requires exactly one of --snapshot-id or --timestamp-ms".into(),
            ));
        }
    };
    let engine = IncrementalBackupEngine::open(&backup_dir, DEFAULT_BACKUP_BLOCK_SIZE)?;
    let restored = engine.restore_pitr(target, |meta, stream| {
        let rel = sanitize_relative_path(meta.key)?;
        let dst = out_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        model::fs::atomic_write_with(&dst, None, |file| {
            let mut writer = BufWriter::new(file);
            stream.write_to(&mut writer)?;
            writer.flush()?;
            Ok(())
        })
    })?;
    fs::create_dir_all(&out_dir)?;
    format.present(&json!({
        "snapshot_id": restored.snapshot_id,
        "created_at_ms": restored.created_at_ms,
        "restored_objects": restored.restored_objects,
        "restored_bytes": restored.restored_bytes,
        "out_dir": out_dir,
    }))
}

fn cmd_backup_schedule(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub] if sub == "list" => format.present(&ctrl.list_snapshot_schedules()?),
        [sub, rest @ ..] if sub == "set" => {
            let mut schedule_id: Option<String> = None;
            let mut dataset: Option<String> = None;
            let mut interval_secs: u64 = 3600;
            let mut keep_last: usize = 7;
            let mut max_age_secs: u64 = 604_800;
            let mut enabled = true;
            let mut cursor = ArgCursor::new(rest);
            while let Some(flag) = cursor.next_flag()? {
                match flag {
                    "--id" => schedule_id = Some(cursor.next_string("--id requires schedule_id")?),
                    "--dataset" => dataset = Some(cursor.next_string("--dataset requires name")?),
                    "--interval-secs" => {
                        interval_secs = cursor.next_num("--interval-secs requires seconds")?;
                    }
                    "--keep-last" => keep_last = cursor.next_num("--keep-last requires count")?,
                    "--max-age-secs" => {
                        max_age_secs = cursor.next_num("--max-age-secs requires seconds")?;
                    }
                    "--disabled" => enabled = false,
                    _ => return Err(Error::InvalidArgument(BACKUP_USAGE.into())),
                }
            }
            let sched = SnapshotSchedule {
                schedule_id: schedule_id
                    .ok_or(Error::InvalidArgument("schedule set requires --id".into()))?,
                dataset: dataset.ok_or(Error::InvalidArgument(
                    "schedule set requires --dataset".into(),
                ))?,
                interval_secs,
                keep_last,
                max_age_secs,
                enabled,
                last_run_ms: None,
            };
            sched.validate()?;
            format.present(&ctrl.upsert_snapshot_schedule(&sched)?)
        }
        _ => Err(Error::InvalidArgument(BACKUP_USAGE.into())),
    }
}

pub fn run_quota(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub] if sub == "list" => format.present(&ctrl.list_tenant_quotas()?),
        [sub, tenant_os, rest @ ..] if sub == "set" => {
            let tenant_id = text(tenant_os)?.to_owned();
            let mut soft_bytes: Option<u64> = None;
            let mut hard_bytes: Option<u64> = None;
            let mut max_iops: u64 = 10_000;
            let mut max_bandwidth_bps: u64 = 512 * 1024 * 1024;
            let mut warn_at_pct: u8 = 80;
            let mut cursor = ArgCursor::new(rest);
            while let Some(flag) = cursor.next_flag()? {
                match flag {
                    "--soft-bytes" => {
                        soft_bytes = Some(cursor.next_num("--soft-bytes requires bytes")?)
                    }
                    "--hard-bytes" => {
                        hard_bytes = Some(cursor.next_num("--hard-bytes requires bytes")?)
                    }
                    "--max-iops" => max_iops = cursor.next_num("--max-iops requires rate")?,
                    "--max-bandwidth-bps" => {
                        max_bandwidth_bps =
                            cursor.next_num("--max-bandwidth-bps requires bytes/sec")?;
                    }
                    "--warn-at-pct" => {
                        warn_at_pct = cursor.next_num("--warn-at-pct requires 0..=100")?;
                    }
                    _ => return Err(Error::InvalidArgument(QUOTA_USAGE.into())),
                }
            }
            let hard = hard_bytes.ok_or(Error::InvalidArgument(
                "quota set requires --hard-bytes".into(),
            ))?;
            let quota = TenantQuota {
                tenant_id,
                limits: QuotaRule {
                    soft_bytes: soft_bytes.unwrap_or((hard / 100) * u64::from(warn_at_pct)),
                    hard_bytes: hard,
                    max_iops,
                    max_bandwidth_bps,
                    warn_at_pct,
                },
            };
            quota.validate()?;
            format.present(&ctrl.upsert_tenant_quota(&quota)?)
        }
        _ => Err(Error::InvalidArgument(QUOTA_USAGE.into())),
    }
}

pub fn run_ilm(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub] if sub == "list" => format.present(&ctrl.list_ilm_policies()?),
        [sub, policy_os, rest @ ..] if sub == "set" => {
            let policy_id = text(policy_os)?.to_owned();
            let mut dataset: Option<String> = None;
            let mut rules: Vec<IlmRule> = Vec::new();
            let mut json_file: Option<PathBuf> = None;
            let mut cursor = ArgCursor::new(rest);
            while let Some(flag) = cursor.next_flag()? {
                match flag {
                    "--dataset" => dataset = Some(cursor.next_string("--dataset requires name")?),
                    "--rule" => {
                        rules
                            .push(cursor.next_parsed("--rule requires spec", parse_ilm_rule_spec)?);
                    }
                    "--file" => json_file = Some(cursor.next_path("--file requires JSON path")?),
                    _ => return Err(Error::InvalidArgument(ILM_USAGE.into())),
                }
            }
            let policy = if let Some(path) = json_file {
                let raw = model::fs::read_bounded(&path, MAX_CONFIG_BYTES)?;
                let mut loaded: IlmPolicy = serde_json::from_slice(&raw)
                    .map_err(|e| Error::invalid_input("invalid ILM policy JSON", e))?;
                loaded.policy_id = policy_id;
                if let Some(ds) = dataset {
                    loaded.dataset = ds;
                }
                loaded
            } else {
                IlmPolicy {
                    policy_id,
                    dataset: dataset
                        .ok_or(Error::InvalidArgument("ilm set requires --dataset".into()))?,
                    rules,
                    updated_at_ms: now_ms(),
                }
            };
            policy.validate()?;
            format.present(&ctrl.upsert_ilm_policy(&policy)?)
        }
        _ => Err(Error::InvalidArgument(ILM_USAGE.into())),
    }
}

pub fn run_upgrade(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, flag, ver] = args else {
        return Err(Error::InvalidArgument(UPGRADE_USAGE.into()));
    };
    if flag != "--target-version" {
        return Err(Error::InvalidArgument(UPGRADE_USAGE.into()));
    }
    let target_version = text(ver)?;
    let ctrl = conn.connect_controller()?;
    match text(sub)? {
        "plan" => format.present(&ctrl.upgrade_plan(target_version)?),
        "verify" => format.present(&ctrl.upgrade_verify(target_version)?),
        _ => Err(Error::InvalidArgument(UPGRADE_USAGE.into())),
    }
}

fn parse_ilm_rule_spec(spec: &str) -> Result<IlmRule> {
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() != 3 {
        return Err(Error::InvalidArgument(
            "ILM --rule must be <id>:<prefix>:cold=<days>|expire=<days>".into(),
        ));
    }
    let parse_days = |raw: &str, err: &'static str| -> Result<u32> {
        raw.parse().map_err(|e| Error::invalid_input(err, e))
    };
    let action = if let Some(days) = parts[2].strip_prefix("cold=") {
        IlmAction::TransitionCold {
            after_days: parse_days(days, "invalid cold days")?,
        }
    } else if let Some(days) = parts[2].strip_prefix("expire=") {
        IlmAction::Expire {
            after_days: parse_days(days, "invalid expire days")?,
        }
    } else {
        return Err(Error::InvalidArgument(
            "ILM rule action must be cold=<days> or expire=<days>".into(),
        ));
    };
    let rule = IlmRule {
        id: parts[0].to_owned(),
        prefix: parts[1].to_owned(),
        action,
        enabled: true,
    };
    rule.validate()?;
    Ok(rule)
}

struct BackupFileEntry {
    key: String,
    path: PathBuf,
}

struct BoundedFileReader {
    file: File,
    path: PathBuf,
    max_bytes: usize,
    read_bytes: u64,
}

impl BoundedFileReader {
    fn open(path: &Path, max_bytes: usize) -> Result<Self> {
        let file = File::open(path)?;
        if file.metadata()?.len() > max_bytes as u64 {
            return Err(Error::ResourceExhausted(
                format!("file '{}' exceeds {max_bytes}-byte limit", path.display()).into(),
            ));
        }
        Ok(Self {
            file,
            path: path.to_path_buf(),
            max_bytes,
            read_bytes: 0,
        })
    }
}

impl Read for BoundedFileReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = (self.max_bytes as u64).saturating_sub(self.read_bytes);
        let cap = usize::try_from(remaining.saturating_add(1)).unwrap_or(buf.len());
        let to_read = buf.len().min(cap);
        let n = self.file.read(&mut buf[..to_read])?;
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        if self.read_bytes > self.max_bytes as u64 {
            return Err(std::io::Error::other(format!(
                "file '{}' exceeds {}-byte limit",
                self.path.display(),
                self.max_bytes
            )));
        }
        Ok(n)
    }
}

fn collect_backup_entries(root: &Path) -> Result<Vec<BackupFileEntry>> {
    if !root.is_dir() {
        return Err(Error::InvalidArgument(
            "backup --input must be an existing directory".into(),
        ));
    }
    let mut files = Vec::new();
    visit_dir(root, root, &mut files)?;
    files.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(files)
}

fn visit_dir(root: &Path, cur: &Path, out: &mut Vec<BackupFileEntry>) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            visit_dir(root, &path, out)?;
        } else if ty.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| Error::invalid_input("invalid backup input path", e))?;
            let key = rel.to_string_lossy().replace('\\', "/");
            out.push(BackupFileEntry { key, path });
        }
    }
    Ok(())
}

fn sanitize_relative_path(key: &str) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in Path::new(key).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            _ => {
                return Err(Error::InvalidArgument(
                    "restored object key contains unsafe path component".into(),
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(Error::InvalidArgument("empty restored object key".into()));
    }
    Ok(clean)
}
