//! Lifecycle & governance CLI commands: `backup`, `quota`, `ilm`, `storage-profile`, and `upgrade`.

use crate::{ArgCursor, output::OutputFormat, remote::ConnectionFlags, text};
use contracts::{
    ops::{
        BucketProfileBinding, COLD_RF1_RISK_STATEMENT, ColdRf1RiskAcknowledgement, IlmAction,
        IlmPolicy, IlmRule, QuotaRule, SnapshotSchedule, StorageProfile, StorageProfileBindRequest,
        StorageProfileDeleteRequest, StorageProfileGetRequest, StorageProfileUpsertRequest,
        StorageProtectionPolicy, StorageTier, TenantQuota,
    },
    validation::MAX_CONFIG_BYTES,
};
use model::{Error, Result, time::now_ms};
use pool::{
    BackupObjectInput, IncrementalBackupEngine, PitrTarget, backup::DEFAULT_BACKUP_BLOCK_SIZE,
};
use serde_json::{Value, json};
use std::{
    ffi::{OsStr, OsString},
    fmt::Write as _,
    fs::{self, File},
    io::{BufWriter, Read, Write},
    path::{Component, Path, PathBuf},
    str::FromStr,
};
use transport::ControllerClient;

const MAX_BACKUP_OBJECT_BYTES: usize = 64 * 1024 * 1024;
const MAX_OPTS: usize = 8;
const UPGRADE_USAGE: &str = "Usage:
  gamja upgrade plan --target-version <ver>
  gamja upgrade verify --target-version <ver>";

#[derive(Clone, Copy)]
enum Kind {
    Bool,
    Path,
    Str,
    Rule,
    Check(fn(&str) -> Result<()>),
}
/// `(flag, usage_arg, kind, mode, hint)` — `mode`: 0=opt, 1=req, 2=alt1, 3=alt2, 4=alt_opt.
type Opt = (&'static str, &'static str, Kind, u8, &'static str);
struct Verb {
    path: &'static [&'static str],
    pos: Option<(&'static str, bool)>,
    opts: &'static [Opt],
    run: fn(&Parsed<'_>) -> Result<()>,
}

/// Single-source definition for `command_spec`, completions, usage rendering, and dispatch.
pub(crate) struct LifecycleFamily {
    pub name: &'static str,
    pub summary: &'static str,
    pub subcommands: &'static [&'static str],
    verbs: &'static [Verb],
}

struct Parsed<'a> {
    family: &'static str,
    verb: &'static Verb,
    format: OutputFormat,
    conn: &'a ConnectionFlags,
    pos: Option<&'a str>,
    vals: [Option<&'a OsString>; MAX_OPTS],
    rules: Vec<IlmRule>,
}

impl<'a> Parsed<'a> {
    fn scope(&self) -> String {
        let p = self.verb.path;
        if p.len() == 2 {
            p.join(" ")
        } else {
            format!("{} {}", self.family, p[0])
        }
    }
    fn err(&self, item: &str) -> Error {
        Error::InvalidArgument(format!("{} requires {item}", self.scope()).into())
    }
    fn ctrl(&self) -> Result<ControllerClient> {
        self.conn.connect_controller()
    }
    fn out<T: serde::Serialize>(&self, v: &T) -> Result<()> {
        self.format.present(v)
    }
    fn pos(&self) -> Result<&'a str> {
        self.pos.ok_or_else(|| self.err("<arg>"))
    }
    fn val(&self, f: &str) -> Result<&'a OsString> {
        let i = self.verb.opts.iter().position(|o| o.0 == f);
        i.and_then(|i| self.vals[i]).ok_or_else(|| self.err(f))
    }
    fn str(&self, f: &str) -> Result<&'a str> {
        text(self.val(f)?)
    }
    fn path(&self, f: &str) -> Result<&'a Path> {
        Ok(Path::new(self.val(f)?))
    }
    fn num<T: FromStr>(&self, f: &str) -> Result<T>
    where
        T::Err: std::fmt::Display,
    {
        crate::number(self.val(f)?)
    }
}

fn parse_num<T: FromStr>(s: &str, label: &'static str) -> Result<T>
where
    T::Err: std::fmt::Display,
{
    s.parse().map_err(|e| Error::invalid_input(label, e))
}

impl Verb {
    fn validate_alts(&self, p: &Parsed<'_>) -> Result<()> {
        if !self.opts.iter().any(|o| o.3 >= 2) {
            return Ok(());
        }
        let first = |mask: fn(u8) -> bool| {
            self.opts
                .iter()
                .enumerate()
                .find(|(i, o)| mask(o.3) && p.vals[*i].is_some())
                .map(|(_, o)| o.0)
        };
        let scope = p.scope();
        match (first(|m| m == 2), first(|m| m >= 3)) {
            (Some(a), Some(b)) => {
                return Err(Error::InvalidArgument(
                    format!("{scope} cannot combine {a} with {b}").into(),
                ));
            }
            (None, None) => {
                let names = |g: u8| {
                    self.opts
                        .iter()
                        .filter(|o| o.3 == g)
                        .map(|o| o.0)
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                return Err(Error::InvalidArgument(
                    format!("{scope} requires one of ({}) or ({})", names(2), names(3)).into(),
                ));
            }
            _ => {}
        }
        if let Some(present) = first(|m| m == 4)
            && let Some((_, miss)) = self
                .opts
                .iter()
                .enumerate()
                .find(|(i, o)| o.3 == 4 && p.vals[*i].is_none())
        {
            return Err(Error::InvalidArgument(
                format!("{scope}: {present} requires {}", miss.0).into(),
            ));
        }
        Ok(())
    }
}

impl LifecycleFamily {
    fn usage_err(&self) -> Error {
        let mut out = String::from("Usage:");
        for v in self.verbs {
            let _ = write!(out, "\n  gamja {} {}", self.name, v.path.join(" "));
            if let Some((l, false)) = v.pos {
                let _ = write!(out, " {l}");
            }
            let grp = |out: &mut String, g: u8, sep: &str| {
                let mut first = true;
                for &(f, a, _, _, _) in v.opts.iter().filter(|x| x.3 == g) {
                    let sp = if a.is_empty() { "" } else { " " };
                    let _ = write!(out, "{}{f}{sp}{a}", if first { sep } else { " " });
                    first = false;
                }
                !first
            };
            let mut alt = false;
            for &(f, a, _, m, _) in v.opts {
                if m <= 1 {
                    let (l, r) = if m == 1 { (" ", "") } else { (" [", "]") };
                    let sp = if a.is_empty() { "" } else { " " };
                    let _ = write!(out, "{l}{f}{sp}{a}{r}");
                } else if !alt {
                    alt = true;
                    grp(&mut out, 2, " (");
                    grp(&mut out, 3, " | ");
                    if grp(&mut out, 4, " [") {
                        out.push(']');
                    }
                    out.push(')');
                }
            }
            if let Some((l, true)) = v.pos {
                let _ = write!(out, " {l}");
            }
        }
        Error::InvalidArgument(out.into())
    }

    pub(crate) fn run(
        &'static self,
        conn: &ConnectionFlags,
        args: &[OsString],
        format: OutputFormat,
    ) -> Result<()> {
        let Some(verb) = self
            .verbs
            .iter()
            .find(|v| args.len() >= v.path.len() && args.iter().zip(v.path).all(|(a, p)| a == *p))
        else {
            return Err(self.usage_err());
        };
        let rest = &args[verb.path.len()..];
        let (mut pos, flag_args) = match (verb.pos, rest) {
            (Some((_, false)), [h, t @ ..]) => (Some(text(h)?), t),
            (Some((_, false)), []) => return Err(self.usage_err()),
            _ => (None, rest),
        };
        let (mut vals, mut rules, mut cur) =
            ([None; MAX_OPTS], Vec::new(), ArgCursor::new(flag_args));
        while let Some(flag) = cur.next_flag()? {
            if let Some((i, o)) = verb.opts.iter().enumerate().find(|(_, o)| o.0 == flag) {
                vals[i] = Some(if matches!(o.2, Kind::Bool) {
                    &args[0]
                } else {
                    let raw = cur.next_os("").map_err(|_| {
                        Error::InvalidArgument(format!("{} requires {}", o.0, o.4).into())
                    })?;
                    match o.2 {
                        Kind::Str => _ = text(raw)?,
                        Kind::Rule => rules.push(parse_ilm_rule_spec(text(raw)?)?),
                        Kind::Check(f) => f(text(raw)?)?,
                        Kind::Bool | Kind::Path => {}
                    }
                    raw
                });
            } else if verb.pos.is_some_and(|(_, any)| any) && pos.is_none() {
                pos = Some(flag);
            } else {
                return Err(self.usage_err());
            }
        }
        let p = Parsed {
            family: self.name,
            verb,
            format,
            conn,
            pos,
            vals,
            rules,
        };
        let miss = verb
            .opts
            .iter()
            .enumerate()
            .find(|(i, o)| o.3 == 1 && p.vals[*i].is_none())
            .map(|(_, o)| o.0)
            .or_else(|| match verb.pos {
                Some((l, true)) if p.pos.is_none() => Some(l),
                _ => None,
            });
        if let Some(item) = miss {
            return Err(p.err(item));
        }
        verb.validate_alts(&p)?;
        (verb.run)(&p)
    }
}

const C_U64: Kind = Kind::Check(|s| parse_num::<u64>(s, "invalid numeric argument").map(|_| ()));
const C_USZ: Kind = Kind::Check(|s| parse_num::<usize>(s, "invalid numeric argument").map(|_| ()));
const C_U8: Kind = Kind::Check(|s| parse_num::<u8>(s, "invalid numeric argument").map(|_| ()));
const C_TIER: Kind = Kind::Check(|s| StorageTier::parse_str(s).map(|_| ()));
const C_PROT: Kind = Kind::Check(|s| parse_protection(s).map(|_| ()));

macro_rules! fam {
    ($id:ident = $name:literal, $sum:literal, subs: $subs:expr, [$($path:expr, $pos:expr, $opts:expr => $run:expr),+ $(,)?]) => {
        pub(crate) const $id: LifecycleFamily = LifecycleFamily {
            name: $name, summary: $sum, subcommands: $subs,
            verbs: &[$(Verb { path: $path, pos: $pos, opts: $opts, run: $run }),+],
        };
    };
}

fam!(BACKUP = "backup", "Run, verify, restore, or schedule backups", subs: &["run", "verify", "restore", "schedule"], [
    &["run"], None, &[
        ("--backup-dir", "<dir>", Kind::Path, 1, "a path"),
        ("--snapshot-id", "<id>", Kind::Str, 1, "an id"),
        ("--input", "<dir>", Kind::Path, 1, "a directory"),
        ("--base", "<base-id>", Kind::Str, 0, "a snapshot id"),
        ("--dataset-id", "<n>", C_U64, 0, "a u64"),
        ("--block-size", "<bytes>", C_USZ, 0, "bytes"),
    ] => cmd_backup_run,
    &["verify"], Some(("<snapshot-id>", true)), &[("--backup-dir", "<dir>", Kind::Path, 1, "a path")] => |p| {
        let r = IncrementalBackupEngine::open(p.path("--backup-dir")?, DEFAULT_BACKUP_BLOCK_SIZE)?.verify_backup(p.pos()?)?;
        p.out(&json!({ "snapshot_id": r.snapshot_id, "valid": true, "verified_snapshots": r.verified_snapshots, "verified_chunks": r.verified_chunks, "verified_bytes": r.verified_bytes }))
    },
    &["restore"], None, &[
        ("--backup-dir", "<dir>", Kind::Path, 1, "a path"),
        ("--snapshot-id", "<id>", Kind::Str, 2, "an id"),
        ("--timestamp-ms", "<ms>", C_U64, 3, "epoch ms"),
        ("--out", "<target-dir>", Kind::Path, 1, "a directory"),
    ] => cmd_backup_restore,
    &["schedule", "list"], None, &[] => |p| p.out(&p.ctrl()?.list_snapshot_schedules()?),
    &["schedule", "set"], None, &[
        ("--id", "<id>", Kind::Str, 1, "schedule_id"),
        ("--dataset", "<ds>", Kind::Str, 1, "name"),
        ("--interval-secs", "<n>", C_U64, 0, "seconds"),
        ("--keep-last", "<n>", C_USZ, 0, "count"),
        ("--max-age-secs", "<n>", C_U64, 0, "seconds"),
        ("--disabled", "", Kind::Bool, 0, ""),
    ] => cmd_backup_schedule_set,
]);

fam!(QUOTA = "quota", "List or set tenant capacity and rate quotas", subs: &["list", "set"], [
    &["list"], None, &[] => |p| p.out(&p.ctrl()?.list_tenant_quotas()?),
    &["set"], Some(("<tenant-id>", false)), &[
        ("--soft-bytes", "<n>", C_U64, 0, "bytes"),
        ("--hard-bytes", "<n>", C_U64, 1, "bytes"),
        ("--max-iops", "<n>", C_U64, 0, "rate"),
        ("--max-bandwidth-bps", "<n>", C_U64, 0, "bytes/sec"),
        ("--warn-at-pct", "<pct>", C_U8, 0, "0..=100"),
    ] => cmd_quota_set,
]);

fam!(ILM = "ilm", "List or set information lifecycle policies", subs: &["list", "set"], [
    &["list"], None, &[] => |p| p.out(&p.ctrl()?.list_ilm_policies()?),
    &["set"], Some(("<policy-id>", false)), &[
        ("--dataset", "<ds>", Kind::Str, 0, "name"),
        ("--rule", "<id>:<prefix>:cold=<days>[@<profile-id>[@<rev>]]|expire=<days> ...", Kind::Rule, 2, "spec"),
        ("--file", "<policy.json>", Kind::Path, 3, "JSON path"),
    ] => cmd_ilm_set,
]);

fam!(STORAGE_PROFILE = "storage-profile", "Manage revisioned disk-class storage profiles and bucket bindings", subs: &["list", "get", "set", "delete", "bind", "bindings"], [
    &["list"], None, &[] => |p| p.out(&p.ctrl()?.list_storage_profiles()?.iter().map(profile_view).collect::<Vec<_>>()),
    &["get"], Some(("<profile-id>", false)), &[] => |p| p.out(&profile_view(&p.ctrl()?.get_storage_profile(&StorageProfileGetRequest { profile_id: p.pos()?.to_owned() })?)),
    &["set"], Some(("<profile-id>", false)), &[
        ("--file", "<profile.json>", Kind::Path, 2, "JSON path"),
        ("--class", "<disk-class>", Kind::Str, 3, "a disk class"),
        ("--tier", "<hot|hybrid|cold>", C_TIER, 3, "hot|hybrid|cold"),
        ("--protection", "<adaptive|rf3|rs2+1|rf1>", C_PROT, 3, "scheme"),
        ("--ack-rf1-risk", "", Kind::Bool, 4, ""),
        ("--accepted-by", "<who>", Kind::Str, 4, "principal"),
        ("--expected-revision", "<n>", C_U64, 0, "a u64"),
    ] => cmd_profile_set,
    &["delete"], Some(("<profile-id>", false)), &[("--expected-revision", "<n>", C_U64, 1, "a u64")] => |p| {
        let req = StorageProfileDeleteRequest { profile_id: p.pos()?.to_owned(), expected_revision: p.num("--expected-revision")? };
        req.validate()?;
        p.ctrl()?.delete_storage_profile(&req)?;
        p.out(&json!({ "deleted": true, "profile_id": req.profile_id }))
    },
    &["bind"], None, &[
        ("--bucket", "<name>", Kind::Str, 1, "name"),
        ("--incarnation", "<dataset:rev>", Kind::Str, 1, "dataset:rev"),
        ("--dataset-id", "<n>", C_U64, 1, "a u64"),
        ("--profile", "<id>", Kind::Str, 1, "profile id"),
        ("--profile-revision", "<n>", C_U64, 1, "a u64"),
        ("--owner-generation", "<n>", C_U64, 0, "a u64"),
        ("--expected-binding-revision", "<n>", C_U64, 0, "a u64"),
    ] => cmd_profile_bind,
    &["bindings"], None, &[] => |p| p.out(&p.ctrl()?.list_bucket_profile_bindings()?),
]);

fn load_json<T: serde::de::DeserializeOwned>(path: &Path, label: &'static str) -> Result<T> {
    serde_json::from_slice(&model::fs::read_bounded(path, MAX_CONFIG_BYTES)?)
        .map_err(|e| Error::invalid_input(label, e))
}

fn profile_view(p: &StorageProfile) -> Value {
    json!({ "profile": p, "durability_at_ack_node_losses": p.durability_at_ack(), "rf1_warning": p.is_explicit_cold_rf1().then_some(COLD_RF1_RISK_STATEMENT) })
}

fn parse_protection(raw: &str) -> Result<StorageProtectionPolicy> {
    use StorageProtectionPolicy as P;
    match raw.to_ascii_lowercase().as_str() {
        "adaptive" => Ok(P::Adaptive),
        "rf3" => Ok(P::Replicated {
            factor: 3,
            write_quorum: 2,
        }),
        "rs2+1" | "rs(2,1)" => Ok(P::Erasure {
            scheme: contracts::replication::ErasureScheme::RS_2_1,
            write_quorum: 3,
        }),
        "rf1" => Ok(P::Replicated {
            factor: 1,
            write_quorum: 1,
        }),
        _ => Err(Error::InvalidArgument(
            format!("unsupported --protection '{raw}' (expected adaptive, rf3, rs2+1, or rf1)")
                .into(),
        )),
    }
}

fn cmd_backup_run(p: &Parsed<'_>) -> Result<()> {
    let ds = p.num("--dataset-id").unwrap_or(1);
    let bs = p.num("--block-size").unwrap_or(DEFAULT_BACKUP_BLOCK_SIZE);
    let eng = IncrementalBackupEngine::open(p.path("--backup-dir")?, bs)?;
    let objs = collect_backup_entries(p.path("--input")?)?
        .into_iter()
        .map(|e| {
            Ok(BackupObjectInput {
                dataset_id: ds,
                key: e.key,
                generation: 1,
                payload: BoundedFileReader::open(&e.path, MAX_BACKUP_OBJECT_BYTES)?,
            })
        });
    p.out(&eng.create_backup(
        p.str("--snapshot-id")?,
        p.str("--base").ok(),
        now_ms(),
        objs,
    )?)
}

fn cmd_backup_restore(p: &Parsed<'_>) -> Result<()> {
    let (backup_dir, out_dir) = (p.path("--backup-dir")?, p.path("--out")?);
    let target = if let Ok(id) = p.str("--snapshot-id") {
        PitrTarget::SnapshotId(id.to_owned())
    } else {
        PitrTarget::TimestampMs(p.num("--timestamp-ms")?)
    };
    let r = IncrementalBackupEngine::open(backup_dir, DEFAULT_BACKUP_BLOCK_SIZE)?.restore_pitr(
        target,
        |meta, stream| {
            let dst = out_dir.join(sanitize_relative_path(meta.key)?);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            model::fs::atomic_write_with(&dst, None, |file| {
                let mut w = BufWriter::new(file);
                stream.write_to(&mut w)?;
                w.flush()?;
                Ok(())
            })
        },
    )?;
    fs::create_dir_all(out_dir)?;
    p.out(&json!({ "snapshot_id": r.snapshot_id, "created_at_ms": r.created_at_ms, "restored_objects": r.restored_objects, "restored_bytes": r.restored_bytes, "out_dir": out_dir }))
}

fn cmd_backup_schedule_set(p: &Parsed<'_>) -> Result<()> {
    let sched = SnapshotSchedule {
        schedule_id: p.str("--id")?.to_owned(),
        dataset: p.str("--dataset")?.to_owned(),
        interval_secs: p.num("--interval-secs").unwrap_or(3600),
        keep_last: p.num("--keep-last").unwrap_or(7),
        max_age_secs: p.num("--max-age-secs").unwrap_or(604_800),
        enabled: p.val("--disabled").is_err(),
        last_run_ms: None,
    };
    sched.validate()?;
    p.out(&p.ctrl()?.upsert_snapshot_schedule(&sched)?)
}

fn cmd_quota_set(p: &Parsed<'_>) -> Result<()> {
    let (hard_bytes, warn_at_pct) = (
        p.num("--hard-bytes")?,
        p.num("--warn-at-pct").unwrap_or(80u8),
    );
    let quota = TenantQuota {
        tenant_id: p.pos()?.to_owned(),
        limits: QuotaRule {
            soft_bytes: p
                .num("--soft-bytes")
                .unwrap_or((hard_bytes / 100) * u64::from(warn_at_pct)),
            hard_bytes,
            max_iops: p.num("--max-iops").unwrap_or(10_000),
            max_bandwidth_bps: p.num("--max-bandwidth-bps").unwrap_or(512 * 1024 * 1024),
            warn_at_pct,
        },
    };
    quota.validate()?;
    p.out(&p.ctrl()?.upsert_tenant_quota(&quota)?)
}

fn cmd_ilm_set(p: &Parsed<'_>) -> Result<()> {
    let policy_id = p.pos()?.to_owned();
    let policy = if let Ok(path) = p.path("--file") {
        let mut loaded: IlmPolicy = load_json(path, "invalid ILM policy JSON")?;
        loaded.policy_id = policy_id;
        if let Ok(ds) = p.str("--dataset") {
            loaded.dataset = ds.to_owned();
        }
        loaded
    } else {
        IlmPolicy {
            policy_id,
            dataset: p.str("--dataset")?.to_owned(),
            rules: p.rules.clone(),
            updated_at_ms: now_ms(),
        }
    };
    policy.validate()?;
    p.out(&p.ctrl()?.upsert_ilm_policy(&policy)?)
}

fn cmd_profile_set(p: &Parsed<'_>) -> Result<()> {
    let (id, exp) = (
        p.pos()?.to_owned(),
        p.num::<u64>("--expected-revision").unwrap_or(0),
    );
    let profile = if let Ok(path) = p.path("--file") {
        let mut loaded: StorageProfile = load_json(path, "invalid storage profile JSON")?;
        loaded.profile_id = id;
        loaded
    } else {
        let rf1_risk_ack = p
            .str("--accepted-by")
            .ok()
            .map(|by| ColdRf1RiskAcknowledgement {
                acknowledged: true,
                accepted_by: by.into(),
                accepted_at_ms: Some(now_ms()),
            });
        StorageProfile {
            profile_id: id,
            revision: exp.saturating_add(1),
            disk_class: p.str("--class")?.to_owned(),
            required_tags: Default::default(),
            strict_tier: true,
            tier_role: StorageTier::parse_str(p.str("--tier")?)?,
            protection: p
                .str("--protection")
                .ok()
                .map(parse_protection)
                .transpose()?
                .unwrap_or_default(),
            rf1_risk_ack,
            min_distinct_nodes: None,
            updated_at_ms: now_ms(),
        }
    };
    let req = StorageProfileUpsertRequest {
        expected_revision: exp,
        profile,
    };
    req.validate()?;
    p.out(&profile_view(&p.ctrl()?.upsert_storage_profile(&req)?))
}

fn cmd_profile_bind(p: &Parsed<'_>) -> Result<()> {
    let expected_binding_revision = p.num::<u64>("--expected-binding-revision").unwrap_or(0);
    let binding = BucketProfileBinding {
        bucket_name: p.str("--bucket")?.to_owned(),
        bucket_incarnation: p.str("--incarnation")?.to_owned(),
        dataset_id: p.num("--dataset-id")?,
        owner_generation: p.num("--owner-generation").unwrap_or(0),
        profile_id: p.str("--profile")?.to_owned(),
        profile_revision: p.num("--profile-revision")?,
        binding_revision: expected_binding_revision.saturating_add(1),
        updated_at_ms: now_ms(),
    };
    let req = StorageProfileBindRequest {
        expected_binding_revision,
        binding,
    };
    req.validate()?;
    p.out(&p.ctrl()?.bind_bucket_storage_profile(&req)?)
}

pub fn run_upgrade(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, flag, ver] = args else {
        return Err(Error::InvalidArgument(UPGRADE_USAGE.into()));
    };
    if flag != "--target-version" {
        return Err(Error::InvalidArgument(UPGRADE_USAGE.into()));
    }
    let (target, ctrl) = (text(ver)?, conn.connect_controller()?);
    match text(sub)? {
        "plan" => format.present(&ctrl.upgrade_plan(target)?),
        "verify" => format.present(&ctrl.upgrade_verify(target)?),
        _ => Err(Error::InvalidArgument(UPGRADE_USAGE.into())),
    }
}

fn parse_ilm_rule_spec(spec: &str) -> Result<IlmRule> {
    let mut parts = spec.splitn(3, ':');
    let (Some(id), Some(prefix), Some(act)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::InvalidArgument(
            "ILM --rule must be <id>:<prefix>:cold=<days>[@<profile-id>[@<rev>]]|expire=<days>"
                .into(),
        ));
    };
    let action = if let Some(rest) = act.strip_prefix("cold=") {
        let mut seg = rest.splitn(3, '@');
        IlmAction::TransitionCold {
            after_days: parse_num(seg.next().unwrap_or_default(), "invalid cold days")?,
            target_profile_id: seg.next().filter(|s| !s.is_empty()).map(str::to_owned),
            target_profile_revision: seg
                .next()
                .filter(|s| !s.is_empty())
                .map(|r| parse_num(r, "invalid profile revision"))
                .transpose()?,
        }
    } else if let Some(raw) = act.strip_prefix("expire=") {
        IlmAction::Expire {
            after_days: parse_num(raw, "invalid expire days")?,
        }
    } else {
        return Err(Error::InvalidArgument(
            "ILM rule action must be cold=<days>[@<profile-id>[@<rev>]] or expire=<days>".into(),
        ));
    };
    let rule = IlmRule {
        id: id.into(),
        prefix: prefix.into(),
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
        let rem = (self.max_bytes as u64).saturating_sub(self.read_bytes);
        let to_read = buf
            .len()
            .min(usize::try_from(rem.saturating_add(1)).unwrap_or(buf.len()));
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
        let (path, ty) = (entry.path(), entry.file_type()?);
        if ty.is_dir() {
            visit_dir(root, &path, out)?;
        } else if ty.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| Error::invalid_input("invalid backup input path", e))?;
            out.push(BackupFileEntry {
                key: encode_backup_key(rel)?,
                path,
            });
        }
    }
    Ok(())
}

fn backup_component<'a>(raw: &'a OsStr, label: &str) -> Result<&'a str> {
    let s = raw
        .to_str()
        .ok_or_else(|| Error::InvalidArgument(format!("{label} is not valid UTF-8").into()))?;
    let mut comps = Path::new(s).components();
    if s.contains(['/', '\0'])
        || !matches!(comps.next(), Some(Component::Normal(p)) if p == raw)
        || comps.next().is_some()
    {
        return Err(Error::InvalidArgument(
            format!("{label} contains unsafe path component").into(),
        ));
    }
    Ok(s)
}

fn encode_backup_key(rel: &Path) -> Result<String> {
    let parts = rel
        .components()
        .map(|comp| match comp {
            Component::Normal(raw) => backup_component(raw, "backup input path"),
            _ => Err(Error::InvalidArgument(
                "backup input path contains unsafe path component".into(),
            )),
        })
        .collect::<Result<Vec<_>>>()?;
    if parts.is_empty() {
        return Err(Error::InvalidArgument("empty backup input path".into()));
    }
    Ok(parts.join("/"))
}

fn sanitize_relative_path(key: &str) -> Result<PathBuf> {
    if key.is_empty() {
        return Err(Error::InvalidArgument("empty restored object key".into()));
    }
    key.split('/')
        .map(|part| backup_component(OsStr::new(part), "restored object key"))
        .collect()
}
