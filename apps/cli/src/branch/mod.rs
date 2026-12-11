//! COW Branch & Time-Travel CLI subcommands: `gamja branch {create, list, diff, merge, delete}`
//! directly over cluster mTLS `:7000` (`BranchClient` via `AgentPool`).

use crate::{ArgCursor, output::OutputFormat, remote::ConnectionFlags, text};
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchScope, CreateBranchReq, DeleteBranchReq, DiffBranchReq,
        MergeBranchReq, MergeStrategy,
    },
    branch_rpc::{BranchRpcReq, BranchRpcResp},
};
use model::{Error, Result};
use serde_json::json;
use std::ffi::OsString;

pub const BRANCH_USAGE: &str = "Usage:
  gamja branch create <branch-id> --scope <bucket|table|volume|namespace>:<target> [--parent <branch>] [--as-of <latest|gen:<n>|ts:<ms>|<ms>>] [--json]
  gamja branch list [--scope <bucket|table|volume|namespace>:<target>] [--json]
  gamja branch diff --source <branch> [--target <branch>] [--cursor <token>] [--limit <n>] [--json]
  gamja branch merge --source <branch> [--target <branch>] [--strategy fail-on-conflict|prefer-branch|prefer-main] [--merge-id <id>] [--json]
  gamja branch delete <branch-id> [--json]

Target Flags (Cluster mTLS):
  --controller <https://host:7443> --pki-dir <dir>   Discover cluster agents via controller mTLS
  --agent <host:port> --tls-dir <dir>                Connect directly to an agent :7000 over mTLS";

pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut sub_os: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());
    let mut top_json = false;
    for arg in args {
        let s = text(arg)?;
        if sub_os.is_none() && (s == "--help" || s == "-h" || s == "help") {
            println!("{BRANCH_USAGE}");
            return Ok(());
        }
        if sub_os.is_none() && s == "--json" {
            top_json = true;
            continue;
        }
        if sub_os.is_none() && !s.starts_with('-') {
            sub_os = Some(arg);
        } else {
            rest.push(arg.clone());
        }
    }
    let Some(sub) = sub_os else {
        println!("{BRANCH_USAGE}");
        return Ok(());
    };
    let sub_str = text(sub)?;
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{BRANCH_USAGE}");
        return Ok(());
    }
    let effective_fmt = if top_json { OutputFormat::Json } else { format };
    match sub_str {
        "create" => cmd_create(conn, &rest, effective_fmt),
        "list" => cmd_list(conn, &rest, effective_fmt),
        "diff" => cmd_diff(conn, &rest, effective_fmt),
        "merge" => cmd_merge(conn, &rest, effective_fmt),
        "delete" => cmd_delete(conn, &rest, effective_fmt),
        _ => Err(Error::InvalidArgument(BRANCH_USAGE.into())),
    }
}

fn unexpected_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected branch RPC reply (expected {expected})").into())
}

fn cmd_create(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut json_flag = false;
    let mut branch_id: Option<String> = None;
    let mut parent_branch: Option<String> = None;
    let mut scope_raw: Option<String> = None;
    let mut as_of_raw: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--scope" => scope_raw = Some(cursor.next_string("--scope requires <kind>:<target>")?),
            "--parent" => {
                parent_branch = Some(cursor.next_string("--parent requires a branch id")?);
            }
            "--as-of" => {
                as_of_raw =
                    Some(cursor.next_string("--as-of requires latest|gen:<n>|ts:<ms>|<ms>")?);
            }
            other if !other.starts_with('-') && branch_id.is_none() => {
                branch_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let branch_id = BranchId::parse(branch_id.ok_or(Error::InvalidArgument(
        "branch create requires <branch-id>".into(),
    ))?)?;
    let scope = parse_scope(scope_raw.as_deref().ok_or(Error::InvalidArgument(
        "branch create requires --scope <kind>:<target>".into(),
    ))?)?;
    let parent_branch = parent_branch.map(BranchId::parse).transpose()?;
    let as_of = as_of_raw.as_deref().map(parse_as_of).transpose()?;
    let req = CreateBranchReq {
        branch_id,
        parent_branch,
        scope,
        as_of,
        owner: None,
    };
    req.validate()?;

    let out_fmt = if json_flag {
        OutputFormat::Json
    } else {
        format
    };
    let client = conn.connect_agent_pool()?.branch_client()?;
    match client.call(&BranchRpcReq::CreateBranch(req))? {
        BranchRpcResp::CreatedBranch(branch) => out_fmt.present(&branch),
        _ => Err(unexpected_reply("CreatedBranch")),
    }
}

fn cmd_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut json_flag = false;
    let mut scope_raw: Option<String> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--scope" => scope_raw = Some(cursor.next_string("--scope requires <kind>:<target>")?),
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let scope = scope_raw.as_deref().map(parse_scope).transpose()?;
    let out_fmt = if json_flag {
        OutputFormat::Json
    } else {
        format
    };
    let client = conn.connect_agent_pool()?.branch_client()?;
    match client.call(&BranchRpcReq::ListBranches { scope })? {
        BranchRpcResp::Branches(branches) => out_fmt.present(&json!({ "branches": branches })),
        _ => Err(unexpected_reply("Branches")),
    }
}

fn cmd_diff(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut json_flag = false;
    let mut source: Option<String> = None;
    let mut target: Option<String> = None;
    let mut page_cursor: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--source" => source = Some(cursor.next_string("--source requires branch id")?),
            "--target" => target = Some(cursor.next_string("--target requires branch id")?),
            "--cursor" => page_cursor = Some(cursor.next_string("--cursor requires token")?),
            "--limit" => limit = Some(cursor.next_num("--limit requires count")?),
            other if !other.starts_with('-') => {
                if source.is_none() {
                    source = Some(other.to_owned());
                } else if target.is_none() {
                    target = Some(other.to_owned());
                } else {
                    return Err(Error::InvalidArgument(BRANCH_USAGE.into()));
                }
            }
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let req = DiffBranchReq {
        source_branch: BranchId::parse(source.ok_or(Error::InvalidArgument(
            "branch diff requires --source <branch>".into(),
        ))?)?,
        target_branch: match target {
            Some(t) => BranchId::parse(t)?,
            None => BranchId::main(),
        },
        cursor: page_cursor,
        limit,
    };
    req.validate()?;
    let out_fmt = if json_flag {
        OutputFormat::Json
    } else {
        format
    };
    let client = conn.connect_agent_pool()?.branch_client()?;
    match client.call(&BranchRpcReq::DiffBranches(req))? {
        BranchRpcResp::Diff(page) => out_fmt.present(&page),
        _ => Err(unexpected_reply("Diff")),
    }
}

fn cmd_merge(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut json_flag = false;
    let mut source: Option<String> = None;
    let mut target: Option<String> = None;
    let mut strategy = MergeStrategy::FailOnConflict;
    let mut merge_id: Option<String> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--source" => source = Some(cursor.next_string("--source requires branch id")?),
            "--target" => target = Some(cursor.next_string("--target requires branch id")?),
            "--strategy" => {
                strategy = cursor.next_parsed(
                    "--strategy requires fail-on-conflict|prefer-branch|prefer-main",
                    parse_strategy,
                )?;
            }
            "--merge-id" => merge_id = Some(cursor.next_string("--merge-id requires id")?),
            other if !other.starts_with('-') => {
                if source.is_none() {
                    source = Some(other.to_owned());
                } else if target.is_none() {
                    target = Some(other.to_owned());
                } else {
                    return Err(Error::InvalidArgument(BRANCH_USAGE.into()));
                }
            }
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let req = MergeBranchReq {
        source_branch: BranchId::parse(source.ok_or(Error::InvalidArgument(
            "branch merge requires --source <branch>".into(),
        ))?)?,
        target_branch: match target {
            Some(t) => BranchId::parse(t)?,
            None => BranchId::main(),
        },
        strategy,
        merge_id,
    };
    req.validate()?;
    let out_fmt = if json_flag {
        OutputFormat::Json
    } else {
        format
    };
    let client = conn.connect_agent_pool()?.branch_client()?;
    match client.call(&BranchRpcReq::MergeBranch(req))? {
        BranchRpcResp::Merge(report) => out_fmt.present(&report),
        _ => Err(unexpected_reply("Merge")),
    }
}

fn cmd_delete(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut json_flag = false;
    let mut branch_id: Option<String> = None;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            other if !other.starts_with('-') && branch_id.is_none() => {
                branch_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(BRANCH_USAGE.into())),
        }
    }
    let parsed_id = BranchId::parse(branch_id.ok_or(Error::InvalidArgument(
        "branch delete requires <branch-id>".into(),
    ))?)?;
    let req = DeleteBranchReq {
        branch_id: parsed_id.clone(),
    };
    req.validate()?;
    let out_fmt = if json_flag {
        OutputFormat::Json
    } else {
        format
    };
    let client = conn.connect_agent_pool()?.branch_client()?;
    match client.call(&BranchRpcReq::DeleteBranch(req))? {
        BranchRpcResp::Unit => out_fmt.present(&json!({
            "deleted": true,
            "branch_id": parsed_id,
        })),
        _ => Err(unexpected_reply("Unit")),
    }
}

pub fn parse_scope(raw: &str) -> Result<BranchScope> {
    let trimmed = raw.trim();
    let (kind, target) = trimmed.split_once(':').ok_or(Error::InvalidArgument(
        "scope must use <bucket|table|volume|namespace>:<target> format".into(),
    ))?;
    let scope = match kind.trim().to_ascii_lowercase().as_str() {
        "bucket" => BranchScope::Bucket(target.trim().to_owned()),
        "table" => BranchScope::Table(target.trim().to_owned()),
        "volume" => BranchScope::Volume(target.trim().to_owned()),
        "namespace" => BranchScope::Namespace(target.trim().to_owned()),
        _ => {
            return Err(Error::InvalidArgument(
                "scope kind must be bucket, table, volume, or namespace".into(),
            ));
        }
    };
    scope.validate()?;
    Ok(scope)
}

pub fn parse_strategy(raw: &str) -> Result<MergeStrategy> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "fail-on-conflict" | "fail_on_conflict" => Ok(MergeStrategy::FailOnConflict),
        "prefer-branch" | "prefer_branch" => Ok(MergeStrategy::PreferBranch),
        "prefer-main" | "prefer_main" => Ok(MergeStrategy::PreferMain),
        _ => Err(Error::InvalidArgument(
            "invalid merge strategy (expected fail-on-conflict, prefer-branch, or prefer-main)"
                .into(),
        )),
    }
}

pub fn parse_as_of(raw: &str) -> Result<AsOfPoint> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("latest") {
        return Ok(AsOfPoint::Latest);
    }
    if let Some(gen_str) = trimmed.strip_prefix("gen:") {
        let g = gen_str
            .parse::<u64>()
            .map_err(|e| Error::invalid_input("invalid gen:<n> as-of value", e))?;
        return Ok(AsOfPoint::Generation(g));
    }
    let ts_str = trimmed.strip_prefix("ts:").unwrap_or(trimmed);
    let ts = ts_str.parse::<u64>().map_err(|e| {
        Error::invalid_input(
            "invalid as-of value (expected latest, gen:<n>, ts:<ms>, or <ms>)",
            e,
        )
    })?;
    Ok(AsOfPoint::TimestampMs(ts))
}
