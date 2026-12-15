//! Unified View Projection CLI subcommands: `gamja mount {create, list, delete}`
//! directly over cluster mTLS `:7000` (`ProjectionClient` via `AgentPool`).

use crate::{ArgCursor, output::OutputFormat, remote::ConnectionFlags, text};
use contracts::{
    branch::BranchId,
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
        ProjectionMode, ProjectionRbacScope, ProjectionSource, validate_export_path,
    },
};
use model::{Error, Result};
use serde_json::json;
use std::ffi::OsString;

pub const MOUNT_USAGE: &str = "Usage:
  gamja mount create --id <id> --source <s3://bucket[/prefix]|oci://repo:tag> --export <path> [--mode ro|cow] [--branch <branch>] [--owner <principal>] [--json]
  gamja mount list [--source-kind s3_bucket|oci_repository_tag] [--json]
  gamja mount delete <id> [--json]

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
            println!("{MOUNT_USAGE}");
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
        println!("{MOUNT_USAGE}");
        return Ok(());
    };
    let sub_str = text(sub)?;
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{MOUNT_USAGE}");
        return Ok(());
    }
    let effective_fmt = if top_json { OutputFormat::Json } else { format };
    match sub_str {
        "create" => cmd_create(conn, &rest, effective_fmt),
        "list" => cmd_list(conn, &rest, effective_fmt),
        "delete" => cmd_delete(conn, &rest, effective_fmt),
        _ => Err(Error::InvalidArgument(MOUNT_USAGE.into())),
    }
}

fn unexpected_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected projection RPC reply (expected {expected})").into())
}

fn cmd_create(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut json_flag = false;
    let mut id_raw: Option<String> = None;
    let mut source_raw: Option<String> = None;
    let mut export_raw: Option<String> = None;
    let mut mode_raw: Option<String> = None;
    let mut branch_raw: Option<String> = None;
    let mut owner_raw: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--id" => id_raw = Some(cursor.next_string("--id requires a projection id")?),
            "--source" => {
                source_raw = Some(cursor.next_string(
                    "--source requires s3://<bucket>[/<prefix>] or oci://<repo>:<tag>",
                )?);
            }
            "--export" => {
                export_raw = Some(cursor.next_string("--export requires an export path")?);
            }
            "--mode" => mode_raw = Some(cursor.next_string("--mode requires ro or cow")?),
            "--branch" => branch_raw = Some(cursor.next_string("--branch requires a branch id")?),
            "--owner" => owner_raw = Some(cursor.next_string("--owner requires a principal")?),
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(MOUNT_USAGE.into())),
        }
    }

    let projection_id = ProjectionId::parse(id_raw.ok_or(Error::InvalidArgument(
        "mount create requires --id <id>".into(),
    ))?)?;
    let source = parse_projection_source(source_raw.as_deref().ok_or(Error::InvalidArgument(
        "mount create requires --source <s3://...|oci://...>".into(),
    ))?)?;
    let export_path = export_raw.ok_or(Error::InvalidArgument(
        "mount create requires --export <path>".into(),
    ))?;
    validate_export_path(&export_path)?;

    let mode = resolve_mode(&projection_id, mode_raw.as_deref(), branch_raw.as_deref())?;
    let owner_principal = owner_raw.unwrap_or_else(|| conn.operator_actor());
    let req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id,
        export_path,
        source,
        mode,
        rbac: ProjectionRbacScope {
            owner_principal,
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    });
    req.validate()?;

    let out_fmt = if json_flag {
        OutputFormat::Json
    } else {
        format
    };
    let client = conn.connect_agent_pool()?.projection_client()?;
    let request = match &req.spec.mode {
        ProjectionMode::ReadOnly => ProjectionRpcReq::Create(Box::new(req)),
        ProjectionMode::CowBranchOverlay { branch_id } => {
            let ProjectionRpcResp::Origin(Some(proof)) =
                client.call(&ProjectionRpcReq::Origin(branch_id.clone()))?
            else {
                return Err(unexpected_reply("Origin"));
            };
            ProjectionRpcReq::CreateOverlay(Box::new(req), proof)
        }
    };
    match client.call(&request)? {
        ProjectionRpcResp::Create(proj) => out_fmt.present(&proj),
        _ => Err(unexpected_reply("Create")),
    }
}

fn cmd_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut json_flag = false;
    let mut source_kind: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--source-kind" => {
                let raw =
                    cursor.next_string("--source-kind requires s3_bucket|oci_repository_tag")?;
                source_kind = Some(normalize_source_kind(&raw)?);
            }
            _ => return Err(Error::InvalidArgument(MOUNT_USAGE.into())),
        }
    }

    let out_fmt = if json_flag {
        OutputFormat::Json
    } else {
        format
    };
    let client = conn.connect_agent_pool()?.projection_client()?;
    match client.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(mut projections) => {
            if let Some(kind) = source_kind.as_deref() {
                projections.retain(|p| match kind {
                    "s3_bucket" => matches!(p.source, ProjectionSource::S3Bucket { .. }),
                    "oci_repository_tag" => {
                        matches!(p.source, ProjectionSource::OciRepositoryTag { .. })
                    }
                    _ => true,
                });
            }
            out_fmt.present(&json!({ "projections": projections }))
        }
        _ => Err(unexpected_reply("List")),
    }
}

fn cmd_delete(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut json_flag = false;
    let mut id_raw: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => json_flag = true,
            "--id" => id_raw = Some(cursor.next_string("--id requires a projection id")?),
            other if !other.starts_with('-') && id_raw.is_none() => {
                id_raw = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(MOUNT_USAGE.into())),
        }
    }

    let projection_id = ProjectionId::parse(
        id_raw.ok_or(Error::InvalidArgument("mount delete requires <id>".into()))?,
    )?;
    let req = DeleteProjectionReq {
        projection_id: projection_id.clone(),
    };
    req.validate()?;

    let out_fmt = if json_flag {
        OutputFormat::Json
    } else {
        format
    };
    let client = conn.connect_agent_pool()?.projection_client()?;
    let ProjectionRpcResp::Inspect(Some(mounted)) =
        client.call(&ProjectionRpcReq::Inspect(projection_id.clone()))?
    else {
        return Err(unexpected_reply("Inspect"));
    };
    match client.call(&ProjectionRpcReq::DeleteBound(req, mounted.incarnation))? {
        ProjectionRpcResp::Unit => out_fmt.present(&json!({
            "deleted": true,
            "projection_id": projection_id.as_str(),
        })),
        _ => Err(unexpected_reply("Unit")),
    }
}

fn parse_projection_source(raw: &str) -> Result<ProjectionSource> {
    let trimmed = raw.trim();
    let src = if let Some(rest) = trimmed.strip_prefix("s3://") {
        let (bucket, prefix) = match rest.split_once('/') {
            Some((b, p)) => (b, p),
            None => (rest, ""),
        };
        ProjectionSource::S3Bucket {
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
        }
    } else if let Some(rest) = trimmed.strip_prefix("oci://") {
        let (repository, reference) = if let Some((r, digest)) = rest.split_once('@') {
            (r, digest)
        } else if let Some((r, tag)) = rest.rsplit_once(':') {
            (r, tag)
        } else {
            return Err(Error::InvalidArgument(
                "oci:// source must include tag or digest (oci://<repo>:<tag>)".into(),
            ));
        };
        ProjectionSource::OciRepositoryTag {
            repository: repository.to_owned(),
            reference: reference.to_owned(),
        }
    } else {
        return Err(Error::InvalidArgument(
            "--source must start with s3:// or oci://".into(),
        ));
    };
    src.validate()?;
    Ok(src)
}

fn resolve_mode(
    projection_id: &ProjectionId,
    mode_raw: Option<&str>,
    branch_raw: Option<&str>,
) -> Result<ProjectionMode> {
    let parsed_mode = mode_raw.map(|s| s.trim().to_ascii_lowercase());
    match (parsed_mode.as_deref(), branch_raw) {
        (None | Some("ro" | "read_only" | "read-only"), None) => Ok(ProjectionMode::ReadOnly),
        (Some("ro" | "read_only" | "read-only"), Some(_)) => Err(Error::InvalidArgument(
            "--branch cannot be specified when --mode ro".into(),
        )),
        (None | Some("cow" | "cow_branch_overlay" | "cow-branch-overlay"), Some(branch)) => {
            let branch_id = BranchId::parse(branch)?;
            let mode = ProjectionMode::CowBranchOverlay { branch_id };
            mode.validate()?;
            Ok(mode)
        }
        (Some("cow" | "cow_branch_overlay" | "cow-branch-overlay"), None) => {
            let branch_id = BranchId::parse(format!("proj/{projection_id}"))?;
            let mode = ProjectionMode::CowBranchOverlay { branch_id };
            mode.validate()?;
            Ok(mode)
        }
        (Some(_), _) => Err(Error::InvalidArgument("--mode must be ro or cow".into())),
    }
}

fn normalize_source_kind(raw: &str) -> Result<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "s3" | "s3_bucket" => Ok("s3_bucket".to_owned()),
        "oci" | "oci_repository_tag" => Ok("oci_repository_tag".to_owned()),
        _ => Err(Error::InvalidArgument(
            "--source-kind must be s3_bucket or oci_repository_tag".into(),
        )),
    }
}
