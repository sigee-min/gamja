//! Unified View Projection CLI subcommands: `gamja mount {create, list, delete}`
//! directly over cluster mTLS `:7000` (`ProjectionClient` via `AgentPool`).

use crate::{ArgCursor, extract_subcommand, output::OutputFormat, remote::ConnectionFlags};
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
    let Some((sub_str, rest, effective_fmt)) = extract_subcommand(args, MOUNT_USAGE, format)?
    else {
        return Ok(());
    };
    match sub_str.as_str() {
        "create" => cmd_create(conn, &rest, effective_fmt),
        "list" => cmd_list(conn, &rest, effective_fmt),
        "delete" => cmd_delete(conn, &rest, effective_fmt),
        _ => Err(Error::InvalidArgument(MOUNT_USAGE.into())),
    }
}

fn unexpected_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected projection RPC reply (expected {expected})").into())
}

fn consume_id<'a>(
    flag: &'a str,
    cursor: &mut ArgCursor<'a>,
    id: &mut Option<&'a str>,
) -> Result<()> {
    match flag {
        "--id" => *id = Some(cursor.next_str("--id requires a projection id")?),
        other if !other.starts_with('-') && id.is_none() => *id = Some(other),
        _ => return Err(Error::InvalidArgument(MOUNT_USAGE.into())),
    }
    Ok(())
}

fn cmd_create(conn: &ConnectionFlags, args: &[OsString], mut format: OutputFormat) -> Result<()> {
    let mut id_raw: Option<&str> = None;
    let mut source_raw: Option<&str> = None;
    let mut export_raw: Option<&str> = None;
    let mut mode_raw: Option<&str> = None;
    let mut branch_raw: Option<&str> = None;
    let mut owner_raw: Option<&str> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => format = OutputFormat::Json,
            "--source" => {
                source_raw = Some(cursor.next_str(
                    "--source requires s3://<bucket>[/<prefix>] or oci://<repo>:<tag>",
                )?);
            }
            "--export" => {
                export_raw = Some(cursor.next_str("--export requires an export path")?);
            }
            "--mode" => mode_raw = Some(cursor.next_str("--mode requires ro or cow")?),
            "--branch" => branch_raw = Some(cursor.next_str("--branch requires a branch id")?),
            "--owner" => owner_raw = Some(cursor.next_str("--owner requires a principal")?),
            other => consume_id(other, &mut cursor, &mut id_raw)?,
        }
    }

    let projection_id = ProjectionId::parse(id_raw.ok_or(Error::InvalidArgument(
        "mount create requires --id <id>".into(),
    ))?)?;
    let source = parse_projection_source(source_raw.ok_or(Error::InvalidArgument(
        "mount create requires --source <s3://...|oci://...>".into(),
    ))?)?;
    let export_path = export_raw.ok_or(Error::InvalidArgument(
        "mount create requires --export <path>".into(),
    ))?;
    validate_export_path(export_path)?;

    let mode = resolve_mode(&projection_id, mode_raw, branch_raw)?;
    let owner_principal = owner_raw.map_or_else(|| conn.operator_actor(), str::to_owned);
    let req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id,
        export_path: export_path.to_owned(),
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
        ProjectionRpcResp::Create(proj) => format.present(&proj),
        _ => Err(unexpected_reply("Create")),
    }
}

fn cmd_list(conn: &ConnectionFlags, args: &[OsString], mut format: OutputFormat) -> Result<()> {
    let mut source_kind: Option<&'static str> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => format = OutputFormat::Json,
            "--source-kind" => {
                let raw = cursor.next_str("--source-kind requires s3_bucket|oci_repository_tag")?;
                source_kind = Some(normalize_source_kind(raw)?);
            }
            _ => return Err(Error::InvalidArgument(MOUNT_USAGE.into())),
        }
    }

    let client = conn.connect_agent_pool()?.projection_client()?;
    match client.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(mut projections) => {
            if let Some(kind) = source_kind {
                projections.retain(|p| p.source.kind_str() == kind);
            }
            format.present(&json!({ "projections": projections }))
        }
        _ => Err(unexpected_reply("List")),
    }
}

fn cmd_delete(conn: &ConnectionFlags, args: &[OsString], mut format: OutputFormat) -> Result<()> {
    let mut id_raw: Option<&str> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--json" => format = OutputFormat::Json,
            other => consume_id(other, &mut cursor, &mut id_raw)?,
        }
    }

    let projection_id = ProjectionId::parse(
        id_raw.ok_or(Error::InvalidArgument("mount delete requires <id>".into()))?,
    )?;
    let req = DeleteProjectionReq {
        projection_id: projection_id.clone(),
    };
    req.validate()?;

    let client = conn.connect_agent_pool()?.projection_client()?;
    let ProjectionRpcResp::Inspect(Some(mounted)) =
        client.call(&ProjectionRpcReq::Inspect(projection_id.clone()))?
    else {
        return Err(unexpected_reply("Inspect"));
    };
    match client.call(&ProjectionRpcReq::DeleteBound(req, mounted.incarnation))? {
        ProjectionRpcResp::Unit => format.present(&json!({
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
        let (parent, leaf) = rest.split_at(rest.rfind('/').map_or(0, |i| i + 1));
        let (name, reference) = if let Some((n, digest)) = leaf.split_once('@') {
            (n, digest)
        } else if let Some((n, tag)) = leaf.rsplit_once(':') {
            (n, tag)
        } else {
            return Err(Error::InvalidArgument(
                "oci:// source must include tag or digest (oci://<repo>:<tag>)".into(),
            ));
        };
        if name.is_empty()
            || name.contains(':')
            || reference.contains('@')
            || parent.contains('@')
            || parent.split_once('/').is_some_and(|(_, p)| p.contains(':'))
        {
            return Err(Error::InvalidArgument(
                "invalid OCI projection repository or reference".into(),
            ));
        }
        ProjectionSource::OciRepositoryTag {
            repository: format!("{parent}{name}"),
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

fn normalize_source_kind(raw: &str) -> Result<&'static str> {
    match raw.trim() {
        s if s.eq_ignore_ascii_case("s3") || s.eq_ignore_ascii_case("s3_bucket") => Ok("s3_bucket"),
        s if s.eq_ignore_ascii_case("oci") || s.eq_ignore_ascii_case("oci_repository_tag") => {
            Ok("oci_repository_tag")
        }
        _ => Err(Error::InvalidArgument(
            "--source-kind must be s3_bucket or oci_repository_tag".into(),
        )),
    }
}
