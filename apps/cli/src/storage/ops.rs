//! Hardware device header inspection and live `:7000` mTLS `AgentAdmin` storage operations.

use super::{USAGE, config::DeviceConfig};
use crate::{
    ArgCursor, HARD_CUT_SERVE_ERROR, encode_hex,
    output::{env_non_empty, to_pretty_json},
    remote::connect_direct_agent,
    text,
};
use contracts::agent::{AgentAdmin, DeviceOpRequest, OnlineGcRequest};
use model::{Error, Result, env as gamja_env};
use serde::Serialize;
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};
use volume::{
    device::{DeviceProbe, inspect_device},
    format::transition::Phase,
};

fn run_live_op<T: Serialize>(
    op_name: &str,
    run: impl FnOnce(&transport::AgentClient) -> Result<T>,
) -> Result<()> {
    let raw_addr = env_non_empty(gamja_env::AGENT).ok_or_else(|| {
        Error::InvalidArgument(
            format!(
                "live `gamja storage {op_name}` requires GAMJA_AGENT=<host:port> over :7000 mTLS"
            )
            .into(),
        )
    })?;
    let addr = raw_addr
        .parse()
        .map_err(|e| Error::invalid_input("invalid GAMJA_AGENT socket address", e))?;
    let dir = env_non_empty(gamja_env::TLS_DIR)
        .or_else(|| env_non_empty(gamja_env::PKI_DIR))
        .ok_or_else(|| {
            Error::InvalidArgument(
                format!(
                    "`gamja storage {op_name}` over GAMJA_AGENT requires GAMJA_TLS_DIR or GAMJA_PKI_DIR mTLS certificates"
                )
                .into(),
            )
        })?;
    let client = connect_direct_agent(addr, Path::new(&dir))?;
    println!("{}", to_pretty_json(&run(&client)?)?);
    Ok(())
}

pub(super) fn dispatch_live_status() -> Result<()> {
    run_live_op("status", |c| c.status())
}

pub(super) fn dispatch_live_stripes() -> Result<()> {
    run_live_op("inspect-stripes", |c| c.replication_status())
}

pub(super) fn dispatch_live_gc(rest: &[OsString]) -> Result<()> {
    let mut request = OnlineGcRequest::default();
    let mut cursor = ArgCursor::new(rest);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--dry-run" => request.dry_run = true,
            "--mark-timeout-ms" => request.mark_timeout_ms = cursor.next_num(USAGE)?,
            _ => return Err(Error::InvalidArgument(USAGE.into())),
        }
    }
    request.validate()?;
    run_live_op("gc", |c| c.trigger_online_gc(request))
}

pub(super) fn dispatch_live_device_op(op_name: &str, request: DeviceOpRequest) -> Result<()> {
    run_live_op(op_name, |c| c.device_op(request))
}

pub(super) fn parse_format_device(rest: &[OsString]) -> Result<bool> {
    let mut destroy = false;
    let mut require_blank = false;
    for arg in rest {
        match text(arg)? {
            "--destroy-existing-data" => {
                if destroy {
                    return Err(Error::InvalidArgument(USAGE.into()));
                }
                destroy = true;
            }
            "--require-blank-device" => {
                if require_blank {
                    return Err(Error::InvalidArgument(USAGE.into()));
                }
                require_blank = true;
            }
            _ => return Err(Error::InvalidArgument(USAGE.into())),
        }
    }
    if !destroy {
        return Err(Error::InvalidArgument(USAGE.into()));
    }
    Ok(require_blank)
}

fn classify_candidate(path: &Path, group: Option<[u8; 16]>) -> &'static str {
    match inspect_device(path) {
        Ok(DeviceProbe::Missing) => "new_image_path",
        Ok(DeviceProbe::Header(header)) => {
            if group.is_some_and(|id| id != header.group) {
                "foreign_pool"
            } else {
                "matching_member"
            }
        }
        Ok(DeviceProbe::Transition(Phase::RetiredSource)) => "retired",
        Ok(DeviceProbe::Transition(_)) => "pending_transfer",
        Ok(DeviceProbe::Nonblank) => "nonblank",
        Ok(DeviceProbe::Unverified { raw: true }) => "unverified_device",
        Ok(DeviceProbe::Unverified { raw: false }) => "unverified_image",
        Ok(DeviceProbe::Unsupported) | Err(_) => "unavailable",
    }
}

/// Inspect configured pool member device headers and join candidates, returning a JSON report.
pub fn inspect_devices(config_path: &Path) -> Result<String> {
    let cfg = DeviceConfig::read(config_path)?;
    let expected = cfg.expected_group()?;
    let mut discovered_group = expected;
    let mut resolved = Vec::new();
    for path in &cfg.devices {
        if let Ok(DeviceProbe::Header(hdr)) = inspect_device(path) {
            if discovered_group.is_none() {
                discovered_group = Some(hdr.group);
            }
            if discovered_group == Some(hdr.group) {
                resolved.push(path.clone());
            }
        }
    }
    let all_paths = cfg.inspection_paths();
    let candidates: Vec<_> = all_paths
        .iter()
        .map(|path| {
            serde_json::json!({
                "path": path.to_string_lossy(),
                "state": classify_candidate(path, discovered_group),
            })
        })
        .collect();
    to_pretty_json(&serde_json::json!({
        "pool_id": discovered_group.map(|id| encode_hex(&id)),
        "resolved_members": if resolved.is_empty() { None } else { Some(&resolved) },
        "candidates": candidates,
        "unapproved_devices": discover_linux_devices(&all_paths),
    }))
}

fn discover_linux_devices(known: &[PathBuf]) -> Vec<String> {
    #[cfg(target_os = "linux")]
    {
        let known_set: std::collections::BTreeSet<_> = known
            .iter()
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
            .collect();
        let Ok(devices) = std::fs::read_dir("/sys/block") else {
            return Vec::new();
        };
        let mut paths: Vec<_> = devices
            .flatten()
            .filter(|entry| entry.path().join("device").exists())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| {
                name.len() <= 249
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            })
            .map(|name| format!("/dev/{name}"))
            .filter(|path| !known_set.contains(Path::new(path)))
            .take(32)
            .collect();
        paths.sort_unstable();
        paths
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = known;
        Vec::new()
    }
}

pub(super) fn run_block(args: &[OsString]) -> Result<()> {
    match args {
        [cmd, ..] if cmd == "serve" => Err(Error::InvalidArgument(HARD_CUT_SERVE_ERROR.into())),
        [cmd, certificate] if cmd == "peer-writer" => {
            let cert = model::fs::read_bounded(
                Path::new(certificate),
                contracts::validation::MAX_PEM_BYTES,
            )?;
            let id = pki::peer_writer_identity(&cert)?;
            println!("{}", encode_hex(&id));
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja storage block peer-writer <certificate.pem> (live block volumes are managed via gamja-csi / :7000 mTLS BlockAdmin)".into(),
        )),
    }
}
