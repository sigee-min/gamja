//! Storage device bootstrap, header probing, and live `:7000` mTLS `AgentAdmin` maintenance (`gamja storage ...`).
//!
//! Offline single-process pool ownership (`OfflinePool`) has been hard-cut removed: all live
//! operational maintenance (`status`, `gc`, `inspect-stripes`, `join-*`, `grow-*`, `replace-device`,
//! `remove-device`, `drain`) routes through a running `gamja-agent` `:7000` mTLS `AgentAdmin` RPC.

mod config;
mod ops;

pub use ops::inspect_devices;

use crate::number;
use contracts::agent::DeviceOpRequest;
use model::{Error, Result};
use ops::{
    dispatch_live_device_op, dispatch_live_gc, dispatch_live_status, dispatch_live_stripes,
    parse_format_device, run_block,
};
use std::{ffi::OsString, path::Path};
use volume::Limits;

pub(super) const USAGE: &str = "Usage:
  gamja storage create-image <NEW-image> <capacity-bytes>
  gamja storage format-device <Linux-block-device> --destroy-existing-data [--require-blank-device]
  gamja storage inspect-devices <config.toml>
  gamja storage status | info                                                (via GAMJA_AGENT :7000 mTLS)
  gamja storage inspect-stripes                                              (via GAMJA_AGENT :7000 mTLS)
  gamja storage gc [--dry-run] [--mark-timeout-ms <ms>]                      (via GAMJA_AGENT :7000 mTLS)
  gamja storage join-image <candidate-index> <capacity-bytes>                (via GAMJA_AGENT :7000 mTLS)
  gamja storage join-device <candidate-index> --destroy-existing-data        (via GAMJA_AGENT :7000 mTLS)
  gamja storage grow-image <device-id> <capacity-bytes>                      (via GAMJA_AGENT :7000 mTLS)
  gamja storage grow-device <device-id>                                      (via GAMJA_AGENT :7000 mTLS)
  gamja storage replace-device <device-id> <candidate-index> [capacity]      (via GAMJA_AGENT :7000 mTLS)
  gamja storage remove-device <device-id>                                    (via GAMJA_AGENT :7000 mTLS)
  gamja storage drain [device-id] [timeout-ms]                               (via GAMJA_AGENT :7000 mTLS)
  gamja storage block peer-writer <certificate.pem>";

/// Dispatch `gamja storage ...` subcommands.
pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [] => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd] if cmd == "help" || cmd == "--help" || cmd == "-h" => {
            println!("{USAGE}");
            Ok(())
        }
        [cmd, rest @ ..] if cmd == "block" => run_block(rest),
        [cmd, path, capacity] if cmd == "create-image" => run_create_image(path, capacity),
        [cmd, path, rest @ ..] if cmd == "format-device" && !rest.is_empty() => {
            run_format_device(path, rest)
        }
        [cmd, config] if cmd == "inspect-devices" => {
            println!("{}", inspect_devices(Path::new(config))?);
            Ok(())
        }
        [cmd] if cmd == "status" || cmd == "info" => dispatch_live_status(),
        [cmd] if cmd == "inspect-stripes" => dispatch_live_stripes(),
        [cmd, rest @ ..] if cmd == "gc" || cmd == "gc-physical" => dispatch_live_gc(rest),
        [cmd, candidate, capacity] if cmd == "join-image" => dispatch_live_device_op(
            "join-image",
            DeviceOpRequest::Join {
                candidate: number(candidate)?,
                capacity_bytes: Some(number(capacity)?),
            },
        ),
        [cmd, candidate, confirm]
            if cmd == "join-device" && confirm == "--destroy-existing-data" =>
        {
            dispatch_live_device_op(
                "join-device",
                DeviceOpRequest::Join {
                    candidate: number(candidate)?,
                    capacity_bytes: None,
                },
            )
        }
        [cmd, device, capacity] if cmd == "grow-image" => dispatch_live_device_op(
            "grow-image",
            DeviceOpRequest::Grow {
                device: number(device)?,
                capacity_bytes: Some(number(capacity)?),
            },
        ),
        [cmd, device] if cmd == "grow-device" => dispatch_live_device_op(
            "grow-device",
            DeviceOpRequest::Grow {
                device: number(device)?,
                capacity_bytes: None,
            },
        ),
        [cmd, device, candidate, rest @ ..] if cmd == "replace-device" && rest.len() <= 1 => {
            dispatch_live_device_op(
                "replace-device",
                DeviceOpRequest::Replace {
                    device: number(device)?,
                    candidate: number(candidate)?,
                    capacity_bytes: rest.first().map(number).transpose()?,
                },
            )
        }
        [cmd, device] if cmd == "remove-device" => dispatch_live_device_op(
            "remove-device",
            DeviceOpRequest::Remove {
                device: number(device)?,
            },
        ),
        [cmd, rest @ ..] if cmd == "drain" && rest.len() <= 2 => dispatch_live_device_op(
            "drain",
            DeviceOpRequest::Drain {
                device: rest.first().map(number).transpose()?,
                timeout_ms: rest.get(1).map(number).transpose()?,
            },
        ),
        _ => Err(Error::InvalidArgument(USAGE.into())),
    }
}

fn run_create_image(path: &OsString, capacity: &OsString) -> Result<()> {
    let pool = pool::Pool::create_image(Path::new(path), number(capacity)?, Limits::default())
        .map_err(|err| match err {
            Error::OutcomeUnknown(_) => err,
            _ => Error::backend_message(format!("image creation failed before publication: {err}")),
        })?;
    let stats = pool.stats().map_err(|err| {
        Error::backend_message(format!("image published but statistics unavailable: {err}"))
    })?;
    println!("{stats:?}");
    Ok(())
}

fn run_format_device(path: &OsString, rest: &[OsString]) -> Result<()> {
    let require_blank = parse_format_device(rest)?;
    let pool = if require_blank {
        pool::Pool::format_device_if_blank(Path::new(path), Limits::default())?
    } else {
        pool::Pool::format_device(Path::new(path), Limits::default())?
    };
    println!("{:?}", pool.stats()?);
    Ok(())
}
