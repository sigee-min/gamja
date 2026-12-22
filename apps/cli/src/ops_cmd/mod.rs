//! Operational DX commands: `top`, `events watch`, `hook`, `placement policy`, and `ask`.

mod ask;
mod events;
mod hooks;

pub use ask::run_ask;
pub use events::run_events;
pub use hooks::run_hook;

use crate::{
    ArgCursor,
    output::OutputFormat,
    remote::{ConnectionFlags, RemoteTarget},
    text,
};
use contracts::{
    events::EventSeverity,
    ops::{ClusterTelemetrySummary, RollupWindow},
};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{ffi::OsString, thread, time::Duration};

/// The CLI's one statement of the controller heartbeat's I/O rate gap.
const UNMEASURED_RATES: &str =
    "The controller does not measure I/O rates. Zeros in these fields do not mean idle.";
/// Cluster and node rates that heartbeats fill with zero placeholders.
const RATE_FIELDS: [&str; 6] = [
    "total_iops",
    "total_bandwidth_bps",
    "iops_read",
    "iops_write",
    "throughput_read_bps",
    "throughput_write_bps",
];

/// The one source decision: only the controller serves this type, rolled up from heartbeats, so
/// holding a summary settles it. No number is consulted.
pub(crate) fn heartbeat_rate_note(_: &ClusterTelemetrySummary) -> String {
    format!("{UNMEASURED_RATES} Fields: {}.", RATE_FIELDS.join(", "))
}

/// Words replace zero placeholders only; a rate that arrives non-zero is printed.
fn label_placeholders(row: &mut Value) {
    for field in RATE_FIELDS {
        if let Some(rate) = row.get_mut(field)
            && *rate == 0
        {
            *rate = "not measured".into();
        }
    }
}

pub fn run_top(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut window = RollupWindow::OneMin;
    let mut once = false;
    let mut interval_ms: u64 = 1000;
    let mut iterations: usize = 1;
    let mut has_iterations = false;
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--window" | "-w" => {
                window = cursor.next_parsed("--window requires 1m, 5m, or 1h", parse_window)?;
            }
            "--once" => once = true,
            "--interval-ms" => interval_ms = cursor.next_num("--interval-ms requires ms")?,
            "--iterations" => {
                iterations = cursor.next_num("--iterations requires a count")?;
                has_iterations = true;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "usage: gamja top [--window 1m|5m|1h] [--once] [--interval-ms <ms>] [--iterations <n>]".into(),
                ));
            }
        }
    }

    let max_iters = if once {
        1
    } else if has_iterations {
        iterations.max(1)
    } else {
        10
    };

    match conn.connect_target()? {
        RemoteTarget::Controller(ctrl) => {
            let mut noted = false;
            poll_repeat(max_iters, interval_ms, || {
                let summary = ctrl.cluster_telemetry(window)?;
                let note = heartbeat_rate_note(&summary);
                if format != OutputFormat::Table {
                    if !std::mem::replace(&mut noted, true) {
                        eprintln!("note: {note}");
                    }
                    return format.present(&summary);
                }
                let mut view = serde_json::to_value(&summary).map_err(Error::backend)?;
                label_placeholders(&mut view);
                let nodes = view["nodes"].as_array_mut().into_iter().flatten();
                nodes.for_each(label_placeholders);
                view["io_rates"] = note.into();
                format.present(&view)
            })
        }
        RemoteTarget::Agent(agent) => {
            use contracts::agent::AgentAdmin;
            poll_repeat(max_iters, interval_ms, || format.present(&agent.status()?))
        }
    }
}

pub fn run_placement(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    match args {
        [sub, rest @ ..] if sub == "policy" && rest.len() <= 1 => {
            let policy_id = rest.first().map(text).transpose()?;
            let ctrl = conn.connect_controller()?;
            let policy = ctrl.get_placement_policy(policy_id)?;
            let erasure = ctrl.get_erasure_status().ok();
            format.present(&json!({
                "policy": policy,
                "erasure_status": erasure,
            }))
        }
        _ => Err(Error::InvalidArgument(
            "usage: gamja placement policy [policy-id]".into(),
        )),
    }
}

pub(super) fn poll_repeat(
    max_iters: usize,
    interval_ms: u64,
    mut step: impl FnMut() -> Result<()>,
) -> Result<()> {
    let delay = Duration::from_millis(interval_ms.max(100));
    for iter in 0..max_iters {
        step()?;
        if iter + 1 < max_iters {
            // Synchronous CLI polling interval between repeated ops RPC calls.
            #[allow(clippy::disallowed_methods)]
            thread::sleep(delay);
        }
    }
    Ok(())
}

fn parse_window(raw: &str) -> Result<RollupWindow> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1m" => Ok(RollupWindow::OneMin),
        "5m" => Ok(RollupWindow::FiveMin),
        "1h" => Ok(RollupWindow::OneHour),
        _ => Err(Error::InvalidArgument(
            "invalid rollup window (expected 1m, 5m, or 1h)".into(),
        )),
    }
}

pub(super) fn parse_severity(raw: &str) -> Result<EventSeverity> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "info" => Ok(EventSeverity::Info),
        "warn" | "warning" => Ok(EventSeverity::Warning),
        "crit" | "critical" => Ok(EventSeverity::Critical),
        _ => Err(Error::InvalidArgument(
            "invalid severity (expected info, warning, or critical)".into(),
        )),
    }
}
