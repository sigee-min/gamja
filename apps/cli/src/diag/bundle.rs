use super::{build_doctor_report, build_preflight_report, collect_host_info, now_ms};
use crate::{context::ContextsFile, ops_cmd::heartbeat_rate_note, remote::ConnectionFlags};
use contracts::{ops::RollupWindow, validation::MAX_CONFIG_BYTES};
use model::{Error, Result};
use pool::{TELEMETRY_RING_CAPACITY_BYTES, TelemetryRingBuffer};
use serde::Serialize;
use std::{
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};

const USTAR_BLOCK: usize = 512;

#[derive(Serialize)]
pub(super) struct DiagBundleReport {
    pub bundle_path: PathBuf,
    pub compressed_bytes: u64,
    pub entries: Vec<String>,
    pub redacted: bool,
}

pub(super) fn build_diag_bundle(
    conn: &ConnectionFlags,
    out_path: &Path,
    state_dir: Option<&Path>,
    config_path: Option<&Path>,
    ring_path: Option<&Path>,
) -> Result<DiagBundleReport> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let (host, limits) = collect_host_info();
    let preflight = build_preflight_report(conn, state_dir)?;
    let doctor = build_doctor_report(conn, state_dir)?;
    let contexts_toml = ContextsFile::load_default()?.to_redacted_toml()?;
    let telemetry_summary = collect_telemetry_ring_summary(state_dir, ring_path);
    let cluster_diag = collect_cluster_diag(conn);

    let mut entries_to_pack: Vec<(String, Vec<u8>)> = Vec::new();
    push_redacted_json(&mut entries_to_pack, "host-info.json", &host)?;
    push_redacted_json(&mut entries_to_pack, "zero-knob-limits.json", &limits)?;
    push_redacted_json(&mut entries_to_pack, "preflight.json", &preflight)?;
    push_redacted_json(&mut entries_to_pack, "doctor.json", &doctor)?;
    push_redacted_json(
        &mut entries_to_pack,
        "telemetry-ring.json",
        &telemetry_summary,
    )?;
    push_redacted_json(&mut entries_to_pack, "cluster-diag.json", &cluster_diag)?;
    entries_to_pack.push((
        "gamja-diag/contexts-redacted.toml".to_owned(),
        redact_secrets_text(&contexts_toml).into_bytes(),
    ));

    if let Some(cfg_path) = config_path {
        let raw = model::fs::read_bounded(cfg_path, MAX_CONFIG_BYTES)?;
        let text_cfg = String::from_utf8_lossy(&raw);
        entries_to_pack.push((
            "gamja-diag/config-redacted.toml".to_owned(),
            redact_secrets_text(&text_cfg).into_bytes(),
        ));
    }

    let mtime = now_ms() / 1000;
    let file = File::create(out_path)?;
    let mut zstd_enc = zstd::stream::write::Encoder::new(file, 3)?;
    let mut entry_names = Vec::with_capacity(entries_to_pack.len());
    for (name, bytes) in &entries_to_pack {
        write_ustar_entry(&mut zstd_enc, name, bytes, mtime)?;
        entry_names.push(name.clone());
    }
    // POSIX USTAR end-of-archive marker: two 512-byte zero blocks.
    zstd_enc.write_all(&[0u8; USTAR_BLOCK * 2])?;
    let file = zstd_enc.finish()?;
    file.sync_data()?;
    let compressed_bytes = fs::metadata(out_path)?.len();

    Ok(DiagBundleReport {
        bundle_path: out_path.to_path_buf(),
        compressed_bytes,
        entries: entry_names,
        redacted: true,
    })
}

fn push_redacted_json<T: Serialize>(
    entries: &mut Vec<(String, Vec<u8>)>,
    name: &str,
    val: &T,
) -> Result<()> {
    let raw = serde_json::to_string_pretty(val).map_err(Error::backend)?;
    let scrubbed = redact_secrets_text(&raw);
    entries.push((format!("gamja-diag/{name}"), scrubbed.into_bytes()));
    Ok(())
}

fn collect_telemetry_ring_summary(
    state_dir: Option<&Path>,
    ring_path: Option<&Path>,
) -> serde_json::Value {
    let ring_file = match (ring_path, state_dir) {
        (Some(p), _) if fs::metadata(p).is_ok_and(|m| m.is_dir()) => p.join("telemetry.ring"),
        (Some(p), _) => p.to_path_buf(),
        (None, Some(dir)) => dir.join("telemetry.ring"),
        (None, None) => {
            return serde_json::json!({
                "status": "not_configured",
                "default_capacity_bytes": TELEMETRY_RING_CAPACITY_BYTES,
            });
        }
    };
    match TelemetryRingBuffer::inspect(&ring_file, 32) {
        Ok(ring) => {
            let recent: Vec<serde_json::Value> = ring
                .recent_records
                .into_iter()
                .map(|r| {
                    let text_payload = String::from_utf8_lossy(&r.payload);
                    serde_json::json!({
                        "seq": r.seq,
                        "timestamp_ms": r.timestamp_ms,
                        "payload": redact_secrets_text(&text_payload),
                    })
                })
                .collect();
            serde_json::json!({
                "status": "ok",
                "path": ring_file,
                "capacity_bytes": ring.capacity_bytes,
                "next_seq": ring.next_seq,
                "recovered_records": ring.recovery_stats.recovered_records,
                "corrupted_tails_skipped": ring.recovery_stats.corrupted_tails_skipped,
                "recent_records": recent,
            })
        }
        Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => serde_json::json!({
            "status": "not_present",
            "path": ring_file,
        }),
        Err(err) => serde_json::json!({
            "status": "error",
            "path": ring_file,
            "error": err.to_string(),
        }),
    }
}

fn collect_cluster_diag(conn: &ConnectionFlags) -> serde_json::Value {
    if !conn.has_controller() {
        if conn.has_agent() {
            return match conn.connect_agent().and_then(|a| {
                use contracts::agent::AgentAdmin;
                a.status()
            }) {
                Ok(status) => serde_json::json!({
                    "mode": "direct_agent",
                    "agent": status,
                }),
                Err(err) => serde_json::json!({
                    "mode": "direct_agent",
                    "error": err.to_string(),
                }),
            };
        }
        return serde_json::json!({"mode": "local_only"});
    }
    let ctrl = match conn.connect_controller() {
        Ok(ctrl) => ctrl,
        Err(err) => {
            return serde_json::json!({
                "mode": "controller_connect_failed",
                "errors": {"connection": err.kind().code()},
            });
        }
    };
    let mut entry = serde_json::json!({"mode": "controller"});
    let out = &mut entry;
    record_probe(out, "cluster_snapshot", ctrl.cluster_snapshot());
    let telemetry = ctrl.cluster_telemetry(RollupWindow::OneMin);
    if let Ok(summary) = &telemetry {
        out["telemetry_1m_io_rates"] = heartbeat_rate_note(summary).into();
    }
    record_probe(out, "telemetry_1m", telemetry);
    record_probe(out, "erasure_status", ctrl.get_erasure_status());
    record_probe(out, "hooks", ctrl.list_hooks());
    record_probe(out, "outbox_events", ctrl.list_outbox_events(0, 64));
    record_probe(out, "quotas", ctrl.list_tenant_quotas());
    record_probe(out, "ilm_policies", ctrl.list_ilm_policies());
    entry
}

/// Store a probe value (`null` on failure) and record only the failure category, never its text.
fn record_probe(entry: &mut serde_json::Value, name: &str, result: Result<impl Serialize>) {
    let value = result.inspect_err(|err| entry["errors"][name] = err.kind().code().into());
    entry[name] = serde_json::json!(value.ok());
}

/// Write one 512-byte POSIX USTAR header + data + 512-byte padding.
pub fn write_ustar_entry<W: Write>(
    writer: &mut W,
    path: &str,
    data: &[u8],
    mtime_secs: u64,
) -> Result<()> {
    let mut header = [0u8; USTAR_BLOCK];
    let name_bytes = path.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > 99 {
        return Err(Error::InvalidArgument(
            "USTAR archive entry name must be 1..=99 bytes".into(),
        ));
    }
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal_field(&mut header[100..108], 0o644, 7);
    write_octal_field(&mut header[108..116], 0, 7);
    write_octal_field(&mut header[116..124], 0, 7);
    write_octal_field(&mut header[124..136], data.len() as u64, 11);
    write_octal_field(&mut header[136..148], mtime_secs, 11);
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[265..270].copy_from_slice(b"gamja");
    header[297..302].copy_from_slice(b"gamja");

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_str.as_bytes());

    writer.write_all(&header)?;
    writer.write_all(data)?;
    let rem = data.len() % USTAR_BLOCK;
    if rem != 0 {
        let pad = [0u8; USTAR_BLOCK];
        writer.write_all(&pad[..USTAR_BLOCK - rem])?;
    }
    Ok(())
}

fn write_octal_field(dst: &mut [u8], value: u64, digits: usize) {
    let formatted = format!("{value:0width$o}", width = digits);
    let src = formatted.as_bytes();
    let take = src.len().min(digits);
    dst[..take].copy_from_slice(&src[src.len() - take..]);
    if dst.len() > digits {
        dst[digits] = 0;
    }
}

/// Redact PEM private keys, bearer tokens, JWTs, URL userinfo, and secret KV pairs.
pub fn redact_secrets_text(input: &str) -> String {
    contracts::redact::redact_secrets_text(input)
}
