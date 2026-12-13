//! Permanent v0.5.0 anti-regression SSOT guards:
//! A. `hot_paths_use_bounded_fanout_pool`: forbids raw `std::thread::scope` / `std::thread::spawn`
//!    / `thread::Builder::new` in hot-path fan-out directories (permanently locks `model::exec::FanoutPool`).
//! B. `controller_uses_direct_peer_pool`: forbids direct `AgentClient::with_tls*` / `StateClient::with_tls*`
//!    / `TableClient::with_tls*` construction under `apps/controller/src/` (permanently locks `transport::DirectPeerPool`).
//! D. `no_legacy_overlay_write_aliases`: scans all `.rs` files under `crates/` and `apps/`
//!    (skipping `ssot_guards.rs` itself) to guarantee `put_overlay`, `delete_overlay`,
//!    `apply_overlay_batch`, and `OverlayOp` can never be reintroduced.
//! E. `table_and_pool_kv_commits_use_commit_kv_ops_ssot`: verifies both
//!    `crates/table/src/engine/write_tx/codec.rs` and `crates/pool/src/approval/table_kv.rs`
//!    route pure KV commits through `commit_kv_ops_with_generation(`.
//! F. Pack 13 anti-regression guards:
//!    - `no_legacy_volume_header_cache_mutex`: forbids `type HeaderCache = Mutex<` in
//!      `crates/volume/src/device/mod.rs` and `HeaderEntries` across `crates/volume/src/device/`.
//!    - `no_legacy_s3_global_create_lock`: forbids `lock_upload_creation` / `create_lock` in `crates/s3/src/`.
//!    - `no_direct_zstd_bulk_decompress_in_pool_compression`: forbids direct `zstd::bulk::decompress(`
//!      in `crates/pool/src/blob/compression/mod.rs`.
//!
//! G. Pack 14/15 anti-regression guards:
//!    - `protocol_state_store_uses_commit_kv_ops`: forbids `transaction_wait(` and `begin_write_wait(`
//!      in production code under `crates/pool/src/protocol/state/`.
//!    - `volume_bankcache_is_lockfree`: forbids `Mutex<Option<CachedBankPage>>` in production code
//!      of `crates/volume/src/space/mod.rs`.
//!
//! H. Pack 17 anti-regression guards:
//!    - `controller_uses_direct_peer_pool` also forbids `TableClient::with_tls*` under `apps/controller/src/`.
//!    - `no_console_fallback_agent_cache`: forbids `struct FallbackAgentCache` and `fn fallback_agent_client`
//!      in production code under `apps/console/src/`.
//!    - `branch_overlay_write_uses_commit_kv_ops`: forbids `transaction_wait` and `begin_write_wait`
//!      in production code of `crates/pool/src/branch/overlay/write.rs`.
//!
//! I. Phase 5 (#688) topology delta & jitter guards:
//!    - `no_internal_discover_polling_or_full_snapshot_topology_fetch`: bans `/v1/ctrl/discover`,
//!      legacy `Discover*` contracts and discover clients, leaf `cluster_snapshot` fetches, and
//!      `watch_topology_delta` calls outside the `bootstrap::delta_state` shared-map owner.
//!    - `control_plane_hot_paths_stay_binary`: heartbeat / watch-delta / liveness-delta handlers and
//!      client calls never use JSON codecs.
//!    - `periodic_sync_loops_use_jitter_schedule_ssot`: audited sync loops draw every wait from
//!      `model::JitterSchedule`; fixed `tokio::time::interval*` timers are banned outside an allowlist.
//!
//! J. #634 canonical ARN guard:
//!    - `internal_arns_use_canonical_contracts_authz_arn_ssot`: forbids raw `arn:aws:` literals and
//!      `strip_prefix("arn:...")` in production code outside `contracts::authz::arn`.

use super::{
    MAX_SOURCE_BYTES, collect_production_rs_files, collect_rs_files, extract_production_lines,
    mask_rust_string_literals, rust_identifiers, strip_rust_comments, workspace_root,
};

/// Hot-path fan-out directories permanently locked to `model::exec::FanoutPool`.
const BOUNDED_FANOUT_PREFIXES: &[&str] = &[
    "apps/gw-table/src/",
    "crates/table/src/engine/hybrid_search/",
    "crates/replication/src/slab/",
    "crates/replication/src/healer/",
    "crates/vector/src/spfresh/",
    "crates/erasure/src/",
    "apps/agent/src/lifecycle/",
    "apps/controller/src/failover/",
];

/// Long-lived named daemon worker loops (`gamja-apv-*`) under a guarded lifecycle prefix that
/// intentionally own dedicated OS threads (`thread::Builder::new().name(...)`), while still
/// forbidding ad-hoc `thread::scope` / `thread::spawn`.
const LONG_LIVED_DAEMON_BUILDER_ALLOWLIST: &[&str] = &["apps/agent/src/lifecycle/approval.rs"];

const CONTROLLER_SRC_PREFIX: &str = "apps/controller/src/";
const SSOT_GUARDS_REL: &str = "crates/contracts/tests/architecture/ssot_guards.rs";
const LEGACY_OVERLAY_WRITE_ALIASES: &[&str] = &[
    "put_overlay",
    "delete_overlay",
    "apply_overlay_batch",
    "OverlayOp",
];
const LEGACY_PROACTIVE_AND_REDIRECT_SHIMS: &[&str] = &[
    "try_flush_delta_overlay_proactive",
    "LEGACY_POST_APPEND_STEP_DOWN",
];
const KV_COMMIT_SSOT_TARGETS: &[(&str, &str)] = &[
    (
        "crates/table/src/engine/write_tx/codec.rs",
        "apply_to_store",
    ),
    ("crates/pool/src/approval/table_kv.rs", "apply_ops_to_store"),
];

fn scan_hot_path_raw_threads(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let allow_builder = LONG_LIVED_DAEMON_BUILDER_ALLOWLIST.contains(&rel);
    super::meta_guards::find_raw_thread_uses(cleaned_lines, true, allow_builder)
        .into_iter()
        .map(|hit| {
            format!(
                "{rel}:{}: forbidden raw thread spawn/scope on hot path (use model::exec::FanoutPool): {}",
                hit.line_no, hit.snippet
            )
        })
        .collect()
}

fn scan_controller_unpooled_tls_clients(
    rel: &str,
    cleaned_lines: &[(usize, String)],
) -> Vec<String> {
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("AgentClient::with_tls")
            || trimmed.contains("StateClient::with_tls")
            || trimmed.contains("TableClient::with_tls")
        {
            violations.push(format!(
                "{rel}:{line_no}: controller must obtain AgentClient/StateClient/TableClient via transport::DirectPeerPool instead of direct `with_tls*`: {trimmed}"
            ));
        }
    }
    violations
}

fn line_has_comment(raw_line: &str) -> bool {
    let masked = mask_rust_string_literals(raw_line);
    masked.contains("//") || masked.contains("/*") || masked.contains("*/")
}

fn adjacent_line_is_comment(raw_line: &str) -> bool {
    let trimmed = raw_line.trim();
    trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.ends_with("*/")
}

fn scan_disallowed_allows_without_rationale(rel: &str, content: &str) -> Vec<String> {
    let all_lines: Vec<&str> = content.lines().collect();
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if !(masked.contains("clippy::disallowed_types")
            || masked.contains("clippy::disallowed_methods"))
        {
            continue;
        }
        let idx = line_no.saturating_sub(1);
        let raw_curr = all_lines.get(idx).copied().unwrap_or("");
        let has_same = line_has_comment(raw_curr);
        let has_prev = idx
            .checked_sub(1)
            .and_then(|p| all_lines.get(p))
            .is_some_and(|l| adjacent_line_is_comment(l));
        let has_next = all_lines
            .get(idx + 1)
            .is_some_and(|l| adjacent_line_is_comment(l));
        if !(has_same || has_prev || has_next) {
            violations.push(format!(
                "{rel}:{line_no}: production `{}` requires a rationale comment (`//` or `/*`) on the same, immediately preceding, or immediately following line",
                raw_curr.trim()
            ));
        }
    }
    violations
}

#[test]
fn hot_paths_use_bounded_fanout_pool() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut matched_per_prefix = [0usize; BOUNDED_FANOUT_PREFIXES.len()];
    let mut violations = Vec::new();

    for (rel, path) in &files {
        let Some(prefix_idx) = BOUNDED_FANOUT_PREFIXES
            .iter()
            .position(|prefix| rel.starts_with(prefix))
        else {
            continue;
        };
        matched_per_prefix[prefix_idx] += 1;
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);
        violations.extend(scan_hot_path_raw_threads(rel, &cleaned));
    }

    for (idx, &prefix) in BOUNDED_FANOUT_PREFIXES.iter().enumerate() {
        assert!(
            matched_per_prefix[idx] > 0,
            "expected at least one production Rust file under `{prefix}`"
        );
    }

    assert!(
        violations.is_empty(),
        "Hot-path bounded FanoutPool violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn controller_uses_direct_peer_pool() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut controller_files = 0usize;
    let mut saw_direct_peer_pool = false;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        if !rel.starts_with(CONTROLLER_SRC_PREFIX) {
            continue;
        }
        controller_files += 1;
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);
        if cleaned
            .iter()
            .any(|(_, line)| line.contains("DirectPeerPool"))
        {
            saw_direct_peer_pool = true;
        }
        violations.extend(scan_controller_unpooled_tls_clients(rel, &cleaned));
    }

    assert!(
        controller_files > 10,
        "expected >10 controller production files under `{CONTROLLER_SRC_PREFIX}`, found {controller_files}"
    );
    assert!(
        saw_direct_peer_pool,
        "expected `DirectPeerPool` usage under `{CONTROLLER_SRC_PREFIX}`"
    );
    assert!(
        violations.is_empty(),
        "Controller DirectPeerPool violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn disallowed_allow_attributes_require_rationale() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    assert!(
        files.len() > 100,
        "expected >100 production Rust files, found {}",
        files.len()
    );

    let mut violations = Vec::new();
    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_disallowed_allows_without_rationale(rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Production #[allow(clippy::disallowed_*)] rationale violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    // Guard A: raw thread::scope / thread::spawn / thread::Builder::new on hot paths
    let hot_path_sample = r#"
        // std::thread::scope(|s| {}) in a comment must be ignored.
        use std::thread::scope;
        fn fanout() {
            let _ = std::thread::scope(|_| {});
            let _ = std::thread::spawn(|| {});
            let _ = std::thread::Builder::new().spawn(|| {});
            let _ = "std::thread::scope in string literal";
        }
        #[cfg(test)]
        fn ok_in_test() {
            std::thread::scope(|_| {});
        }
    "#;
    let hot_cleaned = strip_rust_comments(&extract_production_lines(hot_path_sample));
    for rel in [
        "apps/gw-table/src/mapper/scan.rs",
        "apps/gw-table/src/coordinator_2pc/phases.rs",
        "apps/gw-table/src/vector/pushdown.rs",
        "crates/vector/src/spfresh/search/parallel.rs",
        "crates/erasure/src/rs.rs",
        "apps/agent/src/lifecycle/promote/quorum.rs",
        "apps/controller/src/failover/force_recover.rs",
    ] {
        let hot_hits = scan_hot_path_raw_threads(rel, &hot_cleaned);
        assert_eq!(
            hot_hits.len(),
            4,
            "unexpected hot-path hits for {rel}: {hot_hits:?}"
        );
    }

    // Guard B: direct AgentClient::with_tls* / StateClient::with_tls* / TableClient::with_tls* in controller
    let ctrl_sample = r#"
        // AgentClient::with_tls and TableClient::with_tls in comment are ignored.
        fn bad() {
            let _ = AgentClient::with_tls(cfg, ca, cert, key);
            let _ = StateClient::with_tls(cfg, "ns", ca, cert, key);
            let _ = AgentClient::with_tls_config(cfg, tls);
            let _ = TableClient::with_tls(cfg, ca, cert, key);
            let _ = TableClient::with_tls_config(cfg, tls);
            let _ = "StateClient::with_tls TableClient::with_tls in string";
        }
        #[cfg(test)]
        fn ok_test() {
            let _ = AgentClient::with_tls(cfg, ca, cert, key);
            let _ = TableClient::with_tls(cfg, ca, cert, key);
        }
    "#;
    let ctrl_cleaned = strip_rust_comments(&extract_production_lines(ctrl_sample));
    let ctrl_hits =
        scan_controller_unpooled_tls_clients("apps/controller/src/foo.rs", &ctrl_cleaned);
    assert_eq!(
        ctrl_hits.len(),
        5,
        "unexpected controller hits: {ctrl_hits:?}"
    );

    // Guard C: production #[allow(clippy::disallowed_*)] rationale check
    let allow_sample = r#"
        // Rationale on preceding line.
        #[allow(clippy::disallowed_types)]
        use std::sync::Mutex;

        #[allow(clippy::disallowed_types)] // Rationale on same line.
        struct GoodSame(Mutex<()>);

        #[allow(clippy::disallowed_methods)]
        /* Rationale on following line. */
        fn good_next() {}

        fn missing_rationale() {
            #[allow(clippy::disallowed_methods)]
            let _ = std::sync::mpsc::sync_channel::<()>(1);
        }

        struct MissingType {
            #[allow(clippy::disallowed_types)]
            lock: Mutex<()>,
        }

        #[cfg(test)]
        #[allow(clippy::disallowed_methods)]
        mod tests {}
    "#;
    let allow_hits =
        scan_disallowed_allows_without_rationale("crates/demo/src/lib.rs", allow_sample);
    assert_eq!(allow_hits.len(), 2, "unexpected allow hits: {allow_hits:?}");
}

fn scan_forbidden_identifiers(
    rel: &str,
    content: &str,
    forbidden: &[&str],
    guidance: &str,
) -> Vec<String> {
    let all_lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line))
        .collect();
    let cleaned = strip_rust_comments(&all_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if masked.trim().is_empty() {
            continue;
        }
        for ident in rust_identifiers(&masked) {
            if forbidden.contains(&ident) {
                violations.push(format!("{rel}:{line_no}: forbidden `{ident}` ({guidance})"));
            }
        }
    }
    violations
}

fn scan_legacy_overlay_write_aliases(rel: &str, content: &str) -> Vec<String> {
    scan_forbidden_identifiers(
        rel,
        content,
        LEGACY_OVERLAY_WRITE_ALIASES,
        "use canonical `Store::commit_kv_ops` / `KvOp`",
    )
}

fn scan_legacy_proactive_and_redirect_shims(rel: &str, content: &str) -> Vec<String> {
    scan_forbidden_identifiers(
        rel,
        content,
        LEGACY_PROACTIVE_AND_REDIRECT_SHIMS,
        "legacy proactive flush and pre-typed-envelope redirect shims are hard-cut",
    )
}

fn extract_fn_body_from_prod(cleaned_lines: &[(usize, String)], fn_name: &str) -> Option<String> {
    let needle = format!("fn {fn_name}");
    let mut start_idx = None;
    for (idx, (_, line)) in cleaned_lines.iter().enumerate() {
        let masked = mask_rust_string_literals(line);
        if let Some(pos) = masked.find(&needle) {
            let after = &masked[pos + needle.len()..];
            if after.starts_with('(') || after.starts_with('<') || after.starts_with(' ') {
                start_idx = Some(idx);
                break;
            }
        }
    }
    let start = start_idx?;
    let mut body = String::new();
    let mut depth: i32 = 0;
    let mut saw_open = false;
    for (_, line) in &cleaned_lines[start..] {
        let masked = mask_rust_string_literals(line);
        body.push_str(&masked);
        body.push('\n');
        for ch in masked.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    saw_open = true;
                }
                '}' => depth -= 1,
                _ => {}
            }
        }
        if saw_open && depth <= 0 {
            return Some(body);
        }
    }
    None
}

fn check_commit_kv_ops_ssot(rel: &str, fn_name: &str, content: &str) -> Option<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let Some(body) = extract_fn_body_from_prod(&cleaned, fn_name) else {
        return Some(format!(
            "{rel}: missing expected production function `fn {fn_name}`"
        ));
    };
    if !body.contains("commit_kv_ops_with_generation(") {
        return Some(format!(
            "{rel}: `fn {fn_name}` must route pure KV commits through `commit_kv_ops_with_generation(`"
        ));
    }
    None
}

#[test]
fn no_legacy_overlay_write_aliases() {
    let root = workspace_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();
    assert!(
        rs_files.len() > 100,
        "expected >100 Rust files under crates/ and apps/, found {}",
        rs_files.len()
    );

    let mut violations = Vec::new();
    for path in &rs_files {
        let rel_path = path.strip_prefix(&root).unwrap_or(path);
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_legacy_overlay_write_aliases(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Legacy overlay write alias violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn table_and_pool_kv_commits_use_commit_kv_ops_ssot() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for &(rel, fn_name) in KV_COMMIT_SSOT_TARGETS {
        let content = model::fs::read_text(&root.join(rel), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        if let Some(err) = check_commit_kv_ops_ssot(rel, fn_name, &content) {
            violations.push(err);
        }
    }

    assert!(
        violations.is_empty(),
        "Pure KV commit SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn legacy_overlay_and_kv_commit_ssot_detectors() {
    let legacy_sample = r#"
        // put_overlay and OverlayOp in comments are ignored.
        use volume::OverlayOp;
        fn write(store: &Store) {
            let _ = store.put_overlay(b"k", b"v");
            let _ = store.delete_overlay(b"k");
            let _ = store.apply_overlay_batch(&[]);
            let _ = "apply_overlay_batch in string literal";
        }
        #[cfg(test)]
        fn test_reintroduction(store: &Store) {
            let _ = store.put_overlay(b"k", b"v");
        }
    "#;
    let legacy_hits = scan_legacy_overlay_write_aliases("crates/demo/src/lib.rs", legacy_sample);
    assert_eq!(
        legacy_hits.len(),
        5,
        "unexpected legacy overlay alias hits: {legacy_hits:?}"
    );

    let good_codec = r#"
        impl TableWriteTx {
            pub fn apply_to_store(&self, store: &Store, timeout: Duration) -> Result<u64> {
                store.commit_kv_ops_with_generation(&ops, timeout)
            }
        }
    "#;
    assert!(
        check_commit_kv_ops_ssot("crates/demo/codec.rs", "apply_to_store", good_codec).is_none()
    );

    let bad_codec_comment_only = r#"
        impl TableWriteTx {
            pub fn apply_to_store(&self, store: &Store, timeout: Duration) -> Result<()> {
                // store.commit_kv_ops_with_generation(&ops, timeout)
                let _ = "commit_kv_ops_with_generation(";
                store.transaction_wait(timeout, |_tx| Ok(()))
            }
        }
    "#;
    assert!(
        check_commit_kv_ops_ssot(
            "crates/demo/codec.rs",
            "apply_to_store",
            bad_codec_comment_only
        )
        .is_some()
    );
}

#[test]
fn no_legacy_proactive_flush_or_redirect_shims() {
    let root = workspace_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();
    assert!(
        rs_files.len() > 100,
        "expected >100 Rust files under crates/ and apps/, found {}",
        rs_files.len()
    );

    let mut violations = Vec::new();
    for path in &rs_files {
        let rel_path = path.strip_prefix(&root).unwrap_or(path);
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_legacy_proactive_and_redirect_shims(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Legacy proactive flush / redirect shim violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    let sample = r#"
        // try_flush_delta_overlay_proactive and LEGACY_POST_APPEND_STEP_DOWN in comments are ignored.
        fn legacy() {
            let _ = store.try_flush_delta_overlay_proactive();
            let _ = LEGACY_POST_APPEND_STEP_DOWN;
            let _ = "LEGACY_POST_APPEND_STEP_DOWN";
        }
    "#;
    let hits = scan_legacy_proactive_and_redirect_shims("crates/demo/src/lib.rs", sample);
    assert_eq!(hits.len(), 2, "unexpected legacy shim hits: {hits:?}");
}

#[test]
fn kv_database_begin_write_uses_commit_kv_ops() {
    let root = workspace_root();
    let overlay_rel = "crates/kv/src/transaction/overlay_tx.rs";
    let overlay_content = model::fs::read_text(&root.join(overlay_rel), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {overlay_rel}: {e}"));
    assert_eq!(
        check_commit_kv_ops_ssot(overlay_rel, "commit", &overlay_content),
        None
    );

    let tx_rel = "crates/kv/src/transaction/mod.rs";
    let tx_content = model::fs::read_text(&root.join(tx_rel), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {tx_rel}: {e}"));
    let tx_cleaned = strip_rust_comments(&extract_production_lines(&tx_content));
    let begin_write_body = extract_fn_body_from_prod(&tx_cleaned, "begin_write")
        .unwrap_or_else(|| panic!("{tx_rel}: missing `fn begin_write`"));
    assert!(
        !begin_write_body.contains("begin_write_wait(")
            && begin_write_body.contains("OverlayWriter::new(")
            && begin_write_body.contains("WriterBackend::Overlay("),
        "{tx_rel}: `Database::begin_write` must use WAL-backed `OverlayWriter` instead of `begin_write_wait(`"
    );
}

const VOLUME_DEVICE_PREFIX: &str = "crates/volume/src/device/";
const VOLUME_DEVICE_MOD_REL: &str = "crates/volume/src/device/mod.rs";
const S3_SRC_PREFIX: &str = "crates/s3/src/";
const S3_SERVER_MOD_REL: &str = "crates/s3/src/server/mod.rs";
const POOL_COMPRESSION_MOD_REL: &str = "crates/pool/src/blob/compression/mod.rs";
const LEGACY_S3_CREATE_LOCK_IDENTS: &[&str] = &["lock_upload_creation", "create_lock"];

fn scan_legacy_volume_header_cache_mod(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        if trimmed.contains("type HeaderCache = Mutex<")
            || (idents.contains(&"HeaderCache") && trimmed.contains("Mutex<"))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden legacy `type HeaderCache = Mutex<...>` (use SegmentHeaderCache): {trimmed}"
            ));
        }
    }
    violations
}

fn scan_legacy_volume_header_entries(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if rust_identifiers(&masked).contains(&"HeaderEntries") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden legacy `HeaderEntries` (use SegmentHeaderCache)"
            ));
        }
    }
    violations
}

fn scan_legacy_s3_create_lock(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        for ident in rust_identifiers(&masked) {
            if LEGACY_S3_CREATE_LOCK_IDENTS.contains(&ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden legacy S3 global `{ident}` (use MultipartCreateCombiner)"
                ));
            }
        }
    }
    violations
}

fn scan_direct_zstd_bulk_decompress(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if masked.contains("zstd::bulk::decompress(") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden direct `zstd::bulk::decompress(` (use checkout_decoder()/ZstdCodecPool): {}",
                masked.trim()
            ));
        }
    }
    violations
}

#[test]
fn no_legacy_volume_header_cache_mutex() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut device_files = 0usize;
    let mut saw_mod_rs = false;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        if !rel.starts_with(VOLUME_DEVICE_PREFIX) {
            continue;
        }
        device_files += 1;
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_legacy_volume_header_entries(rel, &content));
        if rel == VOLUME_DEVICE_MOD_REL {
            saw_mod_rs = true;
            violations.extend(scan_legacy_volume_header_cache_mod(rel, &content));
            assert!(
                content.contains("SegmentHeaderCache"),
                "{VOLUME_DEVICE_MOD_REL}: expected canonical `SegmentHeaderCache`"
            );
        }
    }

    assert!(saw_mod_rs, "missing `{VOLUME_DEVICE_MOD_REL}`");
    assert!(
        device_files >= 5,
        "expected >=5 production files under `{VOLUME_DEVICE_PREFIX}`, found {device_files}"
    );
    assert!(
        violations.is_empty(),
        "Legacy volume HeaderCache violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn no_legacy_s3_global_create_lock() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut s3_files = 0usize;
    let mut saw_combiner = false;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        if !rel.starts_with(S3_SRC_PREFIX) {
            continue;
        }
        s3_files += 1;
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_legacy_s3_create_lock(rel, &content));
        if rel == S3_SERVER_MOD_REL && content.contains("MultipartCreateCombiner") {
            saw_combiner = true;
        }
    }

    assert!(
        s3_files >= 10,
        "expected >=10 production files under `{S3_SRC_PREFIX}`, found {s3_files}"
    );
    assert!(
        saw_combiner,
        "{S3_SERVER_MOD_REL}: expected canonical `MultipartCreateCombiner`"
    );
    assert!(
        violations.is_empty(),
        "Legacy S3 create_lock violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn no_direct_zstd_bulk_decompress_in_pool_compression() {
    let root = workspace_root();
    assert!(
        !root.join(POOL_COMPRESSION_MOD_REL).exists(),
        "{POOL_COMPRESSION_MOD_REL}: legacy pool compression module must remain purged"
    );
    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_direct_zstd_bulk_decompress(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Direct zstd::bulk::decompress violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn pack13_legacy_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let header_cache_sample = r#"
        // type HeaderCache = Mutex<HeaderEntries>; in comment must be ignored.
        type HeaderCache = Mutex<HeaderEntries>;
        struct Bad(HeaderEntries);
        fn strings() {
            let _ = "type HeaderCache = Mutex<";
            let _ = "HeaderEntries";
        }
        #[cfg(test)]
        mod tests {
            type HeaderCache = Mutex<HeaderEntries>;
        }
    "#;
    let hc_mod_hits =
        scan_legacy_volume_header_cache_mod(VOLUME_DEVICE_MOD_REL, header_cache_sample);
    assert_eq!(hc_mod_hits.len(), 1, "unexpected hits: {hc_mod_hits:?}");
    let hc_entry_hits = scan_legacy_volume_header_entries(
        "crates/volume/src/device/read/access.rs",
        header_cache_sample,
    );
    assert_eq!(hc_entry_hits.len(), 2, "unexpected hits: {hc_entry_hits:?}");

    let s3_sample = r#"
        // create_lock and lock_upload_creation in comments are ignored.
        struct BadState {
            create_lock: Arc<Mutex<()>>,
        }
        async fn bad_call(state: &S3State) {
            let _g = state.lock_upload_creation().await;
            let _ = "create_lock lock_upload_creation";
        }
        #[cfg(test)]
        fn ok_in_test() {
            let _ = create_lock;
        }
    "#;
    let s3_hits = scan_legacy_s3_create_lock("crates/s3/src/server/mod.rs", s3_sample);
    assert_eq!(s3_hits.len(), 2, "unexpected s3 hits: {s3_hits:?}");

    let zstd_sample = r#"
        // zstd::bulk::decompress(bytes, logical) in comment is ignored.
        pub fn bad_decode(bytes: &[u8], logical: usize) -> Vec<u8> {
            let _ = "zstd::bulk::decompress(";
            zstd::bulk::decompress(bytes, logical).unwrap()
        }
        #[cfg(test)]
        fn ok_in_test(bytes: &[u8], logical: usize) {
            let _ = zstd::bulk::decompress(bytes, logical);
        }
    "#;
    let zstd_hits = scan_direct_zstd_bulk_decompress(POOL_COMPRESSION_MOD_REL, zstd_sample);
    assert_eq!(zstd_hits.len(), 1, "unexpected zstd hits: {zstd_hits:?}");
}

const VOLUME_SPACE_MOD_REL: &str = "crates/volume/src/space/mod.rs";

fn scan_legacy_volume_bankcache_mutex(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("Mutex<Option<CachedBankPage>>") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `Mutex<Option<CachedBankPage>>` in volume space (use lock-free `ArcSwapOption<CachedBankPage>`): {trimmed}"
            ));
        }
    }
    violations
}

#[test]
fn volume_bankcache_is_lockfree() {
    let root = workspace_root();
    let content = model::fs::read_text(&root.join(VOLUME_SPACE_MOD_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {VOLUME_SPACE_MOD_REL}: {e}"));
    let violations = scan_legacy_volume_bankcache_mutex(VOLUME_SPACE_MOD_REL, &content);
    assert!(
        content.contains("ArcSwapOption<CachedBankPage>"),
        "{VOLUME_SPACE_MOD_REL}: expected lock-free `ArcSwapOption<CachedBankPage>`"
    );
    assert!(
        violations.is_empty(),
        "Volume BankCache lock-free violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn pack14_15_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let bank_cache_sample = r#"
        // Mutex<Option<CachedBankPage>> in comment must be ignored.
        struct BankCache {
            slot: Mutex<Option<CachedBankPage>>,
        }
        fn strings() {
            let _ = "Mutex<Option<CachedBankPage>>";
        }
        #[cfg(test)]
        mod tests {
            struct TestBankCache(Mutex<Option<CachedBankPage>>);
        }
    "#;
    let bank_hits = scan_legacy_volume_bankcache_mutex(VOLUME_SPACE_MOD_REL, bank_cache_sample);
    assert_eq!(bank_hits.len(), 1, "unexpected bank hits: {bank_hits:?}");
}

const LEGACY_ONE_SHOT_CONSENSUS_RPCS: &[&str] = &[
    "request_vote_once",
    "consensus_heartbeat_once",
    "replicate_batch_once",
    "post_single_peer_json",
];
const CONTROLLER_CONSENSUS_PEERS_REL: &str = "apps/controller/src/consensus/peers.rs";
const TRANSPORT_CONTROL_RPC_REL: &str = "crates/transport/src/control/client/rpc.rs";
const GW_TABLE_BACKEND_REL: &str = "apps/gw-table/src/gateway_backend.rs";
const CONSOLE_TABLE_QUERY_PREFIX: &str = "apps/console/src/table_view/query/";
const CONSOLE_TABLE_QUERY_MOD_REL: &str = "apps/console/src/table_view/query/mod.rs";
const GATEWAY_SECURITY_SYNC_TARGETS: &[&str] = &[
    "apps/gw-registry/src/gateway.rs",
    "apps/gw-webdav/src/gateway.rs",
    "apps/gw-table/src/gateway/mod.rs",
    "apps/gw-s3/src/gateway.rs",
    "apps/gw-nfs/src/gateway.rs",
];
const LEGACY_GATEWAY_SECURITY_SYNC_FNS: &[&str] = &[
    "sync_authority_quarantine",
    "sync_gateway_quarantine",
    "sync_nfs_quarantine",
    "sync_authority_security",
    "sync_gateway_security",
];

fn scan_one_shot_consensus_rpcs(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if masked.trim().is_empty() {
            continue;
        }
        for ident in rust_identifiers(&masked) {
            if LEGACY_ONE_SHOT_CONSENSUS_RPCS.contains(&ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden one-shot consensus RPC `{ident}` (use keep-alive `transport::ConsensusPeerClient`)"
                ));
            }
        }
    }
    violations
}

fn scan_gw_table_duplicate_schema_cache(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(&masked);
        if idents.contains(&"schemas_by_name") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden duplicate `schemas_by_name` cache (use `transport::PooledTableClient` single schema/directory cache SSOT)"
            ));
        }
        if line_declares_fn(&masked, "table_client_for_partition") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden duplicate `fn table_client_for_partition` in gw-table (delegate partition routing to `transport::PooledTableClient::table_client_for_partition`)"
            ));
        }
        if idents.contains(&"with_partition_moved_retry") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden duplicate `with_partition_moved_retry` loop in gw-table backend (delegate partition retry to `transport::PooledTableClient`)"
            ));
        }
    }
    violations
}

fn line_declares_fn(masked: &str, fn_name: &str) -> bool {
    let needle = format!("fn {fn_name}");
    let Some(pos) = masked.find(&needle) else {
        return false;
    };
    let before_ok = pos == 0
        || !masked[..pos]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let after = &masked[pos + needle.len()..];
    let after_ok =
        after.starts_with('(') || after.starts_with('<') || after.starts_with(char::is_whitespace);
    before_ok && after_ok
}

fn scan_console_serial_scatter_query(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if line_declares_fn(&masked, "scatter_query") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden serial `fn scatter_query` (route via `transport::PooledTableClient` parallel fan-out)"
            ));
        }
    }
    violations
}

fn scan_gateway_duplicate_security_sync_fns(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        for &fn_name in LEGACY_GATEWAY_SECURITY_SYNC_FNS {
            if line_declares_fn(&masked, fn_name) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden duplicate `fn {fn_name}` in gateway (use `gateway_kit::security::*` SSOT)"
                ));
            }
        }
    }
    violations
}

#[test]
fn no_one_shot_controller_consensus_rpcs() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    assert!(
        files.len() > 100,
        "expected >100 production Rust files, found {}",
        files.len()
    );

    let mut saw_peers_client = false;
    let mut saw_rpc_client = false;
    let mut violations = Vec::new();
    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_one_shot_consensus_rpcs(rel, &content));
        if rel == CONTROLLER_CONSENSUS_PEERS_REL && content.contains("ConsensusPeerClient") {
            saw_peers_client = true;
        }
        if rel == TRANSPORT_CONTROL_RPC_REL && content.contains("ConsensusPeerClient") {
            saw_rpc_client = true;
        }
    }

    assert!(
        saw_peers_client,
        "{CONTROLLER_CONSENSUS_PEERS_REL}: expected canonical `ConsensusPeerClient`"
    );
    assert!(
        saw_rpc_client,
        "{TRANSPORT_CONTROL_RPC_REL}: expected canonical `ConsensusPeerClient`"
    );
    assert!(
        violations.is_empty(),
        "One-shot controller consensus RPC violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn no_duplicate_gw_table_schema_cache_or_console_serial_scatter() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut saw_gw_table = false;
    let mut console_query_files = 0usize;
    let mut saw_console_pooled = false;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        if rel == GW_TABLE_BACKEND_REL {
            saw_gw_table = true;
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            assert!(
                content.contains("PooledTableClient"),
                "{GW_TABLE_BACKEND_REL}: expected canonical `PooledTableClient`"
            );
            violations.extend(scan_gw_table_duplicate_schema_cache(rel, &content));
        } else if rel.starts_with(CONSOLE_TABLE_QUERY_PREFIX) {
            console_query_files += 1;
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            if rel == CONSOLE_TABLE_QUERY_MOD_REL && content.contains("PooledTableClient") {
                saw_console_pooled = true;
            }
            violations.extend(scan_console_serial_scatter_query(rel, &content));
        }
    }

    assert!(saw_gw_table, "missing `{GW_TABLE_BACKEND_REL}`");
    assert!(
        console_query_files >= 2,
        "expected >=2 production files under `{CONSOLE_TABLE_QUERY_PREFIX}`, found {console_query_files}"
    );
    assert!(
        saw_console_pooled,
        "{CONSOLE_TABLE_QUERY_MOD_REL}: expected canonical `PooledTableClient`"
    );
    assert!(
        violations.is_empty(),
        "Duplicate gw-table schema cache / Console serial scatter violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn gateways_use_gateway_kit_security_sync_ssot() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut seen_targets = vec![false; GATEWAY_SECURITY_SYNC_TARGETS.len()];
    let mut violations = Vec::new();

    for (rel, path) in &files {
        if !(rel.starts_with("apps/gw-") && rel.contains("/src/")) {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_gateway_duplicate_security_sync_fns(rel, &content));
        if let Some(idx) = GATEWAY_SECURITY_SYNC_TARGETS
            .iter()
            .position(|target| target == rel)
        {
            seen_targets[idx] = true;
            assert!(
                content.contains("gateway_kit::security::"),
                "{rel}: expected canonical `gateway_kit::security::*` call"
            );
        }
    }

    for (idx, target) in GATEWAY_SECURITY_SYNC_TARGETS.iter().enumerate() {
        assert!(
            seen_targets[idx],
            "missing expected gateway file `{target}`"
        );
    }
    assert!(
        violations.is_empty(),
        "Gateway security sync SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn pack16_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let consensus_sample = r#"
        // request_vote_once, consensus_heartbeat_once, replicate_batch_once, post_single_peer_json in comments are ignored.
        fn bad_consensus() {
            let _ = "request_vote_once post_single_peer_json";
            let _ = request_vote_once();
            let _ = consensus_heartbeat_once();
            let _ = replicate_batch_once();
            let _ = post_single_peer_json();
        }
        #[cfg(test)]
        fn ok_in_test() {
            let _ = request_vote_once();
            let _ = post_single_peer_json();
        }
    "#;
    let consensus_hits = scan_one_shot_consensus_rpcs(
        "crates/transport/src/control/client/rpc.rs",
        consensus_sample,
    );
    assert_eq!(
        consensus_hits.len(),
        4,
        "unexpected consensus hits: {consensus_hits:?}"
    );

    let gw_table_sample = r#"
        // schemas_by_name in comment is ignored.
        struct BadBackend {
            schemas_by_name: ShardedCache<String, TableSchema>,
        }
        fn strings() {
            let _ = "schemas_by_name";
        }
        #[cfg(test)]
        mod tests {
            struct TestBackend { schemas_by_name: () }
        }
    "#;
    let gw_table_hits = scan_gw_table_duplicate_schema_cache(GW_TABLE_BACKEND_REL, gw_table_sample);
    assert_eq!(
        gw_table_hits.len(),
        1,
        "unexpected gw-table hits: {gw_table_hits:?}"
    );

    let console_sample = r#"
        // fn scatter_query() in comment is ignored.
        fn scatter_query<T>() {}
        fn strings() {
            let _ = "fn scatter_query(";
        }
        #[cfg(test)]
        fn scatter_query() {}
    "#;
    let console_hits =
        scan_console_serial_scatter_query(CONSOLE_TABLE_QUERY_MOD_REL, console_sample);
    assert_eq!(
        console_hits.len(),
        1,
        "unexpected console hits: {console_hits:?}"
    );

    let gateway_sample = r#"
        // fn sync_authority_quarantine() and fn sync_nfs_quarantine() in comments are ignored.
        fn sync_authority_quarantine() {}
        fn sync_gateway_quarantine() {}
        fn sync_nfs_quarantine() {}
        fn sync_authority_security() {}
        fn sync_gateway_security() {}
        fn strings() {
            let _ = "fn sync_authority_quarantine(";
        }
        #[cfg(test)]
        fn sync_authority_security() {}
    "#;
    let gateway_hits =
        scan_gateway_duplicate_security_sync_fns("apps/gw-webdav/src/gateway.rs", gateway_sample);
    assert_eq!(
        gateway_hits.len(),
        5,
        "unexpected gateway hits: {gateway_hits:?}"
    );
}

const CONSOLE_SRC_PREFIX: &str = "apps/console/src/";
const CONSOLE_TELEMETRY_CACHE_REL: &str = "apps/console/src/provider/telemetry_cache.rs";
const POOL_BRANCH_OVERLAY_WRITE_REL: &str = "crates/pool/src/branch/overlay/write.rs";

fn scan_console_fallback_agent_cache(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if masked.trim().is_empty() {
            continue;
        }
        let idents = rust_identifiers(&masked);
        if idents
            .windows(2)
            .any(|pair| pair == ["struct", "FallbackAgentCache"])
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `struct FallbackAgentCache` in Console (delegate to `AgentPool::agent_client_for` / `DirectPeerPool`)"
            ));
        }
        if line_declares_fn(&masked, "fallback_agent_client") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `fn fallback_agent_client` in Console (delegate to `AgentPool::agent_client_for`)"
            ));
        }
    }
    violations
}

fn scan_branch_overlay_legacy_tx_waits(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if masked.trim().is_empty() {
            continue;
        }
        for ident in rust_identifiers(&masked) {
            if ident == "transaction_wait" || ident == "begin_write_wait" {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden legacy `{ident}` in branch overlay write path (use `Store::commit_kv_ops`)"
                ));
            }
        }
    }
    violations
}

#[test]
fn no_console_fallback_agent_cache() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut console_files = 0usize;
    let mut saw_telemetry_cache = false;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        if !rel.starts_with(CONSOLE_SRC_PREFIX) {
            continue;
        }
        console_files += 1;
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        if rel == CONSOLE_TELEMETRY_CACHE_REL && content.contains("agent_client_for(") {
            saw_telemetry_cache = true;
        }
        violations.extend(scan_console_fallback_agent_cache(rel, &content));
    }

    assert!(
        console_files >= 10,
        "expected >=10 production files under `{CONSOLE_SRC_PREFIX}`, found {console_files}"
    );
    assert!(
        saw_telemetry_cache,
        "{CONSOLE_TELEMETRY_CACHE_REL}: expected `agent_client_for(` delegation to `AgentPool`"
    );
    assert!(
        violations.is_empty(),
        "Console FallbackAgentCache violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn branch_overlay_write_uses_commit_kv_ops() {
    let root = workspace_root();
    let content = model::fs::read_text(&root.join(POOL_BRANCH_OVERLAY_WRITE_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {POOL_BRANCH_OVERLAY_WRITE_REL}: {e}"));
    let violations = scan_branch_overlay_legacy_tx_waits(POOL_BRANCH_OVERLAY_WRITE_REL, &content);
    assert!(
        content.contains("commit_kv_ops("),
        "{POOL_BRANCH_OVERLAY_WRITE_REL}: expected canonical `commit_kv_ops(`"
    );
    assert!(
        violations.is_empty(),
        "Branch overlay write commit_kv_ops violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn pack17_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let console_sample = r#"
        // struct FallbackAgentCache and fn fallback_agent_client() in comments are ignored.
        struct FallbackAgentCache {
            generation: u64,
        }
        impl Resolver {
            fn fallback_agent_client(&self, node_id: &str) -> Option<AgentClient> {
                let _ = "struct FallbackAgentCache fn fallback_agent_client(";
                None
            }
        }
        #[cfg(test)]
        mod tests {
            struct FallbackAgentCache;
            fn fallback_agent_client() {}
        }
    "#;
    let console_hits =
        scan_console_fallback_agent_cache(CONSOLE_TELEMETRY_CACHE_REL, console_sample);
    assert_eq!(
        console_hits.len(),
        2,
        "unexpected console fallback hits: {console_hits:?}"
    );

    let branch_write_sample = r#"
        // store.transaction_wait(w, |_| Ok(())) and store.begin_write_wait(w) in comments are ignored.
        fn write_batch(store: &Store) {
            let guard = store.begin_overlay_write_wait(WRITE_WAIT).unwrap();
            let _ = "transaction_wait begin_write_wait";
            let _ = store.transaction_wait(WRITE_WAIT, |_| Ok(()));
            let _ = store.begin_write_wait(WRITE_WAIT);
            let _ = guard;
        }
        #[cfg(test)]
        fn ok_in_test(store: &Store) {
            let _ = store.transaction_wait(WRITE_WAIT, |_| Ok(()));
            let _ = store.begin_write_wait(WRITE_WAIT);
        }
    "#;
    let branch_hits =
        scan_branch_overlay_legacy_tx_waits(POOL_BRANCH_OVERLAY_WRITE_REL, branch_write_sample);
    assert_eq!(
        branch_hits.len(),
        2,
        "unexpected branch overlay write hits: {branch_hits:?}"
    );
}

const AUTHZ_PRINCIPAL_REL: &str = "crates/contracts/src/authz/principal.rs";
const PRINCIPAL_AUTHENTICATED_ALLOWLIST_PREFIXES: &[&str] =
    &["crates/auth/src/", "crates/transport/src/"];

fn scan_principal_deserialize_ban(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    let mut pending_derive_deserialize = false;

    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.contains("derive(") && rust_identifiers(trimmed).contains(&"Deserialize") {
            pending_derive_deserialize = true;
        }
        let idents = rust_identifiers(trimmed);
        if idents.windows(2).any(|w| w == ["struct", "Principal"]) {
            if pending_derive_deserialize {
                violations.push(format!(
                    "{rel}:{line_no}: `Principal` must never derive `Deserialize`"
                ));
            }
            pending_derive_deserialize = false;
        } else if !trimmed.starts_with("#[") {
            pending_derive_deserialize = false;
        }
        if idents.contains(&"Deserialize") && idents.windows(2).any(|w| w == ["for", "Principal"]) {
            violations.push(format!(
                "{rel}:{line_no}: `Principal` must never implement `Deserialize`"
            ));
        }
    }
    violations
}

fn scan_principal_authenticated_calls(rel: &str, content: &str) -> Vec<String> {
    if rel == AUTHZ_PRINCIPAL_REL
        || PRINCIPAL_AUTHENTICATED_ALLOWLIST_PREFIXES
            .iter()
            .any(|prefix| rel.starts_with(prefix))
    {
        return Vec::new();
    }
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if masked.contains("Principal::authenticated(") {
            violations.push(format!(
                "{rel}:{line_no}: `Principal::authenticated(` is restricted to crates/auth/src and crates/transport/src"
            ));
        }
    }
    violations
}

#[test]
fn authz_principal_unforgeable_and_authenticated_constructor_allowlisted() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut saw_principal = false;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        if rel == AUTHZ_PRINCIPAL_REL {
            saw_principal = true;
            assert!(
                content.contains("pub fn authenticated("),
                "{AUTHZ_PRINCIPAL_REL}: expected `Principal::authenticated(` constructor"
            );
            violations.extend(scan_principal_deserialize_ban(rel, &content));
        }
        violations.extend(scan_principal_authenticated_calls(rel, &content));
    }

    assert!(saw_principal, "missing `{AUTHZ_PRINCIPAL_REL}`");
    assert!(
        violations.is_empty(),
        "Authz Principal unforgeability violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    let bad_principal = r#"
        #[derive(Clone, Serialize, Deserialize)]
        pub struct Principal { arn: String }
        impl<'de> Deserialize<'de> for Principal {}
    "#;
    assert_eq!(
        scan_principal_deserialize_ban(AUTHZ_PRINCIPAL_REL, bad_principal).len(),
        2
    );

    let bad_caller = r#"
        // Principal::authenticated( in comment is ignored
        fn forge() {
            let _ = "Principal::authenticated(";
            let _ = Principal::authenticated(spec);
        }
        #[cfg(test)]
        fn ok_in_test() {
            let _ = Principal::authenticated(spec);
        }
    "#;
    assert_eq!(
        scan_principal_authenticated_calls("apps/gw-s3/src/bad.rs", bad_caller).len(),
        1
    );
    assert!(scan_principal_authenticated_calls("crates/auth/src/ok.rs", bad_caller).is_empty());
    assert!(
        scan_principal_authenticated_calls("crates/transport/src/ok.rs", bad_caller).is_empty()
    );
}

const GW_TABLE_SRC_PREFIX: &str = "apps/gw-table/src/";
const GW_TABLE_MAPPER_MOD_REL: &str = "apps/gw-table/src/mapper/mod.rs";
const GW_NFS_GATEWAY_REL: &str = "apps/gw-nfs/src/gateway.rs";

fn scan_gw_table_legacy_table_name(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        if code.contains("\"table_name\"") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden snake_case `\"table_name\"` JSON alias (use canonical `\"TableName\"` via `TargetSpec::tables`)"
            ));
        }
        let masked = mask_rust_string_literals(&code);
        if rust_identifiers(&masked).contains(&"extract_table_name_field") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden duplicate `extract_table_name_field` (use `mapper::TargetSpec::tables` SSOT)"
            ));
        }
    }
    violations
}

fn scan_gw_nfs_supervised_worker(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if rust_identifiers(&masked).contains(&"SupervisedWorker") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `SupervisedWorker` quarantine loop in `{GW_NFS_GATEWAY_REL}` (use `gateway_kit::runtime::spawn_periodic_blocking_task`)"
            ));
        }
    }
    violations
}

#[test]
fn gw_table_target_spec_and_gw_nfs_periodic_sync_ssot() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut saw_mapper_mod = false;
    let mut saw_nfs_gateway = false;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        if rel.starts_with(GW_TABLE_SRC_PREFIX) {
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            if rel == GW_TABLE_MAPPER_MOD_REL {
                saw_mapper_mod = true;
                assert!(
                    content.contains("pub struct TargetSpec") && content.contains("pub fn tables"),
                    "{GW_TABLE_MAPPER_MOD_REL}: expected canonical `TargetSpec::tables` SSOT"
                );
            }
            violations.extend(scan_gw_table_legacy_table_name(rel, &content));
        } else if rel == GW_NFS_GATEWAY_REL {
            saw_nfs_gateway = true;
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            assert!(
                content.contains("gateway_kit::runtime::spawn_periodic_blocking_task"),
                "{GW_NFS_GATEWAY_REL}: expected canonical `gateway_kit::runtime::spawn_periodic_blocking_task`"
            );
            violations.extend(scan_gw_nfs_supervised_worker(rel, &content));
        }
    }

    assert!(saw_mapper_mod, "missing `{GW_TABLE_MAPPER_MOD_REL}`");
    assert!(saw_nfs_gateway, "missing `{GW_NFS_GATEWAY_REL}`");
    assert!(
        violations.is_empty(),
        "WP3-slice SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wp3_slice_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let gw_table_sample = r#"
        // "table_name" and extract_table_name_field() in comments are ignored.
        fn bad_extract(obj: &Map<String, Value>) {
            let _ = extract_table_name_field(obj);
            let _ = obj.get("table_name");
            let _ = "extract_table_name_field";
        }
        #[cfg(test)]
        mod tests {
            fn test_rejects() {
                let _ = json!({ "table_name": "orders" });
                let _ = extract_table_name_field(&v);
            }
        }
    "#;
    let gw_table_hits =
        scan_gw_table_legacy_table_name("apps/gw-table/src/vector/http.rs", gw_table_sample);
    assert_eq!(
        gw_table_hits.len(),
        2,
        "unexpected gw-table legacy hits: {gw_table_hits:?}"
    );

    let gw_nfs_sample = r#"
        // SupervisedWorker::spawn(...) in comments is ignored.
        struct BadNode {
            worker: Option<SupervisedWorker>,
        }
        fn strings() {
            let _ = "SupervisedWorker";
        }
        #[cfg(test)]
        mod tests {
            fn test_worker(_w: SupervisedWorker) {}
        }
    "#;
    let gw_nfs_hits = scan_gw_nfs_supervised_worker(GW_NFS_GATEWAY_REL, gw_nfs_sample);
    assert_eq!(
        gw_nfs_hits.len(),
        1,
        "unexpected gw-nfs worker hits: {gw_nfs_hits:?}"
    );
}

const CONTRACTS_HEADERS_REL: &str = "crates/contracts/src/headers.rs";

fn scan_wp4a_removed_identity_symbols(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        for forbidden in [
            "reporter_node_id",
            "AUTOPILOT_API_TOKEN",
            "autopilot_api_token",
        ] {
            if idents.contains(&forbidden) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden removed WP4a identity/token symbol `{forbidden}`"
                ));
            }
        }
        if trimmed.contains("headers::ACTOR") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `headers::ACTOR` usage (identity must come from verified credentials)"
            ));
        }
        if rel == CONTRACTS_HEADERS_REL && idents.windows(3).any(|w| w == ["pub", "const", "ACTOR"])
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `pub const ACTOR` in `{CONTRACTS_HEADERS_REL}`"
            ));
        }
    }
    violations
}

#[test]
fn wp4a_removed_identity_and_token_symbols_are_permanently_banned() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut saw_headers_rs = false;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        if rel == CONTRACTS_HEADERS_REL {
            saw_headers_rs = true;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wp4a_removed_identity_symbols(rel, &content));
    }

    assert!(saw_headers_rs, "missing `{CONTRACTS_HEADERS_REL}`");
    assert!(
        violations.is_empty(),
        "WP4a removed identity/token symbol violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wp4a_ssot_guard_detector_catches_synthetic_violations_and_ignores_comments_and_tests() {
    let sample = r#"
        // reporter_node_id, AUTOPILOT_API_TOKEN, autopilot_api_token, headers::ACTOR in comments are ignored.
        struct BadDto {
            reporter_node_id: String,
            autopilot_api_token: Option<String>,
        }
        fn bad_calls() {
            let _ = "reporter_node_id AUTOPILOT_API_TOKEN autopilot_api_token headers::ACTOR";
            let _ = model::env::AUTOPILOT_API_TOKEN;
            let _ = contracts::headers::ACTOR;
        }
        #[cfg(test)]
        mod tests {
            fn test_only() {
                let _ = model::env::AUTOPILOT_API_TOKEN;
                let _ = contracts::headers::ACTOR;
            }
        }
    "#;
    let hits = scan_wp4a_removed_identity_symbols("apps/controller/src/bad.rs", sample);
    assert_eq!(hits.len(), 4, "unexpected WP4a symbol hits: {hits:?}");

    let headers_sample = r#"
        // pub const ACTOR: &str = "x-gamja-actor";
        pub const ACTOR: &str = "x-gamja-actor";
    "#;
    let header_hits = scan_wp4a_removed_identity_symbols(CONTRACTS_HEADERS_REL, headers_sample);
    assert_eq!(
        header_hits.len(),
        1,
        "unexpected WP4a header constant hits: {header_hits:?}"
    );
}

const TRANSPORT_SERVER_PREFIX: &str = "crates/transport/src/server/";
const TRANSPORT_RBAC_REL: &str = "crates/transport/src/server/rbac.rs";
const AUTHZ_EVAL_SRC_PREFIX: &str = "crates/contracts/src/authz/";
const AUTHZ_EVALUATE_ALLOWLIST_PREFIXES: &[&str] =
    &["crates/auth/src/authz/", "crates/transport/src/server/"];

const FORBIDDEN_TRANSPORT_NS_LITERALS: &[&str] = &[
    "\"authz\"",
    "\"authz-resource\"",
    "\"identity\"",
    "\"s3-state\"",
    "\"nfs-\"",
    "\"registry\"",
    "\"webdav-locks\"",
    "\"web-multipart\"",
    "\"branches\"",
    "\"projections\"",
    "\"autorag\"",
    "\"__gamja_",
];

const FORBIDDEN_TRANSPORT_NS_IDENTS: &[&str] = &[
    "SHIELD_STATE_NS",
    "BRANCH_STATE_NS",
    "BRANCH_TABLE_STATE_NS",
    "AUTO_RAG_STATE_NS",
    "PROJECTION_STATE_NS",
];

fn scan_transport_server_legacy_rbac_tables(rel: &str, content: &str) -> Vec<String> {
    if !rel.starts_with(TRANSPORT_SERVER_PREFIX) {
        return Vec::new();
    }
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(&masked);
        if line_declares_fn(&masked, "state_namespace_access") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden local `fn state_namespace_access` in transport server (use `contracts::state::namespace::STATE_NAMESPACES` + `PEER_POLICIES`)"
            ));
        }
        if line_declares_fn(&masked, "validate_state_namespace") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden local `fn validate_state_namespace` in transport server (delegate to `contracts::state::namespace::validate_state_namespace`)"
            ));
        }
        if line_declares_fn(&masked, "object_scope_allowed")
            || idents.contains(&"object_scope_allowed")
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `object_scope_allowed` in transport server (use `PEER_POLICIES`)"
            ));
        }
        for ident in FORBIDDEN_TRANSPORT_NS_IDENTS {
            if idents.contains(ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden ad-hoc namespace constant `{ident}` in transport server (use `STATE_NAMESPACES`)"
                ));
            }
        }
        for lit in FORBIDDEN_TRANSPORT_NS_LITERALS {
            if code.contains(lit) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden ad-hoc state namespace literal {lit} in transport server (use `STATE_NAMESPACES`)"
                ));
            }
        }
    }
    violations
}

fn scan_authz_evaluate_calls(rel: &str, content: &str) -> Vec<String> {
    if rel.starts_with(AUTHZ_EVAL_SRC_PREFIX)
        || AUTHZ_EVALUATE_ALLOWLIST_PREFIXES
            .iter()
            .any(|prefix| rel.starts_with(prefix))
    {
        return Vec::new();
    }
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let direct_call = trimmed.contains("contracts::authz::evaluate")
            || trimmed.contains("contracts::authz::eval::evaluate")
            || trimmed.contains("authz::evaluate")
            || trimmed.contains("authz::eval::evaluate");
        let import_call = trimmed.starts_with("use ")
            && trimmed.contains("authz")
            && rust_identifiers(trimmed)
                .iter()
                .any(|id| *id == "evaluate" || *id == "evaluate_trust_policy");
        if direct_call || import_call {
            violations.push(format!(
                "{rel}:{line_no}: `contracts::authz::evaluate` is restricted to `crates/auth/src/authz` and `crates/transport/src/server`: {trimmed}"
            ));
        }
    }
    violations
}

#[test]
fn transport_peer_rbac_uses_peer_policies_ssot() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut saw_rbac = false;
    let mut transport_server_files = 0usize;
    let mut violations = Vec::new();

    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        if rel.starts_with(TRANSPORT_SERVER_PREFIX) {
            transport_server_files += 1;
            violations.extend(scan_transport_server_legacy_rbac_tables(rel, &content));
            if rel == TRANSPORT_RBAC_REL {
                saw_rbac = true;
                let prod_code: String = strip_rust_comments(&extract_production_lines(&content))
                    .into_iter()
                    .map(|(_, line)| line)
                    .collect::<Vec<_>>()
                    .join("\n");
                for required in ["PEER_POLICIES", "evaluate(", "Principal::authenticated("] {
                    assert!(
                        prod_code.contains(required),
                        "{TRANSPORT_RBAC_REL}: missing required SSOT usage `{required}` in production code"
                    );
                }
            }
        }
        violations.extend(scan_authz_evaluate_calls(rel, &content));
    }

    assert!(saw_rbac, "missing `{TRANSPORT_RBAC_REL}`");
    assert!(
        transport_server_files >= 10,
        "expected >=10 production files under `{TRANSPORT_SERVER_PREFIX}`, found {transport_server_files}"
    );
    assert!(
        violations.is_empty(),
        "Transport peer authz SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wp4b_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let bad_transport_server = r#"
        // fn state_namespace_access, fn object_scope_allowed, and "s3-state" in comments are ignored.
        fn state_namespace_access(role: PeerRole, ns: &str) -> Option<bool> {
            match ns {
                "s3-state" | "branches" => Some(false),
                SHIELD_STATE_NS => Some(true),
                _ => None,
            }
        }
        fn object_scope_allowed(role: PeerRole, scope: &str) -> bool {
            let _ = role;
            scope == "user"
        }
        fn validate_state_namespace(ns: &str) -> Result<()> {
            let _ = ns;
            Ok(())
        }
        #[cfg(test)]
        mod tests {
            fn state_namespace_access() {}
            fn object_scope_allowed() {}
            const NS: &str = "s3-state";
        }
    "#;
    let transport_hits =
        scan_transport_server_legacy_rbac_tables(TRANSPORT_RBAC_REL, bad_transport_server);
    assert_eq!(
        transport_hits.len(),
        6,
        "unexpected transport server hits: {transport_hits:?}"
    );

    let bad_eval_caller = r#"
        // contracts::authz::evaluate in comment is ignored.
        use contracts::authz::evaluate;
        fn bypass() {
            let _ = "contracts::authz::evaluate";
            let _ = contracts::authz::evaluate(&set, &req, &mut NoTrace);
            let _ = authz::evaluate_trust_policy(&trust, "t", &req, &mut NoTrace);
        }
        #[cfg(test)]
        fn ok_in_test() {
            let _ = contracts::authz::evaluate(&set, &req, &mut NoTrace);
        }
    "#;
    let eval_hits = scan_authz_evaluate_calls("apps/gw-s3/src/bad.rs", bad_eval_caller);
    assert_eq!(
        eval_hits.len(),
        3,
        "unexpected authz evaluate hits: {eval_hits:?}"
    );
    assert!(scan_authz_evaluate_calls("crates/auth/src/authz/eval.rs", bad_eval_caller).is_empty());
    assert!(scan_authz_evaluate_calls(TRANSPORT_RBAC_REL, bad_eval_caller).is_empty());
}

const TABLE_BRANCH_WRITE_REL: &str = "crates/table/src/engine/branch/write.rs";
const AUTO_RAG_WORKER_REL: &str = "crates/table/src/auto_rag/worker.rs";
const AUTO_RAG_STORE_REL: &str = "crates/table/src/auto_rag/store.rs";
const POOL_BRANCH_MUTATE_REL: &str = "crates/pool/src/branch/catalog/mutate.rs";
const POOL_BRANCH_DIFF_MERGE_REL: &str = "crates/pool/src/branch/diff_merge.rs";
const AGENT_TABLE_RUNTIME_BRANCH_REL: &str = "apps/agent/src/table_runtime/branch_ops.rs";

const A13_NO_DIRECT_STORE_WRITES_RELS: &[&str] = &[
    TABLE_BRANCH_WRITE_REL,
    AUTO_RAG_WORKER_REL,
    AUTO_RAG_STORE_REL,
    POOL_BRANCH_MUTATE_REL,
    POOL_BRANCH_DIFF_MERGE_REL,
];

fn scan_a13_direct_store_write_bypasses(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if masked.trim().is_empty() {
            continue;
        }
        let idents = rust_identifiers(&masked);
        for forbidden in [
            "transaction_wait",
            "begin_write_wait",
            "begin_overlay_write_wait",
        ] {
            if idents.contains(&forbidden) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden direct Store write `{forbidden}` bypassing DurabilityBridge / PoolApprovalRuntime"
                ));
            }
        }
        if rel == POOL_BRANCH_OVERLAY_WRITE_REL {
            let compact: String = masked.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains(".commit_kv_ops(") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden direct receiver `.commit_kv_ops(` bypassing `branch::commit::commit_kv_ops`"
                ));
            }
        } else if idents.contains(&"commit_kv_ops") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden direct `commit_kv_ops` bypassing DurabilityBridge / PoolApprovalRuntime"
            ));
        }
        if rel == AGENT_TABLE_RUNTIME_BRANCH_REL && masked.contains("BranchStore::new(") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden unbridged `BranchStore::new(` (use `BranchStore::with_runtime`)"
            ));
        }
    }
    violations
}

#[test]
fn a13_branch_and_autorag_route_through_durability_bridge() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for &rel in A13_NO_DIRECT_STORE_WRITES_RELS {
        let content = model::fs::read_text(&root.join(rel), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_a13_direct_store_write_bypasses(rel, &content));
    }

    let table_branch_write =
        model::fs::read_text(&root.join(TABLE_BRANCH_WRITE_REL), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {TABLE_BRANCH_WRITE_REL}: {e}"));
    assert!(
        table_branch_write.contains("self.bridge.before_write(")
            && table_branch_write.contains("self.bridge.after_commit("),
        "{TABLE_BRANCH_WRITE_REL}: expected `DurabilityBridge` gating"
    );

    let auto_rag_worker = model::fs::read_text(&root.join(AUTO_RAG_WORKER_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {AUTO_RAG_WORKER_REL}: {e}"));
    assert!(
        auto_rag_worker.contains("commit_auto_rag_tx("),
        "{AUTO_RAG_WORKER_REL}: expected `TableEngine::commit_auto_rag_tx(` bridge routing"
    );

    let overlay_write =
        model::fs::read_text(&root.join(POOL_BRANCH_OVERLAY_WRITE_REL), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {POOL_BRANCH_OVERLAY_WRITE_REL}: {e}"));
    violations.extend(scan_a13_direct_store_write_bypasses(
        POOL_BRANCH_OVERLAY_WRITE_REL,
        &overlay_write,
    ));

    let agent_branch =
        model::fs::read_text(&root.join(AGENT_TABLE_RUNTIME_BRANCH_REL), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {AGENT_TABLE_RUNTIME_BRANCH_REL}: {e}"));
    assert!(
        agent_branch.contains("BranchStore::with_runtime("),
        "{AGENT_TABLE_RUNTIME_BRANCH_REL}: expected `BranchStore::with_runtime(`"
    );
    violations.extend(scan_a13_direct_store_write_bypasses(
        AGENT_TABLE_RUNTIME_BRANCH_REL,
        &agent_branch,
    ));

    assert!(
        violations.is_empty(),
        "A13 DurabilityBridge / PoolApprovalRuntime bypass violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn a13_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let routed_sample = r#"
        // store.commit_kv_ops(&ops, w), store.transaction_wait(w, |_| Ok(())), store.begin_overlay_write_wait(w) in comments are ignored.
        fn bypass_writes(store: &Store) {
            let _ = "store.commit_kv_ops store.transaction_wait begin_write_wait begin_overlay_write_wait";
            let g = store.begin_overlay_write_wait(W).unwrap();
            let _ = g.commit_kv_ops(&ops, W);
            let _ = store.transaction_wait(W, |_| Ok(()));
            let _ = store.begin_write_wait(W);
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test(store: &Store) {
                let _ = store.commit_kv_ops(&ops, W);
                let _ = store.transaction_wait(W, |_| Ok(()));
            }
        }
    "#;
    let routed_hits = scan_a13_direct_store_write_bypasses(AUTO_RAG_WORKER_REL, routed_sample);
    assert_eq!(
        routed_hits.len(),
        4,
        "unexpected routed module bypass hits: {routed_hits:?}"
    );

    let overlay_sample = r#"
        // overlay_guard.commit_kv_ops(&kv_ops, WRITE_WAIT) in comments is ignored.
        fn write_overlay(store: &Store, bridge: &dyn KvDurabilityPort) {
            let _ = "overlay_guard.commit_kv_ops(";
            let g = store.begin_overlay_write_wait(W).unwrap();
            let _ = g.commit_kv_ops(&ops, W);
            let _ = commit_kv_ops(store, bridge, &ops);
        }
        #[cfg(test)]
        fn ok_in_test(store: &Store) {
            let g = store.begin_overlay_write_wait(W).unwrap();
            let _ = g.commit_kv_ops(&ops, W);
        }
    "#;
    let overlay_hits =
        scan_a13_direct_store_write_bypasses(POOL_BRANCH_OVERLAY_WRITE_REL, overlay_sample);
    assert_eq!(
        overlay_hits.len(),
        2,
        "unexpected overlay bypass hits: {overlay_hits:?}"
    );

    let agent_sample = r#"
        // BranchStore::new(store) in comment is ignored.
        fn unbridged(store: Arc<Store>) -> BranchStore {
            let _ = "BranchStore::new(";
            BranchStore::new(store)
        }
        #[cfg(test)]
        fn ok_in_test(store: Arc<Store>) -> BranchStore {
            BranchStore::new(store)
        }
    "#;
    let agent_hits =
        scan_a13_direct_store_write_bypasses(AGENT_TABLE_RUNTIME_BRANCH_REL, agent_sample);
    assert_eq!(
        agent_hits.len(),
        1,
        "unexpected agent branch hits: {agent_hits:?}"
    );
}

const WP3C_ADMIN_CLAIM_WIRE_DTO_ALLOWLIST: &[&str] = &[
    "crates/contracts/src/ops/auth.rs",
    "apps/controller/src/store/commands/types.rs",
];
const MODEL_CRYPTO_REL: &str = "crates/model/src/crypto.rs";
const MODEL_PATTERN_REL: &str = "crates/model/src/pattern.rs";
const GATEWAY_SECURITY_RS_REL: &str = "crates/gateway-kit/src/security.rs";
const WP3C_FORBIDDEN_AUTHZ_IDENTS: &[&str] = &[
    "policy_csv",
    "CompiledIamPolicy",
    "whole_bucket",
    "covers_s3_bucket_objects",
    "eval_effective_rules",
    "rules_can_attempt",
    "require_admin",
    "console_admin",
    "sync_quarantine",
    "sync_quarantine_with",
    "sync_quarantine_and_revocation",
];

fn scan_wp3c_zero_trace_legacy_authz(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        for &forbidden in WP3C_FORBIDDEN_AUTHZ_IDENTS {
            if idents.contains(&forbidden) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden purged Authz/Gateway symbol `{forbidden}`"
                ));
            }
        }
        if idents.contains(&"admin_claim") && !WP3C_ADMIN_CLAIM_WIRE_DTO_ALLOWLIST.contains(&rel) {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `admin_claim` outside wire-inert DTO allowlist"
            ));
        }
        if trimmed.contains("iam_policy::") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden purged `iam_policy::` path"
            ));
        }
        if trimmed.contains("rbac::") && !rel.starts_with("crates/transport/src/") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden purged `rbac::` path outside transport peer-policy module"
            ));
        }
        if rel != MODEL_CRYPTO_REL && line_declares_fn(trimmed, "ct_eq") {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `fn ct_eq` (use `model::crypto::ct_eq` SSOT)"
            ));
        }
        if rel != MODEL_PATTERN_REL && line_declares_fn(trimmed, "glob_match") {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `fn glob_match` (use `model::pattern::glob_match` SSOT)"
            ));
        }
    }
    violations
}

/// Gateways without an `auth::Authority` (quarantine-only) may call the tracked primitive directly.
const QUARANTINE_ONLY_SECURITY_SYNC_ALLOWLIST: &[&str] = &["apps/gw-nfs/src/gateway.rs"];
const IAM_ACTIONS_DIR_REL: &str = "crates/contracts/src/iam_actions/";
const CANONICAL_IAM_ACTION_LITERALS: &[&str] = &["\"s3:GetObject\"", "\"iam:PassRole\""];

/// #608: one gateway security-sync loop, one `record_security_sync` owner, and zero raw IAM
/// action literals that have canonical `contracts::iam_actions` constants.
fn scan_gateway_security_sync_and_iam_literals(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(masked.trim());
        if rel.starts_with("apps/") && idents.contains(&"record_security_sync") {
            violations.push(format!(
                "{rel}:{line_no}: `record_security_sync` is owned by `gateway_kit::security::sync_authority_security_state`"
            ));
        }
        if rel.starts_with("apps/")
            && idents.contains(&"sync_security_state_tracked")
            && !QUARANTINE_ONLY_SECURITY_SYNC_ALLOWLIST.contains(&rel)
        {
            violations.push(format!(
                "{rel}:{line_no}: use `gateway_kit::security::{{spawn_authority_security_sync, sync_authority_security_state}}`"
            ));
        }
        if !rel.starts_with(IAM_ACTIONS_DIR_REL) {
            for &literal in CANONICAL_IAM_ACTION_LITERALS {
                if code.contains(literal) {
                    violations.push(format!(
                        "{rel}:{line_no}: raw IAM action literal {literal} (use `contracts::iam_actions`)"
                    ));
                }
            }
        }
    }
    violations
}

#[test]
fn gateway_security_sync_and_iam_action_literals_use_ssot() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_gateway_security_sync_and_iam_literals(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "#608 gateway security-sync / IAM action SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    let synthetic = r#"
        fn tick(a: &Authority) {
            a.authorizer().record_security_sync();
            let _ = sync_security_state_tracked(&t, &p, q, r, z);
            let _ = allowed(&req, "s3:GetObject");
            // record_security_sync "iam:PassRole"
        }
        #[cfg(test)]
        mod tests {
            fn t() { a.authorizer().record_security_sync(); let _ = "iam:PassRole"; }
        }
    "#;
    let hits = scan_gateway_security_sync_and_iam_literals("apps/gw-x/src/gateway.rs", synthetic);
    assert_eq!(hits.len(), 3, "unexpected synthetic hits: {hits:?}");
    assert!(
        scan_gateway_security_sync_and_iam_literals(
            "crates/contracts/src/iam_actions/defs.rs",
            r#"pub const PASS_ROLE: &str = "iam:PassRole";"#,
        )
        .is_empty()
    );
}

#[test]
fn wp3c_zero_trace_authz_purge_and_ssot_locks() {
    let root = workspace_root();
    for purged_dir in [
        "crates/auth/src/rbac",
        "crates/auth/src/policy",
        "crates/contracts/src/iam_policy",
    ] {
        assert!(
            !root.join(purged_dir).exists(),
            "purged legacy auth directory `{purged_dir}` must not exist"
        );
    }

    let files = collect_production_rs_files(&root);
    let mut saw_security_rs = false;
    let mut violations = Vec::new();
    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        if rel == GATEWAY_SECURITY_RS_REL {
            saw_security_rs = true;
            assert!(
                content.contains("pub fn sync_security_state(")
                    && content.contains("pub fn sync_security_state_tracked("),
                "{GATEWAY_SECURITY_RS_REL}: expected canonical `sync_security_state` and `sync_security_state_tracked`"
            );
        }
        violations.extend(scan_wp3c_zero_trace_legacy_authz(rel, &content));
    }

    assert!(saw_security_rs, "missing `{GATEWAY_SECURITY_RS_REL}`");
    assert!(
        violations.is_empty(),
        "WP3c zero-trace Authz purge & SSOT lock violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wp3c_ssot_guard_detector_catches_synthetic_violations_and_ignores_comments_and_tests() {
    let sample = r#"
        // rbac:: policy_csv iam_policy:: CompiledIamPolicy whole_bucket covers_s3_bucket_objects eval_effective_rules rules_can_attempt require_admin console_admin admin_claim sync_quarantine fn ct_eq fn glob_match
        struct CleanRole {
            allow_console_admin: bool,
        }
        fn ignored_strings() {
            let _ = "rbac:: policy_csv iam_policy:: CompiledIamPolicy require_admin console_admin admin_claim sync_quarantine";
        }
        fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }
        fn glob_match(p: &str, v: &str) -> bool { p == v }
        fn bad_authz(policy_csv: &str, whole_bucket: bool, require_admin: bool, console_admin: bool, admin_claim: &str) {
            let _ = crate::rbac::Policy::new();
            let _ = contracts::iam_policy::CompiledIamPolicy::empty();
            covers_s3_bucket_objects();
            eval_effective_rules();
            rules_can_attempt();
            sync_quarantine();
            sync_quarantine_with();
            sync_quarantine_and_revocation();
        }
        #[cfg(test)]
        mod tests {
            fn allowed_in_tests() {
                let _ = crate::rbac::Policy::new();
                let _ = "admin_claim";
                fn ct_eq(_: &[u8]) -> bool { true }
                fn glob_match(_: &str) -> bool { true }
                sync_quarantine();
            }
        }
    "#;
    let hits = scan_wp3c_zero_trace_legacy_authz("crates/auth/src/bad.rs", sample);
    assert_eq!(hits.len(), 16, "unexpected WP3c guard hits: {hits:?}");

    let admin_claim_sample = r#"
        struct OidcExternalAuthConfig {
            pub admin_claim: String,
        }
    "#;
    assert!(
        scan_wp3c_zero_trace_legacy_authz("crates/contracts/src/ops/auth.rs", admin_claim_sample)
            .is_empty()
    );
    assert!(
        scan_wp3c_zero_trace_legacy_authz(
            "apps/controller/src/store/commands/types.rs",
            admin_claim_sample
        )
        .is_empty()
    );

    let helper_sample = r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }
        pub fn glob_match(p: &str, v: &str) -> bool { p == v }
    "#;
    assert_eq!(
        scan_wp3c_zero_trace_legacy_authz(MODEL_CRYPTO_REL, helper_sample).len(),
        1
    );
    assert_eq!(
        scan_wp3c_zero_trace_legacy_authz(MODEL_PATTERN_REL, helper_sample).len(),
        1
    );

    let transport_sample = r#"
        use super::rbac::{self, AuthMode};
    "#;
    assert!(
        scan_wp3c_zero_trace_legacy_authz(
            "crates/transport/src/server/routes.rs",
            transport_sample
        )
        .is_empty()
    );
}

const WAVE5_DELETED_PATHS: &[&str] = &[
    "apps/gw-table/src/coordinator_2pc/token_cache.rs",
    "crates/replication/src/healer/orphan.rs",
    "crates/nfs/src/server/metadata_fast.rs",
    "crates/registry/src/cdc",
];

fn has_external_hex_usage(masked: &str) -> bool {
    let trimmed = masked.trim_start();
    if trimmed.starts_with("use hex;")
        || trimmed.starts_with("use hex::")
        || trimmed.starts_with("use ::hex")
    {
        return true;
    }
    for pattern in ["hex::encode(", "hex::decode(", "hex::decode_to_slice("] {
        let mut start = 0usize;
        while let Some(offset) = masked[start..].find(pattern) {
            let idx = start + offset;
            let before = &masked[..idx];
            if !(before.ends_with("model::")
                || before.ends_with("crate::")
                || before.ends_with("super::"))
            {
                return true;
            }
            start = idx + pattern.len();
        }
    }
    false
}

fn scan_wave5_external_hex(rel: &str, content: &str) -> Vec<String> {
    let all_lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line))
        .collect();
    let cleaned = strip_rust_comments(&all_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if masked.trim().is_empty() {
            continue;
        }
        if has_external_hex_usage(&masked) {
            violations.push(format!(
                "{rel}:{line_no}: forbidden external `hex` usage (use `model::hex` SSOT): {}",
                masked.trim()
            ));
        }
    }
    violations
}

fn scan_wave5_prod_ssot_locks(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);

        if rel != "crates/model/src/text.rs" && line_declares_fn(trimmed, "truncate_utf8") {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `fn truncate_utf8` (use `model::text::truncate_utf8` SSOT)"
            ));
        }
        if rel != "crates/model/src/sys_mem.rs"
            && (line_declares_fn(trimmed, "parse_proc_meminfo")
                || line_declares_fn(trimmed, "parse_cgroup_v2_memory_max"))
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate memory parser (use `model::sys_mem` SSOT)"
            ));
        }
        if rel != "crates/auth/src/cas.rs"
            && !rel.starts_with("crates/webdav/src/locking/")
            && (idents.contains(&"MAX_CAS_RETRIES") || idents.contains(&"MAX_EPOCH_CAS_RETRIES"))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden local CAS retry constant (use `auth::cas::DEFAULT_CAS_RETRIES`)"
            ));
        }
        for purged in [
            "IdempotencyTokenCache",
            "EventRing",
            "BucketNameCache",
            "ColdCache",
            "ScopeCache",
            "CookieCursorCache",
        ] {
            if idents.contains(&purged) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden purged Wave 5 custom cache/ring `{purged}`"
                ));
            }
        }
        if rel == "apps/gw-registry/src/config.rs" && idents.contains(&"work_directory") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `work_directory` in gw-registry config"
            ));
        }
        if (rel.starts_with("crates/registry/") || rel.starts_with("apps/gw-registry/"))
            && idents.contains(&"cdc_dedup_min_bytes")
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden purged `cdc_dedup_min_bytes`"
            ));
        }
        if rel.starts_with("apps/gw-s3/") && idents.contains(&"encode_branch_key_envelope") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `encode_branch_key_envelope` (use `contracts::branch::BranchSelector::encode_envelope`)"
            ));
        }
        if (rel.starts_with("crates/objects/src/")
            && !rel.starts_with("crates/objects/src/branch/")
            && (idents.contains(&"head_object_branch") || idents.contains(&"put_object_branch")))
            || trimmed.contains("FileObjects::head_object_branch")
            || trimmed.contains("FileObjects::put_object_branch")
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `FileObjects` branch helper (use `BranchedObjectService`)"
            ));
        }
        if rel.starts_with("apps/console/") && idents.contains(&"delegate_authority_post") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden purged `delegate_authority_post`"
            ));
        }
        if rel.starts_with("apps/agent/src/runtime/")
            && (idents.contains(&"online_gc_loop")
                || idents.contains(&"scrubber_loop")
                || idents.contains(&"telemetry_loop"))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden purged agent runtime loop"
            ));
        }
    }
    violations
}

#[test]
fn wave5_ssot_locks_and_purged_files_cannot_regress() {
    let root = workspace_root();
    for deleted in WAVE5_DELETED_PATHS {
        assert!(
            !root.join(deleted).exists(),
            "purged Wave 5 path `{deleted}` must not exist"
        );
    }

    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();
    let mut violations = Vec::new();
    for path in &rs_files {
        let rel_path = path.strip_prefix(&root).unwrap_or(path);
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave5_external_hex(&rel, &content));
    }

    for (rel, path) in &collect_production_rs_files(&root) {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave5_prod_ssot_locks(rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 5a-5g SSOT lock violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wave5_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let hex_sample = r#"
        // hex::encode(x), hex::decode(y), use hex; in comments are ignored.
        use model::hex::{decode_array_lower, encode};
        use ::hex;
        fn ok_and_bad(b: &[u8]) {
            let _ = "hex::encode(b) hex::decode(b)";
            let _ = model::hex::encode(b);
            let _ = crate::hex::encode(b);
            let _ = super::hex::decode_vec("aa");
            let _ = hex::encode(b);
            let _ = ::hex::encode(b);
            let _ = hex::decode("aa");
            let _ = hex::decode_to_slice("aa", &mut []);
        }
    "#;
    let hex_hits = scan_wave5_external_hex("crates/demo/src/lib.rs", hex_sample);
    assert_eq!(hex_hits.len(), 5, "unexpected hex hits: {hex_hits:?}");

    let prod_sample = r#"
        // fn truncate_utf8, IdempotencyTokenCache, EventRing, BucketNameCache, ColdCache, ScopeCache, CookieCursorCache in comments ignored.
        const MAX_CAS_RETRIES: usize = 3;
        const MAX_EPOCH_CAS_RETRIES: usize = 3;
        fn truncate_utf8(s: &str, max: usize) -> &str { &s[..max] }
        fn parse_proc_meminfo(_: &str) -> (Option<u64>, Option<u64>) { (None, None) }
        fn parse_cgroup_v2_memory_max(_: &str) -> Option<u64> { None }
        struct IdempotencyTokenCache;
        struct EventRing;
        struct BucketNameCache;
        struct ColdCache;
        struct ScopeCache;
        struct CookieCursorCache;
        fn calls() {
            let _ = FileObjects::head_object_branch;
            let _ = FileObjects::put_object_branch;
        }
        #[cfg(test)]
        mod tests {
            fn truncate_utf8() {}
            struct IdempotencyTokenCache;
        }
    "#;
    let prod_hits = scan_wave5_prod_ssot_locks("crates/demo/src/lib.rs", prod_sample);
    assert_eq!(prod_hits.len(), 13, "unexpected prod hits: {prod_hits:?}");

    assert!(
        scan_wave5_prod_ssot_locks("crates/model/src/text.rs", "pub fn truncate_utf8() {}")
            .is_empty()
    );
    assert!(
        scan_wave5_prod_ssot_locks(
            "crates/model/src/sys_mem.rs",
            "pub fn parse_proc_meminfo() {}"
        )
        .is_empty()
    );
    assert!(
        scan_wave5_prod_ssot_locks(
            "crates/webdav/src/locking/store.rs",
            "const MAX_CAS_RETRIES: usize = 16;"
        )
        .is_empty()
    );
    assert!(
        scan_wave5_prod_ssot_locks(
            "crates/objects/src/branch/read.rs",
            "pub fn head_object_branch() {}"
        )
        .is_empty()
    );

    assert_eq!(
        scan_wave5_prod_ssot_locks(
            "apps/gw-registry/src/config.rs",
            "pub work_directory: PathBuf,"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave5_prod_ssot_locks("crates/registry/src/lib.rs", "let _ = cdc_dedup_min_bytes;")
            .len(),
        1
    );
    assert_eq!(
        scan_wave5_prod_ssot_locks(
            "apps/gw-s3/src/branch.rs",
            "fn encode_branch_key_envelope() {}"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave5_prod_ssot_locks("crates/objects/src/lib.rs", "fn head_object_branch() {}").len(),
        1
    );
    assert_eq!(
        scan_wave5_prod_ssot_locks("apps/console/src/lib.rs", "fn delegate_authority_post() {}")
            .len(),
        1
    );
    assert_eq!(
        scan_wave5_prod_ssot_locks(
            "apps/agent/src/runtime/mod.rs",
            "fn online_gc_loop() {}\nfn scrubber_loop() {}\nfn telemetry_loop() {}"
        )
        .len(),
        3
    );
}

fn scan_foundation_b_prod_purged_locks(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(&masked);
        for token in [
            "volume::extent",
            "blob::compression",
            "\\x82ext/",
            "pool/gc/relocation-cursor",
            "BCF1",
            "Option<Arc<dyn SlabPort>>",
        ] {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden purged Foundation-B symbol/prefix `{token}`"
                ));
            }
        }
        for ident in ["ExtentRef", "EXTENT_REF_PREFIX"] {
            if idents.contains(&ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden purged identifier `{ident}`"
                ));
            }
        }
    }
    violations
}

#[test]
fn foundation_b_purge_and_slab_ssot_guards() {
    let root = workspace_root();
    for removed in [
        "crates/volume/src/extent.rs",
        "crates/pool/src/gc/online/compact.rs",
        "crates/pool/src/block/cold",
        "crates/pool/src/blob/compression",
    ] {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Foundation-B path must not be reintroduced"
        );
    }

    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_foundation_b_prod_purged_locks(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Foundation-B SSOT purge violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn foundation_b_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let sample = r#"
        // volume::extent::ExtentRef and b"\x82ext/" and BCF1 in comment must be ignored.
        use volume::extent::ExtentRef;
        use crate::blob::compression;
        const P: &[u8] = EXTENT_REF_PREFIX;
        const K: &[u8] = b"\x82ext/1";
        const C: &[u8] = b"\x80pool/gc/relocation-cursor";
        const H: &[u8] = b"BCF1";
        struct S { s: Option<Arc<dyn SlabPort>> }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() {
                let _ = (b"\x82ext/", "BCF1", "volume::extent");
            }
        }
    "#;
    let hits = scan_foundation_b_prod_purged_locks("crates/pool/src/lib.rs", sample);
    assert_eq!(hits.len(), 8, "unexpected Foundation-B hits: {hits:?}");
}

fn scan_foundation_c_prod_purged_locks(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let mut sanitized = masked
            .replace("MaintenanceKind::AutoSealer", "")
            .replace("Self::AutoSealer", "");
        if rel == "crates/contracts/src/agent/telemetry.rs" && sanitized.trim() == "AutoSealer," {
            sanitized.clear();
        }
        let idents = rust_identifiers(&sanitized);
        if code.contains("GJSHD001") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden purged Foundation-C magic token `GJSHD001`"
            ));
        }
        for ident in [
            "StripeManifest",
            "ShardStore",
            "LocalShardStore",
            "ErasureReader",
            "SegmentSealer",
            "AutoSealer",
            "ManifestStore",
            "ReplicationShardHeader",
            "ReplicationManifestMutation",
            "ReplicationManifest",
        ] {
            if idents.contains(&ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden purged Foundation-C identifier `{ident}`"
                ));
            }
        }
    }
    violations
}

#[test]
fn foundation_c_purge_and_slab_ssot_guards() {
    let root = workspace_root();
    for removed in [
        "crates/replication/src/sealer",
        "crates/replication/src/auto_sealer",
        "crates/replication/src/reader",
        "crates/replication/src/shard_store",
        "crates/replication/src/reader_test.rs",
        "crates/replication/src/state/view.rs",
        "crates/pool/src/approval/manifests.rs",
        "crates/contracts/src/replication/erasure/manifest.rs",
        "crates/contracts/src/replication/erasure/shard.rs",
    ] {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Foundation-C path must not be reintroduced"
        );
    }

    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_foundation_c_prod_purged_locks(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Foundation-C SSOT purge violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn foundation_c_ssot_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    let sample = r#"
        // StripeManifest ShardStore AutoSealer GJSHD001 in comment must be ignored.
        use contracts::agent::MaintenanceKind;
        fn ok_wire() { let _ = MaintenanceKind::AutoSealer; }
        struct Bad { a: StripeManifest, b: LocalShardStore, c: ErasureReader, d: SegmentSealer }
        fn bad_more(e: AutoSealer, f: &dyn ShardStore, g: &dyn ManifestStore) {}
        const M: &[u8] = b"GJSHD001";
        enum BadMagic { ReplicationShardHeader, ReplicationManifestMutation, ReplicationManifest }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() {
                let _ = "GJSHD001";
            }
        }
    "#;
    let hits = scan_foundation_c_prod_purged_locks("crates/replication/src/lib.rs", sample);
    assert_eq!(hits.len(), 11, "unexpected Foundation-C hits: {hits:?}");
}

#[test]
fn id_vault_isolation_and_table_port_only_ssot_guards() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        if rel.starts_with("apps/controller/src/") || rel.starts_with("apps/agent/src/") {
            violations.extend(scan_forbidden_identifiers(
                rel,
                &content,
                &["id_vault"],
                "`gamja-controller` and `gamja-agent` must never depend on `id-vault`",
            ));
        }
        if rel.starts_with("crates/id-vault/src/") || rel.starts_with("apps/id-vault/src/") {
            violations.extend(scan_forbidden_identifiers(
                rel,
                &content,
                &["StateStore"],
                "`id-vault` and `gamja-id` must persist exclusively through `TablePort` (no `StateStore`)",
            ));
        }
    }
    assert!(
        violations.is_empty(),
        "id-vault SSOT isolation violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

const WAVE7E_PURGED_STATE_PATHS: &[&str] = &[
    "crates/contracts/src/state",
    "crates/transport/src/wire/state.rs",
    "crates/transport/src/client/state.rs",
    "crates/transport/src/server/state.rs",
    "crates/pool/src/protocol/state",
    "apps/agent/src/catalog/branch_state.rs",
    "apps/agent/src/catalog/state.rs",
    "apps/agent/src/runtime/projection_state.rs",
    "apps/agent/src/runtime/shield_service/state.rs",
    "apps/agent/src/table_runtime/auto_rag/state_handler.rs",
    "apps/agent/src/table_runtime/branch.rs",
    "apps/console/src/shared/state_store.rs",
];

const WAVE7E_FORBIDDEN_STATE_IDENTS: &[&str] = &[
    "StateStore",
    "StateClient",
    "PooledStateClient",
    "StateServices",
    "STATE_NAMESPACES",
    "MAX_CACHED_STATE_NAMESPACES",
];

fn scan_wave7e_purged_state_symbols(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(&masked);
        for forbidden in WAVE7E_FORBIDDEN_STATE_IDENTS {
            if idents.contains(forbidden) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden purged StateStore identifier `{forbidden}`"
                ));
            }
        }
        for literal in ["x-gamja-state-ns", "/v1/state"] {
            if code.contains(literal) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden purged state literal `{literal}`"
                ));
            }
        }
    }
    violations
}

#[test]
fn wave7e_state_store_zero_trace_purge() {
    let root = workspace_root();
    for removed in WAVE7E_PURGED_STATE_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged StateStore path must not be reintroduced"
        );
    }

    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave7e_purged_state_symbols(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Wave 7e StateStore zero-trace purge violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wave7e_state_store_purge_detector_catches_violations_and_ignores_comments_and_tests() {
    let sample = r#"
        // trait StateStore StateClient STATE_NAMESPACES /v1/state x-gamja-state-ns in comment ignored.
        pub trait StateStore {}
        fn bad(c: StateClient, p: PooledStateClient, s: StateServices) {
            let _ = STATE_NAMESPACES;
            let _ = MAX_CACHED_STATE_NAMESPACES;
            let _ = "/v1/state";
            let _ = "x-gamja-state-ns";
        }
        #[cfg(test)]
        mod tests {
            fn ignored_in_test() { let _ = "/v1/state"; }
        }
    "#;
    let hits = scan_wave7e_purged_state_symbols("crates/transport/src/lib.rs", sample);
    assert_eq!(hits.len(), 8, "unexpected Wave 7e hits: {hits:?}");
}

fn collect_deploy_files(
    dir: &std::path::Path,
    root: &std::path::Path,
    out: &mut Vec<(String, std::path::PathBuf)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_deploy_files(&path, root, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
}

#[test]
fn wave7f_track2_k8s_enroll_and_deploy_guards() {
    let root = workspace_root();

    // 1. `/v1/ctrl/enroll-k8s` must be allowlisted alongside `/v1/ctrl/enroll` in framing.rs.
    let framing_rel = "crates/transport/src/server/dispatch/framing.rs";
    let framing_src = model::fs::read_text(&root.join(framing_rel), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {framing_rel}: {e}"));
    let framing_prod = strip_rust_comments(&extract_production_lines(&framing_src));
    let has_k8s_enroll_allow = framing_prod
        .iter()
        .any(|(_, line)| line.contains("\"/v1/ctrl/enroll-k8s\""));
    assert!(
        has_k8s_enroll_allow,
        "{framing_rel} must allowlist `\"/v1/ctrl/enroll-k8s\"` for unauthenticated first-boot K8s enrollment"
    );

    // 2. Ban purged `legacyApprovalPvc`, `existingApprovalClaim`, and `joinTokenSecrets` across `tools/deploy/`.
    let mut deploy_files = Vec::new();
    collect_deploy_files(&root.join("tools/deploy"), &root, &mut deploy_files);
    assert!(
        deploy_files.len() > 20,
        "expected >20 files under tools/deploy/, found {}",
        deploy_files.len()
    );
    let forbidden_deploy_tokens = [
        "legacyApprovalPvc",
        "existingApprovalClaim",
        "joinTokenSecrets",
    ];
    let mut violations = Vec::new();
    for (rel, path) in &deploy_files {
        // `tools/deploy/helm/tests/check.py` explicitly tests that schema validation rejects these keys.
        if rel == "tools/deploy/helm/tests/check.py" {
            continue;
        }
        let Ok(content) = model::fs::read_text(path, MAX_SOURCE_BYTES) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            for token in forbidden_deploy_tokens {
                if line.contains(token) {
                    violations.push(format!(
                        "{rel}:{}: forbidden purged Wave 7f deploy symbol `{token}`",
                        idx + 1
                    ));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "Wave 7f Track 2 deploy hard-cut violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // 3. #648 hard-cut: `tools/deploy/docker/proxy/` is physically deleted and Docker Compose terminates
    // external TLS directly on `gamja-edge-data` (`--role data`) and `gamja-edge-control`
    // (`--role control`) without any legacy reverse-proxy layer.
    assert!(
        !root.join("tools/deploy/docker/proxy").exists(),
        "tools/deploy/docker/proxy must remain physically deleted (#648 hard-cut)"
    );
    let compose_rel = "tools/deploy/docker/compose.yaml";
    let compose = model::fs::read_text(&root.join(compose_rel), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {compose_rel}: {e}"));
    assert!(
        compose.contains("gamja-edge-data:")
            && compose.contains("gamja-edge-control:")
            && compose.contains("GAMJA_EDGE_TLS_MODE: tls")
            && !compose.contains("gamja-proxy:"),
        "{compose_rel} must expose gamja-edge-data and gamja-edge-control over rustls TLS with zero gamja-proxy service"
    );
}

#[test]
fn edge_deployment_env_keys_are_registered_in_model() {
    let root = workspace_root();
    let registry = model::fs::read_text(&root.join("crates/model/src/env.rs"), MAX_SOURCE_BYTES)
        .expect("canonical model env registry");
    let mut files = Vec::new();
    // Check the checked-in templates, not an operator's private .env or TLS directories.
    for rel in [
        "tools/deploy/docker/.env.example",
        "tools/deploy/docker/compose.yaml",
        "tools/deploy/docker/compose.direct.yaml",
        "tools/deploy/docker/compose.ha.yaml",
        "tools/deploy/docker/compose.autopilot.yaml",
        "tools/ci/deploy.py",
        "tools/ci/components.py",
        "tools/ci/deploy_helm.py",
        "tools/ci/deploy_compose.py",
        "tools/ci/deploy_release.py",
        "tools/ci/deploy_edge.py",
        "tools/ci/smoke_edge.sh",
    ] {
        files.push(root.join(rel));
    }
    collect_rs_files(&root.join("apps/edge/src"), &mut files);
    let mut violations = Vec::new();
    for path in files {
        let rel = path.strip_prefix(&root).unwrap_or(&path).display();
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for key in content
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .filter(|s| s.starts_with("GAMJA_EDGE_") && s.len() > "GAMJA_EDGE_".len())
        {
            if !registry.contains(&format!("\"{key}\"")) {
                violations.push(format!("{rel}: {key} is missing from model::env"));
            }
        }
    }
    violations.sort_unstable();
    violations.dedup();
    assert!(violations.is_empty(), "{}", violations.join("\n"));
}

const WAVE7F_TRACK3_FORBIDDEN_IDENTS: &[&str] =
    &["PoolBlobStageV1", "UnwiredSlabPort", "default_slab_port"];
const MICROSTORE_ROUTING_PREFIXES: &[&str] = &[
    "apps/agent/src/runtime/microstore_routing.rs",
    "apps/agent/src/runtime/microstore_routing/",
];
const AUTO_RAG_ROUTING_PREFIXES: &[&str] = &[
    "apps/agent/src/runtime/microstore_routing.rs",
    "apps/agent/src/runtime/microstore_routing/",
    "apps/agent/src/table_runtime/auto_rag/",
];
const METADATA_AUTHORITY_DEFINING_FILE: &str =
    "apps/agent/src/runtime/microstore_routing/table_ops.rs";
const METADATA_AUTHORITY_CONSUMER_ALLOWLIST: &[&str] = &[
    "apps/agent/src/runtime/microstore_routing/table_ops.rs",
    "apps/agent/src/table_runtime/auto_rag/rpc_handler.rs",
];
const FIRST_HEALTHY_CHAINS: &[&str] = &[
    "healthy_shards().first(",
    "healthy_shards().last(",
    "healthy_shards().get(0)",
    "healthy_shards()[0]",
    "healthy_shards().into_iter().next(",
    "healthy_shards().iter().next(",
    "healthy_shards().pop(",
    "healthy_shards().remove(0)",
    "healthy_shards().swap_remove(0)",
];

fn scan_wave7f_track3_storage_symbols(rel: &str, content: &str) -> Vec<String> {
    scan_forbidden_identifiers(
        rel,
        content,
        WAVE7F_TRACK3_FORBIDDEN_IDENTS,
        "Wave 7f Track 3 purged legacy magic and dummy SlabPort fallbacks",
    )
}

fn extract_fn_decl_name(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i + 3 <= bytes.len() {
        let is_fn_kw = &trimmed[i..i + 2] == "fn"
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            && bytes[i + 2].is_ascii_whitespace();
        if is_fn_kw {
            let rest = trimmed[i + 2..].trim_start();
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !name.is_empty() {
                let after = rest[name.len()..].trim_start();
                if after.starts_with('(') || after.starts_with('<') {
                    return Some(name);
                }
            }
        }
        i += 1;
    }
    None
}

struct ProdFnBlock {
    name: String,
    start_line: usize,
    body_lines: Vec<(usize, String)>,
}

fn extract_prod_functions(lines: &[(usize, String)]) -> Vec<ProdFnBlock> {
    let mut fns = Vec::new();
    let mut brace_depth: usize = 0;
    let mut active: Option<(usize, ProdFnBlock)> = None;
    let mut pending: Option<(String, usize)> = None;

    for (line_no, masked) in lines {
        if active.is_none()
            && pending.is_none()
            && let Some(name) = extract_fn_decl_name(masked)
        {
            pending = Some((name, *line_no));
        }

        let depth_before = brace_depth;
        let opens = masked.bytes().filter(|&b| b == b'{').count();
        let closes = masked.bytes().filter(|&b| b == b'}').count();
        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);

        if let Some((name, start_line)) = pending.as_ref() {
            if opens > 0 {
                let block = ProdFnBlock {
                    name: name.clone(),
                    start_line: *start_line,
                    body_lines: vec![(*line_no, masked.clone())],
                };
                if brace_depth <= depth_before {
                    fns.push(block);
                } else {
                    active = Some((depth_before, block));
                }
                pending = None;
                continue;
            } else if masked.contains(';') {
                pending = None;
            }
        }

        if let Some((entry_depth, mut block)) = active.take() {
            block.body_lines.push((*line_no, masked.clone()));
            if brace_depth <= entry_depth {
                fns.push(block);
            } else {
                active = Some((entry_depth, block));
            }
        }
    }
    if let Some((_, block)) = active {
        fns.push(block);
    }
    fns
}

fn extract_let_binding_name(stmt: &str) -> Option<String> {
    let rest = stmt.trim_start().strip_prefix("let")?.trim_start();
    if rest.is_empty() {
        return None;
    }
    let rest = rest
        .strip_prefix("mut")
        .filter(|r| r.starts_with(char::is_whitespace))
        .map(str::trim_start)
        .unwrap_or(rest);
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (!name.is_empty()).then_some(name)
}

fn contains_ufcs_primary_self_indirection(compact: &str) -> bool {
    let mut rest = compact;
    while let Some(idx) = rest.find("::primary") {
        let after = &rest[idx + "::primary".len()..];
        if let Some(paren) = after.find('(') {
            let fn_tail = &after[..paren];
            if fn_tail
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                let args = &after[paren + 1..];
                if args.starts_with("self") || args.starts_with("&self") {
                    return true;
                }
            }
        }
        rest = &rest[idx + 2..];
    }
    false
}

fn scan_microstore_primary_fallback(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let masked_lines: Vec<(usize, String)> = cleaned
        .into_iter()
        .map(|(line_no, code)| (line_no, mask_rust_string_literals(&code)))
        .collect();
    let mut violations = Vec::new();
    let mut saw_primary_fallback_line = false;
    let mut saw_self_primary_ufcs_line = false;
    let mut saw_primary_engine_line = false;

    for (line_no, masked) in &masked_lines {
        let compact: String = masked.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("self.primary") {
            saw_primary_fallback_line = true;
            violations.push(format!(
                "{rel}:{line_no}: forbidden `self.primary` fallback in multi-disk microstore router: {}",
                masked.trim()
            ));
        }
        if compact.contains("Self::primary") || contains_ufcs_primary_self_indirection(&compact) {
            saw_self_primary_ufcs_line = true;
            violations.push(format!(
                "{rel}:{line_no}: forbidden `Self::primary*` / UFCS primary indirection in routing: {}",
                masked.trim()
            ));
        }
        if rust_identifiers(masked).contains(&"primary_engine") {
            saw_primary_engine_line = true;
            violations.push(format!(
                "{rel}:{line_no}: forbidden deleted `primary_engine` accessor in routing: {}",
                masked.trim()
            ));
        }
    }

    let all_compact: String = masked_lines
        .iter()
        .map(|(_, m)| m.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .collect();
    if !saw_primary_fallback_line && all_compact.contains("self.primary") {
        violations.push(format!(
            "{rel}: forbidden multi-line `self.primary` fallback in multi-disk microstore router"
        ));
    }
    if !saw_self_primary_ufcs_line
        && (all_compact.contains("Self::primary")
            || contains_ufcs_primary_self_indirection(&all_compact))
    {
        violations.push(format!(
            "{rel}: forbidden multi-line `Self::primary*` / UFCS primary indirection in routing"
        ));
    }
    if !saw_primary_engine_line
        && (all_compact.contains("::primary_engine") || all_compact.contains(".primary_engine"))
    {
        violations.push(format!(
            "{rel}: forbidden multi-line `primary_engine` reference in routing"
        ));
    }

    for chain in FIRST_HEALTHY_CHAINS {
        if all_compact.contains(chain) {
            violations.push(format!(
                "{rel}: forbidden first-healthy shard selection `{chain}` (#579)"
            ));
        }
    }

    let is_routing_file = MICROSTORE_ROUTING_PREFIXES
        .iter()
        .any(|p| rel == *p || rel.starts_with(p));
    for ProdFnBlock {
        name: fn_name,
        start_line,
        body_lines,
    } in extract_prod_functions(&masked_lines)
    {
        let body_joined: String = body_lines
            .iter()
            .map(|(_, l)| l.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let body_compact: String = body_joined.chars().filter(|c| !c.is_whitespace()).collect();

        // Catch two-step first-healthy selection (`let shards = ...healthy_shards(); shards.first()`).
        let mut healthy_bindings: Vec<(String, bool)> = Vec::new();
        for stmt in body_joined.split([';', '{', '}']) {
            let stmt_compact: String = stmt.chars().filter(|c| !c.is_whitespace()).collect();
            if stmt_compact.contains("healthy_shards()")
                && let Some(var) = extract_let_binding_name(stmt)
            {
                let is_iter = stmt_compact.contains("healthy_shards().into_iter()")
                    || stmt_compact.contains("healthy_shards().iter()");
                healthy_bindings.push((var, is_iter));
            }
        }
        for (var, is_iter) in &healthy_bindings {
            let single_selectors = [
                format!("{var}.first("),
                format!("{var}.last("),
                format!("{var}.get(0)"),
                format!("{var}[0]"),
                format!("{var}.into_iter().next("),
                format!("{var}.iter().next("),
                format!("{var}.pop("),
                format!("{var}.remove(0)"),
                format!("{var}.swap_remove(0)"),
            ];
            if single_selectors.iter().any(|p| body_compact.contains(p))
                || (*is_iter && body_compact.contains(&format!("{var}.next(")))
            {
                violations.push(format!(
                    "{rel}:{start_line}: forbidden first-healthy shard selection via `{var}` in `fn {fn_name}` (#579)"
                ));
            }
        }

        // Catch open-coded first-healthy selection over `.shards()` filtered by `is_fenced()`.
        if (body_compact.contains(".shards().iter().find(")
            || body_compact.contains(".shards().iter().filter(")
            || body_compact.contains(".shards().into_iter().find(")
            || body_compact.contains(".shards().into_iter().filter("))
            && body_compact.contains("is_fenced()")
        {
            violations.push(format!(
                "{rel}:{start_line}: forbidden open-coded first-healthy shard selection in `fn {fn_name}` (#579)"
            ));
        }

        if is_routing_file {
            if fn_name == "metadata_authority_engine" {
                if !body_compact.contains("primary_shard()") {
                    violations.push(format!(
                        "{rel}:{start_line}: `metadata_authority_engine` must pin Shard 0 via `primary_shard()`"
                    ));
                }
                if !body_compact.contains("is_fenced()")
                    || !body_compact.contains("ResourceExhausted")
                {
                    violations.push(format!(
                        "{rel}:{start_line}: `metadata_authority_engine` must fail closed with `ResourceExhausted` when Shard 0 is fenced"
                    ));
                }
                for forbidden in [
                    "healthy_shards(",
                    ".shards()",
                    "shard_by_id(",
                    "shard_for_key",
                ] {
                    if body_compact.contains(forbidden) {
                        violations.push(format!(
                            "{rel}:{start_line}: `metadata_authority_engine` must not fall back to sibling shards (`{forbidden}`)"
                        ));
                    }
                }
            } else if body_compact.contains(".primary_shard(") {
                violations.push(format!(
                    "{rel}:{start_line}: `primary_shard()` fallback in `fn {fn_name}` outside `metadata_authority_engine`"
                ));
            }
        }
    }

    violations
}

fn scan_metadata_authority_consumers(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    let allowlisted = METADATA_AUTHORITY_CONSUMER_ALLOWLIST.contains(&rel);
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        for ident in rust_identifiers(&masked) {
            if ident == "primary_engine" {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden deleted `primary_engine` accessor; use `metadata_authority_engine` only from allowlisted consumers"
                ));
            } else if ident == "metadata_authority_engine" {
                if rel != METADATA_AUTHORITY_DEFINING_FILE
                    && extract_fn_decl_name(&masked).as_deref() == Some("metadata_authority_engine")
                {
                    violations.push(format!(
                        "{rel}:{line_no}: `metadata_authority_engine` must be defined once in `{METADATA_AUTHORITY_DEFINING_FILE}`"
                    ));
                } else if !allowlisted {
                    violations.push(format!(
                        "{rel}:{line_no}: `metadata_authority_engine` called outside allowlisted consumer modules"
                    ));
                }
            }
        }
    }
    violations
}

#[test]
fn wave7f_track3_multidisk_and_storage_guards() {
    let root = workspace_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();
    assert!(rs_files.len() > 100);

    let mut violations = Vec::new();
    for path in &rs_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave7f_track3_storage_symbols(&rel, &content));
    }

    let mut saw_microstore_routing = false;
    let mut saw_metadata_authority_def = false;
    for (rel, path) in collect_production_rs_files(&root) {
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_metadata_authority_consumers(&rel, &content));
        if AUTO_RAG_ROUTING_PREFIXES
            .iter()
            .any(|p| rel == *p || rel.starts_with(p))
        {
            if MICROSTORE_ROUTING_PREFIXES
                .iter()
                .any(|p| rel == *p || rel.starts_with(p))
            {
                saw_microstore_routing = true;
            }
            if rel == METADATA_AUTHORITY_DEFINING_FILE
                && content.contains("pub fn metadata_authority_engine(&self)")
            {
                saw_metadata_authority_def = true;
            }
            violations.extend(scan_microstore_primary_fallback(&rel, &content));
        }
    }

    assert!(
        saw_microstore_routing,
        "expected production files under apps/agent/src/runtime/microstore_routing*"
    );
    assert!(
        saw_metadata_authority_def,
        "expected `pub fn metadata_authority_engine(&self)` in {METADATA_AUTHORITY_DEFINING_FILE}"
    );
    assert!(
        violations.is_empty(),
        "Wave 7f Track 3 multi-disk & storage hard-cut violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check detectors catch synthetic regressions and ignore comments/tests.
    let storage_sample = r#"
        // PoolBlobStageV1 UnwiredSlabPort default_slab_port in comment ignored.
        fn bad() {
            let _ = Magic::PoolBlobStageV1;
            let _ = UnwiredSlabPort;
            let _ = default_slab_port(&store);
            let _ = "UnwiredSlabPort in string";
        }
    "#;
    assert_eq!(
        scan_wave7f_track3_storage_symbols("crates/demo/src/lib.rs", storage_sample).len(),
        3
    );

    // Fixture 1 (MUST FAIL): sibling / primary fallback in routing.
    let sibling_fallback_fixture = r#"
        // self.primary in comment ignored.
        impl MicroStoreTableRouter {
            fn bad_route(&self, req: &Req) {
                let _ = self.primary.batch_get(req);
                let _ = "self.primary in string";
            }
            pub fn metadata_authority_engine(&self) -> Result<Arc<TableRuntime>> {
                let shard = self.router.primary_shard();
                if shard.is_fenced() {
                    let sibling = self.router.shards().get(1).unwrap();
                    return self.resolve_shard_engine(sibling);
                }
                self.resolve_shard_engine(&shard)
            }
        }
        #[cfg(test)]
        mod tests {
            fn ok(&self) { let _ = self.primary; }
        }
    "#;
    let sibling_hits = scan_microstore_primary_fallback(
        METADATA_AUTHORITY_DEFINING_FILE,
        sibling_fallback_fixture,
    );
    assert!(
        sibling_hits.len() >= 2,
        "sibling fallback fixture must fail both routing fallback and authority sibling fallback, got {sibling_hits:#?}"
    );

    // Fixture 2 (MUST FAIL): first-healthy selection (#579 defect class).
    let first_healthy_fixture = r#"
        impl MicroStoreTableRouter {
            fn direct_first(&self) -> Result<Arc<TableRuntime>> {
                let shard = self.router.healthy_shards().first().cloned().unwrap();
                self.resolve_shard_engine(&shard)
            }
            fn bound_first(&self) -> Result<Arc<TableRuntime>> {
                let shards = self.router.healthy_shards();
                let shard = shards.first().unwrap();
                self.resolve_shard_engine(shard)
            }
            fn open_coded(&self) -> Result<Arc<TableRuntime>> {
                let shard = self.router.shards().iter().find(|s| !s.is_fenced()).unwrap();
                self.resolve_shard_engine(shard)
            }
        }
    "#;
    let first_healthy_hits =
        scan_microstore_primary_fallback(METADATA_AUTHORITY_DEFINING_FILE, first_healthy_fixture);
    assert_eq!(
        first_healthy_hits.len(),
        3,
        "first-healthy fixture must catch direct chain, local binding, and open-coded find, got {first_healthy_hits:#?}"
    );

    // Fixture 3 (MUST FAIL): `Self::primary_engine(self)`-style indirection.
    let ufcs_indirection_fixture = r#"
        impl MicroStoreTableRouter {
            fn step_primary_shard(&self) -> Result<usize> {
                let rt = Self::primary_engine(self)?;
                rt.auto_rag_step()
            }
            fn other_indirection(&self) -> Result<usize> {
                let rt = MicroStoreTableRouter::primary_fallback(self)?;
                rt.auto_rag_step()
            }
        }
    "#;
    let indirection_hits = scan_microstore_primary_fallback(
        METADATA_AUTHORITY_DEFINING_FILE,
        ufcs_indirection_fixture,
    );
    assert!(
        indirection_hits.len() >= 2,
        "Self::primary_engine(self)-style indirection fixture must fail, got {indirection_hits:#?}"
    );
    assert!(
        !scan_metadata_authority_consumers(
            METADATA_AUTHORITY_DEFINING_FILE,
            ufcs_indirection_fixture
        )
        .is_empty(),
        "consumer scanner must also reject deleted `primary_engine` identifier"
    );

    // Fixture 4 (MUST PASS): canonical Shard-0 `metadata_authority_engine` + allowlisted callers.
    let canonical_accessor_fixture = r#"
        // self.primary and healthy_shards().first() in comments are ignored.
        impl MicroStoreTableRouter {
            pub fn metadata_authority_engine(&self) -> Result<Arc<TableRuntime>> {
                let shard = self.router.primary_shard();
                if shard.is_fenced() {
                    let reason = shard
                        .fence_reason()
                        .unwrap_or_else(|| "primary micro-store shard is fenced".into());
                    return Err(model::Error::ResourceExhausted(
                        format!("primary micro-store shard {} unavailable: {reason}", shard.shard_id)
                            .into(),
                    ));
                }
                self.resolve_shard_engine(&shard)
            }

            fn step_primary_shard(
                &self,
                mut f: impl FnMut(&TableRuntime) -> Result<usize>,
            ) -> Result<usize> {
                let rt = match self.metadata_authority_engine() {
                    Ok(rt) => rt,
                    Err(model::Error::Conflict(_) | model::Error::ResourceExhausted(_)) => return Ok(0),
                    Err(err) => return Err(err),
                };
                f(&rt)
            }
        }
        #[cfg(test)]
        mod tests {
            fn ok(&self) { let _ = self.router.healthy_shards().first(); }
        }
    "#;
    assert!(
        scan_microstore_primary_fallback(
            METADATA_AUTHORITY_DEFINING_FILE,
            canonical_accessor_fixture
        )
        .is_empty(),
        "canonical metadata_authority_engine fixture must pass"
    );
    assert!(
        scan_metadata_authority_consumers(
            METADATA_AUTHORITY_DEFINING_FILE,
            canonical_accessor_fixture
        )
        .is_empty(),
        "defining module must be allowed to define and call metadata_authority_engine"
    );

    // Consumer allowlist self-check: Auto-RAG RPC handler passes; arbitrary module fails.
    let consumer_call = "fn authority(&self) -> Result<Arc<TableRuntime>> { self.table_router.metadata_authority_engine() }";
    assert!(
        scan_metadata_authority_consumers(
            "apps/agent/src/table_runtime/auto_rag/rpc_handler.rs",
            consumer_call
        )
        .is_empty()
    );
    assert_eq!(
        scan_metadata_authority_consumers("apps/agent/src/runtime/unlisted.rs", consumer_call)
            .len(),
        1
    );
}

const WAVE7F_TRACK1_PURGED_PATHS: &[&str] = &[
    "crates/auth/src/service_account",
    "crates/auth/src/http/routes/sts.rs",
    "apps/id-vault/src/standalone.rs",
];

const WAVE7F_TRACK1_FORBIDDEN_TOKENS: &[&str] = &[
    "VaultStorageMode",
    "VaultStsSession",
    "VaultAuthz",
    "GJAS",
    "GJSA",
    "is_removed_route",
    "is_wave2_route",
    "is_user_wave25_route",
    "RouteKind::VectorPost",
];

fn scan_wave7f_track1_forbidden_tokens(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        for token in WAVE7F_TRACK1_FORBIDDEN_TOKENS {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 7f Track-1 purged token `{token}`"
                ));
            }
        }
    }
    violations
}

#[test]
fn wave7f_track1_auth_id_unification_guards() {
    let root = workspace_root();
    for removed in WAVE7F_TRACK1_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 7f Track-1 path must not be reintroduced"
        );
    }

    let mut paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut paths);
    }
    let mut violations = Vec::new();
    for path in &paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave7f_track1_forbidden_tokens(&rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Wave 7f Track-1 auth/id-vault unification guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wave7f_track1_guard_detector_catches_violations_and_ignores_comments() {
    let sample = r#"
        // VaultStorageMode VaultStsSession VaultAuthz GJAS GJSA is_removed_route RouteKind::VectorPost
        enum Bad { VaultStorageMode, VectorPost }
        struct X(VaultStsSession, VaultAuthz);
        fn bad() {
            let _ = ("GJAS", "GJSA");
            let _ = (is_removed_route, is_wave2_route, is_user_wave25_route);
            let _ = RouteKind::VectorPost;
        }
    "#;
    let hits = scan_wave7f_track1_forbidden_tokens("crates/auth/src/lib.rs", sample);
    assert_eq!(hits.len(), 9, "unexpected Wave 7f Track-1 hits: {hits:?}");
}

const WAVE10B_FORBIDDEN_TOKENS: &[&str] = &[
    "multipart_dir",
    ".gateway.lock",
    "reference multipart uploads",
    "upload_work_directory",
    "GAMJA_S3_WORK_DIR",
    "GAMJA_CONSOLE_UPLOAD_WORK_DIR",
    "/var/spool/gamja/s3",
    "/var/spool/gamja/console",
    "require_sigv4",
    "GAMJA_TABLE_REQUIRE_SIGV4",
    "GAMJA_SQS_REQUIRE_SIGV4",
    "GAMJA_RDB_REQUIRE_SIGV4",
    "allow_direct_admin",
    "allowDirectAdmin",
    "GAMJA_CONSOLE_ALLOW_DIRECT_ADMIN",
    "register_external_jwks",
];

fn scan_wave10b_rust_tokens(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        for token in WAVE10B_FORBIDDEN_TOKENS {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 10B purged symbol/token `{token}`"
                ));
            }
        }
    }
    violations
}

fn scan_wave10b_deploy_tokens(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        for token in WAVE10B_FORBIDDEN_TOKENS {
            if line.contains(token) {
                violations.push(format!(
                    "{rel}:{}: forbidden Wave 10B purged deploy symbol/token `{token}`",
                    idx + 1
                ));
            }
        }
    }
    violations
}

#[test]
fn wave10b_gateways_spool_auth_guards() {
    let root = workspace_root();
    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }
    rs_paths.sort();
    assert!(rs_paths.len() > 100);

    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave10b_rust_tokens(&rel, &content));
    }

    let mut deploy_files = Vec::new();
    collect_deploy_files(&root.join("tools/deploy"), &root, &mut deploy_files);
    assert!(deploy_files.len() > 20);
    for (rel, path) in &deploy_files {
        // `tools/deploy/helm/tests/check.py` explicitly tests that schema validation rejects purged keys.
        if rel == "tools/deploy/helm/tests/check.py" {
            continue;
        }
        let Ok(content) = model::fs::read_text(path, MAX_SOURCE_BYTES) else {
            continue;
        };
        violations.extend(scan_wave10b_deploy_tokens(rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 10B gateway spool & auth hard-cut guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check detectors catch synthetic regressions and ignore Rust comments.
    let rust_sample = r#"
        // multipart_dir .gateway.lock require_sigv4 allow_direct_admin register_external_jwks
        struct Bad {
            multipart_dir: String,
            upload_work_directory: String,
            require_sigv4: bool,
            allow_direct_admin: bool,
        }
        fn bad() {
            let _ = (".gateway.lock", "reference multipart uploads", "GAMJA_TABLE_REQUIRE_SIGV4");
            let _ = ("GAMJA_SQS_REQUIRE_SIGV4", "GAMJA_RDB_REQUIRE_SIGV4", "GAMJA_CONSOLE_ALLOW_DIRECT_ADMIN");
            let _ = ("GAMJA_S3_WORK_DIR", "GAMJA_CONSOLE_UPLOAD_WORK_DIR", "allowDirectAdmin");
            let _ = ("/var/spool/gamja/s3", "/var/spool/gamja/console", register_external_jwks);
        }
    "#;
    let rust_hits = scan_wave10b_rust_tokens("apps/gw-s3/src/lib.rs", rust_sample);
    assert_eq!(
        rust_hits.len(),
        16,
        "unexpected Wave 10B Rust hits: {rust_hits:?}"
    );

    let deploy_sample = "allowDirectAdmin: true\nwork_directory: /var/spool/gamja/s3\n";
    let deploy_hits = scan_wave10b_deploy_tokens("tools/deploy/helm/values.yaml", deploy_sample);
    assert_eq!(
        deploy_hits.len(),
        2,
        "unexpected Wave 10B deploy hits: {deploy_hits:?}"
    );
}

const WAVE10A_AGENT_FORBIDDEN_TOKENS: &[&str] = &[
    "microstore_shards_enabled",
    "uses_microstore_router",
    "hdd-000.img",
    "Option<Arc<MicroStoreRouter>>",
    "Option<Arc<pool::MicroStoreRouter>>",
];

fn scan_wave10a_agent_microstore_tokens(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        for token in WAVE10A_AGENT_FORBIDDEN_TOKENS {
            if code.contains(token) || compact.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 10A legacy microstore token `{token}`"
                ));
            }
        }
    }
    violations
}

#[test]
fn wave10a_agent_microstore_guards() {
    let root = workspace_root();
    let mut paths = Vec::new();
    collect_rs_files(&root.join("apps/agent/src"), &mut paths);
    let mut violations = Vec::new();
    for path in &paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave10a_agent_microstore_tokens(&rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Wave 10A agent MicroStoreRouter unification guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all 4 banned symbols and ignores comments.
    let sample = r#"
        // microstore_shards_enabled uses_microstore_router hdd-000.img Option<Arc<MicroStoreRouter>>
        struct Legacy {
            microstore_shards_enabled: bool,
            router: Option<Arc<MicroStoreRouter>>,
        }
        fn uses_microstore_router() -> &'static str { "hdd-000.img" }
    "#;
    let hits = scan_wave10a_agent_microstore_tokens("apps/agent/src/demo.rs", sample);
    assert_eq!(hits.len(), 4, "unexpected Wave 10A guard hits: {hits:?}");
}

const WAVE10C_PURGED_PATHS: &[&str] = &["apps/cli/src/shield_cmd/local.rs"];

const WAVE10C_RUST_FORBIDDEN_TOKENS: &[&str] = &[
    "MtlsAndBearer",
    "GAMJA_AGENT_TOKEN",
    "/auth/service-accounts",
];

const WAVE10C_DOC_FORBIDDEN_TOKENS: &[&str] = &[
    "GJSA",
    "GJAS",
    "/auth/service-accounts",
    "GAMJA_AGENT_TOKEN",
    "MtlsAndBearer",
];

fn scan_wave10c_rust_source(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        for token in WAVE10C_RUST_FORBIDDEN_TOKENS {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 10C purged token `{token}`"
                ));
            }
        }
        if code.contains("OfflinePool") {
            violations.push(format!(
                "{rel}:{line_no}: `OfflinePool` is permanently purged workspace-wide (use `:7000` mTLS `AgentAdmin`)"
            ));
        }
    }
    violations
}

fn scan_wave10c_doc_text(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        for token in WAVE10C_DOC_FORBIDDEN_TOKENS {
            if line.contains(token) {
                violations.push(format!(
                    "{rel}:{}: forbidden Wave 10C legacy doc/deploy token `{token}`",
                    idx + 1
                ));
            }
        }
    }
    violations
}

#[test]
fn wave10c_cluster_mtls_cli_guards() {
    let root = workspace_root();
    for removed in WAVE10C_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 10C offline CLI path must not be reintroduced"
        );
    }

    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }
    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave10c_rust_source(&rel, &content));
    }

    let mut doc_files = Vec::new();
    collect_deploy_files(&root.join("tools/deploy"), &root, &mut doc_files);
    collect_deploy_files(
        &root.join("apps/website/content/docs"),
        &root,
        &mut doc_files,
    );
    assert!(
        doc_files.len() > 25,
        "expected >25 files under tools/deploy/ and apps/website/content/docs/, found {}",
        doc_files.len()
    );
    for (rel, path) in &doc_files {
        let Ok(content) = model::fs::read_text(path, MAX_SOURCE_BYTES) else {
            continue;
        };
        violations.extend(scan_wave10c_doc_text(rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 10C cluster/mTLS/CLI/doc regression guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wave10c_guard_detector_catches_violations_and_allows_cli_storage() {
    let bad_rust = r#"
        // MtlsAndBearer GAMJA_AGENT_TOKEN OfflinePool /auth/service-accounts
        fn bad() {
            let _ = ("MtlsAndBearer", "GAMJA_AGENT_TOKEN", "/auth/service-accounts");
            let _ = OfflinePool::open();
        }
    "#;
    assert_eq!(
        scan_wave10c_rust_source("apps/cli/src/branch/http.rs", bad_rust).len(),
        4
    );
    assert_eq!(
        scan_wave10c_rust_source(
            "apps/cli/src/storage/ops.rs",
            "let _ = OfflinePool::open();"
        )
        .len(),
        1
    );
    let bad_doc =
        "Use GJSA or GJAS via /auth/service-accounts with GAMJA_AGENT_TOKEN (MtlsAndBearer)";
    assert_eq!(
        scan_wave10c_doc_text("tools/deploy/README.md", bad_doc).len(),
        5
    );
}

// ============================================================================
// Wave 11C Permanent Regression Guards:
//   - Dead `/v1/metadata/*` & `/v1/blob/*` RPC stack purge
//   - Duplicate `SystemMemory`, `ManifestRole`, `IlmAction`, `DistanceMetric`,
//     `PayloadFieldType`, `PayloadValue`, `PayloadPredicate`, `parse_vector_text`,
//     `encode_escaped_bytes` bans
//   - Ad-hoc `AgentClient::with_tls` ban outside `crates/transport`
// ============================================================================

const WAVE11C_PURGED_PATHS: &[&str] = &[
    "crates/volume/src/budget/system.rs",
    "crates/pool/src/storage/config.rs",
    "crates/transport/src/client/metadata.rs",
    "crates/transport/src/client/metadata",
    "crates/transport/src/client/blob.rs",
    "crates/transport/src/server/metadata.rs",
    "crates/transport/src/server/blob.rs",
];

const WAVE11C_BANNED_RPC_TOKENS: &[&str] = &[
    "MetadataClient",
    "BlobClient",
    "start_metadata",
    "start_blob",
    "/v1/metadata",
    "/v1/blob",
];

fn line_declares_type(masked_line: &str, keyword: &str, name: &str) -> bool {
    let tokens: Vec<&str> = masked_line
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|tok| !tok.is_empty())
        .collect();
    tokens.windows(2).any(|w| w[0] == keyword && w[1] == name)
}

fn scan_wave11c_rust_source(rel: &str, content: &str, is_prod_file: bool) -> Vec<String> {
    let mut violations = Vec::new();
    let all_lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line))
        .collect();
    for (line_no, code) in strip_rust_comments(&all_lines) {
        if code.trim().is_empty() {
            continue;
        }
        for token in WAVE11C_BANNED_RPC_TOKENS {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 11C purged RPC token `{token}`"
                ));
            }
        }
    }
    if !is_prod_file {
        return violations;
    }
    let prod_lines = extract_production_lines(content);
    for (line_no, code) in strip_rust_comments(&prod_lines) {
        let masked = mask_rust_string_literals(&code);
        if masked.trim().is_empty() {
            continue;
        }
        if rel != "crates/model/src/sys_mem.rs"
            && line_declares_type(&masked, "struct", "SystemMemory")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `struct SystemMemory` (use canonical `model::sys_mem::SystemMemory`)"
            ));
        }
        if rel != "crates/contracts/src/authz/manifest.rs"
            && line_declares_type(&masked, "struct", "ManifestRole")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `struct ManifestRole` (use canonical `contracts::authz::ManifestRole`)"
            ));
        }
        if rel != "crates/contracts/src/ops/lifecycle.rs"
            && line_declares_type(&masked, "enum", "IlmAction")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `enum IlmAction` (use canonical `contracts::ops::IlmAction`)"
            ));
        }
        if rel != "crates/contracts/src/rdb/vector_text.rs"
            && line_declares_fn(&masked, "parse_vector_text")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `fn parse_vector_text` (use canonical `contracts::rdb::parse_vector_text`)"
            ));
        }
        if rel != "crates/contracts/src/table/order_key.rs"
            && line_declares_fn(&masked, "encode_escaped_bytes")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `fn encode_escaped_bytes` (use canonical `contracts::table::encode_escaped_bytes`)"
            ));
        }
        if rel != "crates/contracts/src/table/schema/indexes.rs"
            && line_declares_type(&masked, "enum", "DistanceMetric")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `enum DistanceMetric` (use canonical `contracts::table::DistanceMetric`)"
            ));
        }
        if rel != "crates/contracts/src/table/schema/indexes.rs"
            && line_declares_type(&masked, "enum", "PayloadFieldType")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `enum PayloadFieldType` (use canonical `contracts::table::PayloadFieldType`)"
            ));
        }
        if rel != "crates/contracts/src/table/dto_hybrid.rs"
            && line_declares_type(&masked, "enum", "PayloadPredicate")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `enum PayloadPredicate` (use canonical `contracts::table::PayloadPredicate`)"
            ));
        }
        if rel != "crates/contracts/src/table/dto_hybrid.rs"
            && line_declares_type(&masked, "enum", "PayloadValue")
        {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `enum PayloadValue` (use canonical `contracts::table::PayloadValue`)"
            ));
        }
        if !rel.starts_with("crates/transport/") && masked.contains("AgentClient::with_tls") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden ad-hoc `AgentClient::with_tls` outside `crates/transport` (use `DirectPeerPool` / `AgentPool`)"
            ));
        }
    }
    violations
}

#[test]
fn wave11c_transport_pool_dto_guards() {
    let root = workspace_root();
    for removed in WAVE11C_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 11C module must not be reintroduced"
        );
    }

    let mut all_rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut all_rs_paths);
    }
    let prod_files: std::collections::HashSet<String> = collect_production_rs_files(&root)
        .into_iter()
        .map(|(rel, _)| rel)
        .collect();

    let mut violations = Vec::new();
    for path in &all_rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let is_prod = prod_files.contains(&rel);
        violations.extend(scan_wave11c_rust_source(&rel, &content, is_prod));
    }

    assert!(
        violations.is_empty(),
        "Wave 11C transport/pool/DTO SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wave11c_guard_detector_catches_synthetic_violations_and_allows_ssot_owners() {
    let bad_src = r#"
        // MetadataClient BlobClient /v1/metadata /v1/blob SystemMemory in comments are ignored.
        pub struct SystemMemory { pub bytes: u64 }
        pub struct ManifestRole { pub name: String }
        pub enum IlmAction { Expire }
        pub fn parse_vector_text(_s: &str) {}
        pub fn encode_escaped_bytes(_b: &[u8]) {}
        pub enum DistanceMetric { L2 }
        pub enum PayloadFieldType { Keyword }
        pub enum PayloadPredicate { And }
        pub enum PayloadValue { Bool(bool) }
        fn f() {
            let _ = ("/v1/metadata", "/v1/blob/prepare");
            let _ = (MetadataClient::new, BlobClient::new, start_metadata, start_blob);
            let _ = AgentClient::with_tls(cfg, ca, cert, key);
        }
    "#;
    let hits = scan_wave11c_rust_source("apps/cli/src/bad.rs", bad_src, true);
    assert_eq!(hits.len(), 16, "unexpected Wave 11C guard hits: {hits:?}");

    assert!(
        scan_wave11c_rust_source(
            "crates/model/src/sys_mem.rs",
            "pub struct SystemMemory {}",
            true
        )
        .is_empty()
    );
    assert!(
        scan_wave11c_rust_source(
            "crates/contracts/src/authz/manifest.rs",
            "pub struct ManifestRole {}",
            true
        )
        .is_empty()
    );
    assert!(
        scan_wave11c_rust_source(
            "crates/contracts/src/ops/lifecycle.rs",
            "pub enum IlmAction {}",
            true
        )
        .is_empty()
    );
    assert!(
        scan_wave11c_rust_source(
            "crates/contracts/src/rdb/vector_text.rs",
            "pub fn parse_vector_text() {}",
            true
        )
        .is_empty()
    );
}

const WAVE11B_MODEL_CRYPTO_REL: &str = "crates/model/src/crypto.rs";
const WAVE11B_PKI_JWKS_REL: &str = "crates/pki/src/jwks.rs";
const WAVE11B_PURGED_PATHS: &[&str] = &[
    "crates/auth/src/http/console.rs",
    "crates/auth/src/http/containers.rs",
    "crates/auth/src/http/registry.rs",
    "crates/auth/src/http/user.rs",
    "crates/auth/src/http/storage/mod.rs",
    "crates/auth/src/http/usage/mod.rs",
    "crates/auth/src/user/listing.rs",
    "crates/auth/src/user/registry.rs",
    "crates/auth/src/user/uploads.rs",
    "crates/auth/src/user/remote_buckets/mod.rs",
    "apps/gw-rdb/src/auth/scram.rs",
];

fn scan_wave11b_auth_gateway_crypto_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        if rel != WAVE11B_MODEL_CRYPTO_REL {
            if trimmed.contains("fn pbkdf2_hmac_sha256") {
                violations.push(format!(
                    "{rel}:{line_no}: duplicate `fn pbkdf2_hmac_sha256` (use `model::crypto::pbkdf2_hmac_sha256`)"
                ));
            }
            if trimmed.contains("fn hmac_sha256(") || trimmed.contains("fn hmac_sha256_parts(") {
                violations.push(format!(
                    "{rel}:{line_no}: duplicate `fn hmac_sha256*` (use `model::crypto::hmac_sha256*`)"
                ));
            }
        }
        if rel != WAVE11B_PKI_JWKS_REL {
            if trimmed.contains("struct JwksDoc") {
                violations.push(format!(
                    "{rel}:{line_no}: duplicate `struct JwksDoc` (use `pki::jwks::JwksDoc`)"
                ));
            }
            if trimmed.contains("fn jwk_to_decoding_key") {
                violations.push(format!(
                    "{rel}:{line_no}: duplicate `fn jwk_to_decoding_key` (use `pki::jwks::jwk_to_decoding_key`)"
                ));
            }
        }
        if rel.starts_with("crates/auth/src/") && trimmed.contains("trait ConsoleUi") {
            violations.push(format!(
                "{rel}:{line_no}: `trait ConsoleUi` must not live in `crates/auth` (canonical owner: `contracts::console` + `apps/console`)"
            ));
        }
        if rel.starts_with("apps/gw-table/src/")
            && trimmed.contains("secure_transport: Some(false)")
        {
            violations.push(format!(
                "{rel}:{line_no}: hardcoded `secure_transport: Some(false)` in `gw-table` (resolve via `gateway_kit::http::forwarded::resolve_edge_transport`)"
            ));
        }
    }
    violations
}

#[test]
fn wave11b_auth_gateway_crypto_guards() {
    let root = workspace_root();
    for removed in WAVE11B_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 11B duplicate/Console-in-auth path must not be reintroduced"
        );
    }
    for canonical in [
        WAVE11B_MODEL_CRYPTO_REL,
        "crates/contracts/src/rdb/scram.rs",
        WAVE11B_PKI_JWKS_REL,
        "crates/gateway-kit/src/sigv4.rs",
        "crates/gateway-kit/src/http/mod.rs",
        "apps/console/src/console_http/mod.rs",
    ] {
        assert!(
            root.join(canonical).exists(),
            "{canonical}: canonical Wave 11B SSOT owner missing"
        );
    }

    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave11b_auth_gateway_crypto_source(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Wave 11B auth/gateway/crypto SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all banned patterns and ignores comments/strings/tests.
    let bad_crypto_jwks = r#"
        // fn pbkdf2_hmac_sha256 fn hmac_sha256( struct JwksDoc fn jwk_to_decoding_key
        fn pbkdf2_hmac_sha256(_: &[u8]) {}
        fn hmac_sha256(_: &[u8]) {}
        struct JwksDoc { keys: Vec<()> }
        fn jwk_to_decoding_key() {}
        fn ok_strings() {
            let _ = "fn pbkdf2_hmac_sha256 fn hmac_sha256( struct JwksDoc fn jwk_to_decoding_key";
        }
        #[cfg(test)]
        mod tests {
            fn hmac_sha256(_: &[u8]) {}
        }
    "#;
    assert_eq!(
        scan_wave11b_auth_gateway_crypto_source("apps/controller/src/demo.rs", bad_crypto_jwks)
            .len(),
        4
    );
    assert_eq!(
        scan_wave11b_auth_gateway_crypto_source(
            "crates/auth/src/http/bad.rs",
            "pub trait ConsoleUi {}\n"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave11b_auth_gateway_crypto_source(
            "apps/gw-table/src/gateway/router.rs",
            "let x = Authz { secure_transport: Some(false) };\n"
        )
        .len(),
        1
    );
}

const WAVE11A_PURGED_PATHS: &[&str] = &[
    "apps/csi/src/controller/ledger.rs",
    "apps/csi/src/credentials.rs",
];

const WAVE11A_RUST_FORBIDDEN_TOKENS: &[&str] = &["FileAutopilotStore", "replica_lease.lock"];

const WAVE11A_CSI_HELM_FORBIDDEN_TOKENS: &[&str] = &["stateClaim", "credentialsSecret"];

fn scan_wave11a_rust_source(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    let outside_transport = !rel.starts_with("crates/transport/");
    for (line_no, code) in cleaned {
        for token in WAVE11A_RUST_FORBIDDEN_TOKENS {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 11A purged token `{token}`"
                ));
            }
        }
        if outside_transport && code.contains("BlockAdminClient::with_tls") {
            violations.push(format!(
                "{rel}:{line_no}: `BlockAdminClient::with_tls` is forbidden outside `crates/transport/` (use `AgentPool::block_admin_client_at` / `DirectPeerPool::block_admin_client`)"
            ));
        }
    }
    violations
}

fn scan_wave11a_csi_helm_text(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        for token in WAVE11A_CSI_HELM_FORBIDDEN_TOKENS {
            if line.contains(token) {
                violations.push(format!(
                    "{rel}:{}: forbidden Wave 11A legacy CSI Helm token `{token}`",
                    idx + 1
                ));
            }
        }
    }
    violations
}

#[test]
fn wave11a_csi_autopilot_rdb_guards() {
    let root = workspace_root();
    for removed in WAVE11A_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 11A local CSI ledger/credentials path must not be reintroduced"
        );
    }

    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }
    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave11a_rust_source(&rel, &content));
    }

    let mut csi_helm_files = Vec::new();
    collect_deploy_files(
        &root.join("tools/deploy/helm/charts/csi"),
        &root,
        &mut csi_helm_files,
    );
    assert!(
        csi_helm_files.len() >= 8,
        "expected >=8 files under tools/deploy/helm/charts/csi/, found {}",
        csi_helm_files.len()
    );
    for (rel, path) in &csi_helm_files {
        let Ok(content) = model::fs::read_text(path, MAX_SOURCE_BYTES) else {
            continue;
        };
        violations.extend(scan_wave11a_csi_helm_text(rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 11A CSI/Autopilot/RDB SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all banned tokens and allows BlockAdminClient::with_tls inside crates/transport/.
    let bad_rust = r#"
        // FileAutopilotStore replica_lease.lock BlockAdminClient::with_tls
        fn bad() {
            let _ = ("FileAutopilotStore", "replica_lease.lock");
            let _ = BlockAdminClient::with_tls;
        }
    "#;
    assert_eq!(
        scan_wave11a_rust_source("apps/csi/src/controller/mod.rs", bad_rust).len(),
        3
    );
    assert_eq!(
        scan_wave11a_rust_source(
            "crates/transport/src/client/block.rs",
            "let _ = BlockAdminClient::with_tls;"
        )
        .len(),
        0
    );
    let bad_helm = "stateClaim: old\ncredentialsSecret: static-secret\n";
    assert_eq!(
        scan_wave11a_csi_helm_text("tools/deploy/helm/charts/csi/values.yaml", bad_helm).len(),
        2
    );
}

// ============================================================================
// Wave 12C Permanent Regression Guards:
//   - External `constant_time_eq` crate ban (use `model::crypto::{ct_eq, ct_eq_32}`)
//   - Hand-rolled `%XX` percent-decode loop ban outside `crates/model/src/encoding.rs`
//   - Duplicate `struct AuthzSettings` / `struct RoleClaimAuthzSettings` ban outside `gateway-kit`
//   - Purged duplicate `gw-table` / `console` table JSON codec files
//   - Pre-MSA `approval_directory` / `GAMJA_APPROVAL_DIR` / `--approval-directory` /
//     `create_image_with_approval` dual-branching ban
// ============================================================================

const WAVE12C_PURGED_PATHS: &[&str] = &[
    "apps/gw-table/src/dynamo/json.rs",
    "apps/gw-table/src/dynamo/ext.rs",
    "apps/gw-table/src/dynamo/schema.rs",
    "apps/console/src/user_table_codec/attrs.rs",
    "apps/console/src/user_table_codec/schema.rs",
];

const WAVE12C_BANNED_TOKENS: &[(&str, &str)] = &[
    (
        "constant_time_eq",
        "use canonical `model::crypto::{ct_eq, ct_eq_32, ct_str_eq}` instead of external `constant_time_eq`",
    ),
    (
        "approval_directory",
        "legacy pre-MSA `approval_directory` dual-branching is permanently purged",
    ),
    (
        "GAMJA_APPROVAL_DIR",
        "legacy pre-MSA `GAMJA_APPROVAL_DIR` env var is permanently purged",
    ),
    (
        "--approval-directory",
        "legacy pre-MSA `--approval-directory` CLI flag is permanently purged",
    ),
    (
        "create_image_with_approval",
        "legacy `Pool::create_image_with_approval` is permanently purged",
    ),
];

fn scan_wave12c_rust_source(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let all_lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line))
        .collect();
    for (line_no, code) in strip_rust_comments(&all_lines) {
        if code.trim().is_empty() {
            continue;
        }
        for (token, hint) in WAVE12C_BANNED_TOKENS {
            if code.contains(token) {
                violations.push(format!("{rel}:{line_no}: forbidden `{token}` ({hint})"));
            }
        }
        if rel != "crates/model/src/encoding.rs" && code.contains("== b'%'") {
            violations.push(format!(
                "{rel}:{line_no}: hand-rolled `%XX` percent-decode loop outside `crates/model/src/encoding.rs` (reuse `model::encoding`)"
            ));
        }
        let masked = mask_rust_string_literals(&code);
        if rel != "crates/gateway-kit/src/config/security.rs" {
            for ty in ["AuthzSettings", "RoleClaimAuthzSettings"] {
                if line_declares_type(&masked, "struct", ty) {
                    violations.push(format!(
                        "{rel}:{line_no}: duplicate `struct {ty}` outside `gateway-kit` (reuse `gateway_kit::{ty}`)"
                    ));
                }
            }
        }
    }
    violations
}

#[test]
fn wave12c_crypto_codec_config_guards() {
    let root = workspace_root();
    for removed in WAVE12C_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: duplicated table JSON codec file must not be reintroduced (use `contracts::table::json_codec`)"
        );
    }

    let mut cargo_tomls = vec![root.join("Cargo.toml")];
    for dir in ["crates", "apps"] {
        let base = root.join(dir);
        if let Ok(entries) = std::fs::read_dir(&base) {
            for entry in entries.flatten() {
                let toml_path = entry.path().join("Cargo.toml");
                if toml_path.is_file() {
                    cargo_tomls.push(toml_path);
                }
            }
        }
    }
    let mut violations = Vec::new();
    for path in &cargo_tomls {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.split('#').next().unwrap_or("");
            if trimmed.contains("constant_time_eq") {
                violations.push(format!(
                    "{rel}:{}: forbidden `constant_time_eq` Cargo dependency (use `model::crypto::ct_eq*`)",
                    idx + 1
                ));
            }
        }
    }

    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave12c_rust_source(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 12C crypto/codec/config/approval SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Synthetic detector self-check: catches all banned patterns and allows SSOT owners.
    let bad_rust = r#"
        // constant_time_eq approval_directory GAMJA_APPROVAL_DIR == b'%' in comments are ignored.
        use constant_time_eq::constant_time_eq_32;
        pub struct AuthzSettings { pub bootstrap_file: Option<String> }
        pub struct RoleClaimAuthzSettings { pub role_claim: String }
        fn bad(b: &[u8]) {
            if b[0] == b'%' {}
            let _ = ("approval_directory", "GAMJA_APPROVAL_DIR", "--approval-directory");
            let _ = create_image_with_approval;
        }
    "#;
    assert_eq!(
        scan_wave12c_rust_source("apps/gw-s3/src/config.rs", bad_rust).len(),
        8
    );
    assert_eq!(
        scan_wave12c_rust_source("crates/model/src/encoding.rs", "if bytes[i] == b'%' {}").len(),
        0
    );
    assert_eq!(
        scan_wave12c_rust_source(
            "crates/gateway-kit/src/config/security.rs",
            "pub struct AuthzSettings {}\npub struct RoleClaimAuthzSettings {}"
        )
        .len(),
        0
    );
}

const WAVE12A_PURGED_PATHS: &[&str] = &[
    "apps/controller/src/store/apply/branches.rs",
    "apps/controller/src/store/apply/projections.rs",
    "apps/controller/src/store/apply/autorag.rs",
    "apps/controller/src/ops_api/branches.rs",
    "apps/controller/src/ops_api/projections.rs",
    "apps/controller/src/ops_api/autorag.rs",
    "apps/controller/src/svc/branch.rs",
    "apps/controller/src/svc/projection.rs",
    "apps/controller/src/svc/autorag.rs",
];

const WAVE12A_FORBIDDEN_RUST_IDENTS: &[&str] = &[
    "OWNERS_TABLE",
    "PLACEMENTS_TABLE",
    "AutopilotTokenConfig",
    "AUTOPILOT_INGEST_TOKEN",
    "AUTOPILOT_OPERATOR_TOKEN",
    "ingest_token",
    "operator_token",
    "RegisterOwner",
    "CreatePlacement",
    "handle_register_owner",
    "handle_create_placement",
    "handle_authorize_placement",
    "register_owner",
    "create_placement",
    "authorize_placement",
];

const WAVE12A_FORBIDDEN_TRANSPORT_CONTROL_PAIRS: &[(&str, &str)] = &[
    ("struct", "Owner"),
    ("struct", "Placement"),
    ("fn", "owner_proof"),
];

const WAVE12A_FORBIDDEN_CONTROLLER_ROUTES: &[&str] = &[
    "/v1/ctrl/ops/branches",
    "/v1/ctrl/ops/projections",
    "/v1/ctrl/ops/autorag",
    "/v1/ctrl/owners/register",
    "/v1/ctrl/placements/create",
    "/v1/ctrl/placements/authorize",
];

const WAVE12A_FORBIDDEN_DEPLOY_TOKENS: &[&str] = &[
    "ingestTokenSecret",
    "operatorTokenSecret",
    "GAMJA_AUTOPILOT_INGEST_TOKEN",
    "GAMJA_AUTOPILOT_OPERATOR_TOKEN",
];

fn scan_wave12a_rust_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let in_transport_control = rel.starts_with("crates/transport/src/control/");
    let in_controller_src = rel.starts_with("apps/controller/src/");
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(&masked);
        for &ident in &idents {
            if WAVE12A_FORBIDDEN_RUST_IDENTS.contains(&ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 12A purged identifier `{ident}`"
                ));
            }
        }
        if masked.contains("transport::control::Owner")
            || masked.contains("transport::control::Placement")
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden Wave 12A purged `transport::control::{{Owner,Placement}}` reference"
            ));
        }
        if in_transport_control {
            for pair in idents.windows(2) {
                if let [a, b] = pair
                    && WAVE12A_FORBIDDEN_TRANSPORT_CONTROL_PAIRS.contains(&(*a, *b))
                {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden Wave 12A purged transport control symbol `{a} {b}`"
                    ));
                }
            }
        }
        if in_controller_src {
            for route in WAVE12A_FORBIDDEN_CONTROLLER_ROUTES {
                if code.contains(route) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden Wave 12A purged controller route `{route}`"
                    ));
                }
            }
        }
    }
    violations
}

fn scan_wave12a_deploy_text(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        for token in WAVE12A_FORBIDDEN_DEPLOY_TOKENS {
            if line.contains(token) {
                violations.push(format!(
                    "{rel}:{}: forbidden Wave 12A legacy autopilot token setting `{token}`",
                    idx + 1
                ));
            }
        }
    }
    violations
}

#[test]
fn wave12a_controller_autopilot_guards() {
    let root = workspace_root();
    for removed in WAVE12A_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 12A controller zombie Raft/ops_api/svc file must not be reintroduced"
        );
    }

    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }
    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave12a_rust_source(&rel, &content));
    }

    let mut deploy_files = Vec::new();
    collect_deploy_files(&root.join("tools/deploy"), &root, &mut deploy_files);
    assert!(
        deploy_files.len() >= 15,
        "expected >=15 files under tools/deploy/, found {}",
        deploy_files.len()
    );
    for (rel, path) in &deploy_files {
        let Ok(content) = model::fs::read_text(path, MAX_SOURCE_BYTES) else {
            continue;
        };
        violations.extend(scan_wave12a_deploy_text(rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 12A controller/autopilot SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all banned Wave 12A symbols/routes/deploy keys and ignores comments.
    let bad_rust = r#"
        // OWNERS_TABLE PLACEMENTS_TABLE AutopilotTokenConfig ingest_token operator_token
        use transport::control::Owner;
        use transport::control::Placement;
        struct Bad {
            ingest_token: Option<AutopilotTokenConfig>,
            operator_token: Option<String>,
        }
        fn bad_tables() {
            let _ = (OWNERS_TABLE, PLACEMENTS_TABLE);
            let _ = "ingest_token in negative test string is allowed";
        }
    "#;
    assert_eq!(
        scan_wave12a_rust_source("apps/autopilot/src/config.rs", bad_rust).len(),
        7
    );
    let bad_transport = "pub struct Owner {}\npub struct Placement {}\n";
    assert_eq!(
        scan_wave12a_rust_source("crates/transport/src/control/types.rs", bad_transport).len(),
        2
    );
    let bad_ctrl =
        "fn route() { let _ = \"/v1/ctrl/ops/branches\"; let _ = \"/v1/ctrl/owners/register\"; }";
    assert_eq!(
        scan_wave12a_rust_source("apps/controller/src/api/mod.rs", bad_ctrl).len(),
        2
    );
    let bad_deploy = "ingestTokenSecret:\n  name: x\nGAMJA_AUTOPILOT_OPERATOR_TOKEN: y\n";
    assert_eq!(
        scan_wave12a_deploy_text("tools/deploy/helm/values.yaml", bad_deploy).len(),
        2
    );
}

const WAVE12B_PURGED_PATHS: &[&str] = &[
    "crates/auth/src/oidc/workload.rs",
    "apps/gw-s3/src/shield.rs",
    "apps/gw-s3/tests/suite/sts_service_account.rs",
];

const WAVE12B_GLOBAL_FORBIDDEN_TOKENS: &[&str] = &[
    "GatewayShieldDetector",
    "RecentWriterTracker",
    "assume_role_sigv4",
    "auth/v1/scim/",
];

const WAVE12B_ID_VAULT_STS_REL: &str = "crates/id-vault/src/sts.rs";

fn scan_wave12b_rust_source(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    let allow_sts_method = rel == WAVE12B_ID_VAULT_STS_REL;
    for (line_no, code) in cleaned {
        for token in WAVE12B_GLOBAL_FORBIDDEN_TOKENS {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 12B purged token `{token}`"
                ));
            }
        }
        if !allow_sts_method && code.contains("assume_role_with_web_identity") {
            violations.push(format!(
                "{rel}:{line_no}: `assume_role_with_web_identity` is forbidden outside `{WAVE12B_ID_VAULT_STS_REL}` (use `gamja-id` STS or `Authority::verify_external_workload_token` + `issue_verified_web_identity`)"
            ));
        }
    }
    violations
}

#[test]
fn wave12b_oidc_shield_event_guards() {
    let root = workspace_root();
    for removed in WAVE12B_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 12B legacy workload-OIDC/shield/STS path must not be reintroduced"
        );
    }

    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }
    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave12b_rust_source(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 12B OIDC/SCIM/Shield/Event SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all banned tokens, ignores comments, and allows canonical id-vault STS handler.
    let bad_rust = r#"
        // GatewayShieldDetector RecentWriterTracker assume_role_sigv4 assume_role_with_web_identity auth/v1/scim/
        fn bad() {
            let _ = (GatewayShieldDetector, RecentWriterTracker);
            let _ = assume_role_sigv4();
            let _ = assume_role_with_web_identity();
            let _ = "auth/v1/scim/user/";
        }
    "#;
    assert_eq!(
        scan_wave12b_rust_source("apps/gw-s3/src/gateway.rs", bad_rust).len(),
        5
    );
    assert_eq!(
        scan_wave12b_rust_source(
            WAVE12B_ID_VAULT_STS_REL,
            "async fn assume_role_with_web_identity(&self) {}"
        )
        .len(),
        0
    );
}

fn scan_wave13a_rust_source(rel: &str, content: &str, check_amz_date_now: bool) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        if rel.starts_with("apps/gw-rdb/") && idents.contains(&"TxRegistry") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden pod-local `TxRegistry` in apps/gw-rdb (use stateless HMAC `StatelessTxToken`)"
            ));
        }
        if rel.starts_with("apps/gw-rdb/src/pgwire/")
            && idents.contains(&"allows_insecure_loopback")
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden passwordless `allows_insecure_loopback` bypass in pgwire auth_flow"
            ));
        }
        if rel.starts_with("crates/auth/") && trimmed.contains("fn hex_decode_32") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden duplicate `fn hex_decode_32` in crates/auth (use `model::hex::decode_array_exact::<32>`)"
            ));
        }
        if check_amz_date_now && trimmed.contains("fn amz_date_now") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden duplicate `fn amz_date_now` (use `model::time::format_amz_date_utc(model::time::now_secs())`)"
            ));
        }
    }
    violations
}

#[test]
fn wave13a_rdb_mvcc_auth_guards() {
    let root = workspace_root();
    let prod_files = collect_production_rs_files(&root);
    assert!(
        prod_files.len() > 100,
        "expected >100 production Rust files, found {}",
        prod_files.len()
    );

    let mut violations = Vec::new();
    for (rel, path) in &prod_files {
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave13a_rust_source(rel, &content, true));
    }

    assert!(
        violations.is_empty(),
        "Wave 13A RDB MVCC/Stateless-Tx/Auth SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all four banned patterns and ignores comments / string literals / #[cfg(test)].
    let bad_gw_rdb = r#"
        // TxRegistry in comment is ignored.
        struct TxRegistry;
        fn use_it() { let _ = "TxRegistry in string"; }
        #[cfg(test)]
        fn ok_test() { struct TxRegistry; }
    "#;
    assert_eq!(
        scan_wave13a_rust_source("apps/gw-rdb/src/data_api/mod.rs", bad_gw_rdb, true).len(),
        1
    );

    let bad_pgwire = r#"
        // allows_insecure_loopback in comment is ignored.
        fn auth() {
            if ctx.iam_verifier.allows_insecure_loopback() {
                let _ = "allows_insecure_loopback";
            }
        }
    "#;
    assert_eq!(
        scan_wave13a_rust_source("apps/gw-rdb/src/pgwire/auth_flow.rs", bad_pgwire, true).len(),
        1
    );

    let bad_auth = r#"
        // fn hex_decode_32 in comment is ignored.
        pub fn hex_decode_32(_s: &str) -> [u8; 32] { [0; 32] }
    "#;
    assert_eq!(
        scan_wave13a_rust_source("crates/auth/src/sigv4/crypto.rs", bad_auth, true).len(),
        1
    );

    let bad_amz_date = r#"
        // fn amz_date_now in comment is ignored.
        fn amz_date_now() -> String { String::new() }
    "#;
    assert_eq!(
        scan_wave13a_rust_source("apps/gw-s3/src/kms.rs", bad_amz_date, true).len(),
        1
    );
}

const WAVE13B_PURGED_PATHS: &[&str] = &["crates/auth/src/user/remote_files/delegate.rs"];
const WAVE13B_GLOBAL_FORBIDDEN_TOKENS: &[&str] = &["\"__cu_", "\"__gamja_sse_", "delegate_remote_"];
const WAVE13B_SYSTEM_TENANT_SSOT_REL: &str = "crates/id-vault/src/tables.rs";
const WAVE13B_FORM_PARSE_GUARDED_PREFIXES: &[&str] = &[
    "apps/console/src/",
    "crates/id-vault/src/",
    "apps/gw-sqs/src/",
    "crates/auth/src/",
    "crates/registry/src/",
];

fn scan_wave13b_rust_source(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    let prod_lines = extract_production_lines(content);
    let prod_cleaned = strip_rust_comments(&prod_lines);

    for (line_no, code) in &cleaned {
        for token in WAVE13B_GLOBAL_FORBIDDEN_TOKENS {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 13B purged token `{token}`"
                ));
            }
        }
        if rel.starts_with("crates/s3/") && code.contains("\"__gamja_") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `\"__gamja_` metadata smuggling inside `crates/s3` (use typed `contracts::object_meta::ObjectMeta` fields)"
            ));
        }
        if rel.starts_with("crates/id-vault/src/") && rel != WAVE13B_SYSTEM_TENANT_SSOT_REL {
            if code.contains("const SYSTEM_TENANT") {
                violations.push(format!(
                    "{rel}:{line_no}: duplicate `const SYSTEM_TENANT` in `crates/id-vault` (import `crate::tables::SYSTEM_TENANT`)"
                ));
            }
            if code.contains("\"__system__\"") {
                violations.push(format!(
                    "{rel}:{line_no}: hardcoded `\"__system__\"` literal in `crates/id-vault` (use `crate::tables::SYSTEM_TENANT`)"
                ));
            }
        }
        if rel.starts_with("apps/autopilot/src/") && code.contains("card_windows") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden volatile `card_windows` map in `apps/autopilot` (evaluate cooldown strictly from persisted `card.created_at_ms`)"
            ));
        }
    }

    if WAVE13B_FORM_PARSE_GUARDED_PREFIXES
        .iter()
        .any(|prefix| rel.starts_with(prefix))
    {
        for (line_no, code) in &prod_cleaned {
            if code.contains("url::form_urlencoded::parse") {
                violations.push(format!(
                    "{rel}:{line_no}: duplicate `url::form_urlencoded::parse` (use `model::encoding::parse_urlencoded_map` / `parse_urlencoded_map_strict`)"
                ));
            }
        }
    }

    violations
}

#[test]
fn wave13b_smuggling_vault_http_guards() {
    let root = workspace_root();
    for removed in WAVE13B_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 13B wrapper macro path must not be reintroduced"
        );
    }

    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }
    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave13b_rust_source(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 13B key-smuggling / vault / HTTP SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all Wave 13B violations, ignores comments, and allows SSOT owners.
    let bad_s3 = r#"
        // "__cu_table_owner" "__gamja_sse_alg" "__gamja_internal" delegate_remote_files_storage!
        fn bad() {
            let _ = "__cu_table_owner";
            let _ = "__gamja_sse_alg";
            let _ = "__gamja_extra";
            delegate_remote_files_storage!(Foo => bar);
        }
    "#;
    assert_eq!(
        scan_wave13b_rust_source("crates/s3/src/bad.rs", bad_s3).len(),
        5
    );
    let bad_vault = r#"
        const SYSTEM_TENANT: &str = "__system__";
        fn bad(b: &[u8]) { let _ = url::form_urlencoded::parse(b); }
    "#;
    assert_eq!(
        scan_wave13b_rust_source("crates/id-vault/src/bad.rs", bad_vault).len(),
        3
    );
    assert_eq!(
        scan_wave13b_rust_source(
            WAVE13B_SYSTEM_TENANT_SSOT_REL,
            "pub(crate) const SYSTEM_TENANT: &str = \"__system__\";"
        )
        .len(),
        0
    );
    assert_eq!(
        scan_wave13b_rust_source(
            "apps/autopilot/src/service.rs",
            "struct S { card_windows: usize }"
        )
        .len(),
        1
    );
}

const WAVE13C_PURGED_PATHS: &[&str] = &["apps/cli/src/branch/http.rs"];

const WAVE13C_GLOBAL_RUST_FORBIDDEN_TOKENS: &[&str] = &[
    "CliSessionClient",
    "CliSessionClientBuilder",
    "\"GAMJA_CONSOLE\"",
    "GAMJA_CONSOLE_USER",
    "GAMJA_CONSOLE_COOKIE",
    "GAMJA_CONSOLE_CSRF",
];

const WAVE13C_CLI_ALL_FORBIDDEN_TOKENS: &[&str] = &[
    "ConsoleSession",
    "GAMJA_CONSOLE_PASSWORD",
    "/console/api/login",
    "/console/api/admin/branches",
    "/console/api/user/branches",
    "/console/api/admin/projections",
    "/console/api/user/projections",
    "/console/api/admin/autorag",
    "/console/api/user/autorag",
    "/console/api/admin/shield",
    "/console/api/hooks/test",
    "/console/api/autopilot/ask",
];

const WAVE13C_CLI_SRC_FORBIDDEN_TOKENS: &[&str] = &["\"--console\"", "\"--console-url\""];

const WAVE13C_DEPLOY_FORBIDDEN_TOKENS: &[&str] = &["/var/spool/gamja/", "spoolSizeLimit"];

const WAVE13C_CONFIGMAP_FORBIDDEN_TOKENS: &[&str] = &[
    "work_directory",
    "multipart_dir",
    "service_account",
    "embedded_sts",
    "/var/spool/gamja/",
];

fn scan_wave13c_rust_source(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    let is_cli_src = rel.starts_with("apps/cli/src/");
    let is_cli_scope = is_cli_src || rel == "apps/cli/tests/integration.rs";
    for (line_no, code) in cleaned {
        for token in WAVE13C_GLOBAL_RUST_FORBIDDEN_TOKENS {
            if code.contains(token) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 13C purged CLI console/session token `{token}`"
                ));
            }
        }
        if is_cli_scope {
            for token in WAVE13C_CLI_ALL_FORBIDDEN_TOKENS {
                if code.contains(token) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden Wave 13C Console Web-UI scraping token `{token}` in CLI (use cluster mTLS or gamja-id IAM)"
                    ));
                }
            }
        }
        if is_cli_src {
            for token in WAVE13C_CLI_SRC_FORBIDDEN_TOKENS {
                if code.contains(token) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden Wave 13C purged CLI flag `{token}` in apps/cli/src"
                    ));
                }
            }
        }
    }
    violations
}

fn scan_wave13c_deploy_text(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let is_configmap = rel == "tools/deploy/helm/templates/configmap.yaml";
    for (idx, line) in content.lines().enumerate() {
        for token in WAVE13C_DEPLOY_FORBIDDEN_TOKENS {
            if line.contains(token) {
                violations.push(format!(
                    "{rel}:{}: forbidden Wave 13C purged spool token `{token}`",
                    idx + 1
                ));
            }
        }
        if is_configmap {
            for token in WAVE13C_CONFIGMAP_FORBIDDEN_TOKENS {
                if line.contains(token) {
                    violations.push(format!(
                        "{rel}:{}: forbidden Wave 13C legacy spool/embedded-STS key `{token}` in Helm configmap",
                        idx + 1
                    ));
                }
            }
        }
    }
    violations
}

#[test]
fn wave13c_cli_mtls_guards() {
    let root = workspace_root();
    for removed in WAVE13C_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 13C Console HTTP CLI helper must not be reintroduced"
        );
    }

    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }
    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave13c_rust_source(&rel, &content));
    }

    let mut deploy_files = Vec::new();
    collect_deploy_files(&root.join("tools/deploy"), &root, &mut deploy_files);
    for (rel, path) in &deploy_files {
        // `tools/deploy/helm/tests/check.py` explicitly verifies schema rejection of purged `spoolSizeLimit`.
        if rel == "tools/deploy/helm/tests/check.py" {
            continue;
        }
        let Ok(content) = model::fs::read_text(path, MAX_SOURCE_BYTES) else {
            continue;
        };
        violations.extend(scan_wave13c_deploy_text(rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 13C pure mTLS CLI & deploy spool/STS SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches synthetic regressions across Rust and deploy files and ignores comments.
    let bad_cli = r#"
        // CliSessionClient ConsoleSession GAMJA_CONSOLE /console/api/login "--console"
        struct Bad(CliSessionClient, ConsoleSession);
        fn bad() {
            let _ = ("GAMJA_CONSOLE", "GAMJA_CONSOLE_USER", "/console/api/login", "--console");
        }
    "#;
    assert_eq!(
        scan_wave13c_rust_source("apps/cli/src/http_client.rs", bad_cli).len(),
        6
    );
    // `crates/auth` owns real server-side `ConsoleSession` (not CLI), so it must remain allowed there.
    assert_eq!(
        scan_wave13c_rust_source(
            "crates/auth/src/session/mod.rs",
            "pub struct ConsoleSession {}"
        )
        .len(),
        0
    );
    let bad_deploy = "spoolSizeLimit: 20Gi\nmountPath: /var/spool/gamja/registry\n";
    assert_eq!(
        scan_wave13c_deploy_text("tools/deploy/helm/values.yaml", bad_deploy).len(),
        2
    );
    let bad_cm = "work_directory = \"/var/spool/gamja/registry\"\nembedded_sts = true\nservice_account = \"sa\"\n";
    assert_eq!(
        scan_wave13c_deploy_text("tools/deploy/helm/templates/configmap.yaml", bad_cm).len(),
        5
    );
}

fn scan_wave14c_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        if rel.starts_with("crates/sqs/src/") && idents.contains(&"ScanReq") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `ScanReq` in `crates/sqs/src/` (use composite-key `QueryReq` on `_gamja.sqs.*`): {trimmed}"
            ));
        }
        if rel.starts_with("crates/kv/src/") && idents.contains(&"registry_commit_lock") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden global `registry_commit_lock` in `crates/kv/src/` (use lock-free per-shard row-count deltas): {trimmed}"
            ));
        }
        if (rel.starts_with("crates/transport/src/server/files/")
            || rel.starts_with("crates/transport/src/client/files/"))
            && (trimmed.contains("serde_json::to_vec")
                || trimmed.contains("serde_json::from_slice"))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden JSON `FilesError` stream framing in `:7000` files transport (use `GJFE01` binary codec): {trimmed}"
            ));
        }
        if rel == "crates/pool/src/scan.rs" && trimmed.contains("struct PageCursorIter") {
            violations.push(format!(
                "{rel}:{line_no}: duplicate `struct PageCursorIter` in `crates/pool` (must re-export canonical `volume::PageCursorIter`): {trimmed}"
            ));
        }
    }
    violations
}

#[test]
fn wave14c_kv_sqs_scan_rpc_guards() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    let mut saw_sqs = false;
    let mut saw_kv = false;
    let mut saw_transport_files = false;
    let mut saw_volume_scan = false;

    for (rel, path) in &files {
        if rel.starts_with("crates/sqs/src/") {
            saw_sqs = true;
        } else if rel.starts_with("crates/kv/src/") {
            saw_kv = true;
        } else if rel.starts_with("crates/transport/src/server/files/")
            || rel.starts_with("crates/transport/src/client/files/")
        {
            saw_transport_files = true;
        } else if rel == "crates/volume/src/scan.rs" {
            saw_volume_scan = true;
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            assert!(
                content.contains("pub struct PageCursorIter"),
                "{rel}: canonical `pub struct PageCursorIter` must live in `crates/volume`"
            );
            continue;
        } else if rel != "crates/pool/src/scan.rs" {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave14c_source(rel, &content));
    }

    assert!(saw_sqs && saw_kv && saw_transport_files && saw_volume_scan);
    assert!(
        violations.is_empty(),
        "Wave 14C KV/SQS/Scan/Binary-RPC SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: synthetic regressions fire and comments are ignored.
    assert_eq!(
        scan_wave14c_source(
            "crates/sqs/src/catalog/mod.rs",
            "// ScanReq\nlet _ = ScanReq { limit: 1 };"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave14c_source(
            "crates/kv/src/transaction/mod.rs",
            "// registry_commit_lock\nlet registry_commit_lock = 1;"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave14c_source(
            "crates/transport/src/server/files/io.rs",
            "// serde_json::to_vec\nlet _ = serde_json::to_vec(&err);"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave14c_source(
            "crates/transport/src/client/files/stream.rs",
            "let _: FilesError = serde_json::from_slice(&buf)?;"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave14c_source("crates/pool/src/scan.rs", "pub struct PageCursorIter {}").len(),
        1
    );
}

const POOL_BLOB_MOD_REL: &str = "crates/pool/src/blob/mod.rs";
const RDB_SRC_PREFIX: &str = "crates/rdb/src/";
const TABLE_SRC_PREFIX: &str = "crates/table/src/";

fn scan_wave14b_rust_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(&masked);
        if rel == POOL_BLOB_MOD_REL && idents.contains(&"default_local_slab") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden production `default_local_slab` in `NativeBlob` (mandatory explicit `Arc<dyn SlabPort>` / `Arc<SlabFabric>`; temp-dir slab helper is strictly `#[cfg(test)]`)"
            ));
        }
        if rel.starts_with(RDB_SRC_PREFIX) {
            for forbidden in ["RDB_HIST_PREFIX", "RDB_TS_PREFIX"] {
                if idents.contains(&forbidden) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden bespoke RDB history prefix `{forbidden}` (unify onto canonical `crates/branch` SSOT)"
                    ));
                }
            }
        }
        if rel.starts_with(TABLE_SRC_PREFIX) && idents.contains(&"SlabCommitGuard") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden duplicate `SlabCommitGuard` in `crates/table` (use canonical `contracts::slab::ScopedSlabWrite` / `StagedExtents`)"
            ));
        }
    }
    violations
}

#[test]
fn wave14b_rdb_branch_slab_gc_guards() {
    let root = workspace_root();

    // Positive SSOT presence checks.
    for required in [
        "crates/contracts/src/slab/guard.rs",
        "crates/contracts/src/slab/roots.rs",
        "crates/branch/src/pin_cache.rs",
        "crates/rdb/src/storage/gc_roots.rs",
        "crates/rdb/src/exec/ddl/reclaim.rs",
        "crates/table/src/engine/gc_roots.rs",
        "crates/pool/src/gc/trace/extent_roots.rs",
    ] {
        assert!(
            root.join(required).exists(),
            "{required}: expected Wave 14B canonical SSOT module to exist"
        );
    }

    let files = collect_production_rs_files(&root);
    let mut saw_pool_blob_mod = false;
    let mut rdb_files = 0usize;
    let mut table_files = 0usize;
    let mut violations = Vec::new();
    for (rel, path) in &files {
        if rel == POOL_BLOB_MOD_REL {
            saw_pool_blob_mod = true;
        }
        if rel.starts_with(RDB_SRC_PREFIX) {
            rdb_files += 1;
        }
        if rel.starts_with(TABLE_SRC_PREFIX) {
            table_files += 1;
        }
        if rel == POOL_BLOB_MOD_REL
            || rel.starts_with(RDB_SRC_PREFIX)
            || rel.starts_with(TABLE_SRC_PREFIX)
        {
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            violations.extend(scan_wave14b_rust_source(rel, &content));
        }
    }

    assert!(saw_pool_blob_mod, "missing `{POOL_BLOB_MOD_REL}`");
    assert!(
        rdb_files >= 10,
        "expected >= 10 production files under `{RDB_SRC_PREFIX}`"
    );
    assert!(
        table_files >= 10,
        "expected >= 10 production files under `{TABLE_SRC_PREFIX}`"
    );
    assert!(
        violations.is_empty(),
        "Wave 14B RDB branch / mandatory SlabPort / ScopedSlabWrite SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches synthetic regressions in production lines and ignores comments/strings/tests.
    let bad_blob = r#"
        // default_local_slab in comments must be ignored.
        pub fn initialize(store: Arc<Store>) -> Result<Self> {
            let _ = "default_local_slab";
            let slab = default_local_slab(&store)?;
            Ok(slab)
        }
        #[cfg(test)]
        fn default_local_slab(store: &Store) {}
    "#;
    assert_eq!(
        scan_wave14b_rust_source(POOL_BLOB_MOD_REL, bad_blob).len(),
        1
    );

    let bad_rdb = r#"
        // RDB_HIST_PREFIX and RDB_TS_PREFIX in comments are ignored.
        const RDB_HIST_PREFIX: &[u8] = b"\x83rdb_hist/";
        const RDB_TS_PREFIX: &[u8] = b"\x83rdb_ts/";
        #[cfg(test)]
        mod tests {
            const RDB_HIST_PREFIX: &[u8] = b"test";
        }
    "#;
    assert_eq!(
        scan_wave14b_rust_source("crates/rdb/src/storage/branch_io/mod.rs", bad_rdb).len(),
        2
    );

    let bad_table = r#"
        // SlabCommitGuard in comments is ignored.
        struct SlabCommitGuard<'a>(&'a dyn SlabPort);
        #[cfg(test)]
        mod tests {
            struct SlabCommitGuard;
        }
    "#;
    assert_eq!(
        scan_wave14b_rust_source("crates/table/src/engine/vector_tiering/mod.rs", bad_table).len(),
        1
    );
}

const WAVE14A_FORBIDDEN_PROD_IDENTS: &[&str] = &[
    "BranchDurabilityBridge",
    "PoolStorageAccess",
    "IntoPoolStorageAccess",
    "create_segmented_pair_with_binding",
    "ApprovalBlockBinding",
];

fn scan_wave14a_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        for &forbidden in WAVE14A_FORBIDDEN_PROD_IDENTS {
            if idents.contains(&forbidden) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 14A purged symbol `{forbidden}`"
                ));
            }
        }
        if idents.contains(&"encode_tkv1_from_kv_ops") && !rel.starts_with("crates/contracts/") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden duplicate `encode_tkv1_from_kv_ops` outside `crates/contracts` (use `contracts::storage::encode_tkv1_ops`)"
            ));
        }
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("Option<Arc<BlockContainer>>")
            || compact.contains("Option<Arc<volume::BlockContainer>>")
            || compact.contains("Option<Arc<volume::block_container::BlockContainer>>")
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden optional `Option<Arc<BlockContainer>>` (4-region BlockContainer is mandatory)"
            ));
        }
        if compact.contains("PoolDurabilityBridge::for_store") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden un-replicated fallback `PoolDurabilityBridge::for_store`"
            ));
        }
        if (rel.starts_with("apps/agent/src/") || rel.starts_with("crates/pool/src/microstore/"))
            && (idents.contains(&"offline_user_objects") || idents.contains(&"offline_block_owner"))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden offline Pool bypass in live serving path (route through `approval::Owner`)"
            ));
        }
    }
    violations
}

#[test]
fn wave14a_owner_repl_container_guards() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    for (rel, path) in &files {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave14a_source(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Wave 14A Owner / KvDurabilityPort / BlockContainer SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all forbidden regressions in prod code and ignores comments/tests.
    let bad_sample = r#"
        // BranchDurabilityBridge PoolStorageAccess Option<Arc<BlockContainer>> ignored in comments
        struct Bad {
            c: Option<Arc<BlockContainer>>,
            b: Box<dyn BranchDurabilityBridge>,
            s: Box<dyn PoolStorageAccess>,
            a: ApprovalBlockBinding,
        }
        fn bad() {
            let _ = encode_tkv1_from_kv_ops();
            let _ = create_segmented_pair_with_binding();
            let _ = PoolDurabilityBridge::for_store();
            let _ = pool.offline_user_objects();
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() {
                let _ = pool.offline_user_objects();
            }
        }
    "#;
    assert_eq!(
        scan_wave14a_source("apps/agent/src/runtime/bad.rs", bad_sample).len(),
        8
    );
    assert_eq!(
        scan_wave14a_source(
            "crates/contracts/src/storage.rs",
            "pub fn encode_tkv1_ops() {}"
        )
        .len(),
        0
    );
}

const WAVE15A_FORBIDDEN_QOS_IDENTS: &[&str] =
    &["coordinated_io", "COORDINATED_IO", "enable_commit_queue"];
const WAVE15A_FORBIDDEN_CTRL_CATCHUP_IDENTS: &[&str] = &[
    "compact_and_rewrite",
    "rewrite_file",
    "replay_log_file",
    "MAX_CATCHUP_LOG_FILE_BYTES",
];
const WAVE15A_FORBIDDEN_CTRL_ELECTION_IDENTS: &[&str] = &["random_duration_ms"];

fn scan_wave15a_rust_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        for &forbidden in WAVE15A_FORBIDDEN_QOS_IDENTS {
            if idents.contains(&forbidden) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden Wave 15A dual-backend QoS toggle `{forbidden}` (use unconditional `volume::StoreRuntimeProfile`)"
                ));
            }
        }
        if rel.starts_with(CONTROLLER_SRC_PREFIX) {
            if trimmed.contains("struct CatchupLog") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden duplicate monolithic `struct CatchupLog` in controller (use canonical `replication::CatchupLog`)"
                ));
            }
            for &forbidden in WAVE15A_FORBIDDEN_CTRL_CATCHUP_IDENTS {
                if idents.contains(&forbidden) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden monolithic controller CatchupLog helper `{forbidden}` (use `replication::CatchupLog`)"
                    ));
                }
            }
        }
        if rel.starts_with("apps/controller/src/consensus/") {
            for &forbidden in WAVE15A_FORBIDDEN_CTRL_ELECTION_IDENTS {
                if idents.contains(&forbidden) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden duplicate controller election timer `{forbidden}` (use `replication::random_election_timeout`)"
                    ));
                }
            }
            let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
            if compact.contains("(req.last_term,req.last_order)>=")
                || compact.contains("(request.last_term,request.last_order)>=")
            {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden duplicate Raft log-up-to-date vote comparison in controller (use `replication::evaluate_vote_request`)"
                ));
            }
        }
    }
    violations
}

fn scan_wave15a_deploy_text(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("coordinated_io") || lower.contains("coordinatedio") {
            violations.push(format!(
                "{rel}:{}: forbidden purged `coordinated_io` / `coordinatedIo` toggle in deploy manifest",
                idx + 1
            ));
        }
    }
    violations
}

fn collect_deploy_text_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_deploy_text_files(&path, out);
        } else if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "yaml" | "yml" | "json" | "toml" | "tpl" | "sh"))
        {
            out.push(path);
        }
    }
}

#[test]
fn wave15a_volume_qos_consensus_guards() {
    let root = workspace_root();

    // Positive SSOT presence checks.
    assert!(
        root.join("crates/volume/src/transaction/profile.rs")
            .exists(),
        "expected canonical `crates/volume/src/transaction/profile.rs` (`StoreRuntimeProfile`)"
    );
    assert!(
        !root.join("apps/controller/src/store/catchup.rs").exists(),
        "monolithic `apps/controller/src/store/catchup.rs` must remain physically deleted"
    );
    let provision_src = model::fs::read_text(
        &root.join("crates/pool/src/microstore/provision.rs"),
        MAX_SOURCE_BYTES,
    )
    .expect("provision.rs must be readable");
    assert!(
        provision_src.contains("open_for_serving_with_profile")
            && provision_src.contains("runtime_profile"),
        "crates/pool/src/microstore/provision.rs must open every MicroStoreShard with `StoreRuntimeProfile`"
    );
    let ctrl_store_src = model::fs::read_text(
        &root.join("apps/controller/src/store/mod.rs"),
        MAX_SOURCE_BYTES,
    )
    .expect("controller store/mod.rs must be readable");
    assert!(
        ctrl_store_src.contains("::replication::CatchupLog"),
        "apps/controller/src/store/mod.rs must use canonical `replication::CatchupLog`"
    );
    let ctrl_rpc_src = model::fs::read_text(
        &root.join("apps/controller/src/consensus/rpc.rs"),
        MAX_SOURCE_BYTES,
    )
    .expect("controller consensus/rpc.rs must be readable");
    assert!(
        ctrl_rpc_src.contains("evaluate_vote_request"),
        "apps/controller/src/consensus/rpc.rs must delegate vote evaluation to `replication::evaluate_vote_request`"
    );
    let ctrl_election_src = model::fs::read_text(
        &root.join("apps/controller/src/consensus/election.rs"),
        MAX_SOURCE_BYTES,
    )
    .expect("controller consensus/election.rs must be readable");
    assert!(
        ctrl_election_src.contains("VoteTally"),
        "apps/controller/src/consensus/election.rs must use canonical `replication::VoteTally`"
    );

    // Scan all production Rust files across crates/ and apps/.
    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    for (rel, path) in &files {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave15a_rust_source(rel, &content));
    }

    // Scan all tools/deploy/ manifests, schemas, and templates.
    let mut deploy_files = Vec::new();
    collect_deploy_text_files(&root.join("tools/deploy"), &mut deploy_files);
    deploy_files.sort();
    assert!(
        !deploy_files.is_empty(),
        "expected deploy files under `tools/deploy/`"
    );
    for path in &deploy_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave15a_deploy_text(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 15A Volume QoS & Consensus SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Synthetic self-check: catches regressions in prod Rust & deploy files while ignoring comments/tests.
    let bad_rust = r#"
        // coordinated_io and enable_commit_queue in comments must be ignored.
        pub struct Settings {
            pub coordinated_io: bool,
        }
        fn bad(store: &Store) {
            let _ = "coordinated_io";
            let _ = store.enable_commit_queue();
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() {
                let coordinated_io = false;
                let _ = coordinated_io;
            }
        }
    "#;
    assert_eq!(
        scan_wave15a_rust_source("apps/agent/src/config/settings/mod.rs", bad_rust).len(),
        2
    );

    let bad_ctrl = r#"
        // struct CatchupLog and compact_and_rewrite ignored in comments.
        struct CatchupLog;
        fn compact_and_rewrite() {}
        fn rewrite_file() {}
        fn replay_log_file() {}
        fn random_duration_ms() {}
        fn vote(req: VoteRequest) {
            let _ = (req.last_term, req.last_order) >= (my_term, my_order);
        }
    "#;
    assert_eq!(
        scan_wave15a_rust_source("apps/controller/src/consensus/rpc.rs", bad_ctrl).len(),
        6
    );

    let bad_deploy = "storageSettings:\n  coordinatedIo: false\n  coordinated_io = true\n";
    assert_eq!(
        scan_wave15a_deploy_text("tools/deploy/helm/values.yaml", bad_deploy).len(),
        2
    );
}

const MICROSTORE_ROUTING_PREFIX: &str = "apps/agent/src/runtime/microstore_routing/";
const TABLE_RUNTIME_PREFIX: &str = "apps/agent/src/table_runtime/";
const TABLE_POOLED_PREFIX: &str = "crates/transport/src/client/table_pooled/";

fn scan_wave15b_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in &cleaned {
        let masked = mask_rust_string_literals(code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);

        if rel.starts_with(MICROSTORE_ROUTING_PREFIX) {
            for forbidden in ["tx_shards", "cross_shard_tokens", "LocalGsiRecordSink"] {
                if idents.contains(&forbidden) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden Wave 15B purged symbol `{forbidden}` in microstore routing (use canonical `Table2pcCoordinator`, `TableId`-addressed Commit/Abort, and `RoutedGsiRecordSink`)"
                    ));
                }
            }
        }

        if rel.starts_with(TABLE_RUNTIME_PREFIX) && idents.contains(&"LocalGsiRecordSink") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden co-located `LocalGsiRecordSink` in `table_runtime` (use partition-aware `RoutedGsiRecordSink`)"
            ));
        }

        if rel.starts_with(TABLE_SRC_PREFIX) && idents.contains(&"sweep_expired_2pc_locks_once") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden legacy `sweep_expired_2pc_locks_once` (use unified `sweep_expired_2pc_state_once`)"
            ));
        }
    }

    if rel.starts_with(TABLE_POOLED_PREFIX) {
        let compact_all: String = cleaned
            .iter()
            .map(|(_, line)| mask_rust_string_literals(line))
            .collect::<String>()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if compact_all.contains("ifis_gsi{returnOk((0..partitions.len()).collect());}") {
            violations.push(format!(
                "{rel}: forbidden unconditional all-partition GSI scatter (`if is_gsi {{ return Ok((0..partitions.len()).collect()); }}`); route GSI queries in O(1) via `gsi_partition_index`"
            ));
        }
    }

    violations
}

#[test]
fn wave15b_table_2pc_gsi_guards() {
    let root = workspace_root();

    // Positive canonical SSOT presence checks.
    for required in [
        "crates/transport/src/table_2pc/mod.rs",
        "crates/transport/src/table_2pc/phases.rs",
        "crates/table/src/engine/tx_2pc/gc.rs",
        "apps/agent/src/table_runtime/gsi_router.rs",
    ] {
        assert!(
            root.join(required).exists(),
            "{required}: expected Wave 15B canonical SSOT module to exist"
        );
    }

    let workers_rel = "apps/agent/src/table_runtime/workers.rs";
    let workers_src = model::fs::read_text(&root.join(workers_rel), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {workers_rel}: {e}"));
    assert!(
        workers_src.contains("sweep_expired_2pc_state_once"),
        "{workers_rel}: background maintenance loop must invoke `sweep_expired_2pc_state_once`"
    );

    let fanout_rel = "crates/transport/src/client/table_pooled/fanout/mod.rs";
    let fanout_src = model::fs::read_text(&root.join(fanout_rel), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {fanout_rel}: {e}"));
    assert!(
        fanout_src.contains("gsi_partition_index"),
        "{fanout_rel}: GSI QueryReq routing must use canonical `gsi_partition_index`"
    );

    let files = collect_production_rs_files(&root);
    let mut saw_microstore = 0usize;
    let mut saw_table_rt = 0usize;
    let mut saw_table_pooled = 0usize;
    let mut violations = Vec::new();
    for (rel, path) in &files {
        if rel.starts_with(MICROSTORE_ROUTING_PREFIX) {
            saw_microstore += 1;
        }
        if rel.starts_with(TABLE_RUNTIME_PREFIX) {
            saw_table_rt += 1;
        }
        if rel.starts_with(TABLE_POOLED_PREFIX) {
            saw_table_pooled += 1;
        }
        if rel.starts_with(MICROSTORE_ROUTING_PREFIX)
            || rel.starts_with(TABLE_RUNTIME_PREFIX)
            || rel.starts_with(TABLE_POOLED_PREFIX)
            || rel.starts_with(TABLE_SRC_PREFIX)
        {
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            violations.extend(scan_wave15b_source(rel, &content));
        }
    }

    assert!(saw_microstore >= 4, "expected >=4 microstore_routing files");
    assert!(saw_table_rt >= 4, "expected >=4 table_runtime files");
    assert!(saw_table_pooled >= 3, "expected >=3 table_pooled files");
    assert!(
        violations.is_empty(),
        "Wave 15B 2PC / GSI SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Synthetic self-check: regressions fire in production code and comments/strings/tests are ignored.
    let bad_routing = r#"
        // tx_shards and cross_shard_tokens in comments must be ignored.
        struct BadRouter {
            tx_shards: ShardedCache<(TransactId, PartitionId), u32>,
            cross_shard_tokens: ShardedCache<String, ([u8; 32], u64)>,
        }
        fn bad() {
            let _ = "tx_shards cross_shard_tokens";
            let _ = LocalGsiRecordSink::new(engine);
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() {
                let _ = tx_shards;
            }
        }
    "#;
    assert_eq!(
        scan_wave15b_source(
            "apps/agent/src/runtime/microstore_routing/table.rs",
            bad_routing
        )
        .len(),
        3
    );

    let bad_table_rt = r#"
        // LocalGsiRecordSink in comments is ignored.
        pub struct LocalGsiRecordSink { engine: TableEngine }
        #[cfg(test)]
        mod tests {
            struct LocalGsiRecordSink;
        }
    "#;
    assert_eq!(
        scan_wave15b_source("apps/agent/src/table_runtime/workers.rs", bad_table_rt).len(),
        1
    );

    let bad_fanout = r#"
        fn ordered_query_partitions(is_gsi: bool, partitions: &[usize]) -> Result<Vec<usize>> {
            if is_gsi {
                return Ok((0..partitions.len()).collect());
            }
            Ok(vec![0])
        }
    "#;
    assert_eq!(
        scan_wave15b_source(
            "crates/transport/src/client/table_pooled/fanout/mod.rs",
            bad_fanout
        )
        .len(),
        1
    );

    let good_fanout = r#"
        // if is_gsi { return Ok((0..partitions.len()).collect()); } in comment is ignored.
        fn ordered_query_partitions(req: &QueryReq, partitions: &[usize]) -> Result<Vec<usize>> {
            let _ = gsi_partition_index("idx", b"pk", partitions.len())?;
            Ok(vec![0])
        }
    "#;
    assert_eq!(
        scan_wave15b_source(
            "crates/transport/src/client/table_pooled/fanout/mod.rs",
            good_fanout
        )
        .len(),
        0
    );
}

const WAVE15C_PROTOCOL_PREFIXES: &[&str] = &[
    "crates/s3/src/",
    "crates/registry/src/",
    "crates/sqs/src/",
    "crates/webdav/src/",
    "crates/nfs/src/",
    "crates/id-vault/src/",
    "crates/rdb/src/",
];

const WAVE15C_FORBIDDEN_SENTINELS: &[&str] = &[
    "\"__quota__\"",
    "\"__intent__\"",
    "\"__gc__\"",
    "\"__web__\"",
    "\"__ttl__\"",
    "\"__repo__\"",
    "\"__meta\"",
];

fn is_wave15c_protocol_prod(rel: &str) -> bool {
    WAVE15C_PROTOCOL_PREFIXES.iter().any(|p| rel.starts_with(p))
        && !rel.ends_with("/test_support.rs")
        && !rel.ends_with("/tests.rs")
        && !rel.contains("/tests/")
}

fn scan_wave15c_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    let is_protocol = is_wave15c_protocol_prod(rel);

    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        if is_protocol
            && (masked.contains(".scan(&ScanReq") || rust_identifiers(&masked).contains(&"ScanReq"))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden operational `ScanReq` in protocol crate (use composite PK/SK or GSI `QueryReq`)"
            ));
        }
        if is_protocol {
            for sentinel in WAVE15C_FORBIDDEN_SENTINELS {
                if code.contains(sentinel) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden magic-key table smuggling sentinel `{sentinel}` (use dedicated platform table or striped quota key)"
                    ));
                }
            }
        }
        if rel == "crates/metadata/src/database/mod.rs" && masked.contains("std::sync::Mutex") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden raw `std::sync::Mutex` in `MetadataStore` (use bounded `model::cache::ShardedCache`)"
            ));
        }
    }
    violations
}

#[test]
fn wave15c_protocol_retire_bounds_guards() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    let mut matched_protocols = std::collections::BTreeSet::new();

    for (rel, path) in &files {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        for pfx in WAVE15C_PROTOCOL_PREFIXES {
            if rel.starts_with(pfx) {
                matched_protocols.insert(*pfx);
            }
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave15c_source(rel, &content));
    }

    assert_eq!(
        matched_protocols.len(),
        WAVE15C_PROTOCOL_PREFIXES.len(),
        "expected to audit all protocol crates, only saw {matched_protocols:?}"
    );
    assert!(
        violations.is_empty(),
        "Wave 15C Protocol/Retire/Bounds SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches operational ScanReq + all 7 smuggling sentinels + MetadataStore std::sync::Mutex
    // in production code, while ignoring comments and #[cfg(test)] modules.
    let bad_proto = r#"
        // .scan(&ScanReq { }) "__quota__" "__intent__" "__gc__" "__web__" "__ttl__" "__repo__" "__meta"
        fn bad() {
            let _ = table.scan(&ScanReq { limit: 1 });
            let _ = "__quota__";
            let _ = "__intent__";
            let _ = "__gc__";
            let _ = "__web__";
            let _ = "__ttl__";
            let _ = "__repo__";
            let _ = "__meta";
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() {
                let _ = table.scan(&ScanReq { limit: 1 });
                let _ = "__quota__";
            }
        }
    "#;
    assert_eq!(
        scan_wave15c_source("crates/s3/src/multipart/bad.rs", bad_proto).len(),
        8
    );
    assert_eq!(
        scan_wave15c_source(
            "crates/metadata/src/database/mod.rs",
            "struct S { m: std::sync::Mutex<u64> }"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave15c_source(
            "crates/registry/src/storage/uploads.rs",
            "let _ = tables.query(&QueryReq { limit: 1 });"
        )
        .len(),
        0
    );
}

const WAVE16B_TABLE_SPLIT_REL: &str = "crates/table/src/engine/split.rs";
const WAVE16B_AUTORAG_RPC_REL: &str = "apps/agent/src/table_runtime/auto_rag/rpc_handler.rs";
const WAVE16B_FORBIDDEN_KEYS_HYBRID_REL: &str = "crates/table/src/keys_hybrid.rs";

fn scan_wave16b_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let compact: String = masked.chars().filter(|c| !c.is_whitespace()).collect();
        if rel.starts_with(TABLE_SRC_PREFIX) && compact.contains("emit_cdc:true") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden unconditional `emit_cdc: true` bypass (use demand-gated `CdcEmission::DemandGated`)"
            ));
        }
        if rel.starts_with(TABLE_SRC_PREFIX) && rust_identifiers(&masked).contains(&"keys_hybrid") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden legacy `keys_hybrid` trampoline reference (use `crate::keys::hybrid`)"
            ));
        }
        if rel == WAVE16B_TABLE_SPLIT_REL
            && (compact.contains("slab_port().pin_batch(")
                || compact.contains("slab.pin_batch(")
                || compact.contains("slab_port.pin_batch("))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden unguarded `pin_batch` in `split.rs` (use RAII `ScopedSlabPin::pin_batch`)"
            ));
        }
        if rel == WAVE16B_AUTORAG_RPC_REL && compact.contains("all_shard_engines(") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden per-event/CRUD `all_shard_engines(` fan-out in `AgentAutoRagRpc` (anchor policies on canonical authority shard + `O(1)` bucket-prefix matcher)"
            ));
        }
    }
    violations
}

#[test]
fn wave16b_table_cdc_split_autorag_guards() {
    let root = workspace_root();
    assert!(
        !root.join(WAVE16B_FORBIDDEN_KEYS_HYBRID_REL).exists(),
        "forbidden legacy trampoline file `{WAVE16B_FORBIDDEN_KEYS_HYBRID_REL}` must remain deleted"
    );

    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    let mut saw_split = false;
    let mut saw_autorag_rpc = false;
    let mut saw_cdc_gate = false;

    for (rel, path) in &files {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        if rel == WAVE16B_TABLE_SPLIT_REL {
            saw_split = true;
        }
        if rel == WAVE16B_AUTORAG_RPC_REL {
            saw_autorag_rpc = true;
        }
        if rel == "crates/table/src/engine/cdc_gate.rs" {
            saw_cdc_gate = true;
        }
        if rel.starts_with(TABLE_SRC_PREFIX) || rel == WAVE16B_AUTORAG_RPC_REL {
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            violations.extend(scan_wave16b_source(rel, &content));
            if rel == WAVE16B_TABLE_SPLIT_REL && !content.contains("ScopedSlabPin") {
                violations.push(format!(
                    "{WAVE16B_TABLE_SPLIT_REL}: missing canonical RAII `ScopedSlabPin` guard"
                ));
            }
        }
    }

    assert!(saw_split, "missing `{WAVE16B_TABLE_SPLIT_REL}`");
    assert!(saw_autorag_rpc, "missing `{WAVE16B_AUTORAG_RPC_REL}`");
    assert!(
        saw_cdc_gate,
        "missing `crates/table/src/engine/cdc_gate.rs`"
    );
    assert!(
        violations.is_empty(),
        "Wave 16B Table CDC / Split Slab / Auto-RAG / Hybrid Keys SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: regressions fire in production code while comments/strings/tests are ignored.
    let bad_table = r#"
        // emit_cdc: true and keys_hybrid in comments are ignored.
        mod keys_hybrid;
        fn bad() {
            let _ = ItemTransition { emit_cdc: true };
            let _ = "emit_cdc: true";
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() {
                let _ = ItemTransition { emit_cdc: true };
            }
        }
    "#;
    assert_eq!(
        scan_wave16b_source("crates/table/src/engine/pipeline.rs", bad_table).len(),
        2
    );

    let bad_split = r#"
        // tx.slab_port().pin_batch(&ptrs) in comment is ignored.
        fn bad(tx: &TableWriteTx, ptrs: &[ExtentPtr]) {
            let _ = tx.slab_port().pin_batch(ptrs);
        }
    "#;
    assert_eq!(
        scan_wave16b_source(WAVE16B_TABLE_SPLIT_REL, bad_split).len(),
        1
    );

    let bad_rpc = r#"
        fn bad(&self) {
            let _ = self.table_router.all_shard_engines();
        }
    "#;
    assert_eq!(
        scan_wave16b_source(WAVE16B_AUTORAG_RPC_REL, bad_rpc).len(),
        1
    );

    let good_split = r#"
        fn good(slab: &dyn SlabPort, ptrs: &[ExtentPtr]) -> Result<()> {
            let _guard = ScopedSlabPin::pin_batch(slab, ptrs)?;
            Ok(())
        }
    "#;
    assert_eq!(
        scan_wave16b_source(WAVE16B_TABLE_SPLIT_REL, good_split).len(),
        0
    );
}

const WAVE16C_FORBIDDEN_VOLUME_JOURNAL_IDENTS: &[&str] = &[
    "create_segmented",
    "open_settled",
    "prepare_instance_path",
    "create_directory",
    "open_journal_file",
    "attach_journal_io_file",
    "fs_ops",
];

const WAVE16C_FORBIDDEN_VOLUME_WAL_IDENTS: &[&str] =
    &["resolve_wal_path", "wal_enabled", "is_wal_enabled"];

fn scan_wave16c_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();

        if rel.starts_with("crates/volume/src/") {
            if code.contains(".overlay.wal") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden external `.overlay.wal` sidecar reference (use embedded Region-2 `RingLane::OverlayWal`)"
                ));
            }
            for &forbidden in WAVE16C_FORBIDDEN_VOLUME_WAL_IDENTS {
                if idents.contains(&forbidden) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden Wave 16C OverlayWal sidecar/toggle symbol `{forbidden}`"
                    ));
                }
            }
            for &forbidden in WAVE16C_FORBIDDEN_VOLUME_JOURNAL_IDENTS {
                if idents.contains(&forbidden) {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden Wave 16C external journal fs_ops symbol `{forbidden}` (use embedded Region-2 `Shard::create_embedded*`/`open_embedded`)"
                    ));
                }
            }
        }

        if rel.starts_with("crates/nfs/src/") {
            if code.contains("recovery-values/") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden monolithic NFS `recovery-values/` overflow blob key (use per-client `client/<id_hex>` rows)"
                ));
            }
            if rel == "crates/nfs/src/state/persistence.rs" {
                if idents.contains(&"RefCell") {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden pod-local non-`Sync` `RefCell` revision cache in NFS `Persistence` (use stateless reload+CAS retry)"
                    ));
                }
                if code.contains("\"recovery\"") {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden monolithic `\"recovery\"` row key in NFS `Persistence` (use `meta/epoch` + `client/<id_hex>`)"
                    ));
                }
            }
        }

        if rel.starts_with("crates/s3/src/") {
            if compact.contains("bucket_directory:Option<") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden optional `bucket_directory: Option<...>` in `crates/s3` (`Directory` port is mandatory)"
                ));
            }
            if rel == "crates/s3/src/server/config.rs" && compact.contains("pubbuckets:") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden static `S3SecurityConfig::buckets` map (use mandatory `bucket_directory: Arc<dyn Directory>`)"
                ));
            }
        }
    }
    violations
}

#[test]
fn wave16c_wal_journal_nfs_s3_guards() {
    let root = workspace_root();
    assert!(
        !root.join("crates/volume/src/journal/fs_ops.rs").exists(),
        "crates/volume/src/journal/fs_ops.rs must remain physically deleted"
    );
    let persistence_src = model::fs::read_text(
        &root.join("crates/nfs/src/state/persistence.rs"),
        MAX_SOURCE_BYTES,
    )
    .expect("read crates/nfs/src/state/persistence.rs");
    assert!(
        persistence_src.contains("verify_blake3_frame")
            && persistence_src.contains("Magic::NfsStatePersistence"),
        "crates/nfs/src/state/persistence.rs must enforce strict Magic::NfsStatePersistence framing"
    );

    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    for (rel, path) in &files {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave16c_source(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "Wave 16C Embedded WAL/Journal & NFS/S3 SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: catches synthetic regressions in prod lines and ignores comments/tests.
    let bad_volume = r#"
        // .overlay.wal resolve_wal_path create_segmented fs_ops ignored in comments
        mod fs_ops;
        fn bad() {
            let _ = ".overlay.wal";
            let _ = resolve_wal_path();
            let _ = create_segmented();
            let _ = open_journal_file();
        }
        #[cfg(test)]
        mod tests {
            fn ok() { let _ = create_segmented(); }
        }
    "#;
    assert_eq!(
        scan_wave16c_source("crates/volume/src/journal/bad.rs", bad_volume).len(),
        5
    );

    let bad_nfs = r#"
        // recovery-values/ RefCell "recovery" ignored in comments
        struct Persistence { rev: RefCell<Option<u64>> }
        fn bad() {
            let _ = "recovery-values/abc";
            let _ = "recovery";
        }
        #[cfg(test)]
        mod tests {
            fn ok() { let _ = "recovery-values/abc"; }
        }
    "#;
    assert_eq!(
        scan_wave16c_source("crates/nfs/src/state/persistence.rs", bad_nfs).len(),
        3
    );

    let bad_s3 = r#"
        // bucket_directory: Option<Arc<dyn Directory>> pub buckets: ignored in comments
        pub struct S3SecurityConfig {
            pub buckets: BTreeMap<String, DatasetId>,
            pub bucket_directory: Option<Arc<dyn Directory>>,
        }
    "#;
    assert_eq!(
        scan_wave16c_source("crates/s3/src/server/config.rs", bad_s3).len(),
        2
    );
}

const WAVE16A_START_PREFIX: &str = "apps/agent/src/runtime/start/";
const WAVE16A_ADMIN_PREFIX: &str = "apps/agent/src/runtime/admin/";
const WAVE16A_CLUSTER_PREFIX: &str = "apps/agent/src/lifecycle/cluster/";
const WAVE16A_SNAPSHOT_PREFIX: &str = "apps/agent/src/lifecycle/snapshot_worker/";
const WAVE16A_ILM_PREFIX: &str = "apps/agent/src/lifecycle/ilm_worker/";
const WAVE16A_BRANCH_RPC_REL: &str = "apps/agent/src/catalog/branch_rpc.rs";
const WAVE16A_PROJECTION_RPC_REL: &str = "apps/agent/src/runtime/projection_rpc.rs";
const WAVE16A_MICROSTORE_PROVISION_REL: &str = "crates/pool/src/microstore/provision.rs";

fn scan_wave16a_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in &cleaned {
        let masked = mask_rust_string_literals(code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();

        if rel.starts_with(WAVE16A_START_PREFIX) {
            if idents.contains(&"raw_store") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden zombie `raw_store` in agent startup (`MicroStoreRouter` is the sole local storage owner)"
                ));
            }
            if compact.contains("pub(super)owner:") || compact.contains("StoragePlane::owner") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden zombie `StoragePlane::owner` field outside `MicroStoreRouter`"
                ));
            }
            if idents.contains(&"install_shard_replication_router")
                || idents.contains(&"attach_quorum_all")
            {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden single-shard-only replication wiring in agent startup (use per-shard `ReplicationCluster` lanes)"
                ));
            }
        }

        if rel.starts_with(WAVE16A_ADMIN_PREFIX)
            && (idents.contains(&"raw_store") || compact.contains("self.store."))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden single-store `raw_store`/`self.store` access in `AgentAdminService` (derive fencing & telemetry from `MicroStoreRouter`)"
            ));
        }

        if rel.starts_with(WAVE16A_CLUSTER_PREFIX)
            && (idents.contains(&"install_shard_replication_router")
                || idents.contains(&"attach_quorum_all")
                || compact.contains("self.engines.applier"))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden single-shard-only replication wiring in `ReplicationCluster` (manage per-shard lanes `0..K-1` via `MultiShardQuorumReplica`)"
            ));
        }

        if rel == WAVE16A_BRANCH_RPC_REL
            && (idents.contains(&"raw_store") || compact.contains("BranchStore::new("))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden single-store `BranchStore::new`/`raw_store` in `AgentBranchRpc` (route via `MicroStoreBranchRouter`)"
            ));
        }

        if rel == WAVE16A_PROJECTION_RPC_REL && compact.contains("unwrap_or(DatasetId::SYSTEM)") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `unwrap_or(DatasetId::SYSTEM)` fallback in `AgentProjectionRpc` (fail closed with `Error::NotFound`)"
            ));
        }

        if (rel.starts_with(WAVE16A_SNAPSHOT_PREFIX) || rel.starts_with(WAVE16A_ILM_PREFIX))
            && (compact.contains("transaction_wait(")
                || compact.contains("WormLockStore::new(")
                || compact.contains("WormLockStore::with_slab("))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden unreplicated direct store write / unwired `WormLockStore` in lifecycle worker (use `shard.kv_durability()` / `shard.worm_lock_store()`)"
            ));
        }
    }

    if rel == WAVE16A_MICROSTORE_PROVISION_REL
        && let Some(body) = extract_fn_body_from_prod(&cleaned, "open_disk_shards")
        && !body.contains("with_shared_budget(")
    {
        violations.push(format!(
            "{rel}: `open_disk_shards` must bind every shard to the single node-wide `Arc<MemoryBudget>` via `with_shared_budget(`"
        ));
    }

    violations
}

#[test]
fn wave16a_multishard_repl_budget_branch_guards() {
    let root = workspace_root();

    // Positive canonical SSOT presence checks.
    for (rel, required_tokens) in [
        (
            "crates/volume/src/budget/scoped.rs",
            &["with_shared_budget"][..],
        ),
        (
            "crates/replication/src/multi_shard.rs",
            &["derive_shard_group_id", "MultiShardQuorumReplica"][..],
        ),
        (
            "apps/agent/src/catalog/branch_router.rs",
            &["MicroStoreBranchRouter", "shard_for_scope"][..],
        ),
        (
            "apps/agent/src/runtime/start/storage.rs",
            &["MemoryBudget::new(", "open_primary_shard_store("][..],
        ),
        (
            "apps/agent/src/runtime/start/runtime.rs",
            &["all_shards_fenced(", "memory_budget("][..],
        ),
        (
            "apps/agent/src/lifecycle/cluster/bootstrap.rs",
            &["MultiShardQuorumReplica::new(", "derive_shard_group_id("][..],
        ),
        (
            "apps/agent/src/runtime/quota/ledger.rs",
            &["QUOTA_DATASET_BYTES_PREFIX", "evict_dataset("][..],
        ),
        (
            "apps/agent/src/runtime/projection_rpc.rs",
            &["shard_for_projection"][..],
        ),
    ] {
        let content = model::fs::read_text(&root.join(rel), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for token in required_tokens {
            assert!(
                content.contains(token),
                "{rel}: expected Wave 16A canonical SSOT symbol `{token}`"
            );
        }
    }

    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    let mut checked = 0usize;
    for (rel, path) in &files {
        if rel.starts_with(WAVE16A_START_PREFIX)
            || rel.starts_with(WAVE16A_ADMIN_PREFIX)
            || rel.starts_with(WAVE16A_CLUSTER_PREFIX)
            || rel.starts_with(WAVE16A_SNAPSHOT_PREFIX)
            || rel.starts_with(WAVE16A_ILM_PREFIX)
            || rel == WAVE16A_BRANCH_RPC_REL
            || rel == WAVE16A_PROJECTION_RPC_REL
            || rel == WAVE16A_MICROSTORE_PROVISION_REL
        {
            checked += 1;
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            violations.extend(scan_wave16a_source(rel, &content));
        }
    }

    assert!(
        checked >= 15,
        "expected >=15 audited Wave 16A files, found {checked}"
    );
    assert!(
        violations.is_empty(),
        "Wave 16A multi-shard consensus/budget/branch/ops SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: regressions fire in production code and comments/strings/tests are ignored.
    let bad_start = r#"
        // raw_store and pub(super) owner: in comments are ignored.
        struct StoragePlane {
            pub(super) owner: Arc<Owner>,
        }
        fn open() {
            let raw_store = pool::Pool::open_store();
            let _ = "raw_store";
            router.install_shard_replication_router();
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() { let raw_store = 1; let _ = raw_store; }
        }
    "#;
    assert_eq!(
        scan_wave16a_source("apps/agent/src/runtime/start/storage.rs", bad_start).len(),
        3
    );

    let bad_cluster = r#"
        fn bad() {
            router.attach_quorum_all(&coord);
            self.engines.applier.applied_order();
        }
    "#;
    assert_eq!(
        scan_wave16a_source("apps/agent/src/lifecycle/cluster/bootstrap.rs", bad_cluster).len(),
        2
    );

    let bad_proj = r#"
        fn bad() {
            let ds = self.catalog.bucket(b).unwrap_or(DatasetId::SYSTEM);
        }
    "#;
    assert_eq!(
        scan_wave16a_source(WAVE16A_PROJECTION_RPC_REL, bad_proj).len(),
        1
    );

    let bad_provision = r#"
        pub(super) fn open_disk_shards() {
            let _ = open_or_create_owner();
        }
    "#;
    assert_eq!(
        scan_wave16a_source(WAVE16A_MICROSTORE_PROVISION_REL, bad_provision).len(),
        1
    );

    let bad_ops = r#"
        fn bad() {
            let _ = WormLockStore::new(store);
            store.transaction_wait(t, |tx| tx.put(k, v));
        }
    "#;
    assert_eq!(
        scan_wave16a_source(
            "apps/agent/src/lifecycle/snapshot_worker/retention.rs",
            bad_ops
        )
        .len(),
        2
    );
}

// ---------------------------------------------------------------------------
// Wave 17C: multi-stripe block cold tiering, volume-scoped pin reclamation, replicated object
// branches, and the single `OnlineGcEngine` GC authority.
// ---------------------------------------------------------------------------

const WAVE17C_BLOCK_PREFIX: &str = "crates/pool/src/block/";
const WAVE17C_BLOCK_ROUTER_REL: &str = "apps/agent/src/runtime/microstore_routing/block.rs";
const WAVE17C_AGENT_BRANCH_REL: &str = "apps/agent/src/catalog/branch.rs";
const WAVE17C_AGENT_PREFIX: &str = "apps/agent/src/";
const WAVE17C_DELETED_OFFLINE_GC_FILES: &[&str] = &[
    "crates/pool/src/gc/prune.rs",
    "crates/pool/src/gc/rewrite.rs",
    "crates/pool/src/gc/repack.rs",
];

fn scan_wave17c_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for (line_no, code) in &cleaned {
        let masked = mask_rust_string_literals(code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idents = rust_identifiers(trimmed);
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();

        if rel.starts_with(WAVE17C_BLOCK_PREFIX) && idents.contains(&"ExtentGuard") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden local `ExtentGuard` duplicate (use canonical `contracts::slab::ScopedSlabWrite`)"
            ));
        }
        if idents.contains(&"has_any_pins_fast") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden shard-wide `has_any_pins_fast` cold-extent retention (scope branch retention to the exact block `VolumeId`)"
            ));
        }
        if idents.contains(&"with_branch_store") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden dead `FileObjects::with_branch_store` (branched objects route through `BranchObjectRouter`)"
            ));
        }
        if idents.contains(&"CHUNK_RETIRED") || compact.contains("starts_with(CHUNK_RETIRED)") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden string-prefix retired-chunk conflict matching (use structured `ChunkRetired` classification)"
            ));
        }
        if compact.contains("gc::collect(")
            || idents.contains(&"collect_shared")
            || idents.contains(&"repack_indexed")
            || idents.contains(&"collect_offline")
            || idents.contains(&"collect_with_publish_hook")
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden legacy stop-the-world offline GC (`OnlineGcEngine` is the sole GC authority)"
            ));
        }
        if rel == WAVE17C_BLOCK_ROUTER_REL
            && (compact.contains("config.shard_id")
                || compact.contains("pubshard_id:ShardId")
                || idents.contains(&"ApprovalBlockBinding"))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden single-stripe `config.shard_id` coupling in `MicroStoreBlockRouter` (route every `(VolumeId, ShardId)`)"
            ));
        }
        if rel == WAVE17C_AGENT_BRANCH_REL
            && (compact.contains("shard.store")
                || compact.contains("BranchStore::new(")
                || compact.contains("PoolObjectBranchStore::new("))
        {
            violations.push(format!(
                "{rel}:{line_no}: forbidden raw-store `PoolObjectBranchStore` (bind via `PoolObjectBranchStore::for_shard` -> replicated `shard.branch_store()`)"
            ));
        }
        if rel.starts_with(WAVE17C_AGENT_PREFIX) && idents.contains(&"BlockHandle") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden redundant top-level `BlockHandle` (the multi-stripe `MicroStoreBlockRouter` is the sole block owner)"
            ));
        }
    }
    violations
}

#[test]
fn wave17c_block_tiering_branch_online_gc_guards() {
    let root = workspace_root();

    for rel in WAVE17C_DELETED_OFFLINE_GC_FILES {
        assert!(
            !root.join(rel).exists(),
            "{rel}: legacy offline GC module must stay physically deleted"
        );
    }

    // Positive canonical SSOT presence checks.
    for (rel, required_tokens) in [
        (
            WAVE17C_BLOCK_ROUTER_REL,
            &[
                "fn has_background_checkpoint",
                "fn background_checkpoint_interval",
                "fn checkpoint_background",
                "active_block_shards(",
                "max_io_bytes_for(",
                "MicroStoreBlockStripeAdmin",
            ][..],
        ),
        (
            "crates/pool/src/block/tier_sweep.rs",
            &["ScopedSlabWrite", "volume_has_branches("][..],
        ),
        (
            "crates/pool/src/block/admin.rs",
            &["volume_has_branches("][..],
        ),
        (
            "crates/pool/src/block/mod.rs",
            &[
                "fn volume_has_branches",
                "pub fn active_block_shards",
                "pub fn max_io_bytes_for",
            ][..],
        ),
        (
            WAVE17C_AGENT_BRANCH_REL,
            &["PoolObjectBranchStore::for_shard(", "shard.branch_store()"][..],
        ),
        ("crates/pool/src/gc/mod.rs", &["OnlineGcEngine"][..]),
        ("crates/pool/src/blob/gc.rs", &["ChunkRetired"][..]),
    ] {
        let content = model::fs::read_text(&root.join(rel), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for token in required_tokens {
            assert!(
                content.contains(token),
                "{rel}: expected Wave 17C canonical SSOT symbol `{token}`"
            );
        }
    }

    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    let mut checked = 0usize;
    for (rel, path) in &files {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        checked += 1;
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave17c_source(rel, &content));
    }
    assert!(
        checked >= 500,
        "expected >=500 audited production files, found {checked}"
    );
    assert!(
        violations.is_empty(),
        "Wave 17C block tiering / branch replication / online GC SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: regressions fire in production code; comments, strings and tests are ignored.
    let bad_block = r#"
        // struct ExtentGuard and has_any_pins_fast in comments are ignored.
        struct ExtentGuard<'a> { slab: &'a dyn SlabPort }
        fn delete() {
            let _ = "has_any_pins_fast";
            let pinned = self.has_any_pins_fast()?;
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() { let _ = owner.has_any_pins_fast(); }
        }
    "#;
    assert_eq!(
        scan_wave17c_source("crates/pool/src/block/tier_sweep.rs", bad_block).len(),
        2
    );

    let bad_gc = r#"
        fn bad() {
            let _ = pool::gc::collect(&pool, options)?;
            let _ = pool::gc::repack_indexed(&pool)?;
            crate::gc::collect_shared(&pool, exec, options, timeout)?;
            matches!(error, Error::Conflict(m) if m.starts_with(CHUNK_RETIRED));
            let fo = FileObjects::new(fs)?.with_branch_store(bs);
        }
    "#;
    assert_eq!(
        scan_wave17c_source("apps/cli/src/storage/mod.rs", bad_gc).len(),
        5
    );

    let bad_router = r#"
        pub struct MicroStoreBlockRouterConfig { pub shard_id: ShardId }
        fn admin(&self) { self.owner_for(volume, self.config.shard_id) }
        fn handle(h: BlockHandle) {}
    "#;
    assert_eq!(
        scan_wave17c_source(WAVE17C_BLOCK_ROUTER_REL, bad_router).len(),
        3
    );

    let bad_branch = r#"
        fn resolve(shard: &MicroStoreShard) {
            let s = PoolObjectBranchStore::new(Arc::clone(&shard.store), durability);
        }
    "#;
    assert_eq!(
        scan_wave17c_source(WAVE17C_AGENT_BRANCH_REL, bad_branch).len(),
        1
    );
}

const WAVE17A_RDB_PREFIX: &str = "crates/rdb/src/";

fn scan_wave17a_rdb_source(rel: &str, content: &str) -> Vec<String> {
    if !rel.starts_with(WAVE17A_RDB_PREFIX) {
        return Vec::new();
    }
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    for &(line_no, ref code) in &cleaned {
        let masked = mask_rust_string_literals(code);
        let idents = rust_identifiers(&masked);
        if idents.contains(&"store_for_table") || idents.contains(&"shard_key_for_table") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden per-table shard split (`store_for_table` / `shard_key_for_table`); route database families via `shard_key_for_database` / `store_for_database`"
            ));
        }
        if idents.contains(&"collect_unique_column_sets") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden O(N) full-table unique scan `collect_unique_column_sets` (synthesize backing unique B-tree `IndexMeta` on CREATE/ALTER TABLE)"
            ));
        }
        if idents.contains(&"scan_table_rows_in_tx") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden un-streamed full-table `scan_table_rows_in_tx` (use `RdbAccessPlan` / `execute_access_plan` or `visit_table_rows_stream`)"
            ));
        }
    }
    violations
}

#[test]
fn wave17a_rdb_planner_tx_guards() {
    let root = workspace_root();

    // Positive canonical SSOT presence checks.
    for (rel, required_tokens) in [
        (
            "crates/rdb/src/storage/mod.rs",
            &["shard_key_for_database"][..],
        ),
        (
            "crates/rdb/src/exec/mod.rs",
            &[
                "store_for_database",
                "max_query_bytes",
                "max_copy_out_bytes",
            ][..],
        ),
        (
            "crates/rdb/src/exec/plan/mod.rs",
            &[
                "enum RdbAccessPlan",
                "PkPoint",
                "PkRange",
                "BTreeIndexPoint",
                "BTreeIndexRange",
                "VectorTopK",
                "StreamingSeqScan",
                "plan_table_access",
                "plan_join_lookup",
            ][..],
        ),
        (
            "crates/rdb/src/exec/plan/scan.rs",
            &["check_parent_key_exists", "visit_table_rows_stream"][..],
        ),
        (
            "crates/rdb/src/mvcc/tx_state.rs",
            &["staged_vector_ops", "StagedVectorOp"][..],
        ),
        (
            "crates/rdb/src/storage/branch_io/ops.rs",
            &[
                "scan_prefix_iter",
                "visit_prefix_stream",
                "visit_range_stream",
            ][..],
        ),
        (
            "crates/rdb/src/exec/ddl/index.rs",
            &["synthesize_unique_indexes_for_table"][..],
        ),
        (
            "crates/rdb/src/exec/ddl/reclaim.rs",
            &["reclaim_btree_index_storage"][..],
        ),
        (
            "crates/contracts/src/rdb/error.rs",
            &["OutOfMemory", "\"53200\""][..],
        ),
    ] {
        let content = model::fs::read_text(&root.join(rel), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for token in required_tokens {
            assert!(
                content.contains(token),
                "{rel}: expected Wave 17A canonical SSOT symbol `{token}`"
            );
        }
    }

    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();
    let mut checked = 0usize;
    for (rel, path) in &files {
        if rel.starts_with(WAVE17A_RDB_PREFIX) {
            checked += 1;
            let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
                .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
            violations.extend(scan_wave17a_rdb_source(rel, &content));
        }
    }

    assert!(
        checked >= 20,
        "expected >=20 audited Wave 17A RDB files, found {checked}"
    );
    assert!(
        violations.is_empty(),
        "Wave 17A RDB multi-shard TX/planner/streaming SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: regressions fire in production code while comments, strings, and tests are ignored.
    let bad_rdb = r#"
        // store_for_table, shard_key_for_table, collect_unique_column_sets in comments are ignored.
        fn bad_exec() {
            let _ = "store_for_table collect_unique_column_sets scan_table_rows_in_tx";
            let _ = self.store_for_table(root_db_id, tbl.table_oid);
            let _ = shard_key_for_table(root_db_id, 1);
            let _ = collect_unique_column_sets(tbl);
            let _ = self.scan_table_rows_in_tx(None, db, root_db_id, tbl, None);
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() {
                let _ = store_for_table(1, 2);
                let _ = collect_unique_column_sets(tbl);
            }
        }
    "#;
    assert_eq!(
        scan_wave17a_rdb_source("crates/rdb/src/exec/mod.rs", bad_rdb).len(),
        4
    );
}

// ============================================================================
// Wave 17B Permanent Regression Guards:
//   - 100% Embedded `SlabFabric` (`BlockTransport` + `RingLane::MetaWal`):
//     permanently ban `LocalTransport`, `LocalSlabBackend::mixed`,
//     `LocalSlabBackend::from_file`, `WalBackend::File`, and `slab_meta.wal`
//   - mTLS-only Node-Wide `DirectPeerPool` SSOT:
//     permanently ban `DirectPeerPool::new_mtls_with_token` and
//     `DirectPeerPool::new_plaintext_with_token`
// ============================================================================

const WAVE17B_FORBIDDEN_TOKENS: &[(&str, &str)] = &[
    (
        "LocalTransport",
        "external directory `.slab` `LocalTransport` is permanently purged; use embedded `BlockTransport`",
    ),
    (
        "LocalSlabBackend::mixed",
        "mixed file/block `LocalSlabBackend::mixed` is permanently purged; use embedded `LocalSlabBackend::from_block`",
    ),
    (
        "LocalSlabBackend::from_file",
        "file-backed `LocalSlabBackend::from_file` is permanently purged; use embedded `LocalSlabBackend::from_block`",
    ),
    (
        "WalBackend::File",
        "external file-backed `WalBackend::File` is permanently purged; use embedded `RingLane::MetaWal`",
    ),
    (
        "slab_meta.wal",
        "external `slab_meta.wal` file is permanently purged; persist MetaWal inside `BlockContainer` `RingLane::MetaWal`",
    ),
    (
        "DirectPeerPool::new_mtls_with_token",
        "legacy bearer-token `DirectPeerPool::new_mtls_with_token` is permanently purged; use mTLS-only `DirectPeerPool::new_mtls`",
    ),
    (
        "DirectPeerPool::new_plaintext_with_token",
        "legacy bearer-token `DirectPeerPool::new_plaintext_with_token` is permanently purged; use mTLS-only `DirectPeerPool::new_mtls`",
    ),
];

fn scan_wave17b_source(rel: &str, content: &str) -> Vec<String> {
    let lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line))
        .collect();
    let cleaned = strip_rust_comments(&lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        if code.trim().is_empty() {
            continue;
        }
        for (token, hint) in WAVE17B_FORBIDDEN_TOKENS {
            if code.contains(token) {
                violations.push(format!("{rel}:{line_no}: forbidden `{token}` ({hint})"));
            }
        }
    }
    violations
}

#[test]
fn wave17b_slab_embed_peer_pool_guards() {
    let root = workspace_root();
    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }

    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave17b_source(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 17B embedded SlabFabric / DirectPeerPool SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all 7 banned tokens and ignores comments.
    let bad = r#"
        // LocalTransport WalBackend::File slab_meta.wal DirectPeerPool::new_mtls_with_token
        fn bad() {
            let _ = LocalTransport::open;
            let _ = LocalSlabBackend::mixed;
            let _ = LocalSlabBackend::from_file;
            let _ = WalBackend::File;
            let _ = "slab_meta.wal";
            let _ = DirectPeerPool::new_mtls_with_token;
            let _ = DirectPeerPool::new_plaintext_with_token;
        }
    "#;
    assert_eq!(
        scan_wave17b_source("crates/replication/src/slab/wal.rs", bad).len(),
        7
    );
}

// ============================================================================
// Wave 18B Permanent Regression Guards:
//   - Complete deletion of `OfflinePool` (`offline.rs`, `object_copy.rs`) with
//     ZERO workspace directory exceptions
//   - Type-level `volume::Store` raw-mutation capability sealing in `apps/*`
//     (zero `.raw_store()`, `.commit_kv_ops(`, `.transaction(`, `.transaction_wait(`
//     calls in `apps/*/src/**`, excluding `apps/bench/` and `#[cfg(test)]`)
// ============================================================================

const WAVE18B_PURGED_PATHS: &[&str] = &[
    "crates/pool/src/owner/offline.rs",
    "crates/pool/src/owner/object_copy.rs",
    "crates/pool/src/owner/sparse_copy.rs",
];

const WAVE18B_APP_FORBIDDEN_CALLS: &[(&str, &str)] = &[
    (
        ".raw_store()",
        "apps/* production code must use read-only `ReadSnapshotPort` / `StoreTelemetryView` instead of `.raw_store()`",
    ),
    (
        ".replicated_store(",
        "apps/* production code must use owner-scoped `MicroStoreShard` methods instead of `.replicated_store()`",
    ),
    (
        ".commit_kv_ops(",
        "apps/* production code must commit durable KV batches through `MicroStoreShard::commit_replicated_kv` / `KvDurabilityPort::commit_replicated_batch`",
    ),
    (
        ".transaction(",
        "apps/* production code must not invoke raw `volume::Store::transaction` directly",
    ),
    (
        ".transaction_wait(",
        "apps/* production code must not invoke raw `volume::Store::transaction_wait` directly",
    ),
];

fn is_wave18b_app_prod_rs(rel: &str) -> bool {
    rel.starts_with("apps/")
        && !rel.starts_with("apps/bench/")
        && rel.contains("/src/")
        && !rel.ends_with("/tests.rs")
        && !rel.ends_with("_tests.rs")
        && !rel.contains("/tests/")
}

fn scan_wave18b_source(rel: &str, content: &str) -> Vec<String> {
    let mut violations = Vec::new();
    let all_lines: Vec<(usize, &str)> = content
        .lines()
        .enumerate()
        .map(|(idx, line)| (idx + 1, line))
        .collect();
    for (line_no, code) in strip_rust_comments(&all_lines) {
        if code.contains("OfflinePool") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `OfflinePool` reference (permanently deleted; route operational maintenance via `:7000` mTLS `AgentAdmin`)"
            ));
        }
    }

    if is_wave18b_app_prod_rs(rel) {
        let prod_lines = extract_production_lines(content);
        for (line_no, code) in strip_rust_comments(&prod_lines) {
            let masked = mask_rust_string_literals(&code);
            let compact: String = masked.chars().filter(|c| !c.is_whitespace()).collect();
            for (needle, hint) in WAVE18B_APP_FORBIDDEN_CALLS {
                if compact.contains(needle) {
                    violations.push(format!("{rel}:{line_no}: forbidden `{needle}` ({hint})"));
                }
            }
            if compact.contains(".engine_composition_store(")
                && !matches!(
                    rel,
                    "apps/agent/src/runtime/microstore_routing/table.rs"
                        | "apps/agent/src/runtime/rdb.rs"
                        | "apps/agent/src/runtime/sqs.rs"
                )
            {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `.engine_composition_store(` outside the 3 L6 engine composition boundaries (`table.rs`, `rdb.rs`, `sqs.rs`)"
                ));
            }
        }
    }
    violations
}

#[test]
fn wave18b_raw_store_offline_sentinel_guards() {
    let root = workspace_root();
    for removed in WAVE18B_PURGED_PATHS {
        assert!(
            !root.join(removed).exists(),
            "{removed}: purged Wave 18B `OfflinePool` source file must not be reintroduced"
        );
    }

    let mut rs_paths = Vec::new();
    for dir in ["crates", "apps"] {
        collect_rs_files(&root.join(dir), &mut rs_paths);
    }

    let mut violations = Vec::new();
    for path in &rs_paths {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL || rel.starts_with("crates/dashboard/web/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_wave18b_source(&rel, &content));
    }

    assert!(
        violations.is_empty(),
        "Wave 18B raw_store sealing & OfflinePool purge guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // Self-check: detector catches all 5 forbidden patterns and ignores comments, tests, and apps/bench.
    let bad_app = r#"
        // .raw_store() .commit_kv_ops( .transaction( .transaction_wait( OfflinePool
        fn bad() {
            let _ = pool.raw_store();
            let _ = store.commit_kv_ops(&ops, d);
            let _ = store.transaction(|tx| Ok(()));
            let _ = store.transaction_wait(d, |tx| Ok(()));
            let _ = OfflinePool::open();
        }
        #[cfg(test)]
        mod tests {
            fn allowed_in_unit_test() {
                let _ = pool.raw_store();
                let _ = store.transaction(|tx| Ok(()));
            }
        }
    "#;
    assert_eq!(
        scan_wave18b_source("apps/agent/src/catalog/kv_store.rs", bad_app).len(),
        5
    );
    assert_eq!(
        scan_wave18b_source(
            "apps/cli/src/storage/ops.rs",
            "let _ = OfflinePool::open();"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave18b_source("apps/bench/src/backend/mod.rs", "let _ = pool.raw_store();").len(),
        0
    );
}

// ============================================================================
// Wave 18A Permanent Regression Guards:
//   - `TableScanPort` capability isolation (`TablePort` has zero `fn scan(`;
//     zero `TableScanPort` / `ScanReq` in production code outside `contracts`,
//     `table`, `transport`, `apps/agent`, `apps/gw-table`, `apps/console`)
//   - Zero fail-open `fallback` in `PooledTableClient::execute_with_dir_retry`
//     or `batch.rs` directory lookups
//   - Required `code: String` on `DomainErrorEnvelope` & zero legacy untyped
//     `DomainErrorReply` / status-guessing fallback in `http_json.rs`
//   - Binary `GJSHQ1` codec & indexed `QueryReq` on `_gamja.shield.quarantine`
// ============================================================================

const WAVE18A_SCAN_ALLOWED_PREFIXES: &[&str] = &[
    "crates/contracts/",
    "crates/table/",
    "crates/transport/",
    "apps/agent/",
    "apps/gw-table/",
    "apps/console/",
];

fn scan_wave18a_source_with_forbidden_traits(
    rel: &str,
    content: &str,
    forbidden_scan_traits: &std::collections::BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();

    let scan_allowed = WAVE18A_SCAN_ALLOWED_PREFIXES
        .iter()
        .any(|prefix| rel.starts_with(prefix));

    for (line_no, code) in &cleaned {
        let masked = mask_rust_string_literals(code);
        if masked.trim().is_empty() {
            continue;
        }
        if !scan_allowed {
            let idents = rust_identifiers(&masked);
            if idents.contains(&"ScanReq") {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `TableScanPort`/`ScanReq` in production code outside allowlisted scan owners (use indexed `QueryReq`)"
                ));
            } else if let Some((trait_id, chain)) = idents.iter().find_map(|ident| {
                forbidden_scan_traits.iter().find_map(|(id, chain)| {
                    let simple = id.rsplit("::").next().unwrap_or(id.as_str());
                    (simple == *ident).then_some((id.as_str(), chain))
                })
            }) {
                if trait_id == super::meta_guards::TABLE_SCAN_PORT_ID {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden `TableScanPort`/`ScanReq` in production code outside allowlisted scan owners (use indexed `QueryReq`)"
                    ));
                } else {
                    violations.push(format!(
                        "{rel}:{line_no}: forbidden scan port `{trait_id}` (inherits `TableScanPort`: {}) in production code outside allowlisted scan owners (use indexed `QueryReq`)",
                        chain.join(" -> ")
                    ));
                }
            }
        }
        if rel == "crates/gateway-kit/src/security.rs" && masked.contains("serde_json::from_slice")
        {
            violations.push(format!(
                "{rel}:{line_no}: `_gamja.shield.quarantine` must decode sealed binary `GJSHQ1` via `decode_quarantined_principal`, not `serde_json::from_slice`"
            ));
        }
        if rel == "crates/transport/src/client/table_pooled/fanout/mod.rs"
            && (masked.contains("fallback:")
                || masked.contains("return fallback()")
                || masked.contains("let Ok(dir) = self.directory_for("))
        {
            violations.push(format!(
                "{rel}:{line_no}: fail-open directory lookup fallback forbidden in `PooledTableClient::execute_with_dir_retry`"
            ));
        }
        if rel == "crates/transport/src/client/table_pooled/fanout/batch.rs"
            && (masked.contains("let fallback =")
                || masked.contains("return fallback()")
                || masked.contains("self.directory_for(entry.table_id).ok()"))
        {
            violations.push(format!(
                "{rel}:{line_no}: fail-open directory/schema lookup fallback forbidden in `PooledTableClient` batch fan-out"
            ));
        }
        if rel == "crates/transport/src/rpc/http_json.rs"
            && (masked.contains("DomainErrorReply")
                || masked.contains("decode_domain_reply")
                || masked.contains("code: Option<String>"))
        {
            violations.push(format!(
                "{rel}:{line_no}: legacy untyped `DomainErrorEnvelope` / `DomainErrorReply` fallback is permanently purged"
            ));
        }
    }
    violations
}

fn scan_wave18a_source(rel: &str, content: &str) -> Vec<String> {
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut graph = super::meta_guards::TraitGraph::default();
    graph.add_file(rel, &cleaned);
    let forbidden_scan_traits =
        graph.transitive_subtraits_of(super::meta_guards::TABLE_SCAN_PORT_ID);
    scan_wave18a_source_with_forbidden_traits(rel, content, &forbidden_scan_traits)
}

#[test]
fn wave18a_scan_port_failclosed_guards() {
    let root = workspace_root();

    // 1. Verify `TablePort` has zero `fn scan(`, does not inherit `TableScanPort` directly or
    //    transitively, and `pub trait TableScanPort` exists.
    let ports_rel = "crates/contracts/src/table/ports.rs";
    let ports_src = model::fs::read_text(&root.join(ports_rel), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {ports_rel}: {e}"));
    let ports_cleaned = strip_rust_comments(&extract_production_lines(&ports_src));
    let mut ports_graph = super::meta_guards::TraitGraph::default();
    ports_graph.add_file(ports_rel, &ports_cleaned);
    assert!(
        ports_graph
            .defs
            .iter()
            .any(|d| d.id == super::meta_guards::TABLE_PORT_ID),
        "{ports_rel}: TablePort trait missing"
    );
    assert!(
        ports_graph
            .defs
            .iter()
            .any(|d| d.id == super::meta_guards::TABLE_SCAN_PORT_ID),
        "{ports_rel}: TableScanPort trait missing"
    );
    let port_violations = super::meta_guards::scan_table_port_no_scan(ports_rel, &ports_cleaned);
    assert!(
        port_violations.is_empty(),
        "{ports_rel}: `TablePort` scan isolation violations:\n  - {}",
        port_violations.join("\n  - ")
    );

    // 2. Verify required `code: String` on `DomainErrorEnvelope`.
    let http_json_rel = "crates/transport/src/rpc/http_json.rs";
    let http_json_src = model::fs::read_text(&root.join(http_json_rel), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {http_json_rel}: {e}"));
    assert!(
        http_json_src.contains("code: String,"),
        "{http_json_rel}: `DomainErrorEnvelope` must require `code: String`"
    );

    // 3. Build workspace-wide trait supertrait graph to catch cross-file transitive inheritance
    //    from `TableScanPort`, then scan every production `.rs` file across `crates/` and `apps/`.
    let mut loaded_files = Vec::new();
    let mut workspace_graph = super::meta_guards::TraitGraph::default();
    for (rel, path) in collect_production_rs_files(&root) {
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let cleaned = strip_rust_comments(&extract_production_lines(&content));
        workspace_graph.add_file(&rel, &cleaned);
        loaded_files.push((rel, content));
    }

    let forbidden_scan_traits =
        workspace_graph.transitive_subtraits_of(super::meta_guards::TABLE_SCAN_PORT_ID);
    let mut violations = Vec::new();
    if let Some(chain) = forbidden_scan_traits.get(super::meta_guards::TABLE_PORT_ID) {
        violations.push(format!(
            "{ports_rel}: `TablePort` transitively inherits `TableScanPort` across workspace ({})",
            chain.join(" -> ")
        ));
    }
    for (rel, content) in &loaded_files {
        violations.extend(scan_wave18a_source_with_forbidden_traits(
            rel,
            content,
            &forbidden_scan_traits,
        ));
    }
    assert!(
        violations.is_empty(),
        "Wave 18A TableScanPort / fail-closed transport SSOT guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    // 4. Self-check: detector catches all banned patterns and ignores comments/strings/tests.
    let bad_scan = r#"
        // ScanReq TableScanPort in comment ignored
        fn bad() {
            let _ = "ScanReq TableScanPort";
            let _req = ScanReq::default();
            let _: &dyn TableScanPort = todo!();
        }
        #[cfg(test)]
        mod tests {
            fn ok_in_test() { let _ = ScanReq::default(); }
        }
    "#;
    assert_eq!(
        scan_wave18a_source("crates/auth/src/table_store.rs", bad_scan).len(),
        2
    );
    assert_eq!(
        scan_wave18a_source("apps/gw-table/src/mapper/scan.rs", bad_scan).len(),
        0
    );
    assert_eq!(
        scan_wave18a_source(
            "crates/transport/src/client/table_pooled/fanout/mod.rs",
            "fn f(fallback: impl Fn()) { let Ok(dir) = self.directory_for(tid) else { return fallback(); }; }"
        )
        .len(),
        1
    );
    assert_eq!(
        scan_wave18a_source(
            "crates/transport/src/rpc/http_json.rs",
            "struct DomainErrorEnvelope { code: Option<String> }\npub struct DomainErrorReply {}\npub fn decode_domain_reply() {}"
        )
        .len(),
        3
    );

    // 5. D4 cross-file transitive supertrait bypass check: a subtrait defined in an allowlisted
    //    crate (`FullTablePort: ScanCapability` via aliased `TableScanPort`) must still be
    //    forbidden in non-allowlisted crates, while unrelated same-named traits in other modules
    //    must NOT be conflated.
    let allowlisted_subtrait_src = r#"
        use self::TableScanPort as ScanCapability;
        pub trait ScanHelper: ScanCapability {}
        pub trait FullTablePort: ScanHelper + Send {}
    "#;
    let unrelated_module_src = r#"
        pub trait TableScanPort {}
        pub trait UnrelatedHelper: TableScanPort {}
    "#;
    let mut subtrait_graph = super::meta_guards::TraitGraph::default();
    subtrait_graph.add_file(
        ports_rel,
        &strip_rust_comments(&extract_production_lines(allowlisted_subtrait_src)),
    );
    subtrait_graph.add_file(
        "crates/other/src/fake_scan.rs",
        &strip_rust_comments(&extract_production_lines(unrelated_module_src)),
    );
    let subtrait_chains =
        subtrait_graph.transitive_subtraits_of(super::meta_guards::TABLE_SCAN_PORT_ID);
    assert!(
        !subtrait_chains.contains_key("other::fake_scan::UnrelatedHelper"),
        "D4 regression: unrelated `other::fake_scan::TableScanPort` must NOT pollute forbidden scan traits: {subtrait_chains:?}"
    );
    let consumer_bypass = r#"
        fn bad<T>(_t: &T) where T: FullTablePort {}
    "#;
    let consumer_hits = scan_wave18a_source_with_forbidden_traits(
        "crates/auth/src/table_store.rs",
        consumer_bypass,
        &subtrait_chains,
    );
    assert_eq!(
        consumer_hits.len(),
        1,
        "D4 regression: transitive subtrait `where T: FullTablePort` must be caught: {consumer_hits:?}"
    );
    assert!(
        consumer_hits[0].contains("contracts::table::ports::FullTablePort -> contracts::table::ports::ScanHelper -> contracts::table::ports::TableScanPort"),
        "expected full inheritance chain in violation: {consumer_hits:?}"
    );

    // 6. D3 hot-path aliased & chained `std::thread::scope` / `spawn` bypass check.
    let hot_path_alias = r#"
        use std::thread as worker;
        use self::worker::{spawn as launch, scope as scoped};
        fn hot() {
            worker::spawn(|| {});
            launch(|| {});
            scoped(|_| {});
        }
    "#;
    let hot_hits = scan_hot_path_raw_threads(
        "crates/table/src/engine/hot.rs",
        &strip_rust_comments(&extract_production_lines(hot_path_alias)),
    );
    assert_eq!(
        hot_hits.len(),
        4,
        "D3 regression: hot-path chained thread::scope/spawn must be caught: {hot_hits:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Phase 5 (#688): binary topology delta & periodic-loop jitter SSOT guards.
// ---------------------------------------------------------------------------------------------

/// Identifiers and path literals of the hard-cut JSON full-snapshot discover polling API.
const DISCOVER_PATH_LITERAL: &str = "/v1/ctrl/discover";
const LEGACY_DISCOVER_IDENTIFIERS: &[&str] =
    &["DiscoverRequest", "DiscoverReply", "DiscoverReplyView"];
/// Leaf data-plane consumers that must read topology from the shared `SharedClusterMap`
/// maintained by `crates/transport/src/bootstrap/delta_state.rs`.
const LEAF_TOPOLOGY_CONSUMER_PREFIXES: &[&str] = &[
    "apps/agent/src/",
    "apps/gw-",
    "crates/transport/src/bootstrap/",
    "crates/gateway-kit/src/",
];
/// Sole owners allowed to issue `watch_topology_delta(` RPCs (client codec + shared map).
const TOPOLOGY_DELTA_OWNERS: &[&str] = &[
    "crates/transport/src/control/client/",
    "crates/transport/src/bootstrap/delta_state.rs",
    "apps/controller/src/",
    "crates/contracts/src/",
];
const CONTROL_CLIENT_REL: &str = "crates/transport/src/control/client/mod.rs";
const CONTROLLER_API_REL: &str = "apps/controller/src/api/mod.rs";
/// Binary control-plane hot paths: `(route, decode token required on the router arm,
/// handler file, handler fn)`. Every handler must reply via `ok_binary(` / `ok_binary_bytes(`
/// and, like its router arm, must never touch a JSON codec.
const HOT_PATH_HANDLERS: &[(&str, &str, &str, &str)] = &[
    (
        "/v1/ctrl/heartbeat",
        "dispatch_binary_with_roles(",
        "apps/controller/src/api/heartbeat.rs",
        "handle_agent_heartbeat_batch",
    ),
    (
        "/v1/ctrl/watch-delta",
        "parse_binary_body(",
        "apps/controller/src/api/discovery.rs",
        "handle_watch_delta",
    ),
    (
        "/v1/ctrl/liveness-delta",
        "dispatch_binary_with_roles(",
        "apps/controller/src/tree.rs",
        "handle_liveness_delta",
    ),
];
const BINARY_REPLY_TOKENS: &[&str] = &["ok_binary(", "ok_binary_bytes("];
/// Binary-only internal control-plane hot-path routes.
const BINARY_HOT_PATH_ROUTES: &[&str] = &[
    "/v1/ctrl/heartbeat",
    "/v1/ctrl/watch-delta",
    "/v1/ctrl/liveness-delta",
];
const JSON_CODEC_TOKENS: &[&str] = &[
    "parse_json_body",
    "ok_json",
    "serde_json",
    "query_json",
    "dispatch_with_roles(",
    "dispatch_optional_with_roles(",
];

/// Periodic sync loops that must draw every wait from `model::jitter::JitterSchedule`.
const JITTERED_SYNC_LOOPS: &[(&str, &str)] = &[
    ("apps/console/src/auth_ops/sync.rs", "spawn_sync_loop"),
    ("apps/console/src/router/sse_hub.rs", "run_poller_loop"),
    ("crates/dashboard/src/sampler/mod.rs", "new"),
    ("apps/csi/src/failover/mod.rs", "watch"),
    ("apps/autopilot/src/subscriber.rs", "start"),
    ("apps/id-vault/src/node.rs", "converge_cluster_loop"),
    ("apps/controller/src/failover/mod.rs", "start"),
    (
        "apps/controller/src/svc/hooks.rs",
        "run_outbox_dispatch_loop",
    ),
    (
        "crates/transport/src/client/catalog/lease.rs",
        "run_maintainer",
    ),
    (
        "crates/gateway-kit/src/runtime.rs",
        "spawn_periodic_blocking_task_with_schedule",
    ),
    (
        "apps/agent/src/runtime/workers/mod.rs",
        "heartbeat_loop_with_schedule",
    ),
    ("apps/agent/src/runtime/workers/mod.rs", "maintenance_loop"),
];
const JITTER_DRAW_TOKENS: &[&str] = &[
    "initial_phase()",
    "next_interval()",
    "next_bounded_interval()",
    "next_periodic_wait(",
    "next_heartbeat_wait(",
];
/// Production prefixes hosting control-plane / leaf sync loops where fixed-period
/// `tokio::time::interval*` timers are banned.
const UNJITTERED_INTERVAL_PREFIXES: &[&str] = &[
    "apps/",
    "crates/transport/src/",
    "crates/gateway-kit/src/",
    "crates/dashboard/src/",
];
/// Process-local timers that never fan in to a shared service (exempt from jitter).
const FIXED_INTERVAL_ALLOWLIST: &[(&str, &str)] = &[
    // Local fatal-error watchdog for the agent process (no remote I/O).
    ("apps/agent/src/lib.rs", "Duration::from_secs(1)"),
    // Local finished-node watchdog for the controller process (no remote I/O).
    ("apps/controller/src/lib.rs", "Duration::from_secs(1)"),
    // Per-connection SSE keepalive frames written to an already-open stream.
    ("apps/console/src/router/sse_hub.rs", "keepalive_interval"),
    // Local QUIC accept-loop housekeeping timer.
    (
        "crates/transport/src/server/listener/accept.rs",
        "Instant::now() + period",
    ),
];

fn cleaned_prod_lines(content: &str) -> Vec<(usize, String)> {
    strip_rust_comments(&extract_production_lines(content))
}

fn scan_discover_regressions(rel: &str, content: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let leaf = LEAF_TOPOLOGY_CONSUMER_PREFIXES
        .iter()
        .any(|p| rel.starts_with(p));
    let delta_owner = TOPOLOGY_DELTA_OWNERS.iter().any(|p| rel.starts_with(p));
    for (line_no, line) in cleaned_prod_lines(content) {
        if let Some(pos) = line.find(DISCOVER_PATH_LITERAL) {
            let next = line[pos + DISCOVER_PATH_LITERAL.len()..].chars().next();
            if !matches!(next, Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                hits.push(format!(
                    "{rel}:{line_no}: `/v1/ctrl/discover` is hard-cut; consume `SharedClusterMap`"
                ));
            }
        }
        let masked = mask_rust_string_literals(&line);
        let idents = rust_identifiers(&masked);
        for legacy in LEGACY_DISCOVER_IDENTIFIERS {
            if idents.contains(legacy) {
                hits.push(format!(
                    "{rel}:{line_no}: legacy discover contract `{legacy}`"
                ));
            }
        }
        let compact: String = masked.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("ControllerClient::discover(")
            || (rel.starts_with("crates/transport/src/control/") && compact.contains("fndiscover("))
            || (leaf && compact.contains(".discover("))
        {
            hits.push(format!("{rel}:{line_no}: discover client reintroduced"));
        }
        if leaf && compact.contains(".cluster_snapshot(") {
            hits.push(format!(
                "{rel}:{line_no}: leaf consumer fetches full JSON `cluster_snapshot`; read `SharedClusterMap`"
            ));
        }
        if !delta_owner && compact.contains(".watch_topology_delta(") {
            hits.push(format!(
                "{rel}:{line_no}: topology fetched outside `bootstrap::delta_state` binary delta path"
            ));
        }
    }
    hits
}

/// Arm body of `"<route>" =>` up to the next `"/v1/ctrl/...` match arm.
fn route_arm_body(cleaned: &[(usize, String)], route: &str) -> Option<String> {
    let head = format!("\"{route}\" =>");
    let start = cleaned.iter().position(|(_, l)| l.contains(&head))?;
    let mut body = cleaned[start].1.clone();
    for (_, line) in &cleaned[start + 1..] {
        let t = line.trim_start();
        if (t.starts_with("\"/") || t.starts_with("| \"/") || t.starts_with("_ =>"))
            && (line.contains("=>") || t.starts_with('|'))
        {
            break;
        }
        body.push('\n');
        body.push_str(line);
    }
    Some(body)
}

fn json_codec_hits(label: &str, body: &str) -> Vec<String> {
    JSON_CODEC_TOKENS
        .iter()
        .filter(|t| body.contains(**t))
        .map(|t| format!("{label} uses JSON codec `{t}`"))
        .collect()
}

/// Scan router arms, hot-path handlers (`handler_src(rel)` yields each handler file) and the
/// control client for JSON codecs on the binary control-plane hot paths.
fn scan_hot_path_json(
    api: &str,
    handler_src: &dyn Fn(&str) -> String,
    client: &str,
) -> Vec<String> {
    let mut hits = Vec::new();
    let api_lines = cleaned_prod_lines(api);
    for (route, decode, rel, fn_name) in HOT_PATH_HANDLERS {
        match route_arm_body(&api_lines, route) {
            Some(body) => {
                if !body.contains(decode) {
                    hits.push(format!(
                        "{CONTROLLER_API_REL}: `{route}` must decode via `{decode}`"
                    ));
                }
                hits.extend(json_codec_hits(
                    &format!("{CONTROLLER_API_REL}: `{route}` router arm"),
                    &body,
                ));
            }
            None => hits.push(format!("{CONTROLLER_API_REL}: missing `{route}` match arm")),
        }
        match extract_fn_body_from_prod(&cleaned_prod_lines(&handler_src(rel)), fn_name) {
            Some(body) => {
                if !BINARY_REPLY_TOKENS.iter().any(|t| body.contains(t)) {
                    hits.push(format!(
                        "{rel}: `{fn_name}` (`{route}`) must reply via `ok_binary` / `ok_binary_bytes`"
                    ));
                }
                hits.extend(json_codec_hits(
                    &format!("{rel}: `{fn_name}` (`{route}`)"),
                    &body,
                ));
            }
            None => hits.push(format!("{rel}: missing hot-path handler `fn {fn_name}`")),
        }
    }
    let client_lines = cleaned_prod_lines(client);
    for route in BINARY_HOT_PATH_ROUTES {
        let literal = format!("\"{route}\"");
        let mut seen = false;
        for (idx, (line_no, line)) in client_lines.iter().enumerate() {
            if !line.contains(&literal) {
                continue;
            }
            seen = true;
            let window = client_lines[idx.saturating_sub(2)..=idx]
                .iter()
                .map(|(_, l)| l.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            if !window.contains("query_binary(") || window.contains("query_json(") {
                hits.push(format!(
                    "{CONTROL_CLIENT_REL}:{line_no}: `{route}` must be issued via `query_binary`"
                ));
            }
        }
        if !seen {
            hits.push(format!(
                "{CONTROL_CLIENT_REL}: missing binary client for `{route}`"
            ));
        }
    }
    hits
}

fn scan_unjittered_intervals(rel: &str, content: &str) -> Vec<String> {
    if !UNJITTERED_INTERVAL_PREFIXES
        .iter()
        .any(|p| rel.starts_with(p))
        || rel.starts_with("apps/bench/")
    {
        return Vec::new();
    }
    let mut hits = Vec::new();
    for (line_no, line) in cleaned_prod_lines(content) {
        let compact: String = mask_rust_string_literals(&line)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        if !(compact.contains("time::interval(") || compact.contains("time::interval_at(")) {
            continue;
        }
        let allowed = FIXED_INTERVAL_ALLOWLIST
            .iter()
            .any(|(file, marker)| *file == rel && line.contains(marker));
        if !allowed {
            hits.push(format!(
                "{rel}:{line_no}: fixed-period `tokio::time::interval` sync loop; draw waits from `model::JitterSchedule`"
            ));
        }
    }
    hits
}

fn check_jittered_loop(rel: &str, fn_name: &str, content: &str) -> Option<String> {
    let Some(body) = extract_fn_body_from_prod(&cleaned_prod_lines(content), fn_name) else {
        return Some(format!(
            "{rel}: missing expected periodic loop `fn {fn_name}`"
        ));
    };
    if body.contains("MissedTickBehavior") || body.contains("time::interval") {
        return Some(format!(
            "{rel}: `fn {fn_name}` uses a fixed-period tokio interval"
        ));
    }
    if !JITTER_DRAW_TOKENS.iter().any(|t| body.contains(t)) {
        return Some(format!(
            "{rel}: `fn {fn_name}` sleeps without drawing from `model::JitterSchedule`"
        ));
    }
    None
}

#[test]
fn no_internal_discover_polling_or_full_snapshot_topology_fetch() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    assert!(
        files.len() > 100,
        "expected >100 production files, found {}",
        files.len()
    );
    let mut violations = Vec::new();
    let mut saw_delta_owner = false;
    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        if rel == "crates/transport/src/bootstrap/delta_state.rs" {
            saw_delta_owner = content.contains(".watch_topology_delta(");
        }
        violations.extend(scan_discover_regressions(rel, &content));
    }
    assert!(
        saw_delta_owner,
        "bootstrap::delta_state must own `watch_topology_delta`"
    );
    assert!(
        violations.is_empty(),
        "discover / topology SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn control_plane_hot_paths_stay_binary() {
    let root = workspace_root();
    let read = |rel: &str| {
        model::fs::read_text(&root.join(rel), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"))
    };
    let hits = scan_hot_path_json(&read(CONTROLLER_API_REL), &read, &read(CONTROL_CLIENT_REL));
    assert!(
        hits.is_empty(),
        "JSON on binary hot paths:\n  - {}",
        hits.join("\n  - ")
    );
}

#[test]
fn periodic_sync_loops_use_jitter_schedule_ssot() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, fn_name) in JITTERED_SYNC_LOOPS {
        let content = model::fs::read_text(&root.join(rel), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(check_jittered_loop(rel, fn_name, &content));
    }
    for (rel, path) in collect_production_rs_files(&root) {
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_unjittered_intervals(&rel, &content));
    }
    for (file, _) in FIXED_INTERVAL_ALLOWLIST {
        assert!(
            root.join(file).is_file(),
            "stale fixed-interval allowlist entry `{file}`"
        );
    }
    assert!(
        violations.is_empty(),
        "unjittered periodic loop violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn topology_and_jitter_guards_catch_synthetic_regressions() {
    let discover = r#"
        fn poll(c: &ControllerClient) {
            let _ = c.query_json("/v1/ctrl/discover", &req, None);
            let _: DiscoverReply = c.discover(&req)?;
            let _ = c.cluster_snapshot();
            let _ = c.watch_topology_delta(&req);
        }
    "#;
    let hits = scan_discover_regressions("apps/gw-s3/src/topology.rs", discover);
    assert_eq!(
        hits.len(),
        5,
        "discover regressions must be caught: {hits:?}"
    );
    let benign = r#"fn f() { let _ = "/v1/ctrl/discovery-doc"; let _ = c.cluster_snapshot(); }"#;
    assert!(scan_discover_regressions("apps/cli/src/remote/mod.rs", benign).is_empty());

    let api = r#"
        fn route() { match p {
            "/v1/ctrl/watch-delta" => { parse_binary_body(&req, d)?; ok_json(&reply) }
            "/v1/ctrl/liveness-delta" => { dispatch_with_roles(req, R, "x", f).await }
            "/v1/ctrl/heartbeat" => { dispatch_binary_with_roles(req, R, "x", d, |p, b| ok_json(b)).await }
            _ => error_json(404, "x"),
        } }
    "#;
    let handlers = |rel: &str| -> String {
        match rel {
            "apps/controller/src/api/heartbeat.rs" => {
                "fn handle_agent_heartbeat_batch() { ok_json(&reply) }".into()
            }
            "apps/controller/src/tree.rs" => {
                "fn handle_liveness_delta() { ok_json(&reply) }".into()
            }
            _ => "fn handle_watch_delta() { ok_binary_bytes(frame); ok_json(&reply) }".into(),
        }
    };
    let client = r#"fn hb(&self) { self.query_json("/v1/ctrl/heartbeat", &r, None) }"#;
    let hits = scan_hot_path_json(api, &handlers, client);
    for expected in [
        "`/v1/ctrl/watch-delta` router arm uses JSON codec `ok_json`",
        "`/v1/ctrl/heartbeat` router arm uses JSON codec `ok_json`",
        "`/v1/ctrl/liveness-delta` must decode via `dispatch_binary_with_roles(`",
        "`handle_agent_heartbeat_batch` (`/v1/ctrl/heartbeat`) must reply via",
        "`handle_agent_heartbeat_batch` (`/v1/ctrl/heartbeat`) uses JSON codec `ok_json`",
        "`handle_liveness_delta` (`/v1/ctrl/liveness-delta`) must reply via",
        "`handle_liveness_delta` (`/v1/ctrl/liveness-delta`) uses JSON codec `ok_json`",
        "`handle_watch_delta` (`/v1/ctrl/watch-delta`) uses JSON codec `ok_json`",
        "`/v1/ctrl/heartbeat` must be issued via `query_binary`",
    ] {
        assert!(
            hits.iter().any(|h| h.contains(expected)),
            "hot-path JSON regression `{expected}` must be caught: {hits:?}"
        );
    }
    assert!(
        !hits
            .iter()
            .any(|h| h.contains("`handle_watch_delta` (`/v1/ctrl/watch-delta`) must reply")),
        "binary watch-delta reply must be accepted: {hits:?}"
    );

    let fixed = r#"
        async fn spawn_sync_loop() {
            let mut t = tokio::time::interval(interval);
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        }
        async fn plain_sleep() { loop { tokio::time::sleep(interval).await; } }
    "#;
    let rel = "apps/console/src/auth_ops/sync.rs";
    assert!(check_jittered_loop(rel, "spawn_sync_loop", fixed).is_some());
    assert!(check_jittered_loop(rel, "plain_sleep", fixed).is_some());
    assert!(check_jittered_loop(rel, "missing", fixed).is_some());
    assert_eq!(scan_unjittered_intervals(rel, fixed).len(), 1);
    assert!(scan_unjittered_intervals("crates/s3/src/server/http.rs", fixed).is_empty());
    let jittered = "async fn tick() { loop { sleep(schedule.next_interval()).await; } }";
    assert!(check_jittered_loop(rel, "tick", jittered).is_none());
}

/// #889 part 2 tombstones: client-side `TableId` derivation and the id-carrying `CreateTable`
/// inputs are hard-cut. User DDL carries an id-less `TableSpec`; ids come from `TableIdCatalog`.
const LEGACY_CLIENT_TABLE_ID_DERIVATIONS: &[&str] = &[
    "deterministic_table_id",
    "decode_table_id",
    "build_user_table_schema",
    "build_schema_from_req",
    "is_unknown_request_tag_error",
];

#[test]
fn no_client_supplied_table_id_derivations() {
    let root = workspace_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();
    assert!(rs_files.len() > 100, "found {}", rs_files.len());

    let mut violations = Vec::new();
    for path in &rs_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_forbidden_identifiers(
            &rel,
            &content,
            LEGACY_CLIENT_TABLE_ID_DERIVATIONS,
            "send an id-less `TableSpec`; only `TableIdCatalog` assigns table ids (#889)",
        ));
    }
    assert!(
        violations.is_empty(),
        "Client-supplied TableId violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );

    let hits = scan_forbidden_identifiers(
        "crates/demo/src/lib.rs",
        "pub fn deterministic_table_id(n: &str) {}\n// deterministic_table_id in a comment\n",
        LEGACY_CLIENT_TABLE_ID_DERIVATIONS,
        "probe",
    );
    assert_eq!(hits.len(), 1, "{hits:?}");
}

/// Purged proxy IP/CIDR forwarded-header trust (#989): edge-fronted gateways honor
/// `X-Forwarded-*` only from verified `PeerRole::Edge` peers via `gateway_kit::http::forwarded`.
const PURGED_CIDR_FORWARDED_TRUST: &[&str] = &[
    "TrustedProxy",
    "trusts_peer_slices",
    "accepts_transport_for",
    "verify_transport_or_loopback",
    "verify_host_and_resolve_transport",
    "is_trusted_edge_principal",
    "apply_trusted_proxy_env",
    "apply_origin_security_env",
    "validate_proxy_exposure",
    "check_https_proxy",
];

fn scan_purged_cidr_forwarded_trust(rel: &str, content: &str) -> Vec<String> {
    scan_forbidden_identifiers(
        rel,
        content,
        PURGED_CIDR_FORWARDED_TRUST,
        "proxy IP/CIDR forwarded trust is hard-cut; use `gateway_kit::http::forwarded`",
    )
}

#[test]
fn forwarded_header_trust_is_edge_pinned_ssot() {
    let synthetic = "use auth::http::front_door::TrustedProxy;\n// TrustedProxy in a comment\n";
    assert_eq!(
        scan_purged_cidr_forwarded_trust("apps/demo/src/lib.rs", synthetic).len(),
        1
    );
    let root = workspace_root();
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    collect_rs_files(&root.join("apps"), &mut rs_files);
    rs_files.sort();
    let mut violations = Vec::new();
    for path in &rs_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel == SSOT_GUARDS_REL {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_purged_cidr_forwarded_trust(&rel, &content));
    }
    assert!(
        violations.is_empty(),
        "CIDR forwarded-trust violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

/// Sole owner of ARN parsing/building (#634): `contracts::authz::arn`.
const CANONICAL_ARN_OWNER_REL: &str = "crates/contracts/src/authz/arn.rs";

/// #634: internal ARNs are built and parsed only through `contracts::authz::arn`. Production code
/// outside that module must never spell a raw `"arn:aws:..."` literal or hand-strip an ARN prefix
/// with `strip_prefix("arn:...")`; wire output uses `Arn::to_aws_arn()` at the response edge.
fn scan_raw_aws_arn_literals(rel: &str, content: &str) -> Vec<String> {
    if rel == CANONICAL_ARN_OWNER_REL {
        return Vec::new();
    }
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        if code.contains("arn:aws:") {
            violations.push(format!(
                "{rel}:{line_no}: raw `arn:aws:` literal (build via `contracts::authz::Arn` and render with `to_aws_arn()`)"
            ));
        }
        if code.contains("strip_prefix(\"arn:") {
            violations.push(format!(
                "{rel}:{line_no}: hand-rolled ARN prefix stripping (parse via `contracts::authz::parse_arn`)"
            ));
        }
    }
    violations
}

#[test]
fn internal_arns_use_canonical_contracts_authz_arn_ssot() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_raw_aws_arn_literals(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "#634 canonical ARN SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn raw_aws_arn_detector_catches_synthetic_violations_and_ignores_comments_and_tests() {
    let synthetic = r#"
        fn bucket(raw: &str) -> Option<&str> {
            let _ = format!("arn:aws:s3:::{b}");
            raw.strip_prefix("arn:aws:s3:::")
        }
        fn other(raw: &str) -> Option<&str> { raw.strip_prefix("arn:gamja:") }
        // "arn:aws:iam::123:role/x" strip_prefix("arn:aws:")
        #[cfg(test)]
        mod tests {
            fn t() { let _ = "arn:aws:lambda:us-east-1:1:function:f"; }
        }
    "#;
    let hits = scan_raw_aws_arn_literals("crates/s3/src/demo.rs", synthetic);
    assert_eq!(hits.len(), 4, "unexpected synthetic hits: {hits:?}");
    assert!(scan_raw_aws_arn_literals(CANONICAL_ARN_OWNER_REL, synthetic).is_empty());
}

/// Sole owner of credential revocation/disable writes and `auth/revocation_epoch` CAS bumps (#798).
const CANONICAL_REVOCATION_OWNER_DIR_REL: &str = "crates/auth/src/revocation/";
const AUTH_LIB_REL: &str = "crates/auth/src/lib.rs";

/// #798: All credential revocation/disable writes and `auth/revocation_epoch` CAS bumps are owned
/// exclusively by `crates/auth/src/revocation/`. Production code outside that module must never
/// spell `"auth/revocation_epoch"`, write `AUTH_REVOCATION_EPOCH_KEY`, or mutate `.revoked =` /
/// `.disabled =` directly on STS or static-key credential records.
fn scan_canonical_revocation_owner(rel: &str, content: &str) -> Vec<String> {
    if rel.starts_with(CANONICAL_REVOCATION_OWNER_DIR_REL) {
        return Vec::new();
    }
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    let in_credential_module =
        rel.starts_with("crates/auth/src/sts/") || rel.starts_with("crates/auth/src/static_key/");
    for (line_no, code) in cleaned {
        if code.contains("\"auth/revocation_epoch\"") {
            violations.push(format!(
                "{rel}:{line_no}: raw `\"auth/revocation_epoch\"` literal outside `{CANONICAL_REVOCATION_OWNER_DIR_REL}`"
            ));
        }
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(masked.trim());
        if rel != AUTH_LIB_REL && idents.contains(&"AUTH_REVOCATION_EPOCH_KEY") {
            violations.push(format!(
                "{rel}:{line_no}: direct `AUTH_REVOCATION_EPOCH_KEY` access outside `{CANONICAL_REVOCATION_OWNER_DIR_REL}`"
            ));
        }
        if in_credential_module
            && (masked.contains(".revoked =") || masked.contains(".disabled ="))
            && !masked.contains("==")
        {
            violations.push(format!(
                "{rel}:{line_no}: direct credential `.revoked`/`.disabled` write outside `{CANONICAL_REVOCATION_OWNER_DIR_REL}`"
            ));
        }
    }
    violations
}

#[test]
fn credential_revocation_and_epoch_bumps_use_canonical_owner_ssot() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_canonical_revocation_owner(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "#798 canonical revocation owner SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn canonical_revocation_owner_detector_catches_synthetic_violations_and_ignores_comments_and_tests()
{
    let synthetic = r#"
        fn bad(record: &mut StaticKeyRecord, issued: &mut IssuedSts) {
            let _ = "auth/revocation_epoch";
            let _ = AuthRecordMutation::put(AUTH_REVOCATION_EPOCH_KEY.to_owned(), cond, bytes);
            record.disabled = true;
            issued.revoked = true;
            // "auth/revocation_epoch" AUTH_REVOCATION_EPOCH_KEY record.revoked = true;
        }
        #[cfg(test)]
        mod tests {
            fn t(r: &mut StaticKeyRecord) {
                let _ = AUTH_REVOCATION_EPOCH_KEY;
                r.revoked = true;
            }
        }
    "#;
    let hits = scan_canonical_revocation_owner("crates/auth/src/sts/token.rs", synthetic);
    assert_eq!(hits.len(), 4, "unexpected synthetic hits: {hits:?}");
    assert!(
        scan_canonical_revocation_owner("crates/auth/src/revocation/credentials.rs", synthetic)
            .is_empty()
    );
}

/// #798/#968: Every stateless gateway (`apps/gw-*`) MUST boot its `auth::Authority` through
/// `gateway_kit::open_readonly_gateway_authority` (never writable `Authority::new`, raw
/// `Authority::open_readonly`, or ad-hoc `open_gateway_authority` closures).
fn scan_stateless_gateway_authority_boot(rel: &str, content: &str) -> Vec<String> {
    if !rel.starts_with("apps/gw-") {
        return Vec::new();
    }
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        let masked = mask_rust_string_literals(&code);
        let idents = rust_identifiers(masked.trim());
        if idents.contains(&"open_gateway_authority") {
            violations.push(format!(
                "{rel}:{line_no}: stateless gateways must use `gateway_kit::open_readonly_gateway_authority` instead of `open_gateway_authority`"
            ));
        }
        if masked.contains("Authority::new") || masked.contains("Authority::open_readonly") {
            violations.push(format!(
                "{rel}:{line_no}: stateless gateways must boot via `gateway_kit::open_readonly_gateway_authority` rather than calling `Authority::{{new,open_readonly}}` directly"
            ));
        }
    }
    violations
}

#[test]
fn stateless_gateways_boot_via_open_readonly_gateway_authority_ssot() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_stateless_gateway_authority_boot(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "stateless gateway authority boot SSOT violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn stateless_gateway_authority_boot_detector_catches_synthetic_violations() {
    let synthetic = r#"
        async fn start() {
            let _ = open_gateway_authority(&pool, 120, |t| async move { auth::Authority::new(t, cfg).await }).await;
            let _ = auth::Authority::open_readonly(t, cfg).await;
            // open_gateway_authority Authority::new Authority::open_readonly
        }
        #[cfg(test)]
        mod tests {
            async fn t() { let _ = auth::Authority::new(t, cfg).await; }
        }
    "#;
    let hits =
        scan_stateless_gateway_authority_boot("apps/gw-function/src/gateway/mod.rs", synthetic);
    assert_eq!(hits.len(), 3, "unexpected synthetic hits: {hits:?}");
    assert!(
        scan_stateless_gateway_authority_boot("apps/id-vault/src/node.rs", synthetic).is_empty()
    );
}

/// #1489: Gateway-local request-ID generators (`req_seq`, `gjtbl-`, `gjsqs-`, `gjrdb-`, `gjkv-`,
/// or `new_uuid_v4()` in HTTP request handlers) are permanently banned in `apps/gw-*/src/`.
/// Every gateway must obtain its `RequestId` from `gateway_kit::http::request_id(&parts)`.
fn scan_gateway_local_request_id_generators(rel: &str, content: &str) -> Vec<String> {
    if !rel.starts_with("apps/gw-") {
        return Vec::new();
    }
    let prod_lines = extract_production_lines(content);
    let cleaned = strip_rust_comments(&prod_lines);
    let mut violations = Vec::new();
    for (line_no, code) in cleaned {
        for forbidden in ["req_seq", "gjtbl-", "gjsqs-", "gjrdb-", "gjkv-"] {
            if code.contains(forbidden) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden gateway-local request-ID generator `{forbidden}` (use `gateway_kit::http::request_id(&parts)`)"
                ));
            }
        }
        if rel == "apps/gw-function/src/gateway/handler.rs" && code.contains("new_uuid_v4") {
            violations.push(format!(
                "{rel}:{line_no}: forbidden gateway-local request-ID generator `new_uuid_v4` (use `gateway_kit::http::request_id(&parts)`)"
            ));
        }
    }
    violations
}

#[test]
fn no_gateway_local_request_id_generators() {
    let root = workspace_root();
    let mut violations = Vec::new();
    for (rel, path) in &collect_production_rs_files(&root) {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        violations.extend(scan_gateway_local_request_id_generators(rel, &content));
    }
    assert!(
        violations.is_empty(),
        "#1489 gateway-local request-ID generator violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn gateway_local_request_id_detector_catches_synthetic_violations() {
    let synthetic = r#"
        struct App { req_seq: AtomicU64 }
        fn handle() {
            let a = format!("gjtbl-{}", 1);
            let b = format!("gjsqs-{}", 1);
            let c = format!("gjrdb-{}", 1);
            let d = format!("gjkv-{}", 1);
        }
        // req_seq gjtbl- comment ignored
        #[cfg(test)]
        mod tests { fn t() { let _ = "gjtbl-1"; } }
    "#;
    let hits = scan_gateway_local_request_id_generators("apps/gw-table/src/demo.rs", synthetic);
    assert_eq!(hits.len(), 5, "unexpected synthetic hits: {hits:?}");
    let fn_hits = scan_gateway_local_request_id_generators(
        "apps/gw-function/src/gateway/handler.rs",
        "fn handle() { let id = new_uuid_v4(); }",
    );
    assert_eq!(fn_hits.len(), 1, "unexpected fn hits: {fn_hits:?}");
}
