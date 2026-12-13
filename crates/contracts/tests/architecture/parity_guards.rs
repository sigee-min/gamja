//! Cross-boundary SSOT parity CI meta-guards:
//! 1. Web <-> Rust `x-gamja-*` HTTP header parity (`crates/dashboard/web/src` <-> `crates/contracts/src/headers.rs`)
//! 2. `.config/nextest.toml` `profile.fast` <-> `profile.durability` exact complement & scheduling invariants

use super::{MAX_SOURCE_BYTES, extract_production_lines, strip_rust_comments, workspace_root};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

const HEADERS_SSOT_REL: &str = "crates/contracts/src/headers.rs";
const WEB_SRC_REL: &str = "crates/dashboard/web/src";
const NEXTEST_CONFIG_REL: &str = ".config/nextest.toml";
const NEXTEST_DURABILITY_FILTER_REL: &str = ".config/nextest.durability.filter";
const NEXTEST_FAST_BEGIN: &str = "# BEGIN GENERATED: fast.default-filter (source: .config/nextest.durability.filter; sync: bash tools/ci/sync_nextest_filters.sh --write)";
const NEXTEST_FAST_END: &str = "# END GENERATED: fast.default-filter";
const NEXTEST_DUR_BEGIN: &str = "# BEGIN GENERATED: durability.default-filter (source: .config/nextest.durability.filter; sync: bash tools/ci/sync_nextest_filters.sh --write)";
const NEXTEST_DUR_END: &str = "# END GENERATED: durability.default-filter";

/// Parse every `pub const ...: &str = "x-gamja-...";` value from `crates/contracts/src/headers.rs`.
fn parse_canonical_gamja_headers(headers_src: &str) -> BTreeSet<String> {
    let prod = extract_production_lines(headers_src);
    let cleaned = strip_rust_comments(&prod);
    let joined: String = cleaned
        .iter()
        .map(|(_, l)| l.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    let mut out = BTreeSet::new();
    for stmt in joined.split(';') {
        let s = stmt.trim();
        if !s.contains("pub const ") || !s.contains("&str") {
            continue;
        }
        let Some((_, rhs)) = s.split_once('=') else {
            continue;
        };
        if let Some(lit) = extract_first_double_quoted(rhs)
            && lit.starts_with("x-gamja-")
        {
            out.insert(lit);
        }
    }
    out
}

fn extract_first_double_quoted(text: &str) -> Option<String> {
    let start = text.find('"')? + 1;
    let rest = &text[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn collect_production_ts_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap_or_else(|e| panic!("dir entry: {e}")).path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "__tests__" || n == "node_modules")
            {
                continue;
            }
            collect_production_ts_files(&path, out);
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !(name.ends_with(".ts") || name.ends_with(".tsx")) {
            continue;
        }
        if name.ends_with(".test.ts") || name.ends_with(".test.tsx") || name.ends_with(".d.ts") {
            continue;
        }
        out.push(path);
    }
}

/// Strip JS/TS `//` and `/* ... */` comments while preserving line breaks and string/template literals.
fn strip_ts_comments_preserving_lines(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        if let Some(q) = quote {
            let ch = source[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
            if ch == '\\' && i < bytes.len() {
                let next = source[i..].chars().next().unwrap_or('\0');
                out.push(next);
                i += next.len_utf8();
            } else if ch as u32 == u32::from(q) {
                quote = None;
            }
            continue;
        }

        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }

        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            quote = Some(b);
            out.push(b as char);
            i += 1;
        } else {
            let ch = source[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Find every quoted `'x-gamja-...'`, `"x-gamja-..."`, or `` `x-gamja-...` `` literal (case-insensitive).
fn find_ts_gamja_header_literals(source: &str) -> Vec<(usize, String)> {
    let cleaned = strip_ts_comments_preserving_lines(source);
    let mut found = Vec::new();

    for (idx, line) in cleaned.lines().enumerate() {
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if !matches!(b, b'\'' | b'"' | b'`') {
                i += 1;
                continue;
            }
            let quote = b;
            let start = i + 1;
            i = start;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        let escaped = line[i..].chars().next().unwrap_or('\0');
                        i += escaped.len_utf8();
                    }
                    continue;
                }
                if bytes[i] == quote {
                    break;
                }
                let ch = line[i..].chars().next().unwrap_or('\0');
                i += ch.len_utf8();
            }
            let lit = &line[start..i.min(bytes.len())];
            let prefix = b"x-gamja-";
            if lit.len() > prefix.len()
                && lit
                    .as_bytes()
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
            {
                found.push((idx + 1, lit.to_owned()));
            }
            if i < bytes.len() {
                i += 1;
            }
        }
    }
    found
}

#[test]
fn web_to_rust_gamja_header_parity() {
    let root = workspace_root();
    let headers_src = model::fs::read_text(&root.join(HEADERS_SSOT_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {HEADERS_SSOT_REL}: {e}"));
    let canonical_headers = parse_canonical_gamja_headers(&headers_src);
    assert!(
        canonical_headers.len() >= 5,
        "expected >= 5 canonical x-gamja-* headers in {HEADERS_SSOT_REL}, found {canonical_headers:?}"
    );
    assert!(
        canonical_headers.contains("x-gamja-branch") && canonical_headers.contains("x-gamja-as-of"),
        "expected canonical x-gamja-branch and x-gamja-as-of in {HEADERS_SSOT_REL}, found {canonical_headers:?}"
    );

    let mut ts_files = Vec::new();
    collect_production_ts_files(&root.join(WEB_SRC_REL), &mut ts_files);
    ts_files.sort();
    assert!(
        ts_files.len() > 20,
        "expected >20 production TS/TSX files under {WEB_SRC_REL}, found {}",
        ts_files.len()
    );

    let mut total_frontend_headers = 0usize;
    let mut violations = Vec::new();
    for path in &ts_files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let src = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        for (line_no, header) in find_ts_gamja_header_literals(&src) {
            total_frontend_headers += 1;
            if !canonical_headers.contains(&header) {
                violations.push(format!(
                    "{rel}:{line_no}: frontend header `{header}` is missing from {HEADERS_SSOT_REL} (canonical: {canonical_headers:?})"
                ));
            }
        }
    }

    assert!(
        total_frontend_headers > 0,
        "expected at least one x-gamja-* header reference in {WEB_SRC_REL}"
    );
    assert!(
        violations.is_empty(),
        "Web <-> Rust x-gamja-* header parity violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn parity_guard_detectors_catch_synthetic_drift_and_ignore_comments() {
    // Web <-> Rust header parity detector
    let headers_rs = r#"
        pub const BRANCH: &str = "x-gamja-branch";
        pub const AS_OF: &str = "x-gamja-as-of";
    "#;
    let canonical = parse_canonical_gamja_headers(headers_rs);
    assert_eq!(canonical.len(), 2);

    let ts_src = r#"
        // 'x-gamja-comment-only' must be ignored
        /* "x-gamja-block-comment" must be ignored */
        const kr = '데이터 스토리지';
        const a = 'x-gamja-branch';
        const b = "x-gamja-as-of-ms";
        const c = `X-Gamja-Bogus`;
    "#;
    let ts_hits = find_ts_gamja_header_literals(ts_src);
    assert_eq!(ts_hits.len(), 3, "unexpected TS header hits: {ts_hits:?}");
    let missing: Vec<_> = ts_hits
        .iter()
        .filter(|(_, h)| !canonical.contains(h))
        .map(|(_, h)| h.as_str())
        .collect();
    assert_eq!(missing, vec!["x-gamja-as-of-ms", "X-Gamja-Bogus"]);
}

fn check_nextest_toml_value(path: &str, val: &toml::Value, violations: &mut Vec<String>) {
    match val {
        toml::Value::Table(table) => {
            for (k, v) in table {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if k == "retries" && v.as_integer() != Some(0) {
                    violations.push(format!("[{path}] retries must be 0, found `{v}`"));
                }
                if path.starts_with("test-groups.")
                    && k == "max-threads"
                    && (v.as_integer() == Some(1) || v.as_str() == Some("1"))
                {
                    violations.push(format!(
                        "[{path}] max-threads must never be 1 (no blanket serialization)"
                    ));
                }
                check_nextest_toml_value(&child_path, v, violations);
            }
        }
        toml::Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let elem_path = format!("{path}[{idx}]");
                check_nextest_toml_value(&elem_path, item, violations);
            }
        }
        _ => {}
    }
}

fn render_nextest_generated_block(begin: &str, end: &str, body: &str) -> String {
    format!("{begin}\ndefault-filter = \"\"\"\n{body}\n\"\"\"\n{end}")
}

fn replace_nextest_region(
    text: &str,
    begin: &str,
    end: &str,
    replacement: &str,
) -> Result<String, String> {
    let Some(start_idx) = text.find(begin) else {
        return Err(format!("missing marker `{begin}` in {NEXTEST_CONFIG_REL}"));
    };
    let Some(rel_end_idx) = text[start_idx..].find(end) else {
        return Err(format!("missing marker `{end}` in {NEXTEST_CONFIG_REL}"));
    };
    let end_after = start_idx + rel_end_idx + end.len();
    let mut out = String::with_capacity(text.len() + replacement.len());
    out.push_str(&text[..start_idx]);
    out.push_str(replacement);
    out.push_str(&text[end_after..]);
    Ok(out)
}

fn validate_nextest_config(filter_src: &str, config_src: &str) -> Vec<String> {
    let mut violations = Vec::new();

    let filter_lines: Vec<&str> = filter_src
        .lines()
        .map(str::trim_end)
        .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
        .collect();
    if filter_lines.is_empty() {
        violations.push(format!("{NEXTEST_DURABILITY_FILTER_REL} is empty"));
    } else {
        let durability_body = filter_lines.join("\n");
        let fast_body = format!(
            "all() - (\n{}\n)",
            filter_lines
                .iter()
                .map(|line| format!("  {line}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
        let fast_block =
            render_nextest_generated_block(NEXTEST_FAST_BEGIN, NEXTEST_FAST_END, &fast_body);
        let dur_block =
            render_nextest_generated_block(NEXTEST_DUR_BEGIN, NEXTEST_DUR_END, &durability_body);

        match replace_nextest_region(
            config_src,
            NEXTEST_FAST_BEGIN,
            NEXTEST_FAST_END,
            &fast_block,
        )
        .and_then(|step1| {
            replace_nextest_region(&step1, NEXTEST_DUR_BEGIN, NEXTEST_DUR_END, &dur_block)
        }) {
            Ok(expected) => {
                if expected != config_src {
                    violations.push(format!(
                        "{NEXTEST_CONFIG_REL} is out of sync with {NEXTEST_DURABILITY_FILTER_REL}; run `bash tools/ci/sync_nextest_filters.sh --write`"
                    ));
                }
            }
            Err(err) => violations.push(err),
        }
    }

    let doc: toml::Value = match toml::from_str(config_src) {
        Ok(val) => val,
        Err(err) => {
            violations.push(format!("{NEXTEST_CONFIG_REL} failed TOML parsing: {err}"));
            return violations;
        }
    };

    let default_retries = doc
        .get("profile")
        .and_then(|p| p.get("default"))
        .and_then(|d| d.get("retries"));
    if default_retries.and_then(toml::Value::as_integer) != Some(0) {
        violations.push(format!(
            "profile.default.retries must be explicitly `0`, found {default_retries:?}"
        ));
    }

    check_nextest_toml_value("", &doc, &mut violations);

    for required_group in ["msa-e2e", "multi-node-durability"] {
        let has_group = doc
            .get("test-groups")
            .and_then(|groups| groups.get(required_group))
            .and_then(|group| group.get("max-threads"))
            .is_some();
        if !has_group {
            violations.push(format!(
                "required test group [test-groups.{required_group}] with max-threads is missing"
            ));
        }
    }

    violations
}

#[test]
fn nextest_fast_durability_partition_and_scheduling_invariants() {
    let root = workspace_root();
    let filter_src =
        model::fs::read_text(&root.join(NEXTEST_DURABILITY_FILTER_REL), MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {NEXTEST_DURABILITY_FILTER_REL}: {e}"));
    let config_src = model::fs::read_text(&root.join(NEXTEST_CONFIG_REL), MAX_SOURCE_BYTES)
        .unwrap_or_else(|e| panic!("failed to read {NEXTEST_CONFIG_REL}: {e}"));
    let violations = validate_nextest_config(&filter_src, &config_src);
    assert!(
        violations.is_empty(),
        "{NEXTEST_CONFIG_REL} invariant violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn nextest_parity_guard_catches_synthetic_drift_retries_and_serial_groups() {
    let filter_src = "# canonical filter\npackage(volume) & test(/^commit_metrics::/)\n";
    let valid = format!(
        r#"[test-groups.msa-e2e]
max-threads = 4

[test-groups.multi-node-durability]
max-threads = 4

[profile.default]
retries = 0

[profile.fast]
{NEXTEST_FAST_BEGIN}
default-filter = """
all() - (
  package(volume) & test(/^commit_metrics::/)
)
"""
{NEXTEST_FAST_END}

[profile.durability]
{NEXTEST_DUR_BEGIN}
default-filter = """
package(volume) & test(/^commit_metrics::/)
"""
{NEXTEST_DUR_END}
"#
    );
    assert!(
        validate_nextest_config(filter_src, &valid).is_empty(),
        "valid synthetic nextest config should pass"
    );

    let edited_source = "package(volume) & test(/^device_faults::/)\n";
    let stale_violations = validate_nextest_config(edited_source, &valid);
    assert!(
        stale_violations
            .iter()
            .any(|v| v.contains("sync_nextest_filters.sh --write")),
        "expected stale output violation after editing canonical filter, got {stale_violations:?}"
    );

    let hand_edited_fast = valid.replace(
        "  package(volume) & test(/^commit_metrics::/)",
        "  package(volume) & test(/^other::/)",
    );
    let fast_drift_violations = validate_nextest_config(filter_src, &hand_edited_fast);
    assert!(
        fast_drift_violations
            .iter()
            .any(|v| v.contains("sync_nextest_filters.sh --write")),
        "expected drift violation after hand-editing fast filter, got {fast_drift_violations:?}"
    );

    let bad_retries = valid.replace("retries = 0", "retries = 2");
    let retry_violations = validate_nextest_config(filter_src, &bad_retries);
    assert!(
        retry_violations.iter().any(|v| v.contains("retries")),
        "expected retries violation, got {retry_violations:?}"
    );

    let serial_group = valid.replace("max-threads = 4", "max-threads = 1");
    let serial_violations = validate_nextest_config(filter_src, &serial_group);
    assert!(
        serial_violations
            .iter()
            .any(|v| v.contains("max-threads must never be 1")),
        "expected serial group violation, got {serial_violations:?}"
    );

    // D5: quoted keys, inline tables, subtables, dotted keys, and invalid TOML must not bypass `retries = 0`.
    let double_quoted_retries = valid.replace("retries = 0", "\"retries\" = 1");
    let dq_violations = validate_nextest_config(filter_src, &double_quoted_retries);
    assert!(
        dq_violations.iter().any(|v| v.contains("retries")),
        "D5 regression: double-quoted `\"retries\" = 1` must be caught, got {dq_violations:?}"
    );

    let single_quoted_retries = format!("{valid}\n[profile.extra]\n'retries' = 1\n");
    let sq_violations = validate_nextest_config(filter_src, &single_quoted_retries);
    assert!(
        sq_violations.iter().any(|v| v.contains("retries")),
        "D5 regression: single-quoted `'retries' = 1` must be caught, got {sq_violations:?}"
    );

    let override_quoted_retries =
        format!("{valid}\n[[profile.default.overrides]]\nfilter = 'all()'\n\"retries\" = 2\n");
    let ov_violations = validate_nextest_config(filter_src, &override_quoted_retries);
    assert!(
        ov_violations.iter().any(|v| v.contains("retries")),
        "D5 regression: quoted override retries must be caught, got {ov_violations:?}"
    );

    let inline_table_retries = valid.replace(
        "retries = 0",
        "retries = { backoff = \"fixed\", count = 2 }",
    );
    let inline_violations = validate_nextest_config(filter_src, &inline_table_retries);
    assert!(
        inline_violations.iter().any(|v| v.contains("retries")),
        "D5 regression: inline-table retries must be caught, got {inline_violations:?}"
    );

    let subtable_retries = format!("{valid}\n[profile.extra.retries]\ncount = 2\n");
    let subtable_violations = validate_nextest_config(filter_src, &subtable_retries);
    assert!(
        subtable_violations.iter().any(|v| v.contains("retries")),
        "D5 regression: subtable retries must be caught, got {subtable_violations:?}"
    );

    let quoted_serial_group = valid.replace("max-threads = 4", "\"max-threads\" = 1");
    let q_serial_violations = validate_nextest_config(filter_src, &quoted_serial_group);
    assert!(
        q_serial_violations
            .iter()
            .any(|v| v.contains("max-threads must never be 1")),
        "D5 regression: quoted `\"max-threads\" = 1` must be caught, got {q_serial_violations:?}"
    );

    let valid_quoted_zero = valid.replace("retries = 0", "\"retries\" = 0");
    assert!(
        validate_nextest_config(filter_src, &valid_quoted_zero).is_empty(),
        "D5 positive case: quoted `\"retries\" = 0` must be accepted"
    );

    let invalid_toml = format!("{valid}\n[broken_table\n");
    let parse_violations = validate_nextest_config(filter_src, &invalid_toml);
    assert!(
        parse_violations
            .iter()
            .any(|v| v.contains("failed TOML parsing")),
        "D5 regression: malformed TOML must fail closed, got {parse_violations:?}"
    );
}
