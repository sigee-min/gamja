//! Web and Rust x-gamja-* HTTP header parity.

use super::{MAX_SOURCE_BYTES, workspace_root};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

const HEADERS_SSOT_REL: &str = "crates/contracts/src/headers.rs";
const WEB_SRC_REL: &str = "crates/dashboard/web/src";

/// Parse every `pub const ...: &str = "x-gamja-...";` value from `crates/contracts/src/headers.rs`.
fn parse_canonical_gamja_headers(headers_src: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for stmt in headers_src.lines() {
        let s = stmt.trim();
        if !s.starts_with("pub const ") || !s.contains("&str") {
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
