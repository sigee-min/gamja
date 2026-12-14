//! Anti-regression CI meta-guards for production Rust code:
//! 1. Zero production fake/stub/InMemory fallbacks
//! 3. Zero ignored serde `Deserialize` input fields (`pub _...`) & zero dual parsers / duplicate validators
//! 4. Strict production raw OS thread spawn allowlist + zero `Drop`-impl thread spawns

use super::{
    MAX_SOURCE_BYTES, collect_production_rs_files, extract_production_lines,
    mask_rust_string_literals, rust_identifiers, strip_rust_comments, workspace_root,
};
use std::collections::BTreeSet;

/// Forbidden production mode string literals representing headless/fake/recorded fallbacks.
const FORBIDDEN_PROD_MODE_LITERALS: &[&str] = &[
    "\"recorded_standalone\"",
    "\"recorded_approval\"",
    "\"standalone_headless\"",
];

/// Forbidden production stub/fake type identifiers.
const FORBIDDEN_PROD_IDENTIFIERS: &[&str] = &["NoopGsiRecordSink", "RecordedApprovalCommand"];

/// Validators owned exclusively by `crates/contracts/src/validation.rs`.
const CANONICAL_VALIDATOR_FNS: &[&str] = &[
    "validate_segment_id",
    "validate_bucket_name",
    "validate_object_key",
];

/// Canonical validation SSOT path.
const VALIDATION_SSOT_PATH: &str = "crates/contracts/src/validation.rs";

/// Minimal allowlist of sanctioned daemon/supervisor/mux/pool/runtime files permitted to
/// spawn raw OS threads (`thread::spawn` / `thread::Builder::new()`).
///
/// Every entry MUST match at least one production thread spawn (no stale entries).
/// Request handlers, protocol adapters, and `Drop` impls MUST NEVER be added here.
const PROD_THREAD_SPAWN_ALLOWLIST: &[&str] = &[
    "apps/agent/src/lifecycle/approval.rs",
    "apps/controller/src/consensus/dispatcher.rs",
    "crates/gateway-kit/src/supervisor.rs",
    "crates/model/src/exec.rs",
    "crates/model/src/io/trace/tail.rs",
    "crates/nfs/src/server/mod.rs",
    "crates/nfs/src/server/reads.rs",
    "crates/replication/src/quorum/coordinator.rs",
    "crates/transport/src/bootstrap/strategy.rs",
    "crates/transport/src/metrics/server.rs",
    "crates/transport/src/server/listener/accept.rs",
    "crates/volume/src/transaction/delta_overlay/bg_flush.rs",
];

fn is_forbidden_inmemory_ident(ident: &str) -> bool {
    ident.starts_with("InMemory")
        && (ident.ends_with("Backend") || ident.ends_with("Store") || ident.ends_with("State"))
}

fn scan_fake_stub_inmemory(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        if code.trim().is_empty() {
            continue;
        }
        let masked = mask_rust_string_literals(code);
        for ident in rust_identifiers(&masked) {
            if is_forbidden_inmemory_ident(ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden production InMemory fallback `{ident}` (must be #[cfg(test)] or deleted)"
                ));
            } else if FORBIDDEN_PROD_IDENTIFIERS.contains(&ident) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden production stub/fake `{ident}`"
                ));
            }
        }
        for &literal in FORBIDDEN_PROD_MODE_LITERALS {
            if code.contains(literal) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden production fallback mode literal {literal}"
                ));
            }
        }
    }
    violations
}

/// Detect `pub _[a-z]...:` or `pub(...) _[a-z]...:` field declarations on a struct body line.
fn find_ignored_pub_field(masked_line: &str) -> Option<String> {
    let trimmed = masked_line.trim();
    if trimmed.is_empty() || trimmed.starts_with("#[") {
        return None;
    }
    let rest = trimmed.strip_prefix("pub")?;
    if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let rest = rest.trim_start();
    let after_pub = if let Some(after_paren) = rest.strip_prefix('(') {
        let close = after_paren.find(')')?;
        after_paren[close + 1..].trim_start()
    } else {
        rest
    };

    let bytes = after_pub.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'_' || !bytes[1].is_ascii_lowercase() {
        return None;
    }
    let mut end = 2;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    let after_ident = after_pub[end..].trim_start();
    // Require `:` (not `::`) so we match a struct field declaration.
    if after_ident.starts_with(':') && !after_ident.starts_with("::") {
        Some(after_pub[..end].to_owned())
    } else {
        None
    }
}

fn line_declares_struct(masked: &str) -> bool {
    let idents = rust_identifiers(masked);
    idents.contains(&"struct")
}

fn line_starts_other_item(masked: &str) -> bool {
    let trimmed = masked.trim();
    if trimmed.is_empty() || trimmed.starts_with("#[") {
        return false;
    }
    let idents = rust_identifiers(trimmed);
    let Some(&first) = idents.first() else {
        return trimmed.ends_with(';');
    };
    let keyword = if first == "pub" {
        idents
            .iter()
            .copied()
            .find(|&id| !matches!(id, "pub" | "crate" | "super" | "self" | "in"))
            .unwrap_or("")
    } else {
        first
    };
    matches!(
        keyword,
        "enum" | "fn" | "impl" | "trait" | "type" | "mod" | "const" | "static" | "use" | "union"
    )
}

fn scan_ignored_serde_fields(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut in_derive = false;
    let mut derive_paren_depth: i32 = 0;
    let mut attr_bracket_depth: i32 = 0;
    let mut pending_deserialize = false;
    let mut in_deserialize_struct = false;
    let mut struct_brace_depth: i32 = 0;

    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        let trimmed = masked.trim();
        if trimmed.is_empty() {
            continue;
        }

        if in_deserialize_struct {
            let depth_before = struct_brace_depth;
            if depth_before == 1
                && let Some(field) = find_ignored_pub_field(trimmed)
            {
                violations.push(format!(
                    "{rel}:{line_no}: ignored serde `Deserialize` field `pub {field}` — wire it or delete it"
                ));
            }
            for ch in trimmed.chars() {
                match ch {
                    '{' => struct_brace_depth += 1,
                    '}' => struct_brace_depth -= 1,
                    _ => {}
                }
            }
            if struct_brace_depth <= 0 {
                in_deserialize_struct = false;
                struct_brace_depth = 0;
            }
            continue;
        }

        // Handle multi-line `#[derive(...)]` and single-line `#[derive(Deserialize)] struct Foo { ... }`.
        let mut remainder: &str = trimmed;
        if in_derive {
            let mut end_idx = remainder.len();
            for (idx, ch) in remainder.char_indices() {
                match ch {
                    '(' => derive_paren_depth += 1,
                    ')' => {
                        derive_paren_depth -= 1;
                        if derive_paren_depth <= 0 {
                            end_idx = idx + 1;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if rust_identifiers(&remainder[..end_idx]).contains(&"Deserialize") {
                pending_deserialize = true;
            }
            if derive_paren_depth <= 0 {
                in_derive = false;
                derive_paren_depth = 0;
                // Advance past closing `]` of `#[derive(...)]` if on the same line.
                let after = remainder[end_idx..].trim_start();
                remainder = after.strip_prefix(']').unwrap_or(after).trim_start();
            } else {
                continue;
            }
        }

        if attr_bracket_depth > 0 {
            for ch in remainder.chars() {
                match ch {
                    '[' => attr_bracket_depth += 1,
                    ']' => attr_bracket_depth -= 1,
                    _ => {}
                }
            }
            continue;
        }

        // Process any `#[derive(` appearing on `remainder`.
        while let Some(pos) = remainder.find("#[derive(") {
            let after_open = &remainder[pos + "#[derive(".len()..];
            derive_paren_depth = 1;
            let mut close_rel = None;
            for (idx, ch) in after_open.char_indices() {
                match ch {
                    '(' => derive_paren_depth += 1,
                    ')' => {
                        derive_paren_depth -= 1;
                        if derive_paren_depth == 0 {
                            close_rel = Some(idx);
                            break;
                        }
                    }
                    _ => {}
                }
            }
            if let Some(close_idx) = close_rel {
                if rust_identifiers(&after_open[..close_idx]).contains(&"Deserialize") {
                    pending_deserialize = true;
                }
                let after_close = after_open[close_idx + 1..].trim_start();
                remainder = after_close
                    .strip_prefix(']')
                    .unwrap_or(after_close)
                    .trim_start();
            } else {
                if rust_identifiers(after_open).contains(&"Deserialize") {
                    pending_deserialize = true;
                }
                in_derive = true;
                remainder = "";
                break;
            }
        }

        if remainder.is_empty() {
            continue;
        }

        // Skip sibling non-derive attributes attached to the struct (e.g. `#[serde(...)]`).
        if remainder.starts_with("#[") {
            for ch in remainder.chars() {
                match ch {
                    '[' => attr_bracket_depth += 1,
                    ']' => attr_bracket_depth -= 1,
                    _ => {}
                }
            }
            continue;
        }

        if !pending_deserialize {
            continue;
        }

        if line_declares_struct(remainder) {
            pending_deserialize = false;
            if let Some(brace_pos) = remainder.find('{') {
                let body = &remainder[brace_pos + 1..];
                struct_brace_depth = 1;
                // Handle single-line braced struct: `struct Foo { pub _x: u64 }`
                if let Some(close_rel) = body.find('}') {
                    let inner = &body[..close_rel];
                    for part in inner.split(',') {
                        if let Some(field) = find_ignored_pub_field(part) {
                            violations.push(format!(
                                "{rel}:{line_no}: ignored serde `Deserialize` field `pub {field}` — wire it or delete it"
                            ));
                        }
                    }
                    struct_brace_depth = 0;
                } else {
                    in_deserialize_struct = true;
                }
            } else if !remainder.contains(';') {
                // Multi-line `struct Foo\nwhere ... {` — keep pending_deserialize until `{` or `;`.
                pending_deserialize = true;
            }
        } else if remainder.starts_with('{') {
            pending_deserialize = false;
            in_deserialize_struct = true;
            struct_brace_depth = 1;
        } else if line_starts_other_item(remainder) || remainder.ends_with(';') {
            pending_deserialize = false;
        }
    }

    violations
}

fn scan_dual_parsers_and_duplicate_validators(
    rel: &str,
    cleaned_lines: &[(usize, String)],
) -> Vec<String> {
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        if code.trim().is_empty() {
            continue;
        }
        let masked = mask_rust_string_literals(code);
        let idents = rust_identifiers(&masked);
        for pair in idents.windows(2) {
            if pair[0] != "fn" {
                continue;
            }
            let fn_name = pair[1];
            if fn_name == "extract_dual_field" {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden dual-casing parser `fn extract_dual_field` — use a single canonical contract field"
                ));
            } else if rel != VALIDATION_SSOT_PATH && CANONICAL_VALIDATOR_FNS.contains(&fn_name) {
                violations.push(format!(
                    "{rel}:{line_no}: duplicate validator `fn {fn_name}` outside {VALIDATION_SSOT_PATH}"
                ));
            }
        }
    }
    violations
}

#[derive(Debug, Clone)]
pub(super) struct RawThreadHit {
    pub(super) line_no: usize,
    pub(super) in_drop_impl: bool,
    pub(super) snippet: String,
}

fn find_matching_punct(
    tokens: &[RustToken],
    open_idx: usize,
    open: char,
    close: char,
) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in tokens.iter().enumerate().skip(open_idx) {
        if tok.kind == RustTokenKind::Punct(open) {
            depth += 1;
        } else if tok.kind == RustTokenKind::Punct(close) {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

/// Recursively parse a Rust `use` tree slice into `(full_path_segments, bound_alias, line_idx)`.
fn parse_use_tree(
    tokens: &[RustToken],
    prefix: &[String],
    out: &mut Vec<(Vec<String>, String, usize)>,
) {
    let mut pos = 0usize;
    if tokens.get(pos).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':'))
        && tokens.get(pos + 1).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':'))
    {
        pos += 2;
    }

    let mut path = prefix.to_vec();
    while pos < tokens.len() {
        match &tokens[pos].kind {
            RustTokenKind::Punct('*') => {
                let mut glob_path = path;
                glob_path.push("*".to_owned());
                out.push((glob_path, "*".to_owned(), tokens[pos].line_idx));
                return;
            }
            RustTokenKind::Punct('{') => {
                let Some(close_idx) = find_matching_punct(tokens, pos, '{', '}') else {
                    return;
                };
                let inner = &tokens[pos + 1..close_idx];
                let mut start = 0usize;
                let mut depth = 0usize;
                for (idx, tok) in inner.iter().enumerate() {
                    match tok.kind {
                        RustTokenKind::Punct('{') => depth += 1,
                        RustTokenKind::Punct('}') => depth = depth.saturating_sub(1),
                        RustTokenKind::Punct(',') if depth == 0 => {
                            if start < idx {
                                parse_use_tree(&inner[start..idx], &path, out);
                            }
                            start = idx + 1;
                        }
                        _ => {}
                    }
                }
                if start < inner.len() {
                    parse_use_tree(&inner[start..], &path, out);
                }
                return;
            }
            RustTokenKind::Ident(seg) => {
                let seg_line = tokens[pos].line_idx;
                pos += 1;
                let followed_by_colon_colon = tokens.get(pos).map(|t| &t.kind)
                    == Some(&RustTokenKind::Punct(':'))
                    && tokens.get(pos + 1).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':'));
                if seg == "self" && !followed_by_colon_colon {
                    if matches!(tokens.get(pos).map(|t| &t.kind), Some(RustTokenKind::Ident(kw)) if kw == "as")
                        && let Some(RustTokenKind::Ident(alias)) =
                            tokens.get(pos + 1).map(|t| &t.kind)
                    {
                        out.push((path, alias.clone(), seg_line));
                    } else if let Some(last) = path.last().cloned() {
                        out.push((path, last, seg_line));
                    }
                    return;
                }
                path.push(seg.clone());
                if followed_by_colon_colon {
                    pos += 2;
                    continue;
                }
                if matches!(tokens.get(pos).map(|t| &t.kind), Some(RustTokenKind::Ident(kw)) if kw == "as")
                    && let Some(RustTokenKind::Ident(alias)) = tokens.get(pos + 1).map(|t| &t.kind)
                {
                    out.push((path, alias.clone(), seg_line));
                } else {
                    out.push((path, seg.clone(), seg_line));
                }
                return;
            }
            _ => return,
        }
    }
}

fn is_drop_impl_header(tokens: &[RustToken], impl_idx: usize) -> bool {
    let mut j = impl_idx + 1;
    let mut saw_drop = false;
    while j < tokens.len() {
        match &tokens[j].kind {
            RustTokenKind::Punct('{') | RustTokenKind::Punct(';') => break,
            RustTokenKind::Ident(ident) if ident == "Drop" => saw_drop = true,
            RustTokenKind::Ident(ident) if ident == "for" && saw_drop => return true,
            _ => {}
        }
        j += 1;
    }
    false
}

/// Token-based detector for raw `std::thread` imports (including aliased/multiline `use` trees)
/// and invocations (`thread::spawn`, `<alias>::spawn`, `<spawn_alias>(...)`, `Builder::new`,
/// and optionally `scope`).
pub(super) fn find_raw_thread_uses(
    cleaned_lines: &[(usize, String)],
    check_scope: bool,
    allow_builder: bool,
) -> Vec<RawThreadHit> {
    let tokens = tokenize_rust_lines(cleaned_lines);
    let mut std_aliases: BTreeSet<String> = BTreeSet::from(["std".to_owned()]);
    let mut thread_mod_aliases: BTreeSet<String> = BTreeSet::from(["thread".to_owned()]);
    let mut spawn_fn_aliases: BTreeSet<String> = BTreeSet::new();
    let mut scope_fn_aliases: BTreeSet<String> = BTreeSet::new();
    let mut builder_aliases: BTreeSet<String> = BTreeSet::new();
    let mut use_ranges: Vec<(usize, usize)> = Vec::new();
    let mut use_entries: Vec<(Vec<String>, String, usize, bool)> = Vec::new();
    let mut hits: Vec<RawThreadHit> = Vec::new();
    let mut seen_hits: BTreeSet<(usize, bool)> = BTreeSet::new();

    let mut push_hit = |line_idx: usize, in_drop_impl: bool| {
        if let Some((line_no, code)) = cleaned_lines.get(line_idx)
            && seen_hits.insert((*line_no, in_drop_impl))
        {
            hits.push(RawThreadHit {
                line_no: *line_no,
                in_drop_impl,
                snippet: code.trim().to_owned(),
            });
        }
    };

    // Pass 1: collect all `use ...;` statements while tracking `impl Drop for`.
    let mut in_drop_impl = false;
    let mut waiting_drop_brace = false;
    let mut drop_brace_depth = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i].kind {
            RustTokenKind::Ident(ident)
                if ident == "impl" && !in_drop_impl && !waiting_drop_brace =>
            {
                if is_drop_impl_header(&tokens, i) {
                    waiting_drop_brace = true;
                }
            }
            RustTokenKind::Punct('{') => {
                if waiting_drop_brace {
                    waiting_drop_brace = false;
                    in_drop_impl = true;
                    drop_brace_depth = 1;
                } else if in_drop_impl {
                    drop_brace_depth += 1;
                }
            }
            RustTokenKind::Punct('}') if in_drop_impl => {
                drop_brace_depth = drop_brace_depth.saturating_sub(1);
                if drop_brace_depth == 0 {
                    in_drop_impl = false;
                }
            }
            RustTokenKind::Ident(ident) if ident == "use" => {
                let prev_is_path = matches!(
                    tokens.get(i.wrapping_sub(1)).map(|t| &t.kind),
                    Some(RustTokenKind::Punct(':') | RustTokenKind::Punct('.'))
                );
                if !prev_is_path
                    && let Some(semi_rel) = tokens[i + 1..]
                        .iter()
                        .position(|t| t.kind == RustTokenKind::Punct(';'))
                {
                    let end = i + 1 + semi_rel;
                    use_ranges.push((i, end));
                    let mut parsed = Vec::new();
                    parse_use_tree(&tokens[i + 1..end], &[], &mut parsed);
                    for (path, alias, line_idx) in parsed {
                        use_entries.push((path, alias, line_idx, in_drop_impl));
                    }
                    i = end + 1;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    // Fixed-point resolution over chained `use` imports (e.g. `use std::thread as worker;`
    // followed by `use self::worker::spawn as launch;`) and glob imports (`use std::thread::*;`).
    loop {
        let mut changed = false;
        for (path, alias, line_idx, entry_in_drop) in &use_entries {
            let mut segs: &[String] = path.as_slice();
            while segs.first().is_some_and(|s| s == "self") {
                segs = &segs[1..];
            }
            if segs.is_empty() {
                continue;
            }

            if segs.len() == 1 && std_aliases.contains(&segs[0]) {
                if alias != "_" && std_aliases.insert(alias.clone()) {
                    changed = true;
                }
                continue;
            }

            let thread_tail: Option<&[String]> =
                if segs.len() >= 2 && std_aliases.contains(&segs[0]) && segs[1] == "thread" {
                    Some(&segs[2..])
                } else if thread_mod_aliases.contains(&segs[0]) {
                    Some(&segs[1..])
                } else {
                    None
                };

            if let Some(tail) = thread_tail {
                match tail {
                    [] => {
                        if alias != "_" && thread_mod_aliases.insert(alias.clone()) {
                            changed = true;
                        }
                    }
                    [item] if item == "spawn" => {
                        if alias != "_" && spawn_fn_aliases.insert(alias.clone()) {
                            changed = true;
                        }
                        push_hit(*line_idx, *entry_in_drop);
                    }
                    [item] if item == "scope" && check_scope => {
                        if alias != "_" && scope_fn_aliases.insert(alias.clone()) {
                            changed = true;
                        }
                        push_hit(*line_idx, *entry_in_drop);
                    }
                    [item] if item == "Builder" && !allow_builder => {
                        if alias != "_" && builder_aliases.insert(alias.clone()) {
                            changed = true;
                        }
                        push_hit(*line_idx, *entry_in_drop);
                    }
                    [item] if item == "*" => {
                        if spawn_fn_aliases.insert("spawn".to_owned()) {
                            changed = true;
                        }
                        if check_scope && scope_fn_aliases.insert("scope".to_owned()) {
                            changed = true;
                        }
                        if !allow_builder && builder_aliases.insert("Builder".to_owned()) {
                            changed = true;
                        }
                        push_hit(*line_idx, *entry_in_drop);
                    }
                    _ => {}
                }
                continue;
            }

            if segs.len() == 1 {
                if spawn_fn_aliases.contains(&segs[0]) {
                    if alias != "_" && spawn_fn_aliases.insert(alias.clone()) {
                        changed = true;
                    }
                    push_hit(*line_idx, *entry_in_drop);
                } else if check_scope && scope_fn_aliases.contains(&segs[0]) {
                    if alias != "_" && scope_fn_aliases.insert(alias.clone()) {
                        changed = true;
                    }
                    push_hit(*line_idx, *entry_in_drop);
                } else if !allow_builder && builder_aliases.contains(&segs[0]) {
                    if alias != "_" && builder_aliases.insert(alias.clone()) {
                        changed = true;
                    }
                    push_hit(*line_idx, *entry_in_drop);
                }
            }
        }
        if !changed {
            break;
        }
    }

    // Pass 2: scan invocations outside `use` statements while tracking `impl Drop for`.
    let mut in_use = vec![false; tokens.len()];
    for (start, end) in use_ranges {
        for flag in &mut in_use[start..=end] {
            *flag = true;
        }
    }

    in_drop_impl = false;
    waiting_drop_brace = false;
    drop_brace_depth = 0;

    for idx in 0..tokens.len() {
        match &tokens[idx].kind {
            RustTokenKind::Ident(ident)
                if !in_use[idx] && ident == "impl" && !in_drop_impl && !waiting_drop_brace =>
            {
                if is_drop_impl_header(&tokens, idx) {
                    waiting_drop_brace = true;
                }
            }
            RustTokenKind::Punct('{') if !in_use[idx] => {
                if waiting_drop_brace {
                    waiting_drop_brace = false;
                    in_drop_impl = true;
                    drop_brace_depth = 1;
                } else if in_drop_impl {
                    drop_brace_depth += 1;
                }
            }
            RustTokenKind::Punct('}') if !in_use[idx] && in_drop_impl => {
                drop_brace_depth = drop_brace_depth.saturating_sub(1);
                if drop_brace_depth == 0 {
                    in_drop_impl = false;
                }
            }
            _ => {}
        }

        if in_use[idx] {
            continue;
        }

        let RustTokenKind::Ident(ident) = &tokens[idx].kind else {
            continue;
        };

        let is_colon_colon = |pos: usize| {
            tokens.get(pos).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':'))
                && tokens.get(pos + 1).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':'))
        };

        // `<mod_alias>::spawn`, `<mod_alias>::scope`, `<mod_alias>::Builder::new`
        if thread_mod_aliases.contains(ident)
            && is_colon_colon(idx + 1)
            && let Some(RustTokenKind::Ident(member)) = tokens.get(idx + 3).map(|t| &t.kind)
        {
            if member == "spawn" || (check_scope && member == "scope") {
                push_hit(tokens[idx].line_idx, in_drop_impl);
                continue;
            }
            if !allow_builder
                && member == "Builder"
                && is_colon_colon(idx + 4)
                && matches!(
                    tokens.get(idx + 6).map(|t| &t.kind),
                    Some(RustTokenKind::Ident(m)) if m == "new"
                )
            {
                push_hit(tokens[idx].line_idx, in_drop_impl);
                continue;
            }
        }

        let prev_is_qualifier = idx > 0
            && matches!(
                tokens[idx - 1].kind,
                RustTokenKind::Punct(':') | RustTokenKind::Punct('.')
            );
        let prev_is_self_qualifier = idx >= 3
            && matches!(&tokens[idx - 3].kind, RustTokenKind::Ident(s) if s == "self")
            && is_colon_colon(idx - 2);
        let prev_is_external_qualifier = prev_is_qualifier && !prev_is_self_qualifier;
        let prev_is_fn =
            idx > 0 && matches!(&tokens[idx - 1].kind, RustTokenKind::Ident(kw) if kw == "fn");

        // `<builder_alias>::new`
        if !allow_builder
            && !prev_is_external_qualifier
            && builder_aliases.contains(ident)
            && is_colon_colon(idx + 1)
            && matches!(
                tokens.get(idx + 3).map(|t| &t.kind),
                Some(RustTokenKind::Ident(m)) if m == "new"
            )
        {
            push_hit(tokens[idx].line_idx, in_drop_impl);
            continue;
        }

        // Direct call to aliased `spawn` / `scope` function: `<alias>(` or `<alias>::<...>`
        let followed_by_call = tokens.get(idx + 1).map(|t| &t.kind)
            == Some(&RustTokenKind::Punct('('))
            || (is_colon_colon(idx + 1)
                && tokens.get(idx + 3).map(|t| &t.kind) == Some(&RustTokenKind::Punct('<')));
        if !prev_is_external_qualifier
            && !prev_is_fn
            && followed_by_call
            && (spawn_fn_aliases.contains(ident)
                || (check_scope && scope_fn_aliases.contains(ident)))
        {
            push_hit(tokens[idx].line_idx, in_drop_impl);
        }
    }

    hits.sort_by_key(|h| h.line_no);
    hits
}

struct ThreadSpawnScan {
    matched_spawn: bool,
    outside_allowlist: Vec<String>,
    drop_impl_spawns: Vec<String>,
}

fn scan_raw_thread_spawns(
    rel: &str,
    cleaned_lines: &[(usize, String)],
    allowlisted: bool,
) -> ThreadSpawnScan {
    let hits = find_raw_thread_uses(cleaned_lines, false, false);
    let matched_spawn = !hits.is_empty();
    let mut outside_allowlist = Vec::new();
    let mut drop_impl_spawns = Vec::new();

    for hit in hits {
        if hit.in_drop_impl {
            drop_impl_spawns.push(format!(
                "{rel}:{}: `Drop` impl must never spawn raw OS threads: {}",
                hit.line_no, hit.snippet
            ));
        }
        if !allowlisted {
            outside_allowlist.push(format!(
                "{rel}:{}: unauthorized raw OS thread spawn outside PROD_THREAD_SPAWN_ALLOWLIST (use tokio::task::spawn_blocking or gateway-kit supervisor): {}",
                hit.line_no, hit.snippet
            ));
        }
    }

    ThreadSpawnScan {
        matched_spawn,
        outside_allowlist,
        drop_impl_spawns,
    }
}

#[test]
fn zero_production_fake_stub_or_inmemory_fallbacks() {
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
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);
        violations.extend(scan_fake_stub_inmemory(rel, &cleaned));
    }

    assert!(
        violations.is_empty(),
        "Production fake/stub/InMemory fallback violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn zero_ignored_serde_fields_dual_parsers_and_duplicate_validators() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let mut violations = Vec::new();

    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);
        violations.extend(scan_ignored_serde_fields(rel, &cleaned));
        violations.extend(scan_dual_parsers_and_duplicate_validators(rel, &cleaned));
    }

    assert!(
        violations.is_empty(),
        "Serde ignored-field / dual-parser / duplicate-validator violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn production_raw_thread_spawn_allowlist_and_drop_guard() {
    let root = workspace_root();
    let files = collect_production_rs_files(&root);
    let allowlist: BTreeSet<&str> = PROD_THREAD_SPAWN_ALLOWLIST.iter().copied().collect();
    assert_eq!(
        allowlist.len(),
        PROD_THREAD_SPAWN_ALLOWLIST.len(),
        "PROD_THREAD_SPAWN_ALLOWLIST contains duplicate entries"
    );

    let mut seen_allowlisted = BTreeSet::new();
    let mut violations = Vec::new();

    for (rel, path) in &files {
        // Benchmark harness (`apps/bench/`) is excluded, matching the 620-LOC production budget.
        if rel.starts_with("apps/bench/") {
            continue;
        }
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);
        let allowlisted = allowlist.contains(rel.as_str());
        let scan = scan_raw_thread_spawns(rel, &cleaned, allowlisted);
        if allowlisted && scan.matched_spawn {
            seen_allowlisted.insert(rel.as_str());
        }
        violations.extend(scan.drop_impl_spawns);
        violations.extend(scan.outside_allowlist);
    }

    for &entry in PROD_THREAD_SPAWN_ALLOWLIST {
        if !seen_allowlisted.contains(entry) {
            violations.push(format!(
                "stale PROD_THREAD_SPAWN_ALLOWLIST entry `{entry}` has no production raw thread spawn — remove it"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Production raw OS thread spawn violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn meta_guard_detectors_catch_synthetic_violations_and_ignore_comments_and_tests() {
    // 1. Fake/stub/InMemory detector
    let fake_sample = r#"
        // InMemoryBranchBackend and "recorded_standalone" in comments are ignored.
        pub struct InMemoryFooBackend;
        pub struct InMemoryBarStore;
        pub struct InMemoryBazState;
        pub struct NoopGsiRecordSink;
        pub struct RecordedApprovalCommand;
        const M1: &str = "recorded_standalone";
        const M2: &str = "recorded_approval";
        const M3: &str = "standalone_headless";
        #[cfg(test)]
        pub struct InMemoryTestOnlyBackend;
    "#;
    let fake_cleaned = strip_rust_comments(&extract_production_lines(fake_sample));
    let fake_hits = scan_fake_stub_inmemory("apps/demo/src/lib.rs", &fake_cleaned);
    assert_eq!(fake_hits.len(), 8, "unexpected fake hits: {fake_hits:?}");

    // 3A. Ignored serde Deserialize field detector
    let serde_sample = r#"
        #[derive(Debug, Clone, Deserialize)]
        #[serde(rename_all = "camelCase")]
        pub struct BadReq {
            pub bucket: String,
            pub _as_of_ms: Option<u64>,
            pub(crate) _branch: Option<String>,
        }

        #[derive(
            Debug,
            serde::Deserialize,
        )]
        struct SingleLineBad { pub _stale: u32 }

        // Non-Deserialize RAII guard structs MUST be allowed.
        pub struct LeaseGuard {
            pub _lease: Box<dyn Send>,
        }
    "#;
    let serde_cleaned = strip_rust_comments(&extract_production_lines(serde_sample));
    let serde_hits = scan_ignored_serde_fields("apps/demo/src/api.rs", &serde_cleaned);
    assert_eq!(serde_hits.len(), 3, "unexpected serde hits: {serde_hits:?}");

    // 3B. Dual parser & duplicate validator detector
    let dup_sample = r#"
        fn extract_dual_field() {}
        fn validate_segment_id(s: &str) {}
        pub(crate) fn validate_bucket_name(s: &str) {}
        pub fn validate_object_key(s: &str) {}
        // Calling canonical validators is fine:
        fn ok(s: &str) { let _ = contracts::validation::validate_bucket_name(s); }
    "#;
    let dup_cleaned = strip_rust_comments(&extract_production_lines(dup_sample));
    let dup_hits = scan_dual_parsers_and_duplicate_validators("apps/demo/src/val.rs", &dup_cleaned);
    assert_eq!(dup_hits.len(), 4, "unexpected dup hits: {dup_hits:?}");
    let ssot_hits = scan_dual_parsers_and_duplicate_validators(VALIDATION_SSOT_PATH, &dup_cleaned);
    assert_eq!(
        ssot_hits.len(),
        1,
        "only extract_dual_field should fail in validation SSOT: {ssot_hits:?}"
    );

    // 4. Raw OS thread spawn & Drop-impl detector
    let thread_sample = r#"
        // std::thread::spawn(|| {}) in comments is ignored.
        use std::thread::spawn;
        fn handler() {
            let _ = std::thread::spawn(|| {});
            let _ = thread::Builder::new().spawn(|| {});
        }
        impl Drop for BadDrop {
            fn drop(&mut self) {
                let _ = std::thread::spawn(|| {});
            }
        }
        #[cfg(test)]
        fn ok_in_test() { let _ = std::thread::spawn(|| {}); }
    "#;
    let thread_cleaned = strip_rust_comments(&extract_production_lines(thread_sample));
    let scan = scan_raw_thread_spawns("apps/demo/src/handler.rs", &thread_cleaned, false);
    assert!(scan.matched_spawn);
    assert_eq!(
        scan.outside_allowlist.len(),
        4,
        "unexpected outside_allowlist: {:?}",
        scan.outside_allowlist
    );
    assert_eq!(
        scan.drop_impl_spawns.len(),
        1,
        "unexpected drop_impl_spawns: {:?}",
        scan.drop_impl_spawns
    );

    // 5. D3: Aliased & multiline `std::thread` imports/invocations (negative + positive).
    let aliased_thread_sample = r#"
        use std::thread::{self as worker};
        use std::thread::{
            spawn as launch,
            Builder as ThreadBuilder,
        };
        use std::thread as os_thr;
        fn handler() {
            let _ = worker::spawn(|| {});
            let _ = launch(|| {});
            let _ = ThreadBuilder::new().spawn(|| {});
            let _ = os_thr::Builder::new();
        }
        impl Drop for AliasedBadDrop {
            fn drop(&mut self) {
                let _ = worker::spawn(|| {});
                let _ = launch(|| {});
            }
        }
    "#;
    let aliased_cleaned = strip_rust_comments(&extract_production_lines(aliased_thread_sample));
    let aliased_scan = scan_raw_thread_spawns("apps/demo/src/alias.rs", &aliased_cleaned, false);
    assert!(aliased_scan.matched_spawn);
    assert_eq!(
        aliased_scan.outside_allowlist.len(),
        8,
        "D3 regression: expected aliased thread imports & calls to be caught: {:?}",
        aliased_scan.outside_allowlist
    );
    assert_eq!(
        aliased_scan.drop_impl_spawns.len(),
        2,
        "D3 regression: expected aliased spawns inside Drop to be caught: {:?}",
        aliased_scan.drop_impl_spawns
    );

    // Positive D3: aliasing `std::thread` solely for `current()` / `sleep()` is not a spawn.
    let benign_thread_alias = r#"
        // use std::thread::{self as worker}; worker::spawn(|| {});
        const DOC: &str = "use std::thread::{self as worker}; worker::spawn(|| {});";
        use std::thread::{self as worker};
        fn ok_sleep() {
            let _ = worker::current();
            worker::sleep(std::time::Duration::from_millis(1));
        }
    "#;
    let benign_cleaned = strip_rust_comments(&extract_production_lines(benign_thread_alias));
    let benign_scan = scan_raw_thread_spawns("apps/demo/src/benign.rs", &benign_cleaned, false);
    assert!(
        !benign_scan.matched_spawn && benign_scan.outside_allowlist.is_empty(),
        "D3 false positive on benign std::thread alias: {:?}",
        benign_scan.outside_allowlist
    );

    // Chained `use` alias (`use std::thread as worker; use self::worker::spawn as launch;`)
    // and module-scope glob (`use std::thread::*;`) in an allowlisted file with Drop::drop spawn.
    let chained_thread_sample = r#"
        use std::thread as worker;
        use self::worker::spawn as launch;
        fn handler() {
            let _ = launch(|| {});
        }
        impl Drop for ChainedBadDrop {
            fn drop(&mut self) {
                let _ = launch(|| {});
            }
        }
    "#;
    let chained_cleaned = strip_rust_comments(&extract_production_lines(chained_thread_sample));
    let chained_scan = scan_raw_thread_spawns("apps/demo/src/chained.rs", &chained_cleaned, false);
    assert!(chained_scan.matched_spawn);
    assert_eq!(
        chained_scan.outside_allowlist.len(),
        3,
        "D3 regression: chained `use self::worker::spawn as launch` and calls must be caught: {:?}",
        chained_scan.outside_allowlist
    );
    assert_eq!(
        chained_scan.drop_impl_spawns.len(),
        1,
        "D3 regression: chained `launch(...)` inside Drop::drop must be caught: {:?}",
        chained_scan.drop_impl_spawns
    );

    let glob_allowlisted_drop = r#"
        use std::thread::*;
        impl Drop for AllowlistedGlobDrop {
            fn drop(&mut self) {
                let _ = spawn(|| {});
                let _ = Builder::new();
            }
        }
    "#;
    let glob_cleaned = strip_rust_comments(&extract_production_lines(glob_allowlisted_drop));
    let glob_scan = scan_raw_thread_spawns("apps/demo/src/allowlisted.rs", &glob_cleaned, true);
    assert!(glob_scan.outside_allowlist.is_empty());
    assert_eq!(
        glob_scan.drop_impl_spawns.len(),
        2,
        "D3 regression: module-scope `use std::thread::*;` must bind `spawn`/`Builder` for Drop::drop in allowlisted files: {:?}",
        glob_scan.drop_impl_spawns
    );

    // 6. D4: Direct, `where Self:`, transitive, aliased, and unrelated same-named supertraits.
    let direct_super = r#"
        pub trait TableScanPort: Send + Sync { fn scan(&self); }
        pub trait TablePort: TableScanPort + Send + Sync { fn get_item(&self); }
    "#;
    let direct_hits = scan_table_port_no_scan(
        TABLE_PORTS_REL,
        &strip_rust_comments(&extract_production_lines(direct_super)),
    );
    assert!(
        direct_hits.iter().any(|v| v.contains("TableScanPort")),
        "D4 regression: direct `TablePort: TableScanPort` must be caught: {direct_hits:?}"
    );

    let where_super = r#"
        pub trait TableScanPort: Send + Sync { fn scan(&self); }
        pub trait TablePort: Send + Sync
        where
            Self: contracts::table::ports::TableScanPort,
        {
            fn get_item(&self);
        }
    "#;
    let where_hits = scan_table_port_no_scan(
        TABLE_PORTS_REL,
        &strip_rust_comments(&extract_production_lines(where_super)),
    );
    assert!(
        where_hits.iter().any(|v| v.contains("TableScanPort")),
        "D4 regression: `where Self: TableScanPort` must be caught: {where_hits:?}"
    );

    let transitive_super = r#"
        pub trait TableScanPort: Send + Sync { fn scan(&self); }
        pub trait ScanAlias: TableScanPort {}
        pub trait MidPort: ScanAlias + Send {}
        pub trait TablePort: MidPort + Sync { fn get_item(&self); }
    "#;
    let transitive_hits = scan_table_port_no_scan(
        TABLE_PORTS_REL,
        &strip_rust_comments(&extract_production_lines(transitive_super)),
    );
    assert!(
        transitive_hits.iter().any(|v| {
            v.contains("contracts::table::ports::TablePort -> contracts::table::ports::MidPort -> contracts::table::ports::ScanAlias -> contracts::table::ports::TableScanPort")
        }),
        "D4 regression: transitive supertrait bypass must be caught: {transitive_hits:?}"
    );

    let aliased_super = r#"
        use self::TableScanPort as ScanCapability;
        pub trait TableScanPort: Send + Sync { fn scan(&self); }
        pub trait TablePort: ScanCapability { fn get_item(&self); }
    "#;
    let aliased_hits = scan_table_port_no_scan(
        TABLE_PORTS_REL,
        &strip_rust_comments(&extract_production_lines(aliased_super)),
    );
    assert!(
        aliased_hits.iter().any(|v| {
            v.contains(
                "contracts::table::ports::TablePort -> contracts::table::ports::TableScanPort",
            )
        }),
        "D4 regression: aliased supertrait `use self::TableScanPort as ScanCapability; trait TablePort: ScanCapability` must be caught: {aliased_hits:?}"
    );

    // Unrelated same-named traits in different modules must NOT be conflated with
    // `contracts::table::ports::TableScanPort`.
    let unrelated_same_name = r#"
        mod other_domain {
            pub trait TableScanPort {}
            pub trait LocalHelper: TableScanPort {}
        }
        use self::other_domain::LocalHelper;
        pub trait TableScanPort: Send + Sync { fn scan(&self); }
        pub trait TablePort: LocalHelper { fn get_item(&self); }
    "#;
    let unrelated_hits = scan_table_port_no_scan(
        TABLE_PORTS_REL,
        &strip_rust_comments(&extract_production_lines(unrelated_same_name)),
    );
    assert!(
        unrelated_hits.is_empty(),
        "D4 regression: unrelated same-named `other_domain::TableScanPort` must NOT conflate with `contracts::table::ports::TableScanPort`: {unrelated_hits:?}"
    );

    let clean_ports = r#"
        // trait TablePort: TableScanPort {}
        const DOC: &str = "trait TablePort: TableScanPort {}";
        pub trait TablePort: Send + Sync { fn get_item(&self); }
        pub trait TableScanPort: Send + Sync { fn scan(&self); }
    "#;
    let clean_hits = scan_table_port_no_scan(
        TABLE_PORTS_REL,
        &strip_rust_comments(&extract_production_lines(clean_ports)),
    );
    assert!(
        clean_hits.is_empty(),
        "D4 false positive on clean TablePort/TableScanPort: {clean_hits:?}"
    );

    // Duplicate `#[cfg(...)]` aliases and self-referential/cyclic `use` aliases must terminate
    // cleanly without oscillating or growing unboundedly, while still catching aliased bounds.
    let cyclic_and_cfg_aliases = r#"
        #[cfg(unix)]
        use self::TableScanPort as ScanCap;
        #[cfg(not(unix))]
        use other::Fallback as ScanCap;
        use self::foo::bar as foo;
        use a::x as b;
        use b::y as a;
        pub trait TableScanPort: Send + Sync { fn scan(&self); }
        pub trait TablePort: ScanCap { fn get_item(&self); }
    "#;
    let cyclic_hits = scan_table_port_no_scan(
        TABLE_PORTS_REL,
        &strip_rust_comments(&extract_production_lines(cyclic_and_cfg_aliases)),
    );
    assert!(
        cyclic_hits.iter().any(|v| {
            v.contains(
                "contracts::table::ports::TablePort -> contracts::table::ports::TableScanPort",
            )
        }),
        "D4 regression: duplicate cfg/cyclic aliases must terminate and still catch aliased TableScanPort: {cyclic_hits:?}"
    );
}

// ---------------------------------------------------------------------------
// Wave 18 — Permanent Constitutional Lockdown Meta-Guards (Item 18-10)
// ---------------------------------------------------------------------------

/// The root guide links to the canonical documents. The skills and PR template
/// independently carry the constitutional laws and Hard-Cut Gate markers.
const CONSTITUTIONAL_DOC_MARKERS: &[(&str, &[&str])] = &[
    (
        "AGENTS.md",
        &[
            "](.agents/skills/gamja-architecture/SKILL.md)",
            "](.github/pull_request_template.md)",
            "](.agents/skills/github-flow/SKILL.md)",
            "](tools/ci/README.md)",
        ],
    ),
    (
        ".agents/skills/gamja-architecture/SKILL.md",
        &[
            "## 5. Structural Hard-Cut & Anti-Regression Constitution",
            "Law 1",
            "Law 2",
            "Law 3",
            "Law 4",
            "TableScanPort",
            "KvDurabilityPort",
            "Exact Zero Residual",
        ],
    ),
    (
        ".agents/skills/github-flow/SKILL.md",
        &[
            "Hard-Cut, SSOT & Storage Invariant Gate (Zero Legacy Residue)",
            "4 Constitutional Laws",
        ],
    ),
    (
        ".github/pull_request_template.md",
        &[
            "### Hard-Cut, SSOT & Storage Invariant Gate (Zero Legacy Residue)",
            "Zero Additive Layering / Dual-Backend Residue",
            "Capability Sealing & SSOT Reuse",
            "Multi-Shard (`K >= 4`), Failover & Zero-Residual Proof",
        ],
    ),
];

/// Narrow allowlist for symbolic/duration enum shorthand `#[serde(alias = "...")]` attributes
/// (NOT legacy field-rename compat shims). Every allowlisted file may use ONLY the exact
/// enumerated shorthand literals listed here.
const SERDE_ALIAS_ENUM_SHORTHAND_ALLOWLIST: &[(&str, &[&str])] = &[
    (
        "crates/autopilot/src/decision/rules/eval.rs",
        &[">=", ">", "<=", "<", "=="],
    ),
    ("crates/contracts/src/ops/telemetry.rs", &["1m", "5m", "1h"]),
];

/// Extract all double-quoted string literal contents from a single line of Rust code
/// (handling standard `"..."` with backslash escapes and raw `r#"..."#` / `br#"..."#` forms).
fn extract_quoted_string_literals(line: &str) -> Vec<String> {
    let bytes = line.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = 0;

    while i < len {
        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#
        let is_raw_start = (bytes[i] == b'r'
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
            || (bytes[i] == b'b'
                && i + 1 < len
                && bytes[i + 1] == b'r'
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'));
        if is_raw_start {
            let mut j = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                let start = j + 1;
                let mut k = start;
                let mut closed = false;
                while k < len {
                    if bytes[k] == b'"' {
                        let mut h = 0usize;
                        while h < hashes && k + 1 + h < len && bytes[k + 1 + h] == b'#' {
                            h += 1;
                        }
                        if h == hashes {
                            out.push(line[start..k].to_owned());
                            i = k + 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    k += 1;
                }
                if closed {
                    continue;
                }
                break;
            }
        }

        if bytes[i] == b'"' {
            let start = i + 1;
            let mut k = start;
            let mut val = String::new();
            while k < len {
                if bytes[k] == b'\\' && k + 1 < len {
                    val.push(bytes[k] as char);
                    val.push(bytes[k + 1] as char);
                    k += 2;
                    continue;
                }
                if bytes[k] == b'"' {
                    out.push(val);
                    i = k + 1;
                    break;
                }
                val.push(bytes[k] as char);
                k += 1;
            }
            if k >= len {
                break;
            }
            continue;
        }
        i += 1;
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RustTokenKind {
    Ident(String),
    StringLit(String),
    Punct(char),
}

pub(super) struct RustToken {
    pub(super) kind: RustTokenKind,
    pub(super) line_idx: usize,
}

/// Tokenize comment-stripped Rust lines into identifiers, string literals, and punctuation
/// while preserving multiline and raw string literal state across line boundaries and always
/// advancing on UTF-8 character boundaries.
pub(super) fn tokenize_rust_lines(cleaned_lines: &[(usize, String)]) -> Vec<RustToken> {
    enum LitState {
        Code,
        NormalString {
            start_line_idx: usize,
            value: String,
        },
        RawString {
            start_line_idx: usize,
            hashes: usize,
            value: String,
        },
    }

    let mut tokens = Vec::new();
    let mut state = LitState::Code;

    for (line_idx, (_, code)) in cleaned_lines.iter().enumerate() {
        match &mut state {
            LitState::NormalString {
                start_line_idx,
                value,
            } if *start_line_idx != line_idx => value.push('\n'),
            LitState::RawString {
                start_line_idx,
                value,
                ..
            } if *start_line_idx != line_idx => value.push('\n'),
            _ => {}
        }

        let bytes = code.as_bytes();
        let len = bytes.len();
        let mut i = 0usize;

        while i < len {
            match &mut state {
                LitState::RawString {
                    start_line_idx,
                    hashes,
                    value,
                } => {
                    let ch = code[i..].chars().next().unwrap_or('\0');
                    i += ch.len_utf8();
                    if ch == '"'
                        && i + *hashes <= len
                        && bytes[i..i + *hashes].iter().all(|&b| b == b'#')
                    {
                        i += *hashes;
                        let lit_line = *start_line_idx;
                        let lit_val = std::mem::take(value);
                        tokens.push(RustToken {
                            kind: RustTokenKind::StringLit(lit_val),
                            line_idx: lit_line,
                        });
                        state = LitState::Code;
                    } else {
                        value.push(ch);
                    }
                    continue;
                }
                LitState::NormalString {
                    start_line_idx,
                    value,
                } => {
                    let ch = code[i..].chars().next().unwrap_or('\0');
                    i += ch.len_utf8();
                    if ch == '\\' {
                        if i < len {
                            let next = code[i..].chars().next().unwrap_or('\0');
                            i += next.len_utf8();
                            value.push('\\');
                            value.push(next);
                        }
                    } else if ch == '"' {
                        let lit_line = *start_line_idx;
                        let lit_val = std::mem::take(value);
                        tokens.push(RustToken {
                            kind: RustTokenKind::StringLit(lit_val),
                            line_idx: lit_line,
                        });
                        state = LitState::Code;
                    } else {
                        value.push(ch);
                    }
                    continue;
                }
                LitState::Code => {}
            }

            let ch = code[i..].chars().next().unwrap_or('\0');
            if ch.is_whitespace() {
                i += ch.len_utf8();
                continue;
            }

            if let Some((prefix_len, hashes)) = super::detect_raw_string_start(bytes, i) {
                i += prefix_len;
                state = LitState::RawString {
                    start_line_idx: line_idx,
                    hashes,
                    value: String::new(),
                };
                continue;
            }

            if (bytes[i] == b'b' || bytes[i] == b'c')
                && i + 1 < len
                && bytes[i + 1] == b'"'
                && (i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_'))
            {
                i += 2;
                state = LitState::NormalString {
                    start_line_idx: line_idx,
                    value: String::new(),
                };
                continue;
            }

            if bytes[i] == b'"' {
                i += 1;
                state = LitState::NormalString {
                    start_line_idx: line_idx,
                    value: String::new(),
                };
                continue;
            }

            if let Some(char_len) = super::detect_char_literal_len(code, i) {
                i += char_len;
                continue;
            }

            if bytes[i] == b'r'
                && i + 1 < len
                && bytes[i + 1] == b'#'
                && code[i + 2..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_alphabetic() || c == '_')
            {
                i += 2;
                let start = i;
                while i < len {
                    let c = code[i..].chars().next().unwrap_or('\0');
                    if c.is_alphanumeric() || c == '_' {
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                tokens.push(RustToken {
                    kind: RustTokenKind::Ident(code[start..i].to_owned()),
                    line_idx,
                });
                continue;
            }

            if ch.is_alphabetic() || ch == '_' {
                let start = i;
                i += ch.len_utf8();
                while i < len {
                    let c = code[i..].chars().next().unwrap_or('\0');
                    if c.is_alphanumeric() || c == '_' {
                        i += c.len_utf8();
                    } else {
                        break;
                    }
                }
                tokens.push(RustToken {
                    kind: RustTokenKind::Ident(code[start..i].to_owned()),
                    line_idx,
                });
                continue;
            }

            tokens.push(RustToken {
                kind: RustTokenKind::Punct(ch),
                line_idx,
            });
            i += ch.len_utf8();
        }
    }

    tokens
}

/// Find all `alias = ...` entries inside any `#[serde(...)]` attribute (single-line or multiline,
/// including split attribute openers and split assignments, regardless of option order or
/// whitespace). Returns `(line_no, trimmed_line, extracted_literal)`.
fn extract_serde_aliases(
    cleaned_lines: &[(usize, String)],
) -> Vec<(usize, String, Option<String>)> {
    let tokens = tokenize_rust_lines(cleaned_lines);
    let mut hits = Vec::new();
    let mut idx = 0usize;

    while idx < tokens.len() {
        if matches!(tokens[idx].kind, RustTokenKind::Punct('#')) {
            let mut cursor = idx + 1;
            if cursor < tokens.len() && matches!(tokens[cursor].kind, RustTokenKind::Punct('!')) {
                cursor += 1;
            }
            if cursor + 2 < tokens.len()
                && matches!(tokens[cursor].kind, RustTokenKind::Punct('['))
                && matches!(&tokens[cursor + 1].kind, RustTokenKind::Ident(id) if id == "serde")
                && matches!(tokens[cursor + 2].kind, RustTokenKind::Punct('('))
            {
                let mut depth = 1usize;
                let mut k = cursor + 3;
                while k < tokens.len() && depth > 0 {
                    match &tokens[k].kind {
                        RustTokenKind::Punct('(') => {
                            depth += 1;
                            k += 1;
                        }
                        RustTokenKind::Punct(')') => {
                            depth -= 1;
                            k += 1;
                        }
                        RustTokenKind::Ident(id)
                            if depth == 1
                                && id == "alias"
                                && k + 1 < tokens.len()
                                && matches!(tokens[k + 1].kind, RustTokenKind::Punct('=')) =>
                        {
                            let (line_no, ref code) = cleaned_lines[tokens[k].line_idx];
                            let literal = match tokens.get(k + 2).map(|t| &t.kind) {
                                Some(RustTokenKind::StringLit(val)) => {
                                    k += 3;
                                    Some(val.clone())
                                }
                                _ => {
                                    k += 2;
                                    None
                                }
                            };
                            hits.push((line_no, code.trim().to_owned(), literal));
                        }
                        _ => {
                            k += 1;
                        }
                    }
                }
                idx = k;
                continue;
            }
        }
        idx += 1;
    }

    hits
}

/// Return true if a string literal contains a forbidden `"__*"` reserved-sentinel key
/// (allowing only AWS DynamoDB/SQS/IdP wire `"__type"` and `id-vault`'s canonical `SYSTEM_TENANT`).
fn is_forbidden_dunder_sentinel(rel: &str, literal: &str) -> bool {
    // Allow AWS wire `"__type"` standalone or inside static JSON error templates.
    if literal == "__type" {
        return false;
    }
    if let Some(rest) = literal.strip_prefix("{\"__type\":") {
        return rest.contains("\"__");
    }
    // Canonical Wave 13B envelope-encryption DEK tenant identifier in `crates/id-vault/src/tables.rs`.
    if rel == "crates/id-vault/src/tables.rs" && literal == "__system__" {
        return false;
    }
    // Any `"__<ident>..."` sentinel constant (length > 2) is forbidden.
    // Exact 2-byte prefix `"__"` is permitted for fail-closed engine validators (`starts_with("__")`).
    if literal.starts_with("__")
        && literal.len() > 2
        && literal
            .as_bytes()
            .get(2)
            .is_some_and(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    false
}

const BANNED_LOCAL_TRANSPORT: &str = concat!("Local", "Transport");
const BANNED_SLAB_META_WAL: &str = concat!("slab_meta", ".wal");
const BANNED_OVERLAY_WAL: &str = concat!(".overlay", ".wal");
const BANNED_OFFLINE_POOL: &str = concat!("Offline", "Pool");
const TABLE_PORTS_REL: &str = "crates/contracts/src/table/ports.rs";

/// Scan a production Rust file for Wave 18 Phase 1 banned legacy residue:
/// - legacy external slab transport, external meta-WAL, and external overlay-WAL sidecars
/// - `#[serde(alias` compat shims (outside exact enum shorthand allowlist)
/// - `"__*"` reserved-sentinel key constants (except AWS wire `"__type"` & `id-vault` `SYSTEM_TENANT`)
fn scan_wave18_legacy_residue(rel: &str, cleaned_lines: &[(usize, String)]) -> (Vec<String>, bool) {
    let mut violations = Vec::new();
    let mut matched_serde_allowlist = false;
    let allowed_aliases = SERDE_ALIAS_ENUM_SHORTHAND_ALLOWLIST
        .iter()
        .find(|(path, _)| *path == rel)
        .map(|(_, aliases)| *aliases);

    for (line_no, code) in cleaned_lines {
        if code.trim().is_empty() {
            continue;
        }
        let masked = mask_rust_string_literals(code);
        for ident in rust_identifiers(&masked) {
            if ident == BANNED_LOCAL_TRANSPORT {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `{BANNED_LOCAL_TRANSPORT}` reference (Law 1 — embedded `BlockTransport` only)"
                ));
            }
        }
        for lit in extract_quoted_string_literals(code) {
            if lit.contains(BANNED_SLAB_META_WAL) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `{BANNED_SLAB_META_WAL}` sidecar reference (Law 1 — embedded `RingLane::MetaWal` only)"
                ));
            }
            if lit.contains(BANNED_OVERLAY_WAL) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `{BANNED_OVERLAY_WAL}` sidecar reference (Law 1 — embedded `RingLane::OverlayWal` only)"
                ));
            }
            if is_forbidden_dunder_sentinel(rel, &lit) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden `\"__*\"` reserved-sentinel constant `\"{lit}\"` (Law 3 — use dedicated typed schema/field)"
                ));
            }
        }
    }
    for (line_no, snippet, alias_val) in extract_serde_aliases(cleaned_lines) {
        let permitted = allowed_aliases
            .is_some_and(|allowed| alias_val.as_deref().is_some_and(|v| allowed.contains(&v)));
        if permitted {
            matched_serde_allowlist = true;
        } else {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `#[serde(... alias = ...)]` compat shim `{snippet}` (Law 1 — delete legacy aliases in the same PR)"
            ));
        }
    }
    (violations, matched_serde_allowlist)
}

pub(super) const TABLE_SCAN_PORT_ID: &str = "contracts::table::ports::TableScanPort";
pub(super) const TABLE_PORT_ID: &str = "contracts::table::ports::TablePort";

#[derive(Debug, Clone)]
pub(super) struct TraitDefInfo {
    /// Canonical trait identity, e.g. `contracts::table::ports::TablePort`.
    pub(super) id: String,
    pub(super) line_no: usize,
    /// Resolved canonical supertrait identities (with module imports/aliases applied).
    pub(super) supertraits: Vec<String>,
    pub(super) has_fn_scan: bool,
}

#[derive(Debug, Default)]
pub(super) struct TraitGraph {
    pub(super) defs: Vec<TraitDefInfo>,
    /// Canonical re-export / import alias map (`crate::mod::Alias -> target::canonical::Path`).
    reexports: std::collections::BTreeMap<String, String>,
}

fn file_rel_to_module_path(rel: &str) -> Vec<String> {
    let parts: Vec<&str> = rel.split('/').collect();
    let (crate_name, sub_parts): (String, &[&str]) = if (parts.first() == Some(&"crates")
        || parts.first() == Some(&"apps"))
        && parts.len() >= 4
        && parts[2] == "src"
    {
        (parts[1].replace('-', "_"), &parts[3..])
    } else {
        return parts
            .iter()
            .map(|p| p.strip_suffix(".rs").unwrap_or(p).replace('-', "_"))
            .collect();
    };

    let mut out = vec![crate_name];
    for (idx, part) in sub_parts.iter().enumerate() {
        let is_last = idx + 1 == sub_parts.len();
        if is_last {
            let stem = part.strip_suffix(".rs").unwrap_or(part);
            if !matches!(stem, "lib" | "main" | "mod") {
                out.push(stem.to_owned());
            }
        } else {
            out.push((*part).to_owned());
        }
    }
    out
}

fn extract_bound_trait_paths(tokens: &[RustToken], out: &mut Vec<Vec<String>>) {
    let mut start = 0usize;
    let mut angle = 0usize;
    let mut paren = 0usize;
    let mut bracket = 0usize;
    let mut slices = Vec::new();
    for (idx, tok) in tokens.iter().enumerate() {
        match tok.kind {
            RustTokenKind::Punct('<') => angle += 1,
            RustTokenKind::Punct('>') => angle = angle.saturating_sub(1),
            RustTokenKind::Punct('(') => paren += 1,
            RustTokenKind::Punct(')') => paren = paren.saturating_sub(1),
            RustTokenKind::Punct('[') => bracket += 1,
            RustTokenKind::Punct(']') => bracket = bracket.saturating_sub(1),
            RustTokenKind::Punct('+') if angle == 0 && paren == 0 && bracket == 0 => {
                if start < idx {
                    slices.push(&tokens[start..idx]);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < tokens.len() {
        slices.push(&tokens[start..]);
    }

    for bound in slices {
        let mut i = 0usize;
        // Skip leading `?`, `~`, `const`, `async`, `for<...>`, lifetimes `'a`.
        while i < bound.len() {
            match &bound[i].kind {
                RustTokenKind::Punct('?') | RustTokenKind::Punct('~') => i += 1,
                RustTokenKind::Punct('\'') => {
                    i += 1;
                    if matches!(bound.get(i).map(|t| &t.kind), Some(RustTokenKind::Ident(_))) {
                        i += 1;
                    }
                }
                RustTokenKind::Ident(kw) if kw == "const" || kw == "async" || kw == "dyn" => {
                    i += 1;
                }
                RustTokenKind::Ident(kw)
                    if kw == "for"
                        && bound.get(i + 1).map(|t| &t.kind)
                            == Some(&RustTokenKind::Punct('<')) =>
                {
                    if let Some(close) = find_matching_punct(bound, i + 1, '<', '>') {
                        i = close + 1;
                    } else {
                        break;
                    }
                }
                RustTokenKind::Punct(':')
                    if bound.get(i + 1).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':')) =>
                {
                    i += 2;
                }
                _ => break,
            }
        }
        // Read full path segments `a::b::TraitName`.
        let mut segs: Vec<String> = Vec::new();
        while i < bound.len() {
            if let RustTokenKind::Ident(seg) = &bound[i].kind {
                segs.push(seg.clone());
                i += 1;
                if bound.get(i).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':'))
                    && bound.get(i + 1).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':'))
                {
                    i += 2;
                    continue;
                }
            }
            break;
        }
        if !segs.is_empty() {
            out.push(segs);
        }
    }
}

const MAX_IMPORT_PASSES: usize = 16;
const MAX_RESOLVED_PATH_SEGS: usize = 32;
const MAX_ALIAS_TARGETS: usize = 8;

fn resolve_path_candidates(
    cur_mod: &[String],
    segs: &[String],
    imports: &std::collections::BTreeMap<String, Vec<Vec<String>>>,
    skip_alias: Option<&str>,
) -> Vec<Vec<String>> {
    if segs.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Vec<String>> = Vec::new();
    let mut push_unique = |cand: Vec<String>| {
        if !cand.is_empty() && cand.len() <= MAX_RESOLVED_PATH_SEGS && !results.contains(&cand) {
            results.push(cand);
        }
    };

    match segs[0].as_str() {
        "crate" => {
            let mut out = Vec::with_capacity(segs.len());
            if let Some(root) = cur_mod.first() {
                out.push(root.clone());
            }
            out.extend(segs[1..].iter().cloned());
            push_unique(out);
        }
        "self" => {
            let rest = &segs[1..];
            let mut matched_alias = false;
            if let Some(first) = rest.first()
                && skip_alias != Some(first.as_str())
                && let Some(targets) = imports.get(first)
            {
                for target in targets {
                    let mut out = target.clone();
                    out.extend(rest[1..].iter().cloned());
                    push_unique(out);
                    matched_alias = true;
                }
            }
            if !matched_alias {
                let mut out = cur_mod.to_vec();
                out.extend(rest.iter().cloned());
                push_unique(out);
            }
        }
        "super" => {
            let mut up = 0usize;
            while segs.get(up).is_some_and(|s| s == "super") {
                up += 1;
            }
            let keep = cur_mod.len().saturating_sub(up).max(1);
            let mut out = cur_mod[..keep].to_vec();
            out.extend(segs[up..].iter().cloned());
            push_unique(out);
        }
        first => {
            if skip_alias != Some(first)
                && let Some(targets) = imports.get(first)
            {
                for target in targets {
                    let mut out = target.clone();
                    out.extend(segs[1..].iter().cloned());
                    push_unique(out);
                }
            } else if segs.len() == 1 {
                let mut out = cur_mod.to_vec();
                out.push(first.to_owned());
                push_unique(out);
            } else {
                push_unique(segs.to_vec());
            }
        }
    }
    results
}

impl TraitGraph {
    /// Parse trait definitions, module-scoped `use` aliases, and supertrait bounds from a file
    /// and register them into this graph with canonical module-qualified trait identities.
    pub(super) fn add_file(&mut self, rel: &str, cleaned_lines: &[(usize, String)]) {
        let tokens = tokenize_rust_lines(cleaned_lines);
        let base_mod = file_rel_to_module_path(rel);

        struct RawTraitDef {
            module_path: Vec<String>,
            name: String,
            line_no: usize,
            raw_supertraits: Vec<Vec<String>>,
            has_fn_scan: bool,
        }

        // Per-module collected `use` entries: module_path -> Vec<(raw_path, alias)>
        let mut mod_uses: std::collections::BTreeMap<Vec<String>, Vec<(Vec<String>, String)>> =
            std::collections::BTreeMap::new();
        let mut raw_defs: Vec<RawTraitDef> = Vec::new();

        // Track inline `mod <name> { ... }` blocks by brace depth.
        let mut inline_mods: Vec<(String, usize)> = Vec::new();
        let mut brace_depth = 0usize;
        let mut i = 0usize;

        while i < tokens.len() {
            let cur_mod = || -> Vec<String> {
                let mut m = base_mod.clone();
                for (name, _) in &inline_mods {
                    m.push(name.clone());
                }
                m
            };

            // Track inline `mod <name> {`
            if matches!(&tokens[i].kind, RustTokenKind::Ident(kw) if kw == "mod")
                && !matches!(
                    tokens.get(i.wrapping_sub(1)).map(|t| &t.kind),
                    Some(RustTokenKind::Punct(':') | RustTokenKind::Punct('.'))
                )
                && let Some(RustTokenKind::Ident(mod_name)) = tokens.get(i + 1).map(|t| &t.kind)
                && tokens.get(i + 2).map(|t| &t.kind) == Some(&RustTokenKind::Punct('{'))
            {
                inline_mods.push((mod_name.clone(), brace_depth));
                brace_depth += 1;
                i += 3;
                continue;
            }

            // Collect `use ...;` statements at module scope (same brace depth as enclosing mod).
            let at_mod_brace_depth = inline_mods
                .last()
                .map_or(0, |(_, entered_depth)| entered_depth + 1);
            if brace_depth == at_mod_brace_depth
                && matches!(&tokens[i].kind, RustTokenKind::Ident(kw) if kw == "use")
                && !matches!(
                    tokens.get(i.wrapping_sub(1)).map(|t| &t.kind),
                    Some(RustTokenKind::Punct(':') | RustTokenKind::Punct('.'))
                )
                && let Some(semi_rel) = tokens[i + 1..]
                    .iter()
                    .position(|t| t.kind == RustTokenKind::Punct(';'))
            {
                let end = i + 1 + semi_rel;
                let mut parsed = Vec::new();
                parse_use_tree(&tokens[i + 1..end], &[], &mut parsed);
                let scope = cur_mod();
                let entry = mod_uses.entry(scope).or_default();
                for (path, alias, _) in parsed {
                    entry.push((path, alias));
                }
                i = end + 1;
                continue;
            }

            // Parse `trait <Name> ...`
            let is_trait_kw = matches!(&tokens[i].kind, RustTokenKind::Ident(kw) if kw == "trait")
                && !matches!(
                    tokens.get(i.wrapping_sub(1)).map(|t| &t.kind),
                    Some(RustTokenKind::Punct(':') | RustTokenKind::Punct('.'))
                );
            if is_trait_kw
                && let Some(RustTokenKind::Ident(trait_name)) = tokens.get(i + 1).map(|t| &t.kind)
            {
                let line_no = cleaned_lines
                    .get(tokens[i].line_idx)
                    .map_or(0, |(ln, _)| *ln);
                let mut pos = i + 2;

                // Skip optional generic parameter list `<...>`.
                if tokens.get(pos).map(|t| &t.kind) == Some(&RustTokenKind::Punct('<'))
                    && let Some(close) = find_matching_punct(&tokens, pos, '<', '>')
                {
                    pos = close + 1;
                }

                let mut raw_supertraits = Vec::new();

                // Parse `: Super1 + Super2` bounds up to `where`, `{`, or `;`.
                if tokens.get(pos).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':')) {
                    pos += 1;
                    let bound_start = pos;
                    let mut angle = 0usize;
                    let mut paren = 0usize;
                    let mut bracket = 0usize;
                    while pos < tokens.len() {
                        match &tokens[pos].kind {
                            RustTokenKind::Punct('<') => angle += 1,
                            RustTokenKind::Punct('>') => angle = angle.saturating_sub(1),
                            RustTokenKind::Punct('(') => paren += 1,
                            RustTokenKind::Punct(')') => paren = paren.saturating_sub(1),
                            RustTokenKind::Punct('[') => bracket += 1,
                            RustTokenKind::Punct(']') => bracket = bracket.saturating_sub(1),
                            RustTokenKind::Punct('{') | RustTokenKind::Punct(';')
                                if angle == 0 && paren == 0 && bracket == 0 =>
                            {
                                break;
                            }
                            RustTokenKind::Ident(kw)
                                if kw == "where" && angle == 0 && paren == 0 && bracket == 0 =>
                            {
                                break;
                            }
                            _ => {}
                        }
                        pos += 1;
                    }
                    extract_bound_trait_paths(&tokens[bound_start..pos], &mut raw_supertraits);
                }

                // Parse `where Self: Super1 + Super2, ...` up to `{` or `;`.
                if matches!(tokens.get(pos).map(|t| &t.kind), Some(RustTokenKind::Ident(kw)) if kw == "where")
                {
                    pos += 1;
                    let where_start = pos;
                    let mut angle = 0usize;
                    let mut paren = 0usize;
                    let mut bracket = 0usize;
                    while pos < tokens.len() {
                        match &tokens[pos].kind {
                            RustTokenKind::Punct('<') => angle += 1,
                            RustTokenKind::Punct('>') => angle = angle.saturating_sub(1),
                            RustTokenKind::Punct('(') => paren += 1,
                            RustTokenKind::Punct(')') => paren = paren.saturating_sub(1),
                            RustTokenKind::Punct('[') => bracket += 1,
                            RustTokenKind::Punct(']') => bracket = bracket.saturating_sub(1),
                            RustTokenKind::Punct('{') | RustTokenKind::Punct(';')
                                if angle == 0 && paren == 0 && bracket == 0 =>
                            {
                                break;
                            }
                            _ => {}
                        }
                        pos += 1;
                    }
                    let where_tokens = &tokens[where_start..pos];
                    let mut pred_start = 0usize;
                    let (mut a, mut p, mut b) = (0usize, 0usize, 0usize);
                    for (w_idx, tok) in where_tokens.iter().enumerate() {
                        match tok.kind {
                            RustTokenKind::Punct('<') => a += 1,
                            RustTokenKind::Punct('>') => a = a.saturating_sub(1),
                            RustTokenKind::Punct('(') => p += 1,
                            RustTokenKind::Punct(')') => p = p.saturating_sub(1),
                            RustTokenKind::Punct('[') => b += 1,
                            RustTokenKind::Punct(']') => b = b.saturating_sub(1),
                            RustTokenKind::Punct(',') if a == 0 && p == 0 && b == 0 => {
                                let pred = &where_tokens[pred_start..w_idx];
                                if matches!(pred.first().map(|t| &t.kind), Some(RustTokenKind::Ident(s)) if s == "Self")
                                    && pred.get(1).map(|t| &t.kind)
                                        == Some(&RustTokenKind::Punct(':'))
                                {
                                    extract_bound_trait_paths(&pred[2..], &mut raw_supertraits);
                                }
                                pred_start = w_idx + 1;
                            }
                            _ => {}
                        }
                    }
                    if pred_start < where_tokens.len() {
                        let pred = &where_tokens[pred_start..];
                        if matches!(pred.first().map(|t| &t.kind), Some(RustTokenKind::Ident(s)) if s == "Self")
                            && pred.get(1).map(|t| &t.kind) == Some(&RustTokenKind::Punct(':'))
                        {
                            extract_bound_trait_paths(&pred[2..], &mut raw_supertraits);
                        }
                    }
                }

                let mut has_fn_scan = false;
                if tokens.get(pos).map(|t| &t.kind) == Some(&RustTokenKind::Punct('{'))
                    && let Some(body_end) = find_matching_punct(&tokens, pos, '{', '}')
                {
                    for k in pos + 1..body_end {
                        if matches!(&tokens[k].kind, RustTokenKind::Ident(kw) if kw == "fn")
                            && matches!(tokens.get(k + 1).map(|t| &t.kind), Some(RustTokenKind::Ident(m)) if m == "scan")
                        {
                            has_fn_scan = true;
                            break;
                        }
                    }
                    pos = body_end + 1;
                }

                raw_defs.push(RawTraitDef {
                    module_path: cur_mod(),
                    name: trait_name.clone(),
                    line_no,
                    raw_supertraits,
                    has_fn_scan,
                });
                i = pos.max(i + 1);
                continue;
            }

            match tokens[i].kind {
                RustTokenKind::Punct('{') => brace_depth += 1,
                RustTokenKind::Punct('}') => {
                    brace_depth = brace_depth.saturating_sub(1);
                    while inline_mods
                        .last()
                        .is_some_and(|(_, entered_depth)| *entered_depth == brace_depth)
                    {
                        inline_mods.pop();
                    }
                }
                _ => {}
            }
            i += 1;
        }

        // Resolve per-module `use` alias maps to a bounded monotonic fixed point and record
        // re-exports. Multi-target aliases (e.g. `#[cfg(...)]` branches binding the same name)
        // accumulate monotonically without oscillating, and self-referential/cyclic aliases
        // cannot grow unboundedly.
        type AliasTargetsMap = std::collections::BTreeMap<String, Vec<Vec<String>>>;
        type ModuleImports = (AliasTargetsMap, Vec<Vec<String>>);
        let mut resolved_imports: std::collections::BTreeMap<Vec<String>, ModuleImports> =
            std::collections::BTreeMap::new();

        for (scope, entries) in &mod_uses {
            let mut imports: AliasTargetsMap = std::collections::BTreeMap::new();
            let mut globs: Vec<Vec<String>> = Vec::new();
            for _ in 0..MAX_IMPORT_PASSES {
                let mut changed = false;
                for (path, alias) in entries {
                    if path.last().is_some_and(|s| s == "*") {
                        let prefix = &path[..path.len() - 1];
                        for resolved in resolve_path_candidates(scope, prefix, &imports, None) {
                            if !globs.contains(&resolved) {
                                globs.push(resolved);
                                changed = true;
                            }
                        }
                        continue;
                    }
                    if alias == "_" {
                        continue;
                    }
                    let candidates =
                        resolve_path_candidates(scope, path, &imports, Some(alias.as_str()));
                    let targets = imports.entry(alias.clone()).or_default();
                    for resolved in candidates {
                        if targets.len() < MAX_ALIAS_TARGETS && !targets.contains(&resolved) {
                            targets.push(resolved);
                            changed = true;
                        }
                    }
                }
                if !changed {
                    break;
                }
            }
            for (alias, targets) in &imports {
                let mut export_path = scope.clone();
                export_path.push(alias.clone());
                let from_id = export_path.join("::");
                for target in targets {
                    let to_id = target.join("::");
                    if from_id != to_id {
                        self.reexports.entry(from_id.clone()).or_insert(to_id);
                    }
                }
            }
            resolved_imports.insert(scope.clone(), (imports, globs));
        }

        // Convert raw trait definitions into canonical `TraitDefInfo`s.
        let empty_imports: std::collections::BTreeMap<String, Vec<Vec<String>>> =
            std::collections::BTreeMap::new();
        let empty_globs: Vec<Vec<String>> = Vec::new();
        for raw in raw_defs {
            let (imports, globs) = resolved_imports
                .get(&raw.module_path)
                .map_or((&empty_imports, &empty_globs), |(imp, gl)| (imp, gl));
            let mut supertraits = Vec::new();
            for bound_segs in &raw.raw_supertraits {
                for primary in resolve_path_candidates(&raw.module_path, bound_segs, imports, None)
                {
                    let primary_id = primary.join("::");
                    if !supertraits.contains(&primary_id) {
                        supertraits.push(primary_id);
                    }
                }
                // For unqualified single-segment bounds when glob imports exist, also include
                // glob-qualified candidate identities so `use other::*; trait T: TableScanPort`
                // resolves cleanly without conflating unrelated modules.
                if bound_segs.len() == 1 && !imports.contains_key(&bound_segs[0]) {
                    for glob_mod in globs {
                        let mut cand = glob_mod.clone();
                        cand.push(bound_segs[0].clone());
                        let cand_id = cand.join("::");
                        if !supertraits.contains(&cand_id) {
                            supertraits.push(cand_id);
                        }
                    }
                }
            }

            let mut full_id = raw.module_path.clone();
            full_id.push(raw.name);
            self.defs.push(TraitDefInfo {
                id: full_id.join("::"),
                line_no: raw.line_no,
                supertraits,
                has_fn_scan: raw.has_fn_scan,
            });
        }
    }

    fn canonicalize_id(&self, id: &str) -> String {
        let mut cur = id.to_owned();
        for _ in 0..16 {
            if let Some(next) = self.reexports.get(&cur)
                && *next != cur
            {
                cur = next.clone();
            } else {
                break;
            }
        }
        cur
    }

    /// Compute the transitive closure of traits that inherit (directly or transitively) from
    /// canonical `seed_id` (e.g. `contracts::table::ports::TableScanPort`).
    /// Returns `canonical_trait_id -> inheritance_chain`.
    pub(super) fn transitive_subtraits_of(
        &self,
        seed_id: &str,
    ) -> std::collections::BTreeMap<String, Vec<String>> {
        let seed = self.canonicalize_id(seed_id);
        let mut chains: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        chains.insert(seed.clone(), vec![seed]);

        loop {
            let mut changed = false;
            for def in &self.defs {
                if chains.contains_key(&def.id) {
                    continue;
                }
                for sup in &def.supertraits {
                    let canon_sup = self.canonicalize_id(sup);
                    if let Some(sup_chain) = chains.get(&canon_sup) {
                        let mut chain = Vec::with_capacity(sup_chain.len() + 1);
                        chain.push(def.id.clone());
                        chain.extend(sup_chain.iter().cloned());
                        chains.insert(def.id.clone(), chain);
                        changed = true;
                        break;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        chains
    }
}

/// Phase 2 constitutional lock helper (activated once Wave 18A merges):
/// proves `pub trait TablePort` in `crates/contracts/src/table/ports.rs` has no `fn scan(` method
/// and does not inherit from `contracts::table::ports::TableScanPort` directly or transitively.
pub(super) fn scan_table_port_no_scan(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    let mut graph = TraitGraph::default();
    graph.add_file(rel, cleaned_lines);
    let scan_chains = graph.transitive_subtraits_of(TABLE_SCAN_PORT_ID);

    for def in &graph.defs {
        if def.id != TABLE_PORT_ID {
            continue;
        }
        if def.has_fn_scan {
            violations.push(format!(
                "{rel}:{}: `TablePort` must NOT expose `fn scan(` (Law 2 — full-table scan is sealed in `TableScanPort`)",
                def.line_no
            ));
        }
        if let Some(chain) = scan_chains.get(&def.id) {
            violations.push(format!(
                "{rel}:{}: `TablePort` must NOT inherit from `TableScanPort` (Law 2 — transitive supertrait bypass: {})",
                def.line_no,
                chain.join(" -> ")
            ));
        }
    }
    violations
}

/// Phase 2 constitutional lock helper (activated once Wave 18B merges):
/// proves `apps/*/src/**` (excluding `apps/bench/`) contains zero raw `volume::Store` mutation
/// bypasses (`.raw_store(`, `.commit_kv_ops(`, `.transaction(`, `.transaction_wait(`).
fn scan_apps_no_raw_store_bypass(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    if !rel.starts_with("apps/") || rel.starts_with("apps/bench/") {
        return Vec::new();
    }
    const BANNED_CALLS: &[(&str, &str)] = &[
        (".raw_store(", "raw `volume::Store` handle extraction"),
        (".commit_kv_ops(", "direct `Store::commit_kv_ops` bypass"),
        (".transaction(", "direct `Store::transaction` bypass"),
        (
            ".transaction_wait(",
            "direct `Store::transaction_wait` bypass",
        ),
    ];
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        for &(needle, reason) in BANNED_CALLS {
            if masked.contains(needle) {
                violations.push(format!(
                    "{rel}:{line_no}: forbidden {reason} `{needle}` in application binary (Law 2 — route durable KV writes via replicated `KvDurabilityPort`)"
                ));
            }
        }
    }
    violations
}

/// Constitutional Law 1 lock:
/// proves zero purged offline-pool references exist anywhere in production code (zero directory exceptions).
fn scan_zero_offline_pool(rel: &str, cleaned_lines: &[(usize, String)]) -> Vec<String> {
    let mut violations = Vec::new();
    for (line_no, code) in cleaned_lines {
        let masked = mask_rust_string_literals(code);
        if rust_identifiers(&masked).contains(&BANNED_OFFLINE_POOL) {
            violations.push(format!(
                "{rel}:{line_no}: forbidden `{BANNED_OFFLINE_POOL}` reference (Law 1 — permanently deleted with zero exceptions; use `:7000` mTLS `AgentAdmin`)"
            ));
        }
    }
    violations
}

#[test]
fn wave18_constitutional_lockdown_meta_guards() {
    let root = workspace_root();
    let mut violations = Vec::new();

    // 1. Check the root navigation links and the markers in each canonical document.
    for &(rel, markers) in CONSTITUTIONAL_DOC_MARKERS {
        let path = root.join(rel);
        let content = model::fs::read_text(&path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read constitutional doc {rel}: {e}"));
        for &marker in markers {
            if !content.contains(marker) {
                violations.push(format!(
                    "{rel}: missing required Wave 18 constitutional marker `{marker}`"
                ));
            }
        }
    }

    // 2. Workspace-wide scan enforcing all Wave 18 constitutional locks (Laws 1, 2, 3).
    let files = collect_production_rs_files(&root);
    assert!(
        files.len() > 100,
        "expected >100 production Rust files, found {}",
        files.len()
    );
    let mut seen_serde_allowlist = BTreeSet::new();
    let mut saw_table_ports = false;

    for (rel, path) in &files {
        let content = model::fs::read_text(path, MAX_SOURCE_BYTES)
            .unwrap_or_else(|e| panic!("failed to read {rel}: {e}"));
        let prod_lines = extract_production_lines(&content);
        let cleaned = strip_rust_comments(&prod_lines);

        let (file_violations, matched_alias_allow) = scan_wave18_legacy_residue(rel, &cleaned);
        if matched_alias_allow {
            seen_serde_allowlist.insert(rel.as_str());
        }
        violations.extend(file_violations);

        if rel == TABLE_PORTS_REL {
            saw_table_ports = true;
            violations.extend(scan_table_port_no_scan(rel, &cleaned));
        }
        violations.extend(scan_apps_no_raw_store_bypass(rel, &cleaned));
        violations.extend(scan_zero_offline_pool(rel, &cleaned));
    }

    assert!(
        saw_table_ports,
        "expected `{TABLE_PORTS_REL}` to exist in production Rust files"
    );

    for &(entry, _) in SERDE_ALIAS_ENUM_SHORTHAND_ALLOWLIST {
        if !seen_serde_allowlist.contains(entry) {
            violations.push(format!(
                "stale SERDE_ALIAS_ENUM_SHORTHAND_ALLOWLIST entry `{entry}` has no matching `#[serde(alias` — remove it"
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Wave 18 constitutional lockdown meta-guard violations ({}):\n  - {}",
        violations.len(),
        violations.join("\n  - ")
    );
}

#[test]
fn wave18_meta_guard_detectors_catch_synthetic_violations() {
    // 1. Phase 1 legacy residue & `"__*"` sentinel detector.
    let legacy_sample = format!(
        r####"
        // {BANNED_LOCAL_TRANSPORT}, "{BANNED_SLAB_META_WAL}", "{BANNED_OVERLAY_WAL}", "__quota__" in comments are ignored.
        use replication::{BANNED_LOCAL_TRANSPORT};
        const WAL_A: &str = "dir/{BANNED_SLAB_META_WAL}";
        const WAL_B: &str = "pool.img{BANNED_OVERLAY_WAL}";
        const BAD_SENTINEL_1: &str = "__quota__";
        const BAD_SENTINEL_2: &str = "__demo_sentinel_key";
        const OK_AWS_WIRE: &str = "__type";
        const OK_AWS_JSON: &[u8] = br#"{{"__type":"InternalServerError"}}"#;
        const OK_PREFIX_CHECK: &str = "__";
        #[derive(Deserialize)]
        struct CompatShim {{
            #[serde(alias = "old_field")]
            new_field: String,
            #[serde(default = "default_bind", alias = "pg_addr")]
            bind: String,
            #[serde(
                default = "default_api",
                alias = "data_api_addr"
            )]
            data_api_bind: String,
            #
            [
                serde
                (
                    alias = "split_opener_alias"
                )
            ]
            split_opener_field: String,
            #[serde(
                alias // comment after alias survives rustfmt
                =
                "split_assign_alias"
            )]
            split_assign_field: String,
            #[serde(rename = r#"quote: " café"#)]
            unicode_raw_rename: String,
            #[serde(default)]
            alias: String,
        }}
        const NOT_AN_ATTR: &str = "#[serde(default, alias = \"ignored_string\")]";
        const RAW_NOT_AN_ATTR: &str = r###"quote: " #[serde(alias = "ignored_raw")]"###;
        const MULTILINE_RAW_NOT_AN_ATTR: &str = r###"
            #[serde(alias = "ignored_multiline_raw")]
        "###;
        const MULTILINE_RAW_COMMENT_CLOSE: &str = r###"
            /* block comment marker inside raw string
            // line comment marker before closing delimiter"###;
        #[serde(alias = "after_multiline_raw_comment_close")]
        struct AfterMultilineRawCommentClose;
        const MULTILINE_STR_NOT_AN_ATTR: &str = "line 1
            #[serde(alias = \"ignored_multiline_str\")]
            // line comment marker before closing quote";
        #[serde(alias = "after_multiline_str_comment_close")]
        struct AfterMultilineStrCommentClose;
        const CHAR_QUOTE: char = '"';
        #[serde(alias = "after_char_quote")]
        struct AfterCharQuote;
        #[cfg(test)]
        const TEST_ONLY_SENTINEL: &str = "__gc__";
    "####
    );
    let legacy_cleaned = strip_rust_comments(&extract_production_lines(&legacy_sample));
    let (legacy_hits, matched_allow) =
        scan_wave18_legacy_residue("crates/demo/src/lib.rs", &legacy_cleaned);
    assert!(!matched_allow);
    assert_eq!(
        legacy_hits.len(),
        13,
        "expected 13 legacy residue hits (legacy transport, meta-WAL, overlay-WAL, 2 __* sentinels, 8 serde aliases): {legacy_hits:?}"
    );

    // 1b. Verify allowlisted enum shorthand aliases match their exact values across line breaks
    //     while rejecting mixed disallowed aliases in the same attribute.
    let allowlist_sample = r#"
        #[derive(Deserialize)]
        enum Op {
            #[serde(
                alias // comment
                =
                ">=",
                alias = "=="
            )]
            Gte,
        }
    "#;
    let allowlist_cleaned = strip_rust_comments(&extract_production_lines(allowlist_sample));
    let (allow_hits, allow_matched) = scan_wave18_legacy_residue(
        "crates/autopilot/src/decision/rules/eval.rs",
        &allowlist_cleaned,
    );
    assert!(
        allow_matched,
        "expected allowlist match for split shorthand aliases"
    );
    assert!(
        allow_hits.is_empty(),
        "expected no violations for allowlisted split shorthand aliases: {allow_hits:?}"
    );

    let mixed_sample = r#"
        #[derive(Deserialize)]
        enum Op {
            #[serde(alias = ">=", alias = "legacy_gte")]
            Gte,
        }
    "#;
    let mixed_cleaned = strip_rust_comments(&extract_production_lines(mixed_sample));
    let (mixed_hits, mixed_matched) = scan_wave18_legacy_residue(
        "crates/autopilot/src/decision/rules/eval.rs",
        &mixed_cleaned,
    );
    assert!(mixed_matched);
    assert_eq!(
        mixed_hits.len(),
        1,
        "only the non-allowlisted alias in a multi-alias attribute should fail: {mixed_hits:?}"
    );

    // 2. Phase 2 helper: TablePort scan-ban detector.
    let port_sample = r#"
        pub trait TablePort: Send + Sync {
            fn get_item(&self) -> Result<()>;
            fn scan(&self, req: &ScanReq) -> Result<ScanResp>;
        }
        pub trait TableScanPort: Send + Sync {
            fn scan(&self, req: &ScanReq) -> Result<ScanResp>;
        }
    "#;
    let port_cleaned = strip_rust_comments(&extract_production_lines(port_sample));
    let port_hits = scan_table_port_no_scan("crates/contracts/src/table/ports.rs", &port_cleaned);
    assert_eq!(
        port_hits.len(),
        1,
        "only `TablePort::scan` should fail, not `TableScanPort::scan`: {port_hits:?}"
    );

    // 3. Phase 2 helper: apps/* raw-store bypass detector (excluding apps/bench).
    let app_sample = r#"
        fn bad(pool: &Pool, store: &Store) {
            let s = pool.raw_store();
            let _ = s.commit_kv_ops(&[]);
            let _ = store.transaction(|_| Ok(()));
            let _ = store.transaction_wait(dur, |_| Ok(()));
        }
    "#;
    let app_cleaned = strip_rust_comments(&extract_production_lines(app_sample));
    let app_hits = scan_apps_no_raw_store_bypass("apps/agent/src/bad.rs", &app_cleaned);
    assert_eq!(
        app_hits.len(),
        4,
        "expected 4 raw-store bypass hits in apps/agent: {app_hits:?}"
    );
    assert!(
        scan_apps_no_raw_store_bypass("apps/bench/src/main.rs", &app_cleaned).is_empty(),
        "apps/bench must remain excluded"
    );

    // 4. Phase 2 lock: zero-exception offline-pool detector.
    let offline_sample = format!(
        r#"
        // {BANNED_OFFLINE_POOL} in comments is ignored.
        use pool::{BANNED_OFFLINE_POOL};
        fn open() {{ let _ = {BANNED_OFFLINE_POOL}::open(); }}
    "#
    );
    let offline_cleaned = strip_rust_comments(&extract_production_lines(&offline_sample));
    let offline_hits = scan_zero_offline_pool("apps/cli/src/storage/mod.rs", &offline_cleaned);
    assert_eq!(
        offline_hits.len(),
        2,
        "expected 2 purged offline-pool hits: {offline_hits:?}"
    );
}
