//! Single-source-of-truth deterministic secret and URL userinfo redaction helpers.
//!
//! Reused across diagnostic bundles (`apps/cli`) and outbound LLM scrubbing
//! (`crates/autopilot`) so PEM private keys, URL credentials, bearer tokens, JWTs,
//! and sensitive KV pairs share one audited implementation without crate-graph cycles.

use crate::secret::REDACTED;

/// Canonical placeholder emitted for PEM private key blocks in general text redaction.
pub const REDACTED_PEM_PRIVATE_KEY: &str = "[REDACTED:PEM_PRIVATE_KEY]";

/// Default sensitive key names matched by [`redact_kv_secrets`] and [`redact_secrets_text`].
pub const DEFAULT_SECRET_KV_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "access_key",
    "private_key",
    "secret_key",
    "authorization",
];

/// Redact PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` to `-----END ...-----`),
/// failing closed to end-of-input on unterminated blocks. Returns `(redacted, match_count)`.
pub fn redact_pem_private_keys(input: &str, tag: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[start..];
        let Some(header_end_rel) = after_begin.find("-----") else {
            break;
        };
        let header_end = start + header_end_rel;
        let after_first_dashes = &rest[header_end + 5..];
        let Some(close_header_rel) = after_first_dashes.find("-----") else {
            break;
        };
        let header_title = &rest[start + 11..start + 11 + close_header_rel];
        if !header_title.contains("PRIVATE KEY") {
            let advance = header_end + 5 + close_header_rel + 5;
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
            continue;
        }
        let body_start = start + 11 + close_header_rel + 5;
        let body_rest = &rest[body_start..];
        if let Some(end_marker_rel) = body_rest.find("-----END ") {
            let after_end_prefix = &body_rest[end_marker_rel + 9..];
            if let Some(end_dashes_rel) = after_end_prefix.find("-----") {
                out.push_str(&rest[..start]);
                out.push_str(tag);
                count += 1;
                let total_end = body_start + end_marker_rel + 9 + end_dashes_rel + 5;
                rest = &rest[total_end..];
                continue;
            }
        }
        // Unterminated PEM private key block: redact to end to fail closed.
        out.push_str(&rest[..start]);
        out.push_str(tag);
        count += 1;
        rest = "";
        break;
    }
    out.push_str(rest);
    (out, count)
}

/// Redact `<scheme>://<userinfo>@<host>` credentials across all URL schemes and occurrences,
/// replacing the userinfo portion with `tag`. Returns `(redacted, match_count)`.
pub fn redact_url_userinfo_with_count(input: &str, tag: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let mut i = 0;
    let bytes = input.as_bytes();
    while let Some(ch) = input[i..].chars().next() {
        if input[i..].starts_with("://") && i > 0 {
            let authority_start = i + 3;
            let mut authority_end = authority_start;
            while authority_end < bytes.len() {
                let b = bytes[authority_end];
                if matches!(
                    b,
                    b'/' | b'?' | b'#' | b'"' | b'\'' | b'<' | b'>' | b')' | b']' | b'}'
                ) || b.is_ascii_whitespace()
                {
                    break;
                }
                authority_end += 1;
            }
            let authority = &input[authority_start..authority_end];
            if let Some(at_rel) = authority.rfind('@') {
                let userinfo = &authority[..at_rel];
                if !userinfo.is_empty() && !is_already_redacted(userinfo, tag) {
                    out.push_str(&input[i..authority_start]);
                    out.push_str(tag);
                    count += 1;
                    i = authority_start + at_rel;
                    continue;
                }
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, count)
}

/// Redact URL userinfo (`<scheme>://<userinfo>@<host>`) using [`REDACTED`].
pub fn redact_url_userinfo(input: &str) -> String {
    redact_url_userinfo_with_count(input, REDACTED).0
}

/// Redact case-insensitive `Bearer <token>` sequences on word boundaries with `tag`.
/// Returns `(redacted, match_count)`.
pub fn redact_bearer_tokens(input: &str, tag: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let bytes = input.as_bytes();
    let mut i = 0;
    while let Some(ch) = input[i..].chars().next() {
        if bytes.len().saturating_sub(i) >= 7
            && input.is_char_boundary(i)
            && input.is_char_boundary(i + 7)
            && input[i..i + 7].eq_ignore_ascii_case("bearer ")
            && is_boundary_before(bytes, i)
        {
            let mut tok_start = i + 7;
            while tok_start < bytes.len() && bytes[tok_start] == b' ' {
                tok_start += 1;
            }
            let mut tok_end = tok_start;
            while tok_end < bytes.len() && is_token_char(bytes[tok_end]) {
                tok_end += 1;
            }
            if tok_end > tok_start && !is_already_redacted(&input[tok_start..tok_end], tag) {
                out.push_str(tag);
                count += 1;
                i = tok_end;
                continue;
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, count)
}

/// Redact 3-segment base64url JWTs (`eyJ....eyJ....<sig>`) on word boundaries with `tag`.
/// Returns `(redacted, match_count)`.
pub fn redact_jwts(input: &str, tag: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let bytes = input.as_bytes();
    let mut i = 0;
    while let Some(ch) = input[i..].chars().next() {
        if input[i..].starts_with("eyJ")
            && is_boundary_before(bytes, i)
            && let Some(end) = match_jwt_end(bytes, i)
        {
            out.push_str(tag);
            count += 1;
            i = end;
            continue;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, count)
}

/// Redact `key=value` and `key: value` secret pairs (supporting quoted and unquoted keys/values)
/// for any key name in `keys`. Returns `(redacted, match_count)`.
pub fn redact_kv_secrets(input: &str, keys: &[&str], tag: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut count = 0usize;
    let bytes = input.as_bytes();
    let mut i = 0;
    while let Some(ch) = input[i..].chars().next() {
        if is_boundary_before(bytes, i) && bytes[i] != b'_' {
            let mut matched = None;
            for &key in keys {
                let klen = key.len();
                if i + klen < bytes.len()
                    && input.is_char_boundary(i)
                    && input.is_char_boundary(i + klen)
                    && input[i..i + klen].eq_ignore_ascii_case(key)
                {
                    let mut p = i + klen;
                    if p < bytes.len() && matches!(bytes[p], b'"' | b'\'') {
                        p += 1;
                    }
                    while p < bytes.len() && bytes[p] == b' ' {
                        p += 1;
                    }
                    if p < bytes.len() && (bytes[p] == b'=' || bytes[p] == b':') {
                        matched = Some(p + 1);
                        break;
                    }
                }
            }
            if let Some(mut val_start) = matched {
                while val_start < bytes.len() && bytes[val_start] == b' ' {
                    val_start += 1;
                }
                if val_start < bytes.len() {
                    let quote = match bytes[val_start] {
                        b'"' | b'\'' => Some(bytes[val_start]),
                        _ => None,
                    };
                    let (inner_start, inner_end, val_end) = if let Some(q) = quote {
                        let s = val_start + 1;
                        let mut e = s;
                        while e < bytes.len() && bytes[e] != q && bytes[e] != b'\n' {
                            e += 1;
                        }
                        let after = if e < bytes.len() && bytes[e] == q {
                            e + 1
                        } else {
                            e
                        };
                        (s, e, after)
                    } else {
                        let mut e = val_start;
                        while e < bytes.len() && is_kv_value_char(bytes[e]) {
                            e += 1;
                        }
                        (val_start, e, e)
                    };
                    let inner = &input[inner_start..inner_end.min(bytes.len())];
                    if !inner.is_empty() && !is_already_redacted(inner, tag) {
                        out.push_str(&input[i..val_start]);
                        if let Some(q) = quote {
                            out.push(q as char);
                            out.push_str(tag);
                            out.push(q as char);
                        } else {
                            out.push_str(tag);
                        }
                        count += 1;
                        i = val_end;
                        continue;
                    }
                }
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, count)
}

/// Redact PEM private keys, URL userinfo, bearer tokens, JWTs, and sensitive KV pairs in plain text.
pub fn redact_secrets_text(input: &str) -> String {
    let (text, _) = redact_pem_private_keys(input, REDACTED_PEM_PRIVATE_KEY);
    let (text, _) = redact_url_userinfo_with_count(&text, REDACTED);
    let (text, _) = redact_bearer_tokens(&text, REDACTED);
    let (text, _) = redact_jwts(&text, REDACTED);
    let (text, _) = redact_kv_secrets(&text, DEFAULT_SECRET_KV_KEYS, REDACTED);
    text
}

fn is_already_redacted(val: &str, tag: &str) -> bool {
    val == tag || val.starts_with("[REDACTED")
}

/// Returns `true` when `idx` sits on an ASCII non-alphanumeric word boundary.
pub fn is_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn is_token_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'>')
}

fn is_kv_value_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'"' | b'\'' | b',' | b';' | b'&' | b')' | b']' | b'}')
}

fn match_jwt_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let seg1_end = scan_b64url(bytes, pos);
    if seg1_end - pos < 6 || seg1_end >= bytes.len() || bytes[seg1_end] != b'.' {
        return None;
    }
    pos = seg1_end + 1;
    if !bytes[pos..].starts_with(b"eyJ") {
        return None;
    }
    let seg2_end = scan_b64url(bytes, pos);
    if seg2_end - pos < 6 || seg2_end >= bytes.len() || bytes[seg2_end] != b'.' {
        return None;
    }
    let seg3_end = scan_b64url(bytes, seg2_end + 1);
    Some(seg3_end)
}

fn scan_b64url(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len()
        && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b'_')
    {
        pos += 1;
    }
    pos
}

