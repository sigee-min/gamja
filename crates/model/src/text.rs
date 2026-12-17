//! Char-boundary-safe UTF-8 text truncation primitives.

/// Truncate `s` to at most `max_bytes` UTF-8 bytes without splitting a scalar value.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Truncate `s` to at most `max_bytes` UTF-8 bytes and return an owned [`String`].
pub fn truncate_utf8_owned(s: &str, max_bytes: usize) -> String {
    truncate_utf8(s, max_bytes).to_owned()
}

/// Truncate `s` in place to at most `max_bytes` UTF-8 bytes without splitting a scalar value.
pub fn truncate_utf8_in_place(s: &mut String, max_bytes: usize) {
    let end = truncate_utf8(s, max_bytes).len();
    s.truncate(end);
}

/// Truncate `s` to at most `max_bytes` UTF-8 bytes, appending `suffix` when truncated,
/// and return `(result, was_truncated)`.
pub fn truncate_utf8_with_suffix(s: &str, max_bytes: usize, suffix: &str) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s.to_owned(), false);
    }
    let prefix = truncate_utf8(s, max_bytes);
    let mut out = String::with_capacity(prefix.len() + suffix.len());
    out.push_str(prefix);
    out.push_str(suffix);
    (out, true)
}

/// Iterates over trimmed, non-empty comma-separated values in input order.
pub fn csv_entries(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// Splits a comma-separated string into trimmed, non-empty owned values.
pub fn split_csv(raw: &str) -> Vec<String> {
    csv_entries(raw).map(str::to_owned).collect()
}

/// Append `candidate` to `out` if non-empty and not already present (preserving insertion order).
pub fn push_unique(out: &mut Vec<String>, candidate: &str) {
    if !candidate.is_empty() && !out.iter().any(|existing| existing == candidate) {
        out.push(candidate.to_owned());
    }
}

/// Append `candidate.trim()` to `out` if non-empty and not already present.
pub fn push_unique_trimmed(out: &mut Vec<String>, candidate: &str) {
    push_unique(out, candidate.trim());
}

