//! Lexer-safe SQL statement splitting, COPY direction detection, and session option helpers.

use crate::sql_scan::{Marker, markers};
use contracts::{branch::AsOfPoint, rdb::RdbSessionContext};
use std::collections::BTreeMap;

/// Direction of a PostgreSQL `COPY` statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyDirection {
    FromStdin,
    ToStdout,
}

/// Split semicolon-separated SQL statements while respecting single/double quotes,
/// dollar-quoted strings (`$$...$$` / `$tag$...$tag$`), `--` comments, and `/* ... */` comments.
pub fn split_sql_statements(sql: &str) -> Vec<&str> {
    let mut start = 0;
    markers(sql)
        .filter_map(|(offset, marker)| matches!(marker, Marker::Semicolon).then_some(offset))
        .chain([sql.len()])
        .filter_map(|end| {
            let stmt = sql[start..end].trim();
            start = end + 1;
            (!stmt.is_empty()).then_some(stmt)
        })
        .collect()
}

/// Maximum positional `$N` placeholder ordinal allowed by the PostgreSQL wire protocol (`i16::MAX`).
pub const MAX_POSITIONAL_PARAMS: usize = i16::MAX as usize;

/// Count and validate the highest `$N` positional parameter placeholder referenced in `sql`.
///
/// Fails closed if any `$N` placeholder is `$0`, overflows `usize`, or exceeds
/// [`MAX_POSITIONAL_PARAMS`], preventing attacker-controlled ordinals such as `$999999999`
/// from triggering large allocations.
pub fn count_positional_params(sql: &str) -> contracts::rdb::RdbResult<usize> {
    let mut max_idx = 0;
    for (_, marker) in markers(sql) {
        if let Marker::Positional(raw) = marker {
            let n = raw.parse::<usize>().map_err(|_| {
                contracts::rdb::RdbError::syntax(format!(
                    "positional parameter ${raw} exceeds maximum allowed ordinal ({MAX_POSITIONAL_PARAMS})"
                ))
            })?;
            if n == 0 || n > MAX_POSITIONAL_PARAMS {
                return Err(contracts::rdb::RdbError::syntax(format!(
                    "positional parameter ${n} out of range (1..={MAX_POSITIONAL_PARAMS})"
                )));
            }
            max_idx = max_idx.max(n);
        }
    }
    Ok(max_idx)
}

/// Detect whether `sql` is a `COPY ... FROM STDIN` or `COPY ... TO STDOUT` command.
pub fn classify_copy(sql: &str) -> Option<CopyDirection> {
    let upper = sql.trim().to_ascii_uppercase();
    if !upper.starts_with("COPY ") && !upper.starts_with("COPY\t") && !upper.starts_with("COPY\n") {
        return None;
    }
    if upper.contains(" FROM STDIN") || upper.ends_with(" FROM STDIN") {
        return Some(CopyDirection::FromStdin);
    }
    if upper.contains(" TO STDOUT") || upper.ends_with(" TO STDOUT") {
        return Some(CopyDirection::ToStdout);
    }
    None
}

/// Return `true` when `sql` is a read-only statement that can safely be pre-executed on `Describe`.
pub fn is_describable_query(sql: &str) -> bool {
    let trimmed = sql.trim_start();
    let first = trimmed
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    matches!(first.as_str(), "SELECT" | "SHOW" | "EXPLAIN" | "VALUES")
}

/// Apply PostgreSQL startup parameters (including `database`, `user`, `application_name`,
/// `options` like `-c branch=pr_123 -c as_of=42`, or direct `branch` / `as_of` params).
///
/// Moves the remaining parameter map directly into `session.params` when empty so no
/// overlapping `BTreeMap` allocation occurs during session conversion.
pub fn apply_startup_params(mut params: BTreeMap<String, String>, session: &mut RdbSessionContext) {
    if let Some(v) = params.remove("user")
        && !v.is_empty()
    {
        session.user = v;
    }
    if let Some(v) = params.remove("database")
        && !v.is_empty()
    {
        session.database = v;
    }
    if let Some(v) = params.remove("branch")
        && !v.is_empty()
    {
        session.branch = Some(v);
    }
    if let Some(v) = params.remove("as_of")
        && let Ok(seq) = v.parse::<u64>()
    {
        session.as_of = Some(AsOfPoint::Generation(seq));
    }
    if session.params.is_empty() {
        let options = params.remove("options");
        session.params = params;
        if let Some(v) = options {
            parse_pg_options_with_direct_precedence(&v, session);
        }
    } else {
        for (k, v) in params {
            if k == "options" {
                parse_pg_options(&v, session);
            } else {
                session.params.insert(k, v);
            }
        }
    }
    if session.database.is_empty() && !session.user.is_empty() {
        session.database = "postgres".to_owned();
    }
}

fn iter_pg_options(options: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut tokens = options.split_whitespace();
    std::iter::from_fn(move || {
        while let Some(tok) = tokens.next() {
            let kv = if let Some(rest) = tok.strip_prefix("-c") {
                if rest.is_empty() {
                    tokens.next().unwrap_or("")
                } else {
                    rest
                }
            } else if let Some(rest) = tok.strip_prefix("--") {
                rest
            } else {
                continue;
            };
            if let Some(pair) = kv.split_once('=') {
                return Some(pair);
            }
        }
        None
    })
}

fn parse_pg_options(options: &str, session: &mut RdbSessionContext) {
    for (k, v) in iter_pg_options(options) {
        apply_session_kv(k, v, session);
    }
}

/// Apply `options` onto a `session` whose `session.params` already holds the direct startup
/// parameters moved in-place. Preserves the sorted `BTreeMap` traversal precedence where direct
/// parameters lexicographically greater than `"options"` (e.g. `work_mem`, `statement_timeout`)
/// take precedence over `options`, while `options` overrides direct parameters less than or equal
/// to `"options"` (e.g. `application_name`, `branch`, `as_of`).
fn parse_pg_options_with_direct_precedence(options: &str, session: &mut RdbSessionContext) {
    let mut deferred_after_options: Vec<(String, &str)> = Vec::new();
    for (k, v) in iter_pg_options(options) {
        let lower = k.to_ascii_lowercase();
        if matches!(lower.as_str(), "search_path" | "branch" | "as_of")
            || lower.as_str() <= "options"
        {
            apply_session_kv(k, v, session);
        } else if !session.params.contains_key(&lower) {
            deferred_after_options.push((lower, v));
        }
    }
    for (k, v) in deferred_after_options {
        session.params.insert(k, v.to_owned());
    }
}

/// Best-effort local session state update when client executes `SET <key> = <val>`.
pub fn apply_set_statement(sql: &str, session: &mut RdbSessionContext) {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let rest = if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("SET ") {
        trimmed[4..].trim()
    } else {
        return;
    };
    let (key, val) = if let Some((k, v)) = rest.split_once('=') {
        (k.trim(), v.trim())
    } else if let Some(idx) = rest.to_ascii_uppercase().find(" TO ") {
        (rest[..idx].trim(), rest[idx + 4..].trim())
    } else {
        return;
    };
    let clean_val = val.trim_matches('\'').trim_matches('"');
    apply_session_kv(key, clean_val, session);
}

fn apply_session_kv(key: &str, val: &str, session: &mut RdbSessionContext) {
    match key.to_ascii_lowercase().as_str() {
        "search_path" => {
            let paths: Vec<String> = val
                .split(',')
                .map(|s| s.trim().trim_matches('"').to_owned())
                .filter(|s| !s.is_empty())
                .collect();
            if !paths.is_empty() {
                session.schema = paths[0].clone();
                session.search_path = paths;
            }
        }
        "branch" => {
            session.branch = (!val.is_empty()).then(|| val.to_owned());
        }
        "as_of" => {
            if let Ok(seq) = val.parse::<u64>() {
                session.as_of = Some(AsOfPoint::Generation(seq));
            }
        }
        other => {
            session.params.insert(other.to_owned(), val.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_startup_params_preserves_direct_vs_options_precedence_in_place() {
        let mut params = BTreeMap::new();
        params.insert("a_direct".to_owned(), "keep_in_place".to_owned());
        params.insert("user".to_owned(), "alice".to_owned());
        params.insert("database".to_owned(), "mydb".to_owned());
        params.insert("application_name".to_owned(), "direct_app".to_owned());
        params.insert("branch".to_owned(), "main".to_owned());
        params.insert("as_of".to_owned(), "10".to_owned());
        params.insert("work_mem".to_owned(), "8MB".to_owned());
        params.insert("statement_timeout".to_owned(), "5000".to_owned());
        params.insert(
            "options".to_owned(),
            "-c application_name=opt_app -c branch=pr_1 -c as_of=20 \
             -c work_mem=4MB -c STATEMENT_TIMEOUT=1000 \
             -c timezone=America/New_York -c timezone=UTC"
                .to_owned(),
        );

        let pre_slot: *const String = params.get("a_direct").unwrap();
        let pre_buf: *const u8 = params.get("a_direct").unwrap().as_ptr();
        let pre_work_mem_buf: *const u8 = params.get("work_mem").unwrap().as_ptr();

        let mut session = RdbSessionContext::default();
        apply_startup_params(params, &mut session);

        // In-place move preserved without allocating a second BTreeMap or cloning retained values.
        assert_eq!(
            session.params.get("a_direct").unwrap() as *const String,
            pre_slot
        );
        assert_eq!(session.params.get("a_direct").unwrap().as_ptr(), pre_buf);
        assert_eq!(
            session.params.get("work_mem").unwrap().as_ptr(),
            pre_work_mem_buf
        );

        // Keys > "options": direct startup params beat `options` (including mixed-case options).
        assert_eq!(
            session.params.get("work_mem").map(String::as_str),
            Some("8MB")
        );
        assert_eq!(
            session.params.get("statement_timeout").map(String::as_str),
            Some("5000")
        );

        // Keys > "options" absent from direct params: later `options` entry still wins.
        assert_eq!(
            session.params.get("timezone").map(String::as_str),
            Some("UTC")
        );

        // Keys < "options": `options` overrides direct startup params.
        assert_eq!(
            session.params.get("application_name").map(String::as_str),
            Some("opt_app")
        );
        assert_eq!(session.branch.as_deref(), Some("pr_1"));
        assert_eq!(session.as_of, Some(AsOfPoint::Generation(20)));
    }

    #[test]
    fn apply_startup_params_preserves_precedence_with_non_empty_session() {
        let mut session = RdbSessionContext::default();
        session
            .params
            .insert("timezone".to_owned(), "PST".to_owned());

        let mut params = BTreeMap::new();
        params.insert("work_mem".to_owned(), "8MB".to_owned());
        params.insert(
            "options".to_owned(),
            "-c work_mem=4MB -c timezone=UTC".to_owned(),
        );

        apply_startup_params(params, &mut session);

        assert_eq!(
            session.params.get("work_mem").map(String::as_str),
            Some("8MB")
        );
        assert_eq!(
            session.params.get("timezone").map(String::as_str),
            Some("UTC")
        );
    }
}
