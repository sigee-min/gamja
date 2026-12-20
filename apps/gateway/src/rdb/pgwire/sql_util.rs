//! Lexer-safe SQL statement splitting, COPY direction detection, and session option helpers.

use crate::rdb::sql_scan::{Marker, markers};
use contracts::{
    branch::AsOfPoint,
    rdb::{
        RdbError, RdbResult, RdbSessionContext,
        copy::parse_copy,
        sql_token::{SqlCursor, SqlToken},
    },
};
use std::collections::BTreeMap;

pub use contracts::rdb::copy::CopyDirection;

/// Split semicolon-separated SQL statements while respecting single/double quotes,
/// `E'...'` backslash escapes, dollar-quoted strings (`$$...$$` / `$tag$...$tag$`),
/// `--` comments, and nested `/* ... */` comments.
pub fn split_sql_statements(sql: &str) -> Vec<&str> {
    let mut cursor = SqlCursor::new(sql);
    let mut start = 0;
    let mut stmts = Vec::new();
    loop {
        match cursor.next_token() {
            Ok(Some(SqlToken::Semicolon)) => {
                let stmt = sql[start..cursor.pos() - 1].trim();
                if !stmt.is_empty() {
                    stmts.push(stmt);
                }
                start = cursor.pos();
            }
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => {
                let stmt = sql[start..].trim();
                if !stmt.is_empty() {
                    stmts.push(stmt);
                }
                break;
            }
        }
    }
    stmts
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

/// Detect whether `sql` is a valid `COPY ... FROM STDIN` or `COPY ... TO STDOUT` command.
///
/// Delegates to the canonical parser in `contracts::rdb::copy` so invalid options and
/// delimiters fall through to the engine and surface its `42601`/`0A000` error before transfer.
pub fn classify_copy(sql: &str) -> Option<CopyDirection> {
    parse_copy(sql).ok().flatten().map(|spec| spec.direction)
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
/// `options` like `-c branch=pr_123 -c as_of=42 -c search_path=tenant,public`, or direct
/// `branch` / `as_of` / `search_path` params).
///
/// Moves the remaining parameter map directly into `session.params` when empty so no
/// overlapping `BTreeMap` allocation occurs during session conversion.
pub fn apply_startup_params(
    mut params: BTreeMap<String, String>,
    session: &mut RdbSessionContext,
) -> RdbResult<()> {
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
    if let Some(v) = params.remove("as_of") {
        session.as_of = Some(parse_as_of_generation(&v)?);
    }
    if let Some(v) = params.remove("search_path") {
        apply_session_kv("search_path", &v, session)?;
    }
    if session.params.is_empty() {
        let options = params.remove("options");
        session.params = params;
        if let Some(v) = options {
            parse_pg_options_with_direct_precedence(&v, session)?;
        }
    } else {
        for (k, v) in params {
            if k == "options" {
                parse_pg_options(&v, session)?;
            } else {
                session.params.insert(k, v);
            }
        }
    }
    if session.database.is_empty() && !session.user.is_empty() {
        session.database = "postgres".to_owned();
    }
    Ok(())
}

fn next_option_token<'a>(rest: &mut &'a str) -> Option<&'a str> {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        *rest = "";
        return None;
    }
    let mut quoted = false;
    let mut end = trimmed.len();
    let mut chars = trimmed.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if quoted {
            if ch == '"' {
                if chars.peek().is_some_and(|(_, next)| *next == '"') {
                    chars.next();
                } else {
                    quoted = false;
                }
            }
        } else if ch == '"' {
            quoted = true;
        } else if ch.is_whitespace() {
            end = idx;
            break;
        }
    }
    let tok = &trimmed[..end];
    *rest = &trimmed[end..];
    Some(tok)
}

fn iter_pg_options(mut options: &str) -> impl Iterator<Item = (&str, &str)> {
    std::iter::from_fn(move || {
        while let Some(tok) = next_option_token(&mut options) {
            let kv = if let Some(rest) = tok.strip_prefix("-c") {
                if rest.is_empty() {
                    next_option_token(&mut options).unwrap_or("")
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

fn parse_pg_options(options: &str, session: &mut RdbSessionContext) -> RdbResult<()> {
    for (k, v) in iter_pg_options(options) {
        apply_session_kv(k, v, session)?;
    }
    Ok(())
}

/// Apply `options` onto a `session` whose `session.params` already holds the direct startup
/// parameters moved in-place. Preserves the sorted `BTreeMap` traversal precedence where direct
/// parameters lexicographically greater than `"options"` (e.g. `work_mem`, `statement_timeout`)
/// take precedence over `options`, while `options` overrides direct parameters less than or equal
/// to `"options"` (e.g. `application_name`, `branch`, `as_of`).
fn parse_pg_options_with_direct_precedence(
    options: &str,
    session: &mut RdbSessionContext,
) -> RdbResult<()> {
    let mut deferred_after_options: Vec<(String, &str)> = Vec::new();
    for (k, v) in iter_pg_options(options) {
        let lower = k.to_ascii_lowercase();
        if matches!(lower.as_str(), "search_path" | "branch" | "as_of")
            || lower.as_str() <= "options"
        {
            apply_session_kv(k, v, session)?;
        } else if !session.params.contains_key(&lower) {
            deferred_after_options.push((lower, v));
        }
    }
    for (k, v) in deferred_after_options {
        session.params.insert(k, v.to_owned());
    }
    Ok(())
}

/// Apply a parser-validated `SET` assignment to persistent session state.
/// `LOCAL` assignments never mutate connection state.
pub fn apply_parsed_set(
    name: &str,
    values: &[String],
    local: bool,
    session: &mut RdbSessionContext,
) {
    if local {
        return;
    }
    session.apply_set_assignment(name, values);
}

fn parse_as_of_generation(raw: &str) -> RdbResult<AsOfPoint> {
    raw.parse::<u64>()
        .map(AsOfPoint::Generation)
        .map_err(|_| RdbError::invalid_text_rep(format!("invalid as_of generation: \"{raw}\"")))
}

fn parse_search_path(raw: &str) -> RdbResult<Vec<String>> {
    let mut paths = Vec::new();
    let mut chars = raw.chars().peekable();
    while chars.peek().is_some() {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ',') {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut entry = String::new();
        let mut quoted = false;
        let mut trailing_ws = 0usize;
        while let Some(&ch) = chars.peek() {
            if quoted {
                chars.next();
                if ch == '"' {
                    if chars.peek() == Some(&'"') {
                        entry.push('"');
                        chars.next();
                    } else {
                        quoted = false;
                    }
                } else {
                    entry.push(ch);
                }
                trailing_ws = 0;
            } else if ch == ',' {
                chars.next();
                break;
            } else if ch == '"' {
                chars.next();
                quoted = true;
                trailing_ws = 0;
            } else {
                chars.next();
                if ch.is_whitespace() {
                    trailing_ws += ch.len_utf8();
                } else {
                    trailing_ws = 0;
                }
                entry.push(ch);
            }
        }
        if quoted {
            return Err(RdbError::syntax(
                "unterminated quoted schema in search_path",
            ));
        }
        entry.truncate(entry.len() - trailing_ws);
        if !entry.is_empty() {
            paths.push(entry);
        }
    }
    if paths.is_empty() {
        return Err(RdbError::feature_not_supported(
            "empty search_path is not supported",
        ));
    }
    Ok(paths)
}

fn apply_session_kv(key: &str, val: &str, session: &mut RdbSessionContext) -> RdbResult<()> {
    match key.to_ascii_lowercase().as_str() {
        "search_path" => {
            let paths = parse_search_path(val)?;
            session.apply_set_assignment("search_path", &paths);
        }
        "branch" => {
            session.branch = (!val.is_empty()).then(|| val.to_owned());
        }
        "as_of" => {
            session.as_of = Some(parse_as_of_generation(val)?);
        }
        other => {
            session.params.insert(other.to_owned(), val.to_owned());
        }
    }
    Ok(())
}
