//! Line-preserving Compose dotenv document, value parsing, interpolation, and persistence.

use super::{ENV_FILE_MODE, ensure_private_dir};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

/// Line-preserving `.env` document with Compose-compatible value parsing & interpolation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EnvFile {
    lines: Vec<String>,
}

impl EnvFile {
    pub fn parse(raw: &str) -> Self {
        let lines = raw.lines().map(str::to_owned).collect();
        Self { lines }
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        match model::fs::read_text(path, MAX_CONFIG_BYTES) {
            Ok(raw) => Ok(Some(Self::parse(&raw))),
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Resolve all key/value assignments in order using Docker Compose dotenv semantics:
    /// - optional `export ` prefix and equals or colon assignment delimiters
    /// - single-quoted literals (`'...'`, no escapes, no interpolation)
    /// - double-quoted strings (`"..."`, standard escapes + `${VAR}` / `$VAR` interpolation)
    /// - unquoted values (strips whitespace-preceded `# comment`, interpolates `${VAR}` / `$VAR`)
    /// - rejects unterminated quotes and unsupported command substitution (`$(...)` / backticks)
    pub fn resolve_all(&self) -> Result<BTreeMap<String, String>> {
        let mut resolved = BTreeMap::new();
        for (idx, line) in self.lines.iter().enumerate() {
            let Some((key, raw_val)) = split_assignment(line) else {
                continue;
            };
            let line_no = idx + 1;
            if key.is_empty() {
                return Err(bad_line(line_no, "empty variable name"));
            }
            let val = parse_dotenv_value(raw_val.trim_start(), &resolved, line_no)?;
            resolved.insert(key.to_owned(), val);
        }
        Ok(resolved)
    }

    /// Return the resolved value of `key` under Compose-compatible dotenv semantics.
    pub fn get(&self, key: &str) -> Option<String> {
        self.resolve_all().ok()?.remove(key)
    }

    /// Update `key=value` in place if present, or append it if absent. Returns true if changed.
    pub fn set(&mut self, key: &str, value: &str) -> bool {
        if let Some(line) = self
            .lines
            .iter_mut()
            .rev()
            .find(|l| split_assignment(l).is_some_and(|(k, _)| k == key))
        {
            if line.strip_prefix(key).and_then(|s| s.strip_prefix('=')) == Some(value) {
                return false;
            }
            *line = format!("{key}={value}");
        } else {
            self.lines.push(format!("{key}={value}"));
        }
        true
    }

    pub fn render(&self) -> String {
        let mut out = self.lines.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    /// Persist atomically with Unix mode `0600`.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let body = Zeroizing::new(self.render());
        model::fs::atomic_write(path, body.as_bytes(), Some(ENV_FILE_MODE))
    }
}

fn bad_line(line_no: usize, msg: &str) -> Error {
    Error::InvalidArgument(format!("invalid `.env` line {line_no}: {msg}").into())
}

fn split_assignment(line: &str) -> Option<(&str, &str)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let body = trimmed
        .strip_prefix("export ")
        .unwrap_or(trimmed)
        .trim_start();
    let idx = body.bytes().position(|b| b == b'=' || b == b':')?;
    Some((body[..idx].trim(), &body[idx + 1..]))
}

fn check_quote_trailing(trailing: &str, line_no: usize) -> Result<()> {
    let trailing = trailing.trim();
    if !trailing.is_empty() && !trailing.starts_with('#') {
        return Err(bad_line(
            line_no,
            "unexpected trailing characters after closing quote",
        ));
    }
    Ok(())
}

fn parse_dotenv_value(raw: &str, env: &BTreeMap<String, String>, line_no: usize) -> Result<String> {
    if raw.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = raw.strip_prefix('\'') {
        // Single-quoted literal: no escape expansion, no variable interpolation.
        let Some(end) = rest.find('\'') else {
            return Err(bad_line(line_no, "unterminated single-quoted value"));
        };
        check_quote_trailing(&rest[end + 1..], line_no)?;
        return Ok(rest[..end].to_owned());
    }
    if let Some(rest) = raw.strip_prefix('"') {
        // Double-quoted value: decode escapes, then expand `${VAR}` / `$VAR`.
        let mut unescaped = String::with_capacity(rest.len().saturating_sub(1));
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err(bad_line(
                            line_no,
                            "trailing backslash in double-quoted value",
                        ));
                    };
                    let decoded = match next {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '"' => '"',
                        '\\' => '\\',
                        other => {
                            unescaped.push('\\');
                            other
                        }
                    };
                    unescaped.push(decoded);
                }
                '"' => {
                    closed = true;
                    break;
                }
                other => unescaped.push(other),
            }
        }
        if !closed {
            return Err(bad_line(line_no, "unterminated double-quoted value"));
        }
        check_quote_trailing(chars.as_str(), line_no)?;
        reject_unsupported_shell_syntax(&unescaped, line_no)?;
        return Ok(if unescaped.contains('$') {
            interpolate_env_str(&unescaped, env)
        } else {
            unescaped
        });
    }

    // Unquoted value: strip trailing `# comment` preceded by whitespace.
    let without_comment = strip_unquoted_comment(raw).trim_end();
    reject_unsupported_shell_syntax(without_comment, line_no)?;
    Ok(interpolate_env_str(without_comment, env))
}

fn strip_unquoted_comment(raw: &str) -> &str {
    let b = raw.as_bytes();
    (0..b.len())
        .find(|&i| b[i] == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace()))
        .map_or(raw, |i| &raw[..i])
}

fn reject_unsupported_shell_syntax(val: &str, line_no: usize) -> Result<()> {
    if val.contains("$(") || val.contains('`') {
        return Err(bad_line(
            line_no,
            "shell command substitution is not supported",
        ));
    }
    Ok(())
}

/// Expand Compose-style `$$`, `${VAR}`, `${VAR:-default}`, `${VAR-default}`, and `$VAR`
/// references against `env`.
pub(crate) fn interpolate_env_str(input: &str, env: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && bytes.get(i + 1) == Some(&b'$') {
            out.push('$');
            i += 2;
        } else if bytes[i] != b'$' {
            let Some(ch) = input[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        } else if bytes.get(i + 1) == Some(&b'$') {
            out.push('$');
            i += 2;
        } else if bytes.get(i + 1) == Some(&b'{')
            && let Some(rel) = input[i + 2..].find('}')
        {
            out.push_str(eval_braced_var(&input[i + 2..i + 2 + rel], env));
            i += rel + 3;
        } else if bytes
            .get(i + 1)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            let mut end = i + 2;
            while bytes
                .get(end)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                end += 1;
            }
            if let Some(val) = env.get(&input[i + 1..end]) {
                out.push_str(val);
            }
            i = end;
        } else {
            out.push('$');
            i += 1;
        }
    }
    out
}

fn eval_braced_var<'a>(inner: &'a str, env: &'a BTreeMap<String, String>) -> &'a str {
    if let Some((var, default)) = inner.split_once(":-") {
        env.get(var.trim())
            .map(String::as_str)
            .filter(|v| !v.is_empty())
            .unwrap_or(default)
    } else if let Some((var, default)) = inner.split_once('-') {
        env.get(var.trim()).map_or(default, String::as_str)
    } else {
        env.get(inner.trim()).map_or("", String::as_str)
    }
}
