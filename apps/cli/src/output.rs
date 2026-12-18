//! Global output formatting (`table`, `json`, `yaml`) and global flag extraction.

use crate::text;
use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeSet, ffi::OsString, fmt::Write as _, path::PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OutputFormat {
    #[default]
    Json,
    Table,
    Yaml,
}

impl OutputFormat {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "table" => Ok(Self::Table),
            "json" => Ok(Self::Json),
            "yaml" | "yml" => Ok(Self::Yaml),
            _ => Err(Error::InvalidArgument(
                "invalid --output format (expected table, json, or yaml)".into(),
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Table => "table",
            Self::Json => "json",
            Self::Yaml => "yaml",
        }
    }

    /// Render and print `value` to stdout in this output format.
    pub fn present<T: Serialize>(self, value: &T) -> Result<()> {
        print_output(self, value)
    }
}

#[derive(Clone, Debug, Default)]
pub struct GlobalFlags {
    pub output: Option<OutputFormat>,
    pub context: Option<String>,
    pub ca_file: Option<PathBuf>,
}

/// Extract global `--output` (`-o`), `--context`, and `--ca-file` flags from anywhere before `--`.
pub fn extract_global_flags(args: &[OsString]) -> Result<(GlobalFlags, Vec<OsString>)> {
    let mut flags = GlobalFlags::default();
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0;
    let mut after_double_dash = false;
    while i < args.len() {
        let arg = text(&args[i])?;
        if after_double_dash {
            rest.push(args[i].clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            rest.push(args[i].clone());
            i += 1;
            continue;
        }
        if arg == "--output" || arg == "-o" {
            let val = args.get(i + 1).ok_or(Error::InvalidArgument(
                "--output requires table, json, or yaml".into(),
            ))?;
            flags.output = Some(OutputFormat::parse(text(val)?)?);
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--output=") {
            flags.output = Some(OutputFormat::parse(val)?);
            i += 1;
        } else if arg == "--context" {
            let val = args.get(i + 1).ok_or(Error::InvalidArgument(
                "--context requires a context name".into(),
            ))?;
            flags.context = Some(text(val)?.to_owned());
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--context=") {
            if val.is_empty() {
                return Err(Error::InvalidArgument(
                    "--context requires a context name".into(),
                ));
            }
            flags.context = Some(val.to_owned());
            i += 1;
        } else if arg == "--ca-file" {
            let val = args.get(i + 1).ok_or(Error::InvalidArgument(
                "--ca-file requires a PEM file path".into(),
            ))?;
            if val.is_empty() {
                return Err(Error::InvalidArgument(
                    "--ca-file requires a PEM file path".into(),
                ));
            }
            flags.ca_file = Some(PathBuf::from(val));
            i += 2;
        } else if let Some(val) = arg.strip_prefix("--ca-file=") {
            if val.is_empty() {
                return Err(Error::InvalidArgument(
                    "--ca-file requires a PEM file path".into(),
                ));
            }
            flags.ca_file = Some(PathBuf::from(val));
            i += 1;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    if flags.output.is_none()
        && let Some(raw) = env_non_empty("GAMJA_OUTPUT")
    {
        flags.output = Some(OutputFormat::parse(&raw)?);
    }
    if flags.ca_file.is_none()
        && let Some(raw) = env_non_empty("GAMJA_CA_FILE")
    {
        flags.ca_file = Some(PathBuf::from(raw));
    }
    Ok((flags, rest))
}

/// Read a trimmed non-empty environment variable value.
pub fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Serialize `value` as pretty-printed JSON, mapping serialization errors to [`Error::Backend`].
pub fn to_pretty_json<T: Serialize>(value: &T) -> Result<String> {
    serde_json::to_string_pretty(value).map_err(Error::backend)
}

pub fn print_output<T: Serialize>(format: OutputFormat, value: &T) -> Result<()> {
    let val = serde_json::to_value(value).map_err(Error::backend)?;
    println!("{}", render_value(format, &val)?);
    Ok(())
}

/// Parse a JSON string and present it using `format` (`table`, `json`, or `yaml`).
pub fn print_json_str(format: OutputFormat, raw: &str) -> Result<()> {
    let val: Value = serde_json::from_str(raw).map_err(Error::backend)?;
    print_output(format, &val)
}

/// Parse a JSON byte payload and present it using `format` (`table`, `json`, or `yaml`).
pub fn print_json_bytes(format: OutputFormat, raw: &[u8], invalid_msg: &'static str) -> Result<()> {
    let val: Value =
        serde_json::from_slice(raw).map_err(|_| Error::Corruption(invalid_msg.into()))?;
    print_output(format, &val)
}

pub fn render_value(format: OutputFormat, value: &Value) -> Result<String> {
    match format {
        OutputFormat::Json => to_pretty_json(value),
        OutputFormat::Yaml => Ok(render_yaml(value)),
        OutputFormat::Table => Ok(render_table(value)),
    }
}

pub fn render_yaml(value: &Value) -> String {
    let mut out = String::new();
    write_yaml_value(&mut out, value, 0, true);
    if out.ends_with('\n') {
        out.pop();
    }
    out
}

fn write_yaml_value(out: &mut String, value: &Value, indent: usize, inline_scalar: bool) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => write_yaml_string(out, s),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            if !inline_scalar {
                out.push('\n');
            }
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 || !inline_scalar {
                    write_indent(out, indent);
                }
                out.push_str("- ");
                match item {
                    Value::Object(map) if !map.is_empty() => {
                        write_yaml_map_entries(out, map, indent + 2, false);
                    }
                    Value::Array(nested) if !nested.is_empty() => {
                        out.push('\n');
                        write_yaml_value(out, item, indent + 2, true);
                    }
                    _ => {
                        write_yaml_value(out, item, indent + 2, true);
                        out.push('\n');
                    }
                }
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            if !inline_scalar {
                out.push('\n');
            }
            write_yaml_map_entries(out, map, indent, !inline_scalar);
        }
    }
}

fn write_yaml_map_entries(
    out: &mut String,
    map: &serde_json::Map<String, Value>,
    indent: usize,
    indent_first: bool,
) {
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 || indent_first {
            write_indent(out, indent);
        }
        write_yaml_key(out, k);
        out.push(':');
        match v {
            Value::Object(sub) if !sub.is_empty() => {
                out.push('\n');
                write_yaml_value(out, v, indent + 2, true);
            }
            Value::Array(arr) if !arr.is_empty() => {
                out.push('\n');
                write_yaml_value(out, v, indent + 2, true);
            }
            _ => {
                out.push(' ');
                write_yaml_value(out, v, indent + 2, true);
                out.push('\n');
            }
        }
    }
}

fn write_indent(out: &mut String, indent: usize) {
    for _ in 0..indent {
        out.push(' ');
    }
}

fn write_yaml_key(out: &mut String, key: &str) {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        out.push_str(key);
    } else {
        write_yaml_string(out, key);
    }
}

fn write_yaml_string(out: &mut String, s: &str) {
    if needs_yaml_quotes(s) {
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if c.is_control() => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
    } else {
        out.push_str(s);
    }
}

fn needs_yaml_quotes(s: &str) -> bool {
    if s.is_empty() || s.trim() != s {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "null" | "~" | "true" | "false" | "yes" | "no" | "on" | "off"
    ) || s.parse::<f64>().is_ok()
    {
        return true;
    }
    let first = s.chars().next().unwrap_or(' ');
    if matches!(
        first,
        '-' | '?'
            | ':'
            | '['
            | ']'
            | '{'
            | '}'
            | ','
            | '&'
            | '*'
            | '#'
            | '!'
            | '|'
            | '>'
            | '\''
            | '"'
            | '%'
            | '@'
            | '`'
    ) {
        return true;
    }
    s.contains('\n')
        || s.contains('\r')
        || s.contains(": ")
        || s.contains(" #")
        || s.chars().any(char::is_control)
}

pub fn render_table(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(items) => render_array_table(items),
        Value::Object(map) => render_object_table(map),
    }
}

fn render_array_table(items: &[Value]) -> String {
    if items.is_empty() {
        return "(none)".to_owned();
    }
    if items.iter().all(Value::is_object) {
        let mut headers = Vec::new();
        let mut seen = BTreeSet::new();
        for item in items {
            if let Some(obj) = item.as_object() {
                for key in obj.keys() {
                    if seen.insert(key.clone()) {
                        headers.push(key.clone());
                    }
                }
            }
        }
        if headers.is_empty() {
            return "(empty objects)".to_owned();
        }
        let rows: Vec<Vec<String>> = items
            .iter()
            .map(|item| {
                headers
                    .iter()
                    .map(|h| {
                        item.get(h)
                            .map(format_cell)
                            .unwrap_or_else(|| "-".to_owned())
                    })
                    .collect()
            })
            .collect();
        return format_aligned_grid(&headers, &rows);
    }

    let mut out = String::new();
    for item in items {
        let _ = writeln!(out, "- {}", format_cell(item));
    }
    out.trim_end().to_owned()
}

fn render_object_table(map: &serde_json::Map<String, Value>) -> String {
    if map.is_empty() {
        return "(empty)".to_owned();
    }
    let mut scalar_rows = Vec::new();
    let mut sections = Vec::new();
    for (k, v) in map {
        match v {
            Value::Array(arr) if !arr.is_empty() && arr.iter().all(Value::is_object) => {
                sections.push((k.clone(), render_array_table(arr)));
            }
            Value::Array(arr) if arr.is_empty() => {
                scalar_rows.push(vec![k.clone(), "(none)".to_owned()]);
            }
            Value::Object(sub) if !sub.is_empty() && sub.len() <= 8 => {
                let mut sub_parts = Vec::new();
                for (sk, sv) in sub {
                    sub_parts.push(format!("{sk}={}", format_cell(sv)));
                }
                scalar_rows.push(vec![k.clone(), sub_parts.join(", ")]);
            }
            _ => {
                scalar_rows.push(vec![k.clone(), format_cell(v)]);
            }
        }
    }

    let mut out = String::new();
    if !scalar_rows.is_empty() {
        out.push_str(&format_aligned_grid(
            &["FIELD".to_owned(), "VALUE".to_owned()],
            &scalar_rows,
        ));
    }
    for (title, table) in sections {
        if !out.is_empty() {
            out.push_str("\n\n");
        }
        let _ = writeln!(out, "[{title}]");
        out.push_str(&table);
    }
    out
}

pub fn format_aligned_grid(headers: &[String], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (idx, cell) in row.iter().enumerate().take(cols) {
            widths[idx] = widths[idx].max(cell.chars().count());
        }
    }
    let mut out = String::new();
    write_grid_row(&mut out, headers, &widths);
    out.push('\n');
    let sep: Vec<String> = widths.iter().map(|&w| "-".repeat(w.max(1))).collect();
    write_grid_row(&mut out, &sep, &widths);
    for row in rows {
        out.push('\n');
        write_grid_row(&mut out, row, &widths);
    }
    out
}

fn write_grid_row(out: &mut String, cells: &[String], widths: &[usize]) {
    for (idx, width) in widths.iter().enumerate() {
        if idx > 0 {
            out.push_str("  ");
        }
        let cell = cells.get(idx).map(String::as_str).unwrap_or("");
        if idx + 1 == widths.len() {
            out.push_str(cell);
        } else {
            let len = cell.chars().count();
            out.push_str(cell);
            for _ in len..*width {
                out.push(' ');
            }
        }
    }
}

fn format_cell(val: &Value) -> String {
    match val {
        Value::Null => "-".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        Value::Array(arr) => {
            if arr.is_empty() {
                "[]".to_owned()
            } else if arr.len() <= 4 && arr.iter().all(|v| !v.is_object() && !v.is_array()) {
                arr.iter().map(format_cell).collect::<Vec<_>>().join(",")
            } else {
                format!("[{} items]", arr.len())
            }
        }
        Value::Object(map) => {
            if map.is_empty() {
                "{}".to_owned()
            } else {
                serde_json::to_string(val).unwrap_or_else(|_| "{...}".to_owned())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_formats_and_extracts_global_flags() -> Result<()> {
        let sample = json!([{"node": "n1", "state": "active", "iops": 1200}, {"node": "n2", "state": "degraded", "iops": 42}]);
        assert!(render_value(OutputFormat::Table, &sample)?.contains("degraded"));
        assert!(render_value(OutputFormat::Yaml, &sample)?.contains("- iops: 1200"));
        assert_eq!(
            serde_json::from_str::<Value>(&render_value(OutputFormat::Json, &sample)?).unwrap(),
            sample
        );

        let args: Vec<OsString> = [
            "status",
            "--output",
            "yaml",
            "--context=prod",
            "--ca-file=/tmp/ca.pem",
            "--controller",
            "https://127.0.0.1:7443",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let (flags, rest) = extract_global_flags(&args)?;
        assert_eq!(
            (
                flags.output,
                flags.context.as_deref(),
                flags.ca_file.as_deref(),
                rest.len(),
            ),
            (
                Some(OutputFormat::Yaml),
                Some("prod"),
                Some(std::path::Path::new("/tmp/ca.pem")),
                3,
            )
        );
        assert!(extract_global_flags(&[OsString::from("--ca-file=")]).is_err());
        assert!(
            crate::edge_client_for(
                "https://127.0.0.1:18443",
                None,
                Some(std::path::Path::new("/nonexistent/gamja-ca.pem")),
            )
            .is_err()
        );
        Ok(())
    }
}
