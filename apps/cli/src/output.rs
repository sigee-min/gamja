//! Global output formatting (`table`, `json`, `yaml`) and global flag extraction.

use crate::text;
use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use std::{borrow::Cow, collections::BTreeSet, ffi::OsString, fmt::Write as _, path::PathBuf};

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

pub(crate) fn write_grid(out: &mut String, headers: &[&str], cells: &[Cow<'_, str>]) {
    let cols = headers.len();
    let mut widths: Vec<_> = headers.iter().map(|h| h.chars().count()).collect();
    for row in cells.chunks_exact(cols) {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let last = cols.saturating_sub(1);
    let est = widths.iter().sum::<usize>() + last * 2 + 1;
    out.reserve(est.saturating_mul(cells.len() / cols.max(1) + 2));
    write_grid_line(out, &widths, headers.iter().copied());
    out.push('\n');
    for (i, &w) in widths.iter().enumerate() {
        out.push_str(if i > 0 { "  " } else { "" });
        out.extend(std::iter::repeat_n('-', w.max(1)));
    }
    for row in cells.chunks_exact(cols) {
        out.push('\n');
        write_grid_line(out, &widths, row.iter().map(Cow::as_ref));
    }
}

fn write_grid_line<'a>(out: &mut String, widths: &[usize], cells: impl Iterator<Item = &'a str>) {
    let last = widths.len().saturating_sub(1);
    for (i, (&w, cell)) in widths.iter().zip(cells).enumerate() {
        out.push_str(if i > 0 { "  " } else { "" });
        out.push_str(cell);
        if i != last {
            out.extend(std::iter::repeat_n(
                ' ',
                w.saturating_sub(cell.chars().count()),
            ));
        }
    }
}

pub(crate) fn write_section_title(out: &mut String, title: &str) {
    let sep = if out.is_empty() { "" } else { "\n\n" };
    let _ = writeln!(out, "{sep}[{title}]");
}

pub fn render_table(value: &Value) -> String {
    let mut out = String::new();
    match value {
        Value::Null => out.push_str("null"),
        Value::Array(items) => write_array_table(&mut out, items),
        Value::Object(map) => write_object_table(&mut out, map),
        _ => return cell_text(value).into_owned(),
    }
    out
}

fn write_array_table(out: &mut String, items: &[Value]) {
    if items.is_empty() {
        return out.push_str("(none)");
    }
    if !items.iter().all(Value::is_object) {
        let start = out.len();
        for (i, item) in items.iter().enumerate() {
            let _ = write!(
                out,
                "{}- {}",
                if i > 0 { "\n" } else { "" },
                cell_text(item)
            );
        }
        return out.truncate(start + out[start..].trim_end().len());
    }
    let (mut headers, mut seen) = (Vec::new(), BTreeSet::new());
    for obj in items.iter().filter_map(Value::as_object) {
        for k in obj.keys() {
            if seen.insert(k.as_str()) {
                headers.push(k.as_str());
            }
        }
    }
    if headers.is_empty() {
        return out.push_str("(empty objects)");
    }
    let mut cells = Vec::with_capacity(items.len() * headers.len());
    for it in items {
        for &h in &headers {
            cells.push(it.get(h).map_or(Cow::Borrowed("-"), cell_text));
        }
    }
    write_grid(out, &headers, &cells);
}

fn write_object_table(out: &mut String, map: &serde_json::Map<String, Value>) {
    if map.is_empty() {
        return out.push_str("(empty)");
    }
    let is_sec =
        |v: &Value| matches!(v, Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_object));
    let mut scalars = Vec::new();
    let mut sections = Vec::new();
    for (k, v) in map {
        if let Value::Array(a) = v
            && is_sec(v)
        {
            sections.push((k.as_str(), a.as_slice()));
            continue;
        }
        let val = match v {
            Value::Array(a) if a.is_empty() => Cow::Borrowed("(none)"),
            Value::Object(sub) if !sub.is_empty() && sub.len() <= 8 => {
                let mut s = String::new();
                for (i, (sk, sv)) in sub.iter().enumerate() {
                    let _ = write!(s, "{}{sk}={}", if i > 0 { ", " } else { "" }, cell_text(sv));
                }
                Cow::Owned(s)
            }
            _ => cell_text(v),
        };
        scalars.push(Cow::Borrowed(k.as_str()));
        scalars.push(val);
    }
    if !scalars.is_empty() {
        write_grid(out, &["FIELD", "VALUE"], &scalars);
    }
    for (k, a) in sections {
        write_section_title(out, k);
        write_array_table(out, a);
    }
}

fn cell_text(val: &Value) -> Cow<'_, str> {
    match val {
        Value::Null => Cow::Borrowed("-"),
        Value::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
        Value::Number(n) => Cow::Owned(n.to_string()),
        Value::String(s) => Cow::Borrowed(s),
        Value::Array(a) if a.is_empty() => Cow::Borrowed("[]"),
        Value::Array(a) if a.len() <= 4 && a.iter().all(|v| !v.is_object() && !v.is_array()) => {
            let mut s = String::new();
            for (i, v) in a.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push_str(&cell_text(v));
            }
            Cow::Owned(s)
        }
        Value::Array(a) => Cow::Owned(format!("[{} items]", a.len())),
        Value::Object(m) if m.is_empty() => Cow::Borrowed("{}"),
        Value::Object(_) => {
            Cow::Owned(serde_json::to_string(val).unwrap_or_else(|_| "{...}".to_owned()))
        }
    }
}
