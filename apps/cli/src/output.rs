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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GlobalFlags {
    pub output: Option<OutputFormat>,
    pub context: Option<String>,
    pub ca_file: Option<PathBuf>,
}

/// Extract global `--output` (`-o`), `--context`, and `--ca-file` flags from anywhere before `--`.
pub fn extract_global_flags(args: &[OsString]) -> Result<(GlobalFlags, Vec<OsString>)> {
    let (mut flags, mut rest) = (GlobalFlags::default(), Vec::with_capacity(args.len()));
    let (mut iter, mut after_double_dash) = (args.iter(), false);
    while let Some(raw) = iter.next() {
        let arg = text(raw)?;
        if after_double_dash || arg == "--" || !arg.starts_with('-') {
            after_double_dash |= arg == "--";
            rest.push(raw.clone());
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (arg, None),
        };
        let missing = match (name, inline) {
            ("--output", _) | ("-o", None) => "--output requires table, json, or yaml",
            ("--context", _) => "--context requires a context name",
            ("--ca-file", _) => "--ca-file requires a PEM file path",
            _ => {
                rest.push(raw.clone());
                continue;
            }
        };
        let value: &std::ffi::OsStr = match inline {
            Some(v) => v.as_ref(),
            None => iter.next().ok_or(Error::InvalidArgument(missing.into()))?,
        };
        let err = Error::InvalidArgument(missing.into());
        match (name, value.to_str()) {
            ("--context", _) if inline == Some("") => return Err(err),
            ("--context", Some(v)) => flags.context = Some(v.to_owned()),
            ("--ca-file", _) if value.is_empty() => return Err(err),
            ("--ca-file", _) => flags.ca_file = Some(PathBuf::from(value)),
            ("--output" | "-o", Some(v)) => flags.output = Some(OutputFormat::parse(v)?),
            _ => return Err(Error::InvalidArgument("argument must be UTF-8".into())),
        }
    }
    if flags.output.is_none()
        && let Some(r) = env_non_empty("GAMJA_OUTPUT")
    {
        flags.output = Some(OutputFormat::parse(&r)?);
    }
    if flags.ca_file.is_none() {
        flags.ca_file = env_non_empty("GAMJA_CA_FILE").map(PathBuf::from);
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
    print_value(format, &val)
}

pub fn print_value(format: OutputFormat, value: &Value) -> Result<()> {
    println!("{}", render_value(format, value)?);
    Ok(())
}

/// Parse a JSON byte payload and present it using `format` (`table`, `json`, or `yaml`).
pub fn print_json_bytes(format: OutputFormat, raw: &[u8], invalid_msg: &'static str) -> Result<()> {
    let val: Value =
        serde_json::from_slice(raw).map_err(|_| Error::Corruption(invalid_msg.into()))?;
    print_value(format, &val)
}

pub fn render_value(format: OutputFormat, value: &Value) -> Result<String> {
    match format {
        OutputFormat::Json => to_pretty_json(value),
        OutputFormat::Yaml => {
            let mut out = serde_yaml_ng::to_string(value).map_err(Error::backend)?;
            if out.ends_with('\n') {
                out.pop();
            }
            Ok(out)
        }
        OutputFormat::Table => Ok(render_table(value)),
    }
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
    let mut scalars = Vec::new();
    let mut sections = Vec::new();
    for (k, v) in map {
        if let Value::Array(a) = v
            && !a.is_empty()
            && a.iter().all(Value::is_object)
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

#[cfg(test)]
mod tests {
    use super::{OutputFormat::*, *};
    #[test]
    fn extract_global_flags_contract() {
        let g = |s: &str| extract_global_flags(&s.split(' ').map(Into::into).collect::<Vec<_>>());
        let (f, r) = g("--output json -o yaml --output=table x").unwrap();
        assert!((f.output, &f.context, &f.ca_file) == (Some(Table), &None, &None) && r == ["x"]);
        let (f, r) = g("--context a --context=b=c --context ").unwrap();
        assert!((f.output, &f.context, &f.ca_file, r.len()) == (None, &Some("".into()), &None, 0));
        let (f, r) = g("--ca-file a --ca-file=b=c -o=json -- --output y").unwrap();
        assert!((f.output, &f.context, &f.ca_file) == (None, &None, &Some("b=c".into())));
        assert_eq!(r, ["-o=json", "--", "--output", "y"]);
        let (f, r) = g("--context --output --ca-file -- -o json").unwrap();
        assert!((f.output, f.context.as_deref()) == (Some(Json), Some("--output")));
        assert!(f.ca_file.as_deref() == Some("--".as_ref()) && r.is_empty());
        let e = g("--context=").unwrap_err().to_string();
        assert_eq!(e, "invalid argument: --context requires a context name");
        #[cfg(unix)]
        {
            let ca = <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"ca-\xff");
            let (f, r) = extract_global_flags(&["--ca-file".into(), ca.into()]).unwrap();
            assert!((f.output, &f.context, &f.ca_file) == (None, &None, &Some(ca.into())));
            assert!(r.is_empty());
        }
        use placement::{plan_file, replication as r};
        let p = ".".as_ref();
        let m = "invalid argument: placement inventory must be a regular file";
        assert_eq!(plan_file(p).unwrap_err().to_string(), m);
        assert_eq!(r::plan_quorum_file(p).unwrap_err().to_string(), m);
        assert_eq!(r::plan_stripe_file(p).unwrap_err().to_string(), m);
        let v = serde_json::json!({"b": 1.5, "a": 9007199254740993_u64});
        print_value(Json, &v).unwrap();
        let j = render_value(Json, &v).unwrap();
        assert_eq!(j, "{\n  \"a\": 9007199254740993,\n  \"b\": 1.5\n}");
        let e = print_json_bytes(Json, b"{", "bad").unwrap_err().to_string();
        assert_eq!(e, "corruption: bad");
    }
}
