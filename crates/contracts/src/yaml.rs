//! Bounded YAML-subset/JSON parser and deterministic YAML emission for declarative documents.

use crate::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde_json::{Map, Number, Value};

const MAX_YAML_LINES: usize = 8_192;
const MAX_YAML_DEPTH: usize = 32;
/// YAML 1.2.2 §8.2.2 limits implicit mapping keys to 1024 Unicode characters.
const MAX_IMPLICIT_KEY_CHARS: usize = 1024;
/// libyaml-based consumers enforce the 1024-unit implicit key limit in UTF-8 bytes.
/// The emitter switches to explicit `? key` form above this byte cutoff so emitted
/// YAML remains accepted by both YAML 1.2.2 and libyaml parsers.
const MAX_EMITTED_IMPLICIT_KEY_BYTES: usize = 1024;

/// Parse either JSON or standard declarative YAML into [`serde_json::Value`].
pub fn parse_json_or_yaml(raw: &str) -> Result<Value> {
    if raw.len() > MAX_CONFIG_BYTES {
        return Err(Error::InvalidArgument(
            "manifest exceeds maximum 256 KiB size".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::InvalidArgument("empty authz manifest".into()));
    }
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|e| Error::InvalidArgument(format!("invalid JSON manifest: {e}").into()));
    }
    let lines = preprocess_lines(trimmed)?;
    if lines.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let (val, next) = parse_block(&lines, 0, lines[0].indent, 0)?;
    if next < lines.len() {
        return Err(Error::InvalidArgument(
            "unexpected trailing YAML content".into(),
        ));
    }
    Ok(val)
}

#[derive(Clone, Debug)]
struct YamlLine {
    indent: usize,
    text: String,
}

fn preprocess_lines(raw: &str) -> Result<Vec<YamlLine>> {
    let mut out = Vec::new();
    for raw_line in raw.lines() {
        if out.len() >= MAX_YAML_LINES {
            return Err(Error::InvalidArgument(
                "YAML manifest exceeds line limit".into(),
            ));
        }
        let no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let stripped = strip_unquoted_comment(no_cr);
        let trimmed_end = stripped.trim_end();
        if trimmed_end.trim().is_empty()
            || trimmed_end.trim() == "---"
            || trimmed_end.trim() == "..."
        {
            continue;
        }
        let indent = trimmed_end.bytes().take_while(|&b| b == b' ').count();
        if trimmed_end[..indent].contains('\t') {
            return Err(Error::InvalidArgument(
                "YAML indentation cannot contain tabs".into(),
            ));
        }
        out.push(YamlLine {
            indent,
            text: trimmed_end[indent..].to_owned(),
        });
    }
    Ok(out)
}

fn strip_unquoted_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
        } else if !in_double && b == b'\'' {
            in_single = !in_single;
        } else if !in_single
            && !in_double
            && b == b'#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            return &line[..i];
        }
    }
    line
}

fn parse_block(
    lines: &[YamlLine],
    start: usize,
    base_indent: usize,
    depth: usize,
) -> Result<(Value, usize)> {
    if depth > MAX_YAML_DEPTH {
        return Err(Error::InvalidArgument(
            "YAML nesting exceeds depth limit".into(),
        ));
    }
    if start >= lines.len() {
        return Ok((Value::Null, start));
    }
    if is_seq_item(&lines[start].text) {
        parse_sequence(lines, start, base_indent, depth)
    } else {
        parse_mapping(lines, start, base_indent, depth)
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_sequence(
    lines: &[YamlLine],
    mut idx: usize,
    base_indent: usize,
    depth: usize,
) -> Result<(Value, usize)> {
    let mut items = Vec::new();
    while idx < lines.len() && lines[idx].indent == base_indent && is_seq_item(&lines[idx].text) {
        let rest = lines[idx].text.strip_prefix('-').unwrap_or("").trim_start();
        if rest.is_empty() {
            idx += 1;
            if idx < lines.len() && lines[idx].indent > base_indent {
                let child_indent = lines[idx].indent;
                let (val, next_idx) = parse_block(lines, idx, child_indent, depth + 1)?;
                items.push(val);
                idx = next_idx;
            } else {
                items.push(Value::Null);
            }
        } else if let Some((k, v_opt)) = split_key_value(rest)? {
            let item_indent = base_indent + 2;
            let mut map = Map::new();
            let (first_val, mut next_idx) =
                parse_key_rhs(lines, idx, item_indent, v_opt, depth + 1)?;
            map.insert(k, first_val);
            while next_idx < lines.len()
                && lines[next_idx].indent >= item_indent
                && !is_seq_item(&lines[next_idx].text)
            {
                let (sub_k, sub_v_opt) = split_key_value(&lines[next_idx].text)?
                    .ok_or_else(|| Error::InvalidArgument("expected YAML mapping key".into()))?;
                let (sub_val, after_sub) = parse_key_rhs(
                    lines,
                    next_idx,
                    lines[next_idx].indent,
                    sub_v_opt,
                    depth + 1,
                )?;
                map.insert(sub_k, sub_val);
                next_idx = after_sub;
            }
            items.push(Value::Object(map));
            idx = next_idx;
        } else {
            items.push(parse_scalar_or_flow(rest)?);
            idx += 1;
        }
    }
    Ok((Value::Array(items), idx))
}

fn parse_mapping(
    lines: &[YamlLine],
    mut idx: usize,
    base_indent: usize,
    depth: usize,
) -> Result<(Value, usize)> {
    let mut map = Map::new();
    while idx < lines.len() && lines[idx].indent == base_indent && !is_seq_item(&lines[idx].text) {
        if let Some(rest) = lines[idx].text.strip_prefix("? ") {
            let key = parse_quoted_explicit_key(rest.trim())?;
            let next = idx + 1;
            if next < lines.len() && lines[next].indent > base_indent {
                return Err(Error::InvalidArgument(
                    "unsupported multiline YAML explicit mapping key".into(),
                ));
            }
            if next < lines.len()
                && lines[next].indent == base_indent
                && (lines[next].text == ":" || lines[next].text.starts_with(": "))
            {
                let after = lines[next].text.strip_prefix(':').unwrap_or("").trim();
                let val_opt = (!after.is_empty()).then_some(after);
                let (val, after_val) = parse_key_rhs(lines, next, base_indent, val_opt, depth + 1)?;
                map.insert(key, val);
                idx = after_val;
            } else {
                map.insert(key, Value::Null);
                idx = next;
            }
        } else {
            let (key, val_opt) = split_key_value(&lines[idx].text)?
                .ok_or_else(|| Error::InvalidArgument("expected YAML 'key: value' entry".into()))?;
            let (val, next_idx) = parse_key_rhs(lines, idx, base_indent, val_opt, depth + 1)?;
            map.insert(key, val);
            idx = next_idx;
        }
    }
    Ok((Value::Object(map), idx))
}

fn parse_key_rhs(
    lines: &[YamlLine],
    idx: usize,
    base_indent: usize,
    rhs: Option<&str>,
    depth: usize,
) -> Result<(Value, usize)> {
    match rhs {
        Some("|" | ">") => {
            let fold = rhs == Some(">");
            let mut next = idx + 1;
            if next >= lines.len() || lines[next].indent <= base_indent {
                return Ok((Value::String(String::new()), next));
            }
            let block_indent = lines[next].indent;
            let mut parts = Vec::new();
            while next < lines.len() && lines[next].indent >= block_indent {
                let extra = " ".repeat(lines[next].indent - block_indent);
                parts.push(format!("{extra}{}", lines[next].text));
                next += 1;
            }
            let joined = if fold {
                parts.join(" ")
            } else {
                parts.join("\n")
            };
            Ok((Value::String(joined), next))
        }
        Some(scalar) => Ok((parse_scalar_or_flow(scalar)?, idx + 1)),
        None => {
            let next = idx + 1;
            if next < lines.len() && lines[next].indent > base_indent {
                parse_block(lines, next, lines[next].indent, depth)
            } else if next < lines.len()
                && lines[next].indent == base_indent
                && is_seq_item(&lines[next].text)
            {
                parse_sequence(lines, next, base_indent, depth)
            } else {
                Ok((Value::Null, next))
            }
        }
    }
}

fn split_key_value(line: &str) -> Result<Option<(String, Option<&str>)>> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if !in_single && b == b'"' {
            in_double = !in_double;
        } else if !in_double && b == b'\'' {
            in_single = !in_single;
        } else if !in_single && !in_double && b == b':' {
            let after = &line[i + 1..];
            if after.is_empty() || after.starts_with(' ') {
                let raw_key = line[..i].trim();
                if raw_key.chars().count() > MAX_IMPLICIT_KEY_CHARS {
                    return Err(Error::InvalidArgument(
                        "YAML implicit mapping key exceeds 1024 characters".into(),
                    ));
                }
                let Some(key) = unquote_key(raw_key) else {
                    return Ok(None);
                };
                let rhs = after.trim();
                return Ok(Some((key, (!rhs.is_empty()).then_some(rhs))));
            }
        }
    }
    Ok(None)
}

fn parse_quoted_explicit_key(raw: &str) -> Result<String> {
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        unquote_str(raw)
    } else {
        Err(Error::InvalidArgument(
            "unsupported YAML explicit mapping key".into(),
        ))
    }
}

fn unquote_key(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        unquote_str(raw).ok()
    } else {
        Some(raw.to_owned())
    }
}

fn unquote_str(raw: &str) -> Result<String> {
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        serde_json::from_str::<String>(raw)
            .map_err(|_| Error::InvalidArgument("invalid quoted YAML string".into()))
    } else if raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2 {
        Ok(raw[1..raw.len() - 1].replace("''", "'"))
    } else {
        Ok(raw.to_owned())
    }
}

fn parse_scalar_or_flow(raw: &str) -> Result<Value> {
    let t = raw.trim();
    if (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']')) {
        return serde_json::from_str(t).map_err(|e| {
            Error::InvalidArgument(format!("invalid inline JSON/YAML value: {e}").into())
        });
    }
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        return Ok(Value::String(unquote_str(t)?));
    }
    match t {
        "null" | "~" => Ok(Value::Null),
        "true" => Ok(Value::Bool(true)),
        "false" => Ok(Value::Bool(false)),
        _ => {
            if let Ok(i) = t.parse::<i64>() {
                return Ok(Value::Number(Number::from(i)));
            }
            if let Ok(u) = t.parse::<u64>() {
                return Ok(Value::Number(Number::from(u)));
            }
            if let Ok(f) = t.parse::<f64>()
                && f.is_finite()
                && let Some(num) = Number::from_f64(f)
            {
                return Ok(Value::Number(num));
            }
            Ok(Value::String(t.to_owned()))
        }
    }
}

/// Emit a deterministic block-style YAML document. Quoting strings with the
/// JSON escape grammar prevents YAML implicit typing (including YAML 1.1
/// booleans and timestamps). Empty collections retain their exact type.
pub fn emit_yaml(value: &Value) -> String {
    let mut out = String::new();
    emit_node(value, 0, &mut out);
    out
}

fn is_block(value: &Value) -> bool {
    matches!(value, Value::Object(map) if !map.is_empty())
        || matches!(value, Value::Array(items) if !items.is_empty())
}

fn emit_node(value: &Value, indent: usize, out: &mut String) {
    let padding = " ".repeat(indent);
    match value {
        Value::Object(map) if !map.is_empty() => {
            let mut keys: Vec<_> = map.keys().collect();
            keys.sort_unstable();
            let mut encoded_key = String::new();
            for key in keys {
                encoded_key.clear();
                emit_quoted(key, &mut encoded_key);
                if encoded_key.len() > MAX_EMITTED_IMPLICIT_KEY_BYTES {
                    out.push_str(&padding);
                    out.push_str("? ");
                    out.push_str(&encoded_key);
                    out.push('\n');
                    out.push_str(&padding);
                    out.push(':');
                } else {
                    out.push_str(&padding);
                    out.push_str(&encoded_key);
                    out.push(':');
                }
                emit_after_indicator(&map[key], indent, out);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for item in items {
                out.push_str(&padding);
                out.push('-');
                emit_after_indicator(item, indent, out);
            }
        }
        _ => {
            out.push_str(&padding);
            emit_scalar(value, out);
            out.push('\n');
        }
    }
}

fn emit_after_indicator(value: &Value, indent: usize, out: &mut String) {
    if is_block(value) {
        out.push('\n');
        emit_node(value, indent + 2, out);
    } else {
        out.push(' ');
        emit_scalar(value, out);
        out.push('\n');
    }
}

fn emit_scalar(value: &Value, out: &mut String) {
    if let Value::String(text) = value {
        emit_quoted(text, out);
    } else {
        out.push_str(&value.to_string());
    }
}

fn emit_quoted(text: &str, out: &mut String) {
    // JSON double-quoted syntax is a subset of YAML. Escape the additional
    // Unicode controls and separators that YAML would reject or fold.
    for ch in Value::String(text.to_owned()).to_string().chars() {
        if matches!(
            ch,
            '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}' | '\u{fffe}' | '\u{ffff}'
        ) {
            out.push_str(&format!("\\u{:04x}", u32::from(ch)));
        } else {
            out.push(ch);
        }
    }
}
