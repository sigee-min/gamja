//! Text and RFC 8259 JSONL formatting helpers for structured daemon log records.

use super::{Field, FieldValue, LogFormat, LogLevel};
use crate::time::{RFC3339_MAX_UNIX_MS, UtcDateTime};
use std::fmt::{self, Write as FmtWrite};

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Escape `value` per RFC 8259 Section 7 (JSON string contents, without outer quotes).
pub fn escape_json_str(value: &str, out: &mut String) {
    push_quoted_str_contents(value, LogFormat::Json, out);
}

fn push_quoted_str_contents(value: &str, format: LogFormat, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x7f' if format == LogFormat::Text => out.push_str("\\x7f"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(LOWER_HEX[(b >> 4) as usize] as char);
                out.push(LOWER_HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
}

struct JsonStringWriter<'a>(&'a mut String);

impl FmtWrite for JsonStringWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        escape_json_str(s, self.0);
        Ok(())
    }
}

/// Format Unix epoch milliseconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
///
/// Timestamps beyond the four-digit year range saturate to `9999-12-31T23:59:59.999Z`.
pub fn format_timestamp_ms(unix_ms: u64, out: &mut String) {
    let unix_ms = unix_ms.min(RFC3339_MAX_UNIX_MS);
    let dt = UtcDateTime::from_unix_secs(unix_ms / 1_000);
    let millis = unix_ms % 1_000;
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, millis
    );
}

fn push_text_single_line(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let b = c as u8;
                out.push_str("\\x");
                out.push(LOWER_HEX[(b >> 4) as usize] as char);
                out.push(LOWER_HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
}

fn needs_text_quotes(value: &str) -> bool {
    value.is_empty()
        || value
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'"' | b'\\' | b'='))
}

fn push_text_str_value(value: &str, out: &mut String) {
    if needs_text_quotes(value) {
        out.push('"');
        push_quoted_str_contents(value, LogFormat::Text, out);
        out.push('"');
    } else {
        out.push_str(value);
    }
}

fn push_text_field_value(value: FieldValue<'_>, out: &mut String) {
    match value {
        FieldValue::Str(s) => push_text_str_value(s, out),
        FieldValue::Display(v) => {
            let rendered = v.to_string();
            push_text_str_value(&rendered, out);
        }
        FieldValue::Debug(v) => {
            let rendered = format!("{v:?}");
            push_text_str_value(&rendered, out);
        }
        FieldValue::I64(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::U64(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::U128(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::Usize(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::Bool(v) => out.push_str(if v { "true" } else { "false" }),
    }
}

fn push_json_field_value(value: FieldValue<'_>, out: &mut String) {
    match value {
        FieldValue::Str(s) => {
            out.push('"');
            escape_json_str(s, out);
            out.push('"');
        }
        FieldValue::Display(v) => {
            out.push('"');
            let _ = write!(JsonStringWriter(out), "{v}");
            out.push('"');
        }
        FieldValue::Debug(v) => {
            out.push('"');
            let _ = write!(JsonStringWriter(out), "{v:?}");
            out.push('"');
        }
        FieldValue::I64(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::U64(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::U128(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::Usize(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::Bool(v) => out.push_str(if v { "true" } else { "false" }),
    }
}

pub(super) fn format_record_into(
    format: LogFormat,
    timestamp_ms: u64,
    level: LogLevel,
    component: &str,
    message: &str,
    fields: &[Field<'_>],
    out: &mut String,
) {
    match format {
        LogFormat::Text => {
            format_timestamp_ms(timestamp_ms, out);
            out.push(' ');
            out.push_str(level.as_upper_str());
            out.push(' ');
            push_text_single_line(component, out);
            if !message.is_empty() {
                out.push(' ');
                push_text_single_line(message, out);
            }
            for field in fields {
                out.push(' ');
                push_text_single_line(field.key, out);
                out.push('=');
                push_text_field_value(field.value, out);
            }
        }
        LogFormat::Json => {
            out.push_str("{\"timestamp\":\"");
            format_timestamp_ms(timestamp_ms, out);
            out.push_str("\",\"level\":\"");
            out.push_str(level.as_str());
            out.push_str("\",\"component\":\"");
            escape_json_str(component, out);
            out.push_str("\",\"message\":\"");
            escape_json_str(message, out);
            out.push('"');
            if !fields.is_empty() {
                out.push_str(",\"fields\":{");
                for (index, field) in fields.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    escape_json_str(field.key, out);
                    out.push_str("\":");
                    push_json_field_value(field.value, out);
                }
                out.push('}');
            }
            out.push('}');
        }
    }
}
