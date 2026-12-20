//! PostgreSQL text-format COPY field codec.

use super::wire::{self, BoundedWriter, FormatSpec, NULL_MARKER};
use contracts::rdb::{RdbError, RdbResult};

pub(super) const SPEC: FormatSpec = FormatSpec {
    skip_blank_lines: false,
    decode_field,
    encode_field,
};

fn encode_field(out: &mut BoundedWriter<'_>, value: &str) -> RdbResult<()> {
    let mut start = 0;
    for (idx, ch) in value.char_indices() {
        let escaped: Option<&[u8]> = match ch {
            '\\' => Some(b"\\\\"),
            '\t' => Some(b"\\t"),
            '\n' => Some(b"\\n"),
            '\r' => Some(b"\\r"),
            c if c == out.delimiter => None,
            _ => continue,
        };
        if idx > start {
            out.push(&value.as_bytes()[start..idx])?;
        }
        match escaped {
            Some(bytes) => out.push(bytes)?,
            None => {
                out.push(b"\\")?;
                out.push_delim()?;
            }
        }
        start = idx + ch.len_utf8();
    }
    if start < value.len() {
        out.push(&value.as_bytes()[start..])?;
    }
    Ok(())
}

fn decode_field(
    text: &str,
    mut pos: usize,
    delim: &str,
) -> RdbResult<(Option<String>, usize, bool)> {
    let bytes = text.as_bytes();
    if bytes[pos..].starts_with(NULL_MARKER.as_bytes())
        && let Some((next_pos, more)) = wire::term_at(bytes, pos + NULL_MARKER.len(), delim)
    {
        return Ok((None, next_pos, more));
    }
    let mut span_start = pos;
    let mut value: Option<String> = None;
    let (next_pos, more) = loop {
        let Some(ch) = text[pos..].chars().next() else {
            break (pos, false);
        };
        if let Some(term) = wire::term_at(bytes, pos, delim) {
            break term;
        }
        if ch == '\\' {
            let buf = value.get_or_insert_with(String::new);
            buf.push_str(&text[span_start..pos]);
            pos += 1;
            let Some(esc) = text[pos..].chars().next() else {
                return Err(RdbError::invalid_text_rep(
                    "unterminated escape sequence in COPY text field",
                ));
            };
            let decoded = match esc {
                '\\' => '\\',
                't' => '\t',
                'n' => '\n',
                'r' => '\r',
                c if delim.starts_with(c) => c,
                _ => {
                    return Err(RdbError::invalid_text_rep(format!(
                        "invalid escape sequence '\\{esc}' in COPY text field"
                    )));
                }
            };
            buf.push(decoded);
            pos += esc.len_utf8();
            span_start = pos;
            continue;
        }
        pos += ch.len_utf8();
    };
    let field = if let Some(mut buf) = value {
        buf.push_str(&text[span_start..pos]);
        buf
    } else {
        text[span_start..pos].to_owned()
    };
    Ok((Some(field), next_pos, more))
}
