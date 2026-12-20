//! CSV COPY field codec.

use super::wire::{self, BoundedWriter, END_OF_COPY_MARKER, FormatSpec, NULL_MARKER};
use contracts::rdb::{RdbError, RdbResult};

pub(super) const SPEC: FormatSpec = FormatSpec {
    skip_blank_lines: true,
    decode_field,
    encode_field,
};

fn encode_field(out: &mut BoundedWriter<'_>, value: &str) -> RdbResult<()> {
    let quote = value.is_empty()
        || value == NULL_MARKER
        || value == END_OF_COPY_MARKER
        || value.contains([out.delimiter, '"', '\n', '\r']);
    if !quote {
        return out.push(value.as_bytes());
    }
    out.push(b"\"")?;
    for (i, part) in value.split('"').enumerate() {
        if i > 0 {
            out.push(b"\"\"")?;
        }
        out.push(part.as_bytes())?;
    }
    out.push(b"\"")
}

fn decode_field(
    text: &str,
    mut pos: usize,
    delim: &str,
) -> RdbResult<(Option<String>, usize, bool)> {
    let bytes = text.as_bytes();
    if bytes[pos] == b'"' {
        pos += 1;
        let mut value = String::new();
        loop {
            let Some(rel) = bytes[pos..].iter().position(|&b| b == b'"') else {
                return Err(RdbError::invalid_text_rep("unterminated CSV quoted field"));
            };
            value.push_str(&text[pos..pos + rel]);
            pos += rel + 1;
            if bytes.get(pos) == Some(&b'"') {
                pos += 1;
                value.push('"');
            } else {
                break;
            }
        }
        let (next_pos, more) = wire::term_at(bytes, pos, delim).ok_or_else(|| {
            RdbError::invalid_text_rep("unexpected character after closing quote in CSV field")
        })?;
        return Ok((Some(value), next_pos, more));
    }
    let start = pos;
    let (next_pos, more) = loop {
        let Some(ch) = text[pos..].chars().next() else {
            break (pos, false);
        };
        if ch == '"' {
            return Err(RdbError::invalid_text_rep(
                "unexpected quote in unquoted CSV field",
            ));
        }
        if let Some(term) = wire::term_at(bytes, pos, delim) {
            break term;
        }
        pos += ch.len_utf8();
    };
    let raw = &text[start..pos];
    Ok(((raw != NULL_MARKER).then(|| raw.to_owned()), next_pos, more))
}
