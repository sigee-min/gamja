//! Shared COPY record framing, markers, and bounded output writer.

use contracts::rdb::{RdbError, RdbResult};

pub(super) const NULL_MARKER: &str = "\\N";
pub(super) const END_OF_COPY_MARKER: &str = "\\.";
pub(super) type FieldDecoder = fn(&str, usize, &str) -> RdbResult<(Option<String>, usize, bool)>;

pub(super) struct FormatSpec {
    pub(super) skip_blank_lines: bool,
    pub(super) decode_field: FieldDecoder,
    pub(super) encode_field: fn(&mut BoundedWriter<'_>, &str) -> RdbResult<()>,
}

fn line_end_len(bytes: &[u8]) -> Option<usize> {
    match bytes {
        [b'\n', ..] => Some(1),
        [b'\r', b'\n', ..] => Some(2),
        _ => None,
    }
}

pub(super) fn term_at(bytes: &[u8], pos: usize, delim: &str) -> Option<(usize, bool)> {
    let rest = &bytes[pos..];
    if rest.is_empty() {
        Some((pos, false))
    } else if let Some(after) = rest.strip_prefix(delim.as_bytes()) {
        Some((bytes.len() - after.len(), true))
    } else {
        line_end_len(rest).map(|n| (pos + n, false))
    }
}

pub(super) fn decode_records(
    text: &str,
    delimiter: char,
    spec: &FormatSpec,
    mut on_record: impl FnMut(Vec<Option<String>>) -> RdbResult<()>,
) -> RdbResult<()> {
    let bytes = text.as_bytes();
    let mut delim_buf = [0u8; 4];
    let delim = delimiter.encode_utf8(&mut delim_buf);
    let mut pos = 0;
    while pos < bytes.len() {
        if spec.skip_blank_lines
            && let Some(n) = line_end_len(&bytes[pos..])
        {
            pos += n;
            continue;
        }
        if bytes[pos..]
            .strip_prefix(END_OF_COPY_MARKER.as_bytes())
            .is_some_and(|r| r.is_empty() || line_end_len(r).is_some())
        {
            break;
        }
        let mut fields = Vec::new();
        loop {
            if pos == bytes.len() {
                fields.push(Some(String::new()));
                break;
            }
            let (field, next_pos, more) = (spec.decode_field)(text, pos, delim)?;
            fields.push(field);
            pos = next_pos;
            if !more {
                break;
            }
        }
        on_record(fields)?;
    }
    Ok(())
}

pub(super) struct BoundedWriter<'a> {
    out: &'a mut Vec<u8>,
    max_bytes: usize,
    pub(super) delimiter: char,
    encode_field: fn(&mut Self, &str) -> RdbResult<()>,
}

impl<'a> BoundedWriter<'a> {
    pub(super) fn new(
        out: &'a mut Vec<u8>,
        delimiter: char,
        max_bytes: usize,
        spec: &FormatSpec,
    ) -> Self {
        Self {
            out,
            max_bytes,
            delimiter,
            encode_field: spec.encode_field,
        }
    }

    pub(super) fn push(&mut self, bytes: &[u8]) -> RdbResult<()> {
        if self.out.len().saturating_add(bytes.len()) > self.max_bytes {
            return Err(RdbError::out_of_memory(format!(
                "COPY TO STDOUT export buffer exceeded {} byte ceiling",
                self.max_bytes
            )));
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    pub(super) fn push_delim(&mut self) -> RdbResult<()> {
        self.push(self.delimiter.encode_utf8(&mut [0u8; 4]).as_bytes())
    }

    pub(super) fn write_record<S: AsRef<str>>(
        &mut self,
        fields: impl IntoIterator<Item = Option<S>>,
    ) -> RdbResult<()> {
        let encode_field = self.encode_field;
        for (idx, field) in fields.into_iter().enumerate() {
            if idx > 0 {
                self.push_delim()?;
            }
            match field.as_ref().map(AsRef::as_ref) {
                None => self.push(NULL_MARKER.as_bytes())?,
                Some(value) => encode_field(self, value)?,
            }
        }
        self.push(b"\n")
    }
}
