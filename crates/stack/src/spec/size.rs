//! Measure the pretty TOML document before constructing a validated snapshot.
//! Count strings and section framing in place so a single oversized string
//! cannot force a document-sized allocation during validation.
use super::{MAX_SPEC_BYTES, PolicyDocument, StackSpec};
use crate::walk::{Sink, Walk};
use serde::{Serialize, ser::Error as _};
use serde_json::{Error, Result, Value};
use std::io;

pub(super) fn check(spec: &StackSpec) -> Result<Vec<Option<Value>>> {
    let mut budget = Budget {
        remaining: MAX_SPEC_BYTES,
        policies: Box::new(spec.policies()),
        parsed: Vec::new(),
        scalar: String::new(),
    };
    spec.serialize(Walk(&mut Section::new(&mut budget, 0)))?;
    debug_assert!(budget.policies.next().is_none());
    Ok(budget.parsed)
}

fn oversized() -> Error {
    Error::custom("stack export exceeds byte budget")
}

struct Budget<'a> {
    remaining: usize,
    policies: Box<dyn Iterator<Item = &'a PolicyDocument> + 'a>,
    parsed: Vec<Option<Value>>,
    scalar: String,
}

impl Budget<'_> {
    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.remaining = self.remaining.checked_sub(bytes).ok_or_else(oversized)?;
        Ok(())
    }

    fn policy(&mut self) -> Result<()> {
        let policy = self.policies.next().ok_or_else(oversized)?;
        let value = match policy {
            PolicyDocument::Object(value) => value,
            PolicyDocument::JsonString(raw) => {
                check_json_budget(raw, self.remaining)?;
                self.parsed.push(serde_json::from_str(raw).ok());
                let Some(Some(value)) = self.parsed.last() else {
                    return self.string(raw);
                };
                value
            }
        };
        // The TOML quoting style depends on the complete JSON string. Bound
        // this single scalar by the remaining document budget.
        let mut text = PolicyText {
            bytes: Vec::new(),
            limit: self.remaining,
        };
        // Key order cannot affect the quoted length: JSON punctuation separates
        // members. Stream borrowed Value keys without constructing a sort index.
        serde_json::to_writer(&mut text, value)?;
        self.string(std::str::from_utf8(&text.bytes).map_err(|_| oversized())?)
    }

    fn string(&mut self, text: &str) -> Result<()> {
        if text.len() > self.remaining {
            return Err(oversized());
        }
        self.charge(quoted_len(text, false))
    }
}

// Bound the input to Value deserialization without copying or compacting it.
// Count decoded string bytes, one byte per number (which can shrink),
// and skip whitespace outside strings. Serde still owns syntax validation and
// the writer below enforces the exact normalized length.
fn check_json_budget(raw: &str, mut remaining: usize) -> Result<()> {
    if raw.len() <= remaining {
        return Ok(());
    }
    let mut bytes = raw.bytes().peekable();
    let mut quoted = false;
    while let Some(byte) = bytes.next() {
        let mut cost = 1;
        match byte {
            b'"' => quoted = !quoted,
            b'\\' if quoted => {
                if bytes.next() == Some(b'u') {
                    let mut unit = 0u32;
                    for _ in 0..4 {
                        let digit = bytes
                            .next()
                            .and_then(model::hex::nibble)
                            .ok_or_else(oversized)?;
                        unit = (unit << 4) | u32::from(digit);
                    }
                    // A surrogate pair needs four UTF-8 bytes, two per half.
                    cost = char::from_u32(unit).map_or(2, char::len_utf8);
                }
            }
            b' ' | b'\t' | b'\r' | b'\n' if !quoted => continue,
            b'-' | b'0'..=b'9' if !quoted => {
                while bytes
                    .next_if(|b| matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'))
                    .is_some()
                {}
            }
            _ => {}
        }
        remaining = remaining.checked_sub(cost).ok_or_else(oversized)?;
    }
    Ok(())
}

struct PolicyText {
    bytes: Vec<u8>,
    limit: usize,
}

impl io::Write for PolicyText {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn key_len(key: &str) -> Result<usize> {
    if key.len() > MAX_SPEC_BYTES {
        return Err(oversized());
    }
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Ok(key.len());
    }
    Ok(quoted_len(key, true))
}

// Mirror the pretty printer's choice of delimiters without rendering a string.
// Keys only allow single-line forms. Multiline values with newlines get a
// leading newline immediately after the opening triple quote.
fn quoted_len(text: &str, key: bool) -> usize {
    let newline = text.contains('\n');
    let controls = text
        .bytes()
        .any(|b| b.is_ascii_control() && !matches!(b, b'\t' | b'\n'));
    let basic = !text.contains('\\') && !text.contains('"');
    if !controls {
        if !newline && (basic || !text.contains('\'')) {
            return text.len() + 2 + if basic { text.matches('\t').count() } else { 0 };
        }
        if !key {
            let framing = 6 + usize::from(newline);
            if !text.contains('\\') && !text.contains("\"\"\"") {
                return text.len() + framing + text.matches('\t').count();
            }
            if !text.contains("'''") {
                return text.len() + framing;
            }
        }
    }

    // Only escaped basic strings remain. In multiline strings every third
    // consecutive double quote needs a backslash.
    let multiline = newline && !key;
    let mut len = text.len() + if multiline { 7 } else { 2 };
    let mut quotes = 0;
    for b in text.bytes() {
        quotes = if b == b'"' { quotes + 1 } else { 0 };
        len += match b {
            b'"' => usize::from(!multiline || quotes % 3 == 0),
            b'\n' => usize::from(!multiline),
            b'\\' | 8 | 9 | 12 | 13 => 1,
            b if b.is_ascii_control() => 5,
            _ => 0,
        };
    }
    len
}

struct Section<'a, 'b> {
    budget: &'a mut Budget<'b>,
    path: usize,
    key: usize,
    reading_key: bool,
    name: Option<&'static str>,
    policies: bool,
    table: bool,
    explicit: bool,
    children: bool,
    array_item: bool,
    multiline: bool,
    elements: usize,
}

impl<'a, 'b> Section<'a, 'b> {
    fn new(budget: &'a mut Budget<'b>, path: usize) -> Self {
        Self {
            budget,
            path,
            key: 0,
            reading_key: false,
            name: None,
            policies: false,
            table: false,
            explicit: false,
            children: false,
            array_item: false,
            multiline: false,
            elements: 0,
        }
    }
    fn child_path(&self, key: usize) -> usize {
        self.path + usize::from(self.path != 0) + key
    }
}

impl Sink for Section<'_, '_> {
    fn scalar<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        self.budget.scalar.clear();
        value
            .serialize(toml::ser::ValueSerializer::new(&mut self.budget.scalar))
            .map_err(|_| oversized())?;
        self.budget.charge(self.budget.scalar.len())
    }
    fn null(&mut self) -> Result<()> {
        Err(oversized())
    }
    fn array(&mut self, len: Option<usize>, _: Option<&'static str>) -> Result<()> {
        self.multiline = len.is_some_and(|n| n >= 2);
        Ok(())
    }
    fn element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        let mut item = Section::new(self.budget, self.path);
        item.array_item = true;
        value.serialize(Walk(&mut item))?;
        self.table = item.table;
        self.elements += 1;
        if !self.table && self.multiline {
            self.budget.charge("\n    ,".len())?;
        }
        Ok(())
    }
    fn object(&mut self, name: Option<&'static str>, variant: Option<&'static str>) -> Result<()> {
        self.name = name;
        self.table = true;
        if let Some(v) = variant {
            self.path = self.child_path(key_len(v)?);
        }
        Ok(())
    }
    fn key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()> {
        // Every StackSpec map uses string keys.
        self.reading_key = true;
        key.serialize(Walk(self))?;
        self.reading_key = false;
        Ok(())
    }
    fn string(&mut self, value: &str) -> Result<()> {
        if self.reading_key {
            self.key = key_len(value)?;
            Ok(())
        } else {
            self.budget.string(value)
        }
    }
    fn field<T: Serialize + ?Sized>(
        &mut self,
        name: Option<&'static str>,
        value: &T,
    ) -> Result<()> {
        let key = match name {
            Some(k) => key_len(k)?,
            None => self.key,
        };
        let path = self.child_path(key);
        let policy = self.policies
            || matches!(
                (self.name, name),
                (Some("BucketSpec"), Some("policy")) | (Some("Trust"), Some("document"))
            );
        let mut child = Section::new(self.budget, path);
        child.policies = matches!((self.name, name), (Some("IamSpec"), Some("policies")));
        if policy {
            child.budget.policy()?;
        } else {
            value.serialize(Walk(&mut child))?;
        }
        if child.table {
            self.children = true;
        } else {
            self.explicit = true;
            self.budget.charge(key + " = \n".len())?;
        }
        Ok(())
    }
    fn end(&mut self) -> Result<()> {
        if !self.table {
            return self.budget.charge("[]".len() + usize::from(self.multiline));
        }
        // Empty leaf tables and array elements always have headers. A parent
        // containing only child sections is implicit. Root has no header.
        if self.elements == 0
            && self.path != 0
            && (self.explicit || !self.children || self.array_item)
        {
            let framing = if self.array_item {
                "\n[[]]\n"
            } else {
                "\n[]\n"
            };
            self.budget.charge(self.path + framing.len())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_lengths_match_pretty_toml() {
        for prefix in [
            "",
            "key_1",
            "α",
            "'",
            "'''",
            "\\",
            "\"",
            "\"\"\"\"\"\"",
            "\t",
            "\n",
            "\r",
            "\0",
            "\x7f",
        ] {
            for suffix in ["", "\t", "\n", "'\\", "\"\"\"", "\n'''\"\"\""] {
                let text = format!("{prefix}{suffix}");
                let doc =
                    toml::to_string_pretty(&std::collections::BTreeMap::from([(&text, &text)]))
                        .unwrap();
                assert_eq!(
                    key_len(&text).unwrap() + " = \n".len() + quoted_len(&text, false),
                    doc.len(),
                    "{doc:?}"
                );
            }
        }
    }
}
