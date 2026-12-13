//! Measure the pretty TOML document before constructing a validated snapshot.
//! toml::ser::Buffer owns the full document. Use its scalar/key encoder with a
//! counting writer and account for table framing without storing section bodies.
use super::{MAX_SPEC_BYTES, PolicyDocument, StackSpec};
use crate::walk::{Sink, Walk};
use serde::{Serialize, ser::Error as _};
use serde_json::{Error, Result, Value};
use std::{fmt, io};
use toml_writer::{TomlWrite, WriteTomlValue};

pub(super) fn check(spec: &StackSpec) -> Result<Vec<Option<Value>>> {
    let mut budget = Budget {
        remaining: MAX_SPEC_BYTES,
        policies: Box::new(spec.policies()),
        parsed: Vec::new(),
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
                self.parsed.push(serde_json::from_str(raw).ok());
                let Some(Some(value)) = self.parsed.last() else {
                    return self.value(raw);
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
        crate::canonical::emit(&mut text, value)?;
        self.value(std::str::from_utf8(&text.bytes).map_err(|_| oversized())?)
    }

    fn value<T: WriteTomlValue + ?Sized>(&mut self, value: &T) -> Result<()> {
        TomlWrite::value(self, value).map_err(|_| oversized())
    }
}

impl fmt::Write for Budget<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.charge(s.len()).map_err(|_| fmt::Error)
    }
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

#[derive(Default)]
struct KeyLength(usize);

impl fmt::Write for KeyLength {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 += s.len();
        if self.0 > MAX_SPEC_BYTES {
            return Err(fmt::Error);
        }
        Ok(())
    }
}

fn key_len(key: &str) -> Result<usize> {
    let mut len = KeyLength::default();
    len.key(key).map_err(|_| oversized())?;
    Ok(len.0)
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
    fn scalar<T: Serialize + WriteTomlValue + ?Sized>(&mut self, value: &T) -> Result<()> {
        self.budget.value(value)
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
            self.budget.value(value)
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
