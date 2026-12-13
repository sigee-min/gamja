//! Canonical compact JSON shared by byte and digest sinks.
use crate::walk::{Sink, Walk};
use serde::{Serialize, ser::Error as _};
use serde_json::{Error, Result};
use sha2::{Digest as _, Sha256};
use std::{
    borrow::Cow,
    io::{self, Write},
};
use toml_writer::WriteTomlValue;

#[derive(Default)]
struct HashWriter(Sha256);

impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn digest<T: Serialize>(value: &T) -> Result<[u8; 32]> {
    let mut writer = HashWriter::default();
    emit(&mut writer, value)?;
    Ok(writer.0.finalize().into())
}

type Key = Cow<'static, str>;

/// Serde lends a field only for the duration of its callback. Index object
/// keys first, then revisit fields in increasing runs of source positions.
/// Ordered maps need one replay. Arrays and scalar payloads stream directly.
pub(crate) fn emit<T: Serialize + ?Sized>(out: &mut dyn Write, value: &T) -> Result<()> {
    let mut json = Json {
        out,
        keys: Vec::new(),
        pending: None,
        variant: false,
        array: false,
        index: 0,
        next: None,
    };
    value.serialize(Walk(&mut json))?;
    if json.keys.is_empty() {
        return Ok(());
    }
    json.keys.sort_unstable();
    // As in serde_json's object representation, the last duplicate wins.
    json.keys.dedup_by(|a, b| {
        if a.0 == b.0 {
            b.1 = a.1;
            true
        } else {
            false
        }
    });
    let mut next = 0;
    while next < json.keys.len() {
        json.next = Some(next);
        json.index = 0;
        value.serialize(Walk(&mut json))?;
        let advanced = json.next.unwrap_or(next);
        if advanced == next {
            return Err(Error::custom("unstable object serialization"));
        }
        next = advanced;
    }
    json.finish()
}

struct Json<'a> {
    out: &'a mut dyn Write,
    keys: Vec<(Key, usize)>,
    pending: Option<Key>,
    variant: bool,
    array: bool,
    index: usize,
    next: Option<usize>,
}

impl Json<'_> {
    fn raw(&mut self, bytes: &[u8]) -> Result<()> {
        self.out.write_all(bytes).map_err(Error::io)
    }
    fn open(&mut self, variant: Option<&str>, token: &[u8]) -> Result<()> {
        if let Some(name) = variant {
            self.variant = true;
            self.raw(b"{")?;
            serde_json::to_writer(&mut self.out, name)?;
            self.raw(b":")?;
        }
        self.raw(token)
    }
    fn finish(&mut self) -> Result<()> {
        self.raw(if self.array { b"]" } else { b"}" })?;
        if self.variant {
            self.raw(b"}")?;
        }
        Ok(())
    }
}

impl Sink for Json<'_> {
    fn scalar<T: Serialize + WriteTomlValue + ?Sized>(&mut self, value: &T) -> Result<()> {
        serde_json::to_writer(&mut self.out, value)
    }
    fn null(&mut self) -> Result<()> {
        self.raw(b"null")
    }
    fn array(&mut self, _: Option<usize>, variant: Option<&'static str>) -> Result<()> {
        self.array = true;
        self.open(variant, b"[")
    }
    fn element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
        if self.index > 0 {
            self.raw(b",")?;
        }
        self.index += 1;
        emit(self.out, value)
    }
    fn object(&mut self, _: Option<&'static str>, variant: Option<&'static str>) -> Result<()> {
        if self.next.is_none() {
            self.open(variant, b"{")?;
        }
        Ok(())
    }
    fn key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()> {
        if self.next.is_none() {
            let raw = serde_json::to_string(key)?;
            self.pending = Some(match raw.as_bytes().first() {
                Some(b'"') => Cow::Owned(serde_json::from_str(&raw)?),
                Some(b'-' | b'0'..=b'9' | b't' | b'f') => Cow::Owned(raw),
                _ => return Err(Error::custom("key must be a string")),
            });
        }
        Ok(())
    }
    fn field<T: Serialize + ?Sized>(
        &mut self,
        name: Option<&'static str>,
        value: &T,
    ) -> Result<()> {
        let index = self.index;
        self.index += 1;
        let Some(next) = self.next else {
            let key = name
                .map(Cow::Borrowed)
                .or_else(|| self.pending.take())
                .ok_or_else(|| Error::custom("missing object key"))?;
            self.keys.push((key, index));
            return Ok(());
        };
        if self.keys.get(next).is_some_and(|(_, i)| *i == index) {
            if next > 0 {
                self.raw(b",")?;
            }
            serde_json::to_writer(&mut self.out, &self.keys[next].0)?;
            self.raw(b":")?;
            emit(self.out, value)?;
            self.next = Some(next + 1);
        }
        Ok(())
    }
    fn end(&mut self) -> Result<()> {
        if self.keys.is_empty() {
            self.finish()?;
        }
        Ok(())
    }
}
