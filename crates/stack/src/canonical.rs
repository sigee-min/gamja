//! Canonical compact JSON shared by byte and digest sinks.
use crate::walk::{Sink, Walk};
use serde::{Serialize, ser::Error as _};
use serde_json::{Error, Result};
use sha2::{Digest as _, Sha256};
use std::{
    borrow::Cow,
    io::{self, Write},
};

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

/// Buffers shared by every depth: an object appends its own tail and truncates it.
#[derive(Default)]
struct Scratch {
    keys: Vec<Key>,
    order: Vec<usize>,
    raw: Vec<u8>,
}

/// Serde lends a field only for the duration of its callback. Index object
/// keys first, then revisit fields in increasing runs of source positions.
/// Ordered maps need one replay. Arrays and scalar payloads stream directly.
pub(crate) fn emit<T: Serialize + ?Sized>(out: &mut dyn Write, value: &T) -> Result<()> {
    emit_in(out, value, &mut Scratch::default())
}

fn emit_in<T: Serialize + ?Sized>(out: &mut dyn Write, value: &T, buf: &mut Scratch) -> Result<()> {
    let (base, ordered) = (buf.keys.len(), buf.order.len());
    let mut json = Json {
        out,
        buf,
        base,
        ordered,
        pending: None,
        variant: false,
        array: false,
        index: 0,
        next: None,
    };
    value.serialize(Walk(&mut json))?;
    if json.buf.keys.len() == base {
        return Ok(());
    }
    // Keep the original key sequence intact for replay verification. For
    // duplicate keys, sort the last occurrence first so it survives dedup.
    let Scratch { keys, order, .. } = &mut *json.buf;
    order.extend(base..keys.len());
    order[ordered..].sort_unstable_by(|&a, &b| keys[a].cmp(&keys[b]).then_with(|| b.cmp(&a)));
    // Dedup only this object's tail: enclosing objects own the entries before it.
    let mut last = None;
    let same = |&mut i: &mut usize| last.replace(i).is_some_and(|l: usize| keys[l] == keys[i]);
    order.extract_if(ordered.., same).for_each(drop);
    let (count, end) = (keys.len() - base, order.len());
    let mut next = ordered;
    while next < end {
        json.next = Some(next);
        json.index = 0;
        value.serialize(Walk(&mut json))?;
        let advanced = json.next.unwrap_or(next);
        if advanced == next || json.index != count {
            return Err(Error::custom("unstable object serialization"));
        }
        next = advanced;
    }
    json.buf.keys.truncate(base);
    json.buf.order.truncate(ordered);
    json.finish()
}

struct Json<'a> {
    out: &'a mut dyn Write,
    buf: &'a mut Scratch,
    base: usize,
    ordered: usize,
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
    fn scalar<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<()> {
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
        emit_in(self.out, value, self.buf)
    }
    fn object(&mut self, _: Option<&'static str>, variant: Option<&'static str>) -> Result<()> {
        if self.next.is_none() {
            self.open(variant, b"{")?;
        }
        Ok(())
    }
    fn key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<()> {
        let raw = &mut self.buf.raw;
        raw.clear();
        serde_json::to_writer(&mut *raw, key)?;
        self.pending = Some(Cow::Owned(match raw.first() {
            Some(b'"') => serde_json::from_slice(raw)?,
            Some(b'-' | b'0'..=b'9' | b't' | b'f') => {
                std::str::from_utf8(raw).map_err(Error::custom)?.to_owned()
            }
            _ => return Err(Error::custom("key must be a string")),
        }));
        Ok(())
    }
    fn field<T: Serialize + ?Sized>(
        &mut self,
        name: Option<&'static str>,
        value: &T,
    ) -> Result<()> {
        let index = self.index;
        self.index += 1;
        let key = name
            .map(Cow::Borrowed)
            .or_else(|| self.pending.take())
            .ok_or_else(|| Error::custom("missing object key"))?;
        let Some(next) = self.next else {
            self.buf.keys.push(key);
            return Ok(());
        };
        if self.buf.keys.get(self.base + index) != Some(&key) {
            return Err(Error::custom("unstable object serialization"));
        }
        if self.buf.order.get(next) == Some(&(self.base + index)) {
            if next > self.ordered {
                self.raw(b",")?;
            }
            serde_json::to_writer(&mut self.out, &key)?;
            self.raw(b":")?;
            emit_in(self.out, value, self.buf)?;
            self.next = Some(next + 1);
        }
        Ok(())
    }
    fn end(&mut self) -> Result<()> {
        if self.buf.keys.len() == self.base {
            self.finish()?;
        }
        Ok(())
    }
}
