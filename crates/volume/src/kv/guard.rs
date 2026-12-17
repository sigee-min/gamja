use super::{Error, Result, Value, encoding::Kind};
use std::{marker::PhantomData, sync::Arc};

pub struct AccessGuard<V: Value + 'static> {
    inner: Cell,
    _value: PhantomData<V>,
}

enum Cell {
    Value(crate::Value),
    Row {
        scan: Arc<crate::Scan>,
        index: usize,
    },
    Key {
        backing: KeyBacking,
        prefix: usize,
    },
    Inline {
        bytes: [u8; 16],
        length: usize,
    },
    Number {
        _backing: KeyBacking,
        bytes: [u8; 16],
        length: usize,
    },
}

enum KeyBacking {
    Value(Arc<crate::Value>),
    Scan {
        scan: Arc<crate::Scan>,
        index: usize,
    },
}

impl KeyBacking {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Value(value) => value.as_slice(),
            Self::Scan { scan, index } => &scan.entries[*index].0,
        }
    }
}

impl<V: Value + 'static> AccessGuard<V> {
    pub(super) fn raw_value(value: crate::Value, kind: Kind) -> Result<Self> {
        kind.validate(value.as_slice())?;
        let _ = V::try_from_bytes(value.as_slice())?;
        Ok(Self {
            inner: Cell::Value(value),
            _value: PhantomData,
        })
    }

    pub(super) fn raw_inline(raw: &[u8], kind: Kind) -> Result<Self> {
        kind.validate(raw)?;
        if raw.len() > 16 {
            return Err(Error::corruption(
                "invalid inline native table value length",
            ));
        }
        let _ = V::try_from_bytes(raw)?;
        let mut bytes = [0u8; 16];
        bytes[..raw.len()].copy_from_slice(raw);
        Ok(Self {
            inner: Cell::Inline {
                bytes,
                length: raw.len(),
            },
            _value: PhantomData,
        })
    }

    pub(super) fn raw_row(scan: Arc<crate::Scan>, index: usize, kind: Kind) -> Result<Self> {
        let (_, value) = scan
            .entries
            .get(index)
            .ok_or_else(|| Error::corruption("native range returned invalid row index"))?;
        kind.validate(value)?;
        let _ = V::try_from_bytes(value)?;
        Ok(Self {
            inner: Cell::Row { scan, index },
            _value: PhantomData,
        })
    }

    pub(super) fn raw_key(key: Arc<crate::Value>, prefix: usize, kind: Kind) -> Result<Self> {
        Self::raw_key_from_backing(KeyBacking::Value(key), prefix, kind)
    }

    pub(super) fn raw_scan_key(
        scan: Arc<crate::Scan>,
        index: usize,
        prefix: usize,
        kind: Kind,
    ) -> Result<Self> {
        if index >= scan.entries.len() {
            return Err(Error::corruption("native range returned invalid key index"));
        }
        Self::raw_key_from_backing(KeyBacking::Scan { scan, index }, prefix, kind)
    }

    fn raw_key_from_backing(backing: KeyBacking, prefix: usize, kind: Kind) -> Result<Self> {
        let raw = backing
            .as_slice()
            .get(prefix..)
            .ok_or_else(|| Error::corruption("native key prefix exceeds row length"))?;
        kind.validate(raw)?;
        if kind.numeric() {
            let length = raw.len();
            let mut bytes = [0; 16];
            for (to, from) in bytes[..length].iter_mut().zip(raw.iter().rev()) {
                *to = *from;
            }
            let _ = V::try_from_bytes(&bytes[..length])?;
            Ok(Self {
                inner: Cell::Number {
                    _backing: backing,
                    bytes,
                    length,
                },
                _value: PhantomData,
            })
        } else {
            let _ = V::try_from_bytes(raw)?;
            Ok(Self {
                inner: Cell::Key { backing, prefix },
                _value: PhantomData,
            })
        }
    }

    pub fn try_value(&self) -> Result<V::SelfType<'_>> {
        match &self.inner {
            Cell::Value(value) => V::try_from_bytes(value.as_slice()),
            Cell::Inline { bytes, length } => V::try_from_bytes(&bytes[..*length]),
            Cell::Row { scan, index } => V::try_from_bytes(&scan.entries[*index].1),
            Cell::Key { backing, prefix } => V::try_from_bytes(&backing.as_slice()[*prefix..]),
            Cell::Number { bytes, length, .. } => V::try_from_bytes(&bytes[..*length]),
        }
    }

    pub fn value(&self) -> V::SelfType<'_> {
        match self.try_value() {
            Ok(value) => value,
            Err(err) => unreachable!(
                "AccessGuard bytes were validated via Value::try_from_bytes on construction: {err}"
            ),
        }
    }
}
