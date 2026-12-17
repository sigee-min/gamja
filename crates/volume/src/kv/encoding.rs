use super::{Error, Result, Value};
use std::any::TypeId;

pub const MAX_TABLES: usize = 64;
pub const MAX_NAME: usize = 128;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    U64 = 1,
    U128 = 2,
    Bytes = 3,
    String = 4,
    U32 = 5,
}

pub fn kind<V: Value + 'static>() -> Result<Kind> {
    let id = TypeId::of::<V>();
    if id == TypeId::of::<u64>() {
        Ok(Kind::U64)
    } else if id == TypeId::of::<u128>() {
        Ok(Kind::U128)
    } else if id == TypeId::of::<&[u8]>() {
        Ok(Kind::Bytes)
    } else if id == TypeId::of::<&str>() {
        Ok(Kind::String)
    } else if id == TypeId::of::<u32>() {
        Ok(Kind::U32)
    } else {
        Err(Error::InvalidArgument(
            "unsupported native table type".into(),
        ))
    }
}

impl Kind {
    fn from_byte(n: u8) -> Result<Self> {
        match n {
            1 => Ok(Self::U64),
            2 => Ok(Self::U128),
            3 => Ok(Self::Bytes),
            4 => Ok(Self::String),
            5 => Ok(Self::U32),
            _ => Err(Error::corruption("unknown native table type tag")),
        }
    }

    pub fn numeric(self) -> bool {
        matches!(self, Self::U64 | Self::U128 | Self::U32)
    }

    pub fn validate(self, bytes: &[u8]) -> Result<()> {
        let valid = match self {
            Self::U64 => bytes.len() == 8,
            Self::U128 => bytes.len() == 16,
            Self::U32 => bytes.len() == 4,
            Self::String => std::str::from_utf8(bytes).is_ok(),
            Self::Bytes => true,
        };
        if valid {
            Ok(())
        } else {
            Err(Error::corruption("invalid encoded native table value"))
        }
    }
}

pub fn namespace(name: &[u8]) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(Error::InvalidArgument(
            "native database namespace must contain 1..=128 bytes".into(),
        ));
    }
    let name_len = model::binary::checked_u16_len(name.len(), "native database namespace")?;
    let mut prefix = Vec::with_capacity(name.len() + 6);
    prefix.extend_from_slice(model::binary::Magic::KvNamespace.as_bytes());
    prefix.extend_from_slice(&name_len.to_be_bytes());
    prefix.extend_from_slice(name);
    Ok(prefix)
}

fn tagged_table_prefix(
    namespace: &[u8],
    name: &str,
    tag: u8,
    trailing_zero: bool,
) -> Result<Vec<u8>> {
    if name.is_empty() || name.len() > MAX_NAME {
        return Err(Error::InvalidArgument(
            "native table name must contain 1..=128 bytes".into(),
        ));
    }
    let name_len = model::binary::checked_u16_len(name.len(), "native table name")?;
    let mut prefix = Vec::with_capacity(namespace.len() + name.len() + 4);
    prefix.extend_from_slice(namespace);
    prefix.push(tag);
    prefix.extend_from_slice(&name_len.to_be_bytes());
    prefix.extend_from_slice(name.as_bytes());
    if trailing_zero {
        prefix.push(0);
    }
    Ok(prefix)
}

pub fn table_prefix(namespace: &[u8], name: &str, registry: bool) -> Result<Vec<u8>> {
    tagged_table_prefix(namespace, name, if registry { 0 } else { 1 }, !registry)
}

pub fn table_delta_prefix(namespace: &[u8], name: &str) -> Result<Vec<u8>> {
    tagged_table_prefix(namespace, name, 2, true)
}

pub fn shard_delta_key(delta_prefix: &[u8], shard_idx: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(delta_prefix.len() + 1);
    key.extend_from_slice(delta_prefix);
    key.push(shard_idx as u8);
    key
}

pub fn decode_shard_delta(bytes: &[u8]) -> Result<i64> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::corruption("invalid native table shard row delta"))?;
    Ok(i64::from_be_bytes(raw))
}

pub fn combine_row_count(base_rows: u64, delta_sum: i128) -> Result<u64> {
    let total = base_rows as i128 + delta_sum;
    if !(0..=u64::MAX as i128).contains(&total) {
        return Err(Error::corruption("native row count overflow"));
    }
    Ok(total as u64)
}

pub fn row_key(prefix: &[u8], kind: Kind, bytes: &[u8]) -> Result<Vec<u8>> {
    kind.validate(bytes)?;
    if prefix.len() + bytes.len() > crate::tree::MAX_KEY_BYTES {
        return Err(Error::InvalidArgument(
            "native table key exceeds page tree bound".into(),
        ));
    }
    let mut key = Vec::with_capacity(prefix.len() + bytes.len());
    key.extend_from_slice(prefix);
    if kind.numeric() {
        key.extend(bytes.iter().rev());
    } else {
        key.extend_from_slice(bytes);
    }
    Ok(key)
}

pub fn successor(prefix: &[u8]) -> Result<Vec<u8>> {
    model::binary::prefix_end(prefix)
        .ok_or_else(|| Error::corruption("invalid native table prefix"))
}

#[derive(Clone)]
pub struct Registry {
    pub key: Kind,
    pub value: Kind,
    pub key_name: String,
    pub value_name: String,
    pub rows: u64,
}

impl Registry {
    pub fn new<K: Value + 'static, V: Value + 'static>() -> Result<Self> {
        Ok(Self {
            key: kind::<K>()?,
            value: kind::<V>()?,
            key_name: K::type_name().name().to_owned(),
            value_name: V::type_name().name().to_owned(),
            rows: 0,
        })
    }

    pub fn verify<K: Value + 'static, V: Value + 'static>(&self) -> Result<()> {
        if self.key_name != K::type_name().name()
            || self.value_name != V::type_name().name()
            || self.key != kind::<K>()?
            || self.value != kind::<V>()?
        {
            return Err(Error::corruption(
                "native table type does not match registry",
            ));
        }
        Ok(())
    }

    pub fn encoded_len(&self) -> usize {
        20 + self.key_name.len() + self.value_name.len()
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = Vec::with_capacity(self.encoded_len());
        bytes.extend_from_slice(model::binary::Magic::KvTableRegistry.as_bytes());
        bytes.push(self.key as u8);
        bytes.push(self.value as u8);
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&self.rows.to_be_bytes());
        for name in [&self.key_name, &self.value_name] {
            let name_len = model::binary::checked_u16_len(name.len(), "native table typename")?;
            bytes.extend_from_slice(&name_len.to_be_bytes());
            bytes.extend_from_slice(name.as_bytes());
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 20
            || bytes.len() > 20 + 2 * MAX_NAME
            || &bytes[..4] != model::binary::Magic::KvTableRegistry.as_bytes()
            || bytes[6..8] != [0, 0]
        {
            return Err(Error::corruption("invalid native table registry header"));
        }
        let mut cursor = model::binary::ByteCursor::new(bytes);
        let _ = cursor.read_bytes::<4>()?;
        let key = Kind::from_byte(cursor.read_u8()?)?;
        let value = Kind::from_byte(cursor.read_u8()?)?;
        let _ = cursor.read_bytes::<2>()?;
        let rows = cursor.read_u64_be()?;
        let mut name = || -> Result<String> {
            let len = cursor
                .read_u16_be()
                .map_err(|_| Error::corruption("truncated native table registry"))?
                as usize;
            if len == 0 || len > MAX_NAME {
                return Err(Error::corruption("invalid native table typename length"));
            }
            let raw = cursor
                .read_slice(len)
                .map_err(|_| Error::corruption("truncated native table typename"))?;
            Ok(std::str::from_utf8(raw)
                .map_err(|_| Error::corruption("invalid native table typename"))?
                .to_owned())
        };
        let key_name = name()?;
        let value_name = name()?;
        if !cursor.is_empty() {
            return Err(Error::corruption("trailing native table registry bytes"));
        }
        Ok(Self {
            key,
            value,
            key_name,
            value_name,
            rows,
        })
    }
}
