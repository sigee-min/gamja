use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::hash::{Hash, Hasher};

/// Typed SQL column schema type with PostgreSQL OID mapping.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RdbColumnType {
    Bool,
    Int2,
    Int4,
    Int8,
    Float4,
    Float8,
    Numeric,
    Text,
    Bytea,
    Jsonb,
    Uuid,
    Timestamp,
    Timestamptz,
    Vector(Option<u32>),
    Array(Box<RdbColumnType>),
}

impl RdbColumnType {
    /// Canonical built-in PostgreSQL types `(oid, typname, typlen)`.
    pub const PG_BUILTINS: &[(u32, &str, i16)] = &[
        (16, "bool", 1),
        (17, "bytea", -1),
        (20, "int8", 8),
        (21, "int2", 2),
        (23, "int4", 4),
        (25, "text", -1),
        (700, "float4", 4),
        (701, "float8", 8),
        (1114, "timestamp", 8),
        (1184, "timestamptz", 8),
        (1700, "numeric", -1),
        (2950, "uuid", 16),
        (3802, "jsonb", -1),
        (16385, "vector", -1),
    ];

    /// Canonical PostgreSQL `pg_type.typlen` for `oid` (`-1` for variable-length or unknown).
    pub fn pg_type_size(oid: u32) -> i16 {
        Self::PG_BUILTINS
            .iter()
            .find_map(|&(o, _, len)| (o == oid).then_some(len))
            .unwrap_or(-1)
    }

    const fn pg_builtin(&self) -> Option<(u32, &'static str, i16)> {
        let idx = match self {
            Self::Bool => 0,
            Self::Bytea => 1,
            Self::Int8 => 2,
            Self::Int2 => 3,
            Self::Int4 => 4,
            Self::Text => 5,
            Self::Float4 => 6,
            Self::Float8 => 7,
            Self::Timestamp => 8,
            Self::Timestamptz => 9,
            Self::Numeric => 10,
            Self::Uuid => 11,
            Self::Jsonb => 12,
            Self::Vector(_) => 13,
            Self::Array(_) => return None,
        };
        Some(Self::PG_BUILTINS[idx])
    }

    /// Canonical PostgreSQL `pg_type.oid` identifier.
    pub fn pg_type_oid(&self) -> u32 {
        match (self, self.pg_builtin()) {
            (_, Some((oid, _, _))) => oid,
            (Self::Array(inner), None) => match inner.as_ref() {
                Self::Bool => 1000,
                Self::Int2 => 1005,
                Self::Int4 => 1007,
                Self::Text => 1009,
                Self::Int8 => 1016,
                Self::Float4 => 1021,
                Self::Float8 => 1022,
                _ => 2277, // anyarray
            },
            _ => unreachable!(),
        }
    }

    /// Canonical PostgreSQL type display name.
    pub fn pg_type_name(&self) -> String {
        match (self, self.pg_builtin()) {
            (Self::Vector(Some(dim)), _) => format!("vector({dim})"),
            (Self::Array(inner), _) => format!("{}[]", inner.pg_type_name()),
            (_, Some((_, name, _))) => name.into(),
            _ => unreachable!(),
        }
    }
}

/// Typed SQL runtime/wire value covering scalar, JSONB, UUID, temporal, pgvector, and arrays.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RdbValue {
    Null,
    Bool(bool),
    Int2(i16),
    Int4(i32),
    Int8(i64),
    Float4(f32),
    Float8(f64),
    Numeric(String),
    Text(String),
    Bytea(Vec<u8>),
    Jsonb(String),
    Uuid([u8; 16]),
    /// Microseconds since Unix epoch (`1970-01-01T00:00:00Z`).
    Timestamp(i64),
    /// Microseconds since Unix epoch with UTC timezone semantics.
    Timestamptz(i64),
    Vector(Vec<f32>),
    Array(Vec<RdbValue>),
}

impl PartialEq for RdbValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Null, Self::Null) => true,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Int2(a), Self::Int2(b)) => a == b,
            (Self::Int4(a), Self::Int4(b)) => a == b,
            (Self::Int8(a), Self::Int8(b)) => a == b,
            (Self::Float4(a), Self::Float4(b)) => a.to_bits() == b.to_bits(),
            (Self::Float8(a), Self::Float8(b)) => a.to_bits() == b.to_bits(),
            (Self::Numeric(a), Self::Numeric(b)) => a == b,
            (Self::Text(a), Self::Text(b)) => a == b,
            (Self::Bytea(a), Self::Bytea(b)) => a == b,
            (Self::Jsonb(a), Self::Jsonb(b)) => a == b,
            (Self::Uuid(a), Self::Uuid(b)) => a == b,
            (Self::Timestamp(a), Self::Timestamp(b)) => a == b,
            (Self::Timestamptz(a), Self::Timestamptz(b)) => a == b,
            (Self::Vector(a), Self::Vector(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(x, y)| x.to_bits() == y.to_bits())
            }
            (Self::Array(a), Self::Array(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for RdbValue {}

impl Hash for RdbValue {
    fn hash<H: Hasher>(&self, state: &mut H) {
        std::mem::discriminant(self).hash(state);
        match self {
            Self::Null => {}
            Self::Bool(v) => v.hash(state),
            Self::Int2(v) => v.hash(state),
            Self::Int4(v) => v.hash(state),
            Self::Int8(v) => v.hash(state),
            Self::Float4(v) => v.to_bits().hash(state),
            Self::Float8(v) => v.to_bits().hash(state),
            Self::Numeric(v) | Self::Text(v) | Self::Jsonb(v) => v.hash(state),
            Self::Bytea(v) => v.hash(state),
            Self::Uuid(v) => v.hash(state),
            Self::Timestamp(v) | Self::Timestamptz(v) => v.hash(state),
            Self::Vector(v) => {
                v.len().hash(state);
                for x in v {
                    x.to_bits().hash(state);
                }
            }
            Self::Array(v) => v.hash(state),
        }
    }
}

impl RdbValue {
    pub const fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }

    pub fn inferred_type(&self) -> RdbColumnType {
        match self {
            Self::Null | Self::Text(_) => RdbColumnType::Text,
            Self::Bool(_) => RdbColumnType::Bool,
            Self::Int2(_) => RdbColumnType::Int2,
            Self::Int4(_) => RdbColumnType::Int4,
            Self::Int8(_) => RdbColumnType::Int8,
            Self::Float4(_) => RdbColumnType::Float4,
            Self::Float8(_) => RdbColumnType::Float8,
            Self::Numeric(_) => RdbColumnType::Numeric,
            Self::Bytea(_) => RdbColumnType::Bytea,
            Self::Jsonb(_) => RdbColumnType::Jsonb,
            Self::Uuid(_) => RdbColumnType::Uuid,
            Self::Timestamp(_) => RdbColumnType::Timestamp,
            Self::Timestamptz(_) => RdbColumnType::Timestamptz,
            Self::Vector(v) => RdbColumnType::Vector(Some(v.len() as u32)),
            Self::Array(elems) => {
                let inner = elems
                    .iter()
                    .find(|v| !v.is_null())
                    .map_or(RdbColumnType::Text, Self::inferred_type);
                RdbColumnType::Array(Box::new(inner))
            }
        }
    }

    /// Borrow resident PostgreSQL text when available, otherwise allocate it.
    pub fn to_pg_text_cow(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::Null => None,
            Self::Bool(b) => Some(Cow::Borrowed(if *b { "t" } else { "f" })),
            Self::Int2(v) => Some(Cow::Owned(v.to_string())),
            Self::Int4(v) => Some(Cow::Owned(v.to_string())),
            Self::Int8(v) => Some(Cow::Owned(v.to_string())),
            Self::Float4(v) => Some(Cow::Owned(v.to_string())),
            Self::Float8(v) => Some(Cow::Owned(v.to_string())),
            Self::Numeric(s) | Self::Text(s) | Self::Jsonb(s) => Some(Cow::Borrowed(s.as_str())),
            Self::Bytea(b) => Some(Cow::Owned(format!("\\x{}", model::hex::encode(b)))),
            Self::Uuid(u) => Some(Cow::Owned(format_uuid(*u))),
            Self::Timestamp(us) | Self::Timestamptz(us) => {
                Some(Cow::Owned(model::time::format_rfc3339_utc_us(*us)))
            }
            Self::Vector(vec) => {
                let parts: Vec<String> = vec.iter().map(|v| v.to_string()).collect();
                Some(Cow::Owned(format!("[{}]", parts.join(","))))
            }
            Self::Array(elems) => {
                let parts: Vec<Cow<'_, str>> = elems
                    .iter()
                    .map(|v| v.to_pg_text_cow().unwrap_or(Cow::Borrowed("NULL")))
                    .collect();
                Some(Cow::Owned(format!("{{{}}}", parts.join(","))))
            }
        }
    }

    /// Format this value in PostgreSQL text representation.
    pub fn to_pg_text(&self) -> Option<String> {
        self.to_pg_text_cow().map(Cow::into_owned)
    }
}

/// Parse a SQL timestamp text literal (integer Unix microseconds or RFC 3339 UTC timestamp)
/// into signed Unix microseconds.
#[cfg(feature = "rdb")]
pub fn parse_timestamp_text(raw: &str) -> crate::rdb::RdbResult<i64> {
    let trimmed = raw.trim();
    if let Ok(us) = trimmed.parse::<i64>() {
        return Ok(us);
    }
    model::time::parse_rfc3339_utc_us(trimmed).map_err(|_| {
        crate::rdb::RdbError::invalid_text_rep(format!(
            "invalid input syntax for type timestamp: \"{raw}\""
        ))
    })
}

/// Format a 16-byte UUID in canonical lowercase hyphenated form.
pub fn format_uuid(bytes: [u8; 16]) -> String {
    let hex = model::hex::encode(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::RdbValue;
    use std::collections::{HashMap, hash_map::RandomState};
    use std::hash::{BuildHasher, Hasher};

    struct ZeroBuild;
    struct ZeroHasher;
    impl Hasher for ZeroHasher {
        fn finish(&self) -> u64 {
            0
        }
        fn write(&mut self, _: &[u8]) {}
    }
    impl BuildHasher for ZeroBuild {
        type Hasher = ZeroHasher;
        fn build_hasher(&self) -> ZeroHasher {
            ZeroHasher
        }
    }

    #[test]
    fn rdb_value_hash_matches_eq_and_resolves_collisions() {
        let distinct = [
            RdbValue::Null,
            RdbValue::Int4(1),
            RdbValue::Int8(1),
            RdbValue::Float4(0.0),
            RdbValue::Float4(-0.0),
            RdbValue::Float8(0.0),
            RdbValue::Float8(-0.0),
            RdbValue::Float8(f64::from_bits(0x7ff8_0000_0000_0001)),
            RdbValue::Float8(f64::from_bits(0x7ff8_0000_0000_0002)),
            RdbValue::Text("a".into()),
            RdbValue::Jsonb("a".into()),
            RdbValue::Numeric("a".into()),
            RdbValue::Timestamp(0),
            RdbValue::Timestamptz(0),
            RdbValue::Vector(vec![0.0]),
            RdbValue::Vector(vec![-0.0]),
            RdbValue::Array(vec![RdbValue::Text("a".into())]),
            RdbValue::Array(vec![RdbValue::Text("a".into()), RdbValue::Null]),
        ];
        let rs = RandomState::new();
        let (mut normal, mut collide) = (HashMap::new(), HashMap::with_hasher(ZeroBuild));
        for v in &distinct {
            assert_eq!(rs.hash_one(v), rs.hash_one(v.clone()));
            normal.insert(v.clone(), ());
            collide.insert(v.clone(), ());
        }
        let dup = RdbValue::Float8(f64::from_bits(0x7ff8_0000_0000_0001));
        normal.insert(dup.clone(), ());
        collide.insert(dup, ());
        assert_eq!(
            (normal.len(), collide.len()),
            (distinct.len(), distinct.len())
        );
    }
}
