use serde::{Deserialize, Serialize};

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
    /// Canonical PostgreSQL `pg_type.oid` identifier.
    pub fn pg_type_oid(&self) -> u32 {
        match self {
            Self::Bool => 16,
            Self::Bytea => 17,
            Self::Int8 => 20,
            Self::Int2 => 21,
            Self::Int4 => 23,
            Self::Text => 25,
            Self::Float4 => 700,
            Self::Float8 => 701,
            Self::Timestamp => 1114,
            Self::Timestamptz => 1184,
            Self::Numeric => 1700,
            Self::Uuid => 2950,
            Self::Jsonb => 3802,
            Self::Vector(_) => 16385,
            Self::Array(inner) => match inner.as_ref() {
                Self::Bool => 1000,
                Self::Int2 => 1005,
                Self::Int4 => 1007,
                Self::Text => 1009,
                Self::Int8 => 1016,
                Self::Float4 => 1021,
                Self::Float8 => 1022,
                _ => 2277, // anyarray
            },
        }
    }

    /// Canonical PostgreSQL type display name.
    pub fn pg_type_name(&self) -> String {
        match self {
            Self::Bool => "bool".into(),
            Self::Int2 => "int2".into(),
            Self::Int4 => "int4".into(),
            Self::Int8 => "int8".into(),
            Self::Float4 => "float4".into(),
            Self::Float8 => "float8".into(),
            Self::Numeric => "numeric".into(),
            Self::Text => "text".into(),
            Self::Bytea => "bytea".into(),
            Self::Jsonb => "jsonb".into(),
            Self::Uuid => "uuid".into(),
            Self::Timestamp => "timestamp".into(),
            Self::Timestamptz => "timestamptz".into(),
            Self::Vector(Some(dim)) => format!("vector({dim})"),
            Self::Vector(None) => "vector".into(),
            Self::Array(inner) => format!("{}[]", inner.pg_type_name()),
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

    /// Format this value in PostgreSQL text representation.
    pub fn to_pg_text(&self) -> Option<String> {
        match self {
            Self::Null => None,
            Self::Bool(b) => Some(if *b { "t" } else { "f" }.into()),
            Self::Int2(v) => Some(v.to_string()),
            Self::Int4(v) => Some(v.to_string()),
            Self::Int8(v) => Some(v.to_string()),
            Self::Float4(v) => Some(v.to_string()),
            Self::Float8(v) => Some(v.to_string()),
            Self::Numeric(s) | Self::Text(s) | Self::Jsonb(s) => Some(s.clone()),
            Self::Bytea(b) => Some(format!("\\x{}", model::hex::encode(b))),
            Self::Uuid(u) => Some(format_uuid(*u)),
            Self::Timestamp(us) | Self::Timestamptz(us) => {
                Some(model::time::format_rfc3339_utc_us(*us))
            }
            Self::Vector(vec) => {
                let parts: Vec<String> = vec.iter().map(|v| v.to_string()).collect();
                Some(format!("[{}]", parts.join(",")))
            }
            Self::Array(elems) => {
                let parts: Vec<String> = elems
                    .iter()
                    .map(|v| v.to_pg_text().unwrap_or_else(|| "NULL".into()))
                    .collect();
                Some(format!("{{{}}}", parts.join(",")))
            }
        }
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
    use super::*;

    #[test]
    fn timestamp_text_preserves_signed_microseconds_and_rejects_out_of_range() {
        for (us, expected) in [
            (-1_i64, "1969-12-31T23:59:59.999999Z"),
            (0, "1970-01-01T00:00:00Z"),
            (1, "1970-01-01T00:00:00.000001Z"),
            (123_456, "1970-01-01T00:00:00.123456Z"),
        ] {
            for val in [RdbValue::Timestamp(us), RdbValue::Timestamptz(us)] {
                assert_eq!(val.to_pg_text().as_deref(), Some(expected));
            }
            #[cfg(feature = "rdb")]
            {
                assert_eq!(parse_timestamp_text(expected).unwrap(), us);
                assert_eq!(parse_timestamp_text(&us.to_string()).unwrap(), us);
            }
        }
        #[cfg(feature = "rdb")]
        {
            assert!(parse_timestamp_text("294247-01-10T04:00:54.775808Z").is_err());
            assert!(parse_timestamp_text("-290308-12-21T19:59:05.224191Z").is_err());
        }
    }
}
