//! PostgreSQL v3 text (`array_out`) and binary (`array_send`) array output codec.

use super::{encode_scalar_binary, encode_scalar_text};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbError, RdbResult, RdbValue};

const ARRAY_HEADER_BYTES: usize = 12;
const ARRAY_DIM_BYTES: usize = 8;
const ANYARRAY_OID: u32 = 2277;

/// Encode a 1-D SQL array cell using declared column metadata and negotiated pgwire format.
pub(super) fn encode_array(
    elems: &[RdbValue],
    col: &RdbColumnMeta,
    format: i16,
) -> RdbResult<Vec<u8>> {
    let RdbColumnType::Array(elem_ty) = &col.col_type else {
        return Err(RdbError::internal(
            "array value does not match declared column type",
        ));
    };
    if col.type_oid != col.col_type.pg_type_oid() {
        return Err(RdbError::internal(
            "array column OID does not match declared column type",
        ));
    }
    if matches!(elem_ty.as_ref(), RdbColumnType::Array(_)) {
        return Err(unsupported_multidim());
    }
    for elem in elems {
        validate_element(elem, elem_ty)?;
    }
    match format {
        0 => encode_array_text(elems),
        1 => encode_array_binary(elems, elem_ty),
        _ => Err(RdbError::feature_not_supported(format!(
            "unsupported pgwire result format code: {format}"
        ))),
    }
}

fn validate_element(elem: &RdbValue, elem_ty: &RdbColumnType) -> RdbResult<()> {
    let ok = match (elem, elem_ty) {
        (RdbValue::Null, _) => true,
        (RdbValue::Array(_), _) => return Err(unsupported_multidim()),
        (RdbValue::Bool(_), RdbColumnType::Bool)
        | (RdbValue::Int2(_), RdbColumnType::Int2)
        | (RdbValue::Int4(_), RdbColumnType::Int4)
        | (RdbValue::Int8(_), RdbColumnType::Int8)
        | (RdbValue::Float4(_), RdbColumnType::Float4)
        | (RdbValue::Float8(_), RdbColumnType::Float8)
        | (RdbValue::Numeric(_), RdbColumnType::Numeric)
        | (RdbValue::Text(_), RdbColumnType::Text)
        | (RdbValue::Bytea(_), RdbColumnType::Bytea)
        | (RdbValue::Jsonb(_), RdbColumnType::Jsonb)
        | (RdbValue::Uuid(_), RdbColumnType::Uuid)
        | (RdbValue::Timestamp(_), RdbColumnType::Timestamp)
        | (RdbValue::Timestamptz(_), RdbColumnType::Timestamptz) => true,
        (RdbValue::Vector(v), RdbColumnType::Vector(dim)) => {
            dim.is_none_or(|d| usize::try_from(d).ok() == Some(v.len()))
        }
        _ => false,
    };
    if !ok {
        return Err(RdbError::internal(
            "array element value does not match declared column type",
        ));
    }
    Ok(())
}

fn encode_array_text(elems: &[RdbValue]) -> RdbResult<Vec<u8>> {
    let mut out = vec![b'{'];
    for (idx, elem) in elems.iter().enumerate() {
        if idx > 0 {
            check_next_len(out.len(), 1)?;
            out.push(b',');
        }
        if matches!(elem, RdbValue::Null) {
            check_next_len(out.len(), 4)?;
            out.extend_from_slice(b"NULL");
            continue;
        }
        let text = encode_scalar_text(elem)?;
        if needs_array_quotes(&text) {
            let extra = text
                .bytes()
                .try_fold(2usize, |acc, b| {
                    acc.checked_add(if b == b'"' || b == b'\\' { 2 } else { 1 })
                })
                .ok_or_else(array_size_overflow)?;
            check_next_len(out.len(), extra)?;
            out.push(b'"');
            for b in text.bytes() {
                if b == b'"' || b == b'\\' {
                    out.push(b'\\');
                }
                out.push(b);
            }
            out.push(b'"');
        } else {
            check_next_len(out.len(), text.len())?;
            out.extend_from_slice(text.as_bytes());
        }
    }
    check_next_len(out.len(), 1)?;
    out.push(b'}');
    Ok(out)
}

fn encode_array_binary(elems: &[RdbValue], elem_ty: &RdbColumnType) -> RdbResult<Vec<u8>> {
    let elem_oid = elem_ty.pg_type_oid();
    if elem_oid == ANYARRAY_OID {
        return Err(RdbError::feature_not_supported(
            "unsupported array element type in pgwire output",
        ));
    }
    if elems.is_empty() {
        let mut out = Vec::with_capacity(ARRAY_HEADER_BYTES);
        out.extend_from_slice(&0i32.to_be_bytes());
        out.extend_from_slice(&0i32.to_be_bytes());
        out.extend_from_slice(&elem_oid.to_be_bytes());
        return Ok(out);
    }
    let dim = i32::try_from(elems.len()).map_err(|_| array_size_overflow())?;
    let has_null = i32::from(elems.iter().any(RdbValue::is_null));
    let mut out = Vec::with_capacity(ARRAY_HEADER_BYTES + ARRAY_DIM_BYTES);
    out.extend_from_slice(&1i32.to_be_bytes()); // ndim = 1
    out.extend_from_slice(&has_null.to_be_bytes());
    out.extend_from_slice(&elem_oid.to_be_bytes());
    out.extend_from_slice(&dim.to_be_bytes());
    out.extend_from_slice(&1i32.to_be_bytes()); // lower bound = 1
    for elem in elems {
        if matches!(elem, RdbValue::Null) {
            check_next_len(out.len(), 4)?;
            out.extend_from_slice(&(-1i32).to_be_bytes());
            continue;
        }
        let payload = encode_scalar_binary(elem)?;
        let len = i32::try_from(payload.len()).map_err(|_| array_size_overflow())?;
        let extra = payload
            .len()
            .checked_add(4)
            .ok_or_else(array_size_overflow)?;
        check_next_len(out.len(), extra)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&payload);
    }
    Ok(out)
}

fn needs_array_quotes(s: &str) -> bool {
    s.is_empty()
        || s.eq_ignore_ascii_case("NULL")
        || s.chars()
            .any(|c| matches!(c, ',' | '{' | '}' | '"' | '\\') || c.is_whitespace())
}

fn check_next_len(cur: usize, add: usize) -> RdbResult<()> {
    cur.checked_add(add)
        .and_then(|n| i32::try_from(n).ok())
        .map(|_| ())
        .ok_or_else(array_size_overflow)
}

fn unsupported_multidim() -> RdbError {
    RdbError::feature_not_supported("multidimensional arrays are not supported in pgwire output")
}

fn array_size_overflow() -> RdbError {
    RdbError::internal("pgwire array output exceeds maximum cell size")
}
