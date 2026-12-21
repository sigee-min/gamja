//! PostgreSQL v3 text (`array_out`) and binary (`array_send` / `array_recv`) array codec.

use super::{
    decode_scalar_binary, encode_scalar_binary_into, encode_scalar_text, scalar_binary_len,
};
use contracts::rdb::{RdbColumnMeta, RdbColumnType, RdbError, RdbResult, RdbValue};

const ARRAY_HEADER_BYTES: usize = 12;
const ARRAY_DIM_BYTES: usize = 8;
const ANYARRAY_OID: u32 = 2277;

/// Decode a PostgreSQL binary (`array_recv`) parameter when `oid` is an array type.
///
/// Returns `None` for non-array OIDs so scalar parameter decoding stays separate.
pub(super) fn decode_binary_array_param(bytes: &[u8], oid: u32) -> Option<RdbResult<RdbValue>> {
    let ty = match oid {
        ANYARRAY_OID => "anyarray",
        1001 => "bytea[]",
        1115 => "timestamp[]",
        1185 => "timestamptz[]",
        1231 => "numeric[]",
        2951 => "uuid[]",
        3807 => "jsonb[]",
        _ => {
            return Some(decode_array_binary(
                bytes,
                RdbColumnType::pg_array_elem_oid(oid)?,
            ));
        }
    };
    Some(Err(RdbError::feature_not_supported(format!(
        "binary {ty} parameters are not supported"
    ))))
}

fn decode_array_binary(bytes: &[u8], expected_elem_oid: u32) -> RdbResult<RdbValue> {
    let mut pos = 0usize;
    let ndim = take_i32(bytes, &mut pos, "truncated binary array header")?;
    if ndim < 0 {
        return Err(RdbError::invalid_text_rep(
            "invalid binary array dimension count",
        ));
    }
    if ndim > 1 {
        return Err(unsupported_multidim());
    }
    let flags = take_i32(bytes, &mut pos, "truncated binary array header")?;
    if flags != 0 && flags != 1 {
        return Err(RdbError::invalid_text_rep("invalid binary array flags"));
    }
    let elem_oid = take_i32(bytes, &mut pos, "truncated binary array header")? as u32;
    if elem_oid != expected_elem_oid {
        return Err(RdbError::invalid_text_rep(
            "binary array element OID does not match parameter type",
        ));
    }
    if ndim == 0 {
        if pos != bytes.len() {
            return Err(RdbError::invalid_text_rep(
                "trailing bytes in empty binary array",
            ));
        }
        return Ok(RdbValue::Array(Vec::new()));
    }

    let dim = take_i32(bytes, &mut pos, "truncated binary array dimensions")?;
    let lbound = take_i32(bytes, &mut pos, "truncated binary array dimensions")?;
    if dim < 0 {
        return Err(RdbError::invalid_text_rep("invalid binary array length"));
    }
    if lbound != 1 {
        return Err(RdbError::feature_not_supported(
            "non-1 lower bound is not supported for binary arrays",
        ));
    }
    let count = usize::try_from(dim)
        .map_err(|_| RdbError::invalid_text_rep("invalid binary array length"))?;
    // Each element requires at least its 4-byte length prefix (-1 for NULL).
    if count > (bytes.len() - pos) / 4 {
        return Err(RdbError::invalid_text_rep(
            "binary array element count exceeds remaining payload",
        ));
    }

    let mut elems = Vec::with_capacity(count);
    for _ in 0..count {
        let elem_len = take_i32(bytes, &mut pos, "truncated binary array element length")?;
        if elem_len == -1 {
            elems.push(RdbValue::Null);
            continue;
        }
        let elem_len = usize::try_from(elem_len)
            .map_err(|_| RdbError::invalid_text_rep("invalid binary array element length"))?;
        let elem_end = pos
            .checked_add(elem_len)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| RdbError::invalid_text_rep("truncated binary array element"))?;
        elems.push(decode_scalar_binary(&bytes[pos..elem_end], elem_oid)?);
        pos = elem_end;
    }
    if pos != bytes.len() {
        return Err(RdbError::invalid_text_rep(
            "trailing bytes in binary array parameter",
        ));
    }
    Ok(RdbValue::Array(elems))
}

fn take_i32(bytes: &[u8], pos: &mut usize, err: &'static str) -> RdbResult<i32> {
    let end = pos
        .checked_add(4)
        .filter(|&e| e <= bytes.len())
        .ok_or_else(|| RdbError::invalid_text_rep(err))?;
    let val = i32::from_be_bytes([
        bytes[*pos],
        bytes[*pos + 1],
        bytes[*pos + 2],
        bytes[*pos + 3],
    ]);
    *pos = end;
    Ok(val)
}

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
    let (has_null, cap, exact) = binary_array_capacity(elems);
    let mut out = Vec::with_capacity(cap);
    for word in [1, has_null, elem_oid as i32, dim, 1] {
        out.extend_from_slice(&word.to_be_bytes());
    }
    for elem in elems {
        if matches!(elem, RdbValue::Null) {
            if !exact {
                check_next_len(out.len(), 4)?;
            }
            out.extend_from_slice(&(-1i32).to_be_bytes());
            continue;
        }
        if !exact {
            let extra = scalar_binary_len(elem)
                .map_or(Some(4), |n| n.checked_add(4))
                .ok_or_else(array_size_overflow)?;
            check_next_len(out.len(), extra)?;
        }
        let len_pos = out.len();
        out.extend_from_slice(&0i32.to_be_bytes());
        let payload_start = out.len();
        encode_scalar_binary_into(elem, &mut out)?;
        let len = i32::try_from(out.len() - payload_start).map_err(|_| array_size_overflow())?;
        if i32::try_from(out.len()).is_err() {
            return Err(array_size_overflow());
        }
        out[len_pos..payload_start].copy_from_slice(&len.to_be_bytes());
    }
    Ok(out)
}

fn binary_array_capacity(elems: &[RdbValue]) -> (i32, usize, bool) {
    let (mut has_null, mut cap, mut exact) = (0i32, ARRAY_HEADER_BYTES + ARRAY_DIM_BYTES, true);
    for elem in elems {
        let is_null = matches!(elem, RdbValue::Null);
        has_null |= i32::from(is_null);
        if exact {
            let elem_len = if is_null {
                Some(0)
            } else {
                scalar_binary_len(elem)
            };
            match elem_len
                .and_then(|n| n.checked_add(4))
                .and_then(|n| cap.checked_add(n))
                .filter(|&n| i32::try_from(n).is_ok())
            {
                Some(next) => cap = next,
                None => exact = false,
            }
        }
        if !exact && has_null == 1 {
            break;
        }
    }
    (has_null, cap, exact)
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
    RdbError::feature_not_supported("multidimensional arrays are not supported in pgwire")
}

fn array_size_overflow() -> RdbError {
    RdbError::internal("pgwire array output exceeds maximum cell size")
}
