//! PostgreSQL v3 text/binary value encoding & decoding backed by canonical `RdbColumnType` metadata.

mod array;
mod numeric;

use contracts::rdb::{
    RdbColumnMeta, RdbColumnType, RdbError, RdbErrorCode, RdbResult, RdbValue, parse_bytea_text,
    parse_float4_text, parse_float8_text, parse_int2_text, parse_int4_text, parse_int8_text,
    parse_jsonb_binary, parse_numeric_text, parse_timestamp_text, parse_uuid, parse_vector_text,
    validate_jsonb,
};

/// Microseconds between Unix epoch (`1970-01-01`) and PostgreSQL epoch (`2000-01-01`).
const PG_EPOCH_OFFSET_US: i64 = 946_684_800_000_000;

/// Canonical PostgreSQL `pg_type.typlen` for `RowDescription`.
pub fn pg_type_size(oid: u32) -> i16 {
    RdbColumnType::pg_type_size(oid)
}

#[derive(Clone, Copy)]
pub(super) enum PgFormat {
    Text,
    Binary,
}

pub(super) fn parse_format_code(format: i16, kind: &str) -> RdbResult<PgFormat> {
    match format {
        0 => Ok(PgFormat::Text),
        1 => Ok(PgFormat::Binary),
        _ => Err(RdbError::feature_not_supported(format!(
            "unsupported pgwire {kind} format code: {format}"
        ))),
    }
}

/// Encode an [`RdbValue`] into a PostgreSQL `DataRow` cell in text (`format == 0`) or binary (`format == 1`).
pub fn encode_pg_value(
    val: &RdbValue,
    col: &RdbColumnMeta,
    format: i16,
) -> RdbResult<Option<Vec<u8>>> {
    let format = parse_format_code(format, "result")?;
    if matches!(val, RdbValue::Null) {
        return Ok(None);
    }
    if let RdbValue::Array(elems) = val {
        return array::encode_array(elems, col, format).map(Some);
    }
    if matches!(col.col_type, RdbColumnType::Array(_)) {
        return Err(RdbError::internal(
            "non-array value does not match declared array column type",
        ));
    }
    match format {
        PgFormat::Text => Ok(Some(encode_scalar_text(val)?.into_owned().into_bytes())),
        PgFormat::Binary => encode_scalar_binary(val).map(Some),
    }
}

fn encode_scalar_text(val: &RdbValue) -> RdbResult<std::borrow::Cow<'_, str>> {
    if matches!(val, RdbValue::Null | RdbValue::Array(_)) {
        return Err(RdbError::internal("expected scalar pgwire value"));
    }
    val.to_pg_text_cow()
        .ok_or_else(|| RdbError::internal("missing scalar pgwire text representation"))
}

pub(super) fn scalar_binary_len(val: &RdbValue) -> Option<usize> {
    Some(match val {
        RdbValue::Null | RdbValue::Array(_) | RdbValue::Numeric(_) => return None,
        RdbValue::Bool(_) => 1,
        RdbValue::Int2(_) => 2,
        RdbValue::Int4(_) | RdbValue::Float4(_) => 4,
        RdbValue::Int8(_)
        | RdbValue::Float8(_)
        | RdbValue::Timestamp(_)
        | RdbValue::Timestamptz(_) => 8,
        RdbValue::Uuid(_) => 16,
        RdbValue::Bytea(b) => b.len(),
        RdbValue::Text(s) => s.len(),
        RdbValue::Jsonb(s) => s.len().checked_add(1)?,
        RdbValue::Vector(vec) => usize::from(u16::try_from(vec.len()).ok()?)
            .checked_mul(4)?
            .checked_add(4)?,
    })
}

fn encode_scalar_binary(val: &RdbValue) -> RdbResult<Vec<u8>> {
    let mut out = Vec::with_capacity(scalar_binary_len(val).unwrap_or(0));
    encode_scalar_binary_into(val, &mut out)?;
    Ok(out)
}

pub(super) fn encode_scalar_binary_into(val: &RdbValue, out: &mut Vec<u8>) -> RdbResult<()> {
    match val {
        RdbValue::Null | RdbValue::Array(_) => {
            return Err(RdbError::internal("expected scalar pgwire value"));
        }
        RdbValue::Bool(b) => out.push(u8::from(*b)),
        RdbValue::Int2(v) => out.extend_from_slice(&v.to_be_bytes()),
        RdbValue::Int4(v) => out.extend_from_slice(&v.to_be_bytes()),
        RdbValue::Int8(v) => out.extend_from_slice(&v.to_be_bytes()),
        RdbValue::Float4(v) => out.extend_from_slice(&v.to_bits().to_be_bytes()),
        RdbValue::Float8(v) => out.extend_from_slice(&v.to_bits().to_be_bytes()),
        RdbValue::Bytea(b) => out.extend_from_slice(b),
        RdbValue::Uuid(u) => out.extend_from_slice(u),
        RdbValue::Jsonb(s) => {
            out.reserve(1 + s.len());
            out.push(1); // PostgreSQL JSONB binary wire version 1
            out.extend_from_slice(s.as_bytes());
        }
        RdbValue::Timestamp(us) | RdbValue::Timestamptz(us) => {
            let pg_us = us.checked_sub(PG_EPOCH_OFFSET_US).ok_or_else(|| {
                RdbError::new(
                    RdbErrorCode::NumericValueOutOfRange,
                    "timestamp out of range for binary pgwire encoding",
                )
            })?;
            out.extend_from_slice(&pg_us.to_be_bytes());
        }
        RdbValue::Vector(vec) => {
            let dim = u16::try_from(vec.len()).map_err(|_| {
                RdbError::new(
                    RdbErrorCode::NumericValueOutOfRange,
                    "vector dimension out of range for binary pgwire encoding",
                )
            })?;
            out.reserve(4 + vec.len() * 4);
            out.extend_from_slice(&dim.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            for &f in vec {
                out.extend_from_slice(&f.to_bits().to_be_bytes());
            }
        }
        RdbValue::Numeric(s) => {
            let bytes = numeric::encode_binary_numeric(s)?;
            if out.is_empty() {
                *out = bytes;
            } else {
                out.extend_from_slice(&bytes);
            }
        }
        RdbValue::Text(s) => out.extend_from_slice(s.as_bytes()),
    }
    Ok(())
}

/// Decode an incoming PostgreSQL Bind parameter into [`RdbValue`].
pub fn decode_pg_param(raw: Option<&[u8]>, oid: u32, format: i16) -> RdbResult<RdbValue> {
    let format = parse_format_code(format, "parameter")?;
    let Some(bytes) = raw else {
        return Ok(RdbValue::Null);
    };
    match format {
        PgFormat::Text => {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| RdbError::invalid_text_rep("non-UTF-8 text parameter"))?;
            decode_text_param(text, oid)
        }
        PgFormat::Binary => decode_binary_param(bytes, oid),
    }
}

fn decode_text_param(text: &str, oid: u32) -> RdbResult<RdbValue> {
    match oid {
        16 => match text.len() {
            1 if matches!(text.as_bytes()[0], b't' | b'T' | b'1') => Ok(RdbValue::Bool(true)),
            1 if matches!(text.as_bytes()[0], b'f' | b'F' | b'0') => Ok(RdbValue::Bool(false)),
            2 if text.eq_ignore_ascii_case("on") => Ok(RdbValue::Bool(true)),
            2 if text.eq_ignore_ascii_case("no") => Ok(RdbValue::Bool(false)),
            3 if text.eq_ignore_ascii_case("yes") => Ok(RdbValue::Bool(true)),
            3 if text.eq_ignore_ascii_case("off") => Ok(RdbValue::Bool(false)),
            4 if text.eq_ignore_ascii_case("true") => Ok(RdbValue::Bool(true)),
            5 if text.eq_ignore_ascii_case("false") => Ok(RdbValue::Bool(false)),
            _ => Err(RdbError::invalid_text_rep(format!(
                "invalid bool parameter: {text}"
            ))),
        },
        21 => parse_int2_text(text).map(RdbValue::Int2),
        23 => parse_int4_text(text).map(RdbValue::Int4),
        20 => parse_int8_text(text).map(RdbValue::Int8),
        700 => parse_float4_text(text, true).map(RdbValue::Float4),
        701 => parse_float8_text(text, true).map(RdbValue::Float8),
        1700 => parse_numeric_text(text).map(RdbValue::Numeric),
        17 => parse_bytea_text(text, "invalid hex bytea parameter").map(RdbValue::Bytea),
        3802 => validate_jsonb(text).map(RdbValue::Jsonb),
        2950 => parse_uuid(text)
            .map(RdbValue::Uuid)
            .map_err(|_| RdbError::invalid_text_rep(format!("invalid uuid: {text}"))),
        1114 => parse_timestamp_text(text).map(RdbValue::Timestamp),
        1184 => parse_timestamp_text(text).map(RdbValue::Timestamptz),
        16385 => parse_vector_text(text).map(RdbValue::Vector),
        _ => Ok(RdbValue::Text(text.to_owned())),
    }
}

fn decode_binary_param(bytes: &[u8], oid: u32) -> RdbResult<RdbValue> {
    if let Some(res) = array::decode_binary_array_param(bytes, oid) {
        return res;
    }
    decode_scalar_binary(bytes, oid)
}

fn decode_scalar_binary(bytes: &[u8], oid: u32) -> RdbResult<RdbValue> {
    match oid {
        16 => {
            if bytes.len() != 1 {
                return Err(RdbError::invalid_text_rep("invalid binary bool length"));
            }
            Ok(RdbValue::Bool(bytes[0] != 0))
        }
        21 => bytes
            .try_into()
            .map(|b| RdbValue::Int2(i16::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int2 length")),
        23 => bytes
            .try_into()
            .map(|b| RdbValue::Int4(i32::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int4 length")),
        20 => bytes
            .try_into()
            .map(|b| RdbValue::Int8(i64::from_be_bytes(b)))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary int8 length")),
        700 => bytes
            .try_into()
            .map(|b| RdbValue::Float4(f32::from_bits(u32::from_be_bytes(b))))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary float4 length")),
        701 => bytes
            .try_into()
            .map(|b| RdbValue::Float8(f64::from_bits(u64::from_be_bytes(b))))
            .map_err(|_| RdbError::invalid_text_rep("invalid binary float8 length")),
        1700 => numeric::decode_binary_numeric(bytes).map(RdbValue::Numeric),
        17 => Ok(RdbValue::Bytea(bytes.to_vec())),
        2950 => bytes
            .try_into()
            .map(RdbValue::Uuid)
            .map_err(|_| RdbError::invalid_text_rep("invalid binary uuid length")),
        3802 => parse_jsonb_binary(bytes).map(RdbValue::Jsonb),
        1114 => decode_binary_timestamp(bytes, "timestamp").map(RdbValue::Timestamp),
        1184 => decode_binary_timestamp(bytes, "timestamptz").map(RdbValue::Timestamptz),
        16385 => {
            if bytes.len() < 4 {
                return Err(RdbError::invalid_text_rep("truncated binary vector"));
            }
            if bytes[2] != 0 || bytes[3] != 0 {
                return Err(RdbError::invalid_text_rep(
                    "invalid binary vector reserved bytes",
                ));
            }
            let dim = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
            if bytes.len() != 4 + dim * 4 {
                return Err(RdbError::invalid_text_rep("invalid binary vector length"));
            }
            if dim == 0 {
                return Err(RdbError::invalid_text_rep(
                    "vector must have at least 1 dimension",
                ));
            }
            let mut out = Vec::with_capacity(dim);
            for chunk in bytes[4..].as_chunks::<4>().0 {
                let bits = u32::from_be_bytes(*chunk);
                let f = f32::from_bits(bits);
                if !f.is_finite() {
                    return Err(RdbError::invalid_text_rep(
                        "vector components must be finite",
                    ));
                }
                out.push(f);
            }
            Ok(RdbValue::Vector(out))
        }
        // text, varchar, bpchar, name, json and unknown: PostgreSQL's binary form of these is
        // their text. OID 0 (no declared type) is read as text too.
        25 | 1043 | 1042 | 19 | 114 | 705 | 0 => {
            let s = std::str::from_utf8(bytes)
                .map_err(|_| RdbError::invalid_text_rep("invalid binary text parameter"))?;
            Ok(RdbValue::Text(s.to_owned()))
        }
        _ => Err(RdbError::feature_not_supported(format!(
            "binary parameters of type OID {oid} are not supported"
        ))),
    }
}

fn decode_binary_timestamp(bytes: &[u8], kind: &str) -> RdbResult<i64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| RdbError::invalid_text_rep(format!("invalid binary {kind} length")))?;
    i64::from_be_bytes(arr)
        .checked_add(PG_EPOCH_OFFSET_US)
        .ok_or_else(|| RdbError::invalid_text_rep(format!("{kind} out of range")))
}

#[cfg(test)]
#[test]
fn binary_scalar_bounds_reject_lossy_narrowing() {
    use RdbColumnType::{Timestamp as T, Timestamptz as Tz, Vector};
    use RdbValue as V;

    let (min_us, max_pg_us) = (i64::MIN + PG_EPOCH_OFFSET_US, i64::MAX - PG_EPOCH_OFFSET_US);
    let max_dim = usize::from(u16::MAX);
    let col = |col_type: RdbColumnType| RdbColumnMeta {
        name: "v".into(),
        type_oid: col_type.pg_type_oid(),
        col_type,
        nullable: true,
        table_oid: 0,
        attr_num: 0,
    };
    let ts = |v: i64| Some(v.to_be_bytes().to_vec());
    let vec_bytes = |v: &[f32]| {
        let mut b = Vec::with_capacity(4 + v.len() * 4);
        b.extend_from_slice(&(v.len() as u16).to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes());
        for &f in v {
            b.extend_from_slice(&f.to_bits().to_be_bytes());
        }
        Some(b)
    };
    let (max_v, ord_v) = (vec![0.0; max_dim], vec![1.5, -2.25]);
    for (val, ty, want) in [
        (V::Timestamp(min_us - 1), T, None),
        (V::Timestamptz(min_us - 1), Tz, None),
        (V::Vector(vec![0.0; max_dim + 1]), Vector(None), None),
        (V::Timestamp(min_us), T, ts(i64::MIN)),
        (V::Timestamptz(min_us), Tz, ts(i64::MIN)),
        (V::Timestamp(i64::MAX), T, ts(max_pg_us)),
        (V::Timestamptz(i64::MAX), Tz, ts(max_pg_us)),
        (V::Timestamp(0), T, ts(-PG_EPOCH_OFFSET_US)),
        (V::Timestamptz(PG_EPOCH_OFFSET_US), Tz, ts(0)),
        (V::Vector(max_v.clone()), Vector(None), vec_bytes(&max_v)),
        (V::Vector(ord_v.clone()), Vector(None), vec_bytes(&ord_v)),
    ] {
        let (oid, got) = (ty.pg_type_oid(), encode_pg_value(&val, &col(ty), 1));
        match want {
            None => assert_eq!(
                got.map_err(|e| e.code),
                Err(RdbErrorCode::NumericValueOutOfRange)
            ),
            Some(bytes) => {
                assert_eq!(got.ok().flatten().as_deref(), Some(bytes.as_slice()));
                assert_eq!(decode_pg_param(Some(&bytes), oid, 1).ok(), Some(val));
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn text_array_and_scalar_encoding_preserves_wire_contract() {
    use RdbColumnType::{Array, Bool, Int4, Jsonb, Numeric, Text};
    use RdbValue as V;
    let meta = |col_type: RdbColumnType| RdbColumnMeta {
        name: "v".into(),
        type_oid: col_type.pg_type_oid(),
        col_type,
        nullable: true,
        table_oid: 0,
        attr_num: 0,
    };
    let enc = |v: V, ty: RdbColumnType| encode_pg_value(&v, &meta(ty), 0).ok().flatten();
    let arr = |t| Array(Box::new(t));
    let chk = |v, t, want: &[u8]| assert_eq!(enc(v, t).as_deref(), Some(want));
    let raw = "|NULL|null|Null|nUlL|a,b|a\"b\\c|{x}| \t\n\u{00a0}|한글";
    let elems = raw.split('|').map(|s| V::Text(s.into())).chain([V::Null]);
    let w = "{\"\",\"NULL\",\"null\",\"Null\",\"nUlL\",\"a,b\",\"a\\\"b\\\\c\",\"{x}\",\" \t\n\u{00a0}\",한글,NULL}";
    chk(V::Array(vec![]), arr(Text), b"{}");
    chk(V::Array(elems.collect()), arr(Text), w.as_bytes());
    let (n, j) = (V::Numeric("12.30".into()), V::Jsonb(r#"{"a":1}"#.into()));
    chk(
        V::Array(vec![V::Int4(-42), V::Null]),
        arr(Int4),
        b"{-42,NULL}",
    );
    chk(
        V::Array(vec![n.clone(), V::Null]),
        arr(Numeric),
        b"{12.30,NULL}",
    );
    chk(
        V::Array(vec![j, V::Null]),
        arr(Jsonb),
        br#"{"{\"a\":1}",NULL}"#,
    );
    chk(
        V::Array(vec![V::Bool(true), V::Bool(false)]),
        arr(Bool),
        b"{t,f}",
    );
    assert_eq!(enc(V::Null, Text), None);
    chk(V::Text("NULL".into()), Text, b"NULL");
    chk(n, Numeric, b"12.30");
    chk(V::Int4(-42), Int4, b"-42");
    let dec = |b: Option<&[u8]>, fmt| decode_pg_param(b, 16, fmt);
    for (raw, want) in [
        ("t|T|true|TrUe|TRUE|1|yes|YeS|on|oN", true),
        ("f|F|false|fAlSe|FALSE|0|no|No|off|OFF", false),
    ] {
        for s in raw.split('|') {
            assert_eq!(dec(Some(s.as_bytes()), 0).ok(), Some(V::Bool(want)), "{s}");
        }
    }
    let err = |b: &[u8]| dec(Some(b), 0).err().map(|e| (e.sqlstate(), e.message));
    for s in "| t|t |\u{00a0}true|y|Y|n|N|İ|ｔ|ﬀ|TRÜE|truee".split('|') {
        assert_eq!(
            err(s.as_bytes()),
            Some(("22P02", format!("invalid bool parameter: {s}"))),
            "{s:?}"
        );
    }
    assert_eq!(
        err(&[0xff]),
        Some(("22P02", "non-UTF-8 text parameter".into()))
    );
    let ctl = [
        (None, 0, V::Null),
        (None, 1, V::Null),
        (Some(&[1][..]), 1, V::Bool(true)),
    ];
    for (b, f, want) in ctl.into_iter().chain([(Some(&[0][..]), 1, V::Bool(false))]) {
        assert_eq!(dec(b, f).ok(), Some(want));
    }
    assert_eq!(
        encode_pg_value(&V::Int4(42), &meta(Int4), 1).ok().flatten(),
        Some(42i32.to_be_bytes().to_vec())
    );
    assert_eq!(decode_pg_param(Some(b"42"), 23, 0).ok(), Some(V::Int4(42)));
    fn err_of<T>(r: RdbResult<T>) -> Option<(&'static str, String)> {
        r.err().map(|e| (e.sqlstate(), e.message))
    }
    for fmt in [-1i16, 2] {
        let want_res = Some((
            "0A000",
            format!("unsupported pgwire result format code: {fmt}"),
        ));
        for (v, ty) in [
            (V::Int4(42), Int4),
            (V::Null, Text),
            (V::Array(vec![V::Int4(42)]), arr(Int4)),
            (V::Int4(42), arr(Int4)),
        ] {
            assert_eq!(
                err_of(encode_pg_value(&v, &meta(ty), fmt)),
                want_res,
                "enc {fmt}"
            );
        }
        let want_param = Some((
            "0A000",
            format!("unsupported pgwire parameter format code: {fmt}"),
        ));
        for raw in [Some(&b"42"[..]), None] {
            assert_eq!(
                err_of(decode_pg_param(raw, 23, fmt)),
                want_param,
                "dec {fmt}"
            );
        }
        let [hi, lo] = fmt.to_be_bytes();
        let bind_param = [0, 0, 0, 1, hi, lo, 0, 1, 255, 255, 255, 255, 0, 0];
        let bind_res = [0, 0, 0, 0, 0, 0, 0, 1, hi, lo];
        for (body, label) in [
            (&bind_param[..], "Bind format"),
            (&bind_res[..], "Bind result format"),
        ] {
            assert_eq!(
                err_of(super::codec::parse_frontend_message(b'B', body)),
                Some(("42601", format!("invalid {label} code")))
            );
        }
        let (cols1, cols2) = ([meta(Int4)], [meta(Int4), meta(Text)]);
        for (cols, fmts) in [
            (&cols1[..], &[fmt][..]),
            (&cols2[..], &[0, fmt][..]),
            (&[][..], &[fmt][..]),
        ] {
            let mut out = super::backend_buf::BackendBuf::with_max_pending_bytes(8);
            out.no_data();
            let before = out.len();
            assert_eq!(err_of(out.row_description(cols, fmts)), want_res);
            assert_eq!(out.len(), before);
            assert!(out.check_overflow().is_ok());
            out.no_data();
            assert_eq!(err_of(out.row_description(cols, fmts)), want_res);
            assert_eq!(out.len(), before);
            assert!(out.check_overflow().is_err());
        }
    }
    let cols = [meta(Int4), meta(Text)];
    let mut out = super::backend_buf::BackendBuf::new();
    out.no_data();
    let before = out.len();
    assert_eq!(
        err_of(out.row_description(&cols[..1], &[2, 3])),
        Some((
            "XX000",
            "result format count does not match column count".into()
        ))
    );
    assert_eq!(out.len(), before);
    assert!(out.row_description(&cols, &[]).is_ok());
    assert!(out.len() > before);
    for (cs, fmts, want_fmts) in [
        (&[][..], &[][..], &[][..]),
        (&[][..], &[0][..], &[][..]),
        (&[][..], &[1][..], &[][..]),
        (&cols[..], &[][..], &[0, 0][..]),
        (&cols[..], &[0][..], &[0, 0][..]),
        (&cols[..], &[1][..], &[1, 1][..]),
        (&cols[..], &[0, 1][..], &[0, 1][..]),
        (&cols[..], &[1, 0][..], &[1, 0][..]),
    ] {
        let mut buf = super::backend_buf::BackendBuf::new();
        assert!(buf.row_description(cs, fmts).is_ok());
        let mut got = Vec::new();
        buf.flush_to(&mut got).await.unwrap();
        let mut want = vec![b'T', 0, 0, 0, 0, 0, cs.len() as u8];
        for (c, &f) in cs.iter().zip(want_fmts) {
            want.extend(c.name.bytes().chain([0]));
            want.extend(c.table_oid.to_be_bytes());
            want.extend(c.attr_num.to_be_bytes());
            want.extend(c.type_oid.to_be_bytes());
            want.extend(pg_type_size(c.type_oid).to_be_bytes());
            want.extend((-1i32).to_be_bytes());
            want.extend(i16::to_be_bytes(f));
        }
        let len = (want.len() - 1) as i32;
        want[1..5].copy_from_slice(&len.to_be_bytes());
        assert_eq!(got, want, "{fmts:?}");
    }
    use {super::backend_buf::BackendBuf, RdbErrorCode as E};
    let (max_c, min_c, m_col) = (isize::from(i16::MAX), isize::from(i16::MIN), meta(Int4));
    let over_cols = vec![m_col.clone(); max_c as usize + 1];
    let mut pr = BackendBuf::new();
    for (fmts, code) in [
        (&[0, 0][..], E::InternalError),
        (&[2][..], E::FeatureNotSupported),
    ] {
        assert_eq!(
            pr.row_description(&over_cols, fmts).map_err(|e| e.code),
            Err(code)
        );
    }
    let slice_cases = [
        (0, true),
        (max_c, true),
        (max_c + 1, false),
        (65_536, false),
    ];
    let copy_cases = [(0, true), (max_c, true), (-1, false), (min_c, false)];
    for (tag, cases) in [
        (b'T', slice_cases),
        (b'D', slice_cases),
        (b't', slice_cases),
        (b'G', copy_cases),
        (b'H', copy_cases),
    ] {
        for (n, ok) in cases {
            let mut b = BackendBuf::new();
            b.no_data();
            let pre = b.len();
            let res = match tag {
                b'T' => b.row_description(&vec![m_col.clone(); n as usize], &[]),
                b'D' => {
                    b.data_row(&vec![None; n as usize]);
                    b.check_overflow()
                }
                b't' => {
                    b.parameter_description(&vec![23; n as usize]);
                    b.check_overflow()
                }
                b'G' => {
                    b.copy_in_response(n as i16);
                    b.check_overflow()
                }
                _ => {
                    b.copy_out_response(n as i16);
                    b.check_overflow()
                }
            };
            if !ok {
                let want = if tag == b'T' {
                    E::NumericValueOutOfRange
                } else {
                    E::OutOfMemory
                };
                assert_eq!(res.map_err(|e| e.code), Err(want), "{tag:?} {n}");
                assert_eq!((b.len(), b.check_overflow().is_err()), (pre, tag != b'T'));
                continue;
            }
            let mut wire = Vec::new();
            assert!(res.is_ok(), "{tag:?} {n}");
            b.flush_to(&mut wire).await.unwrap();
            let frame = &wire[pre..];
            let flen = i32::from_be_bytes(frame[1..5].try_into().unwrap()) as usize;
            assert_eq!((frame[0], frame.len()), (tag, flen + 1));
            let mut p = &frame[5..];
            if matches!(tag, b'G' | b'H') {
                assert_eq!(p[0], 0);
                p = &p[1..];
            }
            assert_eq!(isize::from(i16::from_be_bytes([p[0], p[1]])), n);
            p = &p[2..];
            match tag {
                b'T' => (0..n).for_each(|_| p = &p[p.iter().position(|&c| c == 0).unwrap() + 19..]),
                b'D' => (0..n).for_each(|_| {
                    assert_eq!(&p[..4], &(-1i32).to_be_bytes());
                    p = &p[4..];
                }),
                b't' => p = &p[n as usize * 4..],
                _ => p = &p[n as usize * 2..],
            }
            assert!(p.is_empty(), "{tag:?} {n}");
        }
    }
    let (mut hw, max_row, mut sink) = (BackendBuf::new(), vec![None; max_c as usize], Vec::new());
    hw.data_row(&max_row);
    hw.data_row(&max_row);
    let pre = hw.len();
    assert!(hw.should_flush() && hw.check_overflow().is_ok());
    hw.copy_in_response(-1);
    assert!(hw.check_overflow().is_err() && hw.len() == pre);
    hw.flush_if_high_water(&mut sink).await.unwrap();
    assert!(sink.is_empty());
    hw.reset_for_fatal_error(&RdbError::out_of_memory("boom"));
    assert!(hw.check_overflow().is_ok());
    hw.flush_to(&mut sink).await.unwrap();
    assert_eq!(sink[0], b'E');
}
