//! `awsJson1_0` (`X-Amz-Target: AmazonSQS.<Op>`, `application/x-amz-json-1.0`) request
//! decoding and response encoding for all 23 SQS operations.

use super::{F, MsgAttrs, SqsRequestReader, V, attr_row, build_sqs_request};
use base64::{Engine, display::Base64Display, engine::general_purpose::STANDARD as B64};
use contracts::sqs::{
    SqsError, SqsErrorCode, SqsMessageAttributeValue, SqsOperation, SqsResult, SqsRpcRequest,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, io};

struct JsonReader<'a>(&'a Map<String, Value>);

impl SqsRequestReader for JsonReader<'_> {
    fn url(&self) -> SqsResult<String> {
        self.req("QueueUrl")
    }

    fn req(&self, key: &str) -> SqsResult<String> {
        self.0
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| SqsError::missing_param(format!("Missing required parameter {key}")))
    }

    fn opt(&self, key: &str) -> SqsResult<Option<String>> {
        match self.0.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(SqsError::invalid_param(format!("{key} must be a string"))),
        }
    }

    fn opt_u32(&self, key: &str) -> SqsResult<Option<u32>> {
        let Some(v) = self.0.get(key) else {
            return Ok(None);
        };
        let n = v.as_u64().ok_or_else(|| {
            SqsError::invalid_param(format!("{key} must be a non-negative integer"))
        })?;
        u32::try_from(n)
            .map(Some)
            .map_err(|_| SqsError::invalid_param(format!("{key} out of range")))
    }

    fn list(&self, jk: &str, _qk: &str) -> SqsResult<Vec<String>> {
        match self.0.get(jk) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Array(arr)) => arr
                .iter()
                .map(|v| {
                    v.as_str().map(str::to_owned).ok_or_else(|| {
                        SqsError::invalid_param(format!("{jk} entries must be strings"))
                    })
                })
                .collect(),
            Some(_) => Err(SqsError::invalid_param(format!(
                "{jk} must be a JSON array"
            ))),
        }
    }

    fn map(
        &self,
        jk: &str,
        _qk: &str,
        _kn: &str,
        _vn: &str,
    ) -> SqsResult<BTreeMap<String, String>> {
        let Some(val) = self.0.get(jk) else {
            return Ok(BTreeMap::new());
        };
        let map = val
            .as_object()
            .ok_or_else(|| SqsError::invalid_param(format!("{jk} must be a JSON object")))?;
        map.iter()
            .map(|(k, v)| {
                let s = v
                    .as_str()
                    .ok_or_else(|| SqsError::invalid_param(format!("{jk}.{k} must be a string")))?;
                Ok((k.clone(), s.to_owned()))
            })
            .collect()
    }

    fn attrs(&self, jk: &str, _qk: &str) -> SqsResult<MsgAttrs> {
        let Some(val) = self.0.get(jk) else {
            return Ok(BTreeMap::new());
        };
        let map = val
            .as_object()
            .ok_or_else(|| SqsError::invalid_param(format!("{jk} must be a JSON object")))?;
        map.iter()
            .map(|(name, raw)| {
                let attr =
                    JsonReader(raw.as_object().ok_or_else(|| {
                        SqsError::invalid_param(format!("Invalid attribute {name}"))
                    })?);
                let data_type = attr.req("DataType")?;
                let binary_value = attr
                    .opt("BinaryValue")?
                    .map(|b| B64.decode(b))
                    .transpose()
                    .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryValue"))?;
                let binary_list_values = attr
                    .list("BinaryListValues", "")?
                    .into_iter()
                    .map(|b| B64.decode(b))
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|_| SqsError::invalid_param("Invalid base64 BinaryListValues"))?;
                Ok((
                    name.clone(),
                    SqsMessageAttributeValue {
                        data_type,
                        string_value: attr.opt("StringValue")?,
                        binary_value,
                        string_list_values: attr.list("StringListValues", "")?,
                        binary_list_values,
                    },
                ))
            })
            .collect()
    }

    fn batch<T>(&self, _qk: &str, f: impl Fn(&Self) -> SqsResult<T>) -> SqsResult<Vec<T>> {
        let arr = self
            .0
            .get("Entries")
            .and_then(Value::as_array)
            .ok_or_else(|| SqsError::missing_param("Missing Entries"))?;
        arr.iter()
            .map(|item| {
                let eo = item
                    .as_object()
                    .ok_or_else(|| SqsError::invalid_param("Invalid batch entry"))?;
                f(&JsonReader(eo))
            })
            .collect()
    }
}

/// Decode an `AmazonSQS.<Op>` JSON request body into [`SqsRpcRequest`].
pub fn decode_json_request(op: &str, body: &[u8]) -> SqsResult<SqsRpcRequest> {
    let val: Value = if body.is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_slice(body)
            .map_err(|_| SqsError::invalid_param("Malformed JSON request body"))?
    };
    let obj = val
        .as_object()
        .ok_or_else(|| SqsError::invalid_param("Request body must be a JSON object"))?;
    let sqs_op = SqsOperation::from_wire_name(op).ok_or_else(|| {
        SqsError::new(
            SqsErrorCode::UnsupportedOperation,
            format!("Unsupported SQS JSON action: {op}"),
        )
    })?;
    build_sqs_request(sqs_op, &JsonReader(obj))
}

pub(super) const INTERNAL_ERR: &str = "Internal SQS response has no AWS JSON representation";

fn jstr(out: &mut impl io::Write, s: &str) -> io::Result<()> {
    serde_json::to_writer(out, s).map_err(Into::into)
}

pub(super) fn comma(out: &mut impl io::Write, i: usize) -> io::Result<()> {
    if i > 0 { out.write_all(b",") } else { Ok(()) }
}

pub(super) fn jkey(out: &mut impl io::Write, k: &str) -> io::Result<()> {
    out.write_all(b"\"")?;
    out.write_all(k.as_bytes())?;
    out.write_all(b"\":")
}

fn jseq<W: io::Write, T>(
    out: &mut W,
    open: &[u8],
    close: &[u8],
    items: impl IntoIterator<Item = T>,
    mut f: impl FnMut(&mut W, T) -> io::Result<()>,
) -> io::Result<()> {
    out.write_all(open)?;
    for (i, item) in items.into_iter().enumerate() {
        comma(out, i)?;
        f(out, item)?;
    }
    out.write_all(close)
}

pub(super) fn write_obj(out: &mut impl io::Write, fields: &[F<'_>], sort: bool) -> io::Result<()> {
    let mut order = [0usize; 9];
    let mut n = 0;
    for (i, f) in fields.iter().enumerate() {
        if f.2.present() {
            order[n] = i;
            n += 1;
        }
    }
    if sort && n > 1 {
        order[..n].sort_unstable_by_key(|&i| fields[i].0);
    }
    out.write_all(b"{")?;
    for (pos, &idx) in order[..n].iter().enumerate() {
        comma(out, pos)?;
        let (key, _, val) = fields[idx];
        jkey(out, key)?;
        match val {
            V::S(s) | V::Os(Some(s)) => jstr(out, s)?,
            V::U(v) | V::Ou(Some(v)) => write!(out, "{v}")?,
            V::B(b) => out.write_all(if b { b"true" } else { b"false" })?,
            V::B64(Some(b)) => write!(out, "\"{}\"", Base64Display::new(b, &B64))?,
            V::Sl(items, _) => jseq(out, b"[", b"]", items, |o, s| jstr(o, s))?,
            V::Bl(items) => jseq(out, b"[", b"]", items, |o, b| {
                write!(o, "\"{}\"", Base64Display::new(b, &B64))
            })?,
            V::M(map, ..) => jseq(out, b"{", b"}", map, |o, (k, v)| {
                jstr(o, k)?;
                o.write_all(b":")?;
                jstr(o, v)
            })?,
            V::A(attrs) => jseq(out, b"{", b"}", attrs, |o, (k, v)| {
                jstr(o, k)?;
                o.write_all(b":")?;
                write_obj(o, &attr_row(v), false)
            })?,
            V::Os(None) | V::Ou(None) | V::B64(None) => {}
        }
    }
    out.write_all(b"}")
}
