//! RESP2 and RESP3 wire frame encoder.

use std::fmt::Write as _;

use bytes::{BufMut, Bytes, BytesMut};

use super::value::{RespValue, RespVersion};

/// Encode a `RespValue` into `out` using the negotiated `RespVersion`.
pub fn encode_frame(value: &RespValue, version: RespVersion, out: &mut BytesMut) {
    let mut encoder = FrameEncoder::new(value, version);
    while let Some(payload) = encoder.append(out, usize::MAX) {
        out.put_slice(payload);
    }
}

/// A depth-first cursor over the original reply. Only nesting consumes stack
/// entries, so a repeated bulk value needs no extra payload or segment list.
pub struct FrameEncoder<'a> {
    version: RespVersion,
    current: Option<&'a RespValue>,
    parents: Vec<Children<'a>>,
    trailer: bool,
    line: &'a [u8],
}

enum Children<'a> {
    Sequence(std::slice::Iter<'a, RespValue>),
    Map(
        std::slice::Iter<'a, (RespValue, RespValue)>,
        Option<&'a RespValue>,
    ),
}

impl<'a> Children<'a> {
    fn next(&mut self) -> Option<&'a RespValue> {
        match self {
            Self::Sequence(items) => items.next(),
            Self::Map(pairs, pending) => pending.take().or_else(|| {
                let (key, value) = pairs.next()?;
                *pending = Some(value);
                Some(key)
            }),
        }
    }
}

impl<'a> FrameEncoder<'a> {
    pub fn new(value: &'a RespValue, version: RespVersion) -> Self {
        Self {
            version,
            current: Some(value),
            parents: Vec::new(),
            trailer: false,
            line: &[],
        }
    }

    /// Append framing until the scratch mark (plus at most one scalar header)
    /// or a borrowed payload. Write scratch first, then the returned payload,
    /// clear scratch and resume. None ends the frame after the final scratch.
    pub fn append(&mut self, out: &mut BytesMut, mark: usize) -> Option<&'a [u8]> {
        let mark = mark.max(1);
        loop {
            if out.len() >= mark {
                return Some(&[]);
            }
            if self.trailer {
                let n = self.line.len().min(mark - out.len());
                write_single_line(&self.line[..n], out);
                self.line = &self.line[n..];
                if !self.line.is_empty() {
                    return Some(&[]);
                }
                out.put_slice(b"\r\n");
                self.trailer = false;
                continue;
            }
            let value = if let Some(value) = self.current.take() {
                value
            } else if let Some(child) = self.parents.last_mut()?.next() {
                child
            } else {
                self.parents.pop();
                continue;
            };
            if let Some(data) = self.start(value, out) {
                self.trailer = true;
                return Some(data);
            }
        }
    }

    fn start(&mut self, value: &'a RespValue, out: &mut BytesMut) -> Option<&'a [u8]> {
        let version = self.version;
        let resp3 = version == RespVersion::Resp3;
        match value {
            RespValue::SimpleString(s) | RespValue::SimpleError(s) => {
                out.put_u8(if matches!(value, RespValue::SimpleString(_)) {
                    b'+'
                } else {
                    b'-'
                });
                self.line = s;
                self.trailer = true;
            }
            RespValue::Integer(n) => {
                let _ = write!(out, ":{n}\r\n");
            }
            RespValue::Null | RespValue::NullArray if resp3 => out.put_slice(b"_\r\n"),
            RespValue::Null => out.put_slice(b"$-1\r\n"),
            RespValue::NullArray => out.put_slice(b"*-1\r\n"),
            RespValue::Array(items) | RespValue::Set(items) | RespValue::Push(items) => {
                out.put_u8(match value {
                    RespValue::Set(_) if resp3 => b'~',
                    RespValue::Push(_) if resp3 => b'>',
                    _ => b'*',
                });
                let _ = write!(out, "{}\r\n", items.len());
                self.parents.push(Children::Sequence(items.iter()));
            }
            RespValue::Map(pairs) => {
                if resp3 {
                    let _ = write!(out, "%{}\r\n", pairs.len());
                } else {
                    let _ = write!(out, "*{}\r\n", pairs.len() * 2);
                }
                self.parents.push(Children::Map(pairs.iter(), None));
            }
            RespValue::Boolean(b) => match version {
                RespVersion::Resp2 => out.put_slice(if *b { b":1\r\n" } else { b":0\r\n" }),
                RespVersion::Resp3 => out.put_slice(if *b { b"#t\r\n" } else { b"#f\r\n" }),
            },
            RespValue::Double(d) => {
                if resp3 {
                    out.put_u8(b',');
                } else {
                    let _ = write!(out, "${}\r\n", double_len(*d));
                }
                let _ = write_double(out, *d);
                out.put_slice(b"\r\n");
            }
            RespValue::BigNumber(n) if resp3 => {
                out.put_u8(b'(');
                self.line = n;
                self.trailer = true;
            }
            RespValue::BulkError(e) if !resp3 => {
                out.put_u8(b'-');
                self.line = e;
                self.trailer = true;
            }
            RespValue::BulkError(e) => {
                let _ = write!(out, "!{}\r\n", e.len());
                return Some(e);
            }
            RespValue::VerbatimString { format, data } if resp3 => {
                let _ = write!(out, "={}\r\n", 4 + data.len());
                out.put_slice(format);
                out.put_u8(b':');
                return Some(data);
            }
            RespValue::BulkString(data)
            | RespValue::BigNumber(data)
            | RespValue::VerbatimString { data, .. } => {
                let _ = write!(out, "${}\r\n", data.len());
                return Some(data);
            }
        }
        None
    }
}

/// Exact wire byte length [`encode_frame`] produces for `value` under `version`,
/// computed without allocating (used for strict outbound byte budgets).
pub fn encoded_len(value: &RespValue, version: RespVersion) -> usize {
    match value {
        RespValue::SimpleString(s) | RespValue::SimpleError(s) => 3 + s.len(),
        RespValue::Integer(n) => 3 + decimal_len_i64(*n),
        RespValue::BulkString(b) => bulk_len(b.len()),
        RespValue::Null | RespValue::NullArray => match version {
            RespVersion::Resp2 => 5,
            RespVersion::Resp3 => 3,
        },
        RespValue::Array(items) | RespValue::Set(items) | RespValue::Push(items) => {
            aggregate_header_len(items.len())
                + items
                    .iter()
                    .map(|item| encoded_len(item, version))
                    .sum::<usize>()
        }
        RespValue::Boolean(_) => 4,
        RespValue::Double(d) => {
            let text = double_len(*d);
            match version {
                RespVersion::Resp2 => bulk_len(text),
                RespVersion::Resp3 => 3 + text,
            }
        }
        RespValue::BigNumber(n) => match version {
            RespVersion::Resp2 => bulk_len(n.len()),
            RespVersion::Resp3 => 3 + n.len(),
        },
        RespValue::BulkError(e) => match version {
            RespVersion::Resp2 => 3 + e.len(),
            RespVersion::Resp3 => bulk_len(e.len()),
        },
        RespValue::VerbatimString { data, .. } => match version {
            RespVersion::Resp2 => bulk_len(data.len()),
            RespVersion::Resp3 => bulk_len(4 + data.len()),
        },
        RespValue::Map(pairs) => {
            let header = map_header_len(pairs.len(), version);
            header
                + pairs
                    .iter()
                    .map(|(k, v)| encoded_len(k, version) + encoded_len(v, version))
                    .sum::<usize>()
        }
    }
}

const fn decimal_len_usize(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 10 {
        n /= 10;
        len += 1;
    }
    len
}

const fn decimal_len_i64(n: i64) -> usize {
    let sign = if n < 0 { 1 } else { 0 };
    sign + decimal_len_usize(n.unsigned_abs() as usize)
}

/// `$<len>\r\n<data>\r\n`
const fn bulk_len(data_len: usize) -> usize {
    1 + decimal_len_usize(data_len) + 2 + data_len + 2
}

pub(crate) fn map_header_len(count: usize, version: RespVersion) -> usize {
    aggregate_header_len(match version {
        RespVersion::Resp2 => count.saturating_mul(2),
        RespVersion::Resp3 => count,
    })
}

/// `<tag><count>\r\n`
pub(crate) const fn aggregate_header_len(count: usize) -> usize {
    1 + decimal_len_usize(count) + 2
}

/// Convenience helper returning an encoded `Bytes` buffer.
pub fn encode_to_bytes(value: &RespValue, version: RespVersion) -> Bytes {
    let mut out = BytesMut::new();
    encode_frame(value, version, &mut out);
    out.freeze()
}

fn write_single_line(data: &[u8], out: &mut BytesMut) {
    for &byte in data {
        if byte == b'\r' || byte == b'\n' {
            out.put_u8(b' ');
        } else {
            out.put_u8(byte);
        }
    }
}

fn double_len(value: f64) -> usize {
    struct Count(usize);
    impl std::fmt::Write for Count {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0 += text.len();
            Ok(())
        }
    }
    let mut count = Count(0);
    let _ = write_double(&mut count, value);
    count.0
}

fn write_double(out: &mut impl std::fmt::Write, d: f64) -> std::fmt::Result {
    if d.is_nan() {
        out.write_str("nan")
    } else if d == f64::INFINITY {
        out.write_str("inf")
    } else if d == f64::NEG_INFINITY {
        out.write_str("-inf")
    } else if d == 0.0 {
        out.write_str("0")
    } else {
        write!(out, "{d}")
    }
}
