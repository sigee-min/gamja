//! `GJRPC01` request and response stream head envelopes using zero-copy `BytesMut` codecs.

use crate::server::limits;
use bytes::{BufMut, Bytes, BytesMut};
use hyper::HeaderMap;
use model::{Error, Result, binary::ByteCursor};

/// Request routing & header envelope carried at the start of a `GJRPC01` request stream.
///
/// Binary layout inside the stream's opening payload prefix:
/// `[head_len: u32 BE][path_len: u16 BE][path_utf8][has_len: u8][declared_len: u64 BE if 1]`
/// `[hdr_count: u8][(name_len: u16 BE, name, val_len: u16 BE, val)...]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestHead {
    pub path: String,
    pub declared_len: Option<u64>,
    pub headers: Vec<(String, Vec<u8>)>,
}

impl RequestHead {
    /// Encode a request head directly from borrowed parts into a single `Bytes` allocation
    /// without materializing intermediate `String`/`Vec<u8>` header pairs.
    pub fn encode_parts(
        path: &str,
        declared_len: Option<u64>,
        headers: &HeaderMap,
    ) -> Result<Bytes> {
        validate_path(path)?;
        if headers.len() > limits::HEADER_COUNT {
            return Err(Error::InvalidArgument(
                "too many RPC request headers".into(),
            ));
        }
        let path_len = model::binary::checked_u16_len(path.len(), "RPC request path")?;
        let mut out = BytesMut::with_capacity(68 + path.len());
        out.put_u32(0);
        out.put_u16(path_len);
        out.extend_from_slice(path.as_bytes());
        match declared_len {
            Some(len) => {
                out.put_u8(1);
                out.put_u64(len);
            }
            None => out.put_u8(0),
        }
        write_headers(
            &mut out,
            4,
            headers.len(),
            headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())),
            invalid_arg,
        )?;
        let body_len = model::binary::checked_u32_len(out.len() - 4, "RPC request head body")?;
        out[..4].copy_from_slice(&body_len.to_be_bytes());
        Ok(out.freeze())
    }

    /// Decode `[head_len: u32 BE][head_bytes]` from `bytes`, returning `(head, total_consumed)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < 4 {
            return Err(invalid_arg("truncated GJRPC01 request head length"));
        }
        let head_len = model::binary::read_u32_be(&bytes[..4])? as usize;
        if head_len == 0 || head_len > limits::HEADER_BYTES {
            return Err(invalid_arg("GJRPC01 request head exceeds limit"));
        }
        let total = 4usize
            .checked_add(head_len)
            .ok_or_else(|| invalid_arg("GJRPC01 head overflow"))?;
        if bytes.len() < total {
            return Err(invalid_arg("truncated GJRPC01 request head"));
        }
        let mut cur = ByteCursor::new(&bytes[4..total]);
        let path_len = cur.read_u16_be()? as usize;
        if path_len == 0 || path_len > 64 || cur.len() < path_len {
            return Err(invalid_arg("invalid GJRPC01 request path"));
        }
        let path = cur
            .read_str(path_len)
            .map_err(|_| invalid_arg("non-UTF8 GJRPC01 request path"))?
            .to_owned();
        validate_path(&path)?;
        let declared_len = match cur.read_u8()? {
            0 => None,
            1 => Some(cur.read_u64_be()?),
            _ => return Err(invalid_arg("invalid GJRPC01 declared length flag")),
        };
        let headers = read_headers(&mut cur, invalid_arg)?;
        cur.finish()
            .map_err(|_| invalid_arg("trailing bytes in GJRPC01 request head"))?;
        Ok((
            Self {
                path,
                declared_len,
                headers,
            },
            total,
        ))
    }

    pub fn to_header_map(&self) -> Result<HeaderMap> {
        build_header_map(&self.headers, invalid_arg)
    }
}

/// Response status & header envelope carried at the start of a `GJRPC01` response stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<(String, Vec<u8>)>,
}

impl ResponseHead {
    /// Encode a response head directly from borrowed parts into a single `Bytes` allocation
    /// without materializing intermediate `String`/`Vec<u8>` header pairs.
    pub fn encode_parts(status: u16, headers: &HeaderMap) -> Result<Bytes> {
        if headers.len() > limits::HEADER_COUNT {
            return Err(Error::corruption("too many RPC response headers"));
        }
        let filtered_count = headers
            .iter()
            .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("content-type"))
            .count();
        let mut out = BytesMut::with_capacity(18 + filtered_count * 24);
        out.put_u16(0);
        out.put_u16(status);
        write_headers(
            &mut out,
            2,
            filtered_count,
            headers
                .iter()
                .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("content-type"))
                .map(|(n, v)| (n.as_str(), v.as_bytes())),
            Error::corruption,
        )?;
        let body_len = model::binary::checked_u16_len(out.len() - 2, "RPC response head body")?;
        out[..2].copy_from_slice(&body_len.to_be_bytes());
        Ok(out.freeze())
    }

    pub fn decode(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < 2 {
            return Err(Error::corruption("truncated GJRPC01 response head length"));
        }
        let head_len = model::binary::read_u16_be(&bytes[..2])? as usize;
        if !(3..=limits::HEADER_BYTES).contains(&head_len) {
            return Err(Error::corruption("invalid GJRPC01 response head length"));
        }
        let total = 2 + head_len;
        if bytes.len() < total {
            return Err(Error::corruption("truncated GJRPC01 response head"));
        }
        let mut cur = ByteCursor::new(&bytes[2..total]);
        let status = cur.read_u16_be()?;
        let headers = read_headers(&mut cur, Error::corruption)?;
        cur.finish()?;
        Ok((Self { status, headers }, total))
    }

    pub fn to_header_map(&self) -> Result<HeaderMap> {
        build_header_map(&self.headers, Error::corruption)
    }
}

fn invalid_arg(msg: &'static str) -> Error {
    Error::InvalidArgument(msg.into())
}

fn write_headers<'a>(
    out: &mut BytesMut,
    prefix_len: usize,
    count: usize,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
    err: fn(&'static str) -> Error,
) -> Result<()> {
    out.put_u8(count as u8);
    for (name, val) in headers {
        if name.is_empty() || name.len() > 256 || val.len() > limits::HEADER_BYTES {
            return Err(err("RPC header exceeds bounds"));
        }
        out.put_u16(model::binary::checked_u16_len(
            name.len(),
            "RPC header name",
        )?);
        out.extend_from_slice(name.as_bytes());
        out.put_u16(model::binary::checked_u16_len(
            val.len(),
            "RPC header value",
        )?);
        out.extend_from_slice(val);
        if out.len() - prefix_len > limits::HEADER_BYTES {
            return Err(err("RPC head exceeds limit"));
        }
    }
    Ok(())
}

fn read_headers(
    cur: &mut ByteCursor<'_>,
    err: fn(&'static str) -> Error,
) -> Result<Vec<(String, Vec<u8>)>> {
    let hdr_count = usize::from(cur.read_u8()?);
    if hdr_count > limits::HEADER_COUNT {
        return Err(err("too many GJRPC01 headers"));
    }
    let mut headers = Vec::with_capacity(hdr_count);
    for _ in 0..hdr_count {
        let nlen = cur.read_u16_be()? as usize;
        if nlen == 0 || nlen > 256 || cur.len() < nlen {
            return Err(err("invalid GJRPC01 header name"));
        }
        let name = cur
            .read_str(nlen)
            .map_err(|_| err("non-UTF8 GJRPC01 header name"))?
            .to_owned();
        let vlen = cur.read_u16_be()? as usize;
        if cur.len() < vlen {
            return Err(err("invalid GJRPC01 header value"));
        }
        headers.push((name, cur.read_slice(vlen)?.to_vec()));
    }
    Ok(headers)
}

fn build_header_map(
    headers: &[(String, Vec<u8>)],
    err: fn(&'static str) -> Error,
) -> Result<HeaderMap> {
    let mut map = HeaderMap::with_capacity(headers.len());
    for (name, val) in headers {
        let hname = hyper::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| err("invalid RPC header name"))?;
        let hval = hyper::header::HeaderValue::from_bytes(val)
            .map_err(|_| err("invalid RPC header value"))?;
        map.append(hname, hval);
    }
    Ok(map)
}

fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 64 || !path.starts_with('/') || path.contains('?') {
        return Err(invalid_arg("invalid RPC path"));
    }
    Ok(())
}
