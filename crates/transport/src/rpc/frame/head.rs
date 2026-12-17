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
        encode_request_head_iter(
            path,
            declared_len,
            headers.len(),
            headers
                .iter()
                .map(|(name, val)| (name.as_str(), val.as_bytes())),
        )
    }

    #[cfg(test)]
    pub fn encode(&self) -> Result<Vec<u8>> {
        validate_path(&self.path)?;
        if self.headers.len() > limits::HEADER_COUNT {
            return Err(Error::InvalidArgument(
                "too many RPC request headers".into(),
            ));
        }
        let encoded = encode_request_head_iter(
            &self.path,
            self.declared_len,
            self.headers.len(),
            self.headers
                .iter()
                .map(|(name, val)| (name.as_str(), val.as_slice())),
        )?;
        Ok(encoded.to_vec())
    }

    /// Decode `[head_len: u32 BE][head_bytes]` from `bytes`, returning `(head, total_consumed)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < 4 {
            return Err(Error::InvalidArgument(
                "truncated GJRPC01 request head length".into(),
            ));
        }
        let head_len = model::binary::read_u32_be(&bytes[..4])? as usize;
        if head_len == 0 || head_len > limits::HEADER_BYTES {
            return Err(Error::InvalidArgument(
                "GJRPC01 request head exceeds limit".into(),
            ));
        }
        let total = 4usize
            .checked_add(head_len)
            .ok_or(Error::InvalidArgument("GJRPC01 head overflow".into()))?;
        if bytes.len() < total {
            return Err(Error::InvalidArgument(
                "truncated GJRPC01 request head".into(),
            ));
        }
        let mut cur = ByteCursor::new(&bytes[4..total]);
        let path_len = cur.read_u16_be()? as usize;
        if path_len == 0 || path_len > 64 || cur.len() < path_len {
            return Err(Error::InvalidArgument(
                "invalid GJRPC01 request path".into(),
            ));
        }
        let path = cur
            .read_str(path_len)
            .map_err(|_| Error::InvalidArgument("non-UTF8 GJRPC01 request path".into()))?
            .to_owned();
        validate_path(&path)?;

        let has_len = cur.read_u8()?;
        let declared_len = match has_len {
            0 => None,
            1 => Some(cur.read_u64_be()?),
            _ => {
                return Err(Error::InvalidArgument(
                    "invalid GJRPC01 declared length flag".into(),
                ));
            }
        };

        let hdr_count = usize::from(cur.read_u8()?);
        if hdr_count > limits::HEADER_COUNT {
            return Err(Error::InvalidArgument("too many GJRPC01 headers".into()));
        }
        let mut headers = Vec::with_capacity(hdr_count);
        for _ in 0..hdr_count {
            let nlen = cur.read_u16_be()? as usize;
            if nlen == 0 || nlen > 256 || cur.len() < nlen {
                return Err(Error::InvalidArgument("invalid GJRPC01 header name".into()));
            }
            let name = cur
                .read_str(nlen)
                .map_err(|_| Error::InvalidArgument("non-UTF8 GJRPC01 header name".into()))?
                .to_owned();
            let vlen = cur.read_u16_be()? as usize;
            if cur.len() < vlen {
                return Err(Error::InvalidArgument(
                    "invalid GJRPC01 header value".into(),
                ));
            }
            let val = cur.read_slice(vlen)?.to_vec();
            headers.push((name, val));
        }
        cur.finish()
            .map_err(|_| Error::InvalidArgument("trailing bytes in GJRPC01 request head".into()))?;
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
        let mut map = HeaderMap::with_capacity(self.headers.len());
        for (name, val) in &self.headers {
            let hname = hyper::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Error::InvalidArgument("invalid RPC header name".into()))?;
            let hval = hyper::header::HeaderValue::from_bytes(val)
                .map_err(|_| Error::InvalidArgument("invalid RPC header value".into()))?;
            map.append(hname, hval);
        }
        Ok(map)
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
            return Err(Error::Corruption("too many RPC response headers".into()));
        }
        let filtered_count = headers
            .iter()
            .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("content-type"))
            .count();
        encode_response_head_iter(
            status,
            filtered_count,
            headers
                .iter()
                .filter(|(name, _)| !name.as_str().eq_ignore_ascii_case("content-type"))
                .map(|(name, val)| (name.as_str(), val.as_bytes())),
        )
    }

    #[cfg(test)]
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.headers.len() > limits::HEADER_COUNT {
            return Err(Error::Corruption("too many RPC response headers".into()));
        }
        let encoded = encode_response_head_iter(
            self.status,
            self.headers.len(),
            self.headers
                .iter()
                .map(|(name, val)| (name.as_str(), val.as_slice())),
        )?;
        Ok(encoded.to_vec())
    }

    pub fn decode(bytes: &[u8]) -> Result<(Self, usize)> {
        if bytes.len() < 2 {
            return Err(Error::Corruption(
                "truncated GJRPC01 response head length".into(),
            ));
        }
        let head_len = model::binary::read_u16_be(&bytes[..2])? as usize;
        if !(3..=limits::HEADER_BYTES).contains(&head_len) {
            return Err(Error::Corruption(
                "invalid GJRPC01 response head length".into(),
            ));
        }
        let total = 2 + head_len;
        if bytes.len() < total {
            return Err(Error::Corruption("truncated GJRPC01 response head".into()));
        }
        let mut cur = ByteCursor::new(&bytes[2..total]);
        let status = cur.read_u16_be()?;
        let hdr_count = usize::from(cur.read_u8()?);
        if hdr_count > limits::HEADER_COUNT {
            return Err(Error::Corruption(
                "too many GJRPC01 response headers".into(),
            ));
        }
        let mut headers = Vec::with_capacity(hdr_count);
        for _ in 0..hdr_count {
            let nlen = cur.read_u16_be()? as usize;
            if nlen == 0 || nlen > 256 || cur.len() < nlen {
                return Err(Error::Corruption(
                    "invalid GJRPC01 response header name".into(),
                ));
            }
            let name = cur
                .read_str(nlen)
                .map_err(|_| Error::Corruption("non-UTF8 GJRPC01 response header name".into()))?
                .to_owned();
            let vlen = cur.read_u16_be()? as usize;
            if cur.len() < vlen {
                return Err(Error::Corruption(
                    "invalid GJRPC01 response header value".into(),
                ));
            }
            let val = cur.read_slice(vlen)?.to_vec();
            headers.push((name, val));
        }
        cur.finish()?;
        Ok((Self { status, headers }, total))
    }

    pub fn to_header_map(&self) -> Result<HeaderMap> {
        let mut map = HeaderMap::with_capacity(self.headers.len());
        for (name, val) in &self.headers {
            let hname = hyper::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| Error::Corruption("invalid RPC response header name".into()))?;
            let hval = hyper::header::HeaderValue::from_bytes(val)
                .map_err(|_| Error::Corruption("invalid RPC response header value".into()))?;
            map.append(hname, hval);
        }
        Ok(map)
    }
}

fn encode_request_head_iter<'a>(
    path: &str,
    declared_len: Option<u64>,
    header_count: usize,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<Bytes> {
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
    out.put_u8(header_count as u8);
    for (name, val) in headers {
        if name.is_empty() || name.len() > 256 || val.len() > limits::HEADER_BYTES {
            return Err(Error::InvalidArgument("RPC header exceeds bounds".into()));
        }
        out.put_u16(model::binary::checked_u16_len(
            name.len(),
            "RPC request header name",
        )?);
        out.extend_from_slice(name.as_bytes());
        out.put_u16(model::binary::checked_u16_len(
            val.len(),
            "RPC request header value",
        )?);
        out.extend_from_slice(val);
        if out.len() - 4 > limits::HEADER_BYTES {
            return Err(Error::InvalidArgument(
                "RPC request head exceeds limit".into(),
            ));
        }
    }
    let body_len = model::binary::checked_u32_len(out.len() - 4, "RPC request head body")?;
    out[..4].copy_from_slice(&body_len.to_be_bytes());
    Ok(out.freeze())
}

fn encode_response_head_iter<'a>(
    status: u16,
    header_count: usize,
    headers: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<Bytes> {
    let mut out = BytesMut::with_capacity(18 + header_count * 24);
    out.put_u16(0);
    out.put_u16(status);
    out.put_u8(header_count as u8);
    for (name, val) in headers {
        if name.is_empty() || name.len() > 256 || val.len() > limits::HEADER_BYTES {
            return Err(Error::Corruption(
                "RPC response header exceeds bounds".into(),
            ));
        }
        out.put_u16(model::binary::checked_u16_len(
            name.len(),
            "RPC response header name",
        )?);
        out.extend_from_slice(name.as_bytes());
        out.put_u16(model::binary::checked_u16_len(
            val.len(),
            "RPC response header value",
        )?);
        out.extend_from_slice(val);
        if out.len() - 2 > limits::HEADER_BYTES {
            return Err(Error::Corruption("RPC response head exceeds limit".into()));
        }
    }
    let body_len = model::binary::checked_u16_len(out.len() - 2, "RPC response head body")?;
    out[..2].copy_from_slice(&body_len.to_be_bytes());
    Ok(out.freeze())
}

fn validate_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 64 || !path.starts_with('/') || path.contains('?') {
        return Err(Error::InvalidArgument("invalid RPC path".into()));
    }
    Ok(())
}
