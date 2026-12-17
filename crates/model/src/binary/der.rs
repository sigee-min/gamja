//! Zero-panic ASN.1 DER TLV encode and decode helpers.
#![forbid(unsafe_code)]

use crate::{Error, Result};

/// Encode one DER TLV element `(tag, length, body)`.
pub fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else if len <= 0xff_ffff {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

/// Read one DER TLV element matching `expected_tag`, returning `(rest, value)`.
pub fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(Error::InvalidArgument("unexpected DER tag".into()));
    }
    let first_len = input[1];
    let (len, offset) = if first_len & 0x80 == 0 {
        (first_len as usize, 2usize)
    } else {
        let count = (first_len & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(Error::InvalidArgument("invalid DER length".into()));
        }
        // A leading zero adds a redundant octet. Values below 128 use short form.
        if input[2] == 0 || (count == 1 && input[2] < 0x80) {
            return Err(Error::InvalidArgument("non-canonical DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | b as usize;
        }
        (len, 2 + count)
    };
    let end = offset
        .checked_add(len)
        .filter(|e| *e <= input.len())
        .ok_or(Error::InvalidArgument("truncated DER payload".into()))?;
    Ok((&input[end..], &input[offset..end]))
}

/// Read the next DER TLV element regardless of tag, returning `(rest, value)`.
pub fn read_any_der_tlv(input: &[u8]) -> Result<(&[u8], &[u8])> {
    if input.len() < 2 {
        return Err(Error::InvalidArgument("truncated DER element".into()));
    }
    read_der_tlv(input, input[0])
}

