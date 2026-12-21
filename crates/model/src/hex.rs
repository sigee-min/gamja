//! Lowercase hex encoding and validated hex decoding primitives.

use crate::{Error, Result};

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Append `bytes` as lowercase hexadecimal to `out`.
pub fn encode_into(out: &mut String, bytes: &[u8]) {
    out.reserve(bytes.len() * 2);
    for &byte in bytes {
        out.push(LOWER_HEX[(byte >> 4) as usize] as char);
        out.push(LOWER_HEX[(byte & 0x0f) as usize] as char);
    }
}

/// Encode `bytes` as a lowercase hexadecimal string.
pub fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    encode_into(&mut out, bytes);
    out
}

/// Parse a single ASCII hex nibble (`0-9`, `a-f`, `A-F`).
pub const fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Parse a single lowercase ASCII hex nibble (`0-9`, `a-f`).
pub const fn nibble_lower(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_slice_with(
    raw: &[u8],
    out: &mut [u8],
    parse_nibble: fn(u8) -> Option<u8>,
    err: &'static str,
) -> Result<()> {
    if raw.len() != out.len() * 2 {
        return Err(Error::InvalidArgument(err.into()));
    }
    let (pairs, _) = raw.as_chunks::<2>();
    for (slot, &[hi_byte, lo_byte]) in out.iter_mut().zip(pairs) {
        let hi = parse_nibble(hi_byte).ok_or(Error::InvalidArgument(err.into()))?;
        let lo = parse_nibble(lo_byte).ok_or(Error::InvalidArgument(err.into()))?;
        *slot = (hi << 4) | lo;
    }
    Ok(())
}

/// Decode a trimmed case-insensitive hex string of exact byte length `N`.
pub fn decode_array<const N: usize>(input: &str, err: &'static str) -> Result<[u8; N]> {
    decode_array_exact(input.trim(), err)
}

/// Decode an untrimmed case-insensitive hex string of exact byte length `N`.
pub fn decode_array_exact<const N: usize>(input: &str, err: &'static str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    decode_slice_with(input.as_bytes(), &mut out, nibble, err)?;
    Ok(out)
}

/// Decode an untrimmed lowercase-only hex string of exact byte length `N`.
pub fn decode_array_lower<const N: usize>(input: &str, err: &'static str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    decode_slice_with(input.as_bytes(), &mut out, nibble_lower, err)?;
    Ok(out)
}

/// Decode an even-length case-insensitive hex string into raw bytes.
pub fn decode_vec(input: &str) -> Result<Vec<u8>> {
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(2) {
        return Err(Error::InvalidArgument(
            "hex string must have even length".into(),
        ));
    }
    let mut out = vec![0u8; raw.len() / 2];
    decode_slice_with(raw, &mut out, nibble, "invalid hex digit")?;
    Ok(out)
}

fn parse_nonzero_bytes(
    decode: fn(&str, &'static str) -> Result<[u8; 16]>,
    input: &str,
) -> Option<u128> {
    decode(input, "")
        .ok()
        .map(u128::from_be_bytes)
        .filter(|&value| value != 0)
}

/// Parse a 32-digit case-insensitive hexadecimal string into a non-zero `u128`.
pub fn parse_nonzero_u128(input: &str) -> Option<u128> {
    parse_nonzero_bytes(decode_array_exact, input)
}

/// Parse a 32-digit lowercase hexadecimal string into a non-zero `u128`.
pub fn parse_nonzero_u128_lower(input: &str) -> Option<u128> {
    parse_nonzero_bytes(decode_array_lower, input)
}
