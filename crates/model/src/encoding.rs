//! Shared XML escaping and RFC 3986 / HTTP percent-encoding primitives.
#![forbid(unsafe_code)]

use crate::{Error, Result, hex};
use std::{collections::BTreeMap, io};

const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

#[derive(Clone, Copy)]
enum XmlEscapeMode {
    /// General XML escaping with replacement of XML 1.0 forbidden characters.
    General,
    /// Exclusive XML Canonicalization (C14N) text node escaping (`&`, `<`, `>`, `\r`).
    C14nText,
    /// Exclusive XML Canonicalization (C14N) attribute value escaping (`&`, `<`, `"`, `\t`, `\n`, `\r`).
    C14nAttr,
}

fn write_xml_with<E>(
    value: &str,
    mode: XmlEscapeMode,
    mut write: impl FnMut(&str) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    let mut start = 0;
    for (index, ch) in value.char_indices() {
        let escaped = match (mode, ch) {
            (_, '&') => Some("&amp;"),
            (_, '<') => Some("&lt;"),
            (XmlEscapeMode::General | XmlEscapeMode::C14nText, '>') => Some("&gt;"),
            (XmlEscapeMode::General | XmlEscapeMode::C14nAttr, '"') => Some("&quot;"),
            (XmlEscapeMode::General, '\'') => Some("&apos;"),
            (XmlEscapeMode::C14nAttr, '\t') => Some("&#x9;"),
            (XmlEscapeMode::C14nAttr, '\n') => Some("&#xA;"),
            (XmlEscapeMode::C14nText | XmlEscapeMode::C14nAttr, '\r') => Some("&#xD;"),
            // XML 1.0's Char production excludes these Unicode scalar values.
            (
                XmlEscapeMode::General,
                '\0'..='\x08' | '\x0B'..='\x0C' | '\x0E'..='\x1F' | '\u{FFFE}' | '\u{FFFF}',
            ) => Some("\u{FFFD}"),
            _ => None,
        };
        if let Some(replacement) = escaped {
            if start < index {
                write(&value[start..index])?;
            }
            write(replacement)?;
            start = index + ch.len_utf8();
        }
    }
    write(&value[start..])
}

fn push_xml_with(value: &str, out: &mut String, mode: XmlEscapeMode) {
    let Ok(()) = write_xml_with(value, mode, |part| {
        out.push_str(part);
        Ok::<(), std::convert::Infallible>(())
    });
}

/// Write escaped XML text/attribute content, replacing XML 1.0 forbidden characters with U+FFFD.
pub fn write_xml_escaped(out: &mut impl io::Write, value: &str) -> io::Result<()> {
    write_xml_with(value, XmlEscapeMode::General, |part| {
        out.write_all(part.as_bytes())
    })
}

/// Escape XML text/attribute content, replacing XML 1.0 forbidden characters with U+FFFD.
pub fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_xml_with(value, &mut out, XmlEscapeMode::General);
    out
}

/// Append Exclusive XML C14N text-escaped content (`&`, `<`, `>`, `\r`) to `out`.
///
/// The input must contain only characters permitted by XML 1.0.
pub fn push_xml_text_escaped(value: &str, out: &mut String) {
    push_xml_with(value, out, XmlEscapeMode::C14nText);
}

/// Escape Exclusive XML C14N text content (`&`, `<`, `>`, `\r`).
///
/// The input must contain only characters permitted by XML 1.0.
pub fn xml_escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_xml_text_escaped(value, &mut out);
    out
}

/// Append Exclusive XML C14N attribute-escaped content (`&`, `<`, `"`, `\t`, `\n`, `\r`) to `out`.
///
/// The input must contain only characters permitted by XML 1.0.
pub fn push_xml_attr_escaped(value: &str, out: &mut String) {
    push_xml_with(value, out, XmlEscapeMode::C14nAttr);
}

/// Escape Exclusive XML C14N attribute content (`&`, `<`, `"`, `\t`, `\n`, `\r`).
///
/// The input must contain only characters permitted by XML 1.0.
pub fn xml_escape_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_xml_attr_escaped(value, &mut out);
    out
}

/// Percent-encode raw bytes into `out` using RFC 3986 unreserved characters
/// (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) and uppercase `%XX` hex escapes.
pub fn uri_encode_bytes(bytes: &[u8], out: &mut String) {
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(UPPER_HEX[(b >> 4) as usize] as char);
            out.push(UPPER_HEX[(b & 0x0f) as usize] as char);
        }
    }
}

/// Percent-encode raw bytes as a [`String`] using RFC 3986 unreserved characters.
pub fn uri_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    uri_encode_bytes(bytes, &mut out);
    out
}

fn percent_decode_inner<E>(
    bytes: &[u8],
    plus_as_space: bool,
    max_decoded_bytes: Option<usize>,
    mut on_encoded_byte: impl FnMut(u8) -> std::result::Result<(), E>,
    mut on_bad_escape: impl FnMut(&mut Vec<u8>) -> std::result::Result<(), E>,
    mut on_too_large: impl FnMut() -> E,
) -> std::result::Result<Vec<u8>, E> {
    let cap = max_decoded_bytes.map_or(bytes.len(), |limit| bytes.len().min(limit));
    let mut out = Vec::with_capacity(cap);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex::nibble(bytes[i + 1]), hex::nibble(bytes[i + 2]))
            {
                let decoded = (hi << 4) | lo;
                on_encoded_byte(decoded)?;
                out.push(decoded);
                i += 3;
            } else {
                on_bad_escape(&mut out)?;
                i += 1;
            }
        } else {
            if plus_as_space && bytes[i] == b'+' {
                out.push(b' ');
            } else {
                out.push(bytes[i]);
            }
            i += 1;
        }
        if let Some(limit) = max_decoded_bytes
            && out.len() > limit
        {
            return Err(on_too_large());
        }
    }
    Ok(out)
}

/// Lossy percent-decoding of raw bytes (leaves malformed `%` sequences and `+` literal,
/// matching AWS SigV4 canonicalization).
pub fn percent_decode_bytes(raw: &[u8]) -> Vec<u8> {
    let Ok(decoded) = percent_decode_inner::<std::convert::Infallible>(
        raw,
        false,
        None,
        |_| Ok(()),
        |out| {
            out.push(b'%');
            Ok(())
        },
        || unreachable!("unbounded decode never exceeds limit"),
    );
    decoded
}

fn percent_decode_utf8_with(
    raw: &str,
    plus_as_space: bool,
    max_decoded_bytes: Option<usize>,
    forbidden_encoded: &[u8],
) -> Result<String> {
    let decoded = percent_decode_inner(
        raw.as_bytes(),
        plus_as_space,
        max_decoded_bytes,
        |byte| {
            if forbidden_encoded.contains(&byte) {
                Err(Error::InvalidArgument(
                    "forbidden percent-encoded byte in URL path/query".into(),
                ))
            } else {
                Ok(())
            }
        },
        |_| Err(Error::InvalidArgument("invalid percent-encoding".into())),
        || Error::InvalidArgument("percent-decoded value exceeds size limit".into()),
    )?;
    String::from_utf8(decoded)
        .map_err(|_| Error::InvalidArgument("invalid UTF-8 in URL path/query".into()))
}

/// Strict URL/path percent-decoding into UTF-8: preserves `+` literally and rejects
/// malformed `%` sequences or invalid UTF-8 with `Error::InvalidArgument`.
pub fn percent_decode_utf8(raw: &str) -> Result<String> {
    percent_decode_utf8_with(raw, false, None, &[])
}

/// Strict bounded URL/path percent-decoding into UTF-8: preserves `+` literally and rejects
/// malformed `%` sequences, invalid UTF-8, or decoded outputs exceeding `max_decoded_bytes`.
pub fn percent_decode_utf8_bounded(raw: &str, max_decoded_bytes: usize) -> Result<String> {
    percent_decode_utf8_with(raw, false, Some(max_decoded_bytes), &[])
}

/// Strict bounded URL/path percent-decoding into UTF-8 that additionally rejects any
/// percent-encoded byte listed in `forbidden_encoded` (for example encoded `/` or `\`).
pub fn percent_decode_utf8_rejecting_encoded(
    raw: &str,
    max_decoded_bytes: usize,
    forbidden_encoded: &[u8],
) -> Result<String> {
    percent_decode_utf8_with(raw, false, Some(max_decoded_bytes), forbidden_encoded)
}

/// Strict form/URL percent-decoding into UTF-8: decodes `+` as space and rejects
/// malformed `%` sequences or invalid UTF-8 with `Error::InvalidArgument`.
pub fn percent_decode_form_utf8(raw: &str) -> Result<String> {
    percent_decode_utf8_with(raw, true, None, &[])
}

fn decode_urlencoded_component(raw: &[u8]) -> String {
    let Ok(decoded) = percent_decode_inner::<std::convert::Infallible>(
        raw,
        true,
        None,
        |_| Ok(()),
        |out| {
            out.push(b'%');
            Ok(())
        },
        || unreachable!("unbounded decode never exceeds limit"),
    );
    match String::from_utf8(decoded) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    }
}

/// Iterates decoded `(key, value)` pairs from an `application/x-www-form-urlencoded` query or body
/// (`&`-delimited, `+` decoded as space, `%XX` decoded lossily into UTF-8).
pub fn parse_urlencoded_pairs(bytes: &[u8]) -> impl Iterator<Item = (String, String)> + '_ {
    bytes
        .split(|&b| b == b'&')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            let (raw_k, raw_v) = match segment.iter().position(|&b| b == b'=') {
                Some(idx) => (&segment[..idx], &segment[idx + 1..]),
                None => (segment, &[][..]),
            };
            (
                decode_urlencoded_component(raw_k),
                decode_urlencoded_component(raw_v),
            )
        })
}

/// Parses at most `max_pairs` `application/x-www-form-urlencoded` pairs into a [`BTreeMap`]
/// (last-wins on duplicate keys; bounded in both memory and scanned pairs).
pub fn parse_urlencoded_map(bytes: &[u8], max_pairs: usize) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in parse_urlencoded_pairs(bytes).take(max_pairs) {
        map.insert(k, v);
    }
    map
}

/// Strictly parses `application/x-www-form-urlencoded` pairs into a [`BTreeMap`], failing closed
/// on duplicate keys, pair counts exceeding `max_pairs`, or keys exceeding `max_key_bytes`.
pub fn parse_urlencoded_map_strict(
    bytes: &[u8],
    max_pairs: usize,
    max_key_bytes: Option<usize>,
) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for (k, v) in parse_urlencoded_pairs(bytes) {
        if map.len() >= max_pairs {
            return Err(Error::InvalidArgument(
                "urlencoded parameter count exceeds limit".into(),
            ));
        }
        if let Some(limit) = max_key_bytes
            && k.len() > limit
        {
            return Err(Error::InvalidArgument(
                "urlencoded parameter key exceeds length limit".into(),
            ));
        }
        if map.insert(k, v).is_some() {
            return Err(Error::InvalidArgument(
                "duplicate urlencoded parameter".into(),
            ));
        }
    }
    Ok(map)
}

