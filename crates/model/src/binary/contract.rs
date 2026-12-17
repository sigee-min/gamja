//! Reusable binary codec contract verification helpers.
//!
//! Proves the mandatory Gamja binary codec invariants across crates:
//! 1. Exact round-trip equality (`decode(&encode(sample)) == Ok(*sample)`)
//! 2. Every truncated prefix `0..encoded.len()` fails closed with `Err(Error::Corruption(_))`
//! 3. Single-byte bit-flips across magic header, payload, and checksum/trailer fail closed
//! 4. Trailing garbage bytes fail closed with `Err(Error::Corruption(_))`
//! 5. Legacy JSON payloads fail closed with `Err(Error::Corruption(_))`
#![forbid(unsafe_code)]

use super::{BLAKE3_TRAILER_LEN, Magic, seal_blake3_frame};
use crate::{Error, Result};
use std::fmt::Debug;

/// Canonical trailing garbage suffixes appended to encoded frames to prove strict tail rejection.
const TRAILING_SAMPLES: &[&[u8]] = &[&[0x00], &[0xFF], &[0xAA, 0x55, 0x00, 0xFF]];

/// Canonical legacy JSON payloads that every binary-only decoder must reject fail-closed.
const LEGACY_JSON_SAMPLES: &[&[u8]] = &[
    b"{}",
    b"{\"version\":1}",
    b"{\"version\":1,\"kind\":\"legacy\"}",
    b"[]",
    b"null",
];

fn unwrap_ok<T>(result: Result<T>, context: &str) -> T {
    match result {
        Ok(value) => value,
        Err(err) => panic!("{context}: {err:?}"),
    }
}

fn assert_corruption<T: Debug>(result: Result<T>, context: &str) {
    assert!(
        matches!(result, Err(Error::Corruption(_))),
        "expected Err(Error::Corruption(_)) for {context}, got {result:?}"
    );
}

fn collect_bitflip_positions(len: usize) -> Vec<usize> {
    if len <= 512 {
        return (0..len).collect();
    }
    let mut positions = Vec::with_capacity(96);
    // Every byte of the header region (magic + version + early metadata).
    positions.extend(0..16.min(len));
    // Strided samples across the interior payload.
    let tail_start = len.saturating_sub(BLAKE3_TRAILER_LEN);
    if tail_start > 16 {
        let span = tail_start - 16;
        let step = (span / 32).max(1);
        let mut idx = 16;
        while idx < tail_start {
            positions.push(idx);
            idx += step;
        }
        positions.push(16 + span / 2);
        positions.push(tail_start - 1);
    }
    // Every byte of the checksum/trailer region.
    positions.extend(tail_start..len);
    positions.sort_unstable();
    positions.dedup();
    positions
}

/// Verify the full binary codec contract for a checksummed/integrity-protected codec:
///
/// 1. Exact round-trip equality (`decode(&encoded) == Ok(*sample)`)
/// 2. Every truncated prefix `0..encoded.len()` fails closed with [`Error::Corruption`]
/// 3. Single-byte bit-flips across magic header, payload, and checksum/trailer fail closed
///    with [`Error::Corruption`]
/// 4. Appending trailing garbage bytes fails closed with [`Error::Corruption`]
pub fn assert_codec_contract<T, E, D>(sample: &T, encode: E, decode: D)
where
    T: PartialEq + Debug,
    E: Fn(&T) -> Result<Vec<u8>>,
    D: Fn(&[u8]) -> Result<T>,
{
    let encoded = unwrap_ok(encode(sample), "codec contract sample must encode cleanly");
    assert!(
        !encoded.is_empty(),
        "codec contract sample encoded to empty buffer"
    );

    let decoded = unwrap_ok(
        decode(&encoded),
        "codec contract sample must round-trip cleanly",
    );
    assert_eq!(decoded, *sample, "codec contract round-trip value mismatch");

    // 2. Every truncated prefix 0..encoded.len() must fail closed with Error::Corruption.
    for cut in 0..encoded.len() {
        assert_corruption(
            decode(&encoded[..cut]),
            &format!("truncated prefix {cut}/{}", encoded.len()),
        );
    }

    // 3. Single-byte bit-flips across magic header, payload, and checksum/trailer must fail closed.
    for pos in collect_bitflip_positions(encoded.len()) {
        let mut corrupted = encoded.clone();
        corrupted[pos] ^= 0x01;
        assert_corruption(
            decode(&corrupted),
            &format!("single-byte bit-flip at offset {pos}/{}", encoded.len()),
        );
    }

    // 4. Appending trailing garbage bytes must fail closed.
    for suffix in TRAILING_SAMPLES {
        let mut extended = Vec::with_capacity(encoded.len() + suffix.len());
        extended.extend_from_slice(&encoded);
        extended.extend_from_slice(suffix);
        assert_corruption(
            decode(&extended),
            &format!("trailing garbage suffix ({} bytes)", suffix.len()),
        );
    }
}

/// Verify the binary codec contract for a BLAKE3-sealed frame codec carrying `magic`:
///
/// Runs [`assert_codec_contract`], [`assert_rejects_legacy_json`], verifies the frame starts
/// with `magic.as_bytes()`, and verifies that re-sealing the body with an extra trailing byte
/// inside the BLAKE3 envelope still fails closed with [`Error::Corruption`].
pub fn assert_sealed_codec_contract<T, E, D>(sample: &T, magic: Magic, encode: E, decode: D)
where
    T: PartialEq + Debug,
    E: Fn(&T) -> Result<Vec<u8>>,
    D: Fn(&[u8]) -> Result<T>,
{
    let encoded = unwrap_ok(encode(sample), "sealed codec sample must encode cleanly");
    assert!(
        encoded.starts_with(magic.as_bytes()),
        "encoded frame did not start with expected magic {magic:?}"
    );
    assert_codec_contract(sample, &encode, &decode);
    assert_rejects_legacy_json(&decode);

    if encoded.len() >= magic.len() + BLAKE3_TRAILER_LEN {
        let mut body_with_extra = encoded[magic.len()..encoded.len() - BLAKE3_TRAILER_LEN].to_vec();
        body_with_extra.push(0xAA);
        let resealed = seal_blake3_frame(magic.as_bytes(), &body_with_extra);
        assert_corruption(
            decode(&resealed),
            "re-sealed frame with trailing interior body byte",
        );
    }
}

/// Verify the binary codec contract for an inline/unchecksummed binary record whose integrity
/// is protected by an enclosing page or envelope checksum:
///
/// 1. Exact round-trip equality and expected [`Magic`] header prefix
/// 2. Every truncated prefix `0..encoded.len()` fails closed with [`Error::Corruption`]
/// 3. Every single-byte bit-flip within the magic header `0..magic.len()` fails closed
/// 4. Trailing garbage bytes fail closed with [`Error::Corruption`]
pub fn assert_unchecksummed_codec_contract<T, E, D>(sample: &T, magic: Magic, encode: E, decode: D)
where
    T: PartialEq + Debug,
    E: Fn(&T) -> Result<Vec<u8>>,
    D: Fn(&[u8]) -> Result<T>,
{
    let encoded = unwrap_ok(
        encode(sample),
        "unchecksummed codec sample must encode cleanly",
    );
    assert!(
        encoded.starts_with(magic.as_bytes()),
        "encoded record did not start with expected magic {magic:?}"
    );
    let decoded = unwrap_ok(
        decode(&encoded),
        "unchecksummed codec sample must round-trip cleanly",
    );
    assert_eq!(decoded, *sample, "codec contract round-trip value mismatch");

    for cut in 0..encoded.len() {
        assert_corruption(
            decode(&encoded[..cut]),
            &format!("truncated prefix {cut}/{}", encoded.len()),
        );
    }

    for pos in 0..magic.len() {
        let mut bad_magic = encoded.clone();
        bad_magic[pos] ^= 0xFF;
        assert_corruption(
            decode(&bad_magic),
            &format!("magic header bit-flip at offset {pos}/{}", magic.len()),
        );
    }

    for suffix in TRAILING_SAMPLES {
        let mut extended = Vec::with_capacity(encoded.len() + suffix.len());
        extended.extend_from_slice(&encoded);
        extended.extend_from_slice(suffix);
        assert_corruption(
            decode(&extended),
            &format!("trailing garbage suffix ({} bytes)", suffix.len()),
        );
    }
}

/// Verify that legacy JSON payloads (`b"{}"`, `b"{\"version\":1}"`, etc.) fail closed with
/// [`Error::Corruption`].
pub fn assert_rejects_legacy_json<T, D>(decode: D)
where
    T: Debug,
    D: Fn(&[u8]) -> Result<T>,
{
    for payload in LEGACY_JSON_SAMPLES {
        assert_corruption(
            decode(payload),
            &format!("legacy JSON payload {:?}", String::from_utf8_lossy(payload)),
        );
    }
}

