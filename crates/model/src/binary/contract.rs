//! Reusable binary codec contract verification helpers.
//!
//! Proves the mandatory Gamja binary codec invariants across crates:
//! 1. Exact round-trip equality (`decode(&encode(sample)) == Ok(*sample)`)
//! 2. Every truncated prefix `0..encoded.len()` fails closed with `Err(Error::Corruption(_))`
//! 3. Single-byte bit-flips across magic header, payload, and checksum/trailer fail closed
//! 4. Trailing garbage bytes fail closed with `Err(Error::Corruption(_))`
#![forbid(unsafe_code)]

use super::BLAKE3_TRAILER_LEN;
use crate::{Error, Result};
use std::fmt::Debug;

/// Canonical trailing garbage suffixes appended to encoded frames to prove strict tail rejection.
const TRAILING_SAMPLES: &[&[u8]] = &[&[0x00], &[0xFF], &[0xAA, 0x55, 0x00, 0xFF]];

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
