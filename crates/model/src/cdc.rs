//! Zero-dependency pure-Rust FastCDC Gear-hash content-defined chunking primitives.
//!
//! Shared across `crates/blob`, `crates/registry`, and `crates/table` so all CDC
//! subsystems use one canonical parameter set, Gear-hash mask pair, and single-buffer
//! streaming driver.

use crate::{Error, Result};
use std::io::{self, Read};

/// Default minimum FastCDC chunk length (`16 KiB`).
pub const MIN_BYTES: usize = 16 * 1024;
/// Default target FastCDC chunk length (`64 KiB`).
pub const TARGET_BYTES: usize = 64 * 1024;
/// Default maximum FastCDC chunk length (`256 KiB`).
pub const MAX_BYTES: usize = 256 * 1024;

/// 17-bit strict Gear-hash mask (~1/131072) applied over `[min_bytes..target_bytes)`.
pub const STRICT_MASK: u64 = 0x0000_0000_5935_b353;
/// 15-bit relaxed Gear-hash mask (~1/32768) applied over `[target_bytes..max_bytes)`.
pub const RELAXED_MASK: u64 = 0x0000_0000_5935_3351;

/// Variable-length FastCDC chunking boundaries (`64 <= min_bytes <= target_bytes <= max_bytes`).
///
/// Use [`Self::new`] to normalize raw bounds before passing them to a chunker.
///
/// ```compile_fail,E0451
/// use model::cdc::FastCdcParams;
///
/// let params = FastCdcParams { min_bytes: 65, target_bytes: 64, max_bytes: 128 };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastCdcParams {
    min_bytes: usize,
    target_bytes: usize,
    max_bytes: usize,
}

impl FastCdcParams {
    /// Default FastCDC window (`16 KiB` min, `64 KiB` target, `256 KiB` max).
    pub const DEFAULT: Self = Self {
        min_bytes: MIN_BYTES,
        target_bytes: TARGET_BYTES,
        max_bytes: MAX_BYTES,
    };

    /// Raise the minimum to at least 64, the target to at least that minimum, and
    /// the maximum to at least that target.
    pub fn new(min_bytes: usize, target_bytes: usize, max_bytes: usize) -> Self {
        let min_b = min_bytes.max(64);
        let target_b = target_bytes.max(min_b);
        let max_b = max_bytes.max(target_b);
        Self {
            min_bytes: min_b,
            target_bytes: target_b,
            max_bytes: max_b,
        }
    }

    /// Return the minimum length at which boundary scanning starts.
    pub const fn min_bytes(self) -> usize {
        self.min_bytes
    }

    /// Return the target length at which the relaxed mask applies.
    pub const fn target_bytes(self) -> usize {
        self.target_bytes
    }

    /// Return the maximum chunk length in bytes.
    pub const fn max_bytes(self) -> usize {
        self.max_bytes
    }
}

impl Default for FastCdcParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const DEFAULT_GEAR_SEED: u64 = 0x9e37_79b9_7f4a_7c15;

const fn default_gear_array() -> [u64; 256] {
    let mut gear = [0u64; 256];
    let mut state = DEFAULT_GEAR_SEED;
    let mut i = 0;
    while i < 256 {
        state = state.wrapping_add(crate::hash::SPLITMIX_GAMMA);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        gear[i] = z ^ (z >> 31);
        i += 1;
    }
    gear
}

/// Canonical deterministic 256-entry 64-bit Gear-hash lookup table for FastCDC boundary scanning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GearTable {
    gear: [u64; 256],
}

impl Default for GearTable {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl GearTable {
    /// Canonical workspace-wide deterministic Gear-hash lookup table.
    pub const DEFAULT: Self = Self::from_array(default_gear_array());

    const fn from_array(gear: [u64; 256]) -> Self {
        Self { gear }
    }

    fn from_generator(mut entry_fn: impl FnMut(u8) -> u64) -> Self {
        let mut gear = [0u64; 256];
        for (i, slot) in gear.iter_mut().enumerate() {
            *slot = entry_fn(i as u8);
        }
        Self { gear }
    }

    /// Derive a domain-separated Gear-hash table using BLAKE3 (`blake3(domain || [byte])`).
    pub fn from_blake3_domain(domain: &[u8]) -> Self {
        Self::from_generator(|byte| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(domain);
            hasher.update(&[byte]);
            let digest = hasher.finalize();
            let b = digest.as_bytes();
            u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        })
    }

    /// Find the next FastCDC cut length in `input` (`0..=input.len().min(params.max_bytes)`).
    pub fn cut_next(&self, input: &[u8], params: FastCdcParams) -> usize {
        let len = input.len().min(params.max_bytes);
        if len <= params.min_bytes {
            return len;
        }
        let gear = &self.gear;
        let mut hash = 0u64;
        let normal_end = len.min(params.target_bytes);
        for (idx, &byte) in input[params.min_bytes..normal_end].iter().enumerate() {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            if (hash & STRICT_MASK) == 0 {
                return params.min_bytes + idx + 1;
            }
        }
        for (idx, &byte) in input[normal_end..len].iter().enumerate() {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            if (hash & RELAXED_MASK) == 0 {
                return normal_end + idx + 1;
            }
        }
        len
    }

    /// Find the next FastCDC cut length and compute `[u64; 3]` super-features in one byte pass.
    ///
    /// Cut boundaries are bit-for-bit identical to [`Self::cut_next`], with `0` extra byte passes.
    pub fn cut_with_super_features(&self, input: &[u8], params: FastCdcParams) -> (usize, Sketch) {
        let len = input.len().min(params.max_bytes);
        let gear = &self.gear;
        let mut acc = SuperFeatureAcc::new();
        let mut hash = 0u64;

        let min_end = len.min(params.min_bytes);
        for &byte in &input[..min_end] {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            acc.observe(hash);
        }
        if len <= params.min_bytes {
            return (len, acc.finish(hash));
        }

        // Reset rolling cut hash at `min_bytes` so boundaries match `cut_next` identically.
        hash = 0;
        let normal_end = len.min(params.target_bytes);
        for (idx, &byte) in input[params.min_bytes..normal_end].iter().enumerate() {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            acc.observe(hash);
            if (hash & STRICT_MASK) == 0 {
                return (params.min_bytes + idx + 1, acc.finish(hash));
            }
        }
        for (idx, &byte) in input[normal_end..len].iter().enumerate() {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            acc.observe(hash);
            if (hash & RELAXED_MASK) == 0 {
                return (normal_end + idx + 1, acc.finish(hash));
            }
        }
        (len, acc.finish(hash))
    }

    /// Compute a `[u64; 3]` Gear super-feature sketch for an already-delimited chunk/frame.
    pub fn sketch(&self, chunk: &[u8]) -> Sketch {
        let gear = &self.gear;
        let mut acc = SuperFeatureAcc::new();
        let mut hash = 0u64;
        for &byte in chunk {
            hash = (hash << 1).wrapping_add(gear[byte as usize]);
            acc.observe(hash);
        }
        acc.finish(hash)
    }

    /// Stream `input` through a reusable `params.max_bytes` buffer, yielding FastCDC chunks
    /// paired with single-pass `[u64; 3]` super-feature sketches.
    pub fn chunk_with_super_features(
        &self,
        input: &mut dyn Read,
        params: FastCdcParams,
        mut on_chunk: impl FnMut(&[u8], Sketch) -> Result<()>,
    ) -> Result<()> {
        let pending_sketch = std::cell::Cell::new(Sketch::ZERO);
        stream_chunks_with(
            input,
            params.max_bytes,
            |buf| {
                let (cut, sketch) = self.cut_with_super_features(buf, params);
                pending_sketch.set(sketch);
                Ok(cut)
            },
            |chunk| on_chunk(chunk, pending_sketch.get()),
        )
    }

    /// Slice an in-memory buffer into FastCDC chunks with single-pass super-feature sketches.
    pub fn slice_with_super_features<'a>(
        &self,
        input: &'a [u8],
        params: FastCdcParams,
        mut on_chunk: impl FnMut(&'a [u8], Sketch) -> Result<()>,
    ) -> Result<()> {
        let mut offset = 0usize;
        while offset < input.len() {
            let (cut, sketch) = self.cut_with_super_features(&input[offset..], params);
            if cut == 0 {
                return Err(Error::Corruption(
                    "FastCDC produced an invalid zero cut length".into(),
                ));
            }
            on_chunk(&input[offset..offset + cut], sketch)?;
            offset += cut;
        }
        Ok(())
    }
}

/// Compact `3 x 64-bit` Gear rolling-hash super-feature sketch for similarity detection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Sketch(pub [u64; 3]);

impl Sketch {
    /// Canonical zero sketch.
    pub const ZERO: Self = Self([0; 3]);

    /// Return the three 64-bit super-features.
    pub const fn as_array(self) -> [u64; 3] {
        self.0
    }
}

/// Stream `input` using [`GearTable::DEFAULT`] in a single pass with `[u64; 3]` super-feature
/// extraction (`0` extra byte passes).
pub fn chunk_with_super_features(
    input: &mut dyn Read,
    params: FastCdcParams,
    on_chunk: impl FnMut(&[u8], Sketch) -> Result<()>,
) -> Result<()> {
    GearTable::DEFAULT.chunk_with_super_features(input, params, on_chunk)
}

/// Slice `input` using [`GearTable::DEFAULT`] in a single pass with `[u64; 3]` super-feature
/// extraction (`0` extra byte passes).
pub fn slice_with_super_features<'a>(
    input: &'a [u8],
    params: FastCdcParams,
    on_chunk: impl FnMut(&'a [u8], Sketch) -> Result<()>,
) -> Result<()> {
    GearTable::DEFAULT.slice_with_super_features(input, params, on_chunk)
}

const FEATURE_COUNT: usize = 12;
const FEATURE_SAMPLE_MASK: u64 = 0x3f;
const FEATURE_M: [u64; FEATURE_COUNT] = [
    0x243f_6a88_85a3_08d3,
    0x1319_8a2e_0370_7345,
    0xa409_3822_299f_31d1,
    0x082e_fa98_ec4e_6c89,
    0x4528_21e6_38d0_1377,
    0xbe54_66cf_34e9_0c6d,
    0xc0ac_29b7_c97c_50dd,
    0x3f84_d5b5_b547_0917,
    0x9216_d5d9_8979_fb1b,
    0xd131_0ba6_98df_b5ac,
    0x2ffd_72db_d01a_dfb7,
    0xb8e1_afed_6a26_7e97,
];
const FEATURE_A: [u64; FEATURE_COUNT] = [
    0xba7c_9045_f12c_7f99,
    0x24a1_9947_b391_6cf7,
    0x0801_f2e2_858e_fc16,
    0x6369_20d8_7157_4e69,
    0xa458_fea3_f493_3d7e,
    0x0d95_748f_728e_b658,
    0x718b_cd58_8215_4aee,
    0x7b54_a41d_c25a_59b5,
    0x9c30_d539_2af2_6013,
    0xc5d1_b023_2860_85f0,
    0xca41_7918_b8db_38ef,
    0x8e79_dcb0_603a_180e,
];

struct SuperFeatureAcc {
    mins: [u64; FEATURE_COUNT],
    sampled: bool,
}

impl SuperFeatureAcc {
    #[inline]
    fn new() -> Self {
        Self {
            mins: [u64::MAX; FEATURE_COUNT],
            sampled: false,
        }
    }

    #[inline]
    fn observe(&mut self, hash: u64) {
        if (hash & FEATURE_SAMPLE_MASK) == 0 {
            self.update_features(hash);
        }
    }

    #[inline]
    fn update_features(&mut self, hash: u64) {
        self.sampled = true;
        for i in 0..FEATURE_COUNT {
            let v = FEATURE_M[i].wrapping_mul(hash).wrapping_add(FEATURE_A[i]);
            if v < self.mins[i] {
                self.mins[i] = v;
            }
        }
    }

    #[inline]
    fn finish(mut self, tail_hash: u64) -> Sketch {
        if !self.sampled {
            self.update_features(tail_hash);
        }
        Sketch([
            mix_group(&self.mins[0..4]),
            mix_group(&self.mins[4..8]),
            mix_group(&self.mins[8..12]),
        ])
    }
}

#[inline]
fn mix_group(group: &[u64]) -> u64 {
    let mut h = 0x9e37_79b9_7f4a_7c15u64;
    for &f in group {
        h = crate::hash::splitmix64(h ^ f);
    }
    h
}

/// Stream `input` through one reusable `max_bytes` buffer with zero per-chunk allocation.
///
/// A zero `max_bytes` returns [`Error::InvalidArgument`] before reading input or calling callbacks.
pub fn stream_chunks_with(
    input: &mut dyn Read,
    max_bytes: usize,
    mut next_cut: impl FnMut(&[u8]) -> Result<usize>,
    mut on_chunk: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    if max_bytes == 0 {
        return Err(Error::InvalidArgument(
            "FastCDC buffer capacity must be positive".into(),
        ));
    }
    let mut buffer = vec![0u8; max_bytes];
    let mut length = 0usize;
    let mut eof = false;
    while !eof || length != 0 {
        while !eof && length < max_bytes {
            match input.read(&mut buffer[length..]) {
                Ok(0) => eof = true,
                Ok(read) => length += read,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(Error::Io(error)),
            }
        }
        if length == 0 {
            break;
        }
        let cut = next_cut(&buffer[..length])?;
        if cut == 0 || cut > length {
            return Err(Error::Corruption(
                "FastCDC produced an invalid cut length".into(),
            ));
        }
        on_chunk(&buffer[..cut])?;
        buffer.copy_within(cut..length, 0);
        length -= cut;
    }
    Ok(())
}
