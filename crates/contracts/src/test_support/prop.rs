//! Zero-dependency deterministic SplitMix64 property-testing and adversarial fuzzing harness.
//!
//! Reads `GAMJA_PROP_SEED` (decimal or `0x`-hex) for reproducible runs and optional
//! `GAMJA_PROP_CASES` to scale iteration counts locally. Any assertion failure or panic inside
//! [`run_prop`] reports the exact `GAMJA_PROP_SEED` and case index for 1-command reproduction.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// Default deterministic seed used when `GAMJA_PROP_SEED` is not set.
pub const DEFAULT_PROP_SEED: u64 = 0x5EED_4A4D_6A57_12A1;

pub use model::hash::splitmix64;

/// Resolves the active property seed from `GAMJA_PROP_SEED` (decimal or `0x`-hex),
/// falling back to `default_seed`.
pub fn prop_seed(default_seed: u64) -> u64 {
    let Ok(raw) = std::env::var("GAMJA_PROP_SEED") else {
        return default_seed;
    };
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).unwrap_or(default_seed)
    } else {
        trimmed.parse::<u64>().unwrap_or(default_seed)
    }
}

/// Resolves case count from `GAMJA_PROP_CASES`, falling back to `default_cases`.
pub fn prop_cases(default_cases: usize) -> usize {
    std::env::var("GAMJA_PROP_CASES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_cases)
}

/// Fast deterministic SplitMix64 PRNG with property-testing and adversarial fuzzing generators.
#[derive(Clone, Debug)]
pub struct PropRng {
    seed: u64,
    state: u64,
}

impl PropRng {
    /// Creates a deterministic PRNG initialized with `seed`.
    pub const fn new(seed: u64) -> Self {
        Self { seed, state: seed }
    }

    /// Creates a deterministic PRNG seeded from `GAMJA_PROP_SEED` or `default_seed`.
    pub fn from_env(default_seed: u64) -> Self {
        Self::new(prop_seed(default_seed))
    }

    /// Returns the original seed used to initialize this generator.
    pub const fn seed(&self) -> u64 {
        self.seed
    }

    /// Derives an independent deterministic child generator for a sub-case or salt.
    pub fn derive(&mut self, salt: u64) -> Self {
        let next = self.next_u64();
        Self::new(splitmix64(next ^ salt))
    }

    /// Produces the next pseudo-random `u64`.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(model::hash::SPLITMIX_GAMMA);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    #[inline]
    pub fn next_u16(&mut self) -> u16 {
        (self.next_u64() >> 48) as u16
    }

    #[inline]
    pub fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    #[inline]
    pub fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    /// Returns `true` with probability `num / den` (clamped safely if `den == 0`).
    #[inline]
    pub fn chance(&mut self, num: u32, den: u32) -> bool {
        if den == 0 || num == 0 {
            return false;
        }
        if num >= den {
            return true;
        }
        (self.next_u32() % den) < num
    }

    /// Returns a uniform integer in `0..upper` (or `0` when `upper == 0`).
    #[inline]
    pub fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() % (upper as u64)) as usize
    }

    /// Returns an integer in `lo..=hi` (if `lo >= hi`, returns `lo`).
    #[inline]
    pub fn gen_range_u64(&mut self, lo: u64, hi: u64) -> u64 {
        if lo >= hi {
            return lo;
        }
        let span = hi.wrapping_sub(lo);
        if span == u64::MAX {
            self.next_u64()
        } else {
            lo.wrapping_add(self.next_u64() % (span + 1))
        }
    }

    /// Returns an integer in `lo..=hi` (if `lo >= hi`, returns `lo`).
    #[inline]
    pub fn gen_range_i64(&mut self, lo: i64, hi: i64) -> i64 {
        if lo >= hi {
            return lo;
        }
        let span = hi.abs_diff(lo);
        if span == u64::MAX {
            self.next_u64() as i64
        } else {
            lo.wrapping_add_unsigned(self.next_u64() % (span + 1))
        }
    }

    /// Returns a finite `f32` in `[0.0, 1.0)`.
    #[inline]
    pub fn next_f32_unit(&mut self) -> f32 {
        ((self.next_u32() >> 8) as f32) / ((1u32 << 24) as f32)
    }

    /// Returns a finite `f32` in `[min, max]`.
    #[inline]
    pub fn next_f32_finite(&mut self, min: f32, max: f32) -> f32 {
        if !min.is_finite() || !max.is_finite() || min >= max {
            return min;
        }
        let t = self.next_f32_unit();
        let val = min + (max - min) * t;
        if val.is_finite() { val } else { min }
    }

    /// Returns a finite `f64` in `[min, max]`.
    #[inline]
    pub fn next_f64_finite(&mut self, min: f64, max: f64) -> f64 {
        if !min.is_finite() || !max.is_finite() || min >= max {
            return min;
        }
        let unit = ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64);
        let val = min + (max - min) * unit;
        if val.is_finite() { val } else { min }
    }

    /// Selects a random element from `items`, or `None` if empty.
    pub fn choose<'a, T>(&mut self, items: &'a [T]) -> Option<&'a T> {
        if items.is_empty() {
            return None;
        }
        items.get(self.gen_range(items.len()))
    }

    /// In-place Fisher-Yates shuffle.
    pub fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range(i + 1);
            slice.swap(i, j);
        }
    }

    /// Generates a boundary-biased `u64` (powers of two, extremes, and uniform values).
    pub fn boundary_u64(&mut self) -> u64 {
        const EDGES: &[u64] = &[
            0,
            1,
            2,
            3,
            7,
            8,
            15,
            16,
            31,
            32,
            63,
            64,
            127,
            128,
            255,
            256,
            u16::MAX as u64,
            (u16::MAX as u64) + 1,
            u32::MAX as u64,
            (u32::MAX as u64) + 1,
            i64::MAX as u64,
            u64::MAX - 1,
            u64::MAX,
        ];
        if self.chance(1, 3) {
            EDGES[self.gen_range(EDGES.len())]
        } else {
            self.next_u64()
        }
    }

    /// Generates a boundary-biased `i64`.
    pub fn boundary_i64(&mut self) -> i64 {
        const EDGES: &[i64] = &[
            i64::MIN,
            i64::MIN + 1,
            -1_000_000,
            -256,
            -1,
            0,
            1,
            256,
            1_000_000,
            i64::MAX - 1,
            i64::MAX,
        ];
        if self.chance(1, 3) {
            EDGES[self.gen_range(EDGES.len())]
        } else {
            self.next_u64() as i64
        }
    }

    /// Generates a boundary-biased `usize` in `0..=max`.
    pub fn boundary_usize(&mut self, max: usize) -> usize {
        if max == 0 {
            return 0;
        }
        match self.gen_range(8) {
            0 => 0,
            1 => 1,
            2 => max,
            3 => max.saturating_sub(1),
            4 => max / 2,
            _ => self.gen_range(max + 1),
        }
    }

    /// Generates a byte vector of exact length `len`.
    pub fn bytes_exact(&mut self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.fill_bytes(&mut out);
        out
    }

    /// Fills `dst` with deterministic pseudo-random bytes.
    pub fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    /// Generates a byte vector of length `0..=max_len`.
    pub fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len.saturating_add(1));
        self.bytes_exact(len)
    }

    /// Generates an adversarial byte slice (empty, all-zero, all-0xFF, length bombs, NULs, random).
    pub fn adversarial_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.boundary_usize(max_len);
        match self.gen_range(7) {
            0 => Vec::new(),
            1 => vec![0u8; len],
            2 => vec![0xFFu8; len],
            3 => {
                // Big-endian length-prefix bomb followed by random payload.
                let mut v = self.bytes_exact(len);
                for (i, b) in [0xFF, 0xFF, 0xFF, 0xFF].iter().enumerate() {
                    if let Some(slot) = v.get_mut(i) {
                        *slot = *b;
                    }
                }
                v
            }
            4 => {
                // NUL-heavy payload to stress C-string / delimiter handling.
                let mut v = self.bytes_exact(len);
                for b in &mut v {
                    if self.chance(1, 3) {
                        *b = 0;
                    }
                }
                v
            }
            5 => {
                // High-bit / invalid UTF-8 sequences.
                let mut v = vec![0u8; len];
                for b in &mut v {
                    *b = 0x80 | (self.next_u8() & 0x7F);
                }
                v
            }
            _ => self.bytes_exact(len),
        }
    }

    /// Generates an ASCII identifier (`[a-zA-Z_][a-zA-Z0-9_]*`) of length in `min_len..=max_len`.
    pub fn ascii_ident(&mut self, min_len: usize, max_len: usize) -> String {
        const START: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
        const CONT: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";
        let lo = min_len.max(1);
        let hi = max_len.max(lo);
        let len = lo + self.gen_range(hi - lo + 1);
        let mut out = String::with_capacity(len);
        out.push(START[self.gen_range(START.len())] as char);
        for _ in 1..len {
            out.push(CONT[self.gen_range(CONT.len())] as char);
        }
        out
    }

    /// Generates a UTF-8 string containing tricky ASCII punctuation, whitespace, percent-escapes,
    /// control chars, and multi-byte Unicode codepoints.
    pub fn utf8_edge_string(&mut self, max_parts: usize) -> String {
        const FRAGMENTS: &[&str] = &[
            "",
            " ",
            "   ",
            "\t",
            "\n",
            "\r\n",
            "a",
            "Z",
            "0",
            "-",
            "_",
            ".",
            "..",
            "~",
            "/",
            "//",
            "?",
            "&",
            "=",
            "+",
            "#",
            ":",
            ";",
            ",",
            "%",
            "%20",
            "%2f",
            "%2F",
            "%00",
            "%ZZ",
            "%2",
            "(",
            ")",
            "[",
            "]",
            "\"",
            "'",
            "\\",
            "\0",
            "é",
            "한글",
            "日本語",
            "🚀",
            "\u{FFFD}",
        ];
        let count = self.gen_range(max_parts.saturating_add(1));
        let mut out = String::new();
        for _ in 0..count {
            out.push_str(FRAGMENTS[self.gen_range(FRAGMENTS.len())]);
        }
        out
    }

    /// Generates a URI or object path with edge-case segments (spaces, dots, percent-escapes, Unicode).
    pub fn path_edge_string(&mut self, max_segments: usize) -> String {
        const SEGMENTS: &[&str] = &[
            "",
            "a",
            "bucket-1",
            "my file.txt",
            "a+b=c&d",
            "c%2fd",
            "100%25",
            "%ZZ",
            ".",
            "..",
            "tilde~1_2.3-4",
            "한글 파일",
            "café",
            "dir:sub;v=1",
        ];
        let segs = self.gen_range(max_segments.saturating_add(1));
        let mut out = String::new();
        if self.chance(4, 5) {
            out.push('/');
        }
        for i in 0..segs {
            if i > 0 {
                out.push('/');
            }
            out.push_str(SEGMENTS[self.gen_range(SEGMENTS.len())]);
        }
        out
    }

    /// Applies a random adversarial mutation to a valid wire frame (truncation, bit-flip,
    /// garbage tag, oversize length prefix, trailing bytes, or slice deletion).
    pub fn corrupt_frame(&mut self, valid: &[u8], header_len: usize) -> Vec<u8> {
        if valid.is_empty() {
            return self.adversarial_bytes(16);
        }
        match self.gen_range(7) {
            0 => {
                // Truncate strictly shorter than original.
                let cut = self.gen_range(valid.len());
                valid[..cut].to_vec()
            }
            1 => self.mutate_body_bitflip(valid, header_len),
            2 => self.mutate_body_tag(valid, header_len),
            3 => self.mutate_body_oversize_len(valid, header_len),
            4 => {
                // Append random trailing garbage.
                let mut out = valid.to_vec();
                let extra = 1 + self.gen_range(16);
                out.extend(self.bytes_exact(extra));
                out
            }
            5 => {
                // Corrupt header / magic or frame kind byte.
                let mut out = valid.to_vec();
                let idx = self.gen_range(header_len.min(out.len()).max(1));
                out[idx] ^= 1u8 << self.gen_range(8);
                out
            }
            _ => {
                // Delete a random slice from the body.
                let start = header_len.min(valid.len());
                if start >= valid.len() {
                    return Vec::new();
                }
                let del_start = start + self.gen_range(valid.len() - start);
                let del_end = del_start + 1 + self.gen_range(valid.len() - del_start);
                let mut out = Vec::with_capacity(valid.len() - (del_end - del_start));
                out.extend_from_slice(&valid[..del_start]);
                out.extend_from_slice(&valid[del_end..]);
                out
            }
        }
    }

    /// Preserves the first `header_len` bytes and flips 1..=4 bits inside the body.
    pub fn mutate_body_bitflip(&mut self, valid: &[u8], header_len: usize) -> Vec<u8> {
        let mut out = valid.to_vec();
        let start = if out.len() > header_len {
            header_len
        } else {
            0
        };
        if out.is_empty() {
            return out;
        }
        let flips = 1 + self.gen_range(4);
        for _ in 0..flips {
            let idx = start + self.gen_range(out.len() - start);
            out[idx] ^= 1u8 << self.gen_range(8);
        }
        out
    }

    /// Preserves the first `header_len` bytes and writes an invalid/extreme tag byte into the body.
    pub fn mutate_body_tag(&mut self, valid: &[u8], header_len: usize) -> Vec<u8> {
        const BAD_TAGS: &[u8] = &[0x7F, 0x80, 0xFE, 0xFF, 0x42, 0x99];
        let mut out = valid.to_vec();
        let start = if out.len() > header_len {
            header_len
        } else {
            0
        };
        if out.is_empty() {
            return vec![0xFF];
        }
        let idx = start + self.gen_range(out.len() - start);
        out[idx] = BAD_TAGS[self.gen_range(BAD_TAGS.len())];
        out
    }

    /// Preserves the first `header_len` bytes and injects an oversize big-endian `u32` length.
    pub fn mutate_body_oversize_len(&mut self, valid: &[u8], header_len: usize) -> Vec<u8> {
        const OVERSIZE: &[u32] = &[u32::MAX, 0x7FFF_FFFF, 0x0100_0000, 0x0080_0001];
        let mut out = valid.to_vec();
        let len_bytes = OVERSIZE[self.gen_range(OVERSIZE.len())].to_be_bytes();
        if out.len() < header_len + 4 {
            out.extend_from_slice(&len_bytes);
            return out;
        }
        let max_offset = out.len() - 4;
        let start = header_len.min(max_offset);
        let offset = start + self.gen_range(max_offset - start + 1);
        out[offset..offset + 4].copy_from_slice(&len_bytes);
        out
    }
}

/// Runs `cases` deterministic property iterations with per-case derived RNGs.
///
/// Any panic or assertion failure is caught and re-panicked with the exact
/// `GAMJA_PROP_SEED` and failing case index so failures reproduce with one command.
pub fn run_prop<F>(test_name: &str, default_cases: usize, default_seed: u64, mut body: F)
where
    F: FnMut(&mut PropRng, usize),
{
    let seed = prop_seed(default_seed);
    let cases = prop_cases(default_cases);
    for case in 0..cases {
        let case_seed = splitmix64(seed ^ (case as u64).wrapping_mul(model::hash::SPLITMIX_GAMMA));
        let mut rng = PropRng::new(case_seed);
        let res = catch_unwind(AssertUnwindSafe(|| body(&mut rng, case)));
        if let Err(payload) = res {
            let detail = panic_payload_message(&payload);
            panic!(
                "[prop:{test_name}] failed on case {case}/{cases} with GAMJA_PROP_SEED=0x{seed:016x} \
                 (reproduce: GAMJA_PROP_SEED=0x{seed:016x} cargo test {test_name}): {detail}"
            );
        }
    }
}

/// Executes `f` and fails with `context` if `f` unwinds.
pub fn assert_no_panic<T, F>(context: &str, f: F) -> T
where
    F: FnOnce() -> T,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(val) => val,
        Err(payload) => {
            let detail = panic_payload_message(&payload);
            panic!("unexpected panic ({context}): {detail}");
        }
    }
}

fn panic_payload_message(payload: &Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splitmix_rng_is_deterministic_and_generators_respect_bounds() {
        let mut a = PropRng::new(DEFAULT_PROP_SEED);
        let mut b = PropRng::new(DEFAULT_PROP_SEED);
        for _ in 0..64 {
            assert_eq!(a.next_u64(), b.next_u64());
        }
        assert_eq!(a.seed(), DEFAULT_PROP_SEED);

        let mut rng = PropRng::new(0x1234_5678);
        for _ in 0..64 {
            assert!(rng.gen_range(10) < 10);
            assert_eq!(rng.gen_range(0), 0);
            let v = rng.gen_range_u64(5, 15);
            assert!((5..=15).contains(&v));
            let iv = rng.gen_range_i64(-10, 10);
            assert!((-10..=10).contains(&iv));
            let f = rng.next_f32_finite(-5.0, 5.0);
            assert!(f.is_finite() && (-5.0..=5.0).contains(&f));
            assert!(rng.bytes(16).len() <= 16);
            assert!(rng.adversarial_bytes(32).len() <= 32);
            let ident = rng.ascii_ident(2, 8);
            assert!((2..=8).contains(&ident.len()));
            let _ = rng.corrupt_frame(b"GJTB01\x01payload", 7);
            let flipped = rng.mutate_body_bitflip(b"GJTB01\x01payload", 7);
            assert_eq!(&flipped[..7], b"GJTB01\x01");
        }
    }

    #[test]
    fn run_prop_reports_seed_and_case_on_failure() {
        let res = catch_unwind(|| {
            run_prop("sample_fail", 5, 0xCAFE_BABE, |_rng, case| {
                assert_ne!(case, 2, "boom");
            });
        });
        let err = res.unwrap_err();
        let msg = panic_payload_message(&err);
        assert!(msg.contains("sample_fail"));
        assert!(msg.contains("case 2/5"));
        assert!(msg.contains("GAMJA_PROP_SEED=0x"));
        assert!(msg.contains("boom"));
    }
}
