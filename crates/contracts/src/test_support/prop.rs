//! Zero-dependency deterministic SplitMix64 property-testing and adversarial fuzzing harness.
//!
//! Reads `GAMJA_PROP_SEED` (decimal or `0x`-hex) for reproducible runs and optional
//! `GAMJA_PROP_CASES` to scale iteration counts locally. Any assertion failure or panic inside
//! [`run_prop`] reports the exact `GAMJA_PROP_SEED` and case index for 1-command reproduction.

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};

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
    state: u64,
}

impl PropRng {
    /// Creates a deterministic PRNG initialized with `seed`.
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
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

    /// Generates a byte vector of length `0..=max_len`.
    pub fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len.saturating_add(1));
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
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
