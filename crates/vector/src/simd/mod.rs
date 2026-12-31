//! SIMD-accelerated vector distance and integer/binary scoring kernels with scalar fallback.
//!
//! This is the ONLY module in `crates/vector` permitted to use `unsafe`.
//! Every `unsafe` block is gated behind explicit target/feature checks and
//! documented with a `// SAFETY:` proof.

#![deny(unsafe_op_in_unsafe_fn)]

mod scalar;

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod neon;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod avx2;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod avx512;

use crate::{DistanceMetric, fastscan::AlignedBlock32};

pub(crate) use scalar::finish_cosine_distance;
pub use scalar::{cosine_distance_f32_scalar, dot_f32_scalar, l2_squared_f32_scalar};
use scalar::{dot_i8_scalar, fastscan_lut_blocks_scalar, hamming_binary_scalar};

/// Best instruction set of the current CPU.
///
/// Only [`Backend::detect`] constructs a value, so matching a native variant proves that the CPU
/// features named there are present. No other code probes the CPU.
#[derive(Clone, Copy)]
enum Backend {
    /// `neon`, and `dotprod` when set.
    #[cfg(target_arch = "aarch64")]
    Neon {
        dotprod: bool,
    },
    /// `avx512f` (which implies `avx2` and `fma`) and `avx512bw`, and `avx512vnni` when set.
    #[cfg(target_arch = "x86_64")]
    Avx512 {
        vnni: bool,
    },
    /// `avx2`, and `fma` when set.
    #[cfg(target_arch = "x86_64")]
    Avx2 {
        fma: bool,
    },
    Scalar,
}

impl Backend {
    #[inline]
    fn detect() -> Self {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("neon") {
            return Self::Neon {
                dotprod: std::arch::is_aarch64_feature_detected!("dotprod"),
            };
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512bw")
            {
                return Self::Avx512 {
                    vnni: std::arch::is_x86_feature_detected!("avx512vnni"),
                };
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                return Self::Avx2 {
                    fma: std::arch::is_x86_feature_detected!("fma"),
                };
            }
        }
        Self::Scalar
    }
}

/// Computes squared L2 distance `sum((a[i] - b[i])^2)` between `a` and `b`.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn l2_squared_f32(a: &[f32], b: &[f32]) -> f32 {
    score_f32(DistanceMetric::L2, a, b)
}

/// Computes inner product `sum(a[i] * b[i])` between `a` and `b`.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
    score_f32(DistanceMetric::Dot, a, b)
}

/// Computes cosine distance `1.0 - cosine_similarity(a, b)`, returning `1.0` for zero norms.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn cosine_distance_f32(a: &[f32], b: &[f32]) -> f32 {
    score_f32(DistanceMetric::Cosine, a, b)
}

// Dot returns the inner product here. DistanceMetricExt applies the distance sign.
#[inline]
fn score_f32(metric: DistanceMetric, a: &[f32], b: &[f32]) -> f32 {
    let (name, empty) = match metric {
        DistanceMetric::L2 => ("l2_squared_f32", 0.0),
        DistanceMetric::Dot => ("dot_f32", 0.0),
        DistanceMetric::Cosine => ("cosine_distance_f32", 1.0),
    };
    assert_eq!(a.len(), b.len(), "{name} length mismatch");
    if a.is_empty() {
        return empty;
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    let cosine = |(dot, na, nb)| finish_cosine_distance(dot, na, nb);

    match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        #[allow(unsafe_code)]
        // SAFETY: `Neon` proves NEON and both slices have equal length.
        Backend::Neon { .. } => unsafe {
            match metric {
                DistanceMetric::L2 => neon::l2_squared_f32(a, b),
                DistanceMetric::Dot => neon::dot_f32(a, b),
                DistanceMetric::Cosine => cosine(neon::cosine_parts_f32(a, b)),
            }
        },
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code)]
        // SAFETY: `Avx512` proves AVX-512F and AVX-512BW and both slices have equal length.
        Backend::Avx512 { .. } => unsafe {
            match metric {
                DistanceMetric::L2 => avx512::l2_squared_f32_avx512(a, b),
                DistanceMetric::Dot => avx512::dot_f32_avx512(a, b),
                DistanceMetric::Cosine => cosine(avx512::cosine_parts_f32_avx512(a, b)),
            }
        },
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code)]
        // SAFETY: `Avx2` with `fma` proves AVX2 and FMA and both slices have equal length.
        Backend::Avx2 { fma: true } => unsafe {
            match metric {
                DistanceMetric::L2 => avx2::l2_squared_f32_avx2(a, b),
                DistanceMetric::Dot => avx2::dot_f32_avx2(a, b),
                DistanceMetric::Cosine => cosine(avx2::cosine_parts_f32_avx2(a, b)),
            }
        },
        _ => match metric {
            DistanceMetric::L2 => l2_squared_f32_scalar(a, b),
            DistanceMetric::Dot => dot_f32_scalar(a, b),
            DistanceMetric::Cosine => cosine_distance_f32_scalar(a, b),
        },
    }
}

/// Computes exact `i32` inner product of signed `i8` slices.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
    assert_eq!(a.len(), b.len(), "dot_i8 length mismatch");
    if a.is_empty() {
        return 0;
    }

    match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        #[allow(unsafe_code)]
        // SAFETY: `Neon` with `dotprod` proves NEON and DotProd and both slices have equal length.
        Backend::Neon { dotprod: true } => unsafe { neon::dot_i8_dotprod(a, b) },
        #[cfg(target_arch = "aarch64")]
        #[allow(unsafe_code)]
        // SAFETY: `Neon` proves NEON and both slices have equal length.
        Backend::Neon { dotprod: false } => unsafe { neon::dot_i8(a, b) },
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code)]
        // SAFETY: `Avx512` with `vnni` proves AVX-512F, AVX-512BW and AVX-512VNNI and both
        // slices have equal length.
        Backend::Avx512 { vnni: true } => unsafe { avx512::dot_i8_avx512_vnni(a, b) },
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code)]
        // SAFETY: `Avx512` proves AVX-512F and AVX-512BW and both slices have equal length.
        Backend::Avx512 { vnni: false } => unsafe { avx512::dot_i8_avx512_bw(a, b) },
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code)]
        // SAFETY: `Avx2` proves AVX2 and both slices have equal length.
        Backend::Avx2 { .. } => unsafe { avx2::dot_i8_avx2(a, b) },
        Backend::Scalar => dot_i8_scalar(a, b),
    }
}

/// Reinterprets two byte slices as signed `i8` slices and computes [`dot_i8`].
pub(crate) fn dot_i8_bytes(a: &[u8], b: &[u8]) -> i32 {
    assert_eq!(a.len(), b.len(), "dot_i8_bytes length mismatch");
    #[allow(unsafe_code)]
    // SAFETY: `u8` and `i8` have identical size (1) and alignment (1), all bit patterns
    // are valid for `i8`, and the pointers/lengths come directly from valid slices.
    let (ai, bi) = unsafe {
        (
            std::slice::from_raw_parts(a.as_ptr().cast::<i8>(), a.len()),
            std::slice::from_raw_parts(b.as_ptr().cast::<i8>(), b.len()),
        )
    };
    dot_i8(ai, bi)
}

/// Computes binary Hamming distance (bit population count of `a[i] ^ b[i]`).
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn hamming_binary(a: &[u8], b: &[u8]) -> u32 {
    assert_eq!(a.len(), b.len(), "hamming_binary length mismatch");
    if a.is_empty() {
        return 0;
    }

    match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        #[allow(unsafe_code)]
        // SAFETY: `Neon` proves NEON and both slices have equal length.
        Backend::Neon { .. } => unsafe { neon::hamming_binary(a, b) },
        #[cfg(target_arch = "x86_64")]
        #[allow(unsafe_code)]
        // SAFETY: `Avx512` and `Avx2` both prove AVX2 and both slices have equal length.
        Backend::Avx512 { .. } | Backend::Avx2 { .. } => unsafe { avx2::hamming_binary_avx2(a, b) },
        Backend::Scalar => hamming_binary_scalar(a, b),
    }
}

/// Accumulates 4-bit LUT lookups of every query over `B` parallel block slices of 32 lanes each.
///
/// `out` holds `B` consecutive entries per query and is overwritten. This is the only shape check
/// and the only backend dispatch of FastScan; it runs in full before the first write.
///
/// # Panics
/// Panics if `out.len() != B * queries.len()`, the block slices differ in length, or a LUT slice
/// is not exactly twice as long as a block slice.
#[inline]
pub(crate) fn fastscan_accumulate<T, const B: usize>(
    blocks: [&[AlignedBlock32]; B],
    queries: &[T],
    lut_of: impl Fn(&T) -> &[[u8; 16]],
    out: &mut [[u32; 32]],
) {
    let num_pairs = blocks[0].len();
    let num_luts = 2 * num_pairs;
    assert_eq!(
        out.len(),
        B * queries.len(),
        "FastScan output count mismatch"
    );
    for block in blocks {
        assert_eq!(block.len(), num_pairs, "FastScan block length mismatch");
    }
    for query in queries {
        assert_eq!(
            lut_of(query).len(),
            num_luts,
            "FastScan LUT length mismatch"
        );
    }
    let (outs, _) = out.as_chunks_mut::<B>();
    match Backend::detect() {
        #[cfg(target_arch = "aarch64")]
        Backend::Neon { .. } => {
            let (query_quads, query_rest) = queries.as_chunks::<4>();
            let (out_quads, out_rest) = outs.as_chunks_mut::<4>();
            for (quad, out) in query_quads.iter().zip(out_quads) {
                #[allow(unsafe_code)]
                // SAFETY: `Neon` proves NEON; the blocks were checked above and the LUTs are cut to
                // `num_luts` here.
                unsafe {
                    neon::fastscan_lut_blocks(
                        blocks,
                        quad.each_ref().map(|query| &lut_of(query)[..num_luts]),
                        out,
                    )
                };
            }
            for (query, out) in query_rest.iter().zip(out_rest) {
                #[allow(unsafe_code)]
                // SAFETY: `Neon` proves NEON; the blocks were checked above and the LUTs are cut to
                // `num_luts` here.
                unsafe {
                    neon::fastscan_lut_blocks(
                        blocks,
                        [&lut_of(query)[..num_luts]],
                        std::array::from_mut(out),
                    )
                };
            }
        }
        #[cfg(target_arch = "x86_64")]
        Backend::Avx512 { .. } => {
            for (query, out) in queries.iter().zip(outs) {
                #[allow(unsafe_code)]
                // SAFETY: `Avx512` proves AVX-512F and AVX-512BW; the blocks were checked above
                // and the LUTs are cut to `num_luts` here.
                unsafe {
                    avx512::fastscan_lut_blocks(blocks, &lut_of(query)[..num_luts], out)
                };
            }
        }
        #[cfg(target_arch = "x86_64")]
        Backend::Avx2 { .. } => {
            for (query, out) in queries.iter().zip(outs) {
                #[allow(unsafe_code)]
                // SAFETY: `Avx2` proves AVX2; the blocks were checked above and the LUTs are cut to
                // `num_luts` here.
                unsafe {
                    avx2::fastscan_lut_blocks(blocks, &lut_of(query)[..num_luts], out)
                };
            }
        }
        Backend::Scalar => {
            for (query, out) in queries.iter().zip(outs) {
                for (block, out) in blocks.iter().zip(out) {
                    fastscan_lut_blocks_scalar(block, lut_of(query), out);
                }
            }
        }
    }
}

/// Accumulates 4-bit FastScan32 LUT lookups across 32-byte-aligned `packed_blocks`
/// and per-dimension `[u8; 16]` lookup tables `luts` into `out_u32` (overwriting `out_u32`).
///
/// # Panics
/// Panics if `luts.len()` is odd or `packed_blocks.len() != luts.len() / 2`.
pub fn fastscan32_lut_blocks(
    packed_blocks: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 32],
) {
    fastscan_accumulate(
        [packed_blocks],
        &[luts],
        |luts| luts,
        std::slice::from_mut(out_u32),
    );
}

/// Accumulates 4-bit FastScan64 LUT lookups across two 32-byte-aligned block slices (`blocks_lo` for
/// lanes `0..32`, `blocks_hi` for lanes `32..64`) into `out_u32` (overwriting `out_u32`).
///
/// # Panics
/// Panics if `luts.len()` is odd or either block slice length differs from `luts.len() / 2`.
pub fn fastscan64_lut_blocks(
    blocks_lo: &[AlignedBlock32],
    blocks_hi: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 64],
) {
    let (halves, _) = out_u32.as_chunks_mut::<32>();
    fastscan_accumulate([blocks_lo, blocks_hi], &[luts], |luts| luts, halves);
}

/// Scores a batch of `M` queries simultaneously against one `AlignedBlock32` slice.
///
/// # Panics
/// Panics if `out_u32.len() != luts.len()` or any LUT slice length differs from
/// `packed_blocks.len() * 2`.
pub fn fastscan32_lut_blocks_batch(
    packed_blocks: &[AlignedBlock32],
    luts: &[&[[u8; 16]]],
    out_u32: &mut [[u32; 32]],
) {
    fastscan_accumulate([packed_blocks], luts, |luts| luts, out_u32);
}
