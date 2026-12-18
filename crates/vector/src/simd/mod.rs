//! SIMD-accelerated vector distance and integer/binary scoring kernels with scalar fallback.
//!
//! This is the ONLY module in `crates/vector` permitted to use `unsafe`.
//! Every `unsafe` block is gated behind explicit target/feature checks and
//! documented with a `// SAFETY:` proof.

#![deny(unsafe_op_in_unsafe_fn)]

mod batch;
mod scalar;

pub use batch::fastscan32_lut_blocks_batch;

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
mod neon;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod avx2;

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
mod avx512;

use crate::fastscan::AlignedBlock32;

pub(crate) use scalar::finish_cosine_distance;
use scalar::{
    cosine_distance_f16_scalar, dot_f16_scalar, dot_i8_scalar, fastscan64_lut_blocks_scalar,
    hamming_binary_scalar, l2_squared_f16_scalar,
};
pub use scalar::{cosine_distance_f32_scalar, dot_f32_scalar, l2_squared_f32_scalar};
use scalar::{fastscan32_lut_scalar, fastscan64_lut_scalar};

/// Computes squared L2 distance `sum((a[i] - b[i])^2)` between `a` and `b`.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn l2_squared_f32(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len(), "l2_squared_f32 length mismatch");
    if a.is_empty() {
        return 0.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::l2_squared_f32(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F and AVX-512BW were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx512::l2_squared_f32_avx512(a, b) };
        }
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 and FMA support were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::l2_squared_f32_avx2(a, b) };
        }
    }

    l2_squared_f32_scalar(a, b)
}

/// Computes inner product `sum(a[i] * b[i])` between `a` and `b`.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len(), "dot_f32 length mismatch");
    if a.is_empty() {
        return 0.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::dot_f32(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F and AVX-512BW were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx512::dot_f32_avx512(a, b) };
        }
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 and FMA support were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::dot_f32_avx2(a, b) };
        }
    }

    dot_f32_scalar(a, b)
}

/// Computes cosine distance `1.0 - cosine_similarity(a, b)`, returning `1.0` for zero norms.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn cosine_distance_f32(a: &[f32], b: &[f32]) -> f32 {
    assert_eq!(a.len(), b.len(), "cosine_distance_f32 length mismatch");
    if a.is_empty() {
        return 1.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            let (dot, na, nb) = unsafe { neon::cosine_parts_f32(a, b) };
            return finish_cosine_distance(dot, na, nb);
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F and AVX-512BW were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx512::cosine_distance_f32_avx512(a, b) };
        }
        if std::arch::is_x86_feature_detected!("avx2") && std::arch::is_x86_feature_detected!("fma")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 and FMA support were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            let (dot, na, nb) = unsafe { avx2::cosine_parts_f32_avx2(a, b) };
            return finish_cosine_distance(dot, na, nb);
        }
    }

    cosine_distance_f32_scalar(a, b)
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

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("dotprod") {
            #[allow(unsafe_code)]
            // SAFETY: ARM `dotprod` (and NEON) support was verified via
            // `is_aarch64_feature_detected!("dotprod")`, and `a.len() == b.len()`.
            return unsafe { neon::dot_i8_dotprod(a, b) };
        }
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::dot_i8(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vnni")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F, AVX-512BW, and AVX-512VNNI were verified via
            // `is_x86_feature_detected!`, and `a.len() == b.len()` was asserted above.
            return unsafe { avx512::dot_i8_avx512_vnni(a, b) };
        }
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F and AVX-512BW were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx512::dot_i8_avx512_bw(a, b) };
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::dot_i8_avx2(a, b) };
        }
    }

    dot_i8_scalar(a, b)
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

/// Computes `f32` inner product `sum(f16_to_f32(a[i]) * f16_to_f32(b[i]))` over raw IEEE-754 `f16` bits.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn dot_f16(a: &[u16], b: &[u16]) -> f32 {
    assert_eq!(a.len(), b.len(), "dot_f16 length mismatch");
    if a.is_empty() {
        return 0.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("fp16") {
            #[allow(unsafe_code)]
            // SAFETY: ARM `fp16` support was verified via `is_aarch64_feature_detected!("fp16")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::dot_f16_fp16(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F and AVX-512BW were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx512::dot_f16_avx512(a, b) };
        }
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
            && std::arch::is_x86_feature_detected!("f16c")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2, FMA, and F16C were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::dot_f16_avx2_f16c(a, b) };
        }
    }

    dot_f16_scalar(a, b)
}

/// Computes squared L2 distance over raw IEEE-754 `f16` bit slices, accumulated in `f32`.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn l2_squared_f16(a: &[u16], b: &[u16]) -> f32 {
    assert_eq!(a.len(), b.len(), "l2_squared_f16 length mismatch");
    if a.is_empty() {
        return 0.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("fp16") {
            #[allow(unsafe_code)]
            // SAFETY: ARM `fp16` support was verified via `is_aarch64_feature_detected!("fp16")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::l2_squared_f16_fp16(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F and AVX-512BW were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx512::l2_squared_f16_avx512(a, b) };
        }
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
            && std::arch::is_x86_feature_detected!("f16c")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2, FMA, and F16C were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::l2_squared_f16_avx2_f16c(a, b) };
        }
    }

    l2_squared_f16_scalar(a, b)
}

/// Computes cosine distance `1.0 - cosine_similarity(a, b)` over raw IEEE-754 `f16` bit slices.
///
/// # Panics
/// Panics if `a.len() != b.len()`.
pub fn cosine_distance_f16(a: &[u16], b: &[u16]) -> f32 {
    assert_eq!(a.len(), b.len(), "cosine_distance_f16 length mismatch");
    if a.is_empty() {
        return 1.0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("fp16") {
            #[allow(unsafe_code)]
            // SAFETY: ARM `fp16` support was verified via `is_aarch64_feature_detected!("fp16")`,
            // and `a.len() == b.len()` was asserted above.
            let (dot, na, nb) = unsafe { neon::cosine_parts_f16_fp16(a, b) };
            return finish_cosine_distance(dot, na, nb);
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F and AVX-512BW were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx512::cosine_distance_f16_avx512(a, b) };
        }
        if std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("fma")
            && std::arch::is_x86_feature_detected!("f16c")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX2, FMA, and F16C were verified via `is_x86_feature_detected!`,
            // and `a.len() == b.len()` was asserted above.
            let (dot, na, nb) = unsafe { avx2::cosine_parts_f16_avx2_f16c(a, b) };
            return finish_cosine_distance(dot, na, nb);
        }
    }

    cosine_distance_f16_scalar(a, b)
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

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { neon::hamming_binary(a, b) };
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `a.len() == b.len()` was asserted above.
            return unsafe { avx2::hamming_binary_avx2(a, b) };
        }
    }

    hamming_binary_scalar(a, b)
}

#[inline]
fn validate_fastscan_luts(luts_len: usize, op: &str) -> usize {
    assert_eq!(
        luts_len % 2,
        0,
        "{op} requires even number of LUT dimensions"
    );
    luts_len / 2
}

/// Accumulates 4-bit FastScan32 LUT lookups across `packed_codes` (transposed 32-vector block)
/// and per-dimension `[u8; 16]` lookup tables `luts` into `out_u32` (overwriting `out_u32`).
///
/// # Panics
/// Panics if `luts.len()` is odd or `packed_codes.len() != (luts.len() / 2) * 32`.
pub fn fastscan32_accumulate(packed_codes: &[u8], luts: &[[u8; 16]], out_u32: &mut [u32; 32]) {
    let num_pairs = validate_fastscan_luts(luts.len(), "fastscan32_accumulate");
    assert_eq!(
        packed_codes.len(),
        num_pairs * 32,
        "fastscan32_accumulate packed_codes length mismatch"
    );
    if num_pairs == 0 {
        out_u32.fill(0);
        return;
    }

    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        #[allow(unsafe_code)]
        // SAFETY: NEON verified; `luts.len()` is even and `packed_codes.len() == num_pairs * 32`.
        unsafe {
            neon::fastscan32_lut_neon(packed_codes, luts, out_u32)
        };
        return;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F+BW verified; `luts.len()` is even and `packed_codes.len() == num_pairs * 32`.
            unsafe {
                avx512::fastscan32_lut_avx512(packed_codes, luts, out_u32)
            };
            return;
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 verified; `luts.len()` is even and `packed_codes.len() == num_pairs * 32`.
            unsafe {
                avx2::fastscan32_lut_avx2(packed_codes, luts, out_u32)
            };
            return;
        }
    }

    fastscan32_lut_scalar(packed_codes, luts, out_u32);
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
    batch::fastscan32_lut_blocks_with_backend(
        batch::FastScan32Backend::detect(),
        packed_blocks,
        luts,
        out_u32,
    );
}

/// Accumulates 4-bit FastScan64 LUT lookups across 64 vectors per pair (`32` bytes low + `32` bytes high)
/// and per-dimension `[u8; 16]` lookup tables `luts` into `out_u32` (overwriting `out_u32`).
///
/// # Panics
/// Panics if `luts.len()` is odd or `packed_codes.len() != (luts.len() / 2) * 64`.
pub fn fastscan64_accumulate(packed_codes: &[u8], luts: &[[u8; 16]], out_u32: &mut [u32; 64]) {
    let num_pairs = validate_fastscan_luts(luts.len(), "fastscan64_accumulate");
    assert_eq!(
        packed_codes.len(),
        num_pairs * 64,
        "fastscan64_accumulate packed_codes length mismatch"
    );
    if num_pairs == 0 {
        out_u32.fill(0);
        return;
    }

    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        #[allow(unsafe_code)]
        // SAFETY: NEON verified; `luts.len()` is even and `packed_codes.len() == num_pairs * 64`.
        unsafe {
            neon::fastscan64_lut_neon(packed_codes, luts, out_u32)
        };
        return;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F+BW verified; `luts.len()` is even and `packed_codes.len() == num_pairs * 64`.
            unsafe {
                avx512::fastscan64_lut_avx512(packed_codes, luts, out_u32)
            };
            return;
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 verified; `luts.len()` is even and `packed_codes.len() == num_pairs * 64`.
            unsafe {
                avx2::fastscan64_lut_avx2(packed_codes, luts, out_u32)
            };
            return;
        }
    }

    fastscan64_lut_scalar(packed_codes, luts, out_u32);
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
    let num_pairs = validate_fastscan_luts(luts.len(), "fastscan64_lut_blocks");
    assert_eq!(
        blocks_lo.len(),
        num_pairs,
        "fastscan64_lut_blocks blocks_lo length mismatch"
    );
    assert_eq!(
        blocks_hi.len(),
        num_pairs,
        "fastscan64_lut_blocks blocks_hi length mismatch"
    );
    if num_pairs == 0 {
        out_u32.fill(0);
        return;
    }

    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("neon") {
        #[allow(unsafe_code)]
        // SAFETY: NEON verified; `luts.len()` is even and both block slices have length `num_pairs`.
        unsafe {
            neon::fastscan64_lut_blocks_neon(blocks_lo, blocks_hi, luts, out_u32)
        };
        return;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
        {
            #[allow(unsafe_code)]
            // SAFETY: AVX-512F+BW verified; `luts.len()` is even and both block slices have length `num_pairs`.
            unsafe {
                avx512::fastscan64_lut_blocks_avx512(blocks_lo, blocks_hi, luts, out_u32)
            };
            return;
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 verified; `luts.len()` is even and both block slices have length `num_pairs`.
            unsafe {
                avx2::fastscan64_lut_blocks_avx2(blocks_lo, blocks_hi, luts, out_u32)
            };
            return;
        }
    }

    fastscan64_lut_blocks_scalar(blocks_lo, blocks_hi, luts, out_u32);
}
