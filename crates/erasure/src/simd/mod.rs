//! SIMD-accelerated `GF(2^8)` slice kernels with scalar fallback.
//!
//! This is the ONLY module in `crates/erasure` permitted to use `unsafe`.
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

use crate::galois::gf_mul_table;
use scalar::xor_slices_scalar;

/// Computes `dst[i] ^= src[i]` for every byte in `dst` and `src`.
///
/// # Panics
/// Panics if `dst.len() != src.len()`.
pub(crate) fn xor_slices(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len(), "xor_slices length mismatch");
    if dst.is_empty() {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                neon::xor_slices(dst, src);
            }
            return;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                avx2::xor_slices_avx2(dst, src);
            }
            return;
        }
        if std::arch::is_x86_feature_detected!("sse2") {
            #[allow(unsafe_code)]
            // SAFETY: SSE2 support was verified via `is_x86_feature_detected!("sse2")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                avx2::xor_slices_sse2(dst, src);
            }
            return;
        }
    }

    xor_slices_scalar(dst, src);
}

/// Computes `dst[i] ^= gf_mul(src[i], coeff)` for every byte in `dst` and `src`.
///
/// Fast-paths `coeff == 0` (no-op) and `coeff == 1` (pure SIMD XOR).
///
/// # Panics
/// Panics if `dst.len() != src.len()`.
pub(crate) fn gf_mul_add(dst: &mut [u8], src: &[u8], coeff: u8) {
    assert_eq!(dst.len(), src.len(), "gf_mul_add length mismatch");
    if dst.is_empty() || coeff == 0 {
        return;
    }
    if coeff == 1 {
        xor_slices(dst, src);
        return;
    }

    let (lo, hi) = gf_mul_table(coeff);

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                neon::gf_mul_add(dst, src, &lo, &hi);
            }
            return;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                avx2::gf_mul_add_avx2(dst, src, &lo, &hi);
            }
            return;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            #[allow(unsafe_code)]
            // SAFETY: SSSE3 support was verified via `is_x86_feature_detected!("ssse3")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                avx2::gf_mul_add_ssse3(dst, src, &lo, &hi);
            }
            return;
        }
    }

    scalar::gf_mul_add_table_scalar(dst, src, &lo, &hi);
}

/// Computes `dst[i] = gf_mul(src[i], coeff)` for every byte in `dst` and `src`.
///
/// Fast-paths `coeff == 0` (zero-fill) and `coeff == 1` (memcpy).
///
/// # Panics
/// Panics if `dst.len() != src.len()`.
pub(crate) fn gf_mul_slice(dst: &mut [u8], src: &[u8], coeff: u8) {
    assert_eq!(dst.len(), src.len(), "gf_mul_slice length mismatch");
    if dst.is_empty() {
        return;
    }
    if coeff == 0 {
        dst.fill(0);
        return;
    }
    if coeff == 1 {
        dst.copy_from_slice(src);
        return;
    }

    let (lo, hi) = gf_mul_table(coeff);

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                neon::gf_mul_slice(dst, src, &lo, &hi);
            }
            return;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            #[allow(unsafe_code)]
            // SAFETY: AVX2 support was verified via `is_x86_feature_detected!("avx2")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                avx2::gf_mul_slice_avx2(dst, src, &lo, &hi);
            }
            return;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            #[allow(unsafe_code)]
            // SAFETY: SSSE3 support was verified via `is_x86_feature_detected!("ssse3")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                avx2::gf_mul_slice_ssse3(dst, src, &lo, &hi);
            }
            return;
        }
    }

    scalar::gf_mul_slice_table_scalar(dst, src, &lo, &hi);
}
