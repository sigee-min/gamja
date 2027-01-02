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

/// [`gf_mul_store`] mode computing `dst[i] = gf_mul(src[i], coeff)`; never reads `dst`.
pub(crate) const OVERWRITE: bool = false;
/// [`gf_mul_store`] mode computing `dst[i] ^= gf_mul(src[i], coeff)`.
pub(crate) const ACCUMULATE: bool = true;

/// Multiplies `src` by `coeff` into `dst`, in the mode chosen at compile time.
///
/// `coeff == 0` zero-fills or leaves `dst` alone; `coeff == 1` copies or XORs.
///
/// # Panics
/// Panics if `dst.len() != src.len()`.
pub(crate) fn gf_mul_store<const XOR_DST: bool>(dst: &mut [u8], src: &[u8], coeff: u8) {
    assert_eq!(dst.len(), src.len(), "gf_mul_store length mismatch");
    if dst.is_empty() {
        return;
    }
    match (coeff, XOR_DST) {
        (0, true) => return,
        (0, false) => return dst.fill(0),
        (1, true) => return xor_slices(dst, src),
        (1, false) => return dst.copy_from_slice(src),
        _ => {}
    }

    let (lo, hi) = gf_mul_table(coeff);

    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            #[allow(unsafe_code)]
            // SAFETY: NEON support was verified via `is_aarch64_feature_detected!("neon")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                neon::gf_mul_store::<XOR_DST>(dst, src, &lo, &hi);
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
                avx2::gf_mul_store_avx2::<XOR_DST>(dst, src, &lo, &hi);
            }
            return;
        }
        if std::arch::is_x86_feature_detected!("ssse3") {
            #[allow(unsafe_code)]
            // SAFETY: SSSE3 support was verified via `is_x86_feature_detected!("ssse3")`,
            // and `dst.len() == src.len()` was asserted above.
            unsafe {
                avx2::gf_mul_store_ssse3::<XOR_DST>(dst, src, &lo, &hi);
            }
            return;
        }
    }

    scalar::gf_mul_store_scalar::<XOR_DST>(dst, src, &lo, &hi);
}

#[cfg(test)]
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use crate::galois::gf_mul;

    type Kernel = fn(&mut [u8], &[u8], u8);

    /// The dispatch, and every backend this CPU supports called directly.
    fn kernels<const MODE: bool>() -> Vec<(&'static str, Kernel)> {
        let mut found: Vec<(&'static str, Kernel)> = vec![("dispatch", gf_mul_store::<MODE>)];
        found.push(("scalar", |dst, src, coeff| {
            let (lo, hi) = gf_mul_table(coeff);
            scalar::gf_mul_store_scalar::<MODE>(dst, src, &lo, &hi);
        }));
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("neon") {
            found.push(("neon", |dst, src, coeff| {
                let (lo, hi) = gf_mul_table(coeff);
                // SAFETY: listed only after the NEON check; the rows pass equal lengths.
                unsafe { neon::gf_mul_store::<MODE>(dst, src, &lo, &hi) }
            }));
        }
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("avx2") {
            found.push(("avx2", |dst, src, coeff| {
                let (lo, hi) = gf_mul_table(coeff);
                // SAFETY: listed only after the AVX2 check; the rows pass equal lengths.
                unsafe { avx2::gf_mul_store_avx2::<MODE>(dst, src, &lo, &hi) }
            }));
        }
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("ssse3") {
            found.push(("ssse3", |dst, src, coeff| {
                let (lo, hi) = gf_mul_table(coeff);
                // SAFETY: listed only after the SSSE3 check; the rows pass equal lengths.
                unsafe { avx2::gf_mul_store_ssse3::<MODE>(dst, src, &lo, &hi) }
            }));
        }
        found
    }

    fn check_mode<const MODE: bool>(mode: &str) {
        let src: Vec<u8> = (0..160usize).map(|i| (i * 151 + 29) as u8).collect();
        let old: Vec<u8> = (0..160usize).map(|i| (i * 2 + 1) as u8).collect();
        for (name, kernel) in kernels::<MODE>() {
            println!("{mode}: ran {name}");
            for len in [
                0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 95, 96, 97, 113, 129,
            ] {
                for (d, s) in [(16, 0), (1, 3), (7, 16)] {
                    for coeff in 0..=255u8 {
                        let (mut got, mut want) = (old.clone(), old.clone());
                        for i in 0..len {
                            let keep = if MODE { old[d + i] } else { 0 };
                            want[d + i] = keep ^ gf_mul(src[s + i], coeff);
                        }
                        kernel(&mut got[d..d + len], &src[s..s + len], coeff);
                        assert_eq!(
                            got, want,
                            "{mode} {name} len={len} at={d},{s} coeff={coeff}"
                        );
                    }
                }
            }
        }
        for (d, s, coeff) in [(0, 1, 0), (1, 0, 0), (16, 17, 1), (17, 16, 2)] {
            let call = || gf_mul_store::<MODE>(&mut vec![1; d], &src[..s], coeff);
            assert!(std::panic::catch_unwind(call).is_err(), "{mode} {d}!={s}");
        }
    }

    #[test]
    fn multiplication_matches_byte_arithmetic_in_both_modes() {
        check_mode::<OVERWRITE>("overwrite");
        check_mode::<ACCUMULATE>("accumulate");
    }
}
