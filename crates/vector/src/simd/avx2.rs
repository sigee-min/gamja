//! x86_64 AVX2/FMA vector distance, scoring, and FastScan LUT kernels.

#![deny(unsafe_op_in_unsafe_fn)]

use std::arch::x86_64::{
    __m128i, __m256, __m256i, _mm_add_epi32, _mm_add_epi64, _mm_add_ps, _mm_cvtsi128_si32,
    _mm_cvtsi128_si64, _mm_cvtss_f32, _mm_extract_epi64, _mm_hadd_ps, _mm_loadu_si128,
    _mm_shuffle_epi32, _mm_unpackhi_epi64, _mm256_add_epi8, _mm256_add_epi16, _mm256_add_epi32,
    _mm256_add_epi64, _mm256_add_ps, _mm256_and_si256, _mm256_castps256_ps128,
    _mm256_castsi256_si128, _mm256_cvtepi8_epi16, _mm256_cvtepu16_epi32, _mm256_extractf128_ps,
    _mm256_extracti128_si256, _mm256_fmadd_ps, _mm256_load_si256, _mm256_loadu_ps,
    _mm256_loadu_si256, _mm256_madd_epi16, _mm256_sad_epu8, _mm256_set_m128i, _mm256_set1_epi8,
    _mm256_setr_epi8, _mm256_setzero_ps, _mm256_setzero_si256, _mm256_shuffle_epi8,
    _mm256_srli_epi16, _mm256_storeu_si256, _mm256_sub_ps, _mm256_unpackhi_epi8,
    _mm256_unpacklo_epi8, _mm256_xor_si256,
};

use super::scalar::{dot_f32_scalar, dot_i8_scalar, hamming_binary_scalar, l2_squared_f32_scalar};
use crate::fastscan::AlignedBlock32;

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn hsum_ps(v: __m256) -> f32 {
    let hi = _mm256_extractf128_ps::<1>(v);
    let lo = _mm256_castps256_ps128(v);
    let s = _mm_add_ps(lo, hi);
    let s = _mm_hadd_ps(s, s);
    let s = _mm_hadd_ps(s, s);
    _mm_cvtss_f32(s)
}

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn hsum_epi32(v: __m256i) -> i32 {
    let hi = _mm256_extracti128_si256::<1>(v);
    let lo = _mm256_castsi256_si128(v);
    let s128 = _mm_add_epi32(lo, hi);
    let hi64 = _mm_unpackhi_epi64(s128, s128);
    let s64 = _mm_add_epi32(s128, hi64);
    let hi32 = _mm_shuffle_epi32::<1>(s64);
    let s32 = _mm_add_epi32(s64, hi32);
    _mm_cvtsi128_si32(s32)
}

#[target_feature(enable = "avx2,fma")]
#[inline]
fn fma_step<const SQUARED_DIFF: bool>(a: __m256, b: __m256, acc: __m256) -> __m256 {
    if SQUARED_DIFF {
        let d = _mm256_sub_ps(a, b);
        _mm256_fmadd_ps(d, d, acc)
    } else {
        _mm256_fmadd_ps(a, b, acc)
    }
}

#[target_feature(enable = "avx2,fma")]
#[inline]
unsafe fn reduce_f32_avx2<const SQUARED_DIFF: bool>(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut acc0 = _mm256_setzero_ps();
    let mut acc1 = _mm256_setzero_ps();

    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps all 8-lane unaligned loads in bounds.
        let (a0, a1, b0, b1) = unsafe {
            (
                _mm256_loadu_ps(ap.add(offset)),
                _mm256_loadu_ps(ap.add(offset + 8)),
                _mm256_loadu_ps(bp.add(offset)),
                _mm256_loadu_ps(bp.add(offset + 8)),
            )
        };
        acc0 = fma_step::<SQUARED_DIFF>(a0, b0, acc0);
        acc1 = fma_step::<SQUARED_DIFF>(a1, b1, acc1);
        offset += 16;
    }
    while offset + 8 <= len {
        // SAFETY: `offset + 8 <= len` keeps the 8-lane unaligned loads in bounds.
        let (a0, b0) = unsafe {
            (
                _mm256_loadu_ps(ap.add(offset)),
                _mm256_loadu_ps(bp.add(offset)),
            )
        };
        acc0 = fma_step::<SQUARED_DIFF>(a0, b0, acc0);
        offset += 8;
    }
    // SAFETY: AVX2 is active in this `target_feature` function.
    let mut sum = unsafe { hsum_ps(_mm256_add_ps(acc0, acc1)) };
    if offset < len {
        sum += if SQUARED_DIFF {
            l2_squared_f32_scalar(&a[offset..], &b[offset..])
        } else {
            dot_f32_scalar(&a[offset..], &b[offset..])
        };
    }
    sum
}

#[target_feature(enable = "avx2,fma")]
pub(super) unsafe fn l2_squared_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
    // SAFETY: Caller guarantees AVX2, FMA, and equal slice lengths.
    unsafe { reduce_f32_avx2::<true>(a, b) }
}

#[target_feature(enable = "avx2,fma")]
pub(super) unsafe fn dot_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
    // SAFETY: Caller guarantees AVX2, FMA, and equal slice lengths.
    unsafe { reduce_f32_avx2::<false>(a, b) }
}

#[target_feature(enable = "avx2,fma")]
pub(super) unsafe fn cosine_parts_f32_avx2(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut dot_acc = _mm256_setzero_ps();
    let mut na_acc = _mm256_setzero_ps();
    let mut nb_acc = _mm256_setzero_ps();

    while offset + 8 <= len {
        // SAFETY: `offset + 8 <= len` keeps both 8-lane unaligned loads in bounds.
        let (va, vb) = unsafe {
            (
                _mm256_loadu_ps(ap.add(offset)),
                _mm256_loadu_ps(bp.add(offset)),
            )
        };
        dot_acc = _mm256_fmadd_ps(va, vb, dot_acc);
        na_acc = _mm256_fmadd_ps(va, va, na_acc);
        nb_acc = _mm256_fmadd_ps(vb, vb, nb_acc);
        offset += 8;
    }
    // SAFETY: AVX2 is active in this `target_feature` function.
    let mut dot = unsafe { hsum_ps(dot_acc) };
    // SAFETY: AVX2 is active in this `target_feature` function.
    let mut na = unsafe { hsum_ps(na_acc) };
    // SAFETY: AVX2 is active in this `target_feature` function.
    let mut nb = unsafe { hsum_ps(nb_acc) };
    for (&x, &y) in a[offset..].iter().zip(b[offset..].iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    (dot, na, nb)
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn dot_i8_avx2(a: &[i8], b: &[i8]) -> i32 {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut acc = _mm256_setzero_si256();

    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps both 16-byte unaligned loads in bounds.
        let (va128, vb128) = unsafe {
            (
                _mm_loadu_si128(ap.add(offset).cast::<__m128i>()),
                _mm_loadu_si128(bp.add(offset).cast::<__m128i>()),
            )
        };
        let va16 = _mm256_cvtepi8_epi16(va128);
        let vb16 = _mm256_cvtepi8_epi16(vb128);
        acc = _mm256_add_epi32(acc, _mm256_madd_epi16(va16, vb16));
        offset += 16;
    }
    // SAFETY: AVX2 is active in this `target_feature` function.
    let mut sum = unsafe { hsum_epi32(acc) };
    if offset < len {
        sum += dot_i8_scalar(&a[offset..], &b[offset..]);
    }
    sum
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn hamming_binary_avx2(a: &[u8], b: &[u8]) -> u32 {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut acc = _mm256_setzero_si256();
    let zero = _mm256_setzero_si256();
    let mask_0f = _mm256_set1_epi8(0x0F);
    let lut = _mm256_setr_epi8(
        0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4, 0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3,
        3, 4,
    );

    while offset + 32 <= len {
        // SAFETY: `offset + 32 <= len` keeps both 32-byte unaligned loads in bounds.
        let (va, vb) = unsafe {
            (
                _mm256_loadu_si256(ap.add(offset).cast::<__m256i>()),
                _mm256_loadu_si256(bp.add(offset).cast::<__m256i>()),
            )
        };
        let x = _mm256_xor_si256(va, vb);
        let lo = _mm256_and_si256(x, mask_0f);
        let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(x), mask_0f);
        let pop = _mm256_add_epi8(_mm256_shuffle_epi8(lut, lo), _mm256_shuffle_epi8(lut, hi));
        acc = _mm256_add_epi64(acc, _mm256_sad_epu8(pop, zero));
        offset += 32;
    }
    let hi = _mm256_extracti128_si256::<1>(acc);
    let lo = _mm256_castsi256_si128(acc);
    let s128 = _mm_add_epi64(lo, hi);
    let mut total = (_mm_cvtsi128_si64(s128) as u64 + _mm_extract_epi64::<1>(s128) as u64) as u32;
    if offset < len {
        total += hamming_binary_scalar(&a[offset..], &b[offset..]);
    }
    total
}

/// Accumulates one LUT set over `B` block slices, loading each LUT once for all slices.
// SAFETY: Requires `avx2`, equally long `blocks` and `luts.len() == 2 * blocks[b].len()`.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn fastscan_lut_blocks<const B: usize>(
    blocks: [&[AlignedBlock32]; B],
    luts: &[[u8; 16]],
    out: &mut [[u32; 32]; B],
) {
    let num_pairs = blocks[0].len();
    debug_assert!(blocks.iter().all(|block| block.len() == num_pairs));
    debug_assert_eq!(luts.len(), 2 * num_pairs);
    let mask_0f = _mm256_set1_epi8(0x0F);
    let zero = _mm256_setzero_si256();
    let mut acc32 = [[zero; 4]; B];

    let mut pair_idx = 0usize;
    while pair_idx < num_pairs {
        // 128 pairs = 256 additions of `u8` (max 65280 <= 65535) per `u16` lane.
        let chunk_end = (pair_idx + 128).min(num_pairs);
        let mut acc16 = [[zero; 2]; B];

        while pair_idx < chunk_end {
            // SAFETY: `2 * pair_idx + 1 < 2 * num_pairs == luts.len()` and a LUT has 16 bytes.
            let (lut_lo, lut_hi) = unsafe {
                let lut_ptr = luts.get_unchecked(2 * pair_idx..2 * pair_idx + 2).as_ptr();
                (
                    _mm_loadu_si128(lut_ptr.cast::<__m128i>()),
                    _mm_loadu_si128(lut_ptr.add(1).cast::<__m128i>()),
                )
            };
            let lut_lo = _mm256_set_m128i(lut_lo, lut_lo);
            let lut_hi = _mm256_set_m128i(lut_hi, lut_hi);
            for b in 0..B {
                // SAFETY: `pair_idx < num_pairs == blocks[b].len()` and `AlignedBlock32` is
                // 32 bytes long and 32-byte aligned.
                let codes = unsafe {
                    let block = blocks[b].get_unchecked(pair_idx);
                    _mm256_load_si256(std::ptr::from_ref(block).cast::<__m256i>())
                };
                let lo = _mm256_and_si256(codes, mask_0f);
                let hi = _mm256_and_si256(_mm256_srli_epi16::<4>(codes), mask_0f);
                let acc = &mut acc16[b];
                for sums in [
                    _mm256_shuffle_epi8(lut_lo, lo),
                    _mm256_shuffle_epi8(lut_hi, hi),
                ] {
                    acc[0] = _mm256_add_epi16(acc[0], _mm256_unpacklo_epi8(sums, zero));
                    acc[1] = _mm256_add_epi16(acc[1], _mm256_unpackhi_epi8(sums, zero));
                }
            }
            pair_idx += 1;
        }

        // Unpacking works per 128-bit half: the low halves hold lanes 0..16, the high 16..32.
        for (acc32, acc16) in acc32.iter_mut().zip(acc16) {
            for (i, sums) in acc16.into_iter().enumerate() {
                let lo = _mm256_cvtepu16_epi32(_mm256_castsi256_si128(sums));
                let hi = _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(sums));
                acc32[i] = _mm256_add_epi32(acc32[i], lo);
                acc32[i + 2] = _mm256_add_epi32(acc32[i + 2], hi);
            }
        }
    }

    for (out, acc32) in out.iter_mut().zip(acc32) {
        let out_ptr = out.as_mut_ptr();
        for (i, sums) in acc32.into_iter().enumerate() {
            // SAFETY: `i < 4` and `out` has 32 `u32` elements.
            unsafe { _mm256_storeu_si256(out_ptr.add(8 * i).cast::<__m256i>(), sums) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avx2_dot_and_l2_match_scalar() {
        assert!(std::arch::is_x86_feature_detected!("avx2"));
        assert!(std::arch::is_x86_feature_detected!("fma"));
        let f = |n| f32::from(u8::try_from(n).unwrap_or(0)) * 0.25;
        let a: [f32; 67] = std::array::from_fn(|i| f((i * 17) % 23) - 2.75);
        let b: [f32; 67] = std::array::from_fn(|i| f((i * 13) % 19) - 2.25);
        for (o, n) in (0..4).flat_map(|o| [0, 1, 7, 8, 9, 15, 16, 17, 31, 33, 63].map(|n| (o, n))) {
            let (sa, sb) = (&a[o..o + n], &b[o..o + n]);
            // SAFETY: AVX2 and FMA were asserted above and slice lengths match.
            let (d, l) = unsafe { (dot_f32_avx2(sa, sb), l2_squared_f32_avx2(sa, sb)) };
            let (dr, lr) = (dot_f32_scalar(sa, sb), l2_squared_f32_scalar(sa, sb));
            assert!((d - dr).abs() <= 1e-5 * (1.0 + dr.abs()));
            assert!((l - lr).abs() <= 1e-5 * (1.0 + lr.abs()));
        }
    }
}
