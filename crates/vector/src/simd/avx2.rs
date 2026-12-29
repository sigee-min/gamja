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
pub(super) unsafe fn l2_squared_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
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
        let d0 = _mm256_sub_ps(a0, b0);
        let d1 = _mm256_sub_ps(a1, b1);
        acc0 = _mm256_fmadd_ps(d0, d0, acc0);
        acc1 = _mm256_fmadd_ps(d1, d1, acc1);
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
        let d0 = _mm256_sub_ps(a0, b0);
        acc0 = _mm256_fmadd_ps(d0, d0, acc0);
        offset += 8;
    }
    // SAFETY: AVX2 is active in this `target_feature` function.
    let mut sum = unsafe { hsum_ps(_mm256_add_ps(acc0, acc1)) };
    if offset < len {
        sum += l2_squared_f32_scalar(&a[offset..], &b[offset..]);
    }
    sum
}

#[target_feature(enable = "avx2,fma")]
pub(super) unsafe fn dot_f32_avx2(a: &[f32], b: &[f32]) -> f32 {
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
        acc0 = _mm256_fmadd_ps(a0, b0, acc0);
        acc1 = _mm256_fmadd_ps(a1, b1, acc1);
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
        acc0 = _mm256_fmadd_ps(a0, b0, acc0);
        offset += 8;
    }
    // SAFETY: AVX2 is active in this `target_feature` function.
    let mut sum = unsafe { hsum_ps(_mm256_add_ps(acc0, acc1)) };
    if offset < len {
        sum += dot_f32_scalar(&a[offset..], &b[offset..]);
    }
    sum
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

#[target_feature(enable = "avx2")]
pub(super) unsafe fn fastscan32_lut_blocks_avx2(
    packed_blocks: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 32],
) {
    assert_eq!(luts.len() % 2, 0, "fastscan32 luts len must be even");
    let num_pairs = luts.len() / 2;
    assert_eq!(
        packed_blocks.len(),
        num_pairs,
        "fastscan32 packed_blocks length mismatch"
    );
    let code_ptr = packed_blocks.as_ptr().cast::<u8>();
    debug_assert_eq!(code_ptr.align_offset(32), 0);
    let mask_0f = _mm256_set1_epi8(0x0F);
    let zero = _mm256_setzero_si256();
    let mut acc32 = [_mm256_setzero_si256(); 4];

    let mut pair_idx = 0usize;
    while pair_idx < num_pairs {
        let chunk_end = (pair_idx + 128).min(num_pairs);
        let mut acc_lo16 = _mm256_setzero_si256();
        let mut acc_hi16 = _mm256_setzero_si256();

        while pair_idx < chunk_end {
            // SAFETY: `AlignedBlock32` is 32-byte aligned and 32 bytes in size, `pair_idx < num_pairs`,
            // and `luts[2 * pair_idx]` / `luts[2 * pair_idx + 1]` are 16-byte arrays within bounds.
            let (codes, lut128_lo, lut128_hi) = unsafe {
                (
                    _mm256_load_si256(code_ptr.add(pair_idx * 32).cast::<__m256i>()),
                    _mm_loadu_si128(luts.get_unchecked(2 * pair_idx).as_ptr().cast::<__m128i>()),
                    _mm_loadu_si128(
                        luts.get_unchecked(2 * pair_idx + 1)
                            .as_ptr()
                            .cast::<__m128i>(),
                    ),
                )
            };
            let lut256_lo = _mm256_set_m128i(lut128_lo, lut128_lo);
            let lut256_hi = _mm256_set_m128i(lut128_hi, lut128_hi);
            fastscan_step_u16_avx2(
                lut256_lo,
                lut256_hi,
                codes,
                mask_0f,
                zero,
                &mut acc_lo16,
                &mut acc_hi16,
            );
            pair_idx += 1;
        }

        flush_u16_to_u32_avx2(&mut acc32, acc_lo16, acc_hi16);
    }

    let out_ptr = out_u32.as_mut_ptr();
    for (i, acc) in acc32.into_iter().enumerate() {
        // SAFETY: `out_u32` has 32 `u32` elements (`128` bytes) and `i < 4`.
        unsafe { _mm256_storeu_si256(out_ptr.add(i * 8).cast::<__m256i>(), acc) };
    }
}

// SAFETY: Requires `avx2`.
#[target_feature(enable = "avx2")]
#[inline]
fn flush_u16_to_u32_avx2(acc32: &mut [__m256i], acc_lo16: __m256i, acc_hi16: __m256i) {
    acc32[0] = _mm256_add_epi32(
        acc32[0],
        _mm256_cvtepu16_epi32(_mm256_castsi256_si128(acc_lo16)),
    );
    acc32[1] = _mm256_add_epi32(
        acc32[1],
        _mm256_cvtepu16_epi32(_mm256_castsi256_si128(acc_hi16)),
    );
    acc32[2] = _mm256_add_epi32(
        acc32[2],
        _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(acc_lo16)),
    );
    acc32[3] = _mm256_add_epi32(
        acc32[3],
        _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(acc_hi16)),
    );
}

// SAFETY: Requires `avx2`.
#[target_feature(enable = "avx2")]
#[inline]
fn fastscan_step_u16_avx2(
    lut256_lo: __m256i,
    lut256_hi: __m256i,
    codes: __m256i,
    mask_0f: __m256i,
    zero: __m256i,
    acc_lo16: &mut __m256i,
    acc_hi16: &mut __m256i,
) {
    let res_lo = _mm256_shuffle_epi8(lut256_lo, _mm256_and_si256(codes, mask_0f));
    let res_hi = _mm256_shuffle_epi8(
        lut256_hi,
        _mm256_and_si256(_mm256_srli_epi16::<4>(codes), mask_0f),
    );
    *acc_lo16 = _mm256_add_epi16(*acc_lo16, _mm256_unpacklo_epi8(res_lo, zero));
    *acc_lo16 = _mm256_add_epi16(*acc_lo16, _mm256_unpacklo_epi8(res_hi, zero));
    *acc_hi16 = _mm256_add_epi16(*acc_hi16, _mm256_unpackhi_epi8(res_lo, zero));
    *acc_hi16 = _mm256_add_epi16(*acc_hi16, _mm256_unpackhi_epi8(res_hi, zero));
}

// SAFETY: Requires `avx2`, even `luts.len()`, and `blocks_lo.len() == blocks_hi.len() == luts.len() / 2`.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn fastscan64_lut_blocks_avx2(
    blocks_lo: &[AlignedBlock32],
    blocks_hi: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 64],
) {
    assert_eq!(luts.len() % 2, 0, "fastscan64 luts len must be even");
    let num_pairs = luts.len() / 2;
    assert_eq!(
        blocks_lo.len(),
        num_pairs,
        "fastscan64 blocks_lo length mismatch"
    );
    assert_eq!(
        blocks_hi.len(),
        num_pairs,
        "fastscan64 blocks_hi length mismatch"
    );
    let lo_ptr = blocks_lo.as_ptr().cast::<u8>();
    let hi_ptr = blocks_hi.as_ptr().cast::<u8>();
    debug_assert_eq!(lo_ptr.align_offset(32), 0);
    debug_assert_eq!(hi_ptr.align_offset(32), 0);
    let mask_0f = _mm256_set1_epi8(0x0F);
    let zero = _mm256_setzero_si256();
    let mut acc32 = [_mm256_setzero_si256(); 8];

    let mut pair_idx = 0usize;
    while pair_idx < num_pairs {
        let chunk_end = (pair_idx + 128).min(num_pairs);
        let mut acc_lo16_a = _mm256_setzero_si256();
        let mut acc_hi16_a = _mm256_setzero_si256();
        let mut acc_lo16_b = _mm256_setzero_si256();
        let mut acc_hi16_b = _mm256_setzero_si256();

        while pair_idx < chunk_end {
            // SAFETY: Both `blocks_lo` and `blocks_hi` are 32-byte aligned slices of
            // `num_pairs * 32` bytes, `pair_idx < num_pairs`, and both LUTs are in bounds.
            let (codes_a, codes_b, lut128_lo, lut128_hi) = unsafe {
                (
                    _mm256_load_si256(lo_ptr.add(pair_idx * 32).cast::<__m256i>()),
                    _mm256_load_si256(hi_ptr.add(pair_idx * 32).cast::<__m256i>()),
                    _mm_loadu_si128(luts.get_unchecked(2 * pair_idx).as_ptr().cast::<__m128i>()),
                    _mm_loadu_si128(
                        luts.get_unchecked(2 * pair_idx + 1)
                            .as_ptr()
                            .cast::<__m128i>(),
                    ),
                )
            };
            let lut256_lo = _mm256_set_m128i(lut128_lo, lut128_lo);
            let lut256_hi = _mm256_set_m128i(lut128_hi, lut128_hi);
            fastscan_step_u16_avx2(
                lut256_lo,
                lut256_hi,
                codes_a,
                mask_0f,
                zero,
                &mut acc_lo16_a,
                &mut acc_hi16_a,
            );
            fastscan_step_u16_avx2(
                lut256_lo,
                lut256_hi,
                codes_b,
                mask_0f,
                zero,
                &mut acc_lo16_b,
                &mut acc_hi16_b,
            );
            pair_idx += 1;
        }

        flush_u16_to_u32_avx2(&mut acc32[..4], acc_lo16_a, acc_hi16_a);
        flush_u16_to_u32_avx2(&mut acc32[4..], acc_lo16_b, acc_hi16_b);
    }

    let out_ptr = out_u32.as_mut_ptr();
    for (i, acc) in acc32.into_iter().enumerate() {
        // SAFETY: `out_u32` has 64 `u32` elements (`256` bytes) and `i < 8`.
        unsafe { _mm256_storeu_si256(out_ptr.add(i * 8).cast::<__m256i>(), acc) };
    }
}
