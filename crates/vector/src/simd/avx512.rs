//! x86_64 AVX-512F / AVX-512BW / AVX-512VNNI vector distance, scoring, and FastScan LUT kernels.

#![deny(unsafe_op_in_unsafe_fn)]

use std::arch::x86_64::{
    __m128i, __m256i, __m512, __m512i, _mm_loadu_si128, _mm256_add_epi16, _mm256_and_si256,
    _mm256_load_si256, _mm256_loadu_si256, _mm256_set_m128i, _mm256_set1_epi8,
    _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_srli_epi16, _mm256_storeu_si256,
    _mm256_unpackhi_epi8, _mm256_unpacklo_epi8, _mm512_add_epi16, _mm512_add_epi32, _mm512_add_ps,
    _mm512_and_si512, _mm512_broadcast_i32x4, _mm512_castsi256_si512, _mm512_castsi512_si256,
    _mm512_cvtepi8_epi16, _mm512_cvtepu16_epi32, _mm512_dpbusd_epi32, _mm512_extracti64x4_epi64,
    _mm512_fmadd_ps, _mm512_inserti64x4, _mm512_loadu_ps, _mm512_loadu_si512, _mm512_madd_epi16,
    _mm512_reduce_add_epi32, _mm512_reduce_add_ps, _mm512_set1_epi8, _mm512_setzero_ps,
    _mm512_setzero_si512, _mm512_shuffle_epi8, _mm512_srli_epi16, _mm512_sub_ps,
    _mm512_unpackhi_epi8, _mm512_unpacklo_epi8, _mm512_xor_si512,
};

use super::scalar::{dot_f32_scalar, dot_i8_scalar, finish_cosine_distance, l2_squared_f32_scalar};
use crate::fastscan::AlignedBlock32;

// SAFETY: `ap` and `bp` must be valid to read 16 `f32` elements from `offset`.
#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
unsafe fn load_f32x16_pair(ap: *const f32, bp: *const f32, offset: usize) -> (__m512, __m512) {
    // SAFETY: Caller guarantees 16 `f32` elements are readable at `offset` in both pointers.
    unsafe {
        (
            _mm512_loadu_ps(ap.add(offset)),
            _mm512_loadu_ps(bp.add(offset)),
        )
    }
}

// SAFETY: Requires `avx512f,avx512bw` CPU features.
#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
fn broadcast_pair_lut(p0: __m128i, p1: __m128i) -> __m512i {
    _mm512_inserti64x4::<1>(
        _mm512_castsi256_si512(_mm256_set_m128i(p0, p0)),
        _mm256_set_m128i(p1, p1),
    )
}

// SAFETY: Requires `avx512f,avx512bw` CPU features.
#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
fn fastscan_step_u16(
    lut512_lo: __m512i,
    lut512_hi: __m512i,
    codes: __m512i,
    acc16: &mut [__m512i; 2],
) {
    let mask_0f = _mm512_set1_epi8(0x0F);
    let zero = _mm512_setzero_si512();
    let res_lo = _mm512_shuffle_epi8(lut512_lo, _mm512_and_si512(codes, mask_0f));
    let res_hi = _mm512_shuffle_epi8(
        lut512_hi,
        _mm512_and_si512(_mm512_srli_epi16::<4>(codes), mask_0f),
    );
    acc16[0] = _mm512_add_epi16(acc16[0], _mm512_unpacklo_epi8(res_lo, zero));
    acc16[0] = _mm512_add_epi16(acc16[0], _mm512_unpacklo_epi8(res_hi, zero));
    acc16[1] = _mm512_add_epi16(acc16[1], _mm512_unpackhi_epi8(res_lo, zero));
    acc16[1] = _mm512_add_epi16(acc16[1], _mm512_unpackhi_epi8(res_hi, zero));
}

// SAFETY: `ptr` must point to a valid 16-byte `[u8; 16]` LUT.
#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
unsafe fn load_lut128(luts: &[[u8; 16]], idx: usize) -> __m128i {
    // SAFETY: Caller guarantees `idx < luts.len()`.
    unsafe { _mm_loadu_si128(luts.get_unchecked(idx).as_ptr().cast::<__m128i>()) }
}

// SAFETY: Requires `avx512f` CPU feature.
#[target_feature(enable = "avx512f")]
#[inline]
fn flush_u16_halves_to_u32(acc16: __m512i, lo32: &mut __m512i, hi32: &mut __m512i) {
    *lo32 = _mm512_add_epi32(*lo32, _mm512_cvtepu16_epi32(_mm512_castsi512_si256(acc16)));
    *hi32 = _mm512_add_epi32(
        *hi32,
        _mm512_cvtepu16_epi32(_mm512_extracti64x4_epi64::<1>(acc16)),
    );
}

// SAFETY: `dst` must have at least 32 `u32` elements writable.
#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
unsafe fn store_u32x32_lanes(dst: *mut u32, acc_0_7_16_23: __m512i, acc_8_15_24_31: __m512i) {
    // SAFETY: Caller guarantees 32 `u32` elements (`128` bytes) are writable from `dst`.
    unsafe {
        _mm256_storeu_si256(dst.cast::<__m256i>(), _mm512_castsi512_si256(acc_0_7_16_23));
        _mm256_storeu_si256(
            dst.add(8).cast::<__m256i>(),
            _mm512_castsi512_si256(acc_8_15_24_31),
        );
        _mm256_storeu_si256(
            dst.add(16).cast::<__m256i>(),
            _mm512_extracti64x4_epi64::<1>(acc_0_7_16_23),
        );
        _mm256_storeu_si256(
            dst.add(24).cast::<__m256i>(),
            _mm512_extracti64x4_epi64::<1>(acc_8_15_24_31),
        );
    }
}

// SAFETY: Requires `avx512f,avx512bw` CPU features and `a.len() == b.len()`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(super) unsafe fn l2_squared_f32_avx512(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len();
    let (ap, bp) = (a.as_ptr(), b.as_ptr());
    let mut offset = 0usize;
    let mut acc0 = _mm512_setzero_ps();
    let mut acc1 = _mm512_setzero_ps();

    while offset + 32 <= len {
        // SAFETY: `offset + 32 <= len` keeps all four 16-lane unaligned loads in bounds.
        let (a0, b0) = unsafe { load_f32x16_pair(ap, bp, offset) };
        // SAFETY: `offset + 32 <= len` keeps the upper 16-lane unaligned loads in bounds.
        let (a1, b1) = unsafe { load_f32x16_pair(ap, bp, offset + 16) };
        let (d0, d1) = (_mm512_sub_ps(a0, b0), _mm512_sub_ps(a1, b1));
        acc0 = _mm512_fmadd_ps(d0, d0, acc0);
        acc1 = _mm512_fmadd_ps(d1, d1, acc1);
        offset += 32;
    }
    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps both 16-lane unaligned loads in bounds.
        let (a0, b0) = unsafe { load_f32x16_pair(ap, bp, offset) };
        let d0 = _mm512_sub_ps(a0, b0);
        acc0 = _mm512_fmadd_ps(d0, d0, acc0);
        offset += 16;
    }
    let mut sum = _mm512_reduce_add_ps(_mm512_add_ps(acc0, acc1));
    if offset < len {
        sum += l2_squared_f32_scalar(&a[offset..], &b[offset..]);
    }
    sum
}

// SAFETY: Requires `avx512f,avx512bw` CPU features and `a.len() == b.len()`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(super) unsafe fn dot_f32_avx512(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len();
    let (ap, bp) = (a.as_ptr(), b.as_ptr());
    let mut offset = 0usize;
    let mut acc0 = _mm512_setzero_ps();
    let mut acc1 = _mm512_setzero_ps();

    while offset + 32 <= len {
        // SAFETY: `offset + 32 <= len` keeps all four 16-lane unaligned loads in bounds.
        let (a0, b0) = unsafe { load_f32x16_pair(ap, bp, offset) };
        // SAFETY: `offset + 32 <= len` keeps the upper 16-lane unaligned loads in bounds.
        let (a1, b1) = unsafe { load_f32x16_pair(ap, bp, offset + 16) };
        acc0 = _mm512_fmadd_ps(a0, b0, acc0);
        acc1 = _mm512_fmadd_ps(a1, b1, acc1);
        offset += 32;
    }
    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps both 16-lane unaligned loads in bounds.
        let (a0, b0) = unsafe { load_f32x16_pair(ap, bp, offset) };
        acc0 = _mm512_fmadd_ps(a0, b0, acc0);
        offset += 16;
    }
    let mut sum = _mm512_reduce_add_ps(_mm512_add_ps(acc0, acc1));
    if offset < len {
        sum += dot_f32_scalar(&a[offset..], &b[offset..]);
    }
    sum
}

// SAFETY: Requires `avx512f,avx512bw` CPU features and `a.len() == b.len()`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(super) unsafe fn cosine_parts_f32_avx512(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
    let len = a.len();
    let (ap, bp) = (a.as_ptr(), b.as_ptr());
    let mut offset = 0usize;
    let mut dot_acc = _mm512_setzero_ps();
    let mut na_acc = _mm512_setzero_ps();
    let mut nb_acc = _mm512_setzero_ps();

    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps both 16-lane unaligned loads in bounds.
        let (va, vb) = unsafe { load_f32x16_pair(ap, bp, offset) };
        dot_acc = _mm512_fmadd_ps(va, vb, dot_acc);
        na_acc = _mm512_fmadd_ps(va, va, na_acc);
        nb_acc = _mm512_fmadd_ps(vb, vb, nb_acc);
        offset += 16;
    }
    let mut dot = _mm512_reduce_add_ps(dot_acc);
    let mut na = _mm512_reduce_add_ps(na_acc);
    let mut nb = _mm512_reduce_add_ps(nb_acc);
    for (&x, &y) in a[offset..].iter().zip(b[offset..].iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    (dot, na, nb)
}

// SAFETY: Requires `avx512f,avx512bw` CPU features and `a.len() == b.len()`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(super) unsafe fn cosine_distance_f32_avx512(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() {
        return 1.0;
    }
    // SAFETY: Caller guaranteed `avx512f,avx512bw` and `a.len() == b.len()`.
    let (dot, na, nb) = unsafe { cosine_parts_f32_avx512(a, b) };
    finish_cosine_distance(dot, na, nb)
}

// SAFETY: Requires `avx512f,avx512bw,avx512vnni` CPU features and `a.len() == b.len()`.
#[target_feature(enable = "avx512f,avx512bw,avx512vnni")]
pub(super) unsafe fn dot_i8_avx512_vnni(a: &[i8], b: &[i8]) -> i32 {
    let len = a.len();
    let (ap, bp) = (a.as_ptr(), b.as_ptr());
    let mut offset = 0usize;
    let sign_bit = _mm512_set1_epi8(i8::MIN);
    let ones = _mm512_set1_epi8(1);
    let mut acc = _mm512_setzero_si512();
    let mut sum_b = _mm512_setzero_si512();

    // Map signed `a` (`i8`) to unsigned `a + 128` via `^ 0x80` so `_mm512_dpbusd_epi32`
    // accumulates `(a + 128) * b` in `i32` without `i16` saturation, then subtract `128 * sum(b)`.
    while offset + 64 <= len {
        // SAFETY: `offset + 64 <= len` keeps both 64-byte unaligned loads in bounds.
        let (va, vb) = unsafe {
            (
                _mm512_loadu_si512(ap.add(offset).cast::<__m512i>()),
                _mm512_loadu_si512(bp.add(offset).cast::<__m512i>()),
            )
        };
        acc = _mm512_dpbusd_epi32(acc, _mm512_xor_si512(va, sign_bit), vb);
        sum_b = _mm512_dpbusd_epi32(sum_b, ones, vb);
        offset += 64;
    }

    let mut sum =
        _mm512_reduce_add_epi32(acc).wrapping_sub(_mm512_reduce_add_epi32(sum_b).wrapping_mul(128));

    if offset + 32 <= len {
        // SAFETY: `offset + 32 <= len` keeps both 32-byte unaligned loads in bounds.
        let (va256, vb256) = unsafe {
            (
                _mm256_loadu_si256(ap.add(offset).cast::<__m256i>()),
                _mm256_loadu_si256(bp.add(offset).cast::<__m256i>()),
            )
        };
        let prod = _mm512_madd_epi16(_mm512_cvtepi8_epi16(va256), _mm512_cvtepi8_epi16(vb256));
        sum = sum.wrapping_add(_mm512_reduce_add_epi32(prod));
        offset += 32;
    }

    if offset < len {
        sum = sum.wrapping_add(dot_i8_scalar(&a[offset..], &b[offset..]));
    }
    sum
}

// SAFETY: Requires `avx512f,avx512bw` CPU features and `a.len() == b.len()`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(super) unsafe fn dot_i8_avx512_bw(a: &[i8], b: &[i8]) -> i32 {
    let len = a.len();
    let (ap, bp) = (a.as_ptr(), b.as_ptr());
    let mut offset = 0usize;
    let mut acc = _mm512_setzero_si512();

    while offset + 32 <= len {
        // SAFETY: `offset + 32 <= len` keeps both 32-byte unaligned loads in bounds.
        let (va256, vb256) = unsafe {
            (
                _mm256_loadu_si256(ap.add(offset).cast::<__m256i>()),
                _mm256_loadu_si256(bp.add(offset).cast::<__m256i>()),
            )
        };
        acc = _mm512_add_epi32(
            acc,
            _mm512_madd_epi16(_mm512_cvtepi8_epi16(va256), _mm512_cvtepi8_epi16(vb256)),
        );
        offset += 32;
    }

    let mut sum = _mm512_reduce_add_epi32(acc);
    if offset < len {
        sum = sum.wrapping_add(dot_i8_scalar(&a[offset..], &b[offset..]));
    }
    sum
}

// SAFETY: Requires `avx512f,avx512bw`, even `luts.len()`, and `packed_blocks.len() == luts.len() / 2`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(super) unsafe fn fastscan32_lut_blocks_avx512(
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
    let mut acc_0_7_16_23 = _mm512_setzero_si512();
    let mut acc_8_15_24_31 = _mm512_setzero_si512();

    let even_pairs = num_pairs & !1;
    let mut pair_idx = 0usize;
    while pair_idx < even_pairs {
        // 128 two-pair steps = at most 256 additions of `u8` (max 65280 <= 65535) per `u16` lane.
        let chunk_end = (pair_idx + 256).min(even_pairs);
        let mut acc16 = [_mm512_setzero_si512(); 2];

        while pair_idx < chunk_end {
            // SAFETY: `pair_idx + 2 <= num_pairs`, so 64 code bytes and 4 LUT entries are in bounds.
            let (codes, l0_lo, l0_hi, l1_lo, l1_hi) = unsafe {
                (
                    _mm512_loadu_si512(code_ptr.add(pair_idx * 32).cast::<__m512i>()),
                    load_lut128(luts, 2 * pair_idx),
                    load_lut128(luts, 2 * pair_idx + 1),
                    load_lut128(luts, 2 * pair_idx + 2),
                    load_lut128(luts, 2 * pair_idx + 3),
                )
            };
            let lut512_lo = broadcast_pair_lut(l0_lo, l1_lo);
            let lut512_hi = broadcast_pair_lut(l0_hi, l1_hi);
            fastscan_step_u16(lut512_lo, lut512_hi, codes, &mut acc16);
            pair_idx += 2;
        }

        let lo_p0 = _mm512_cvtepu16_epi32(_mm512_castsi512_si256(acc16[0]));
        let lo_p1 = _mm512_cvtepu16_epi32(_mm512_extracti64x4_epi64::<1>(acc16[0]));
        let hi_p0 = _mm512_cvtepu16_epi32(_mm512_castsi512_si256(acc16[1]));
        let hi_p1 = _mm512_cvtepu16_epi32(_mm512_extracti64x4_epi64::<1>(acc16[1]));
        acc_0_7_16_23 = _mm512_add_epi32(acc_0_7_16_23, _mm512_add_epi32(lo_p0, lo_p1));
        acc_8_15_24_31 = _mm512_add_epi32(acc_8_15_24_31, _mm512_add_epi32(hi_p0, hi_p1));
    }

    if pair_idx < num_pairs {
        // SAFETY: `AlignedBlock32` is 32-byte aligned and `pair_idx < num_pairs` leaves one valid
        // 32-byte pair and two LUT tables.
        let (codes, lut128_lo, lut128_hi) = unsafe {
            (
                _mm256_load_si256(code_ptr.add(pair_idx * 32).cast::<__m256i>()),
                load_lut128(luts, 2 * pair_idx),
                load_lut128(luts, 2 * pair_idx + 1),
            )
        };
        let mask256_0f = _mm256_set1_epi8(0x0F);
        let zero256 = _mm256_setzero_si256();
        let res_lo = _mm256_shuffle_epi8(
            _mm256_set_m128i(lut128_lo, lut128_lo),
            _mm256_and_si256(codes, mask256_0f),
        );
        let res_hi = _mm256_shuffle_epi8(
            _mm256_set_m128i(lut128_hi, lut128_hi),
            _mm256_and_si256(_mm256_srli_epi16::<4>(codes), mask256_0f),
        );
        let lo16 = _mm256_add_epi16(
            _mm256_unpacklo_epi8(res_lo, zero256),
            _mm256_unpacklo_epi8(res_hi, zero256),
        );
        let hi16 = _mm256_add_epi16(
            _mm256_unpackhi_epi8(res_lo, zero256),
            _mm256_unpackhi_epi8(res_hi, zero256),
        );
        acc_0_7_16_23 = _mm512_add_epi32(acc_0_7_16_23, _mm512_cvtepu16_epi32(lo16));
        acc_8_15_24_31 = _mm512_add_epi32(acc_8_15_24_31, _mm512_cvtepu16_epi32(hi16));
    }

    // SAFETY: `out_u32` has 32 `u32` elements writable.
    unsafe { store_u32x32_lanes(out_u32.as_mut_ptr(), acc_0_7_16_23, acc_8_15_24_31) };
}

// SAFETY: Requires `avx512f,avx512bw`, even `luts.len()`, and `blocks_lo.len() == blocks_hi.len() == luts.len() / 2`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(super) unsafe fn fastscan64_lut_blocks_avx512(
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
    let (lo_ptr, hi_ptr) = (
        blocks_lo.as_ptr().cast::<u8>(),
        blocks_hi.as_ptr().cast::<u8>(),
    );
    debug_assert_eq!(lo_ptr.align_offset(32), 0);
    debug_assert_eq!(hi_ptr.align_offset(32), 0);
    let mut acc_0_7_16_23 = _mm512_setzero_si512();
    let mut acc_8_15_24_31 = _mm512_setzero_si512();
    let mut acc_32_39_48_55 = _mm512_setzero_si512();
    let mut acc_40_47_56_63 = _mm512_setzero_si512();

    let mut pair_idx = 0usize;
    while pair_idx < num_pairs {
        let chunk_end = (pair_idx + 128).min(num_pairs);
        let mut acc16 = [_mm512_setzero_si512(); 2];

        while pair_idx < chunk_end {
            // SAFETY: Both `blocks_lo` and `blocks_hi` are 32-byte aligned slices of
            // `num_pairs * 32` bytes, `pair_idx < num_pairs`, and both LUTs are in bounds.
            let (codes, lut128_lo, lut128_hi) = unsafe {
                let c0 = _mm256_load_si256(lo_ptr.add(pair_idx * 32).cast::<__m256i>());
                let c1 = _mm256_load_si256(hi_ptr.add(pair_idx * 32).cast::<__m256i>());
                (
                    _mm512_inserti64x4::<1>(_mm512_castsi256_si512(c0), c1),
                    load_lut128(luts, 2 * pair_idx),
                    load_lut128(luts, 2 * pair_idx + 1),
                )
            };
            fastscan_step_u16(
                _mm512_broadcast_i32x4(lut128_lo),
                _mm512_broadcast_i32x4(lut128_hi),
                codes,
                &mut acc16,
            );
            pair_idx += 1;
        }

        flush_u16_halves_to_u32(acc16[0], &mut acc_0_7_16_23, &mut acc_32_39_48_55);
        flush_u16_halves_to_u32(acc16[1], &mut acc_8_15_24_31, &mut acc_40_47_56_63);
    }

    let out_ptr = out_u32.as_mut_ptr();
    // SAFETY: `out_u32` has 64 `u32` elements writable (32 in `0..32`, 32 in `32..64`).
    unsafe {
        store_u32x32_lanes(out_ptr, acc_0_7_16_23, acc_8_15_24_31);
        store_u32x32_lanes(out_ptr.add(32), acc_32_39_48_55, acc_40_47_56_63);
    }
}
