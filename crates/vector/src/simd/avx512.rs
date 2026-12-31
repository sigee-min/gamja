//! x86_64 AVX-512F / AVX-512BW / AVX-512VNNI vector distance, scoring, and FastScan LUT kernels.

#![deny(unsafe_op_in_unsafe_fn)]

use std::arch::x86_64::{
    __m128i, __m256i, __m512, __m512i, _mm_loadu_si128, _mm_setzero_si128, _mm256_load_si256,
    _mm256_loadu_si256, _mm256_set_m128i, _mm256_setzero_si256, _mm256_storeu_si256,
    _mm512_add_epi16, _mm512_add_epi32, _mm512_add_ps, _mm512_and_si512, _mm512_castsi256_si512,
    _mm512_castsi512_si256, _mm512_cvtepi8_epi16, _mm512_cvtepu16_epi32, _mm512_dpbusd_epi32,
    _mm512_extracti64x4_epi64, _mm512_fmadd_ps, _mm512_inserti64x4, _mm512_loadu_ps,
    _mm512_loadu_si512, _mm512_madd_epi16, _mm512_reduce_add_epi32, _mm512_reduce_add_ps,
    _mm512_set1_epi8, _mm512_setzero_ps, _mm512_setzero_si512, _mm512_shuffle_epi8,
    _mm512_srli_epi16, _mm512_sub_ps, _mm512_unpackhi_epi8, _mm512_unpacklo_epi8, _mm512_xor_si512,
};

use super::scalar::{dot_f32_scalar, dot_i8_scalar, l2_squared_f32_scalar};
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

/// One code block with its low and high nibble LUT; fills one 256-bit half of a 512-bit step.
type HalfStep = (__m256i, __m128i, __m128i);

// SAFETY: Requires `avx512f,avx512bw`, `pair_idx < blocks.len()` and `luts.len() == 2 * blocks.len()`.
#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
unsafe fn load_half_step(
    blocks: &[AlignedBlock32],
    luts: &[[u8; 16]],
    pair_idx: usize,
) -> HalfStep {
    // SAFETY: The caller keeps all three indices in bounds. `AlignedBlock32` is 32 bytes long and
    // 32-byte aligned, and a LUT has 16 bytes.
    unsafe {
        let block = blocks.get_unchecked(pair_idx);
        let lut_ptr = luts.get_unchecked(2 * pair_idx..2 * pair_idx + 2).as_ptr();
        (
            _mm256_load_si256(std::ptr::from_ref(block).cast::<__m256i>()),
            _mm_loadu_si128(lut_ptr.cast::<__m128i>()),
            _mm_loadu_si128(lut_ptr.add(1).cast::<__m128i>()),
        )
    }
}

#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
fn fastscan_step(acc16: &mut [__m512i; 2], low: HalfStep, high: HalfStep) {
    let join = |low, high| _mm512_inserti64x4::<1>(_mm512_castsi256_si512(low), high);
    let mask_0f = _mm512_set1_epi8(0x0F);
    let zero = _mm512_setzero_si512();
    let codes = join(low.0, high.0);
    let lut_lo = join(
        _mm256_set_m128i(low.1, low.1),
        _mm256_set_m128i(high.1, high.1),
    );
    let lut_hi = join(
        _mm256_set_m128i(low.2, low.2),
        _mm256_set_m128i(high.2, high.2),
    );
    let lo = _mm512_and_si512(codes, mask_0f);
    let hi = _mm512_and_si512(_mm512_srli_epi16::<4>(codes), mask_0f);
    for sums in [
        _mm512_shuffle_epi8(lut_lo, lo),
        _mm512_shuffle_epi8(lut_hi, hi),
    ] {
        acc16[0] = _mm512_add_epi16(acc16[0], _mm512_unpacklo_epi8(sums, zero));
        acc16[1] = _mm512_add_epi16(acc16[1], _mm512_unpackhi_epi8(sums, zero));
    }
}

/// Widens `acc16` and adds its low half to the first and its high half to the last block slice.
#[target_feature(enable = "avx512f,avx512bw")]
#[inline]
fn fastscan_widen<const B: usize>(acc32: &mut [[__m512i; 2]; B], acc16: [__m512i; 2]) {
    for (i, sums) in acc16.into_iter().enumerate() {
        let low = _mm512_cvtepu16_epi32(_mm512_castsi512_si256(sums));
        let high = _mm512_cvtepu16_epi32(_mm512_extracti64x4_epi64::<1>(sums));
        acc32[0][i] = _mm512_add_epi32(acc32[0][i], low);
        acc32[B - 1][i] = _mm512_add_epi32(acc32[B - 1][i], high);
    }
}

/// Accumulates one LUT set over one or two block slices.
///
/// A 512-bit step covers two adjacent pairs of a single slice or the same pair of two slices.
// SAFETY: Requires `avx512f,avx512bw`, equally long `blocks` and `luts.len() == 2 * blocks[b].len()`.
#[target_feature(enable = "avx512f,avx512bw")]
pub(super) unsafe fn fastscan_lut_blocks<const B: usize>(
    blocks: [&[AlignedBlock32]; B],
    luts: &[[u8; 16]],
    out: &mut [[u32; 32]; B],
) {
    const { assert!(B == 1 || B == 2) };
    let num_pairs = blocks[0].len();
    debug_assert!(blocks.iter().all(|block| block.len() == num_pairs));
    debug_assert_eq!(luts.len(), 2 * num_pairs);
    let step_pairs = 2 / B;
    let full_pairs = num_pairs - num_pairs % step_pairs;
    let zero = _mm512_setzero_si512();
    let mut acc32 = [[zero; 2]; B];

    let mut pair_idx = 0usize;
    while pair_idx < full_pairs {
        // 128 steps = 256 additions of `u8` (max 65280 <= 65535) per `u16` lane.
        let chunk_end = (pair_idx + 128 * step_pairs).min(full_pairs);
        let mut acc16 = [zero; 2];
        while pair_idx < chunk_end {
            // SAFETY: `pair_idx + step_pairs <= num_pairs`, the length of both slices.
            let (low, high) = unsafe {
                (
                    load_half_step(blocks[0], luts, pair_idx),
                    load_half_step(blocks[B - 1], luts, pair_idx + step_pairs - 1),
                )
            };
            fastscan_step(&mut acc16, low, high);
            pair_idx += step_pairs;
        }
        fastscan_widen(&mut acc32, acc16);
    }
    if pair_idx < num_pairs {
        // Only a single slice of odd length gets here; the empty half adds zeros.
        // SAFETY: `pair_idx < num_pairs`.
        let low = unsafe { load_half_step(blocks[0], luts, pair_idx) };
        let high = (
            _mm256_setzero_si256(),
            _mm_setzero_si128(),
            _mm_setzero_si128(),
        );
        let mut acc16 = [zero; 2];
        fastscan_step(&mut acc16, low, high);
        fastscan_widen(&mut acc32, acc16);
    }

    for (out, [even, odd]) in out.iter_mut().zip(acc32) {
        // Unpacking works per 128-bit part: `even` holds lanes 0..8 and 16..24, `odd` the others.
        let eights = [
            _mm512_castsi512_si256(even),
            _mm512_castsi512_si256(odd),
            _mm512_extracti64x4_epi64::<1>(even),
            _mm512_extracti64x4_epi64::<1>(odd),
        ];
        let out_ptr = out.as_mut_ptr();
        for (i, sums) in eights.into_iter().enumerate() {
            // SAFETY: `i < 4` and `out` has 32 `u32` elements.
            unsafe { _mm256_storeu_si256(out_ptr.add(8 * i).cast::<__m256i>(), sums) };
        }
    }
}
