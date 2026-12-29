//! AArch64 NEON / DotProd vector distance, scoring, and FastScan LUT kernels.

#![deny(unsafe_op_in_unsafe_fn)]

use std::arch::aarch64::{
    vaddq_f32, vaddq_s32, vaddvq_f32, vaddvq_s32, vaddvq_u32, vaddw_u8, vaddw_u16, vandq_u8,
    vcntq_u8, vdotq_s32, vdupq_n_f32, vdupq_n_s32, vdupq_n_u8, vdupq_n_u16, vdupq_n_u32, veorq_u8,
    vfmaq_f32, vget_high_s8, vget_high_u8, vget_high_u16, vget_low_s8, vget_low_u8, vget_low_u16,
    vld1q_f32, vld1q_s8, vld1q_u8, vmull_s8, vpadalq_s16, vpadalq_u16, vpaddlq_u8, vqtbl1q_u8,
    vshrq_n_u8, vst1q_u32, vsubq_f32,
};

use super::scalar::{dot_f32_scalar, dot_i8_scalar, hamming_binary_scalar, l2_squared_f32_scalar};
use crate::fastscan::AlignedBlock32;

#[target_feature(enable = "neon")]
pub(super) unsafe fn l2_squared_f32(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let mut acc2 = vdupq_n_f32(0.0);
    let mut acc3 = vdupq_n_f32(0.0);

    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps all four 4-lane loads in bounds.
        let (a0, a1, a2, a3, b0, b1, b2, b3) = unsafe {
            (
                vld1q_f32(ap.add(offset)),
                vld1q_f32(ap.add(offset + 4)),
                vld1q_f32(ap.add(offset + 8)),
                vld1q_f32(ap.add(offset + 12)),
                vld1q_f32(bp.add(offset)),
                vld1q_f32(bp.add(offset + 4)),
                vld1q_f32(bp.add(offset + 8)),
                vld1q_f32(bp.add(offset + 12)),
            )
        };
        let d0 = vsubq_f32(a0, b0);
        let d1 = vsubq_f32(a1, b1);
        let d2 = vsubq_f32(a2, b2);
        let d3 = vsubq_f32(a3, b3);
        acc0 = vfmaq_f32(acc0, d0, d0);
        acc1 = vfmaq_f32(acc1, d1, d1);
        acc2 = vfmaq_f32(acc2, d2, d2);
        acc3 = vfmaq_f32(acc3, d3, d3);
        offset += 16;
    }
    while offset + 4 <= len {
        // SAFETY: `offset + 4 <= len` keeps the 4-lane loads in bounds.
        let (a0, b0) = unsafe { (vld1q_f32(ap.add(offset)), vld1q_f32(bp.add(offset))) };
        let d0 = vsubq_f32(a0, b0);
        acc0 = vfmaq_f32(acc0, d0, d0);
        offset += 4;
    }
    let mut sum = vaddvq_f32(vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3)));
    if offset < len {
        sum += l2_squared_f32_scalar(&a[offset..], &b[offset..]);
    }
    sum
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn dot_f32(a: &[f32], b: &[f32]) -> f32 {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let mut acc2 = vdupq_n_f32(0.0);
    let mut acc3 = vdupq_n_f32(0.0);

    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps all four 4-lane loads in bounds.
        let (a0, a1, a2, a3, b0, b1, b2, b3) = unsafe {
            (
                vld1q_f32(ap.add(offset)),
                vld1q_f32(ap.add(offset + 4)),
                vld1q_f32(ap.add(offset + 8)),
                vld1q_f32(ap.add(offset + 12)),
                vld1q_f32(bp.add(offset)),
                vld1q_f32(bp.add(offset + 4)),
                vld1q_f32(bp.add(offset + 8)),
                vld1q_f32(bp.add(offset + 12)),
            )
        };
        acc0 = vfmaq_f32(acc0, a0, b0);
        acc1 = vfmaq_f32(acc1, a1, b1);
        acc2 = vfmaq_f32(acc2, a2, b2);
        acc3 = vfmaq_f32(acc3, a3, b3);
        offset += 16;
    }
    while offset + 4 <= len {
        // SAFETY: `offset + 4 <= len` keeps the 4-lane loads in bounds.
        let (a0, b0) = unsafe { (vld1q_f32(ap.add(offset)), vld1q_f32(bp.add(offset))) };
        acc0 = vfmaq_f32(acc0, a0, b0);
        offset += 4;
    }
    let mut sum = vaddvq_f32(vaddq_f32(vaddq_f32(acc0, acc1), vaddq_f32(acc2, acc3)));
    if offset < len {
        sum += dot_f32_scalar(&a[offset..], &b[offset..]);
    }
    sum
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn cosine_parts_f32(a: &[f32], b: &[f32]) -> (f32, f32, f32) {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut dot0 = vdupq_n_f32(0.0);
    let mut dot1 = vdupq_n_f32(0.0);
    let mut na0 = vdupq_n_f32(0.0);
    let mut na1 = vdupq_n_f32(0.0);
    let mut nb0 = vdupq_n_f32(0.0);
    let mut nb1 = vdupq_n_f32(0.0);

    while offset + 8 <= len {
        // SAFETY: `offset + 8 <= len` keeps all four 4-lane loads in bounds.
        let (a0, a1, b0, b1) = unsafe {
            (
                vld1q_f32(ap.add(offset)),
                vld1q_f32(ap.add(offset + 4)),
                vld1q_f32(bp.add(offset)),
                vld1q_f32(bp.add(offset + 4)),
            )
        };
        dot0 = vfmaq_f32(dot0, a0, b0);
        dot1 = vfmaq_f32(dot1, a1, b1);
        na0 = vfmaq_f32(na0, a0, a0);
        na1 = vfmaq_f32(na1, a1, a1);
        nb0 = vfmaq_f32(nb0, b0, b0);
        nb1 = vfmaq_f32(nb1, b1, b1);
        offset += 8;
    }
    while offset + 4 <= len {
        // SAFETY: `offset + 4 <= len` keeps both 4-lane loads in bounds.
        let (va, vb) = unsafe { (vld1q_f32(ap.add(offset)), vld1q_f32(bp.add(offset))) };
        dot0 = vfmaq_f32(dot0, va, vb);
        na0 = vfmaq_f32(na0, va, va);
        nb0 = vfmaq_f32(nb0, vb, vb);
        offset += 4;
    }
    let mut dot = vaddvq_f32(vaddq_f32(dot0, dot1));
    let mut na = vaddvq_f32(vaddq_f32(na0, na1));
    let mut nb = vaddvq_f32(vaddq_f32(nb0, nb1));
    for (&x, &y) in a[offset..].iter().zip(b[offset..].iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    (dot, na, nb)
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut acc = vdupq_n_s32(0);

    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps both 16-byte loads in bounds.
        let (va, vb) = unsafe { (vld1q_s8(ap.add(offset)), vld1q_s8(bp.add(offset))) };
        let p_lo = vmull_s8(vget_low_s8(va), vget_low_s8(vb));
        let p_hi = vmull_s8(vget_high_s8(va), vget_high_s8(vb));
        acc = vpadalq_s16(acc, p_lo);
        acc = vpadalq_s16(acc, p_hi);
        offset += 16;
    }
    let mut sum = vaddvq_s32(acc);
    if offset < len {
        sum += dot_i8_scalar(&a[offset..], &b[offset..]);
    }
    sum
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn hamming_binary(a: &[u8], b: &[u8]) -> u32 {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut acc = vdupq_n_u32(0);

    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps both 16-byte loads in bounds.
        let (va, vb) = unsafe { (vld1q_u8(ap.add(offset)), vld1q_u8(bp.add(offset))) };
        let bits = vcntq_u8(veorq_u8(va, vb));
        acc = vpadalq_u16(acc, vpaddlq_u8(bits));
        offset += 16;
    }
    let mut total = vaddvq_u32(acc);
    if offset < len {
        total += hamming_binary_scalar(&a[offset..], &b[offset..]);
    }
    total
}

#[target_feature(enable = "neon")]
pub(super) unsafe fn fastscan32_lut_blocks_neon(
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
    let mask_0f = vdupq_n_u8(0x0F);
    let mut acc32 = [vdupq_n_u32(0); 8];

    let mut pair_idx = 0usize;
    while pair_idx < num_pairs {
        let chunk_end = (pair_idx + 128).min(num_pairs);
        let mut acc16_0 = vdupq_n_u16(0);
        let mut acc16_1 = vdupq_n_u16(0);
        let mut acc16_2 = vdupq_n_u16(0);
        let mut acc16_3 = vdupq_n_u16(0);

        while pair_idx < chunk_end {
            // SAFETY: `pair_idx < num_pairs`, so `code_ptr.add(pair_idx * 32)` has 32 valid bytes
            // and `luts[2 * pair_idx]` / `luts[2 * pair_idx + 1]` are 16-byte arrays within bounds.
            let (c0, c1, lut_lo, lut_hi) = unsafe {
                (
                    vld1q_u8(code_ptr.add(pair_idx * 32)),
                    vld1q_u8(code_ptr.add(pair_idx * 32 + 16)),
                    vld1q_u8(luts.get_unchecked(2 * pair_idx).as_ptr()),
                    vld1q_u8(luts.get_unchecked(2 * pair_idx + 1).as_ptr()),
                )
            };
            let lo0 = vandq_u8(c0, mask_0f);
            let hi0 = vshrq_n_u8::<4>(c0);
            let lo1 = vandq_u8(c1, mask_0f);
            let hi1 = vshrq_n_u8::<4>(c1);

            let r_lo0 = vqtbl1q_u8(lut_lo, lo0);
            let r_hi0 = vqtbl1q_u8(lut_hi, hi0);
            let r_lo1 = vqtbl1q_u8(lut_lo, lo1);
            let r_hi1 = vqtbl1q_u8(lut_hi, hi1);

            acc16_0 = vaddw_u8(acc16_0, vget_low_u8(r_lo0));
            acc16_0 = vaddw_u8(acc16_0, vget_low_u8(r_hi0));
            acc16_1 = vaddw_u8(acc16_1, vget_high_u8(r_lo0));
            acc16_1 = vaddw_u8(acc16_1, vget_high_u8(r_hi0));
            acc16_2 = vaddw_u8(acc16_2, vget_low_u8(r_lo1));
            acc16_2 = vaddw_u8(acc16_2, vget_low_u8(r_hi1));
            acc16_3 = vaddw_u8(acc16_3, vget_high_u8(r_lo1));
            acc16_3 = vaddw_u8(acc16_3, vget_high_u8(r_hi1));

            pair_idx += 1;
        }

        acc32[0] = vaddw_u16(acc32[0], vget_low_u16(acc16_0));
        acc32[1] = vaddw_u16(acc32[1], vget_high_u16(acc16_0));
        acc32[2] = vaddw_u16(acc32[2], vget_low_u16(acc16_1));
        acc32[3] = vaddw_u16(acc32[3], vget_high_u16(acc16_1));
        acc32[4] = vaddw_u16(acc32[4], vget_low_u16(acc16_2));
        acc32[5] = vaddw_u16(acc32[5], vget_high_u16(acc16_2));
        acc32[6] = vaddw_u16(acc32[6], vget_low_u16(acc16_3));
        acc32[7] = vaddw_u16(acc32[7], vget_high_u16(acc16_3));
    }

    let out_ptr = out_u32.as_mut_ptr();
    for (i, acc) in acc32.into_iter().enumerate() {
        // SAFETY: `out_u32` has 32 `u32` elements and `i < 8`, so `out_ptr.add(i * 4)`
        // points to 4 valid `u32` elements inside `out_u32`.
        unsafe { vst1q_u32(out_ptr.add(i * 4), acc) };
    }
}

// SAFETY: Requires `neon,dotprod` CPU features and `a.len() == b.len()`.
#[target_feature(enable = "neon,dotprod")]
pub(super) unsafe fn dot_i8_dotprod(a: &[i8], b: &[i8]) -> i32 {
    let len = a.len();
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut offset = 0usize;
    let mut acc0 = vdupq_n_s32(0);
    let mut acc1 = vdupq_n_s32(0);

    while offset + 32 <= len {
        // SAFETY: `offset + 32 <= len` keeps all four 16-byte loads in bounds.
        let (a0, a1, b0, b1) = unsafe {
            (
                vld1q_s8(ap.add(offset)),
                vld1q_s8(ap.add(offset + 16)),
                vld1q_s8(bp.add(offset)),
                vld1q_s8(bp.add(offset + 16)),
            )
        };
        acc0 = vdotq_s32(acc0, a0, b0);
        acc1 = vdotq_s32(acc1, a1, b1);
        offset += 32;
    }
    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps both 16-byte loads in bounds.
        let (a0, b0) = unsafe { (vld1q_s8(ap.add(offset)), vld1q_s8(bp.add(offset))) };
        acc0 = vdotq_s32(acc0, a0, b0);
        offset += 16;
    }
    let mut sum = vaddvq_s32(vaddq_s32(acc0, acc1));
    if offset < len {
        sum += dot_i8_scalar(&a[offset..], &b[offset..]);
    }
    sum
}

// SAFETY: Requires `neon`, even `luts.len()`, and `blocks_lo.len() == blocks_hi.len() == luts.len() / 2`.
#[target_feature(enable = "neon")]
pub(super) unsafe fn fastscan64_lut_blocks_neon(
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
    let mask_0f = vdupq_n_u8(0x0F);
    let mut acc32 = [vdupq_n_u32(0); 16];

    let mut pair_idx = 0usize;
    while pair_idx < num_pairs {
        let chunk_end = (pair_idx + 128).min(num_pairs);
        let mut acc16 = [vdupq_n_u16(0); 8];

        while pair_idx < chunk_end {
            // SAFETY: `pair_idx < num_pairs`, so both 32-byte halves and both LUTs are in bounds.
            let (c0_a, c1_a, c0_b, c1_b, lut_lo, lut_hi) = unsafe {
                let pa = lo_ptr.add(pair_idx * 32);
                let pb = hi_ptr.add(pair_idx * 32);
                (
                    vld1q_u8(pa),
                    vld1q_u8(pa.add(16)),
                    vld1q_u8(pb),
                    vld1q_u8(pb.add(16)),
                    vld1q_u8(luts.get_unchecked(2 * pair_idx).as_ptr()),
                    vld1q_u8(luts.get_unchecked(2 * pair_idx + 1).as_ptr()),
                )
            };
            for (slot, (c0, c1)) in [(c0_a, c1_a), (c0_b, c1_b)].into_iter().enumerate() {
                let base = slot * 4;
                let r_lo0 = vqtbl1q_u8(lut_lo, vandq_u8(c0, mask_0f));
                let r_hi0 = vqtbl1q_u8(lut_hi, vshrq_n_u8::<4>(c0));
                let r_lo1 = vqtbl1q_u8(lut_lo, vandq_u8(c1, mask_0f));
                let r_hi1 = vqtbl1q_u8(lut_hi, vshrq_n_u8::<4>(c1));

                acc16[base] = vaddw_u8(acc16[base], vget_low_u8(r_lo0));
                acc16[base] = vaddw_u8(acc16[base], vget_low_u8(r_hi0));
                acc16[base + 1] = vaddw_u8(acc16[base + 1], vget_high_u8(r_lo0));
                acc16[base + 1] = vaddw_u8(acc16[base + 1], vget_high_u8(r_hi0));
                acc16[base + 2] = vaddw_u8(acc16[base + 2], vget_low_u8(r_lo1));
                acc16[base + 2] = vaddw_u8(acc16[base + 2], vget_low_u8(r_hi1));
                acc16[base + 3] = vaddw_u8(acc16[base + 3], vget_high_u8(r_lo1));
                acc16[base + 3] = vaddw_u8(acc16[base + 3], vget_high_u8(r_hi1));
            }
            pair_idx += 1;
        }

        for (i, a16) in acc16.into_iter().enumerate() {
            acc32[i * 2] = vaddw_u16(acc32[i * 2], vget_low_u16(a16));
            acc32[i * 2 + 1] = vaddw_u16(acc32[i * 2 + 1], vget_high_u16(a16));
        }
    }

    let out_ptr = out_u32.as_mut_ptr();
    for (i, acc) in acc32.into_iter().enumerate() {
        // SAFETY: `out_u32` has 64 `u32` elements and `i < 16`.
        unsafe { vst1q_u32(out_ptr.add(i * 4), acc) };
    }
}

/// Scores 4 queries simultaneously against a single `AlignedBlock32` slice (loaded once per pair).
#[target_feature(enable = "neon")]
pub(super) unsafe fn fastscan32_lut_blocks_batch4_neon(
    packed_blocks: &[AlignedBlock32],
    luts: [&[[u8; 16]]; 4],
    out_u32: &mut [[u32; 32]],
) {
    let num_pairs = packed_blocks.len();
    for lut in luts {
        assert_eq!(lut.len(), num_pairs * 2, "batch4 lut length mismatch");
    }
    assert!(out_u32.len() >= 4, "batch4 output slice length < 4");
    let code_ptr = packed_blocks.as_ptr().cast::<u8>();
    let mask_0f = vdupq_n_u8(0x0F);
    let mut acc32 = [[vdupq_n_u32(0); 8]; 4];
    let mut pair_idx = 0usize;
    while pair_idx < num_pairs {
        let chunk_end = (pair_idx + 128).min(num_pairs);
        let mut acc16 = [[vdupq_n_u16(0); 4]; 4];
        while pair_idx < chunk_end {
            // SAFETY: `pair_idx < num_pairs`, so `code_ptr.add(pair_idx * 32)` has 32 valid bytes.
            let (c0, c1) = unsafe {
                let p = code_ptr.add(pair_idx * 32);
                (vld1q_u8(p), vld1q_u8(p.add(16)))
            };
            let (lo0, hi0) = (vandq_u8(c0, mask_0f), vshrq_n_u8::<4>(c0));
            let (lo1, hi1) = (vandq_u8(c1, mask_0f), vshrq_n_u8::<4>(c1));
            for q in 0..4 {
                // SAFETY: `2 * pair_idx + 1 < luts[q].len()` was verified by the assert above.
                let (lut_lo, lut_hi) = unsafe {
                    (
                        vld1q_u8(luts[q].get_unchecked(2 * pair_idx).as_ptr()),
                        vld1q_u8(luts[q].get_unchecked(2 * pair_idx + 1).as_ptr()),
                    )
                };
                let (r_lo0, r_hi0) = (vqtbl1q_u8(lut_lo, lo0), vqtbl1q_u8(lut_hi, hi0));
                let (r_lo1, r_hi1) = (vqtbl1q_u8(lut_lo, lo1), vqtbl1q_u8(lut_hi, hi1));
                acc16[q][0] = vaddw_u8(
                    vaddw_u8(acc16[q][0], vget_low_u8(r_lo0)),
                    vget_low_u8(r_hi0),
                );
                acc16[q][1] = vaddw_u8(
                    vaddw_u8(acc16[q][1], vget_high_u8(r_lo0)),
                    vget_high_u8(r_hi0),
                );
                acc16[q][2] = vaddw_u8(
                    vaddw_u8(acc16[q][2], vget_low_u8(r_lo1)),
                    vget_low_u8(r_hi1),
                );
                acc16[q][3] = vaddw_u8(
                    vaddw_u8(acc16[q][3], vget_high_u8(r_lo1)),
                    vget_high_u8(r_hi1),
                );
            }
            pair_idx += 1;
        }
        for q in 0..4 {
            for i in 0..4 {
                acc32[q][i * 2] = vaddw_u16(acc32[q][i * 2], vget_low_u16(acc16[q][i]));
                acc32[q][i * 2 + 1] = vaddw_u16(acc32[q][i * 2 + 1], vget_high_u16(acc16[q][i]));
            }
        }
    }
    for (q, q_acc) in acc32.into_iter().enumerate() {
        let out_ptr = out_u32[q].as_mut_ptr();
        for (i, acc) in q_acc.into_iter().enumerate() {
            // SAFETY: `out_u32[q]` has 32 `u32` elements and `i < 8`.
            unsafe { vst1q_u32(out_ptr.add(i * 4), acc) };
        }
    }
}
