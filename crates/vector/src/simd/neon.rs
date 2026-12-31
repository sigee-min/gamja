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

/// Accumulates `Q` queries over `B` block slices, loading each code block once for all queries.
// SAFETY: Requires `neon`, equally long `blocks` and `luts[q].len() == 2 * blocks[b].len()`.
#[target_feature(enable = "neon")]
pub(super) unsafe fn fastscan_lut_blocks<const B: usize, const Q: usize>(
    blocks: [&[AlignedBlock32]; B],
    luts: [&[[u8; 16]]; Q],
    out: &mut [[[u32; 32]; B]; Q],
) {
    let num_pairs = blocks[0].len();
    debug_assert!(blocks.iter().all(|block| block.len() == num_pairs));
    debug_assert!(luts.iter().all(|lut| lut.len() == 2 * num_pairs));
    let mask_0f = vdupq_n_u8(0x0F);
    let mut acc32 = [[[vdupq_n_u32(0); 8]; B]; Q];

    let mut pair_idx = 0usize;
    while pair_idx < num_pairs {
        // 128 pairs = 256 additions of `u8` (max 65280 <= 65535) per `u16` lane.
        let chunk_end = (pair_idx + 128).min(num_pairs);
        let mut acc16 = [[[vdupq_n_u16(0); 4]; B]; Q];

        while pair_idx < chunk_end {
            for b in 0..B {
                // SAFETY: `pair_idx < num_pairs == blocks[b].len()` and a block has 32 bytes.
                let (c0, c1) = unsafe {
                    let code_ptr = blocks[b].get_unchecked(pair_idx).0.as_ptr();
                    (vld1q_u8(code_ptr), vld1q_u8(code_ptr.add(16)))
                };
                let (lo0, hi0) = (vandq_u8(c0, mask_0f), vshrq_n_u8::<4>(c0));
                let (lo1, hi1) = (vandq_u8(c1, mask_0f), vshrq_n_u8::<4>(c1));
                for q in 0..Q {
                    // SAFETY: `2 * pair_idx + 1 < 2 * num_pairs == luts[q].len()`.
                    let (lut_lo, lut_hi) = unsafe {
                        (
                            vld1q_u8(luts[q].get_unchecked(2 * pair_idx).as_ptr()),
                            vld1q_u8(luts[q].get_unchecked(2 * pair_idx + 1).as_ptr()),
                        )
                    };
                    let acc = &mut acc16[q][b];
                    for (i, (lo, hi)) in [(lo0, hi0), (lo1, hi1)].into_iter().enumerate() {
                        let (lo, hi) = (vqtbl1q_u8(lut_lo, lo), vqtbl1q_u8(lut_hi, hi));
                        let low = vaddw_u8(acc[2 * i], vget_low_u8(lo));
                        acc[2 * i] = vaddw_u8(low, vget_low_u8(hi));
                        let high = vaddw_u8(acc[2 * i + 1], vget_high_u8(lo));
                        acc[2 * i + 1] = vaddw_u8(high, vget_high_u8(hi));
                    }
                }
            }
            pair_idx += 1;
        }

        for q in 0..Q {
            for b in 0..B {
                for i in 0..4 {
                    let (sums, acc) = (acc16[q][b][i], &mut acc32[q][b]);
                    acc[2 * i] = vaddw_u16(acc[2 * i], vget_low_u16(sums));
                    acc[2 * i + 1] = vaddw_u16(acc[2 * i + 1], vget_high_u16(sums));
                }
            }
        }
    }

    for q in 0..Q {
        for b in 0..B {
            let out_ptr = out[q][b].as_mut_ptr();
            for (i, sums) in acc32[q][b].into_iter().enumerate() {
                // SAFETY: `i < 8` and `out[q][b]` has 32 `u32` elements.
                unsafe { vst1q_u32(out_ptr.add(4 * i), sums) };
            }
        }
    }
}
