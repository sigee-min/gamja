//! AArch64 NEON `GF(2^8)` XOR and split-nibble multiply kernels.

use std::arch::aarch64::{
    uint8x16_t, vandq_u8, vdupq_n_u8, veorq_u8, vld1q_u8, vqtbl1q_u8, vshrq_n_u8, vst1q_u8,
};

use super::scalar::{gf_mul_store_scalar, xor_slices_scalar};

/// 64-byte/iteration unrolled NEON XOR + 16-byte loop + scalar tail.
#[target_feature(enable = "neon")]
pub(super) unsafe fn xor_slices(dst: &mut [u8], src: &[u8]) {
    debug_assert_eq!(dst.len(), src.len());
    let len = dst.len();
    let dst_ptr = dst.as_mut_ptr();
    let src_ptr = src.as_ptr();
    let mut offset = 0usize;

    while offset + 64 <= len {
        // SAFETY: `offset + 64 <= len` guarantees all four 16-byte reads from
        // `dst_ptr` and `src_ptr` stay in bounds. `&mut [u8]` and `&[u8]` cannot alias.
        // `vld1q_u8` has byte alignment (1 byte).
        let (d0, d1, d2, d3, s0, s1, s2, s3) = unsafe {
            (
                vld1q_u8(dst_ptr.add(offset)),
                vld1q_u8(dst_ptr.add(offset + 16)),
                vld1q_u8(dst_ptr.add(offset + 32)),
                vld1q_u8(dst_ptr.add(offset + 48)),
                vld1q_u8(src_ptr.add(offset)),
                vld1q_u8(src_ptr.add(offset + 16)),
                vld1q_u8(src_ptr.add(offset + 32)),
                vld1q_u8(src_ptr.add(offset + 48)),
            )
        };
        let r0 = veorq_u8(d0, s0);
        let r1 = veorq_u8(d1, s1);
        let r2 = veorq_u8(d2, s2);
        let r3 = veorq_u8(d3, s3);
        // SAFETY: Same in-bounds and non-aliasing guarantees as the loads above;
        // `vst1q_u8` has byte alignment (1 byte).
        unsafe {
            vst1q_u8(dst_ptr.add(offset), r0);
            vst1q_u8(dst_ptr.add(offset + 16), r1);
            vst1q_u8(dst_ptr.add(offset + 32), r2);
            vst1q_u8(dst_ptr.add(offset + 48), r3);
        }
        offset += 64;
    }

    while offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps the 16-byte load/store strictly in bounds.
        unsafe {
            let d = vld1q_u8(dst_ptr.add(offset));
            let s = vld1q_u8(src_ptr.add(offset));
            vst1q_u8(dst_ptr.add(offset), veorq_u8(d, s));
        }
        offset += 16;
    }

    if offset < len {
        xor_slices_scalar(&mut dst[offset..], &src[offset..]);
    }
}

/// Split-nibble `vqtbl1q_u8` product of 16 source bytes.
#[inline]
#[target_feature(enable = "neon")]
fn product(s: uint8x16_t, tbl_lo: uint8x16_t, tbl_hi: uint8x16_t) -> uint8x16_t {
    let lo = vandq_u8(s, vdupq_n_u8(0x0F));
    let hi = vshrq_n_u8::<4>(s);
    veorq_u8(vqtbl1q_u8(tbl_lo, lo), vqtbl1q_u8(tbl_hi, hi))
}

/// 2x unrolled 32-byte/iteration NEON multiply + 16-byte step + scalar tail.
/// `dst` is read only when `XOR_DST` is set.
///
/// # Safety
/// The CPU must support NEON and `dst.len()` must equal `src.len()`.
#[target_feature(enable = "neon")]
pub(super) unsafe fn gf_mul_store<const XOR_DST: bool>(
    dst: &mut [u8],
    src: &[u8],
    lo: &[u8; 16],
    hi: &[u8; 16],
) {
    debug_assert_eq!(dst.len(), src.len());
    let len = dst.len();
    let dst_ptr = dst.as_mut_ptr();
    let src_ptr = src.as_ptr();
    let mut offset = 0usize;

    // SAFETY: `lo` and `hi` are 16-byte arrays, so 16-byte unaligned loads are in bounds.
    let (tbl_lo, tbl_hi) = unsafe { (vld1q_u8(lo.as_ptr()), vld1q_u8(hi.as_ptr())) };

    while offset + 32 <= len {
        // SAFETY: `offset + 32 <= len` keeps both 16-byte loads in bounds of `src`.
        let (s0, s1) = unsafe {
            (
                vld1q_u8(src_ptr.add(offset)),
                vld1q_u8(src_ptr.add(offset + 16)),
            )
        };
        let mut out0 = product(s0, tbl_lo, tbl_hi);
        let mut out1 = product(s1, tbl_lo, tbl_hi);
        if XOR_DST {
            // SAFETY: `offset + 32 <= len` keeps both 16-byte loads in bounds of `dst`.
            let (d0, d1) = unsafe {
                (
                    vld1q_u8(dst_ptr.add(offset)),
                    vld1q_u8(dst_ptr.add(offset + 16)),
                )
            };
            out0 = veorq_u8(d0, out0);
            out1 = veorq_u8(d1, out1);
        }
        // SAFETY: `offset + 32 <= len` keeps both 16-byte stores strictly in bounds of `dst`.
        unsafe {
            vst1q_u8(dst_ptr.add(offset), out0);
            vst1q_u8(dst_ptr.add(offset + 16), out1);
        }
        offset += 32;
    }

    if offset + 16 <= len {
        // SAFETY: `offset + 16 <= len` keeps the 16-byte load in bounds of `src`.
        let s0 = unsafe { vld1q_u8(src_ptr.add(offset)) };
        let mut out0 = product(s0, tbl_lo, tbl_hi);
        if XOR_DST {
            // SAFETY: `offset + 16 <= len` keeps the 16-byte load in bounds of `dst`.
            let d0 = unsafe { vld1q_u8(dst_ptr.add(offset)) };
            out0 = veorq_u8(d0, out0);
        }
        // SAFETY: `offset + 16 <= len` keeps the 16-byte store strictly in bounds of `dst`.
        unsafe {
            vst1q_u8(dst_ptr.add(offset), out0);
        }
        offset += 16;
    }

    if offset < len {
        gf_mul_store_scalar::<XOR_DST>(&mut dst[offset..], &src[offset..], lo, hi);
    }
}
