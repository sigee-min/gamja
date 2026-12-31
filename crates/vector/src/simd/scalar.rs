//! Portable safe scalar vector distance, scoring, and FastScan32 LUT kernels.
//!
//! Uses exact fixed-size chunking (`as_chunks::<8>()` / `as_chunks::<16>()`) with
//! independent lane accumulators so LLVM emits pipelined NEON/AVX2 FMA code with
//! zero bounds checks and `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use crate::fastscan::AlignedBlock32;

#[inline]
fn sum8_f32(acc: [f32; 8]) -> f32 {
    ((acc[0] + acc[1]) + (acc[2] + acc[3])) + ((acc[4] + acc[5]) + (acc[6] + acc[7]))
}

#[inline]
pub(crate) fn finish_cosine_distance(dot: f32, norm_a_sq: f32, norm_b_sq: f32) -> f32 {
    let denom = norm_a_sq.sqrt() * norm_b_sq.sqrt();
    if denom == 0.0 || !denom.is_finite() {
        return 1.0;
    }
    let sim = (dot / denom).clamp(-1.0, 1.0);
    1.0 - sim
}

/// Safe auto-vectorized squared L2 distance using 8 independent `f32` accumulators.
pub fn l2_squared_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0.0f32; 8];
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        for i in 0..8 {
            let d = ac[i] - bc[i];
            acc[i] += d * d;
        }
    }
    let mut sum = sum8_f32(acc);
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        let d = x - y;
        sum += d * d;
    }
    sum
}

/// Safe auto-vectorized inner product using 8 independent `f32` accumulators.
pub fn dot_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = [0.0f32; 8];
    let (a_chunks, a_rem) = a.as_chunks::<8>();
    let (b_chunks, b_rem) = b.as_chunks::<8>();
    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        for i in 0..8 {
            acc[i] += ac[i] * bc[i];
        }
    }
    let mut sum = sum8_f32(acc);
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        sum += x * y;
    }
    sum
}

/// Safe auto-vectorized cosine distance using L1-tiled 8-accumulator `dot_f32_scalar` passes.
pub fn cosine_distance_f32_scalar(a: &[f32], b: &[f32]) -> f32 {
    if a.is_empty() {
        return 1.0;
    }
    const TILE: usize = 1024;
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (at, bt) in a.chunks(TILE).zip(b.chunks(TILE)) {
        dot += dot_f32_scalar(at, bt);
        na += dot_f32_scalar(at, at);
        nb += dot_f32_scalar(bt, bt);
    }
    finish_cosine_distance(dot, na, nb)
}

pub(crate) fn dot_i8_scalar(a: &[i8], b: &[i8]) -> i32 {
    let mut acc = [0i32; 16];
    let (a_chunks, a_rem) = a.as_chunks::<16>();
    let (b_chunks, b_rem) = b.as_chunks::<16>();
    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        for i in 0..16 {
            acc[i] += i32::from(ac[i]) * i32::from(bc[i]);
        }
    }
    let mut sum: i32 = acc.into_iter().sum();
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        sum += i32::from(x) * i32::from(y);
    }
    sum
}

pub(crate) fn hamming_binary_scalar(a: &[u8], b: &[u8]) -> u32 {
    let mut acc = [0u32; 4];
    let (a32, a_tail) = a.as_chunks::<32>();
    let (b32, b_tail) = b.as_chunks::<32>();
    for (ac, bc) in a32.iter().zip(b32.iter()) {
        let (aw, _) = ac.as_chunks::<8>();
        let (bw, _) = bc.as_chunks::<8>();
        for i in 0..4 {
            acc[i] += (u64::from_ne_bytes(aw[i]) ^ u64::from_ne_bytes(bw[i])).count_ones();
        }
    }
    let mut count = (acc[0] + acc[1]) + (acc[2] + acc[3]);
    let (a8, a_rem) = a_tail.as_chunks::<8>();
    let (b8, b_rem) = b_tail.as_chunks::<8>();
    for (x, y) in a8.iter().zip(b8.iter()) {
        count += (u64::from_ne_bytes(*x) ^ u64::from_ne_bytes(*y)).count_ones();
    }
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        count += (x ^ y).count_ones();
    }
    count
}

pub(super) fn fastscan_lut_blocks_scalar(
    blocks: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out: &mut [u32; 32],
) {
    out.fill(0);
    let (lut_pairs, _) = luts.as_chunks::<2>();
    for (block, [lut_lo, lut_hi]) in blocks.iter().zip(lut_pairs) {
        for (sum, code) in out.iter_mut().zip(block.0) {
            *sum += u32::from(lut_lo[usize::from(code & 0x0F)])
                + u32::from(lut_hi[usize::from(code >> 4)]);
        }
    }
}
