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

#[inline]
fn fastscan32_lut_pair_into(
    chunk: &[u8; 32],
    lut_lo: &[u8; 16],
    lut_hi: &[u8; 16],
    out_u32: &mut [u32; 32],
) {
    for i in 0..32 {
        let b = chunk[i];
        let lo = (b & 0x0F) as usize;
        let hi = (b >> 4) as usize;
        out_u32[i] += u32::from(lut_lo[lo]) + u32::from(lut_hi[hi]);
    }
}

pub(crate) fn fastscan32_lut_blocks_scalar(
    packed_blocks: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 32],
) {
    assert_eq!(
        luts.len() % 2,
        0,
        "fastscan32_lut_blocks_scalar requires even number of LUT dimensions"
    );
    let num_pairs = luts.len() / 2;
    assert_eq!(
        packed_blocks.len(),
        num_pairs,
        "fastscan32_lut_blocks_scalar packed_blocks length mismatch"
    );
    out_u32.fill(0);
    let (lut_pairs, _) = luts.as_chunks::<2>();
    for (block, [lut_lo, lut_hi]) in packed_blocks.iter().zip(lut_pairs.iter()) {
        fastscan32_lut_pair_into(&block.0, lut_lo, lut_hi, out_u32);
    }
}

pub(crate) fn fastscan64_lut_blocks_scalar(
    blocks_lo: &[AlignedBlock32],
    blocks_hi: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 64],
) {
    assert_eq!(
        luts.len() % 2,
        0,
        "fastscan64_lut_blocks_scalar requires even number of LUT dimensions"
    );
    let num_pairs = luts.len() / 2;
    assert_eq!(
        blocks_lo.len(),
        num_pairs,
        "fastscan64_lut_blocks_scalar blocks_lo length mismatch"
    );
    assert_eq!(
        blocks_hi.len(),
        num_pairs,
        "fastscan64_lut_blocks_scalar blocks_hi length mismatch"
    );
    out_u32.fill(0);
    let (lut_pairs, _) = luts.as_chunks::<2>();
    let (out_halves, _) = out_u32.as_chunks_mut::<32>();
    let [out_lo, out_hi] = out_halves else {
        return;
    };
    for ((lo, hi), [lut_lo, lut_hi]) in blocks_lo.iter().zip(blocks_hi.iter()).zip(lut_pairs.iter())
    {
        fastscan32_lut_pair_into(&lo.0, lut_lo, lut_hi, out_lo);
        fastscan32_lut_pair_into(&hi.0, lut_lo, lut_hi, out_hi);
    }
}

pub(crate) fn fastscan32_lut_blocks_batch_scalar(
    packed_blocks: &[AlignedBlock32],
    luts: &[&[[u8; 16]]],
    out_u32: &mut [[u32; 32]],
) {
    assert_eq!(luts.len(), out_u32.len(), "batch lut/out length mismatch");
    if luts.is_empty() {
        return;
    }
    for out in out_u32.iter_mut() {
        out.fill(0);
    }
    for (p, block) in packed_blocks.iter().enumerate() {
        for (lut, out) in luts.iter().zip(out_u32.iter_mut()) {
            fastscan32_lut_pair_into(&block.0, &lut[2 * p], &lut[2 * p + 1], out);
        }
    }
}
