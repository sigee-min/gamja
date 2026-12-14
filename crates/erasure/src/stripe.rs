//! Shared stripe partitioning, bounded [`model::exec::global_fanout_pool`] dispatch,
//! and GF(2^8) accumulation helpers for Reed-Solomon and LRC codecs.

#![forbid(unsafe_code)]

use std::{ops::Range, sync::Arc};

use model::{Error, Result, STRIPE_CHUNK_BYTES, exec::global_fanout_pool};

use crate::simd;

pub(crate) const PARALLEL_STRIPE_MIN_BYTES: usize = 256 * 1024;
pub(crate) const MAX_STRIPE_WORKERS: usize = 4;
pub(crate) const FANOUT_CHUNK_BYTES: usize = STRIPE_CHUNK_BYTES;

pub(crate) fn stripe_worker_count_for(shard_len: usize, max_workers: usize) -> usize {
    if shard_len < PARALLEL_STRIPE_MIN_BYTES {
        return 1;
    }
    let num_chunks = shard_len.div_ceil(FANOUT_CHUNK_BYTES);
    max_workers.clamp(1, MAX_STRIPE_WORKERS).min(num_chunks)
}

pub(crate) fn stripe_worker_count(shard_len: usize, forced: Option<usize>) -> usize {
    let available =
        forced.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()));
    stripe_worker_count_for(shard_len, available)
}

/// Only the codec kernels and decode-plan semantics differ between RS and LRC.
pub(crate) trait StripeCodec: Clone + Send + Sync + 'static {
    type Plan: Clone + Send + Sync + 'static;
    const NAME: &'static str;
    fn shape(&self) -> (usize, usize);
    fn validate_plan(&self, plan: &Self::Plan) -> Result<()>;
    fn is_noop(plan: &Self::Plan) -> bool;
    fn parallel_indices(plan: &Self::Plan) -> (&[usize], Vec<usize>);
    fn encode_range<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        range: Range<usize>,
    );
    fn reconstruct_chunk_range<S: AsMut<[u8]>>(
        &self,
        plan: &Self::Plan,
        shards: &mut [S],
        range: Range<usize>,
    );
    fn encode_inner<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        forced_workers: Option<usize>,
    ) -> Result<()> {
        let (data_count, parity_count) = self.shape();
        if data.len() != data_count {
            return Err(Error::InvalidArgument(
                format!("{} data shard count mismatch", Self::NAME).into(),
            ));
        }
        if parity.len() != parity_count {
            return Err(Error::InvalidArgument(
                format!("{} parity shard count mismatch", Self::NAME).into(),
            ));
        }

        let shard_len = data[0].as_ref().len();
        if data.iter().any(|d| d.as_ref().len() != shard_len)
            || parity.iter_mut().any(|p| p.as_mut().len() != shard_len)
        {
            return Err(Error::InvalidArgument(
                format!("all {} shards must have equal length", Self::NAME).into(),
            ));
        }
        if shard_len == 0 {
            return Ok(());
        }

        let workers = stripe_worker_count(shard_len, forced_workers);
        if workers <= 1 {
            self.encode_range(data, parity, 0..shard_len);
            return Ok(());
        }

        let codec = self.clone();
        run_stripe_encode(
            data,
            parity,
            shard_len,
            workers,
            |range, d, p| self.encode_range(d, p, range),
            move |data_part, parity_part, len| {
                codec.encode_range(data_part, parity_part, 0..len);
            },
        )
    }

    fn reconstruct_with_plan_inner<S: AsMut<[u8]>>(
        &self,
        plan: &Self::Plan,
        shards: &mut [S],
        forced_workers: Option<usize>,
    ) -> Result<()> {
        self.validate_plan(plan)?;
        let (data_count, parity_count) = self.shape();
        if shards.len() != data_count + parity_count {
            return Err(Error::InvalidArgument(
                format!("{} shard buffer count mismatch", Self::NAME).into(),
            ));
        }

        let shard_len = shards[0].as_mut().len();
        if shards.iter_mut().any(|s| s.as_mut().len() != shard_len) {
            return Err(Error::InvalidArgument(
                format!("all {} shards must have equal length", Self::NAME).into(),
            ));
        }
        if shard_len == 0 || Self::is_noop(plan) {
            return Ok(());
        }

        let workers = stripe_worker_count(shard_len, forced_workers);
        if workers <= 1 {
            self.reconstruct_chunk_range(plan, shards, 0..shard_len);
            return Ok(());
        }

        let (read_indices, write_indices) = Self::parallel_indices(plan);
        let codec = self.clone();
        let plan_owned = plan.clone();
        run_stripe_reconstruct(
            shards,
            StripeReconstructSpec {
                read_indices,
                write_indices: &write_indices,
                shard_len,
                workers,
            },
            |range, local_shards| {
                self.reconstruct_chunk_range(plan, local_shards, range);
            },
            move |remote_shards, len| {
                codec.reconstruct_chunk_range(&plan_owned, remote_shards, 0..len);
            },
        )
    }
}

pub(crate) fn stripe_chunks(range: Range<usize>) -> impl Iterator<Item = (usize, usize)> {
    let end = range.end;
    range
        .step_by(STRIPE_CHUNK_BYTES)
        .map(move |start| (start, (start + STRIPE_CHUNK_BYTES).min(end)))
}

struct EncodeScratch {
    inputs: Vec<Vec<u8>>,
    outputs: Vec<Vec<u8>>,
}

impl EncodeScratch {
    fn new(input_count: usize, output_count: usize) -> Self {
        Self {
            inputs: (0..input_count)
                .map(|_| vec![0u8; FANOUT_CHUNK_BYTES])
                .collect(),
            outputs: (0..output_count)
                .map(|_| vec![0u8; FANOUT_CHUNK_BYTES])
                .collect(),
        }
    }
}

/// Runs a stripe encode/repair pass across `0..shard_len` in bounded windows of
/// `workers * FANOUT_CHUNK_BYTES`, executing the first chunk of each window inline on
/// the caller's slices without copying and fanning the remaining chunks across
/// [`global_fanout_pool`] using fixed-size per-worker scratch buffers reused across
/// every window.
pub(crate) fn run_stripe_encode<D, P, FL, FR>(
    inputs: &[D],
    outputs: &mut [P],
    shard_len: usize,
    workers: usize,
    mut run_local: FL,
    run_remote: FR,
) -> Result<()>
where
    D: AsRef<[u8]>,
    P: AsMut<[u8]>,
    FL: FnMut(Range<usize>, &[D], &mut [P]),
    FR: Fn(&[Vec<u8>], &mut [Vec<u8>], usize) + Send + Sync + 'static,
{
    if shard_len == 0 {
        return Ok(());
    }
    let workers = workers.min(MAX_STRIPE_WORKERS);
    if workers <= 1 {
        run_local(0..shard_len, inputs, outputs);
        return Ok(());
    }

    let remote_workers = workers - 1;
    let mut scratch_pool: Vec<EncodeScratch> = (0..remote_workers)
        .map(|_| EncodeScratch::new(inputs.len(), outputs.len()))
        .collect();
    let run_remote = Arc::new(run_remote);
    let pool = global_fanout_pool();
    let window_bytes = workers * FANOUT_CHUNK_BYTES;

    for window_start in (0..shard_len).step_by(window_bytes) {
        let window_end = (window_start + window_bytes).min(shard_len);
        let window_len = window_end - window_start;
        if window_len <= FANOUT_CHUNK_BYTES {
            run_local(window_start..window_end, inputs, outputs);
            continue;
        }

        let active_workers = window_len.div_ceil(FANOUT_CHUNK_BYTES).min(workers);
        let remote_count = active_workers - 1;
        let local_range = window_start..(window_start + FANOUT_CHUNK_BYTES);

        let mut remote_ranges = [const { 0..0 }; MAX_STRIPE_WORKERS - 1];
        let mut tasks = Vec::with_capacity(remote_count);
        for (slot, mut scratch) in scratch_pool.drain(..remote_count).enumerate() {
            let start = window_start + (slot + 1) * FANOUT_CHUNK_BYTES;
            let end = (start + FANOUT_CHUNK_BYTES).min(window_end);
            let len = end - start;
            for (dst_buf, src) in scratch.inputs.iter_mut().zip(inputs.iter()) {
                dst_buf[..len].copy_from_slice(&src.as_ref()[start..end]);
            }
            remote_ranges[slot] = start..end;
            tasks.push((scratch, len));
        }

        let run_remote_window = Arc::clone(&run_remote);
        let ((), remote_res) = pool.join(
            || run_local(local_range, inputs, outputs),
            move || {
                pool.map(tasks, move |(mut scratch, len)| {
                    run_remote_window(&scratch.inputs, &mut scratch.outputs, len);
                    scratch
                })
            },
        )?;
        let completed = remote_res?;

        for (range, scratch) in remote_ranges[..remote_count].iter().zip(completed) {
            let len = range.len();
            for (dst, src_buf) in outputs.iter_mut().zip(scratch.outputs.iter()) {
                dst.as_mut()[range.clone()].copy_from_slice(&src_buf[..len]);
            }
            scratch_pool.push(scratch);
        }
    }
    Ok(())
}

pub(crate) struct StripeReconstructSpec<'a> {
    pub(crate) read_indices: &'a [usize],
    pub(crate) write_indices: &'a [usize],
    pub(crate) shard_len: usize,
    pub(crate) workers: usize,
}

fn new_reconstruct_scratch(
    total_shards: usize,
    read_indices: &[usize],
    write_indices: &[usize],
) -> Vec<Vec<u8>> {
    let mut part_shards = vec![Vec::new(); total_shards];
    for &idx in read_indices {
        if part_shards[idx].is_empty() {
            part_shards[idx] = vec![0u8; FANOUT_CHUNK_BYTES];
        }
    }
    for &idx in write_indices {
        if part_shards[idx].is_empty() {
            part_shards[idx] = vec![0u8; FANOUT_CHUNK_BYTES];
        }
    }
    part_shards
}

/// Runs an in-place stripe reconstruction across `0..spec.shard_len` in bounded
/// windows of `spec.workers * FANOUT_CHUNK_BYTES`, executing the first chunk of each
/// window inline on the caller's shard buffers without copying and fanning the
/// remaining chunks across [`global_fanout_pool`] using fixed-size per-worker scratch
/// buffers reused across every window.
pub(crate) fn run_stripe_reconstruct<S, FL, FR>(
    shards: &mut [S],
    spec: StripeReconstructSpec<'_>,
    mut run_local: FL,
    run_remote: FR,
) -> Result<()>
where
    S: AsMut<[u8]>,
    FL: FnMut(Range<usize>, &mut [S]),
    FR: Fn(&mut [Vec<u8>], usize) + Send + Sync + 'static,
{
    if spec.shard_len == 0 {
        return Ok(());
    }
    let workers = spec.workers.min(MAX_STRIPE_WORKERS);
    if workers <= 1 {
        run_local(0..spec.shard_len, shards);
        return Ok(());
    }

    let remote_workers = workers - 1;
    let total_shards = shards.len();
    let mut scratch_pool: Vec<Vec<Vec<u8>>> = (0..remote_workers)
        .map(|_| new_reconstruct_scratch(total_shards, spec.read_indices, spec.write_indices))
        .collect();
    let run_remote = Arc::new(run_remote);
    let pool = global_fanout_pool();
    let window_bytes = workers * FANOUT_CHUNK_BYTES;

    for window_start in (0..spec.shard_len).step_by(window_bytes) {
        let window_end = (window_start + window_bytes).min(spec.shard_len);
        let window_len = window_end - window_start;
        if window_len <= FANOUT_CHUNK_BYTES {
            run_local(window_start..window_end, shards);
            continue;
        }

        let active_workers = window_len.div_ceil(FANOUT_CHUNK_BYTES).min(workers);
        let remote_count = active_workers - 1;
        let local_range = window_start..(window_start + FANOUT_CHUNK_BYTES);

        let mut remote_ranges = [const { 0..0 }; MAX_STRIPE_WORKERS - 1];
        let mut tasks = Vec::with_capacity(remote_count);
        for (slot, mut part_shards) in scratch_pool.drain(..remote_count).enumerate() {
            let start = window_start + (slot + 1) * FANOUT_CHUNK_BYTES;
            let end = (start + FANOUT_CHUNK_BYTES).min(window_end);
            let len = end - start;
            for &idx in spec.read_indices {
                part_shards[idx][..len].copy_from_slice(&shards[idx].as_mut()[start..end]);
            }
            remote_ranges[slot] = start..end;
            tasks.push((part_shards, len));
        }

        let run_remote_window = Arc::clone(&run_remote);
        let ((), remote_res) = pool.join(
            || run_local(local_range, shards),
            move || {
                pool.map(tasks, move |(mut part_shards, len)| {
                    run_remote_window(&mut part_shards, len);
                    part_shards
                })
            },
        )?;
        let completed = remote_res?;

        for (range, part_shards) in remote_ranges[..remote_count].iter().zip(completed) {
            let len = range.len();
            for &dst_idx in spec.write_indices {
                shards[dst_idx].as_mut()[range.clone()]
                    .copy_from_slice(&part_shards[dst_idx][..len]);
            }
            scratch_pool.push(part_shards);
        }
    }
    Ok(())
}

pub(crate) fn gf_mul_acc_slices<D: AsRef<[u8]>>(
    dst: &mut [u8],
    sources: &[D],
    row: &[u8],
    range: Range<usize>,
) {
    simd::gf_mul_slice(dst, &sources[0].as_ref()[range.clone()], row[0]);
    for (j, src) in sources.iter().enumerate().skip(1) {
        simd::gf_mul_add(dst, &src.as_ref()[range.clone()], row[j]);
    }
}

pub(crate) fn gf_mul_acc_indexed<S: AsMut<[u8]>>(
    shards: &mut [S],
    dst_idx: usize,
    source_indices: &[usize],
    coeffs: &[u8],
    offset: usize,
    end: usize,
) {
    let mut initialized = false;
    for (&src_idx, &coeff) in source_indices.iter().zip(coeffs.iter()) {
        if coeff == 0 {
            continue;
        }
        let (dst, src) = borrow_dst_src(shards, dst_idx, src_idx);
        if !initialized {
            simd::gf_mul_slice(&mut dst[offset..end], &src[offset..end], coeff);
            initialized = true;
        } else {
            simd::gf_mul_add(&mut dst[offset..end], &src[offset..end], coeff);
        }
    }
    if !initialized {
        shards[dst_idx].as_mut()[offset..end].fill(0);
    }
}

pub(crate) fn gf_mul_acc_parity<S: AsMut<[u8]>>(
    shards: &mut [S],
    dst_idx: usize,
    row: &[u8],
    offset: usize,
    end: usize,
) {
    let (dst, src) = borrow_dst_src(shards, dst_idx, 0);
    simd::gf_mul_slice(&mut dst[offset..end], &src[offset..end], row[0]);
    for (j, &coeff) in row.iter().enumerate().skip(1) {
        let (dst, src) = borrow_dst_src(shards, dst_idx, j);
        simd::gf_mul_add(&mut dst[offset..end], &src[offset..end], coeff);
    }
}

pub(crate) fn borrow_dst_src<S: AsMut<[u8]>>(
    shards: &mut [S],
    dst_idx: usize,
    src_idx: usize,
) -> (&mut [u8], &[u8]) {
    debug_assert_ne!(dst_idx, src_idx);
    if dst_idx < src_idx {
        let (left, right) = shards.split_at_mut(src_idx);
        (left[dst_idx].as_mut(), right[0].as_mut())
    } else {
        let (left, right) = shards.split_at_mut(dst_idx);
        (right[0].as_mut(), left[src_idx].as_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterned_bytes(seed: u8, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8))
            .collect()
    }

    #[test]
    fn bounded_window_fanout_encode_and_reconstruct_cover_all_worker_counts_and_tails() {
        let lens = [
            0,
            137,
            FANOUT_CHUNK_BYTES,
            FANOUT_CHUNK_BYTES + 1,
            2 * FANOUT_CHUNK_BYTES + 7,
            4 * FANOUT_CHUNK_BYTES,
            5 * FANOUT_CHUNK_BYTES + 137,
            6 * FANOUT_CHUNK_BYTES + 137,
        ];

        for &shard_len in &lens {
            let inputs = vec![
                patterned_bytes(0x11, shard_len),
                patterned_bytes(0x37, shard_len),
                patterned_bytes(0x73, shard_len),
            ];
            let mut expected = vec![vec![0u8; shard_len]; 2];
            for i in 0..shard_len {
                expected[0][i] = inputs[0][i] ^ inputs[1][i] ^ inputs[2][i];
                expected[1][i] = inputs[0][i] ^ inputs[2][i];
            }

            for workers in 1..=MAX_STRIPE_WORKERS {
                let mut out = vec![vec![0xAAu8; shard_len]; 2];
                run_stripe_encode(
                    &inputs,
                    &mut out,
                    shard_len,
                    workers,
                    |range, src, dst| {
                        for i in range {
                            dst[0][i] = src[0][i] ^ src[1][i] ^ src[2][i];
                            dst[1][i] = src[0][i] ^ src[2][i];
                        }
                    },
                    |src, dst, len| {
                        for i in 0..len {
                            dst[0][i] = src[0][i] ^ src[1][i] ^ src[2][i];
                            dst[1][i] = src[0][i] ^ src[2][i];
                        }
                    },
                )
                .unwrap();
                assert_eq!(
                    out, expected,
                    "encode mismatch for shard_len={shard_len}, workers={workers}"
                );

                // Reconstruct shard 1 from shards 0, 2, 3 (where shard 3 == expected[0]).
                let mut shards = vec![
                    inputs[0].clone(),
                    vec![0x55u8; shard_len],
                    inputs[2].clone(),
                    expected[0].clone(),
                ];
                run_stripe_reconstruct(
                    &mut shards,
                    StripeReconstructSpec {
                        read_indices: &[0, 2, 3],
                        write_indices: &[1],
                        shard_len,
                        workers,
                    },
                    |range, local| {
                        let (s0, rest) = local.split_at_mut(1);
                        let (s1, rest) = rest.split_at_mut(1);
                        let (s2, s3) = rest.split_at_mut(1);
                        let dst = &mut s1[0][range.clone()];
                        dst.copy_from_slice(&s0[0][range.clone()]);
                        simd::xor_slices(dst, &s2[0][range.clone()]);
                        simd::xor_slices(dst, &s3[0][range]);
                    },
                    |remote, len| {
                        let (s0, rest) = remote.split_at_mut(1);
                        let (s1, rest) = rest.split_at_mut(1);
                        let (s2, s3) = rest.split_at_mut(1);
                        let dst = &mut s1[0][..len];
                        dst.copy_from_slice(&s0[0][..len]);
                        simd::xor_slices(dst, &s2[0][..len]);
                        simd::xor_slices(dst, &s3[0][..len]);
                    },
                )
                .unwrap();
                assert_eq!(
                    shards[1], inputs[1],
                    "reconstruct mismatch for shard_len={shard_len}, workers={workers}"
                );
            }
        }
    }
}
