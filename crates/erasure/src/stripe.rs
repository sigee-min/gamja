//! Shared stripe partitioning, bounded [`model::exec::global_fanout_pool`] dispatch,
//! and GF(2^8) accumulation helpers for Reed-Solomon and LRC codecs.

#![forbid(unsafe_code)]

use std::{ops::Range, sync::Arc};

use model::{Error, Result, STRIPE_CHUNK_BYTES, exec::global_fanout_pool};

use crate::simd::{self, ACCUMULATE, OVERWRITE};

pub(crate) const PARALLEL_STRIPE_MIN_BYTES: usize = 256 * 1024;
pub(crate) const MAX_STRIPE_WORKERS: usize = 4;
pub(crate) const FANOUT_CHUNK_BYTES: usize = STRIPE_CHUNK_BYTES;

pub(crate) fn stripe_worker_count(shard_len: usize, forced: Option<usize>) -> usize {
    if shard_len < PARALLEL_STRIPE_MIN_BYTES {
        return 1;
    }
    forced
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
        .clamp(1, MAX_STRIPE_WORKERS)
        .min(shard_len.div_ceil(FANOUT_CHUNK_BYTES))
}

/// Common interface implemented by [`crate::ReedSolomon`] and [`crate::LocalReconstructionCode`].
/// Only the codec kernels and decode-plan semantics differ between them.
pub trait ErasureCodec: Clone + Send + Sync + 'static {
    type DecodePlan: Clone + Send + Sync + 'static;
    const NAME: &'static str;
    /// Number of data shards (`k`).
    fn data_shards(&self) -> usize;
    /// Total number of parity shards (`m` for RS, `l + r` for LRC).
    fn parity_shards(&self) -> usize;
    /// Total shards per stripe (`data_shards + parity_shards`).
    fn total_shards(&self) -> usize {
        self.data_shards() + self.parity_shards()
    }
    /// Builds a reusable decode plan for the given `present` bitmap.
    fn plan_reconstruct(&self, present: &[bool]) -> Result<Self::DecodePlan>;
    fn validate_plan(&self, plan: &Self::DecodePlan) -> Result<()>;
    fn is_noop(plan: &Self::DecodePlan) -> bool;
    fn parallel_indices(plan: &Self::DecodePlan) -> (&[usize], &[usize]);
    fn encode_range<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        range: Range<usize>,
    );
    fn reconstruct_chunk_range<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
        range: Range<usize>,
    );

    /// Encodes `data` into `parity`; `None` picks the worker count from the host.
    fn encode_with_workers<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        forced_workers: Option<usize>,
    ) -> Result<()> {
        if data.len() != self.data_shards() {
            return Err(Error::InvalidArgument(
                format!("{} data shard count mismatch", Self::NAME).into(),
            ));
        }
        if parity.len() != self.parity_shards() {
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

    /// Executes a precomputed decode plan in place without per-stripe allocations.
    fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        self.reconstruct_with_plan_workers(plan, shards, None)
    }

    fn reconstruct_with_plan_workers<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
        forced_workers: Option<usize>,
    ) -> Result<()> {
        self.validate_plan(plan)?;
        if shards.len() != self.total_shards() {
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
        let total_shards = shards.len();
        let codec = self.clone();
        let plan_owned = plan.clone();
        run_stripe_windows(
            shards,
            shard_len,
            workers,
            StripeWindowOps {
                make_scratch: || {
                    let mut part_shards = vec![Vec::new(); total_shards];
                    for &idx in read_indices.iter().chain(write_indices.iter()) {
                        if part_shards[idx].is_empty() {
                            part_shards[idx] = vec![0u8; FANOUT_CHUNK_BYTES];
                        }
                    }
                    part_shards
                },
                gather: |shards: &mut &mut [S],
                         part_shards: &mut Vec<Vec<u8>>,
                         range: Range<usize>| {
                    let len = range.len();
                    for &idx in read_indices {
                        part_shards[idx][..len]
                            .copy_from_slice(&shards[idx].as_mut()[range.clone()]);
                    }
                },
                run_local: |shards: &mut &mut [S], range: Range<usize>| {
                    self.reconstruct_chunk_range(plan, shards, range)
                },
                run_remote: move |part_shards: &mut Vec<Vec<u8>>, len| {
                    codec.reconstruct_chunk_range(&plan_owned, part_shards, 0..len);
                },
                scatter: |shards: &mut &mut [S],
                          part_shards: &Vec<Vec<u8>>,
                          range: Range<usize>| {
                    let len = range.len();
                    for &dst_idx in write_indices {
                        shards[dst_idx].as_mut()[range.clone()]
                            .copy_from_slice(&part_shards[dst_idx][..len]);
                    }
                },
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

fn alloc_chunk_buffers(count: usize) -> Vec<Vec<u8>> {
    (0..count).map(|_| vec![0u8; FANOUT_CHUNK_BYTES]).collect()
}

struct StripeWindowOps<FM, FG, FL, FR, FS> {
    make_scratch: FM,
    gather: FG,
    run_local: FL,
    run_remote: FR,
    scatter: FS,
}

/// Runs a stripe pass across `0..shard_len` in bounded windows of
/// `workers * FANOUT_CHUNK_BYTES`, executing the first chunk of each window inline on
/// the caller's slices without copying and fanning the remaining chunks across
/// [`global_fanout_pool`] using fixed-size per-worker scratch buffers recycled in
/// order across every window.
///
/// Callers finish empty and serial work first: `shard_len` is nonzero and `workers`
/// is a [`stripe_worker_count`] result of at least two.
fn run_stripe_windows<State, Scratch, FM, FG, FL, FR, FS>(
    mut state: State,
    shard_len: usize,
    workers: usize,
    mut ops: StripeWindowOps<FM, FG, FL, FR, FS>,
) -> Result<()>
where
    Scratch: Send + 'static,
    FM: Fn() -> Scratch,
    FG: FnMut(&mut State, &mut Scratch, Range<usize>),
    FL: FnMut(&mut State, Range<usize>),
    FR: Fn(&mut Scratch, usize) + Send + Sync + 'static,
    FS: FnMut(&mut State, &Scratch, Range<usize>),
{
    debug_assert!(shard_len > 0 && (2..=MAX_STRIPE_WORKERS).contains(&workers));
    let remote_workers = workers - 1;
    let mut scratch_pool: Vec<Scratch> =
        (0..remote_workers).map(|_| (ops.make_scratch)()).collect();
    let run_remote = Arc::new(ops.run_remote);
    let pool = global_fanout_pool();
    let window_bytes = workers * FANOUT_CHUNK_BYTES;

    for window_start in (0..shard_len).step_by(window_bytes) {
        let window_end = (window_start + window_bytes).min(shard_len);
        let window_len = window_end - window_start;
        if window_len <= FANOUT_CHUNK_BYTES {
            (ops.run_local)(&mut state, window_start..window_end);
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
            (ops.gather)(&mut state, &mut scratch, start..end);
            remote_ranges[slot] = start..end;
            tasks.push((scratch, len));
        }

        let run_remote_window = Arc::clone(&run_remote);
        let ((), remote_res) = pool.join(
            || (ops.run_local)(&mut state, local_range),
            move || {
                pool.map(tasks, move |(mut scratch, len)| {
                    run_remote_window(&mut scratch, len);
                    scratch
                })
            },
        )?;
        let completed = remote_res?;

        for (range, scratch) in remote_ranges[..remote_count].iter().zip(completed) {
            (ops.scatter)(&mut state, &scratch, range.clone());
            scratch_pool.push(scratch);
        }
    }
    Ok(())
}

/// Runs a stripe encode/repair pass with separate input and output slices over
/// [`run_stripe_windows`].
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
    let (input_count, output_count) = (inputs.len(), outputs.len());
    run_stripe_windows(
        (inputs, outputs),
        shard_len,
        workers,
        StripeWindowOps {
            make_scratch: || EncodeScratch {
                inputs: alloc_chunk_buffers(input_count),
                outputs: alloc_chunk_buffers(output_count),
            },
            gather: |(inputs, _): &mut (&[D], &mut [P]),
                     scratch: &mut EncodeScratch,
                     range: Range<usize>| {
                let len = range.len();
                for (dst_buf, src) in scratch.inputs.iter_mut().zip(inputs.iter()) {
                    dst_buf[..len].copy_from_slice(&src.as_ref()[range.clone()]);
                }
            },
            run_local: |(inputs, outputs): &mut (&[D], &mut [P]), range: Range<usize>| {
                run_local(range, inputs, outputs)
            },
            run_remote: move |scratch: &mut EncodeScratch, len| {
                run_remote(&scratch.inputs, &mut scratch.outputs, len)
            },
            scatter: |(_, outputs): &mut (&[D], &mut [P]),
                      scratch: &EncodeScratch,
                      range: Range<usize>| {
                let len = range.len();
                for (dst, src_buf) in outputs.iter_mut().zip(scratch.outputs.iter()) {
                    dst.as_mut()[range.clone()].copy_from_slice(&src_buf[..len]);
                }
            },
        },
    )
}

pub(crate) fn gf_mul_acc_slices<D: AsRef<[u8]>>(
    dst: &mut [u8],
    sources: &[D],
    row: &[u8],
    range: Range<usize>,
) {
    simd::gf_mul_store::<OVERWRITE>(dst, &sources[0].as_ref()[range.clone()], row[0]);
    for (j, src) in sources.iter().enumerate().skip(1) {
        simd::gf_mul_store::<ACCUMULATE>(dst, &src.as_ref()[range.clone()], row[j]);
    }
}

pub(crate) fn gf_mul_acc_indexed<S: AsMut<[u8]>>(
    shards: &mut [S],
    dst_idx: usize,
    source_indices: impl IntoIterator<Item = usize>,
    coeffs: &[u8],
    offset: usize,
    end: usize,
) {
    let mut initialized = false;
    for (src_idx, &coeff) in source_indices.into_iter().zip(coeffs) {
        if coeff == 0 {
            continue;
        }
        let (dst, src) = borrow_dst_src(shards, dst_idx, src_idx);
        if !initialized {
            simd::gf_mul_store::<OVERWRITE>(&mut dst[offset..end], &src[offset..end], coeff);
            initialized = true;
        } else {
            simd::gf_mul_store::<ACCUMULATE>(&mut dst[offset..end], &src[offset..end], coeff);
        }
    }
    if !initialized {
        shards[dst_idx].as_mut()[offset..end].fill(0);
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
    use super::{ErasureCodec, gf_mul_acc_indexed, stripe_worker_count};
    use crate::{LocalReconstructionCode, ReedSolomon, galois::gf_mul, tests::det_bytes};
    use model::{Error, STRIPE_CHUNK_BYTES};

    #[test]
    fn worker_count_keeps_small_stripes_serial_and_caps_forced_and_automatic_counts() {
        let forced = [0, 1, 2, 3, 4, 5, 8, 64];
        let automatic = std::thread::available_parallelism().map_or(1, |n| n.get().min(4));
        let (small, large) = ([1; 8], [1, 1, 2, 3, 4, 4, 4, 4]);
        const KIB: usize = 1024;
        for (len, auto, want) in [
            (0, 1, small),
            (1, 1, small),
            (256 * KIB - 1, 1, small),
            (256 * KIB, automatic, large),
            (256 * KIB + 1, automatic, large),
            (5 * STRIPE_CHUNK_BYTES + 13, automatic, large),
            (8192 * KIB, automatic, large),
        ] {
            assert_eq!(stripe_worker_count(len, None), auto, "len={len} automatic");
            let got = forced.map(|count| stripe_worker_count(len, Some(count)));
            assert_eq!(got, want, "len={len} forced={forced:?}");
        }
    }

    #[test]
    fn multi_worker_boundaries_selective_reconstruct_and_errors() {
        let c = STRIPE_CHUNK_BYTES;
        // Handwritten (len, [(requested_workers, expected_effective_workers)]) matrix:
        // 19 unique (len, effective_workers) pairs across 7 boundary lengths;
        // 8 on the longest multi-window stripe exercises the capped public entry point.
        let cases: &[(usize, &[(usize, usize)])] = &[
            (4 * c - 1, &[(2, 1)]),
            (4 * c, &[(2, 2), (3, 3), (4, 4)]),
            (4 * c + 1, &[(2, 2), (3, 3), (4, 4)]),
            (5 * c, &[(2, 2), (3, 3), (4, 4)]),
            (5 * c + 1, &[(2, 2), (3, 3), (4, 4)]),
            (6 * c + 13, &[(2, 2), (3, 3), (4, 4)]),
            (8 * c + 137, &[(2, 2), (3, 3), (8, 4)]),
        ];
        let rs = ReedSolomon::new(4, 2).unwrap();
        let lrc = LocalReconstructionCode::new(6, 2, 2).unwrap();
        let rs_plan = rs
            .plan_reconstruct(&[false, true, true, true, false, true])
            .unwrap();
        let lrc_local_plan = lrc
            .plan_reconstruct(&[true, false, true, true, true, true, true, true, true, true])
            .unwrap();
        let lrc_full_plan = lrc
            .plan_reconstruct(&[
                false, true, true, false, true, true, false, true, false, true,
            ])
            .unwrap();

        for &(len, plans) in cases {
            let rs_data: Vec<Vec<u8>> = (0..4).map(|i| det_bytes(100 + i, len)).collect();
            let mut rs_ref_p = vec![vec![0u8; len]; 2];
            rs.encode_with_workers(&rs_data, &mut rs_ref_p, Some(1))
                .unwrap();
            let mut rs_orig = rs_data.clone();
            rs_orig.extend(rs_ref_p.clone());

            let lrc_data: Vec<Vec<u8>> = (0..6).map(|i| det_bytes(200 + i, len)).collect();
            let mut lrc_ref_p = vec![vec![0u8; len]; 4];
            lrc.encode_with_workers(&lrc_data, &mut lrc_ref_p, Some(1))
                .unwrap();
            let mut lrc_orig = lrc_data.clone();
            lrc_orig.extend(lrc_ref_p.clone());
            let peers_idx = lrc.local_repair_inputs(2).unwrap();
            let peers: Vec<&[u8]> = peers_idx.iter().map(|&i| lrc_orig[i].as_slice()).collect();

            for &(workers, expected_effective) in plans {
                assert_eq!(
                    stripe_worker_count(len, Some(workers)),
                    expected_effective,
                    "len={len} workers={workers}"
                );
                let mut rs_p = vec![vec![0u8; len]; 2];
                rs.encode_with_workers(&rs_data, &mut rs_p, Some(workers))
                    .unwrap();
                assert_eq!(rs_p, rs_ref_p, "rs encode len={len} workers={workers}");

                let mut rs_shards = rs_orig.clone();
                rs_shards[0].fill(0xA5);
                rs_shards[4].fill(0xA5);
                rs.reconstruct_with_plan_workers(&rs_plan, &mut rs_shards, Some(workers))
                    .unwrap();
                assert_eq!(rs_shards, rs_orig, "rs rec len={len} workers={workers}");

                let mut lrc_p = vec![vec![0u8; len]; 4];
                lrc.encode_with_workers(&lrc_data, &mut lrc_p, Some(workers))
                    .unwrap();
                assert_eq!(lrc_p, lrc_ref_p, "lrc encode len={len} workers={workers}");

                let mut local_dst = vec![0x5Au8; len];
                lrc.reconstruct_local_with_workers(2, &peers, &mut local_dst, Some(workers))
                    .unwrap();
                assert_eq!(
                    local_dst, lrc_orig[2],
                    "lrc local len={len} workers={workers}"
                );

                // Unread healthy shard outside group 0 keeps sentinel bytes untouched.
                let mut sel = lrc_orig.clone();
                sel[1].fill(0xC3);
                sel[4].fill(0xEE);
                lrc.reconstruct_with_plan_workers(&lrc_local_plan, &mut sel, Some(workers))
                    .unwrap();
                assert_eq!(sel[1], lrc_orig[1], "lrc sel len={len} workers={workers}");
                assert!(sel[4].iter().all(|&b| b == 0xEE));

                let mut full = lrc_orig.clone();
                for &idx in &[0usize, 3, 6, 8] {
                    full[idx].fill(0x3C);
                }
                lrc.reconstruct_with_plan_workers(&lrc_full_plan, &mut full, Some(workers))
                    .unwrap();
                assert_eq!(full, lrc_orig, "lrc full len={len} workers={workers}");
            }
            if len == 6 * c + 13 {
                std::thread::scope(|s| {
                    for w in &[2, 3, 4, 4] {
                        s.spawn(|| {
                            let (mut r, mut sl, mut fl) =
                                (rs_orig.clone(), lrc_orig.clone(), lrc_orig.clone());
                            r[0].fill(0xA5);
                            r[4].fill(0xA5);
                            sl[1].fill(0xC3);
                            for &i in &[0, 3, 6, 8] {
                                fl[i].fill(0x3C);
                            }
                            rs.reconstruct_with_plan_workers(&rs_plan, &mut r, Some(*w))
                                .unwrap();
                            lrc.reconstruct_with_plan_workers(&lrc_local_plan, &mut sl, Some(*w))
                                .unwrap();
                            lrc.reconstruct_with_plan_workers(&lrc_full_plan, &mut fl, Some(*w))
                                .unwrap();
                            assert_eq!((&r, &sl, &fl), (&rs_orig, &lrc_orig, &lrc_orig));
                        });
                    }
                });
            }
        }

        // No-ops and fail-closed validation paths.
        let other_lrc = LocalReconstructionCode::new(4, 2, 1).unwrap();
        let mut zero_lrc = vec![Vec::<u8>::new(); 10];
        let all_present = lrc.plan_reconstruct(&[true; 10]).unwrap();
        lrc.reconstruct_with_plan_workers(&all_present, &mut zero_lrc, Some(4))
            .unwrap();
        let mut short_shards = vec![vec![0u8; 4 * c]; 9];
        assert!(matches!(
            lrc.reconstruct_with_plan_workers(&lrc_full_plan, &mut short_shards, Some(4)),
            Err(Error::InvalidArgument(_))
        ));
        let mut bad_len = vec![vec![0u8; 4 * c]; 10];
        bad_len[5].push(0);
        assert!(matches!(
            lrc.reconstruct_with_plan_workers(&lrc_full_plan, &mut bad_len, Some(4)),
            Err(Error::InvalidArgument(_))
        ));
        let mut mismatch_plan_shards = vec![vec![0u8; 4 * c]; 7];
        assert!(matches!(
            other_lrc.reconstruct_with_plan_workers(
                &lrc_full_plan,
                &mut mismatch_plan_shards,
                Some(4)
            ),
            Err(Error::InvalidArgument(_))
        ));
    }

    fn check_rebuild<C: ErasureCodec>(codec: &C, plan: &C::DecodePlan, missing: &[usize]) {
        let len = 5 * STRIPE_CHUNK_BYTES + 13;
        let (data_count, parity_count) = (codec.data_shards(), codec.parity_shards());
        let mut orig: Vec<_> = (0..data_count as u64).map(|i| det_bytes(i, len)).collect();
        let mut parity = vec![vec![0u8; len]; parity_count];
        codec
            .encode_with_workers(&orig, &mut parity, Some(1))
            .unwrap();
        orig.append(&mut parity);
        for workers in [1, 2, 4] {
            let mut shards = orig.clone();
            for &idx in missing {
                shards[idx].fill(0xA5);
            }
            codec
                .reconstruct_with_plan_workers(plan, &mut shards, Some(workers))
                .unwrap();
            for (idx, (got, want)) in shards.iter().zip(&orig).enumerate() {
                let name = C::NAME;
                assert!(got == want, "{name} {missing:?} w={workers} shard={idx}");
            }
        }
    }

    #[test]
    fn parity_only_and_mixed_loss_restore_the_original_stripes() {
        let rs = ReedSolomon::new(4, 2).unwrap();
        for missing in [&[4, 5][..], &[1, 5]] {
            let present: Vec<_> = (0..6).map(|i| !missing.contains(&i)).collect();
            check_rebuild(&rs, &rs.plan_reconstruct(&present).unwrap(), missing);
        }
        let lrc = LocalReconstructionCode::new(6, 2, 2).unwrap();
        let cases: &[(&[usize], &[usize], &[usize])] = &[
            (&[1], &[0, 2, 6], &[1]),
            (&[0, 1], &[2, 3, 4, 5, 6, 8], &[0, 1]),
            (&[0, 1, 6], &[2, 3, 4, 5, 8, 9], &[0, 1, 6]),
            (&[9], &[0, 1, 2, 3, 4, 5], &[9]),
            (&[6, 7, 8, 9], &[0, 1, 2, 3, 4, 5], &[6, 7, 8, 9]),
            (&[0, 3, 4, 9], &[1, 2, 5, 6, 7, 8], &[0, 3, 4, 9]),
            (&[0, 1, 7, 9], &[2, 3, 4, 5, 6, 8], &[0, 1, 7, 9]),
        ];
        for &(missing, want_reads, want_writes) in cases {
            let present: Vec<_> = (0..10).map(|i| !missing.contains(&i)).collect();
            let plan = lrc.plan_reconstruct(&present).unwrap();
            assert_eq!(
                LocalReconstructionCode::parallel_indices(&plan),
                (want_reads, want_writes),
                "missing={missing:?}"
            );
            check_rebuild(&lrc, &plan, missing);
        }
        for missing in [&[0, 1, 2, 6][..], &[0, 1, 3, 4, 8]] {
            let present: Vec<_> = (0..10).map(|i| !missing.contains(&i)).collect();
            assert!(matches!(
                lrc.plan_reconstruct(&present),
                Err(Error::Corruption(_))
            ));
        }
    }

    #[test]
    fn zero_coefficients_keep_source_order_and_touch_only_the_range() {
        let orig: Vec<_> = (0..5).map(|i| det_bytes(300 + i, 80)).collect();
        let sources = [4, 0, 3];
        for row in [[0, 7, 9], [5, 0, 9], [5, 7, 0], [0, 0, 9], [0, 0, 0]] {
            let (mut got, mut want) = (orig.clone(), orig.clone());
            for (at, byte) in want[2].iter_mut().enumerate().take(70).skip(3) {
                let products = sources
                    .iter()
                    .zip(row)
                    .map(|(&s, c)| gf_mul(orig[s][at], c));
                *byte = products.fold(0, |sum, product| sum ^ product);
            }
            gf_mul_acc_indexed(&mut got, 2, sources, &row, 3, 70);
            assert_eq!(got, want, "row={row:?}");
        }
    }
}
