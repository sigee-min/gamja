//! Systematic Reed-Solomon `RS(k, m)` erasure coding over `GF(2^8)` using a
//! column-scaled Cauchy generator matrix.
//!
//! Scaling column `j` by `C[0, j]^(-1)` preserves the MDS property (every square
//! submatrix remains invertible) while guaranteeing parity row `0` is all `1`s,
//! so `RS(k, 1)` encoding and single-data-shard recovery execute on pure XOR.

#![forbid(unsafe_code)]

use std::ops::Range;

use model::{Error, Result};

use crate::{
    galois::{GF_INV, gf_mul, invert_square},
    stripe::{
        StripeCodec, gf_mul_acc_indexed, gf_mul_acc_parity, gf_mul_acc_slices, stripe_chunks,
    },
};

/// Systematic Reed-Solomon `RS(k, m)` codec backed by a column-scaled Cauchy matrix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReedSolomon {
    data_shards: usize,
    parity_shards: usize,
    /// Row-major `parity_shards x data_shards` parity matrix. Row 0 is all `1`s.
    parity_matrix: Vec<u8>,
}

/// Reusable, zero-allocation-per-stripe decoding plan for [`ReedSolomon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsDecodePlan {
    data_shards: usize,
    parity_shards: usize,
    missing_data: Vec<usize>,
    missing_parity: Vec<usize>,
    source_shards: Vec<usize>,
    /// Row-major `missing_data.len() x source_shards.len()` decode coefficients.
    decode_matrix: Vec<u8>,
    /// Sorted surviving shard indices read when executing this plan.
    shards_read: Vec<usize>,
}

impl RsDecodePlan {
    /// Returns the sorted surviving shard indices read by this plan.
    pub fn shards_read(&self) -> &[usize] {
        &self.shards_read
    }

    /// Returns true if all data/parity reconstruction steps use only XOR/copy
    /// coefficients (`0` or `1`, no general GF multiplication).
    #[cfg(test)]
    pub(crate) fn is_pure_xor(&self) -> bool {
        self.decode_matrix.iter().all(|&c| c <= 1) && self.missing_parity.iter().all(|&p| p == 0)
    }

    fn write_indices(&self) -> Vec<usize> {
        let mut out = Vec::with_capacity(self.missing_data.len() + self.missing_parity.len());
        out.extend_from_slice(&self.missing_data);
        out.extend(self.missing_parity.iter().map(|&p| self.data_shards + p));
        out
    }
}

impl ReedSolomon {
    /// Creates a new `RS(data_shards, parity_shards)` codec.
    ///
    /// Requires `data_shards >= 1`, `parity_shards >= 1`, and
    /// `data_shards + parity_shards <= 255`.
    pub fn new(data_shards: usize, parity_shards: usize) -> Result<Self> {
        if data_shards == 0 {
            return Err(Error::InvalidArgument("RS data_shards must be >= 1".into()));
        }
        if parity_shards == 0 {
            return Err(Error::InvalidArgument(
                "RS parity_shards must be >= 1".into(),
            ));
        }
        let total = data_shards
            .checked_add(parity_shards)
            .ok_or(Error::InvalidArgument("RS shard count overflow".into()))?;
        if total > 255 {
            return Err(Error::InvalidArgument(
                "RS data_shards + parity_shards must be <= 255".into(),
            ));
        }

        // Standard Cauchy matrix C[i, j] = 1 / (x_i ^ y_j) with x_i = i (0..m)
        // and y_j = m + j (m..m+k), then column-scaled by C[0, j]^(-1) = (m + j).
        let mut parity_matrix = vec![0u8; parity_shards * data_shards];
        for i in 0..parity_shards {
            let x_i = i as u8;
            for j in 0..data_shards {
                let y_j = (parity_shards + j) as u8;
                let c_ij = GF_INV[(x_i ^ y_j) as usize];
                let scaled = gf_mul(c_ij, y_j);
                if i == 0 {
                    debug_assert_eq!(scaled, 1);
                }
                parity_matrix[i * data_shards + j] = scaled;
            }
        }

        Ok(Self {
            data_shards,
            parity_shards,
            parity_matrix,
        })
    }

    /// Number of data shards (`k`).
    pub fn data_shards(&self) -> usize {
        self.data_shards
    }

    /// Number of parity shards (`m`).
    pub fn parity_shards(&self) -> usize {
        self.parity_shards
    }

    /// Total shards per stripe (`k + m`).
    pub fn total_shards(&self) -> usize {
        self.data_shards + self.parity_shards
    }

    /// Returns the `data_shards`-length encoding row for parity shard `parity_idx`.
    pub(crate) fn parity_row(&self, parity_idx: usize) -> &[u8] {
        let start = parity_idx * self.data_shards;
        &self.parity_matrix[start..start + self.data_shards]
    }

    /// Encodes `data` (`k` equal-length slices) into caller-supplied `parity`
    /// (`m` equal-length slices) without per-stripe heap allocations.
    pub fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
    ) -> Result<()> {
        self.encode_inner(data, parity, None)
    }

    #[doc(hidden)]
    pub fn encode_with_workers<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        workers: usize,
    ) -> Result<()> {
        self.encode_inner(data, parity, Some(workers))
    }

    /// Computes a reusable decode plan for the given `present` bitmap (`k + m` entries).
    ///
    /// Fails closed with [`Error::Corruption`] if fewer than `k` shards survive.
    pub fn plan_reconstruct(&self, present: &[bool]) -> Result<RsDecodePlan> {
        let total = self.total_shards();
        if present.len() != total {
            return Err(Error::InvalidArgument(
                "RS presence bitmap length mismatch".into(),
            ));
        }

        let mut missing_data = Vec::new();
        let mut present_data = Vec::new();
        for (j, &is_present) in present[..self.data_shards].iter().enumerate() {
            if is_present {
                present_data.push(j);
            } else {
                missing_data.push(j);
            }
        }

        let mut missing_parity = Vec::new();
        let mut present_parity = Vec::new();
        for (p, &is_present) in present[self.data_shards..].iter().enumerate() {
            if is_present {
                present_parity.push(p);
            } else {
                missing_parity.push(p);
            }
        }

        if missing_data.is_empty() && missing_parity.is_empty() {
            return Ok(RsDecodePlan {
                data_shards: self.data_shards,
                parity_shards: self.parity_shards,
                missing_data,
                missing_parity,
                source_shards: Vec::new(),
                decode_matrix: Vec::new(),
                shards_read: Vec::new(),
            });
        }

        let t = missing_data.len();
        if t > present_parity.len() {
            return Err(Error::Corruption(
                format!(
                    "insufficient surviving shards for RS({}, {}): need {}, have {}",
                    self.data_shards,
                    self.parity_shards,
                    self.data_shards,
                    present_data.len() + present_parity.len(),
                )
                .into(),
            ));
        }

        if t == 0 {
            return Ok(RsDecodePlan {
                data_shards: self.data_shards,
                parity_shards: self.parity_shards,
                missing_data,
                missing_parity,
                source_shards: Vec::new(),
                decode_matrix: Vec::new(),
                shards_read: (0..self.data_shards).collect(),
            });
        }

        // Prefer lower-indexed parities first so parity 0 (all 1s) is always picked
        // for single-data-shard losses -> pure XOR fast path.
        let chosen_parities = &present_parity[..t];
        let mut sub = vec![0u8; t * t];
        for (a, &p) in chosen_parities.iter().enumerate() {
            let row = self.parity_row(p);
            for (b, &m_j) in missing_data.iter().enumerate() {
                sub[a * t + b] = row[m_j];
            }
        }

        let inv = invert_square(&sub, t).ok_or_else(|| {
            Error::Corruption(
                format!(
                    "singular RS({}, {}) decode submatrix",
                    self.data_shards, self.parity_shards
                )
                .into(),
            )
        })?;

        let mut source_shards = Vec::with_capacity(self.data_shards);
        for &p in chosen_parities {
            source_shards.push(self.data_shards + p);
        }
        source_shards.extend_from_slice(&present_data);

        let src_count = source_shards.len();
        let mut decode_matrix = vec![0u8; t * src_count];
        let mut read_mask = vec![false; total];

        for a in 0..t {
            for b in 0..t {
                let coeff = inv[a * t + b];
                decode_matrix[a * src_count + b] = coeff;
                if coeff != 0 {
                    read_mask[source_shards[b]] = true;
                }
            }
            for (idx, &d_j) in present_data.iter().enumerate() {
                let mut acc = 0u8;
                for (b, &p) in chosen_parities.iter().enumerate() {
                    acc ^= gf_mul(inv[a * t + b], self.parity_row(p)[d_j]);
                }
                decode_matrix[a * src_count + t + idx] = acc;
                if acc != 0 {
                    read_mask[d_j] = true;
                }
            }
        }

        if !missing_parity.is_empty() {
            for &d_j in &present_data {
                read_mask[d_j] = true;
            }
        }

        let shards_read = (0..total).filter(|&i| read_mask[i]).collect();

        Ok(RsDecodePlan {
            data_shards: self.data_shards,
            parity_shards: self.parity_shards,
            missing_data,
            missing_parity,
            source_shards,
            decode_matrix,
            shards_read,
        })
    }

    /// Executes a precomputed [`RsDecodePlan`] in place with zero heap allocations.
    pub fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &RsDecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        self.reconstruct_with_plan_inner(plan, shards, None)
    }

    #[doc(hidden)]
    pub fn reconstruct_with_plan_workers<S: AsMut<[u8]>>(
        &self,
        plan: &RsDecodePlan,
        shards: &mut [S],
        workers: usize,
    ) -> Result<()> {
        self.reconstruct_with_plan_inner(plan, shards, Some(workers))
    }

    /// Reconstructs all missing shards (`!present[i]`) in place and returns the
    /// sorted list of surviving shard indices read during reconstruction.
    pub fn reconstruct<S: AsMut<[u8]>>(
        &self,
        shards: &mut [S],
        present: &[bool],
    ) -> Result<Vec<usize>> {
        let plan = self.plan_reconstruct(present)?;
        self.reconstruct_with_plan(&plan, shards)?;
        Ok(plan.shards_read)
    }
}

impl StripeCodec for ReedSolomon {
    type Plan = RsDecodePlan;
    const NAME: &'static str = "RS";
    fn shape(&self) -> (usize, usize) {
        (self.data_shards, self.parity_shards())
    }

    fn validate_plan(&self, plan: &Self::Plan) -> Result<()> {
        if plan.data_shards != self.data_shards || plan.parity_shards != self.parity_shards {
            return Err(Error::InvalidArgument(
                "RS decode plan does not match codec parameters".into(),
            ));
        }
        Ok(())
    }
    fn is_noop(plan: &Self::Plan) -> bool {
        plan.missing_data.is_empty() && plan.missing_parity.is_empty()
    }

    fn parallel_indices(plan: &Self::Plan) -> (&[usize], Vec<usize>) {
        (plan.shards_read(), plan.write_indices())
    }

    fn encode_range<D: AsRef<[u8]>, P: AsMut<[u8]>>(
        &self,
        data: &[D],
        parity: &mut [P],
        range: Range<usize>,
    ) {
        for (offset, end) in stripe_chunks(range) {
            for (p_idx, parity_shard) in parity.iter_mut().enumerate() {
                let row = self.parity_row(p_idx);
                gf_mul_acc_slices(
                    &mut parity_shard.as_mut()[offset..end],
                    data,
                    row,
                    offset..end,
                );
            }
        }
    }

    fn reconstruct_chunk_range<S: AsMut<[u8]>>(
        &self,
        plan: &RsDecodePlan,
        shards: &mut [S],
        range: Range<usize>,
    ) {
        let src_count = plan.source_shards.len();
        for (offset, end) in stripe_chunks(range) {
            for (a, &dst_idx) in plan.missing_data.iter().enumerate() {
                let row = &plan.decode_matrix[a * src_count..(a + 1) * src_count];
                gf_mul_acc_indexed(shards, dst_idx, &plan.source_shards, row, offset, end);
            }

            for &p_idx in &plan.missing_parity {
                let dst_idx = self.data_shards + p_idx;
                gf_mul_acc_parity(shards, dst_idx, self.parity_row(p_idx), offset, end);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_bytes(seed: u64, len: usize) -> Vec<u8> {
        let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
        let mut out = vec![0u8; len];
        for chunk in out.chunks_mut(8) {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            let bytes = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        out
    }

    #[test]
    fn rs_parallel_encode_and_reconstruct_match_serial_bit_exact() {
        for &(k, m) in &[(2, 1), (4, 2), (6, 3), (10, 4)] {
            let rs = ReedSolomon::new(k, m).unwrap();
            for &shard_len in &[
                64 * 1024 - 1,
                256 * 1024 - 1,
                256 * 1024,
                300 * 1024 + 137,
                400 * 1024 + 137,
                512 * 1024 + 1,
                640 * 1024 + 17,
            ] {
                let data: Vec<Vec<u8>> = (0..rs.data_shards())
                    .map(|i| test_bytes(0x5253_0000 + (k as u64) * 100 + i as u64, shard_len))
                    .collect();
                let mut par_parity = vec![vec![0u8; shard_len]; rs.parity_shards()];
                let mut ser_parity = vec![vec![0u8; shard_len]; rs.parity_shards()];
                rs.encode(&data, &mut par_parity).unwrap();
                rs.encode_with_workers(&data, &mut ser_parity, 1).unwrap();
                assert_eq!(par_parity, ser_parity);

                let mut missing = Vec::with_capacity(m);
                missing.push(0);
                if m >= 2 {
                    missing.push(k);
                }
                for extra in 2..m {
                    missing.push(extra.min(k - 1));
                }
                missing.sort_unstable();
                missing.dedup();

                let mut present = vec![true; rs.total_shards()];
                for &idx in &missing {
                    present[idx] = false;
                }
                let plan = rs.plan_reconstruct(&present).unwrap();

                let mut par_shards = data.clone();
                par_shards.extend(par_parity.clone());
                let mut ser_shards = data;
                ser_shards.extend(ser_parity);
                for &idx in &missing {
                    par_shards[idx].fill(0x5A);
                    ser_shards[idx].fill(0x5A);
                }
                rs.reconstruct_with_plan(&plan, &mut par_shards).unwrap();
                rs.reconstruct_with_plan_workers(&plan, &mut ser_shards, 1)
                    .unwrap();
                assert_eq!(par_shards, ser_shards);
            }
        }
    }

    #[test]
    fn rs_concurrent_stripes_on_bounded_fanout_pool_match_serial() {
        use std::sync::{Arc, Barrier};

        let rs = Arc::new(ReedSolomon::new(6, 3).unwrap());
        let shard_len = 256 * 1024 + 137;
        let data: Arc<Vec<Vec<u8>>> = Arc::new(
            (0..rs.data_shards())
                .map(|i| test_bytes(0xEC00_5253 + i as u64, shard_len))
                .collect(),
        );
        let mut expected_parity = vec![vec![0u8; shard_len]; rs.parity_shards()];
        rs.encode_with_workers(&data, &mut expected_parity, 1)
            .unwrap();
        let expected_parity = Arc::new(expected_parity);

        let callers = 8usize;
        let barrier = Arc::new(Barrier::new(callers));
        let handles: Vec<_> = (0..callers)
            .map(|cid| {
                let rs = Arc::clone(&rs);
                let data = Arc::clone(&data);
                let expected_parity = Arc::clone(&expected_parity);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    let mut parity = vec![vec![0u8; shard_len]; rs.parity_shards()];
                    rs.encode(&data, &mut parity).unwrap();
                    assert_eq!(parity, *expected_parity);

                    let mut shards = (*data).clone();
                    shards.extend(parity);
                    let mut present = vec![true; rs.total_shards()];
                    let d_miss = cid % rs.data_shards();
                    let p_miss = rs.data_shards() + (cid % rs.parity_shards());
                    present[d_miss] = false;
                    present[p_miss] = false;
                    shards[d_miss].fill(0xA5);
                    shards[p_miss].fill(0xA5);
                    rs.reconstruct(&mut shards, &present).unwrap();
                    assert_eq!(shards[d_miss], data[d_miss]);
                    assert_eq!(shards[p_miss], expected_parity[p_miss - rs.data_shards()]);
                })
            })
            .collect();
        for h in handles {
            h.join().expect("concurrent RS stripe worker panicked");
        }

        let pool = model::exec::global_fanout_pool();
        assert!(pool.active_workers() >= 1 && pool.active_workers() <= pool.max_workers());
    }
}
