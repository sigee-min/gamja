//! Decode planning for [`LocalReconstructionCode`].

#![forbid(unsafe_code)]

use std::sync::Arc;

use model::{Error, Result};

use super::LocalReconstructionCode;
use crate::galois::{gf_mul, select_and_invert_rows};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct LocalXorStep {
    pub(super) target: usize,
    pub(super) sources: Vec<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct MatrixStep {
    pub(super) targets: Vec<usize>,
    pub(super) sources: Vec<usize>,
    /// Row-major `targets.len() x sources.len()` decode coefficients.
    pub(super) coeffs: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct LrcDecodePlanData {
    data_shards: usize,
    local_parities: usize,
    global_parities: usize,
    pub(super) local_data_steps: Vec<LocalXorStep>,
    pub(super) matrix_step: Option<MatrixStep>,
    pub(super) missing_local_steps: Vec<LocalXorStep>,
    pub(super) missing_global: Vec<usize>,
    /// Sorted surviving shard indices read when executing this plan.
    shards_read: Vec<usize>,
    /// Ordered shard indices written when executing this plan.
    shards_written: Vec<usize>,
}

/// Reusable, zero-allocation-per-stripe decoding plan for [`LocalReconstructionCode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LrcDecodePlan(Arc<LrcDecodePlanData>);

impl LrcDecodePlan {
    /// Returns the sorted surviving shard indices read by this plan.
    pub(crate) fn shards_read(&self) -> &[usize] {
        &self.0.shards_read
    }

    pub(super) fn shards_written(&self) -> &[usize] {
        &self.0.shards_written
    }

    pub(super) fn data(&self) -> &LrcDecodePlanData {
        &self.0
    }

    pub(super) fn matches_codec(
        &self,
        data_shards: usize,
        local_parities: usize,
        global_parities: usize,
    ) -> bool {
        self.0.data_shards == data_shards
            && self.0.local_parities == local_parities
            && self.0.global_parities == global_parities
    }

    pub(super) fn is_noop(&self) -> bool {
        self.0.shards_written.is_empty()
    }
}

struct ParityCandidates {
    shard_ids: Vec<usize>,
    full_rows: Vec<Vec<u8>>,
    proj_rows: Vec<Vec<u8>>,
}

impl LocalReconstructionCode {
    /// Computes a reusable decode plan for `present` (`k + l + r` entries).
    ///
    /// Pass 1 peels any local group missing 1 data shard via pure XOR (`k / l` reads).
    /// Pass 2 solves remaining missing data shards via rank-revealing Gaussian
    /// elimination over surviving local and global parity rows.
    /// Pass 3 re-encodes any missing local or global parities.
    /// Fails closed with [`Error::Corruption`] if the remaining system is rank-deficient.
    pub fn plan_reconstruct(&self, present: &[bool]) -> Result<LrcDecodePlan> {
        let total = self.total_shards();
        if present.len() != total {
            return Err(Error::InvalidArgument(
                "LRC presence bitmap length mismatch".into(),
            ));
        }

        let mut known = present.to_vec();
        let mut read_mask = vec![false; total];

        let local_data_steps = self.plan_local_peel(&mut known, &mut read_mask);
        let matrix_step = self.plan_matrix_step(present, &known, &mut read_mask)?;
        let (missing_local_steps, missing_global) =
            self.plan_parity_reencode(present, &mut read_mask);
        let shards_read = (0..total).filter(|&i| read_mask[i]).collect();
        let matrix_len = matrix_step.as_ref().map_or(0, |s| s.targets.len());
        let mut shards_written = Vec::with_capacity(
            local_data_steps.len() + matrix_len + missing_local_steps.len() + missing_global.len(),
        );
        shards_written.extend(local_data_steps.iter().map(|s| s.target));
        if let Some(step) = &matrix_step {
            shards_written.extend_from_slice(&step.targets);
        }
        shards_written.extend(missing_local_steps.iter().map(|s| s.target));
        let global_base = self.data_shards + self.local_parities;
        shards_written.extend(missing_global.iter().map(|&g| global_base + g));

        Ok(LrcDecodePlan(Arc::new(LrcDecodePlanData {
            data_shards: self.data_shards,
            local_parities: self.local_parities,
            global_parities: self.global_parities,
            local_data_steps,
            matrix_step,
            missing_local_steps,
            missing_global,
            shards_read,
            shards_written,
        })))
    }

    /// Pass 1: Local-peel XOR for any group with exactly 1 missing data shard
    /// and a surviving local parity shard.
    fn plan_local_peel(&self, known: &mut [bool], read_mask: &mut [bool]) -> Vec<LocalXorStep> {
        let k = self.data_shards;
        let g = self.group_size;
        let mut local_data_steps = Vec::new();
        for grp in 0..self.local_parities {
            let local_idx = k + grp;
            if !known[local_idx] {
                continue;
            }
            let start = grp * g;
            let end = start + g;
            let mut missing_in_group = None;
            let mut missing_count = 0usize;
            for (j, &is_known) in known[start..end].iter().enumerate() {
                if !is_known {
                    missing_in_group = Some(start + j);
                    missing_count += 1;
                }
            }
            if missing_count == 1
                && let Some(target) = missing_in_group
            {
                let mut sources = Vec::with_capacity(g);
                for (j, read_slot) in read_mask.iter_mut().enumerate().take(end).skip(start) {
                    if j != target {
                        sources.push(j);
                        *read_slot = true;
                    }
                }
                sources.push(local_idx);
                read_mask[local_idx] = true;
                local_data_steps.push(LocalXorStep { target, sources });
                known[target] = true;
            }
        }
        local_data_steps
    }

    /// Pass 2: Rank-revealing Gaussian elimination for remaining missing data shards.
    fn plan_matrix_step(
        &self,
        present: &[bool],
        known: &[bool],
        read_mask: &mut [bool],
    ) -> Result<Option<MatrixStep>> {
        let k = self.data_shards;
        let l = self.local_parities;
        let r = self.global_parities;
        let missing_data: Vec<usize> = (0..k).filter(|&j| !known[j]).collect();
        if missing_data.is_empty() {
            return Ok(None);
        }
        let known_data: Vec<usize> = (0..k).filter(|&j| known[j]).collect();
        let t = missing_data.len();

        let candidates = self.collect_parity_candidates(present, &missing_data);
        let (selected, inv) =
            select_and_invert_rows(&candidates.proj_rows, t).ok_or_else(|| {
                Error::Corruption(
                    format!("unrecoverable erasure pattern for LRC({k}, {l}, {r})").into(),
                )
            })?;

        Ok(Some(build_pruned_matrix_step(
            missing_data,
            &known_data,
            &candidates,
            &selected,
            &inv,
            present,
            read_mask,
        )))
    }

    fn collect_parity_candidates(
        &self,
        present: &[bool],
        missing_data: &[usize],
    ) -> ParityCandidates {
        let k = self.data_shards;
        let l = self.local_parities;
        let r = self.global_parities;
        let g = self.group_size;
        let mut shard_ids = Vec::with_capacity(l + r);
        let mut full_rows: Vec<Vec<u8>> = Vec::with_capacity(l + r);
        let mut proj_rows: Vec<Vec<u8>> = Vec::with_capacity(l + r);

        // Prefer surviving local parities whose group touches missing_data.
        for grp in 0..l {
            let local_idx = k + grp;
            if !present[local_idx] {
                continue;
            }
            let start = grp * g;
            let end = start + g;
            if !missing_data.iter().any(|&m| m >= start && m < end) {
                continue;
            }
            let mut full_row = vec![0u8; k];
            full_row[start..end].fill(1);
            let proj_row = missing_data.iter().map(|&m| full_row[m]).collect();
            shard_ids.push(local_idx);
            full_rows.push(full_row);
            proj_rows.push(proj_row);
        }

        // Follow with surviving global parities.
        for i in 0..r {
            let global_idx = k + l + i;
            if !present[global_idx] {
                continue;
            }
            let row = self.global_row(i);
            let proj_row = missing_data.iter().map(|&m| row[m]).collect();
            shard_ids.push(global_idx);
            full_rows.push(row.to_vec());
            proj_rows.push(proj_row);
        }

        ParityCandidates {
            shard_ids,
            full_rows,
            proj_rows,
        }
    }

    /// Pass 3: Re-encode any missing local or global parities from the k data shards.
    fn plan_parity_reencode(
        &self,
        present: &[bool],
        read_mask: &mut [bool],
    ) -> (Vec<LocalXorStep>, Vec<usize>) {
        let k = self.data_shards;
        let l = self.local_parities;
        let g = self.group_size;
        let mut missing_local_steps = Vec::new();
        for grp in 0..l {
            let local_idx = k + grp;
            if !present[local_idx] {
                let start = grp * g;
                let end = start + g;
                let sources: Vec<usize> = (start..end).collect();
                for &j in &sources {
                    if present[j] {
                        read_mask[j] = true;
                    }
                }
                missing_local_steps.push(LocalXorStep {
                    target: local_idx,
                    sources,
                });
            }
        }

        let mut missing_global = Vec::new();
        for i in 0..self.global_parities {
            let global_idx = k + l + i;
            if !present[global_idx] {
                missing_global.push(i);
                for (j, &is_present) in present[..k].iter().enumerate() {
                    if is_present {
                        read_mask[j] = true;
                    }
                }
            }
        }
        (missing_local_steps, missing_global)
    }
}

/// Build decode coefficients over `[chosen_parities..., known_data...]` and prune
/// columns that are identically zero across all `t` target rows.
fn build_pruned_matrix_step(
    missing_data: Vec<usize>,
    known_data: &[usize],
    candidates: &ParityCandidates,
    selected: &[usize],
    inv: &[u8],
    present: &[bool],
    read_mask: &mut [bool],
) -> MatrixStep {
    let t = missing_data.len();
    let raw_src_count = t + known_data.len();
    let mut raw_sources = Vec::with_capacity(raw_src_count);
    for &sel in selected {
        raw_sources.push(candidates.shard_ids[sel]);
    }
    raw_sources.extend_from_slice(known_data);

    let mut raw_coeffs = vec![0u8; t * raw_src_count];
    for a in 0..t {
        for b in 0..t {
            raw_coeffs[a * raw_src_count + b] = inv[a * t + b];
        }
        for (idx, &d_j) in known_data.iter().enumerate() {
            let mut acc = 0u8;
            for (b, &sel) in selected.iter().enumerate() {
                acc ^= gf_mul(inv[a * t + b], candidates.full_rows[sel][d_j]);
            }
            raw_coeffs[a * raw_src_count + t + idx] = acc;
        }
    }

    let active_cols: Vec<usize> = (0..raw_src_count)
        .filter(|&col| (0..t).any(|a| raw_coeffs[a * raw_src_count + col] != 0))
        .collect();
    let active_count = active_cols.len();
    let mut sources = Vec::with_capacity(active_count);
    for &col in &active_cols {
        let src = raw_sources[col];
        sources.push(src);
        if present[src] {
            read_mask[src] = true;
        }
    }

    let mut coeffs = vec![0u8; t * active_count];
    for a in 0..t {
        for (new_col, &old_col) in active_cols.iter().enumerate() {
            coeffs[a * active_count + new_col] = raw_coeffs[a * raw_src_count + old_col];
        }
    }

    MatrixStep {
        targets: missing_data,
        sources,
        coeffs,
    }
}
