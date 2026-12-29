//! SIMD-accelerated erasure coding core (`RS(k, m)` and `LRC(k, l, r)`) over
//! `GF(2^8)` with fail-closed BLAKE3 integrity verification and cache-friendly
//! 64 KiB stripe streaming for 64 MiB immutable segments.
//!
//! `unsafe` code is strictly isolated inside [`simd`]; all field math, matrix
//! solvers, codecs, and verified streaming wrappers forbid `unsafe`.

#![deny(unsafe_code)]

mod galois;
mod lrc;
mod rs;
mod simd;
mod stripe;

#[cfg(test)]
mod tests;

pub use lrc::{LocalReconstructionCode, LrcDecodePlan};
use model::{ChunkId, Error, Result};
pub use rs::{ReedSolomon, RsDecodePlan};

/// Common interface implemented by [`ReedSolomon`] and [`LocalReconstructionCode`].
#[forbid(unsafe_code)]
pub trait ErasureCodec {
    type DecodePlan;

    /// Number of data shards (`k`).
    fn data_shards(&self) -> usize;

    /// Total number of parity shards (`m` for RS, `l + r` for LRC).
    fn parity_shards(&self) -> usize;

    /// Total shards per stripe (`data_shards + parity_shards`).
    fn total_shards(&self) -> usize {
        self.data_shards() + self.parity_shards()
    }

    /// Encodes `data` into caller-provided `parity` buffers without per-stripe allocations.
    fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(&self, data: &[D], parity: &mut [P]) -> Result<()>;

    /// Builds a reusable decode plan for the given `present` bitmap.
    fn plan_reconstruct(&self, present: &[bool]) -> Result<Self::DecodePlan>;

    /// Executes a precomputed decode plan in place without per-stripe allocations.
    fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
    ) -> Result<()>;
}

#[forbid(unsafe_code)]
impl ErasureCodec for ReedSolomon {
    type DecodePlan = RsDecodePlan;

    fn data_shards(&self) -> usize {
        self.data_shards()
    }

    fn parity_shards(&self) -> usize {
        self.parity_shards()
    }

    fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(&self, data: &[D], parity: &mut [P]) -> Result<()> {
        ReedSolomon::encode(self, data, parity)
    }

    fn plan_reconstruct(&self, present: &[bool]) -> Result<Self::DecodePlan> {
        ReedSolomon::plan_reconstruct(self, present)
    }

    fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        ReedSolomon::reconstruct_with_plan(self, plan, shards)
    }
}

#[forbid(unsafe_code)]
impl ErasureCodec for LocalReconstructionCode {
    type DecodePlan = LrcDecodePlan;

    fn data_shards(&self) -> usize {
        self.data_shards()
    }

    fn parity_shards(&self) -> usize {
        self.parity_shards()
    }

    fn encode<D: AsRef<[u8]>, P: AsMut<[u8]>>(&self, data: &[D], parity: &mut [P]) -> Result<()> {
        LocalReconstructionCode::encode(self, data, parity)
    }

    fn plan_reconstruct(&self, present: &[bool]) -> Result<Self::DecodePlan> {
        LocalReconstructionCode::plan_reconstruct(self, present)
    }

    fn reconstruct_with_plan<S: AsMut<[u8]>>(
        &self,
        plan: &Self::DecodePlan,
        shards: &mut [S],
    ) -> Result<()> {
        LocalReconstructionCode::reconstruct_with_plan(self, plan, shards)
    }
}

/// Fail-closed verified reconstruction:
/// 1. Verifies the BLAKE3 digest of every shard marked `present[i]` BEFORE trusting it.
///    Any corrupted shard is demoted to an erasure and rebuilt.
/// 2. Reconstructs all missing and corrupted shards in place.
/// 3. Verifies the BLAKE3 digest of every reconstructed shard before returning `Ok(())`.
#[forbid(unsafe_code)]
pub fn reconstruct_verified<C: ErasureCodec, S: AsMut<[u8]>>(
    codec: &C,
    shards: &mut [S],
    present: &[bool],
    expected_hashes: &[ChunkId],
) -> Result<()> {
    let total = codec.total_shards();
    if shards.len() != total {
        return Err(Error::InvalidArgument("shard buffer count mismatch".into()));
    }
    if present.len() != total {
        return Err(Error::InvalidArgument(
            "presence bitmap length mismatch".into(),
        ));
    }
    if expected_hashes.len() != total {
        return Err(Error::InvalidArgument(
            "expected hash count mismatch".into(),
        ));
    }

    let shard_len = shards[0].as_mut().len();
    if shards.iter_mut().any(|s| s.as_mut().len() != shard_len) {
        return Err(Error::InvalidArgument(
            "all shards must have equal length".into(),
        ));
    }

    // Step 1: Verify all present shards BEFORE trusting them.
    let mut effective_present = present.to_vec();
    for (idx, (shard, &expected)) in shards.iter_mut().zip(expected_hashes.iter()).enumerate() {
        if effective_present[idx] && ChunkId::from_bytes(shard.as_mut()) != expected {
            effective_present[idx] = false;
        }
    }

    let reconstructed_shards: Vec<usize> = (0..total).filter(|&i| !effective_present[i]).collect();
    if reconstructed_shards.is_empty() {
        return Ok(());
    }

    // Step 2: Plan and reconstruct all missing + demoted-corrupted shards.
    let plan = codec.plan_reconstruct(&effective_present)?;
    codec.reconstruct_with_plan(&plan, shards)?;

    // Step 3: Verify BLAKE3 of every reconstructed shard before returning Ok.
    for &idx in &reconstructed_shards {
        let actual = ChunkId::from_bytes(shards[idx].as_mut());
        if actual != expected_hashes[idx] {
            return Err(Error::Corruption(
                format!("reconstructed shard {idx} failed BLAKE3 verification").into(),
            ));
        }
    }

    Ok(())
}
