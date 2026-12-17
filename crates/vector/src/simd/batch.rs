//! Multi-query FastScan32 SIMD batch kernel dispatch.

#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(target_arch = "aarch64")]
use super::neon;
#[cfg(target_arch = "x86_64")]
use super::{avx2, avx512};
use super::{
    scalar::{fastscan32_lut_blocks_batch_scalar, fastscan32_lut_blocks_scalar},
    validate_fastscan_luts,
};
use crate::fastscan::AlignedBlock32;

/// Validated FastScan32 block-scoring backend selected once via runtime CPU feature detection.
///
/// The inner kernel discriminant is private so instances can only be constructed after
/// verifying the corresponding CPU feature on the current host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FastScan32Backend(FastScan32Kernel);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FastScan32Kernel {
    #[cfg(target_arch = "aarch64")]
    Neon,
    #[cfg(target_arch = "x86_64")]
    Avx512,
    #[cfg(target_arch = "x86_64")]
    Avx2,
    Scalar,
}

impl FastScan32Backend {
    /// Detects and seals the best FastScan32 backend supported by the current CPU.
    #[inline]
    pub(super) fn detect() -> Self {
        #[cfg(target_arch = "aarch64")]
        if std::arch::is_aarch64_feature_detected!("neon") {
            return Self(FastScan32Kernel::Neon);
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx512f")
                && std::arch::is_x86_feature_detected!("avx512bw")
            {
                return Self(FastScan32Kernel::Avx512);
            }
            if std::arch::is_x86_feature_detected!("avx2") {
                return Self(FastScan32Kernel::Avx2);
            }
        }
        Self(FastScan32Kernel::Scalar)
    }

    #[inline]
    fn execute_single(
        self,
        packed_blocks: &[AlignedBlock32],
        luts: &[[u8; 16]],
        out_u32: &mut [u32; 32],
    ) {
        debug_assert_eq!(luts.len() % 2, 0);
        debug_assert_eq!(packed_blocks.len(), luts.len() / 2);
        match self.0 {
            #[cfg(target_arch = "aarch64")]
            FastScan32Kernel::Neon => {
                #[allow(unsafe_code)]
                // SAFETY: `self` was constructed after verifying NEON support; caller validated
                // `luts.len()` is even and `packed_blocks.len() == luts.len() / 2`.
                unsafe {
                    neon::fastscan32_lut_blocks_neon(packed_blocks, luts, out_u32)
                };
            }
            #[cfg(target_arch = "x86_64")]
            FastScan32Kernel::Avx512 => {
                #[allow(unsafe_code)]
                // SAFETY: `self` was constructed after verifying AVX-512F and AVX-512BW support;
                // caller validated `luts.len()` is even and `packed_blocks.len() == luts.len() / 2`.
                unsafe {
                    avx512::fastscan32_lut_blocks_avx512(packed_blocks, luts, out_u32)
                };
            }
            #[cfg(target_arch = "x86_64")]
            FastScan32Kernel::Avx2 => {
                #[allow(unsafe_code)]
                // SAFETY: `self` was constructed after verifying AVX2 support; caller validated
                // `luts.len()` is even and `packed_blocks.len() == luts.len() / 2`.
                unsafe {
                    avx2::fastscan32_lut_blocks_avx2(packed_blocks, luts, out_u32)
                };
            }
            FastScan32Kernel::Scalar => {
                fastscan32_lut_blocks_scalar(packed_blocks, luts, out_u32);
            }
        }
    }

    #[inline]
    fn execute_batch(
        self,
        packed_blocks: &[AlignedBlock32],
        luts: &[&[[u8; 16]]],
        out_u32: &mut [[u32; 32]],
    ) {
        debug_assert_eq!(luts.len(), out_u32.len());
        match self.0 {
            #[cfg(target_arch = "aarch64")]
            FastScan32Kernel::Neon => {
                let mut idx = 0usize;
                while idx + 4 <= luts.len() {
                    let quad = [luts[idx], luts[idx + 1], luts[idx + 2], luts[idx + 3]];
                    #[allow(unsafe_code)]
                    // SAFETY: `self` was constructed after verifying NEON support; `quad` LUTs
                    // and `out_u32[idx..idx + 4]` lengths were validated by the caller.
                    unsafe {
                        neon::fastscan32_lut_blocks_batch4_neon(
                            packed_blocks,
                            quad,
                            &mut out_u32[idx..idx + 4],
                        )
                    };
                    idx += 4;
                }
                while idx < luts.len() {
                    #[allow(unsafe_code)]
                    // SAFETY: `self` was constructed after verifying NEON support; `luts[idx]`
                    // length equals `packed_blocks.len() * 2`.
                    unsafe {
                        neon::fastscan32_lut_blocks_neon(
                            packed_blocks,
                            luts[idx],
                            &mut out_u32[idx],
                        )
                    };
                    idx += 1;
                }
            }
            #[cfg(target_arch = "x86_64")]
            FastScan32Kernel::Avx512 => {
                for (lut, out) in luts.iter().zip(out_u32.iter_mut()) {
                    #[allow(unsafe_code)]
                    // SAFETY: `self` was constructed after verifying AVX-512F and AVX-512BW
                    // support; caller validated `lut.len() == packed_blocks.len() * 2`.
                    unsafe {
                        avx512::fastscan32_lut_blocks_avx512(packed_blocks, lut, out)
                    };
                }
            }
            #[cfg(target_arch = "x86_64")]
            FastScan32Kernel::Avx2 => {
                for (lut, out) in luts.iter().zip(out_u32.iter_mut()) {
                    #[allow(unsafe_code)]
                    // SAFETY: `self` was constructed after verifying AVX2 support; caller
                    // validated `lut.len() == packed_blocks.len() * 2`.
                    unsafe {
                        avx2::fastscan32_lut_blocks_avx2(packed_blocks, lut, out)
                    };
                }
            }
            FastScan32Kernel::Scalar => {
                fastscan32_lut_blocks_batch_scalar(packed_blocks, luts, out_u32);
            }
        }
    }
}

#[inline]
pub(crate) fn fastscan32_lut_blocks_with_backend(
    backend: FastScan32Backend,
    packed_blocks: &[AlignedBlock32],
    luts: &[[u8; 16]],
    out_u32: &mut [u32; 32],
) {
    let num_pairs = validate_fastscan_luts(luts.len(), "fastscan32_lut_blocks");
    assert_eq!(
        packed_blocks.len(),
        num_pairs,
        "fastscan32_lut_blocks packed_blocks length mismatch"
    );
    if num_pairs == 0 {
        out_u32.fill(0);
        return;
    }
    backend.execute_single(packed_blocks, luts, out_u32);
}

#[inline]
pub(crate) fn fastscan32_lut_blocks_batch_with_backend(
    backend: FastScan32Backend,
    packed_blocks: &[AlignedBlock32],
    luts: &[&[[u8; 16]]],
    out_u32: &mut [[u32; 32]],
) {
    assert_eq!(
        luts.len(),
        out_u32.len(),
        "fastscan32_lut_blocks_batch count mismatch"
    );
    if luts.is_empty() {
        return;
    }
    let num_pairs = validate_fastscan_luts(luts[0].len(), "fastscan32_lut_blocks_batch");
    assert_eq!(
        packed_blocks.len(),
        num_pairs,
        "fastscan32_lut_blocks_batch blocks mismatch"
    );
    for lut in &luts[1..] {
        assert_eq!(
            lut.len(),
            num_pairs * 2,
            "fastscan32_lut_blocks_batch lut mismatch"
        );
    }
    if num_pairs == 0 {
        for out in out_u32.iter_mut() {
            out.fill(0);
        }
        return;
    }
    if luts.len() == 1 {
        backend.execute_single(packed_blocks, luts[0], &mut out_u32[0]);
        return;
    }
    backend.execute_batch(packed_blocks, luts, out_u32);
}

/// Scores a batch of `M` queries simultaneously against one `AlignedBlock32` slice.
pub fn fastscan32_lut_blocks_batch(
    packed_blocks: &[AlignedBlock32],
    luts: &[&[[u8; 16]]],
    out_u32: &mut [[u32; 32]],
) {
    fastscan32_lut_blocks_batch_with_backend(
        FastScan32Backend::detect(),
        packed_blocks,
        luts,
        out_u32,
    );
}
