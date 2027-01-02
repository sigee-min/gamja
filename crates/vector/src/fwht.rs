//! Deterministic Fast Walsh-Hadamard Transform (`FWHT`) orthogonal rotator.
//!
//! Applies a seeded diagonal Rademacher sign flip (`+1` / `-1` derived via
//! BLAKE3 XOF) followed by the normalized Sylvester-Hadamard butterfly
//! (`O(D_pad log D_pad)`), preserving L2 norms and inner products while
//! spreading energy across coordinates before 4-bit RaBitQ quantization.

#![forbid(unsafe_code)]

use model::{Error, Result};

/// Orthogonal random-sign Fast Walsh-Hadamard Transform rotator.
#[derive(Debug, Clone)]
pub struct FwhtRotator {
    dim: usize,
    padded_dim: usize,
    signs: Vec<f32>,
}

impl FwhtRotator {
    /// Default deterministic rotation seed (`"GJRQ4\0\0\x01"`).
    pub const fn default_seed() -> u64 {
        0x474A_5242_5134_0001
    }

    /// Constructs a deterministic FWHT rotator for vectors of length `dim`.
    pub fn new(dim: usize, seed: u64) -> Self {
        let padded_dim = dim.max(1).next_power_of_two().max(4);
        let signs = derive_signs(padded_dim, seed);
        Self {
            dim,
            padded_dim,
            signs,
        }
    }

    /// Logical input vector dimensionality.
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Power-of-two padded dimensionality (`>= 4`) used by FWHT butterflies.
    pub fn padded_dim(&self) -> usize {
        self.padded_dim
    }

    /// Rotates `input` (`len == dim`) into `out_padded` (`len == padded_dim`).
    pub fn rotate_into(&self, input: &[f32], out_padded: &mut [f32]) -> Result<()> {
        if input.len() != self.dim {
            return Err(Error::InvalidArgument(
                "input vector dimension mismatch".into(),
            ));
        }
        if out_padded.len() != self.padded_dim {
            return Err(Error::InvalidArgument(
                "output padded buffer length mismatch".into(),
            ));
        }
        for (dst, (&src, &sign)) in out_padded[..self.dim]
            .iter_mut()
            .zip(input.iter().zip(self.signs[..self.dim].iter()))
        {
            *dst = src * sign;
        }
        out_padded[self.dim..].fill(0.0);
        fwht_in_place(out_padded);
        Ok(())
    }

    /// Allocates and returns the rotated vector of length `padded_dim`.
    pub fn rotate(&self, input: &[f32]) -> Result<Vec<f32>> {
        if input.len() != self.dim {
            return Err(Error::InvalidArgument(
                "input vector dimension mismatch".into(),
            ));
        }
        let mut out = vec![0.0f32; self.padded_dim];
        self.rotate_into(input, &mut out)?;
        Ok(out)
    }

    fn check_inverse_lens(&self, rotated_len: usize, out_len: usize) -> Result<()> {
        let msg = match (rotated_len == self.padded_dim, out_len == self.dim) {
            (false, _) => "rotated padded vector length mismatch",
            (_, false) => "output vector dimension mismatch",
            (true, true) => return Ok(()),
        };
        Err(Error::InvalidArgument(msg.into()))
    }

    pub(crate) fn inverse_rotate_in_place(&self, buf: &mut [f32], out: &mut [f32]) -> Result<()> {
        self.check_inverse_lens(buf.len(), out.len())?;
        fwht_in_place(buf);
        for (dst, (&val, &sign)) in out.iter_mut().zip(buf.iter().zip(&self.signs)) {
            *dst = val * sign;
        }
        Ok(())
    }

    /// Applies the exact orthogonal inverse transform from `rotated_padded` into `out`.
    pub fn inverse_rotate_into(&self, rotated_padded: &[f32], out: &mut [f32]) -> Result<()> {
        self.check_inverse_lens(rotated_padded.len(), out.len())?;
        self.inverse_rotate_in_place(&mut rotated_padded.to_vec(), out)
    }
}

fn derive_signs(padded_dim: usize, seed: u64) -> Vec<f32> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja.fwht.signs");
    hasher.update(&seed.to_le_bytes());
    let mut xof = hasher.finalize_xof();
    let mut buf = [0u8; 64];
    let mut signs = Vec::with_capacity(padded_dim);
    while signs.len() < padded_dim {
        xof.fill(&mut buf);
        for &byte in &buf {
            for bit in 0..8 {
                if signs.len() == padded_dim {
                    break;
                }
                let sign = if (byte >> bit) & 1 == 0 {
                    1.0f32
                } else {
                    -1.0f32
                };
                signs.push(sign);
            }
            if signs.len() == padded_dim {
                break;
            }
        }
    }
    signs
}

fn fwht_in_place(buf: &mut [f32]) {
    let n = buf.len();
    debug_assert!(n.is_power_of_two());
    let mut h = 1usize;
    while h < n {
        for chunk in buf.chunks_exact_mut(h << 1) {
            let (lo, hi) = chunk.split_at_mut(h);
            for (u, v) in lo.iter_mut().zip(hi.iter_mut()) {
                let a = *u;
                let b = *v;
                *u = a + b;
                *v = a - b;
            }
        }
        h <<= 1;
    }
    let scale = 1.0f32 / (n as f32).sqrt();
    for x in buf.iter_mut() {
        *x *= scale;
    }
}
