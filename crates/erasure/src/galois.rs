//! Finite-field arithmetic over `GF(2^8)` with primitive polynomial `0x11D`
//! (`x^8 + x^4 + x^3 + x^2 + 1`).

#![forbid(unsafe_code)]

/// Primitive polynomial `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`) defining `GF(2^8)`.
pub const PRIMITIVE_POLY: u16 = 0x11D;

/// Exponent table `GF_EXP[i] = 2^i` in `GF(2^8)`, duplicated to 512 entries so
/// `GF_EXP[log(a) + log(b)]` needs no modulo reduction.
pub const GF_EXP: [u8; 512] = build_exp_table();

/// Discrete logarithm table `GF_LOG[a] = i` where `2^i = a` (`GF_LOG[0] = 0` is unused).
pub const GF_LOG: [u8; 256] = build_log_table();

/// Multiplicative inverse table `GF_INV[a] = a^(-1)` in `GF(2^8)` (`GF_INV[0] = 0` is invalid).
pub const GF_INV: [u8; 256] = build_inv_table();

const fn build_exp_table() -> [u8; 512] {
    let mut exp = [0u8; 512];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= PRIMITIVE_POLY;
        }
        i += 1;
    }
    exp[510] = exp[0];
    exp[511] = exp[1];
    exp
}

const fn build_log_table() -> [u8; 256] {
    let mut log = [0u8; 256];
    let mut i = 0;
    while i < 255 {
        log[GF_EXP[i] as usize] = i as u8;
        i += 1;
    }
    log
}

const fn build_inv_table() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut a = 1;
    while a < 256 {
        inv[a] = GF_EXP[255 - GF_LOG[a] as usize];
        a += 1;
    }
    inv
}

/// Addition in `GF(2^8)` (bitwise XOR).
#[inline]
pub const fn gf_add(a: u8, b: u8) -> u8 {
    a ^ b
}

/// Multiplication in `GF(2^8)`.
#[inline]
pub const fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_EXP[GF_LOG[a as usize] as usize + GF_LOG[b as usize] as usize]
    }
}

/// Exponentiation `base^exp` in `GF(2^8)`. `gf_pow(_, 0) == 1`.
#[inline]
pub const fn gf_pow(base: u8, exp: usize) -> u8 {
    if exp == 0 {
        return 1;
    }
    if base == 0 {
        return 0;
    }
    let log = GF_LOG[base as usize] as usize;
    GF_EXP[(log * (exp % 255)) % 255]
}

/// Builds split-nibble lookup tables `(lo, hi)` for multiplying any byte `x` by `coeff`:
/// `gf_mul(coeff, x) == lo[(x & 0x0F) as usize] ^ hi[(x >> 4) as usize]`.
#[inline]
pub const fn gf_mul_table(coeff: u8) -> ([u8; 16], [u8; 16]) {
    let mut lo = [0u8; 16];
    let mut hi = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        lo[i] = gf_mul(coeff, i as u8);
        hi[i] = gf_mul(coeff, (i as u8) << 4);
        i += 1;
    }
    (lo, hi)
}

/// Inverts an `n x n` row-major matrix over `GF(2^8)` using Gauss-Jordan elimination.
/// Returns `None` if the matrix is singular or if `matrix.len() != n * n`.
pub fn invert_square(matrix: &[u8], n: usize) -> Option<Vec<u8>> {
    let expected_len = n.checked_mul(n)?;
    if matrix.len() != expected_len {
        return None;
    }
    if n == 0 {
        return Some(Vec::new());
    }

    let mut a = matrix.to_vec();
    let mut inv = vec![0u8; expected_len];
    for i in 0..n {
        inv[i * n + i] = 1;
    }

    for col in 0..n {
        let pivot_row = (col..n).find(|&r| a[r * n + col] != 0)?;
        if pivot_row != col {
            for c in 0..n {
                a.swap(col * n + c, pivot_row * n + c);
                inv.swap(col * n + c, pivot_row * n + c);
            }
        }

        let pivot = a[col * n + col];
        if pivot != 1 {
            let scale = GF_INV[pivot as usize];
            for c in col..n {
                a[col * n + c] = gf_mul(a[col * n + c], scale);
            }
            for c in 0..n {
                inv[col * n + c] = gf_mul(inv[col * n + c], scale);
            }
        }

        for row in 0..n {
            if row == col {
                continue;
            }
            let factor = a[row * n + col];
            if factor == 0 {
                continue;
            }
            for c in col..n {
                let pivot_val = a[col * n + c];
                a[row * n + c] ^= gf_mul(factor, pivot_val);
            }
            for c in 0..n {
                let pivot_val = inv[col * n + c];
                inv[row * n + c] ^= gf_mul(factor, pivot_val);
            }
        }
    }

    Some(inv)
}

/// Rank-revealing row selector and solver over `GF(2^8)`.
///
/// Scans `rows` (each of length `cols`) in preference order, selects the first
/// `cols` linearly independent rows, and returns `(selected_row_indices, inverse_matrix)`
/// where `inverse_matrix` is the `cols x cols` inverse of the selected rows.
/// Returns `None` if the rows do not span rank `cols`.
pub fn select_and_invert_rows(rows: &[Vec<u8>], cols: usize) -> Option<(Vec<usize>, Vec<u8>)> {
    if cols == 0 {
        return Some((Vec::new(), Vec::new()));
    }
    if rows.len() < cols {
        return None;
    }

    let mut basis: Vec<Option<Vec<u8>>> = vec![None; cols];
    let mut selected = Vec::with_capacity(cols);

    for (row_idx, row) in rows.iter().enumerate() {
        if row.len() != cols {
            return None;
        }
        let mut candidate = row.clone();
        for col in 0..cols {
            let coeff = candidate[col];
            if coeff == 0 {
                continue;
            }
            if let Some(pivot_row) = &basis[col] {
                for c in col..cols {
                    candidate[c] ^= gf_mul(coeff, pivot_row[c]);
                }
            } else {
                let inv = GF_INV[coeff as usize];
                for val in &mut candidate[col..cols] {
                    *val = gf_mul(*val, inv);
                }
                basis[col] = Some(candidate);
                selected.push(row_idx);
                break;
            }
        }
        if selected.len() == cols {
            break;
        }
    }

    if selected.len() < cols {
        return None;
    }

    let mut sub = Vec::with_capacity(cols * cols);
    for &row_idx in &selected {
        sub.extend_from_slice(&rows[row_idx]);
    }
    let inv = invert_square(&sub, cols)?;
    Some((selected, inv))
}
