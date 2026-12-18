//! Portable safe scalar `GF(2^8)` slice XOR and split-nibble multiply kernels.

#![forbid(unsafe_code)]

/// Portable safe scalar XOR reference implementation.
pub(crate) fn xor_slices_scalar(dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len(), "xor_slices_scalar length mismatch");
    let (d_chunks, d_rem) = dst.as_chunks_mut::<8>();
    let (s_chunks, s_rem) = src.as_chunks::<8>();
    for (d, s) in d_chunks.iter_mut().zip(s_chunks.iter()) {
        let out = u64::from_ne_bytes(*d) ^ u64::from_ne_bytes(*s);
        *d = out.to_ne_bytes();
    }
    for (d, &s) in d_rem.iter_mut().zip(s_rem.iter()) {
        *d ^= s;
    }
}

#[inline]
pub(super) fn gf_mul_add_table_scalar(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}

#[inline]
pub(super) fn gf_mul_slice_table_scalar(dst: &mut [u8], src: &[u8], lo: &[u8; 16], hi: &[u8; 16]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d = lo[(s & 0x0F) as usize] ^ hi[(s >> 4) as usize];
    }
}
