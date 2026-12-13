//! Binary codecs with fail-closed BLAKE3 integrity verification for SPFresh
//! [`CentroidDirectory`](super::CentroidDirectory) (`GJSPCD01`) and
//! [`PostingList`](super::list::PostingList) (`GJSPFR01`).

#![forbid(unsafe_code)]

mod header;
mod lists;

/// Index activation covers both directory v2 and companion-only posting v2.
/// Use a non-row prefix so table deletion cannot mistake the stamp for a slab pointer.
pub const DIRECTORY_FORMAT_STAMP: [u8; 4] = *b"SPF3";
pub const DIRECTORY_ONLY_STAMP: [u8; 4] = header::DIR_FORMAT_VERSION.to_le_bytes();
pub mod migration;

pub(crate) use lists::{decode_posting_list, encode_posting_list};

use crate::{Error, Result};
use model::binary::ByteCursor;

const FORMAT_VERSION: u32 = 2;

fn write_f32_slice(src: &[f32], out: &mut Vec<u8>) {
    for &v in src {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn read_f32_vec(cur: &mut ByteCursor<'_>, count: usize) -> Result<Vec<f32>> {
    let byte_len = count
        .checked_mul(4)
        .ok_or_else(|| Error::Corruption("f32 vec byte count overflow".into()))?;
    let bytes = cur.read_slice(byte_len)?;
    let (chunks, _) = bytes.as_chunks::<4>();
    Ok(chunks.iter().map(|c| f32::from_le_bytes(*c)).collect())
}

fn read_u64_vec(cur: &mut ByteCursor<'_>, count: usize) -> Result<Vec<u64>> {
    let byte_len = count
        .checked_mul(8)
        .ok_or_else(|| Error::Corruption("u64 vec byte count overflow".into()))?;
    let bytes = cur.read_slice(byte_len)?;
    let (chunks, _) = bytes.as_chunks::<8>();
    Ok(chunks.iter().map(|c| u64::from_le_bytes(*c)).collect())
}
