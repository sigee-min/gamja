//! One-way conversion of a legacy SPFresh directory by its write owner.

use super::header::{DIR_FORMAT_VERSION, TARGET_LEN, TARGET_OFFSET, encode_nlist_target};
use crate::{
    Error, Result,
    spfresh::{CentroidDirectory, DIRECTORY_MAGIC, NlistTarget},
};
use model::binary::{read_u32_le, seal_blake3_frame_with, verify_blake3_frame};

const LEGACY_VERSION: u32 = 1;
const LEGACY_HEADER_BODY_LEN: usize = 48;

/// Reframe a v1 directory with the target resolved by its owner. The centroid
/// records and their versions retain their original bytes. A v2 directory is
/// validated as-is so a retry can finish publishing its format stamp.
pub fn upgrade_directory(bytes: &[u8], target: NlistTarget) -> Result<Option<Vec<u8>>> {
    let body = verify_blake3_frame(bytes, &DIRECTORY_MAGIC, LEGACY_HEADER_BODY_LEN)?;
    if read_u32_le(&body[..4])? == DIR_FORMAT_VERSION {
        check_target(bytes, target)?;
        return Ok(None);
    }
    if read_u32_le(&body[..4])? != LEGACY_VERSION || body[TARGET_OFFSET] != 0 {
        return Err(Error::corruption("invalid legacy SPFresh directory header"));
    }
    let converted = seal_blake3_frame_with(&DIRECTORY_MAGIC, body.len() + TARGET_LEN - 1, |out| {
        out.extend_from_slice(&DIR_FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&body[4..TARGET_OFFSET]);
        out.extend_from_slice(&encode_nlist_target(target));
        out.extend_from_slice(&body[TARGET_OFFSET + 1..]);
        Ok::<(), Error>(())
    })?;
    check_target(&converted, target)?;
    Ok(Some(converted))
}

fn check_target(bytes: &[u8], target: NlistTarget) -> Result<()> {
    let dir = CentroidDirectory::decode(bytes)?;
    if dir.config.nlist_target != target {
        return Err(Error::corruption(
            "SPFresh directory nlist target disagrees with its owner",
        ));
    }
    Ok(())
}

/// Only the owner activation path may strip a legacy embedded payload. Compare
/// every byte first, then use the normal decoder to prove exact section sizes.
pub fn upgrade_posting(
    bytes: &[u8],
    entry: &crate::spfresh::DirEntry,
    config: &crate::spfresh::SpfreshConfig,
    chunk_vecs: u32,
    chunks: &[&[u8]],
) -> Result<Option<Vec<u8>>> {
    use crate::spfresh::{POSTING_MAGIC, PostingList};
    let body = verify_blake3_frame(bytes, &POSTING_MAGIC, 4)?;
    let converted = match read_u32_le(&body[..4])? {
        super::FORMAT_VERSION => None,
        LEGACY_VERSION => {
            let mut codes = body;
            for chunk in chunks.iter().rev() {
                codes = codes
                    .strip_suffix(*chunk)
                    .ok_or_else(|| Error::corruption("legacy posting companion mismatch"))?;
            }
            let tail = codes
                .get(4..)
                .ok_or_else(|| Error::corruption("truncated legacy posting"))?;
            Some(seal_blake3_frame_with(
                &POSTING_MAGIC,
                codes.len() + 4 + chunks.len() * 32,
                |out| {
                    out.extend_from_slice(&super::FORMAT_VERSION.to_le_bytes());
                    out.extend_from_slice(tail);
                    super::lists::write_binding(out, chunk_vecs, chunks.iter().copied());
                    Ok::<(), Error>(())
                },
            )?)
        }
        _ => return Err(Error::corruption("unsupported SPFresh posting version")),
    };
    let list = PostingList::decode(converted.as_deref().unwrap_or(bytes))?;
    list.check_binding(entry.list_id, chunk_vecs, chunks.len())?;
    list.check_generation(entry, config)?;
    for (i, chunk) in chunks.iter().enumerate() {
        list.verify_raw_chunk(i, chunk)?;
    }
    Ok(converted)
}

/// RDB v1 stored the only copy of the exact vectors at the end of the frame.
/// A resumed conversion must validate the already published companion instead.
pub fn upgrade_contiguous_posting<'a>(
    bytes: &'a [u8],
    entry: &crate::spfresh::DirEntry,
    config: &crate::spfresh::SpfreshConfig,
    companion: Option<&'a [u8]>,
) -> Result<Option<(Vec<u8>, &'a [u8])>> {
    let raw = if let Some(raw) = companion {
        raw
    } else {
        let body = verify_blake3_frame(bytes, &crate::spfresh::POSTING_MAGIC, 4)?;
        if read_u32_le(&body[..4])? != LEGACY_VERSION {
            return Err(Error::corruption("missing posting companion"));
        }
        let offset = (entry.count as usize)
            .checked_mul(config.raw_encoding.bytes_per_vec(config.dim))
            .and_then(|len| body.len().checked_sub(len))
            .ok_or_else(|| Error::corruption("truncated embedded posting"))?;
        &body[offset..]
    };
    let chunks = [raw];
    let codes = upgrade_posting(
        bytes,
        entry,
        config,
        entry.count.max(1),
        &chunks[..usize::from(!raw.is_empty())],
    )?;
    Ok(codes.map(|codes| (codes, raw)))
}
