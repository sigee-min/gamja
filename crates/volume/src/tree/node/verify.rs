//! Canonical `GAMJAT02` node header, leaf directory, and branch offset verification.

use super::{BRANCH_MAX_CHILDREN, KeyRef, LEAF_MAX_ENTRIES, ValueRef, leaf_tags_len};
use crate::Error;
use crate::{
    Result,
    tree::{
        MAX_DEPTH,
        codec::{self, Decoder, Header},
    },
};

pub(in crate::tree) fn header(page: &crate::page::VerifiedPage) -> Result<Header> {
    let header = page.header();
    if header.level as usize >= MAX_DEPTH || header.count == 0 {
        return Err(Error::corruption("empty node or excessive tree level"));
    }
    match header.kind {
        codec::LEAF if header.level == 0 && header.count <= LEAF_MAX_ENTRIES => {}
        codec::BRANCH if header.level > 0 && header.count <= BRANCH_MAX_CHILDREN => {}
        _ => return Err(Error::corruption("invalid tree node kind/level/count")),
    }
    Ok(header)
}

/// Pre-validated `GAMJAT02` branch offset directory and inline key ordering proof.
#[derive(Clone)]
pub(crate) struct BranchDirectory {
    pub(crate) offsets: [u16; BRANCH_MAX_CHILDREN],
    pub(crate) inline_verified: bool,
}

/// Split a verified leaf body into `(tags, offsets_bytes, kv_body)` and validate tag padding.
pub(super) fn split_leaf_directory(body: &[u8], count: usize) -> Result<(&[u8], &[u8], &[u8])> {
    let tags_len = leaf_tags_len(count);
    let kv_start = tags_len + 2 * count;
    if body.len() < kv_start {
        return Err(Error::corruption(
            "leaf body shorter than tag/offset directory",
        ));
    }
    let tags = &body[..tags_len];
    if tags[count..].iter().any(|&b| b != 0) {
        return Err(Error::corruption("nonzero leaf tag padding"));
    }
    Ok((tags, &body[tags_len..kv_start], &body[kv_start..]))
}

#[inline]
pub(super) fn leaf_entry_offset(offsets_bytes: &[u8], index: usize) -> usize {
    u16::from_le_bytes([offsets_bytes[2 * index], offsets_bytes[2 * index + 1]]) as usize
}

/// Validate canonical `GAMJAT02` branch structure (child entry bounds, addresses, exact body length)
/// and build the fixed-width entry offset directory once per page load. Returns `inline_verified == true`
/// iff every separator key is `Key::Inline` and strictly increasing.
pub(crate) fn verify_branch_structure(
    page: &[u8; crate::PAGE_BYTES],
    header: Header,
) -> Result<BranchDirectory> {
    if header.kind != codec::BRANCH
        || header.level == 0
        || usize::from(header.level) >= MAX_DEPTH
        || header.count == 0
        || header.count > BRANCH_MAX_CHILDREN
    {
        return Err(Error::corruption("invalid branch header"));
    }
    let body = &page[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
    let mut decoder = Decoder::new(body);
    let mut offsets = [0u16; BRANCH_MAX_CHILDREN];
    let mut all_inline = true;
    let mut prev_inline: Option<&[u8]> = None;
    for offset_slot in offsets.iter_mut().take(header.count) {
        *offset_slot = decoder.position() as u16;
        let key = KeyRef::decode(&mut decoder)?;
        match key {
            KeyRef::Inline(bytes) => {
                if let Some(prev) = prev_inline
                    && prev >= bytes
                {
                    return Err(Error::corruption("node keys are not strictly ordered"));
                }
                prev_inline = Some(bytes);
            }
            KeyRef::External { .. } => {
                all_inline = false;
                prev_inline = None;
            }
        }
        decoder.address()?;
    }
    decoder.finish()?;
    Ok(BranchDirectory {
        offsets,
        inline_verified: all_inline,
    })
}

/// Validate the canonical `GAMJAT02` leaf structure (tag padding, offset directory, per-entry
/// tags, key/value syntax, exact length). Returns `Ok(true)` iff every key is `Key::Inline`
/// and strictly sorted — enabling O(1) bounds check + SIMD tag scan on cached point reads.
pub(crate) fn verify_leaf_structure(
    page: &[u8; crate::PAGE_BYTES],
    header: Header,
) -> Result<bool> {
    if header.kind != codec::LEAF
        || header.level != 0
        || header.count == 0
        || header.count > LEAF_MAX_ENTRIES
    {
        return Err(Error::corruption("invalid leaf header"));
    }
    let body = &page[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
    let (tags, offsets_bytes, kv_body) = split_leaf_directory(body, header.count)?;
    let mut decoder = Decoder::new(kv_body);
    let mut all_inline = true;
    let mut prev_inline: Option<&[u8]> = None;
    for (index, &tag) in tags.iter().enumerate().take(header.count) {
        if decoder.position() != leaf_entry_offset(offsets_bytes, index) {
            return Err(Error::corruption("leaf offset directory mismatch"));
        }
        let key = KeyRef::decode(&mut decoder)?;
        if tag != key.tag() {
            return Err(Error::corruption("leaf key tag mismatch"));
        }
        match key {
            KeyRef::Inline(bytes) => {
                if let Some(prev) = prev_inline
                    && prev >= bytes
                {
                    return Err(Error::corruption("leaf keys are not strictly ordered"));
                }
                prev_inline = Some(bytes);
            }
            KeyRef::External { .. } => {
                all_inline = false;
                prev_inline = None;
            }
        }
        ValueRef::decode(&mut decoder)?;
    }
    decoder.finish()?;
    Ok(all_inline)
}

