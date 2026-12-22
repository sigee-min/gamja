#![forbid(unsafe_code)]
//! Deterministic FastCDC Gear-hash source chunking and BLAKE3 incremental diffing
//! backed by [`model::cdc`].

use model::cdc::{FastCdcParams, GearTable};
use std::borrow::Cow;
use std::{collections::HashMap, sync::OnceLock};

fn gear_table() -> &'static GearTable {
    static TABLE: OnceLock<GearTable> = OnceLock::new();
    TABLE.get_or_init(|| GearTable::from_blake3_domain(b"gamja/table/auto-rag-fastcdc-gear/v1/"))
}

/// Compute BLAKE3 lowercase hex digest for a byte slice.
pub fn blake3_hex(bytes: &[u8]) -> String {
    model::hex::encode(blake3::hash(bytes).as_bytes())
}

/// Find the next FastCDC cut length in `input` (`0..=input.len().min(params.max_bytes)`).
pub fn cut_next(input: &[u8], params: FastCdcParams) -> usize {
    gear_table().cut_next(input, params)
}

fn utf8_char_width(first_byte: u8) -> usize {
    match first_byte {
        0x00..=0x7F => 1,
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        _ => 0,
    }
}

/// Shared non-binary UTF-8 stream validator for both FastCDC and exact caller-chunk paths.
///
/// Matches [`crate::auto_rag::chunker::is_likely_binary`] by rejecting NUL bytes within the
/// first 8 KiB of the stream and requiring the concatenated byte stream to be valid UTF-8.
fn is_valid_utf8_text_stream<'a>(chunks: impl IntoIterator<Item = &'a [u8]>) -> bool {
    const NUL_SCAN_LIMIT: usize = 8192;
    let mut nul_scanned = 0usize;
    let mut carry = [0u8; 4];
    let mut carry_len = 0usize;

    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        if nul_scanned < NUL_SCAN_LIMIT {
            let check_len = (NUL_SCAN_LIMIT - nul_scanned).min(chunk.len());
            if chunk[..check_len].contains(&0) {
                return false;
            }
            nul_scanned += check_len;
        }

        let mut slice = chunk;
        if carry_len > 0 {
            let needed = utf8_char_width(carry[0]);
            if needed <= carry_len {
                return false;
            }
            let take = (needed - carry_len).min(slice.len());
            carry[carry_len..carry_len + take].copy_from_slice(&slice[..take]);
            carry_len += take;
            slice = &slice[take..];
            if carry_len < needed {
                continue;
            }
            if std::str::from_utf8(&carry[..carry_len]).is_err() {
                return false;
            }
            carry_len = 0;
        }

        match std::str::from_utf8(slice) {
            Ok(_) => {}
            Err(err) if err.error_len().is_some() => return false,
            Err(err) => {
                let tail = &slice[err.valid_up_to()..];
                if tail.len() >= carry.len() {
                    return false;
                }
                carry[..tail.len()].copy_from_slice(tail);
                carry_len = tail.len();
            }
        }
    }

    carry_len == 0
}

/// Given a non-empty `prefix` starting on a UTF-8 character boundary within a validated
/// UTF-8 stream, return how many additional bytes (`0..=3`) are needed past `prefix` to
/// finish its trailing codepoint.
fn utf8_boundary_extension(prefix: &[u8]) -> usize {
    if prefix.is_empty() {
        return 0;
    }
    let mut start = prefix.len() - 1;
    while start > 0 && (prefix[start] & 0xC0) == 0x80 {
        start -= 1;
    }
    let width = utf8_char_width(prefix[start]);
    let present = prefix.len() - start;
    width.saturating_sub(present)
}

/// Borrowed or UTF-8-boundary-normalized source chunk paired with its deterministic BLAKE3 hex digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceChunk<'a> {
    pub index: usize,
    pub bytes: Cow<'a, [u8]>,
    pub blake3_hex: String,
    utf8_text: bool,
}

impl<'a> SourceChunk<'a> {
    fn new(index: usize, bytes: Cow<'a, [u8]>, utf8_text: bool) -> Self {
        let blake3_hex = blake3_hex(&bytes);
        Self {
            index,
            bytes,
            blake3_hex,
            utf8_text,
        }
    }

    /// Borrow this chunk as UTF-8 text when the source document passed UTF-8 boundary
    /// normalization, or `None` when the document is binary or invalid UTF-8.
    pub fn as_text(&self) -> Option<&str> {
        if !self.utf8_text {
            return None;
        }
        std::str::from_utf8(&self.bytes).ok()
    }
}

/// Split `input` deterministically into FastCDC source chunks with BLAKE3 hex digests.
///
/// When `input` is valid non-binary UTF-8, cut points snap forward at most 3 bytes to the next
/// UTF-8 character boundary so multi-byte CJK/emoji sequences are never torn across source chunks.
pub fn split_fastcdc_source_chunks<'a>(
    input: &'a [u8],
    params: FastCdcParams,
) -> Vec<SourceChunk<'a>> {
    if input.is_empty() {
        return Vec::new();
    }
    let is_utf8_text = is_valid_utf8_text_stream(std::iter::once(input));
    let mut out = Vec::new();
    let mut offset = 0usize;
    let mut idx = 0usize;
    while offset < input.len() {
        let raw_cut = cut_next(&input[offset..], params).max(1);
        let raw_end = (offset + raw_cut).min(input.len());
        let end = if is_utf8_text {
            let extra = utf8_boundary_extension(&input[offset..raw_end]);
            (raw_end + extra).min(input.len())
        } else {
            raw_end
        };
        let slice = &input[offset..end];
        out.push(SourceChunk::new(idx, Cow::Borrowed(slice), is_utf8_text));
        offset = end;
        idx += 1;
    }
    out
}

/// Build [`SourceChunk`] entries from caller-supplied object chunks (e.g. Pool/S3 chunks).
///
/// When the concatenated chunk stream is valid non-binary UTF-8, boundaries that split a
/// multi-byte codepoint snap forward at most 3 bytes to the next UTF-8 character boundary
/// using the same authority as [`split_fastcdc_source_chunks`]. Already-aligned chunks are
/// borrowed without copying.
pub fn from_exact_source_chunks<'a>(chunks: &'a [Vec<u8>]) -> Vec<SourceChunk<'a>> {
    let is_utf8_text = is_valid_utf8_text_stream(chunks.iter().map(Vec::as_slice));
    if !is_utf8_text {
        return chunks
            .iter()
            .filter(|c| !c.is_empty())
            .enumerate()
            .map(|(index, c)| SourceChunk::new(index, Cow::Borrowed(c.as_slice()), false))
            .collect();
    }

    let mut out = Vec::with_capacity(chunks.len());
    let mut chunk_idx = 0usize;
    let mut byte_offset = 0usize;
    while chunk_idx < chunks.len() {
        let cur = &chunks[chunk_idx][byte_offset..];
        if cur.is_empty() {
            chunk_idx += 1;
            byte_offset = 0;
            continue;
        }

        let mut missing = utf8_boundary_extension(cur);
        if missing == 0 {
            out.push(SourceChunk::new(out.len(), Cow::Borrowed(cur), true));
            chunk_idx += 1;
            byte_offset = 0;
            continue;
        }

        let mut owned = Vec::with_capacity(cur.len() + missing);
        owned.extend_from_slice(cur);
        chunk_idx += 1;
        byte_offset = 0;
        while missing > 0 && chunk_idx < chunks.len() {
            let next = chunks[chunk_idx].as_slice();
            if next.is_empty() {
                chunk_idx += 1;
                continue;
            }
            let take = missing.min(next.len());
            owned.extend_from_slice(&next[..take]);
            missing -= take;
            if take == next.len() {
                chunk_idx += 1;
                byte_offset = 0;
            } else {
                byte_offset = take;
            }
        }
        debug_assert_eq!(missing, 0);
        out.push(SourceChunk::new(out.len(), Cow::Owned(owned), true));
    }
    out
}

/// Result of comparing new source chunk digests against previously indexed hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceChunkDiff {
    pub exact_match: bool,
    pub new_hashes: Vec<String>,
    pub unchanged_flags: Vec<bool>,
    pub changed_count: usize,
    pub unchanged_count: usize,
}

/// Return `true` when `new_chunks` carry the exact same ordered BLAKE3 digests as `old_hashes`.
pub(crate) fn digests_match(old_hashes: &[String], new_chunks: &[SourceChunk<'_>]) -> bool {
    old_hashes.len() == new_chunks.len()
        && old_hashes
            .iter()
            .zip(new_chunks)
            .all(|(old, new)| old == &new.blake3_hex)
}

/// Diff `new_chunks` BLAKE3 digests against stored `old_hashes`.
pub fn diff_source_chunks(
    old_hashes: &[String],
    new_chunks: &[SourceChunk<'_>],
) -> SourceChunkDiff {
    let exact_match = digests_match(old_hashes, new_chunks);
    let new_hashes: Vec<String> = new_chunks.iter().map(|c| c.blake3_hex.clone()).collect();
    if exact_match {
        let len = new_hashes.len();
        return SourceChunkDiff {
            exact_match: true,
            new_hashes,
            unchanged_flags: vec![true; len],
            changed_count: 0,
            unchanged_count: len,
        };
    }

    // Track remaining per-hash multiplicity so extra repeated occurrences are not
    // misclassified as unchanged when only fewer copies existed previously.
    let mut remaining_old: HashMap<&str, usize> = HashMap::with_capacity(old_hashes.len());
    for hash in old_hashes {
        *remaining_old.entry(hash.as_str()).or_insert(0) += 1;
    }
    let mut unchanged_flags = Vec::with_capacity(new_chunks.len());
    let mut unchanged_count = 0usize;
    let mut changed_count = 0usize;

    for chunk in new_chunks {
        let same = match remaining_old.get_mut(chunk.blake3_hex.as_str()) {
            Some(count) if *count > 0 => {
                *count -= 1;
                true
            }
            _ => false,
        };
        unchanged_flags.push(same);
        if same {
            unchanged_count += 1;
        } else {
            changed_count += 1;
        }
    }

    SourceChunkDiff {
        exact_match: false,
        new_hashes,
        unchanged_flags,
        changed_count,
        unchanged_count,
    }
}
