//! Compact deterministic binary codec for sparse posting lists using
//! [`model::binary`] with zero panics and BLAKE3 integrity.

#![forbid(unsafe_code)]

use model::binary::{ByteCursor, Magic, seal_blake3_frame_with, verify_blake3_frame};

use super::bm25::{BLOCK_SIZE, PostingBlock, PostingList};
use crate::{Error, Result};

const SPARSE_LIST_MAGIC: [u8; 8] = Magic::VectorSparseList.as_8();

const FORMAT_VERSION: u32 = 1;

fn verify_magic_and_trailer(bytes: &[u8]) -> Result<ByteCursor<'_>> {
    let body = verify_blake3_frame(bytes, &SPARSE_LIST_MAGIC, 4)?;
    let mut cur = ByteCursor::new(body);
    let version = cur.read_u32_le()?;
    if version != FORMAT_VERSION {
        return Err(Error::Corruption(
            format!("unsupported sparse codec version {version}").into(),
        ));
    }
    Ok(cur)
}

fn write_block_body(block: &PostingBlock, out: &mut Vec<u8>) -> Result<()> {
    if block.doc_ids.len() != block.weights.len() {
        return Err(Error::InvalidArgument(
            "posting block doc_ids and weights length mismatch".into(),
        ));
    }
    if block.doc_ids.is_empty() || block.doc_ids.len() > BLOCK_SIZE {
        return Err(Error::InvalidArgument(
            "posting block length must be in 1..=BLOCK_SIZE".into(),
        ));
    }
    let count = u16::try_from(block.doc_ids.len())
        .map_err(|_| Error::InvalidArgument("posting block count exceeds u16::MAX".into()))?;

    out.extend_from_slice(&block.max_doc_id.to_le_bytes());
    out.extend_from_slice(&block.block_max_score.to_le_bytes());
    out.extend_from_slice(&block.built_avg_dl.to_le_bytes());
    out.extend_from_slice(&block.max_tf.to_le_bytes());
    out.extend_from_slice(&block.min_doc_len.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut prev = 0u64;
    for (idx, (&doc_id, &w)) in block.doc_ids.iter().zip(block.weights.iter()).enumerate() {
        if idx > 0 && doc_id <= prev {
            return Err(Error::InvalidArgument(
                "posting block doc_ids must be strictly ascending".into(),
            ));
        }
        if !w.is_finite() || w <= 0.0 {
            return Err(Error::InvalidArgument(
                "posting block weight must be finite and positive".into(),
            ));
        }
        prev = doc_id;
        out.extend_from_slice(&doc_id.to_le_bytes());
        out.extend_from_slice(&w.to_le_bytes());
    }
    Ok(())
}

fn read_block_body(cur: &mut ByteCursor<'_>) -> Result<PostingBlock> {
    let max_doc_id = cur.read_u64_le()?;
    let block_max_score = f32::from_le_bytes(cur.read_bytes::<4>()?);
    let built_avg_dl = f32::from_le_bytes(cur.read_bytes::<4>()?);
    let max_tf = f32::from_le_bytes(cur.read_bytes::<4>()?);
    let min_doc_len = cur.read_u32_le()?;
    let count = cur.read_u16_le()? as usize;

    if count == 0 || count > BLOCK_SIZE {
        return Err(Error::Corruption(
            format!("invalid sparse posting block count {count}").into(),
        ));
    }
    if !block_max_score.is_finite() || !built_avg_dl.is_finite() || !max_tf.is_finite() {
        return Err(Error::Corruption(
            "non-finite metadata in sparse posting block".into(),
        ));
    }

    let mut doc_ids = Vec::with_capacity(count);
    let mut weights = Vec::with_capacity(count);
    let mut prev = 0u64;
    for idx in 0..count {
        let doc_id = cur.read_u64_le()?;
        let w = f32::from_le_bytes(cur.read_bytes::<4>()?);
        if idx > 0 && doc_id <= prev {
            return Err(Error::Corruption(
                "sparse posting block doc_ids are not strictly ascending".into(),
            ));
        }
        if !w.is_finite() || w <= 0.0 {
            return Err(Error::Corruption(
                "sparse posting block contains non-positive or non-finite weight".into(),
            ));
        }
        prev = doc_id;
        doc_ids.push(doc_id);
        weights.push(w);
    }
    if prev != max_doc_id {
        return Err(Error::Corruption(
            "sparse posting block max_doc_id mismatch".into(),
        ));
    }

    Ok(PostingBlock {
        max_doc_id,
        block_max_score,
        built_avg_dl,
        max_tf,
        min_doc_len,
        doc_ids,
        weights,
    })
}

/// Encodes a term's [`PostingList`] into deterministic `GJSLST01` bytes suitable for 1-hop extent storage.
pub fn encode_posting_list(term_id: u32, list: &PostingList) -> Result<Vec<u8>> {
    let block_count = u32::try_from(list.blocks.len())
        .map_err(|_| Error::InvalidArgument("posting list block count exceeds u32::MAX".into()))?;
    seal_blake3_frame_with(&SPARSE_LIST_MAGIC, 4 + 16 + list.blocks.len() * 64, |out| {
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&term_id.to_le_bytes());
        out.extend_from_slice(&list.doc_freq.to_le_bytes());
        out.extend_from_slice(&block_count.to_le_bytes());
        for block in &list.blocks {
            write_block_body(block, out)?;
        }
        Ok(())
    })
}

/// Decodes and verifies a `GJSLST01` sparse [`PostingList`].
pub fn decode_posting_list(bytes: &[u8]) -> Result<(u32, PostingList)> {
    let mut cur = verify_magic_and_trailer(bytes)?;
    let term_id = cur.read_u32_le()?;
    let doc_freq = cur.read_u64_le()?;
    let block_count = cur.read_u32_le()? as usize;
    let mut blocks = Vec::with_capacity(block_count.min(1024));
    let mut actual_postings = 0u64;
    let mut prev_max_doc: Option<u64> = None;

    for _ in 0..block_count {
        let blk = read_block_body(&mut cur)?;
        let first_doc = blk.doc_ids[0];
        if let Some(prev) = prev_max_doc
            && first_doc <= prev
        {
            return Err(Error::Corruption(
                "sparse posting list blocks are not strictly ordered".into(),
            ));
        }
        prev_max_doc = Some(blk.max_doc_id);
        actual_postings = actual_postings.saturating_add(blk.doc_ids.len() as u64);
        blocks.push(blk);
    }
    if actual_postings != doc_freq {
        return Err(Error::Corruption(
            "sparse posting list doc_freq does not match posting count".into(),
        ));
    }
    cur.finish()?;
    Ok((term_id, PostingList { blocks, doc_freq }))
}
