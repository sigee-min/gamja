//! Binary codec for SPFresh [`PostingList`] (`GJSPFR01`).

#![forbid(unsafe_code)]

use super::{FORMAT_VERSION, read_f32_vec, read_u64_vec, write_f32_slice};
use crate::{
    DistanceMetric, Error, Quantizer, QuantizerKind, RaBitQ4Quantizer, RawEncoding, Result,
    fastscan::{FASTSCAN_BLOCK_LANES, FastScanBlock32},
    quantizer::{make_quantizer, read_f32_le},
    rabitq4::{binary_code_bytes, pack_binary_sign_code_from_blocks},
    spfresh::{
        POSTING_MAGIC, PostingListId,
        list::{PostingList, PostingListSpec, PostingSlotMeta},
    },
};
use model::binary::{ByteCursor, seal_blake3_frame_with, verify_blake3_frame};

// Posting header: magic(8) + ver(4) + list_id(4) + list_ver(8) + dim(4)
//   + metric(1) + qkind(1) + raw(1) + pad(1) + seed(8) + count(4) = 44 bytes
const POSTING_HEADER_LEN: usize = 44;

pub(crate) fn encode_posting_list(list: &PostingList, chunk_vecs: u32) -> Result<Vec<u8>> {
    let spec = &list.spec;
    if spec.dim == 0 || spec.dim > u32::MAX as usize {
        return Err(Error::InvalidArgument(
            "posting list dimension must be in 1..=u32::MAX".into(),
        ));
    }
    if list.centroid.len() != spec.dim {
        return Err(Error::InvalidArgument(
            "posting list centroid dimension mismatch".into(),
        ));
    }
    let count = list.record_ids.len();
    let count_u32 = u32::try_from(count)
        .map_err(|_| Error::InvalidArgument("posting list count exceeds u32::MAX".into()))?;
    if list.slot_meta.record_versions.len() != count || list.slot_meta.pk_hashes.len() != count {
        return Err(Error::InvalidArgument(
            "posting list metadata array length mismatch".into(),
        ));
    }
    let raw_stride = spec.raw_encoding.bytes_per_vec(spec.dim);
    if chunk_vecs == 0 || count.checked_mul(raw_stride) != Some(list.raw_vecs.len()) {
        return Err(Error::InvalidArgument(
            "posting list raw_vecs length mismatch".into(),
        ));
    }

    let (block_bytes, expected_blocks) = validate_posting_code_lengths(list, count)?;

    let body_len = (POSTING_HEADER_LEN - POSTING_MAGIC.len())
        + spec.dim * 4
        + count * 24
        + expected_blocks * block_bytes
        + list.rabitq4_metas.len()
        + list.std_codes.len()
        + list.std_metas.len()
        + 4
        + 32 * count.div_ceil(chunk_vecs as usize);

    seal_blake3_frame_with(&POSTING_MAGIC, body_len, |out| {
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&list.list_id.to_le_bytes());
        out.extend_from_slice(&list.version.to_le_bytes());
        out.extend_from_slice(&(spec.dim as u32).to_le_bytes());
        out.push(spec.metric as u8);
        out.push(spec.quantizer_kind as u8);
        out.push(spec.raw_encoding as u8);
        out.push(0);
        out.extend_from_slice(&spec.rotation_seed.to_le_bytes());
        out.extend_from_slice(&count_u32.to_le_bytes());

        write_f32_slice(&list.centroid, out);
        for &id in &list.record_ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
        for &ver in &list.slot_meta.record_versions {
            out.extend_from_slice(&ver.to_le_bytes());
        }
        for &pk in &list.slot_meta.pk_hashes {
            out.extend_from_slice(&pk.to_le_bytes());
        }
        for block in &list.packed_fastscan {
            block.write_bytes_to(out);
        }
        out.extend_from_slice(&list.rabitq4_metas);
        out.extend_from_slice(&list.std_codes);
        out.extend_from_slice(&list.std_metas);
        let chunk_bytes = (chunk_vecs as usize).min(count.max(1)) * raw_stride;
        write_binding(out, chunk_vecs, list.raw_vecs.chunks(chunk_bytes));
        Ok(())
    })
}

pub(super) fn write_binding<'a>(
    out: &mut Vec<u8>,
    chunk_vecs: u32,
    chunks: impl Iterator<Item = &'a [u8]>,
) {
    out.extend_from_slice(&chunk_vecs.to_le_bytes());
    for raw in chunks {
        out.extend_from_slice(&model::ChunkId::from_bytes(raw).0);
    }
}

pub(crate) fn decode_posting_list(bytes: &[u8]) -> Result<PostingList> {
    let body = verify_blake3_frame(
        bytes,
        &POSTING_MAGIC,
        POSTING_HEADER_LEN - POSTING_MAGIC.len(),
    )?;
    let mut cur = ByteCursor::new(body);

    let version = cur.read_u32_le()?;
    if version != FORMAT_VERSION {
        return Err(Error::Corruption(
            format!("unsupported SPFresh posting format version {version}").into(),
        ));
    }
    let list_id: PostingListId = cur.read_u32_le()?;
    let list_version = cur.read_u64_le()?;
    let dim = cur.read_u32_le()? as usize;
    if dim == 0 {
        return Err(Error::Corruption(
            "posting list dimension cannot be zero".into(),
        ));
    }
    let metric = DistanceMetric::from_u8(cur.read_u8()?)?;
    let quantizer_kind = QuantizerKind::from_u8(cur.read_u8()?)?;
    let raw_encoding = RawEncoding::from_u8(cur.read_u8()?)?;
    let reserved = cur.read_u8()?;
    if reserved != 0 {
        return Err(Error::Corruption(
            "non-zero reserved byte in SPFresh posting".into(),
        ));
    }
    let rotation_seed = cur.read_u64_le()?;
    let count = cur.read_u32_le()? as usize;

    let centroid_bytes = dim
        .checked_mul(4)
        .ok_or_else(|| Error::Corruption("posting centroid length overflow".into()))?;
    let ids_bytes = count
        .checked_mul(8)
        .ok_or_else(|| Error::Corruption("posting ids length overflow".into()))?;
    count
        .checked_mul(raw_encoding.bytes_per_vec(dim))
        .ok_or_else(|| Error::Corruption("posting raw_vecs length overflow".into()))?;

    let (padded_dim, block_bytes, block_count, rq_meta_bytes, std_code_bytes, std_meta_bytes) =
        expected_code_section_sizes(quantizer_kind, dim, rotation_seed, count)?;

    let fastscan_bytes = block_count
        .checked_mul(block_bytes)
        .ok_or_else(|| Error::Corruption("posting fastscan length overflow".into()))?;

    let expected_rem =
        centroid_bytes
            .checked_add(ids_bytes.checked_mul(3).ok_or_else(|| {
                Error::Corruption("posting record metadata length overflow".into())
            })?)
            .and_then(|v| v.checked_add(fastscan_bytes))
            .and_then(|v| v.checked_add(rq_meta_bytes))
            .and_then(|v| v.checked_add(std_code_bytes))
            .and_then(|v| v.checked_add(std_meta_bytes))
            .and_then(|v| v.checked_add(4))
            .ok_or_else(|| Error::Corruption("posting total length overflow".into()))?;

    if cur.len() < expected_rem {
        return Err(Error::Corruption(
            format!(
                "SPFresh posting length mismatch: expected {expected_rem} body bytes, got {}",
                cur.len()
            )
            .into(),
        ));
    }

    let centroid = read_f32_vec(&mut cur, dim)?;
    let record_ids = read_u64_vec(&mut cur, count)?;
    let record_versions = read_u64_vec(&mut cur, count)?;
    let pk_hashes = read_u64_vec(&mut cur, count)?;

    let mut packed_fastscan = Vec::with_capacity(block_count);
    for _ in 0..block_count {
        let slice = cur.read_slice(block_bytes)?;
        let mut block = FastScanBlock32::new(padded_dim)?;
        block.copy_from_bytes(slice)?;
        packed_fastscan.push(block);
    }

    let rabitq4_metas = cur.read_slice(rq_meta_bytes)?.to_vec();
    let std_codes = cur.read_slice(std_code_bytes)?.to_vec();
    let std_metas = cur.read_slice(std_meta_bytes)?.to_vec();
    let raw_chunk_vecs = cur.read_u32_le()?;
    if raw_chunk_vecs == 0
        || count.div_ceil(raw_chunk_vecs as usize).checked_mul(32) != Some(cur.len())
    {
        return Err(Error::corruption("invalid posting companion binding"));
    }
    let raw_digests = cur
        .read_slice(cur.len())?
        .as_chunks::<32>()
        .0
        .iter()
        .copied()
        .map(model::ChunkId)
        .collect();
    cur.finish()?;

    let mut rabitq1_codes = Vec::new();
    if quantizer_kind == QuantizerKind::RaBitQ4 && count > 0 {
        let bin_stride = binary_code_bytes(padded_dim);
        rabitq1_codes.resize(count * bin_stride, 0);
        for slot in 0..count {
            let block_idx = slot / FASTSCAN_BLOCK_LANES;
            let lane = slot % FASTSCAN_BLOCK_LANES;
            let meta = &rabitq4_metas[slot * 16..(slot + 1) * 16];
            let scale = read_f32_le(meta, 8);
            let offset = read_f32_le(meta, 12);
            pack_binary_sign_code_from_blocks(
                packed_fastscan[block_idx].as_blocks(),
                lane,
                scale,
                offset,
                &mut rabitq1_codes[slot * bin_stride..(slot + 1) * bin_stride],
            );
        }
    }

    Ok(PostingList {
        list_id,
        version: list_version,
        spec: PostingListSpec {
            dim,
            metric,
            quantizer_kind,
            raw_encoding,
            rotation_seed,
        },
        centroid,
        record_ids,
        slot_meta: PostingSlotMeta {
            record_versions,
            pk_hashes,
        },
        packed_fastscan,
        rabitq4_metas,
        rabitq1_codes,
        std_codes,
        std_metas,
        raw_chunk_vecs,
        raw_digests,
        raw_vecs: Vec::new(),
    })
}

fn validate_posting_code_lengths(list: &PostingList, count: usize) -> Result<(usize, usize)> {
    match list.spec.quantizer_kind {
        QuantizerKind::RaBitQ4 => {
            let rq = RaBitQ4Quantizer::with_seed(list.spec.dim, list.spec.rotation_seed);
            let padded_dim = rq.padded_dim();
            let block_bytes = FastScanBlock32::block_bytes(padded_dim);
            let expected_blocks = count.div_ceil(FASTSCAN_BLOCK_LANES);
            if list.packed_fastscan.len() != expected_blocks {
                return Err(Error::InvalidArgument(
                    "posting list FastScanBlock32 count mismatch".into(),
                ));
            }
            for block in &list.packed_fastscan {
                if block.padded_dim() != padded_dim {
                    return Err(Error::InvalidArgument(
                        "posting list FastScanBlock32 padded_dim mismatch".into(),
                    ));
                }
            }
            if list.rabitq4_metas.len() != count * rq.meta_bytes() {
                return Err(Error::InvalidArgument(
                    "posting list rabitq4_metas length mismatch".into(),
                ));
            }
            if !list.std_codes.is_empty() || !list.std_metas.is_empty() {
                return Err(Error::InvalidArgument(
                    "RaBitQ4 posting list must have empty std_codes/std_metas".into(),
                ));
            }
            Ok((block_bytes, expected_blocks))
        }
        QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
            let q = make_quantizer(list.spec.quantizer_kind, list.spec.dim);
            if !list.packed_fastscan.is_empty() || !list.rabitq4_metas.is_empty() {
                return Err(Error::InvalidArgument(
                    "non-RaBitQ4 posting list must have empty fastscan/rabitq4 fields".into(),
                ));
            }
            if list.std_codes.len() != count * q.code_bytes()
                || list.std_metas.len() != count * q.meta_bytes()
            {
                return Err(Error::InvalidArgument(
                    "posting list std_codes/std_metas length mismatch".into(),
                ));
            }
            Ok((0, 0))
        }
    }
}

fn expected_code_section_sizes(
    quantizer_kind: QuantizerKind,
    dim: usize,
    rotation_seed: u64,
    count: usize,
) -> Result<(usize, usize, usize, usize, usize, usize)> {
    match quantizer_kind {
        QuantizerKind::RaBitQ4 => {
            let rq = RaBitQ4Quantizer::with_seed(dim, rotation_seed);
            let padded_dim = rq.padded_dim();
            let block_bytes = FastScanBlock32::block_bytes(padded_dim);
            let block_count = count.div_ceil(FASTSCAN_BLOCK_LANES);
            let rq_meta_bytes = count
                .checked_mul(rq.meta_bytes())
                .ok_or_else(|| Error::Corruption("rabitq4_metas length overflow".into()))?;
            Ok((padded_dim, block_bytes, block_count, rq_meta_bytes, 0, 0))
        }
        QuantizerKind::Float32 | QuantizerKind::Float16 | QuantizerKind::Int8Scalar => {
            let q = make_quantizer(quantizer_kind, dim);
            let std_code_bytes = count
                .checked_mul(q.code_bytes())
                .ok_or_else(|| Error::Corruption("std_codes length overflow".into()))?;
            let std_meta_bytes = count
                .checked_mul(q.meta_bytes())
                .ok_or_else(|| Error::Corruption("std_metas length overflow".into()))?;
            Ok((0, 0, 0, 0, std_code_bytes, std_meta_bytes))
        }
    }
}
