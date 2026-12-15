use super::*;
use contracts::{
    slab::{ContentId, SlabId},
    table::MAX_PLATFORM_ITEM_BYTES,
};

use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct CountingSlab {
    reads: AtomicUsize,
    chunks: Vec<Bytes>,
}

impl SlabPort for CountingSlab {
    contracts::reject_slab_writes!();
    fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
        self.reads.fetch_add(1, Ordering::Relaxed);
        self.chunks.first().cloned().ok_or(Error::NotFound)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        assert!(ptrs.len() <= READ_BATCH_PTRS);
        let start = self.reads.fetch_add(1, Ordering::Relaxed) * READ_BATCH_PTRS;
        Ok(self
            .chunks
            .iter()
            .skip(start)
            .take(ptrs.len())
            .cloned()
            .collect())
    }
}

fn envelope(tag: u8, ptrs: &[ExtentPtr]) -> Vec<u8> {
    let mut raw = vec![tag];
    if row_payload_tag(tag) == ROW_TAG_SLAB_MULTI {
        raw.extend_from_slice(&(ptrs.len() as u16).to_be_bytes());
    }
    for ptr in ptrs {
        ptr.encode_into(&mut raw).unwrap();
    }
    raw
}

#[test]
fn oversized_rows_never_read_even_when_expired() {
    let slab = CountingSlab::default();
    for limit in [MAX_ITEM_BYTES, MAX_PLATFORM_ITEM_BYTES] {
        let cap = frame_cap_for_item_limit(limit);
        let single = ExtentPtr::zero((cap + 1) as u32);
        let mut multi = vec![ExtentPtr::zero(MAX_CHUNK_BYTES); cap / MAX_CHUNK_BYTES as usize];
        multi.push(ExtentPtr::zero(1));
        for flag in [0, ROW_EXPIRED] {
            for raw in [
                envelope(ROW_TAG_SLAB | flag, &[single]),
                envelope(ROW_TAG_SLAB_MULTI | flag, &multi),
            ] {
                assert!(matches!(
                    decode_row_with(&raw, &slab, limit),
                    Err(Error::Corruption(_))
                ));
            }
        }
    }
    assert_eq!(slab.reads.load(Ordering::Relaxed), 0);
}

#[test]
fn checked_lengths_reject_machine_word_overflow() {
    assert!(checked_total([usize::MAX, 1].into_iter()).is_err());
}

#[test]
fn checked_rows_reject_missing_and_wrong_sized_chunks() {
    let ptr = ExtentPtr::zero(2);
    for chunks in [
        vec![],
        vec![Bytes::from_static(b"a"), Bytes::from_static(b"bcd")],
    ] {
        let slab = CountingSlab {
            chunks,
            ..Default::default()
        };
        let raw = envelope(ROW_TAG_SLAB_MULTI, &[ptr, ptr]);
        let err = decode_row_with(&raw, &slab, MAX_ITEM_BYTES).unwrap_err();
        assert!(err.to_string().contains("slab chunk"));
        let raw = envelope(ROW_TAG_SLAB, &[ptr]);
        if !slab.chunks.is_empty() {
            let err = decode_row_with(&raw, &slab, MAX_ITEM_BYTES).unwrap_err();
            assert!(err.to_string().contains("slab chunk length"));
        }
    }
}

fn split_frame(frame: Bytes, width: usize) -> (CountingSlab, Vec<ExtentPtr>) {
    let mut slab = CountingSlab::default();
    let mut ptrs = Vec::new();
    for start in (0..frame.len()).step_by(width) {
        let chunk = frame.slice(start..(start + width).min(frame.len()));
        ptrs.push(ExtentPtr {
            content_id: ContentId::from_bytes(&chunk),
            slab_id: SlabId(1),
            raw_len: chunk.len() as u32,
            stored_len: chunk.len() as u32,
            codec: Codec::Raw,
            ..ExtentPtr::ZERO_EXTENT
        });
        slab.chunks.push(chunk);
    }
    (slab, ptrs)
}

#[test]
fn exact_frame_cap_decodes_in_bounded_batches() {
    // Use a logical limit large enough to isolate the encoded platform frame boundary.
    let cap = frame_cap_for_item_limit(MAX_PLATFORM_ITEM_BYTES);
    let mut item = Item::from([("v".into(), AttributeValue::B(vec![]))]);
    let overhead = encode_item_bytes_with_limit(&item, cap).unwrap().len();
    item.insert("v".into(), AttributeValue::B(vec![42; cap - overhead]));
    let frame = encode_item_bytes_with_limit(&item, cap).unwrap();
    assert_eq!(frame.len(), cap);
    let (slab, ptrs) = split_frame(frame.into(), SLAB_MULTI_CHUNK_BYTES);
    let raw = envelope(ROW_TAG_SLAB_MULTI, &ptrs);
    assert_eq!(decode_row_with(&raw, &slab, cap).unwrap(), item);
    assert_eq!(
        slab.reads.load(Ordering::Relaxed),
        ptrs.len().div_ceil(READ_BATCH_PTRS)
    );
}

#[test]
fn expired_row_decodes_across_header_length_and_value_splits() {
    let item = Item::from([("v".into(), AttributeValue::S("hello".into()))]);
    let frame = encode_item_bytes(&item).unwrap();
    let (slab, ptrs) = split_frame(frame.into(), 1);
    let raw = envelope(ROW_TAG_SLAB_MULTI | ROW_EXPIRED, &ptrs);
    assert_eq!(decode_row_with(&raw, &slab, MAX_ITEM_BYTES).unwrap(), item);
}

#[test]
fn standard_cap_admits_single_and_multi_reads() {
    let cap = frame_cap_for_item_limit(MAX_ITEM_BYTES);
    let single = ExtentPtr::zero(cap as u32);
    let multi = vec![ExtentPtr::zero(MAX_CHUNK_BYTES); cap / MAX_CHUNK_BYTES as usize];
    for raw in [
        envelope(ROW_TAG_SLAB, &[single]),
        envelope(ROW_TAG_SLAB_MULTI, &multi),
    ] {
        // The empty slab fails after admission. No valid item needs to fill the wire allowance.
        let slab = CountingSlab::default();
        assert!(decode_row_with(&raw, &slab, MAX_ITEM_BYTES).is_err());
        assert_eq!(slab.reads.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn index_blob_is_independent_of_row_frame_limit() {
    let size = frame_cap_for_item_limit(MAX_ITEM_BYTES) + 1;
    let frame = Bytes::from(vec![7; size]);
    let (slab, ptrs) = split_frame(frame.clone(), SLAB_MULTI_CHUNK_BYTES);
    let raw = envelope(ROW_TAG_SLAB_MULTI, &ptrs);
    assert_eq!(
        decode_raw_or_slab(&slab, &raw).unwrap().as_ref(),
        frame.as_ref()
    );
}
