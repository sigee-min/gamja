#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use super::super::{SpfreshConfig, VectorRecordId};
use super::{PostingList, PostingListAppendScratch};
use crate::{DistanceMetric, Error, QuantizerKind, RawEncoding};

const QUANTIZERS: [QuantizerKind; 4] = [
    QuantizerKind::RaBitQ4,
    QuantizerKind::Int8Scalar,
    QuantizerKind::Float16,
    QuantizerKind::Float32,
];

type RecMap = HashMap<u64, (u64, u64, Vec<f32>)>;

fn build(
    dim: usize,
    qkind: QuantizerKind,
    raw: RawEncoding,
    count: usize,
) -> (PostingList, RecMap) {
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, qkind);
    cfg.raw_encoding = raw;
    let centroid: Vec<f32> = (0..dim).map(|d| d as f32 * 0.05).collect();
    let mut list = PostingList::new(&cfg, 11, 1, centroid);
    let mut recs = HashMap::with_capacity(count);
    for i in 0..count {
        let (id, ver, pk) = (
            1_000 + i as u64,
            10 + i as u64,
            (i as u64).wrapping_mul(0x9E37_79B9),
        );
        let vec: Vec<f32> = (0..dim)
            .map(|d| ((i * 7 + d * 3) as f32 % 17.0) * 0.25 - 1.5)
            .collect();
        list.append_vector(id, ver, pk, &vec).unwrap();
        recs.insert(id, (ver, pk, vec));
    }
    (list, recs)
}

fn assert_lists_eq(a: &PostingList, b: &PostingList) {
    assert_eq!(
        (
            &a.record_ids,
            &a.slot_meta.record_versions,
            &a.slot_meta.pk_hashes
        ),
        (
            &b.record_ids,
            &b.slot_meta.record_versions,
            &b.slot_meta.pk_hashes
        )
    );
    assert_eq!(
        (&a.raw_vecs, &a.rabitq4_metas, &a.rabitq1_codes),
        (&b.raw_vecs, &b.rabitq4_metas, &b.rabitq1_codes)
    );
    assert_eq!(
        (&a.std_codes, &a.std_metas, a.packed_fastscan.len()),
        (&b.std_codes, &b.std_metas, b.packed_fastscan.len())
    );
    for (x, y) in a.packed_fastscan.iter().zip(&b.packed_fastscan) {
        assert_eq!(x.as_blocks(), y.as_blocks());
    }
}

fn assert_aligned(list: &PostingList, expected: &HashMap<u64, (u64, u64, Vec<f32>)>) {
    assert_eq!(list.len(), expected.len());
    let mut cfg = SpfreshConfig::new(list.spec.dim, list.spec.metric, list.spec.quantizer_kind);
    cfg.raw_encoding = list.spec.raw_encoding;
    cfg.rotation_seed = list.spec.rotation_seed;
    let mut reference = PostingList::new(&cfg, list.list_id, list.version, list.centroid.clone());
    let (mut seen, mut ext) = (HashSet::new(), vec![0.0f32; list.spec.dim]);
    for (slot, &id) in list.record_ids.iter().enumerate() {
        assert!(seen.insert(id));
        let (ver, pk, vec) = &expected[&id];
        assert_eq!(
            (
                list.slot_meta.record_versions[slot],
                list.slot_meta.pk_hashes[slot]
            ),
            (*ver, *pk)
        );
        list.extract_raw_f32(slot, &mut ext).unwrap();
        match list.spec.raw_encoding {
            RawEncoding::Float32 => assert_eq!(&ext, vec),
            RawEncoding::Float16 => assert!(ext.iter().zip(vec).all(|(g, o)| (g - o).abs() < 0.02)),
        }
        reference.append_vector(id, *ver, *pk, vec).unwrap();
    }
    assert_lists_eq(list, &reference);
    let mut dec = PostingList::decode(&list.encode().unwrap()).unwrap();
    assert_eq!(dec.raw_vecs.capacity(), 0);
    dec.restore_raw(list.raw_vecs.clone()).unwrap();
    assert_eq!(
        (&dec.record_ids, &dec.rabitq1_codes, &dec.raw_vecs),
        (&list.record_ids, &list.rabitq1_codes, &list.raw_vecs)
    );
}

#[test]
fn raw_slice_decoding_preserves_bits_and_rejects_mismatched_lengths() -> crate::Result<()> {
    let values = [-0.0, 1.000_244_1, f32::from_bits(0x3380_0000)];
    for (encoding, expected) in [
        (RawEncoding::Float32, values),
        (RawEncoding::Float16, [-0.0, 1.0, values[2]]),
    ] {
        let mut cfg = SpfreshConfig::new(values.len(), DistanceMetric::L2, QuantizerKind::Float32);
        cfg.raw_encoding = encoding;
        let mut list = PostingList::new(&cfg, 1, 1, vec![0.0; values.len()]);
        list.append_vector(10, 1, 0, &[2.0; 3])?;
        list.append_vector(11, 1, 0, &values)?;

        let mut out = [0.0; 3];
        let stride = encoding.bytes_per_vec(values.len());
        let raw = &list.raw_vecs[stride..];
        encoding.decode_slice_to_f32(raw, &mut out)?;
        assert_eq!(out.map(f32::to_bits), expected.map(f32::to_bits));
        list.extract_raw_f32(1, &mut out)?;
        assert_eq!(out.map(f32::to_bits), expected.map(f32::to_bits));

        encoding.decode_slice_to_f32(&[], &mut [])?;
        for bad in [&[][..], &raw[..stride - 1], &list.raw_vecs[stride - 1..]] {
            out.fill(-99.0);
            assert!(matches!(
                encoding.decode_slice_to_f32(bad, &mut out),
                Err(Error::Corruption(_))
            ));
            assert_eq!(out, [-99.0; 3]);
        }
        let mut short_out = [-99.0; 2];
        assert!(matches!(
            encoding.decode_slice_to_f32(raw, &mut short_out),
            Err(Error::Corruption(_))
        ));
        assert_eq!(short_out, [-99.0; 2]);

        list.raw_vecs.pop();
        assert!(matches!(
            list.extract_raw_f32(1, &mut out),
            Err(Error::Corruption(_))
        ));
        assert_eq!(out, [-99.0; 3]);
    }
    Ok(())
}

#[test]
fn remove_discard_and_batch_align_payloads_across_quantizers() {
    for qkind in QUANTIZERS {
        for raw in [RawEncoding::Float32, RawEncoding::Float16] {
            let (mut list, mut exp) = build(32, qkind, raw, 35);
            let v0 = list.version;
            assert!(!list.remove_record_discard(999_999) && list.version == v0);
            for v in [1_000, 1_015, 1_034, 1_033, 1_032] {
                assert!(list.remove_record_discard(v));
                exp.remove(&v);
            }
            assert!(!list.remove_record_discard(1_000) && list.version == v0 + 5);
            assert_aligned(&list, &exp);

            let (mut empty, _) = build(32, qkind, raw, 0);
            assert_eq!(
                (
                    empty.remove_records_batch(&[]),
                    empty.remove_records_batch(&[1, 2])
                ),
                (0, 0)
            );

            let (mut blist, mut bexp) = build(32, qkind, raw, 70);
            assert_eq!(
                (
                    blist.remove_records_batch(&[]),
                    blist.remove_records_batch(&[888_888])
                ),
                (0, 0)
            );
            assert_eq!(blist.remove_records_batch(&[1_069]), 1);
            bexp.remove(&1_069);
            assert_aligned(&blist, &bexp);

            let batch = [
                1_000, 1_000, 1_005, 1_031, 1_032, 1_033, 1_063, 1_064, 1_067, 1_068, 777_777,
                1_005,
            ];
            assert_eq!(blist.remove_records_batch(&batch), 9);
            for id in [
                1_000, 1_005, 1_031, 1_032, 1_033, 1_063, 1_064, 1_067, 1_068,
            ] {
                bexp.remove(&id);
            }
            assert_aligned(&blist, &bexp);

            let mut rest: Vec<VectorRecordId> = bexp.keys().copied().collect();
            rest.sort_unstable();
            rest.push(555_555);
            assert_eq!(blist.remove_records_batch(&rest), bexp.len());
            bexp.clear();
            assert!(
                blist.is_empty() && blist.raw_vecs.is_empty() && blist.packed_fastscan.is_empty()
            );
            assert_aligned(&blist, &bexp);
        }
    }
}

#[test]
fn append_vector_with_scratch_matches_append_vector_byte_for_byte() {
    let mut scratch = PostingListAppendScratch::new();
    let cases = [
        (
            7usize,
            0x1111_u64,
            QuantizerKind::RaBitQ4,
            RawEncoding::Float32,
        ),
        (32, 0x2222, QuantizerKind::RaBitQ4, RawEncoding::Float16),
        (64, 0x3333, QuantizerKind::RaBitQ4, RawEncoding::Float32),
        (130, 0x4444, QuantizerKind::RaBitQ4, RawEncoding::Float16),
        (32, 0x2222, QuantizerKind::Int8Scalar, RawEncoding::Float32),
        (32, 0x2222, QuantizerKind::Float16, RawEncoding::Float16),
        (32, 0x2222, QuantizerKind::Float32, RawEncoding::Float32),
    ];
    for (ci, &(dim, seed, qkind, raw)) in cases.iter().enumerate() {
        let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, qkind);
        cfg.raw_encoding = raw;
        cfg.rotation_seed = seed;
        let centroid: Vec<f32> = (0..dim).map(|d| d as f32 * 0.03 - 0.5).collect();
        let mut rlist = PostingList::new(&cfg, 100 + ci as u32, 1, centroid.clone());
        let mut slist = PostingList::new(&cfg, 100 + ci as u32, 1, centroid.clone());
        for i in 0..(if qkind == QuantizerKind::RaBitQ4 {
            40
        } else {
            12
        }) {
            let id = 5_000 + (ci as u64) * 100 + i as u64;
            let vec = if i == 0 {
                centroid.clone()
            } else {
                (0..dim)
                    .map(|d| ((i * 11 + d * 5 + ci) as f32 % 19.0) * 0.25 - 2.0)
                    .collect()
            };
            rlist
                .append_vector(id, 1 + i as u64, id.wrapping_mul(0x9E37_79B9), &vec)
                .unwrap();
            slist
                .append_vector_with_scratch(
                    id,
                    1 + i as u64,
                    id.wrapping_mul(0x9E37_79B9),
                    &vec,
                    &mut scratch,
                )
                .unwrap();
        }
        assert_eq!(slist.version, rlist.version);
        assert_lists_eq(&slist, &rlist);
        assert_eq!(slist.encode().unwrap(), rlist.encode().unwrap());
        let prev = slist.len();
        assert!(
            slist
                .append_vector_with_scratch(99_999, 1, 1, &vec![0.0; dim + 1], &mut scratch)
                .is_err()
        );
        assert_eq!(slist.len(), prev);
    }
}

#[test]
fn estimated_heap_bytes_accounts_for_every_owned_buffer_and_nested_fastscan_blocks() {
    use crate::fastscan::FastScanBlock32;
    use std::mem::{size_of, size_of_val};

    fn independent_heap_bytes(list: &PostingList) -> usize {
        let fastscan_inner: usize = list
            .packed_fastscan
            .iter()
            .map(|b| size_of_val(b.as_blocks()))
            .sum();
        size_of::<PostingList>()
            + list.centroid.capacity() * size_of::<f32>()
            + list.record_ids.capacity() * size_of::<VectorRecordId>()
            + list.slot_meta.record_versions.capacity() * size_of::<u64>()
            + list.slot_meta.pk_hashes.capacity() * size_of::<u64>()
            + list.packed_fastscan.capacity() * size_of::<FastScanBlock32>()
            + fastscan_inner
            + list.rabitq4_metas.capacity()
            + list.rabitq1_codes.capacity()
            + list.std_codes.capacity()
            + list.std_metas.capacity()
            + list.raw_vecs.capacity()
    }

    // 1. RaBitQ4 fixture matching #1517: 128 records at padded_dim = 1024.
    let (mut rabitq, _) = build(1024, QuantizerKind::RaBitQ4, RawEncoding::Float32, 128);
    assert_eq!(rabitq.packed_fastscan.len(), 4);
    let fastscan_inner: usize = rabitq
        .packed_fastscan
        .iter()
        .map(|b| FastScanBlock32::block_bytes(b.padded_dim()))
        .sum();
    assert_eq!(fastscan_inner, 4 * 16_384);
    assert_eq!(rabitq.rabitq1_codes.len(), 16_384);
    assert_eq!(
        rabitq.estimated_heap_bytes(),
        independent_heap_bytes(&rabitq)
    );

    // 2. Reserving spare capacity on every owned column increases the estimate by the exact delta.
    let before = rabitq.estimated_heap_bytes();
    let old_cap = rabitq.centroid.capacity();
    rabitq.centroid.reserve_exact(64);
    let delta = (rabitq.centroid.capacity() - old_cap) * size_of::<f32>();
    assert!(delta > 0);
    assert_eq!(rabitq.estimated_heap_bytes(), before + delta);

    let before = rabitq.estimated_heap_bytes();
    let old_cap = rabitq.record_ids.capacity();
    rabitq.record_ids.reserve_exact(32);
    let delta = (rabitq.record_ids.capacity() - old_cap) * size_of::<VectorRecordId>();
    assert_eq!(rabitq.estimated_heap_bytes(), before + delta);

    let before = rabitq.estimated_heap_bytes();
    let old_cap = rabitq.slot_meta.record_versions.capacity();
    rabitq.slot_meta.record_versions.reserve_exact(32);
    let delta = (rabitq.slot_meta.record_versions.capacity() - old_cap) * size_of::<u64>();
    assert_eq!(rabitq.estimated_heap_bytes(), before + delta);

    let before = rabitq.estimated_heap_bytes();
    let old_cap = rabitq.slot_meta.pk_hashes.capacity();
    rabitq.slot_meta.pk_hashes.reserve_exact(32);
    let delta = (rabitq.slot_meta.pk_hashes.capacity() - old_cap) * size_of::<u64>();
    assert_eq!(rabitq.estimated_heap_bytes(), before + delta);

    let before = rabitq.estimated_heap_bytes();
    let old_cap = rabitq.packed_fastscan.capacity();
    rabitq.packed_fastscan.reserve_exact(8);
    let delta = (rabitq.packed_fastscan.capacity() - old_cap) * size_of::<FastScanBlock32>();
    assert_eq!(rabitq.estimated_heap_bytes(), before + delta);

    let before = rabitq.estimated_heap_bytes();
    let old_cap = rabitq.rabitq4_metas.capacity();
    rabitq.rabitq4_metas.reserve_exact(128);
    assert_eq!(
        rabitq.estimated_heap_bytes(),
        before + (rabitq.rabitq4_metas.capacity() - old_cap)
    );

    let before = rabitq.estimated_heap_bytes();
    let old_cap = rabitq.rabitq1_codes.capacity();
    rabitq.rabitq1_codes.reserve_exact(256);
    assert_eq!(
        rabitq.estimated_heap_bytes(),
        before + (rabitq.rabitq1_codes.capacity() - old_cap)
    );

    let before = rabitq.estimated_heap_bytes();
    let old_cap = rabitq.raw_vecs.capacity();
    rabitq.raw_vecs.reserve_exact(512);
    assert_eq!(
        rabitq.estimated_heap_bytes(),
        before + (rabitq.raw_vecs.capacity() - old_cap)
    );
    assert_eq!(
        rabitq.estimated_heap_bytes(),
        independent_heap_bytes(&rabitq)
    );

    // 3. Standard quantizer fixture exercises std_codes and std_metas buffers.
    let (mut std_list, _) = build(64, QuantizerKind::Int8Scalar, RawEncoding::Float16, 16);
    assert!(std_list.packed_fastscan.is_empty());
    assert!(!std_list.std_codes.is_empty());
    assert!(!std_list.std_metas.is_empty());
    assert_eq!(
        std_list.estimated_heap_bytes(),
        independent_heap_bytes(&std_list)
    );

    let before = std_list.estimated_heap_bytes();
    let old_codes = std_list.std_codes.capacity();
    let old_metas = std_list.std_metas.capacity();
    std_list.std_codes.reserve_exact(64);
    std_list.std_metas.reserve_exact(32);
    assert_eq!(
        std_list.estimated_heap_bytes(),
        before
            + (std_list.std_codes.capacity() - old_codes)
            + (std_list.std_metas.capacity() - old_metas)
    );

    // 4. Empty list baseline.
    let cfg = SpfreshConfig::new(8, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    let empty = PostingList::new(&cfg, 1, 0, vec![0.0; 8]);
    assert_eq!(empty.estimated_heap_bytes(), independent_heap_bytes(&empty));
}
