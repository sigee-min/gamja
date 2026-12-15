#![forbid(unsafe_code)]

mod multivec;
mod payload;
mod simd;
mod sparse;
mod spfresh_sota;

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use crate::{
    DistanceMetric, DistanceMetricExt, Error, Float16Quantizer, Float32Quantizer,
    Int8ScalarQuantizer, KmeansConfig, Quantizer, QuantizerKind, RaBitQ4Quantizer, RawEncoding,
    SearchParams, SearchScratch,
    f16::{f16_to_f32, f32_to_f16},
    kmeans::train_kmeans,
    simd as simd_ops,
    spfresh::{
        CentroidDirectory, InMemoryPostingStorage, PostingList, PostingListId, SpfreshConfig,
        SpfreshSearchCtx, VectorDelete, VectorRecordId, VectorUpsert, apply_mutations,
        search_spfresh, search_spfresh_with_rerank,
    },
};

pub(crate) struct TestRng(u64);

impl TestRng {
    pub(crate) fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(model::hash::SPLITMIX_GAMMA);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn next_f32_signed(&mut self) -> f32 {
        (((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)) * 2.0 - 1.0
    }

    pub(crate) fn next_normal(&mut self) -> f32 {
        let mut s = 0.0f32;
        for _ in 0..12 {
            s += ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32);
        }
        s - 6.0
    }

    pub(crate) fn next_unit_vec(&mut self, dim: usize) -> Vec<f32> {
        let mut v: Vec<f32> = (0..dim).map(|_| self.next_f32_signed()).collect();
        let inv = 1.0 / simd_ops::dot_f32(&v, &v).sqrt().max(1e-6);
        v.iter_mut().for_each(|x| *x *= inv);
        v
    }
}

pub(crate) fn build_spfresh_index(
    ids: &[u64],
    vectors: &[f32],
    dim: usize,
    cfg: SpfreshConfig,
) -> (CentroidDirectory, InMemoryPostingStorage) {
    let dir = CentroidDirectory::new(cfg).unwrap();
    let mut storage = InMemoryPostingStorage::new();
    let upserts: Vec<VectorUpsert<'_>> = ids
        .iter()
        .enumerate()
        .map(|(i, &id)| VectorUpsert {
            id,
            version: 1,
            pk_hash: id % 7,
            old_list_id: None,
            vector: &vectors[i * dim..(i + 1) * dim],
        })
        .collect();
    let outcome = apply_mutations(&dir, &mut storage, &upserts, &[]).unwrap();
    storage.apply(&outcome);
    (outcome.directory, storage)
}

pub(crate) fn gen_dataset(
    dim: usize,
    clusters: usize,
    per_cluster: usize,
    num_queries: usize,
    structured: bool,
    seed: u64,
) -> (Vec<f32>, Vec<f32>) {
    let mut rng = TestRng::new(seed);
    let total = clusters * per_cluster;
    if !structured {
        let v = (0..total * dim).map(|_| rng.next_normal()).collect();
        let q = (0..num_queries * dim).map(|_| rng.next_normal()).collect();
        return (v, q);
    }
    let centers: Vec<f32> = (0..clusters * dim)
        .map(|_| rng.next_normal() * 1.5)
        .collect();
    let mut vectors = Vec::with_capacity(total * dim);
    for c in 0..clusters {
        let ctr = &centers[c * dim..(c + 1) * dim];
        for _ in 0..per_cluster {
            vectors.extend(ctr.iter().map(|&x| x + rng.next_normal() * 0.25));
        }
    }
    let mut queries = Vec::with_capacity(num_queries * dim);
    for q in 0..num_queries {
        let ctr = &centers[(q % clusters) * dim..((q % clusters) + 1) * dim];
        queries.extend(ctr.iter().map(|&x| x + rng.next_normal() * 0.25));
    }
    (vectors, queries)
}

pub(crate) fn truth_sets(
    vectors: &[f32],
    queries: &[f32],
    dim: usize,
    k: usize,
    metric: DistanceMetric,
    filter: impl Fn(u64) -> bool,
) -> Vec<HashSet<u64>> {
    let total = vectors.len() / dim;
    let nq = queries.len() / dim;
    (0..nq)
        .map(|q| {
            let query = &queries[q * dim..(q + 1) * dim];
            let mut d: Vec<(f32, u64)> = (0..total)
                .filter(|&i| filter(i as u64))
                .map(|i| {
                    (
                        metric.distance(query, &vectors[i * dim..(i + 1) * dim]),
                        i as u64,
                    )
                })
                .collect();
            d.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
            d.into_iter().take(k).map(|(_, id)| id).collect()
        })
        .collect()
}

pub(crate) fn load_list(
    storage: &InMemoryPostingStorage,
    id: PostingListId,
) -> crate::Result<Arc<PostingList>> {
    Ok(Arc::new(storage.get(id).cloned().ok_or(Error::NotFound)?))
}

#[test]
fn f16_ieee754_edge_cases_and_roundtrip() {
    for (f, bits) in [
        (0.0, 0x0000),
        (-0.0, 0x8000),
        (1.0, 0x3C00),
        (-2.0, 0xC000),
        (f32::INFINITY, 0x7C00),
        (f32::NEG_INFINITY, 0xFC00),
        (100_000.0, 0x7C00),
    ] {
        assert_eq!(f32_to_f16(f), bits);
    }
    assert_eq!(f16_to_f32(0x0000).to_bits(), 0.0f32.to_bits());
    assert_eq!(f16_to_f32(0x8000).to_bits(), (-0.0f32).to_bits());
    assert!(f16_to_f32(f32_to_f16(f32::NAN)).is_nan());
    let sub = f16_to_f32(0x0001);
    assert!((sub - 5.960_464_5e-8).abs() < 1e-12 && f32_to_f16(sub) == 0x0001);
    for bits in 0u16..=u16::MAX {
        let f = f16_to_f32(bits);
        let rt = f32_to_f16(f);
        if f.is_nan() {
            assert!(f16_to_f32(rt).is_nan());
        } else {
            assert_eq!(rt, bits);
        }
    }
}

#[test]
fn quantizer_roundtrip_rabitq_accuracy_and_kmeans() {
    let dim = 256;
    let mut rng = TestRng::new(0xfeed_face);
    let a: Vec<f32> = (0..dim).map(|_| rng.next_normal()).collect();
    let b: Vec<f32> = (0..dim).map(|_| rng.next_normal()).collect();
    let mut dec = vec![0.0f32; dim];
    let mut scratch = Vec::new();
    let max_err = |x: &[f32], y: &[f32]| {
        x.iter()
            .zip(y)
            .map(|(u, v)| (u - v).abs())
            .fold(0.0f32, f32::max)
    };

    let q32 = Float32Quantizer::new(dim);
    let (mut c32, mut m32) = (vec![0u8; q32.code_bytes()], vec![0u8; q32.meta_bytes()]);
    q32.encode(&a, &mut c32, &mut m32).unwrap();
    q32.decode(&c32, &m32, &mut dec).unwrap();
    assert_eq!(dec, a);

    let q16 = Float16Quantizer::new(dim);
    let mut c16 = vec![0u8; q16.code_bytes()];
    q16.encode(&a, &mut c16, &mut []).unwrap();
    q16.decode(&c16, &[], &mut dec).unwrap();
    assert!(max_err(&a, &dec) < 0.01);

    let qi8 = Int8ScalarQuantizer::new(dim);
    assert_eq!(qi8.code_bytes(), dim);
    let (mut c8, mut m8) = (vec![0u8; qi8.code_bytes()], vec![0u8; qi8.meta_bytes()]);
    qi8.encode(&a, &mut c8, &mut m8).unwrap();
    qi8.decode(&c8, &m8, &mut dec).unwrap();
    assert!(max_err(&a, &dec) < 0.05);
    let exact_l2 = simd_ops::l2_squared_f32(&a, &b);
    let p8 = qi8.prepare_query(&b).unwrap();
    let approx_i8 = qi8.score_prepared(&p8, DistanceMetric::L2, &c8, &m8, &mut scratch);
    assert!((approx_i8 - exact_l2).abs() / exact_l2.max(1.0) < 0.03);

    let q4 = RaBitQ4Quantizer::new(dim);
    assert_eq!(
        (q4.code_bytes(), q4.meta_bytes()),
        (q4.padded_dim() / 2, 16)
    );
    let (mut c4, mut m4) = (vec![0u8; q4.code_bytes()], vec![0u8; q4.meta_bytes()]);
    q4.encode(&a, &mut c4, &mut m4).unwrap();
    q4.decode(&c4, &m4, &mut dec).unwrap();
    assert!(simd_ops::cosine_distance_f32(&a, &dec) < 0.02);
    let p4 = q4.prepare_query(&b).unwrap();
    for (metric, exact, tol) in [
        (DistanceMetric::L2, exact_l2, 0.05 * exact_l2.max(1.0)),
        (
            DistanceMetric::Cosine,
            simd_ops::cosine_distance_f32(&a, &b),
            0.05,
        ),
        (
            DistanceMetric::Dot,
            -simd_ops::dot_f32(&a, &b),
            0.05 * simd_ops::dot_f32(&a, &b).abs().max(1.0),
        ),
    ] {
        let got = q4.score_prepared(&p4, metric, &c4, &m4, &mut scratch);
        assert!((got - exact).abs() < tol, "{metric:?}: {got} vs {exact}");
    }

    let km_vecs: Vec<f32> = (0..200 * 32).map(|_| rng.next_normal()).collect();
    let km_cfg = KmeansConfig {
        nlist: 8,
        max_iters: 15,
        seed: 42,
        max_train_samples: 128,
        tolerance: 1e-5,
        metric: DistanceMetric::L2,
    };
    let (k1, k2) = (
        train_kmeans(&km_vecs, 32, &km_cfg).unwrap(),
        train_kmeans(&km_vecs, 32, &km_cfg).unwrap(),
    );
    assert!(k1.centroids == k2.centroids && k1.iters <= 15 && k1.nlist == 8);
}

#[test]
fn spfresh_codec_roundtrip_and_tamper_checks() {
    let dim = 64;
    let mut rng = TestRng::new(0xC0DE_C001);
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    cfg.raw_encoding = RawEncoding::Float16;
    cfg.max_list_size = 64;
    cfg.min_list_size = 8;

    let centroid: Vec<f32> = (0..dim).map(|_| rng.next_normal()).collect();
    let mut list = PostingList::new(&cfg, 7, 1, centroid.clone());
    for i in 0..35u64 {
        let v: Vec<f32> = (0..dim).map(|_| rng.next_normal()).collect();
        list.append_vector(100 + i, 1, i % 5, &v).unwrap();
    }
    assert_eq!((list.len(), list.packed_fastscan.len()), (35, 2));
    for victim in [105, 134, 133] {
        assert!(list.remove_record(victim).is_some());
    }
    assert_eq!((list.len(), list.packed_fastscan.len()), (32, 1));
    assert!(list.remove_record(999_999).is_none());

    #[derive(Debug)]
    struct PostingListEq(PostingList);
    impl PartialEq for PostingListEq {
        fn eq(&self, other: &Self) -> bool {
            self.0.record_ids == other.0.record_ids
                && self.0.rabitq4_metas == other.0.rabitq4_metas
                && self.0.raw_vecs == other.0.raw_vecs
                && self.0.packed_fastscan.len() == other.0.packed_fastscan.len()
                && self
                    .0
                    .packed_fastscan
                    .iter()
                    .zip(&other.0.packed_fastscan)
                    .all(|(a, b)| a.as_blocks() == b.as_blocks())
        }
    }
    let list_eq = PostingListEq(list.clone());
    model::binary::assert_sealed_codec_contract(
        &list_eq,
        model::binary::Magic::VectorSpfreshPosting,
        |w| w.0.encode(),
        |bytes| {
            let mut decoded = PostingList::decode(bytes)?;
            decoded.restore_raw(list.raw_vecs.clone())?;
            Ok(PostingListEq(decoded))
        },
    );

    let mut dir = CentroidDirectory::new(cfg).unwrap();
    dir.next_list_id = 8;
    dir.global_version = 42;
    dir.entries.push(crate::spfresh::DirEntry {
        list_id: 7,
        version: list.version,
        count: list.len() as u32,
        centroid,
    });
    model::binary::assert_sealed_codec_contract(
        &dir,
        model::binary::Magic::VectorSpfreshDirectory,
        CentroidDirectory::encode,
        CentroidDirectory::decode,
    );
}

#[test]
fn spfresh_codec_boundary_and_corruption_paths() {
    use crate::spfresh::{DIRECTORY_MAGIC, DirEntry, NlistTarget, POSTING_MAGIC};
    use model::binary::{BLAKE3_TRAILER_LEN, seal_blake3_frame_with};

    let dim = 8;
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::Float32);
    cfg.nlist_target = NlistTarget::Configured(16);

    // Empty directory with configured nlist_target round-trips with exact bytes and magic.
    let empty_dir = CentroidDirectory::new(cfg.clone()).unwrap();
    let empty_dir_bytes = empty_dir.encode().unwrap();
    assert_eq!(&empty_dir_bytes[..8], &DIRECTORY_MAGIC);
    let decoded_empty_dir = CentroidDirectory::decode(&empty_dir_bytes).unwrap();
    assert_eq!(decoded_empty_dir, empty_dir);
    assert_eq!(decoded_empty_dir.encode().unwrap(), empty_dir_bytes);

    // Directory with one entry: test truncated body, trailing byte, and invalid nlist_target.
    let mut dir = empty_dir;
    dir.next_list_id = 2;
    dir.global_version = 9;
    dir.entries.push(DirEntry {
        list_id: 1,
        version: 3,
        count: 0,
        centroid: vec![0.5; dim],
    });
    let dir_bytes = dir.encode().unwrap();
    let dir_body = &dir_bytes[8..dir_bytes.len() - BLAKE3_TRAILER_LEN];

    for version in [1u32, u32::MAX] {
        let mut body = dir_body.to_vec();
        body[..4].copy_from_slice(&version.to_le_bytes());
        let frame = model::binary::seal_blake3_frame(&DIRECTORY_MAGIC, &body);
        assert!(
            matches!(CentroidDirectory::decode(&frame), Err(Error::Corruption(msg)) if msg.contains("unsupported SPFresh directory format version"))
        );
    }

    let truncated_dir = seal_blake3_frame_with(&DIRECTORY_MAGIC, dir_body.len() - 1, |out| {
        out.extend_from_slice(&dir_body[..dir_body.len() - 1]);
        Ok::<(), Error>(())
    })
    .unwrap();
    assert!(matches!(
        CentroidDirectory::decode(&truncated_dir),
        Err(Error::Corruption(_))
    ));

    let trailing_dir = seal_blake3_frame_with(&DIRECTORY_MAGIC, dir_body.len() + 1, |out| {
        out.extend_from_slice(dir_body);
        out.push(0xAA);
        Ok::<(), Error>(())
    })
    .unwrap();
    assert!(matches!(
        CentroidDirectory::decode(&trailing_dir),
        Err(Error::Corruption(_))
    ));

    let mut bad_tag_body = dir_body.to_vec();
    bad_tag_body[23] = 2; // invalid nlist_target tag
    let bad_tag_dir = seal_blake3_frame_with(&DIRECTORY_MAGIC, bad_tag_body.len(), |out| {
        out.extend_from_slice(&bad_tag_body);
        Ok::<(), Error>(())
    })
    .unwrap();
    assert!(matches!(
        CentroidDirectory::decode(&bad_tag_dir),
        Err(Error::Corruption(_))
    ));

    // Empty posting list round-trips with exact bytes and magic; truncated/trailing/reserved fail.
    let list = PostingList::new(&cfg, 1, 3, vec![0.5; dim]);
    let list_bytes = list.encode().unwrap();
    assert_eq!(&list_bytes[..8], &POSTING_MAGIC);
    let decoded_list = PostingList::decode(&list_bytes).unwrap();
    assert_eq!(decoded_list.list_id, 1);
    assert_eq!(decoded_list.version, 3);
    assert_eq!(decoded_list.centroid, vec![0.5; dim]);
    assert_eq!(decoded_list.encode().unwrap(), list_bytes);

    let list_body = &list_bytes[8..list_bytes.len() - BLAKE3_TRAILER_LEN];

    for version in [1u32, u32::MAX] {
        let mut body = list_body.to_vec();
        body[..4].copy_from_slice(&version.to_le_bytes());
        let frame = model::binary::seal_blake3_frame(&POSTING_MAGIC, &body);
        assert!(
            matches!(PostingList::decode(&frame), Err(Error::Corruption(msg)) if msg.contains("unsupported SPFresh posting format version"))
        );
    }

    let truncated_list = seal_blake3_frame_with(&POSTING_MAGIC, list_body.len() - 1, |out| {
        out.extend_from_slice(&list_body[..list_body.len() - 1]);
        Ok::<(), Error>(())
    })
    .unwrap();
    assert!(matches!(
        PostingList::decode(&truncated_list),
        Err(Error::Corruption(_))
    ));

    let trailing_list = seal_blake3_frame_with(&POSTING_MAGIC, list_body.len() + 1, |out| {
        out.extend_from_slice(list_body);
        out.push(0x55);
        Ok::<(), Error>(())
    })
    .unwrap();
    assert!(matches!(
        PostingList::decode(&trailing_list),
        Err(Error::Corruption(_))
    ));

    let mut bad_reserved_body = list_body.to_vec();
    bad_reserved_body[23] = 1; // reserved byte at offset 4+4+8+4+1+1+1 = 23
    let bad_reserved_list =
        seal_blake3_frame_with(&POSTING_MAGIC, bad_reserved_body.len(), |out| {
            out.extend_from_slice(&bad_reserved_body);
            Ok::<(), Error>(())
        })
        .unwrap();
    assert!(matches!(
        PostingList::decode(&bad_reserved_list),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn spfresh_lire_split_merge_and_zero_duplicates() {
    let dim = 32;
    let mut rng = TestRng::new(0x112E_5001);
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    cfg.max_list_size = 32;
    cfg.min_list_size = 8;
    cfg.k_neighbors = 4;

    let mut dir = CentroidDirectory::new(cfg.clone()).unwrap();
    let mut storage = InMemoryPostingStorage::new();
    let mut live_locs: HashMap<VectorRecordId, (PostingListId, u64)> = HashMap::new();
    let mut all_vecs: HashMap<VectorRecordId, Vec<f32>> = HashMap::new();
    let (mut splits, mut reassigned, mut next_id) = (0u64, 0u64, 1u64);

    for batch in 0..8 {
        let batch_vecs: Vec<(u64, Vec<f32>)> = (0..35)
            .map(|j| {
                let shift = ((batch + j) % 4) as f32 * 4.0;
                let v: Vec<f32> = (0..dim)
                    .map(|d| (if d == 0 { shift } else { 0.0 }) + rng.next_normal() * 0.4)
                    .collect();
                let id = next_id;
                next_id += 1;
                all_vecs.insert(id, v.clone());
                (id, v)
            })
            .collect();
        let upserts: Vec<VectorUpsert<'_>> = batch_vecs
            .iter()
            .map(|(id, v)| VectorUpsert {
                id: *id,
                version: 1,
                pk_hash: *id % 3,
                old_list_id: None,
                vector: v,
            })
            .collect();
        let out = apply_mutations(&dir, &mut storage, &upserts, &[]).unwrap();
        storage.apply(&out);
        dir = out.directory;
        splits += out.splits;
        reassigned += out.reassigned_vectors;
        for &(id, lid, ver) in &out.moved_records {
            live_locs.insert(id, (lid, ver));
        }

        let mut seen = HashSet::new();
        for e in &dir.entries {
            let list = storage.get(e.list_id).unwrap();
            assert!(list.len() <= cfg.max_list_size);
            for (slot, &rid) in list.record_ids.iter().enumerate() {
                assert!(seen.insert(rid));
                assert_eq!(
                    live_locs.get(&rid),
                    Some(&(e.list_id, list.slot_meta.record_versions[slot]))
                );
            }
        }
        assert_eq!(seen.len(), all_vecs.len());
    }
    assert!(splits > 0 && reassigned > 0);

    let target_lid = dir.entries[0].list_id;
    let target = storage.get(target_lid).unwrap().clone();
    let deletes: Vec<VectorDelete> = target.record_ids[3.min(target.len())..]
        .iter()
        .map(|&id| VectorDelete {
            id,
            list_id: target_lid,
        })
        .collect();
    for d in &deletes {
        all_vecs.remove(&d.id);
        live_locs.remove(&d.id);
    }
    let upd_id = *all_vecs.keys().find(|&&id| id != 0).unwrap();
    let (old_lid, old_ver) = live_locs[&upd_id];
    let upd_vec: Vec<f32> = (0..dim).map(|_| rng.next_normal() * 0.5).collect();
    all_vecs.insert(upd_id, upd_vec.clone());
    let upserts = [VectorUpsert {
        id: upd_id,
        version: old_ver + 1,
        pk_hash: upd_id % 3,
        old_list_id: Some(old_lid),
        vector: &upd_vec,
    }];
    let out = apply_mutations(&dir, &mut storage, &upserts, &deletes).unwrap();
    assert!(out.merges > 0);
    assert!(out.deleted_list_ids.contains(&target_lid) || dir.entry(target_lid).is_none());
    storage.apply(&out);
    dir = out.directory;

    let mut seen = HashSet::new();
    for e in &dir.entries {
        let list = storage.get(e.list_id).unwrap();
        assert!(list.len() <= cfg.max_list_size);
        for &rid in &list.record_ids {
            assert!(seen.insert(rid));
        }
    }
    assert_eq!(seen.len(), all_vecs.len());
}

#[test]
fn spfresh_search_scratch_reuse_and_version_dedup() {
    let dim = 64;
    let mut rng = TestRng::new(2026);
    let mut cfg = SpfreshConfig::new(dim, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    cfg.max_list_size = 48;
    cfg.min_list_size = 8;

    let ids: Vec<u64> = (0..150).collect();
    let vecs: Vec<f32> = (0..150 * dim).map(|_| rng.next_normal()).collect();
    let (mut dir, storage) = build_spfresh_index(&ids, &vecs, dim, cfg);
    let mut scratch = SearchScratch::new();
    let params = SearchParams {
        k: 10,
        nprobe: dir.entries.len(),
        oversample: 2,
    };

    let (hits0, probed) = search_spfresh(
        &dir,
        &vecs[0..dim],
        params,
        None,
        |_| true,
        |id| load_list(&storage, id),
        &mut scratch,
    )
    .unwrap();
    assert_eq!((hits0.len(), probed), (10, dir.entries.len()));
    let cap = scratch.reserved_bytes();
    assert!(cap > 0);
    for q in 1..10 {
        let (h, _) = search_spfresh(
            &dir,
            &vecs[q * dim..(q + 1) * dim],
            params,
            None,
            |_| true,
            |id| load_list(&storage, id),
            &mut scratch,
        )
        .unwrap();
        assert_eq!(h.len(), 10);
    }
    assert_eq!(scratch.reserved_bytes(), cap);

    if dir.entries.len() >= 2 {
        let (l0, l1, dup_id) = (dir.entries[0].list_id, dir.entries[1].list_id, 999_001u64);
        let mut p0 = storage.get(l0).unwrap().clone();
        p0.append_vector(dup_id, 1, 0, &vec![0.0; dim]).unwrap();
        let mut p1 = storage.get(l1).unwrap().clone();
        p1.append_vector(dup_id, 9, 0, &vec![50.0; dim]).unwrap();
        dir.entry_mut(l0).unwrap().count = p0.len() as u32;
        dir.entry_mut(l1).unwrap().count = p1.len() as u32;
        let map: HashMap<_, _> = dir
            .entries
            .iter()
            .map(|e| {
                let l = if e.list_id == l0 {
                    p0.clone()
                } else if e.list_id == l1 {
                    p1.clone()
                } else {
                    storage.get(e.list_id).unwrap().clone()
                };
                (e.list_id, Arc::new(l))
            })
            .collect();
        let mut seen_targets = 0;
        let (hits, _) = search_spfresh_with_rerank(
            SpfreshSearchCtx::new(
                &dir,
                &vec![0.0; dim],
                SearchParams {
                    k: 5,
                    nprobe: dir.entries.len(),
                    oversample: 2,
                },
            ),
            |_| true,
            |id| Ok(Arc::clone(&map[&id])),
            |targets, out| {
                seen_targets = targets.len();
                for (i, &(lid, slot, _)) in targets.iter().enumerate() {
                    map[&lid].extract_raw_f32(slot, &mut out[i * dim..(i + 1) * dim])?;
                }
                Ok(())
            },
            &mut scratch,
        )
        .unwrap();
        assert!(seen_targets <= 10 && hits.iter().all(|h| h.id != dup_id));
    }
}

#[test]
fn spfresh_recall_at_10_quantizers_dimensions_and_filtered_metrics() {
    let k = 10;
    // 1. Recall@10 across all 4 quantizers at 128d + RaBitQ4+FastScan32 at 128d & 384d.
    let (v128, q128) = gen_dataset(128, 16, 100, 40, true, 0xdead_beef_cafe_babe);
    let ids128: Vec<u64> = (0..1600).collect();
    let truth128 = truth_sets(&v128, &q128, 128, k, DistanceMetric::L2, |_| true);
    for (kind, raw, os, min_r) in [
        (QuantizerKind::Float32, RawEncoding::Float32, 4, 0.98),
        (QuantizerKind::Float16, RawEncoding::Float16, 4, 0.98),
        (QuantizerKind::Int8Scalar, RawEncoding::Float16, 6, 0.90),
        (QuantizerKind::RaBitQ4, RawEncoding::Float16, 1, 0.90),
        (QuantizerKind::RaBitQ4, RawEncoding::Float16, 2, 0.96),
    ] {
        let mut cfg = SpfreshConfig::new(128, DistanceMetric::L2, kind);
        cfg.raw_encoding = raw;
        cfg.max_list_size = 128;
        cfg.min_list_size = 16;
        let (dir, st) = build_spfresh_index(&ids128, &v128, 128, cfg);
        let mut sc = SearchScratch::new();
        let hits: usize = truth128
            .iter()
            .enumerate()
            .map(|(q, t)| {
                let (h, _) = search_spfresh(
                    &dir,
                    &q128[q * 128..(q + 1) * 128],
                    SearchParams {
                        k,
                        nprobe: 4,
                        oversample: os,
                    },
                    None,
                    |_| true,
                    |id| load_list(&st, id),
                    &mut sc,
                )
                .unwrap();
                assert_eq!(h.len(), k);
                h.iter().filter(|x| t.contains(&x.id)).count()
            })
            .sum();
        let recall = hits as f64 / (40 * k) as f64;
        assert!(recall >= min_r, "{kind:?} os={os}: {recall:.4} < {min_r}");
    }

    let (v384, q384) = gen_dataset(384, 16, 120, 40, true, 0x5242_5134 ^ 384);
    let ids384: Vec<u64> = (0..1920).collect();
    let truth384 = truth_sets(&v384, &q384, 384, k, DistanceMetric::L2, |_| true);
    let mut cfg384 = SpfreshConfig::new(384, DistanceMetric::L2, QuantizerKind::RaBitQ4);
    cfg384.raw_encoding = RawEncoding::Float16;
    cfg384.max_list_size = 160;
    cfg384.min_list_size = 16;
    let (dir384, st384) = build_spfresh_index(&ids384, &v384, 384, cfg384);
    let mut sc = SearchScratch::new();
    for (os, min_r) in [(1, 0.90), (2, 0.96)] {
        let hits: usize = truth384
            .iter()
            .enumerate()
            .map(|(q, t)| {
                let (h, _) = search_spfresh(
                    &dir384,
                    &q384[q * 384..(q + 1) * 384],
                    SearchParams {
                        k,
                        nprobe: 4,
                        oversample: os,
                    },
                    None,
                    |_| true,
                    |id| load_list(&st384, id),
                    &mut sc,
                )
                .unwrap();
                assert_eq!(h.len(), k);
                h.iter().filter(|x| t.contains(&x.id)).count()
            })
            .sum();
        assert!(hits as f64 / (40 * k) as f64 >= min_r);
    }

    // 2. Filtered search across L2/Cosine/Dot x Int8Scalar/RaBitQ4.
    let (vf, qf) = gen_dataset(128, 1, 480, 20, false, 0x9e37_79b9);
    let idsf: Vec<u64> = (0..480).collect();
    let allowed: HashSet<u64> = idsf.iter().copied().filter(|id| id % 2 == 0).collect();
    for metric in [
        DistanceMetric::L2,
        DistanceMetric::Cosine,
        DistanceMetric::Dot,
    ] {
        let tf = truth_sets(&vf, &qf, 128, k, metric, |id| allowed.contains(&id));
        for kind in [QuantizerKind::Int8Scalar, QuantizerKind::RaBitQ4] {
            let mut cfg = SpfreshConfig::new(128, metric, kind);
            cfg.max_list_size = 96;
            cfg.min_list_size = 12;
            let (dir, st) = build_spfresh_index(&idsf, &vf, 128, cfg);
            let lists: Vec<_> = dir.entries.iter().map(|e| e.list_id).collect();
            let hits: usize = tf
                .iter()
                .enumerate()
                .map(|(q, t)| {
                    let (h, _) = search_spfresh(
                        &dir,
                        &qf[q * 128..(q + 1) * 128],
                        SearchParams {
                            k,
                            nprobe: lists.len(),
                            oversample: 2,
                        },
                        Some(&lists),
                        |id| allowed.contains(&id),
                        |id| load_list(&st, id),
                        &mut sc,
                    )
                    .unwrap();
                    assert!(h.len() == k && h.iter().all(|x| allowed.contains(&x.id)));
                    h.iter().filter(|x| t.contains(&x.id)).count()
                })
                .sum();
            assert!(hits as f64 / (20 * k) as f64 >= 0.95);
        }
    }
}
