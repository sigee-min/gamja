#![forbid(unsafe_code)]

use std::{
    collections::HashMap,
    sync::{Arc, Barrier},
};

use crate::{
    BatchQuery, CascadeStats, DistanceMetric, DistanceMetricExt, Error, FastScanBlock32,
    FwhtRotator, MicroBatchConfig, MicroBatchFusion, MicroBatchStats, Quantizer, QuantizerKind,
    QueryLut4, RaBitQ4Quantizer, RawEncoding, SearchHit, SearchParams, SearchScratch,
    quantizer::read_f32_le,
    rabitq4::{RaBitQ4DistanceInput, exact_4bit_dot_and_norm_sq, rabitq4_distance_and_lower},
    simd,
    spfresh::{
        CentroidDirectory, InMemoryPostingStorage, PostingList, PostingListId, SpfreshConfig,
        SpfreshSearchCtx, search::search_spfresh_with_cascade_serial, search_spfresh_batch,
        search_spfresh_cascade, search_spfresh_with_cascade, search_spfresh_with_rerank,
    },
    tests::{TestRng, build_spfresh_index, gen_dataset, load_list, truth_sets},
};

fn build_rq4(
    vectors: &[f32],
    dim: usize,
    metric: DistanceMetric,
    raw: RawEncoding,
    max_list: usize,
) -> (CentroidDirectory, InMemoryPostingStorage) {
    let mut cfg = SpfreshConfig::new(dim, metric, QuantizerKind::RaBitQ4);
    cfg.raw_encoding = raw;
    cfg.max_list_size = max_list;
    cfg.min_list_size = 16.min(max_list / 2);
    let ids: Vec<u64> = (0..(vectors.len() / dim) as u64).collect();
    build_spfresh_index(&ids, vectors, dim, cfg)
}

fn baseline_full_rerank(
    dir: &CentroidDirectory,
    st: &InMemoryPostingStorage,
    query: &[f32],
    params: SearchParams,
) -> Vec<SearchHit> {
    let dim = dir.config.dim;
    let mut cands = Vec::new();
    dir.top_nprobe(query, params.nprobe, &mut cands);
    let rq = RaBitQ4Quantizer::with_seed(dim, dir.config.rotation_seed);
    let mut prep = rq.prepare_query(query).unwrap();
    let q_norm_sq = simd::dot_f32(query, query);
    let (mut all, mut acc, mut q_res) = (Vec::new(), [0u32; 32], vec![0.0f32; dim]);
    for (_, lid) in cands {
        let list = st.get(lid).unwrap();
        if dir.config.metric == DistanceMetric::L2 {
            for ((r, &q), &c) in q_res.iter_mut().zip(query).zip(&list.centroid) {
                *r = q - c;
            }
            rq.prepare_query_into(&q_res, &mut prep).unwrap();
        }
        let c_dot_q = simd::dot_f32(query, &list.centroid);
        for (bi, blk) in list.packed_fastscan.iter().enumerate() {
            let start = bi * 32;
            blk.accumulate(&prep.rabitq4_lut, &mut acc);
            for (lane, &a) in acc[..(list.len() - start).min(32)].iter().enumerate() {
                let slot = start + lane;
                let m = &list.rabitq4_metas[slot * 16..(slot + 1) * 16];
                let est = prep
                    .rabitq4_lut
                    .estimate_dot(a, read_f32_le(m, 8), read_f32_le(m, 12));
                let approx = match dir.config.metric {
                    DistanceMetric::L2 => (prep.norm_sq + read_f32_le(m, 0) - 2.0 * est).max(0.0),
                    DistanceMetric::Dot => -(c_dot_q + est),
                    DistanceMetric::Cosine => {
                        simd::finish_cosine_distance(c_dot_q + est, q_norm_sq, read_f32_le(m, 4))
                    }
                };
                all.push((approx, lid, slot, list.record_ids[slot]));
            }
        }
    }
    all.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.3.cmp(&b.3)));
    all.truncate(params.k * params.oversample);
    let mut raw = vec![0.0f32; dim];
    let mut exact: Vec<SearchHit> = all
        .into_iter()
        .map(|(_, lid, slot, id)| {
            st.get(lid)
                .unwrap()
                .extract_raw_f32(slot, &mut raw)
                .unwrap();
            SearchHit {
                id,
                distance: dir.config.metric.distance(query, &raw),
            }
        })
        .collect();
    exact.sort_by(|a, b| a.distance.total_cmp(&b.distance).then(a.id.cmp(&b.id)));
    exact.truncate(params.k);
    exact
}

#[test]
fn fastscan32_batch_simd_vs_scalar_parity() {
    let mut rng = TestRng::new(0xBA7C_4001);
    for &dim in &[32usize, 64, 128, 384] {
        let pdim = FwhtRotator::new(dim, FwhtRotator::default_seed()).padded_dim();
        let mut blk = FastScanBlock32::new(pdim).unwrap();
        let mut pv = vec![0u8; pdim / 2];
        for lane in 0..32 {
            pv.iter_mut().for_each(|b| *b = rng.next_u64() as u8);
            blk.pack_vector(lane, &pv).unwrap();
        }
        for m in [1usize, 2, 3, 4, 5, 9, 16] {
            let luts: Vec<QueryLut4> = (0..m)
                .map(|_| {
                    let q: Vec<f32> = (0..pdim).map(|_| rng.next_normal()).collect();
                    QueryLut4::from_rotated_query(&q).unwrap()
                })
                .collect();
            let lut_refs: Vec<_> = luts.iter().collect();
            let raw_luts: Vec<_> = luts.iter().map(QueryLut4::luts).collect();
            let (mut simd_out, mut ref_out) = (vec![[0u32; 32]; m], vec![[0u32; 32]; m]);
            blk.accumulate_batch(&lut_refs, &mut simd_out);
            simd::fastscan32_lut_blocks_batch_scalar(blk.as_blocks(), &raw_luts, &mut ref_out);
            assert_eq!(simd_out, ref_out);
        }
    }
}

#[test]
fn rabitq_bitplane_codec_and_provable_error_bound_hold() {
    let dim = 128;
    let (vectors, queries) = gen_dataset(dim, 4, 90, 8, true, 0x7777);
    let (mut raw, mut q_res) = (vec![0.0f32; dim], vec![0.0f32; dim]);
    for raw_enc in [RawEncoding::Float32, RawEncoding::Float16] {
        for metric in [
            DistanceMetric::L2,
            DistanceMetric::Cosine,
            DistanceMetric::Dot,
        ] {
            let (dir, st) = build_rq4(&vectors, dim, metric, raw_enc, 128);
            let rq = RaBitQ4Quantizer::with_seed(dim, dir.config.rotation_seed);

            let mut list = st.get(dir.entries[0].list_id).unwrap().clone();
            assert_eq!(
                PostingList::decode(&list.encode().unwrap())
                    .unwrap()
                    .rabitq1_codes,
                list.rabitq1_codes
            );
            if let Some(&v) = list.record_ids.first() {
                assert!(list.remove_record(v).is_some());
                assert_eq!(
                    PostingList::decode(&list.encode().unwrap())
                        .unwrap()
                        .rabitq1_codes,
                    list.rabitq1_codes
                );
            }

            for q_idx in 0..8 {
                let query = &queries[q_idx * dim..(q_idx + 1) * dim];
                let q_norm_sq = simd::dot_f32(query, query);
                let mut prep = rq.prepare_query(query).unwrap();
                for e in &dir.entries {
                    let pl = st.get(e.list_id).unwrap();
                    if metric == DistanceMetric::L2 {
                        for ((r, &q), &c) in q_res.iter_mut().zip(query).zip(&pl.centroid) {
                            *r = q - c;
                        }
                        rq.prepare_query_into(&q_res, &mut prep).unwrap();
                    }
                    let c_dot_q = simd::dot_f32(query, &pl.centroid);
                    for slot in 0..pl.len() {
                        pl.extract_raw_f32(slot, &mut raw).unwrap();
                        let d_exact = metric.distance(query, &raw);
                        let m = &pl.rabitq4_metas[slot * 16..(slot + 1) * 16];
                        let (dot_4bit, norm_r_hat_sq) = exact_4bit_dot_and_norm_sq(
                            &prep.floats,
                            pl.packed_fastscan[slot / 32].as_blocks(),
                            slot % 32,
                            read_f32_le(m, 8),
                            read_f32_le(m, 12),
                        );
                        let (_, d_lower) = rabitq4_distance_and_lower(RaBitQ4DistanceInput {
                            metric,
                            raw_encoding: raw_enc,
                            dot_4bit,
                            norm_r_hat_sq,
                            res_norm_sq: read_f32_le(m, 0),
                            vec_norm_sq: read_f32_le(m, 4),
                            query_norm_sq: q_norm_sq,
                            q_eff_norm_sq: prep.norm_sq,
                            centroid_dot_q: c_dot_q,
                        });
                        assert!(d_exact + 1e-6 >= d_lower);
                    }
                }
            }
        }
    }
}

#[test]
fn spfresh_cascade_recall_early_stopping_and_small_list_bypass() {
    let k = 10;
    let mut sc = SearchScratch::new();
    for &dim in &[128usize, 384] {
        for structured in [true, false] {
            let (vecs, qs) = gen_dataset(
                dim,
                10,
                120,
                20,
                structured,
                0xC45C_AD30 ^ (dim as u64) ^ u64::from(structured),
            );
            for metric in [
                DistanceMetric::L2,
                DistanceMetric::Cosine,
                DistanceMetric::Dot,
            ] {
                let truth = truth_sets(&vecs, &qs, dim, k, metric, |_| true);
                let (dir, st) = build_rq4(&vecs, dim, metric, RawEncoding::Float32, 160);
                let params = SearchParams {
                    k,
                    nprobe: 4,
                    oversample: 4,
                };
                let (mut base_h, mut casc_h, mut tot) = (0, 0, CascadeStats::default());
                for (q, t) in truth.iter().enumerate() {
                    let query = &qs[q * dim..(q + 1) * dim];
                    let base = baseline_full_rerank(&dir, &st, query, params);
                    let (hits, _, stats) = search_spfresh_cascade(
                        &dir,
                        query,
                        params,
                        None,
                        |_| true,
                        |id| load_list(&st, id),
                        &mut sc,
                    )
                    .unwrap();
                    assert_eq!(hits.len(), k);
                    base_h += base.iter().filter(|h| t.contains(&h.id)).count();
                    casc_h += hits.iter().filter(|h| t.contains(&h.id)).count();
                    tot.stage1_screened += stats.stage1_screened;
                    tot.stage1_kept += stats.stage1_kept;
                    tot.stage2_scored += stats.stage2_scored;
                    tot.rerank_early_stopped += stats.rerank_early_stopped;
                }
                assert!(casc_h >= base_h);
                assert!(
                    tot.stage1_screened > 0
                        && tot.stage1_kept < tot.stage1_screened
                        && tot.stage2_scored > 0
                );
                if dim == 128 && structured && metric != DistanceMetric::Cosine {
                    assert!(tot.rerank_early_stopped > 0);
                }
            }
        }

        // Unit-normalized Cosine + L2 + Dot early-stopping across 128d & 384d.
        let (mut vecs, mut qs) = gen_dataset(dim, 24, 40, 20, true, 0xEA21_0000 ^ (dim as u64));
        for metric in [
            DistanceMetric::L2,
            DistanceMetric::Cosine,
            DistanceMetric::Dot,
        ] {
            if metric == DistanceMetric::Cosine {
                for slice in [&mut vecs[..], &mut qs[..]] {
                    for v in slice.chunks_exact_mut(dim) {
                        let n = simd::dot_f32(v, v).sqrt().max(1e-6);
                        v.iter_mut().for_each(|x| *x /= n);
                    }
                }
            }
            let (dir, st) = build_rq4(&vecs, dim, metric, RawEncoding::Float32, 128);
            let params = SearchParams {
                k,
                nprobe: 6,
                oversample: 6,
            };
            let stopped: usize = (0..20)
                .map(|q| {
                    let (h, _, s) = search_spfresh_cascade(
                        &dir,
                        &qs[q * dim..(q + 1) * dim],
                        params,
                        None,
                        |_| true,
                        |id| load_list(&st, id),
                        &mut sc,
                    )
                    .unwrap();
                    assert_eq!(h.len(), k);
                    s.rerank_early_stopped
                })
                .sum();
            assert!(stopped > 0);
        }
    }

    // Small lists (< 64) bypass Stage 1 with zero overhead.
    let (v_sm, q_sm) = gen_dataset(64, 4, 24, 4, true, 0x511A_1100);
    let (dir_sm, st_sm) = build_rq4(&v_sm, 64, DistanceMetric::L2, RawEncoding::Float32, 48);
    assert!(dir_sm.entries.iter().all(|e| e.count < 64));
    let (hits, _, stats) = search_spfresh_cascade(
        &dir_sm,
        &q_sm[0..64],
        SearchParams::new(10, dir_sm.entries.len()),
        None,
        |_| true,
        |id| load_list(&st_sm, id),
        &mut sc,
    )
    .unwrap();
    assert_eq!(
        (hits.len(), stats.stage1_screened, stats.stage1_kept),
        (10, 0, 0)
    );
    assert!(stats.stage2_scored > 0);
}

#[test]
fn microbatch_bypass_16_thread_gemm_and_parallel_nprobe_bit_exact() {
    let (dim, nq) = (128, 16);
    let (vecs, qs) = gen_dataset(dim, 8, 110, nq, true, 0x16_F05E);
    let (dir, st) = build_rq4(
        &vecs,
        dim,
        DistanceMetric::Cosine,
        RawEncoding::Float32,
        128,
    );
    let map: Arc<HashMap<PostingListId, Arc<PostingList>>> = Arc::new(
        dir.entries
            .iter()
            .map(|e| (e.list_id, Arc::new(st.get(e.list_id).unwrap().clone())))
            .collect(),
    );
    let dir = Arc::new(dir);
    let params = SearchParams {
        k: 10,
        nprobe: 4,
        oversample: 3,
    };
    let mut sc = SearchScratch::new();

    let expected: Vec<Vec<SearchHit>> = (0..nq)
        .map(|q| {
            search_spfresh_with_rerank(
                SpfreshSearchCtx::new(&dir, &qs[q * dim..(q + 1) * dim], params),
                |_| true,
                |id| Ok(Arc::clone(map.get(&id).ok_or(Error::NotFound)?)),
                |targets, out| {
                    for (i, &(lid, slot, _)) in targets.iter().enumerate() {
                        map[&lid].extract_raw_f32(slot, &mut out[i * dim..(i + 1) * dim])?;
                    }
                    Ok(())
                },
                &mut sc,
            )
            .unwrap()
            .0
        })
        .collect();

    // Sequential callers never overlap, so every query takes the 0-wait bypass slot: the exact
    // counters prove no caller ever entered the batch-window wait.
    let seq = MicroBatchFusion::new(MicroBatchConfig::default()).unwrap();
    for q in 0..nq {
        let (h, _, _) = seq
            .search(&dir, &qs[q * dim..(q + 1) * dim], params, None, |id| {
                Ok(Arc::clone(map.get(&id).ok_or(Error::NotFound)?))
            })
            .unwrap();
        assert_eq!(h, expected[q]);
    }
    let st_seq = seq.stats();
    assert_eq!(
        (
            st_seq.total_queries,
            st_seq.bypassed_count,
            st_seq.fused_batches,
            st_seq.fused_queries
        ),
        (nq as u64, nq as u64, 0, 0)
    );

    let reqs: Vec<_> = (0..nq)
        .map(|q| BatchQuery::new(&qs[q * dim..(q + 1) * dim], params))
        .collect();
    for (q, (h, _, _)) in search_spfresh_batch(&dir, &reqs, |id| {
        Ok(Arc::clone(map.get(&id).ok_or(Error::NotFound)?))
    })
    .unwrap()
    .into_iter()
    .enumerate()
    {
        assert_eq!(h, expected[q]);
    }

    // Fusion only happens for queries that are queued while the execution slot is busy. A start
    // barrier does not guarantee that overlap: on a loaded runner each released thread can finish
    // its bypass search before the next one is scheduled. Pin the overlap instead: whichever query
    // holds the slot blocks inside its list loader until all `nq` queries are registered, so the
    // remaining `nq - 1` queue behind it and drain as exactly one fused GEMM batch.
    let conc = Arc::new(MicroBatchFusion::new(MicroBatchConfig::default()).unwrap());
    let bar = Arc::new(Barrier::new(nq));
    let handles: Vec<_> = (0..nq)
        .map(|q| {
            let (f, d, m, b, qv, exp) = (
                Arc::clone(&conc),
                Arc::clone(&dir),
                Arc::clone(&map),
                Arc::clone(&bar),
                qs[q * dim..(q + 1) * dim].to_vec(),
                expected[q].clone(),
            );
            std::thread::spawn(move || {
                b.wait();
                let (h, _, _) = f
                    .search(&d, &qv, params, None, |id| {
                        while f.stats().total_queries < nq as u64 {
                            std::thread::yield_now();
                        }
                        Ok(Arc::clone(m.get(&id).ok_or(Error::NotFound)?))
                    })
                    .unwrap();
                assert_eq!(h, exp);
            })
        })
        .collect();
    handles.into_iter().for_each(|h| h.join().unwrap());
    let cs = conc.stats();
    assert_eq!(
        (
            cs.total_queries,
            cs.bypassed_count,
            cs.fused_batches,
            cs.fused_queries
        ),
        (nq as u64, 1, 1, nq as u64 - 1)
    );

    // Parallel nprobe matches serial bit-exact across all metrics & filtered/unfiltered.
    let (vp, qp) = gen_dataset(64, 20, 440, 6, true, 0xA4_B17E);
    let (mut p_sc, mut s_sc) = (SearchScratch::new(), SearchScratch::new());
    for metric in [
        DistanceMetric::L2,
        DistanceMetric::Cosine,
        DistanceMetric::Dot,
    ] {
        let (dir, st) = build_rq4(&vp, 64, metric, RawEncoding::Float32, 640);
        assert!(
            dir.entries.len() >= 16
                && dir.entries.iter().map(|e| e.count as usize).sum::<usize>() >= 8_192
        );
        let p = SearchParams {
            k: 12,
            nprobe: dir.entries.len().max(16),
            oversample: 4,
        };
        let lmap: HashMap<_, _> = dir
            .entries
            .iter()
            .map(|e| (e.list_id, Arc::new(st.get(e.list_id).unwrap().clone())))
            .collect();
        for q in 0..6 {
            let query = &qp[q * 64..(q + 1) * 64];
            for filtered in [false, true] {
                let allow = |id: u64| !filtered || !id.is_multiple_of(3);
                let fetch = |targets: &[(PostingListId, usize, u64)], out: &mut [f32]| {
                    for (i, &(lid, slot, _)) in targets.iter().enumerate() {
                        lmap[&lid].extract_raw_f32(slot, &mut out[i * 64..(i + 1) * 64])?;
                    }
                    Ok(())
                };
                let (ph, pp, ps) = search_spfresh_with_cascade(
                    SpfreshSearchCtx::new(&dir, query, p),
                    allow,
                    |id| Ok(Arc::clone(lmap.get(&id).ok_or(Error::NotFound)?)),
                    fetch,
                    &mut p_sc,
                )
                .unwrap();
                let (sh, sp, ss) = search_spfresh_with_cascade_serial(
                    SpfreshSearchCtx::new(&dir, query, p),
                    allow,
                    |id| Ok(Arc::clone(lmap.get(&id).ok_or(Error::NotFound)?)),
                    fetch,
                    &mut s_sc,
                )
                .unwrap();
                assert_eq!((pp, ps, ph.len()), (sp, ss, sh.len()));
                for (a, b) in ph.iter().zip(&sh) {
                    assert_eq!((a.id, a.distance.to_bits()), (b.id, b.distance.to_bits()));
                }
            }
        }
    }
}

/// Regression for #935: `nq` threads that never overlap (the schedule a starved CI runner produces
/// after a start barrier) must all take the 0-wait bypass and never fuse. Fusion therefore cannot
/// be asserted from thread count alone; it needs a pinned overlap (see the 16-thread test above).
#[test]
fn microbatch_non_overlapping_threads_bypass_and_never_fuse() {
    let (dim, nq) = (32, 16);
    let (vecs, qs) = gen_dataset(dim, 4, 64, nq, true, 0x935);
    let (dir, st) = build_rq4(&vecs, dim, DistanceMetric::L2, RawEncoding::Float32, 64);
    let map: Arc<HashMap<PostingListId, Arc<PostingList>>> = Arc::new(
        dir.entries
            .iter()
            .map(|e| (e.list_id, Arc::new(st.get(e.list_id).unwrap().clone())))
            .collect(),
    );
    let dir = Arc::new(dir);
    let params = SearchParams {
        k: 5,
        nprobe: 2,
        oversample: 2,
    };
    let fusion = Arc::new(MicroBatchFusion::new(MicroBatchConfig::default()).unwrap());
    for q in 0..nq {
        let (f, d, m) = (Arc::clone(&fusion), Arc::clone(&dir), Arc::clone(&map));
        let qv = qs[q * dim..(q + 1) * dim].to_vec();
        std::thread::spawn(move || {
            f.search(&d, &qv, params, None, |id| {
                Ok(Arc::clone(m.get(&id).ok_or(Error::NotFound)?))
            })
            .unwrap()
        })
        .join()
        .unwrap();
    }
    let st = fusion.stats();
    assert_eq!(
        (
            st.total_queries,
            st.bypassed_count,
            st.fused_batches,
            st.fused_queries
        ),
        (nq as u64, nq as u64, 0, 0)
    );
}

#[test]
fn concurrent_parallel_spfresh_queries_stay_bounded_and_bit_exact() {
    let dim = 64usize;
    let nq = 8usize;
    let callers = 16usize;
    let (vecs, qs) = gen_dataset(dim, 20, 440, nq, true, 0xF00D_CAFE);

    for metric in [DistanceMetric::L2, DistanceMetric::Cosine] {
        let (dir, st) = build_rq4(&vecs, dim, metric, RawEncoding::Float32, 640);
        assert!(
            dir.entries.len() >= 16
                && dir.entries.iter().map(|e| e.count as usize).sum::<usize>() >= 8_192
        );
        let dir = Arc::new(dir);
        let lmap: Arc<HashMap<PostingListId, Arc<PostingList>>> = Arc::new(
            dir.entries
                .iter()
                .map(|e| (e.list_id, Arc::new(st.get(e.list_id).unwrap().clone())))
                .collect(),
        );
        let params = SearchParams {
            k: 10,
            nprobe: dir.entries.len().max(16),
            oversample: 4,
        };

        let mut serial_scratch = SearchScratch::new();
        let expected: Vec<(Vec<SearchHit>, usize, CascadeStats)> = (0..nq)
            .map(|q| {
                let query = &qs[q * dim..(q + 1) * dim];
                let filtered = q % 2 == 1;
                search_spfresh_with_cascade_serial(
                    SpfreshSearchCtx::new(&dir, query, params),
                    |id| !filtered || !id.is_multiple_of(3),
                    |id| Ok(Arc::clone(lmap.get(&id).ok_or(Error::NotFound)?)),
                    |targets, out| {
                        for (i, &(lid, slot, _)) in targets.iter().enumerate() {
                            lmap[&lid].extract_raw_f32(slot, &mut out[i * dim..(i + 1) * dim])?;
                        }
                        Ok(())
                    },
                    &mut serial_scratch,
                )
                .unwrap()
            })
            .collect();
        let expected = Arc::new(expected);
        let qs_arc = Arc::new(qs.clone());
        let barrier = Arc::new(Barrier::new(callers));

        let handles: Vec<_> = (0..callers)
            .map(|tid| {
                let dir = Arc::clone(&dir);
                let lmap = Arc::clone(&lmap);
                let expected = Arc::clone(&expected);
                let qs = Arc::clone(&qs_arc);
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    let mut scratch = SearchScratch::new();
                    barrier.wait();
                    for round in 0..3 {
                        let q = (tid + round) % nq;
                        let query = &qs[q * dim..(q + 1) * dim];
                        let filtered = q % 2 == 1;
                        let (ph, pp, ps) = search_spfresh_with_cascade(
                            SpfreshSearchCtx::new(&dir, query, params),
                            |id| !filtered || !id.is_multiple_of(3),
                            |id| Ok(Arc::clone(lmap.get(&id).ok_or(Error::NotFound)?)),
                            |targets, out| {
                                for (i, &(lid, slot, _)) in targets.iter().enumerate() {
                                    lmap[&lid]
                                        .extract_raw_f32(slot, &mut out[i * dim..(i + 1) * dim])?;
                                }
                                Ok(())
                            },
                            &mut scratch,
                        )
                        .unwrap();
                        let (sh, sp, ss) = &expected[q];
                        assert_eq!((pp, ps, ph.len()), (*sp, *ss, sh.len()));
                        for (a, b) in ph.iter().zip(sh) {
                            assert_eq!((a.id, a.distance.to_bits()), (b.id, b.distance.to_bits()));
                        }
                    }
                    assert!(scratch.reserved_bytes() > 0);
                })
            })
            .collect();

        for h in handles {
            h.join().expect("concurrent SPFresh query worker panicked");
        }

        let pool = model::exec::global_fanout_pool();
        assert!(
            pool.active_workers() >= 1 && pool.active_workers() <= pool.max_workers(),
            "fanout pool worker count out of bounds: active={} max={}",
            pool.active_workers(),
            pool.max_workers()
        );
    }
}

#[test]
fn spfresh_rerank_bounds_extreme_candidate_cap_and_checked_buffer_sizing() {
    use crate::spfresh::search::{
        MAX_RERANK_BUFFER_BYTES, MAX_RERANK_CANDIDATES, bounded_candidate_cap,
        bounded_rerank_buffer_lens,
    };

    // 1. Unit bounds on candidate_cap and checked buffer arithmetic.
    assert_eq!(bounded_candidate_cap(10, 4), 40);
    assert_eq!(bounded_candidate_cap(10, 0), 10);
    assert_eq!(
        bounded_candidate_cap(usize::MAX, usize::MAX),
        MAX_RERANK_CANDIDATES
    );
    assert_eq!(
        bounded_candidate_cap(MAX_RERANK_CANDIDATES + 1, 8),
        MAX_RERANK_CANDIDATES
    );

    assert_eq!(
        bounded_rerank_buffer_lens(8, MAX_RERANK_CANDIDATES, usize::MAX, 128).unwrap(),
        (8, 8 * 128)
    );
    assert_eq!(
        bounded_rerank_buffer_lens(0, MAX_RERANK_CANDIDATES, 10, 128).unwrap(),
        (0, 0)
    );
    assert!(matches!(
        bounded_rerank_buffer_lens(
            MAX_RERANK_CANDIDATES,
            MAX_RERANK_CANDIDATES,
            MAX_RERANK_CANDIDATES,
            usize::MAX,
        ),
        Err(Error::InvalidArgument(_))
    ));
    // Valid filtered search with k=2048 at dim=16384 chunks the first rerank pass to 64 MiB.
    assert_eq!(
        bounded_rerank_buffer_lens(2_048, 2_048, 2_048, 16_384).unwrap(),
        (1_024, 1_024 * 16_384)
    );
    let single_vec_over_budget = (MAX_RERANK_BUFFER_BYTES / std::mem::size_of::<f32>()) + 1;
    assert!(matches!(
        bounded_rerank_buffer_lens(1, 1, 1, single_vec_over_budget),
        Err(Error::InvalidArgument(_))
    ));

    // 2. End-to-end SPFresh search & batch search with extreme k / oversample on a small index
    //    must not over-allocate scratch buffers or overflow.
    let dim = 64;
    let (data, _qs) = gen_dataset(dim, 2, 8, 1, true, 0x6741);
    let n = data.len() / dim;
    let (dir, storage) = build_rq4(&data, dim, DistanceMetric::L2, RawEncoding::Float32, 32);

    let query = &data[..dim];
    let extreme = SearchParams {
        k: usize::MAX,
        nprobe: 2,
        oversample: usize::MAX,
    };
    let mut scratch = SearchScratch::new();
    let (hits, _probed, _stats) = search_spfresh_cascade(
        &dir,
        query,
        extreme,
        None,
        |_| true,
        |id| load_list(&storage, id),
        &mut scratch,
    )
    .unwrap();
    assert_eq!(hits.len(), n);
    assert_eq!(hits[0].id, 0);
    assert!(
        scratch.reserved_bytes() < 256 * 1024,
        "extreme k/oversample over-allocated scratch: {} bytes",
        scratch.reserved_bytes()
    );

    let batch_queries = [BatchQuery::new(query, extreme)];
    let batch_out =
        search_spfresh_batch(&dir, &batch_queries, |id| load_list(&storage, id)).unwrap();
    assert_eq!(batch_out.len(), 1);
    assert_eq!(batch_out[0].0.len(), n);
    assert_eq!(batch_out[0].0[0].id, 0);
}

#[test]
fn spfresh_rerank_exact_capacity_growth_and_chunked_filtered_co_batch() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::spfresh::{
        DirEntry,
        list::{PostingListSpec, PostingSlotMeta},
        search::MAX_RERANK_BUFFER_BYTES,
        search_spfresh_batch_with_rerank,
    };

    const DIM: usize = 16_384;
    const TOTAL_VECS: usize = 1_060;
    const FILTERED_ALLOWED: u64 = 1_040;
    const MAX_TARGETS_IN_64MIB: usize =
        MAX_RERANK_BUFFER_BYTES / (DIM * std::mem::size_of::<f32>());
    assert_eq!(MAX_TARGETS_IN_64MIB, 1_024);

    let cfg = SpfreshConfig::new(DIM, DistanceMetric::L2, QuantizerKind::Int8Scalar);
    let mut dir = CentroidDirectory::new(cfg.clone()).unwrap();
    dir.next_list_id = 1;
    dir.entries.push(DirEntry {
        list_id: 0,
        version: 1,
        count: TOTAL_VECS as u32,
        centroid: vec![0.0; DIM],
    });
    let dir = Arc::new(dir);

    let quantizer = crate::quantizer::make_quantizer(QuantizerKind::Int8Scalar, DIM);
    let list = Arc::new(PostingList {
        list_id: 0,
        version: 1,
        spec: PostingListSpec {
            dim: DIM,
            metric: DistanceMetric::L2,
            quantizer_kind: QuantizerKind::Int8Scalar,
            raw_encoding: RawEncoding::Float32,
            rotation_seed: cfg.rotation_seed,
        },
        centroid: vec![0.0; DIM],
        record_ids: (0..TOTAL_VECS as u64).collect(),
        slot_meta: PostingSlotMeta {
            record_versions: vec![1; TOTAL_VECS],
            pk_hashes: vec![0; TOTAL_VECS],
        },
        packed_fastscan: Vec::new(),
        rabitq4_metas: Vec::new(),
        rabitq1_codes: Vec::new(),
        std_codes: vec![0u8; TOTAL_VECS * quantizer.code_bytes()],
        std_metas: vec![0u8; TOTAL_VECS * quantizer.meta_bytes()],
        raw_chunk_vecs: 0,
        raw_digests: Vec::new(),
        raw_vecs: Vec::new(),
    });
    let query = vec![0.0f32; DIM];

    let max_fetch_batch = Arc::new(AtomicUsize::new(0));
    let synth_fetch = |targets: &[(PostingListId, usize, u64)], out: &mut [f32]| {
        max_fetch_batch.fetch_max(targets.len(), Ordering::Relaxed);
        out.fill(0.0);
        for (i, &(_, _, id)) in targets.iter().enumerate() {
            out[i * DIM] = id as f32;
        }
        Ok(())
    };

    // 1. Consecutive near-limit queries on the same SearchScratch must not double-grow past 64 MiB.
    let mut scratch = SearchScratch::new();
    let (hits_768, _, _) = search_spfresh_with_cascade(
        SpfreshSearchCtx::new(
            &dir,
            &query,
            SearchParams {
                k: 768,
                nprobe: 1,
                oversample: 1,
            },
        ),
        |id| id < 768,
        |_| Ok(Arc::clone(&list)),
        synth_fetch,
        &mut scratch,
    )
    .unwrap();
    assert_eq!(hits_768.len(), 768);
    assert_eq!(
        scratch.rerank.rerank_vecs.capacity() * std::mem::size_of::<f32>(),
        768 * DIM * std::mem::size_of::<f32>()
    );

    let (hits_1024, _, _) = search_spfresh_with_cascade(
        SpfreshSearchCtx::new(
            &dir,
            &query,
            SearchParams {
                k: 1_024,
                nprobe: 1,
                oversample: 1,
            },
        ),
        |id| id < 1_024,
        |_| Ok(Arc::clone(&list)),
        synth_fetch,
        &mut scratch,
    )
    .unwrap();
    assert_eq!(hits_1024.len(), 1_024);
    assert!(
        scratch.rerank.rerank_vecs.capacity() * std::mem::size_of::<f32>()
            <= MAX_RERANK_BUFFER_BYTES,
        "reused scratch double-grew past 64 MiB: {} bytes",
        scratch.rerank.rerank_vecs.capacity() * std::mem::size_of::<f32>()
    );

    // 2. Filtered search whose first rerank pass (1,040 targets = 65 MiB) exceeds the 64 MiB
    //    buffer ceiling splits into byte-bounded chunks and succeeds alongside its co-batched peer.
    let filtered_params = SearchParams {
        k: 2_048,
        nprobe: 1,
        oversample: 1,
    };
    let peer_params = SearchParams {
        k: 4,
        nprobe: 1,
        oversample: 2,
    };
    let allow_filtered = |id: u64| id < FILTERED_ALLOWED;
    let mut filtered_query = BatchQuery::new(&query, filtered_params);
    filtered_query.allow_id = Some(&allow_filtered);
    let batch_queries = [filtered_query, BatchQuery::new(&query, peer_params)];
    let batch_out = search_spfresh_batch_with_rerank(
        &dir,
        &batch_queries,
        |_| Ok(Arc::clone(&list)),
        synth_fetch,
    )
    .unwrap();
    assert_eq!(batch_out.len(), 2);
    assert_eq!(batch_out[0].0.len(), FILTERED_ALLOWED as usize);
    assert_eq!(batch_out[0].0[0].id, 0);
    assert_eq!(
        batch_out[0].0[FILTERED_ALLOWED as usize - 1].id,
        FILTERED_ALLOWED - 1
    );
    let peer_ids: Vec<u64> = batch_out[1].0.iter().map(|h| h.id).collect();
    assert_eq!(peer_ids, vec![0, 1, 2, 3]);
    assert!(
        max_fetch_batch.load(Ordering::Relaxed) <= MAX_TARGETS_IN_64MIB,
        "rerank fetch exceeded 64 MiB chunk cap: {} targets",
        max_fetch_batch.load(Ordering::Relaxed)
    );

    // 3. Fused MicroBatchFusion path: co-batch the over-budget filtered search with an unrelated
    //    peer query and verify both succeed without error forwarding.
    let fusion = Arc::new(
        MicroBatchFusion::new(MicroBatchConfig {
            max_batch_size: 2,
            batch_window_us: 350,
        })
        .unwrap(),
    );
    let slot_entered = Arc::new(Barrier::new(2));
    let release_slot = Arc::new(Barrier::new(2));
    let queued_barrier = Arc::new(Barrier::new(2));

    std::thread::scope(|s| {
        let holder = {
            let fusion = Arc::clone(&fusion);
            let dir = Arc::clone(&dir);
            let list = Arc::clone(&list);
            let query = query.clone();
            let slot_entered = Arc::clone(&slot_entered);
            let release_slot = Arc::clone(&release_slot);
            s.spawn(move || {
                fusion.search_with_rerank(
                    SpfreshSearchCtx::new(&dir, &query, peer_params),
                    None,
                    |_| {
                        slot_entered.wait();
                        release_slot.wait();
                        Ok(Arc::clone(&list))
                    },
                    synth_fetch,
                )
            })
        };

        // Wait until the holder occupies the execution slot so both peers queue and co-batch.
        slot_entered.wait();

        let filtered_handle = {
            let fusion = Arc::clone(&fusion);
            let dir = Arc::clone(&dir);
            let list = Arc::clone(&list);
            let query = query.clone();
            let queued_barrier = Arc::clone(&queued_barrier);
            s.spawn(move || {
                queued_barrier.wait();
                fusion.search_with_rerank(
                    SpfreshSearchCtx::new(&dir, &query, filtered_params),
                    Some(Arc::new(|id| id < FILTERED_ALLOWED)),
                    |_| Ok(Arc::clone(&list)),
                    synth_fetch,
                )
            })
        };
        let peer_handle = {
            let fusion = Arc::clone(&fusion);
            let dir = Arc::clone(&dir);
            let list = Arc::clone(&list);
            let query = query.clone();
            let queued_barrier = Arc::clone(&queued_barrier);
            s.spawn(move || {
                queued_barrier.wait();
                fusion.search_with_rerank(
                    SpfreshSearchCtx::new(&dir, &query, peer_params),
                    None,
                    |_| Ok(Arc::clone(&list)),
                    synth_fetch,
                )
            })
        };

        while fusion.stats().total_queries < 3 {
            std::thread::yield_now();
        }
        release_slot.wait();

        assert_eq!(holder.join().unwrap().unwrap().0.len(), 4);
        let (f_hits, _, _) = filtered_handle.join().unwrap().unwrap();
        let (p_hits, _, _) = peer_handle.join().unwrap().unwrap();
        assert_eq!(f_hits.len(), FILTERED_ALLOWED as usize);
        assert_eq!(f_hits[0].id, 0);
        assert_eq!(
            f_hits[FILTERED_ALLOWED as usize - 1].id,
            FILTERED_ALLOWED - 1
        );
        assert_eq!(
            p_hits.iter().map(|h| h.id).collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        assert_eq!(
            fusion.stats(),
            MicroBatchStats {
                total_queries: 3,
                bypassed_count: 1,
                fused_batches: 1,
                fused_queries: 2,
            }
        );
    });
}
