//! Heap-allocation and byte-parity regressions for `Int8ScalarQuantizer`.
//!
//! Uses a dedicated thread-local counting `#[global_allocator]` so that
//! `Int8ScalarQuantizer::encode` (and reused `prepare_query_into`) is proven to
//! perform zero heap allocations across normal, constant, and varied-dimension
//! vectors while producing byte-for-byte identical codes, metadata, decodes,
//! and scores.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    panic::{AssertUnwindSafe, catch_unwind},
};
use vector::{
    AlignedBlock32, Bm25Params, DistanceMetric, DistanceMetricExt, Error, FastScanBlock32,
    FwhtRotator, Int8ScalarQuantizer, MultiVectorCompression, MultiVectorIndex,
    MultiVectorSearchScratch, PreparedQuery, Quantizer, QuantizerKind, QueryLut4, RaBitQ4Quantizer,
    WandSearchScratch,
    fastscan::{fastscan32_lut_blocks, fastscan32_lut_blocks_batch, fastscan64_lut_blocks},
    make_quantizer, simd,
    sparse::{PostingList, SparseScoreMode, wand_search_lists_with_df_and_scratch},
};

struct CountingAlloc;

thread_local! {
    static ACTIVE_COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

fn record_alloc() {
    let _ = ACTIVE_COUNT.try_with(|cell| {
        if let Some(count) = cell.get() {
            cell.set(Some(count.saturating_add(1)));
        }
    });
}

#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout directly to System.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the caller's valid layout directly to System.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: All allocations are forwarded to System with the same layout.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Forward System allocation and caller layouts unchanged.
        let ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !ptr.is_null() {
            record_alloc();
        }
        ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

fn count_thread_allocations<T>(run: impl FnOnce() -> T) -> (T, usize) {
    assert!(ACTIVE_COUNT.get().is_none());
    ACTIVE_COUNT.set(Some(0));
    let out = run();
    let count = ACTIVE_COUNT
        .take()
        .expect("allocation counter active until call returns");
    (out, count)
}

/// Independent reference implementation of the canonical Int8 affine encoding
/// specification to verify byte-for-byte parity for code, metadata, and decode.
fn reference_int8_encode(vec: &[f32]) -> (Vec<u8>, [u8; 16], Vec<f32>) {
    if vec.is_empty() {
        return (Vec::new(), [0u8; 16], Vec::new());
    }
    let mut min = f32::INFINITY;
    let mut max = f32::NEG_INFINITY;
    let mut norm_sq = 0.0f32;
    for &v in vec {
        min = min.min(v);
        max = max.max(v);
        norm_sq += v * v;
    }
    let span = max - min;
    let scale = if span > 0.0 && span.is_finite() {
        span / 254.0
    } else {
        0.0
    };
    let offset = min + 127.0 * scale;
    let mut sum_q = 0i32;
    let mut code = Vec::with_capacity(vec.len());
    if scale == 0.0 {
        code.resize(vec.len(), 0);
    } else {
        let inv_scale = 1.0 / scale;
        for &v in vec {
            let q = ((v - offset) * inv_scale).round().clamp(-127.0, 127.0) as i8;
            sum_q += q as i32;
            code.push(q as u8);
        }
    }
    let mut meta = [0u8; 16];
    meta[0..4].copy_from_slice(&min.to_le_bytes());
    meta[4..8].copy_from_slice(&scale.to_le_bytes());
    meta[8..12].copy_from_slice(&(sum_q as f32).to_le_bytes());
    meta[12..16].copy_from_slice(&norm_sq.to_le_bytes());

    let decoded = code
        .iter()
        .map(|&b| offset + (b as i8 as f32) * scale)
        .collect();
    (code, meta, decoded)
}

fn deterministic_vec(dim: usize, seed: u64) -> Vec<f32> {
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    (0..dim)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let unit = ((state >> 40) as f32) / ((1u32 << 24) as f32);
            (unit - 0.5) * 20.0
        })
        .collect()
}

#[test]
fn int8_encode_performs_zero_heap_allocations_and_matches_reference_parity() {
    let dims = [0usize, 1, 3, 7, 16, 31, 64, 128, 256, 384];
    let mut scratch = Vec::new();

    for &dim in &dims {
        let q = Int8ScalarQuantizer::new(dim);
        let normal = deterministic_vec(dim, 0x1417_0001 ^ (dim as u64));
        let query = deterministic_vec(dim, 0x1417_9999 ^ (dim as u64));
        let constant = vec![3.25f32; dim];
        let all_zero = vec![0.0f32; dim];
        let mut overflow_span = vec![0.0f32; dim];
        if dim >= 2 {
            overflow_span[0] = -f32::MAX;
            overflow_span[dim - 1] = f32::MAX;
        }

        let cases = [
            ("normal", &normal),
            ("constant", &constant),
            ("all_zero", &all_zero),
            ("overflow_span", &overflow_span),
        ];

        let mut code_out = vec![0xA5u8; q.code_bytes()];
        let mut meta_out = vec![0x5Au8; q.meta_bytes()];
        let mut decoded = vec![f32::NAN; dim];
        let prepared = q.prepare_query(&query).unwrap();

        for (label, vec) in cases {
            // Pre-fill buffers with non-zero sentinels to confirm full in-place overwrite.
            code_out.fill(0xA5);
            meta_out.fill(0x5A);

            let (res, allocs) =
                count_thread_allocations(|| q.encode(vec, &mut code_out, &mut meta_out));
            res.unwrap();
            assert_eq!(
                allocs, 0,
                "dim={dim} case={label}: Int8ScalarQuantizer::encode must perform 0 heap allocations"
            );

            let (ref_code, ref_meta, ref_decoded) = reference_int8_encode(vec);
            assert_eq!(
                code_out, ref_code,
                "dim={dim} case={label}: encoded bytes diverged from reference"
            );
            assert_eq!(
                meta_out.as_slice(),
                &ref_meta,
                "dim={dim} case={label}: metadata bytes diverged from reference"
            );

            let (dec_res, dec_allocs) =
                count_thread_allocations(|| q.decode(&code_out, &meta_out, &mut decoded));
            dec_res.unwrap();
            assert_eq!(dec_allocs, 0);
            for (got, want) in decoded.iter().zip(ref_decoded.iter()) {
                assert_eq!(
                    got.to_bits(),
                    want.to_bits(),
                    "dim={dim} case={label}: decode bits diverged"
                );
            }

            for metric in [
                DistanceMetric::L2,
                DistanceMetric::Cosine,
                DistanceMetric::Dot,
            ] {
                let s1 = q.score_prepared(&prepared, metric, &code_out, &meta_out, &mut scratch);
                let s2 = q.score_prepared(&prepared, metric, &ref_code, &ref_meta, &mut scratch);
                assert_eq!(
                    s1.to_bits(),
                    s2.to_bits(),
                    "dim={dim} case={label} metric={metric:?}: score bits diverged"
                );
            }
        }
    }
}

#[test]
fn int8_prepare_query_into_reuses_buffer_with_zero_allocations() {
    let mut prepared = PreparedQuery::default();

    // Warm up at largest dimension so subsequent calls reuse capacity.
    let q_large = Int8ScalarQuantizer::new(256);
    let warm_vec = deterministic_vec(256, 1);
    q_large
        .prepare_query_into(&warm_vec, &mut prepared)
        .unwrap();

    for &(dim, seed) in &[(256usize, 2u64), (256, 3), (64, 4), (1, 5), (0, 6)] {
        let q = Int8ScalarQuantizer::new(dim);
        let normal = deterministic_vec(dim, seed);
        let constant = vec![-2.5f32; dim];

        for query in [&normal, &constant] {
            let (res, allocs) =
                count_thread_allocations(|| q.prepare_query_into(query, &mut prepared));
            res.unwrap();
            assert_eq!(
                allocs, 0,
                "dim={dim}: reused prepare_query_into must perform 0 heap allocations"
            );

            // Verify prepared query scores identically to a freshly allocated one.
            let fresh = q.prepare_query(query).unwrap();
            let target = deterministic_vec(dim, seed ^ 0x5555);
            let mut code = vec![0u8; q.code_bytes()];
            let mut meta = vec![0u8; q.meta_bytes()];
            q.encode(&target, &mut code, &mut meta).unwrap();
            let mut scratch = Vec::new();
            for metric in [
                DistanceMetric::L2,
                DistanceMetric::Cosine,
                DistanceMetric::Dot,
            ] {
                let reused_score = q.score_prepared(&prepared, metric, &code, &meta, &mut scratch);
                let fresh_score = q.score_prepared(&fresh, metric, &code, &meta, &mut scratch);
                assert_eq!(
                    reused_score.to_bits(),
                    fresh_score.to_bits(),
                    "dim={dim} metric={metric:?}: reused PreparedQuery diverged from fresh"
                );
            }
        }
    }
}

#[test]
fn int8_encode_and_prepare_reject_mismatched_dimensions_without_mutating_outputs() {
    let q = Int8ScalarQuantizer::new(8);
    let vec_ok = deterministic_vec(8, 42);
    let vec_short = deterministic_vec(7, 42);

    let mut code = vec![0xCCu8; 8];
    let mut meta = vec![0xDDu8; 16];

    assert!(matches!(
        q.encode(&vec_short, &mut code, &mut meta),
        Err(Error::InvalidArgument(_))
    ));
    assert!(code.iter().all(|&b| b == 0xCC));
    assert!(meta.iter().all(|&b| b == 0xDD));

    let mut short_code = vec![0xCCu8; 7];
    assert!(matches!(
        q.encode(&vec_ok, &mut short_code, &mut meta),
        Err(Error::InvalidArgument(_))
    ));
    assert!(short_code.iter().all(|&b| b == 0xCC));
    assert!(meta.iter().all(|&b| b == 0xDD));

    let mut short_meta = vec![0xDDu8; 12];
    assert!(matches!(
        q.encode(&vec_ok, &mut code, &mut short_meta),
        Err(Error::InvalidArgument(_))
    ));
    assert!(code.iter().all(|&b| b == 0xCC));
    assert!(short_meta.iter().all(|&b| b == 0xDD));

    let mut prepared = PreparedQuery::default();
    assert!(matches!(
        q.prepare_query_into(&vec_short, &mut prepared),
        Err(Error::InvalidArgument(_))
    ));
}

/// Expected lane sums from the block layout alone: byte `lane` of pair `p` holds dimension `2p`
/// in its low nibble and dimension `2p + 1` in its high nibble.
fn reference_fastscan(blocks: &[AlignedBlock32], luts: &[[u8; 16]]) -> [u32; 32] {
    std::array::from_fn(|lane| {
        let pairs = blocks.iter().zip(luts.chunks(2));
        pairs
            .map(|(block, lut)| {
                let code = usize::from(block.0[lane]);
                u32::from(lut[0][code % 16]) + u32::from(lut[1][code / 16])
            })
            .sum()
    })
}

#[test]
fn fastscan_single_pair_and_batch_match_reference_and_check_shapes_before_writing() {
    let mut state = 0x4934u64;
    let mut byte = |max: bool| {
        state = state.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        if max { 0xFF } else { (state >> 56) as u8 }
    };
    // Chunk boundaries (128 pairs, 256 for AVX-512), odd tails and the largest possible sums.
    for pairs in [0usize, 1, 2, 3, 127, 128, 129, 255, 256, 257, 515] {
        for max in [false, true] {
            let mut blocks =
                || Vec::from_iter((0..pairs).map(|_| AlignedBlock32([0; 32].map(|_| byte(max)))));
            let (lo, hi) = (blocks(), blocks());
            let tables = Vec::from_iter(
                (0..33).map(|_| Vec::from_iter((0..2 * pairs).map(|_| [0; 16].map(|_| byte(max))))),
            );
            let luts = Vec::from_iter(tables.iter().map(Vec::as_slice));
            let want = Vec::from_iter(luts.iter().map(|lut| reference_fastscan(&lo, lut)));
            let (mut single, mut pair) = ([7; 32], [7; 64]);
            let ((), allocs) = count_thread_allocations(|| {
                fastscan32_lut_blocks(&lo, luts[0], &mut single);
                fastscan64_lut_blocks(&lo, &hi, luts[0], &mut pair);
            });
            assert_eq!((single, allocs), (want[0], 0), "pairs={pairs} max={max}");
            assert_eq!(pair[..32], want[0], "pairs={pairs} max={max}");
            assert_eq!(pair[32..], reference_fastscan(&hi, luts[0]));
            for batch in [0usize, 1, 3, 4, 5, 8, 31, 32, 33] {
                let mut out = [[7; 32]; 33];
                fastscan32_lut_blocks_batch(&lo, &luts[..batch], &mut out[..batch]);
                assert_eq!(out[..batch], want[..batch], "pairs={pairs} batch={batch}");
                assert!(out[batch..].iter().flatten().all(|&sum| sum == 7));
            }
        }
    }

    let (blocks, luts) = ([AlignedBlock32([0x11; 32]); 3], [[1u8; 16]; 8]);
    for (lo, hi, lut) in [(3, 3, 5), (3, 3, 7), (3, 3, 4), (3, 2, 6), (2, 3, 6)] {
        let mut out = [7; 64];
        let run = || fastscan64_lut_blocks(&blocks[..lo], &blocks[..hi], &luts[..lut], &mut out);
        assert!(catch_unwind(AssertUnwindSafe(run)).is_err());
        assert_eq!(out, [7; 64], "pair {lo}/{hi}/{lut}");
        let mut out = [7; 32];
        let run = || fastscan32_lut_blocks(&blocks[..lo.min(hi)], &luts[..lut], &mut out);
        assert_eq!(
            catch_unwind(AssertUnwindSafe(run)).is_err(),
            lut != 2 * lo.min(hi)
        );
    }

    // 33 packed vectors cross the lane 31/32 boundary; the last LUT of a 33-query batch is wrong.
    let query = QueryLut4::from_rotated_query(&deterministic_vec(6, 1)).unwrap();
    let short = QueryLut4::from_rotated_query(&deterministic_vec(4, 1)).unwrap();
    let mut packed = [
        FastScanBlock32::new(6).unwrap(),
        FastScanBlock32::new(6).unwrap(),
    ];
    for vector in 0..33usize {
        let code = [vector as u8, 0xF0, 0x0F];
        packed[vector / 32].pack_vector(vector % 32, &code).unwrap();
    }
    let (mut first, mut both) = ([7; 32], [7; 64]);
    packed[0].accumulate(&query, &mut first);
    FastScanBlock32::accumulate_pair(&packed[0], &packed[1], &query, &mut both);
    let want = [0, 1].map(|i| reference_fastscan(packed[i].as_blocks(), query.luts()));
    assert_eq!((first, both.as_slice()), (want[0], want.as_flattened()));
    let mut queries = [&query; 33];
    let mut out = [[7; 32]; 33];
    packed[0].accumulate_batch(&queries, &mut out);
    assert_eq!(out, [want[0]; 33]);
    for (last, count) in [(&short, 33), (&query, 32)] {
        queries[32] = last;
        let mut out = [[7; 32]; 33];
        let run = || packed[0].accumulate_batch(&queries, &mut out[..count]);
        assert!(catch_unwind(AssertUnwindSafe(run)).is_err());
        assert_eq!(out, [[7; 32]; 33], "batch wrote before its shape check");
    }
}

#[test]
fn float_formats_keep_bits_refusals_and_warm_buffers() {
    // f32 bits, Float16 code, f32 bits after the Float16 round trip.
    let rows: [(u32, u16, u32); 8] = [
        (0x8000_0000, 0x8000, 0x8000_0000), // negative zero
        (0x3F80_1000, 0x3C00, 0x3F80_0000), // tie to the even code below
        (0x3F80_3000, 0x3C02, 0x3F80_4000), // tie to the even code above
        (0x477F_EFFF, 0x7BFF, 0x477F_E000), // largest finite code
        (0xC77F_F000, 0xFC00, 0xFF80_0000), // overflow
        (0x3300_0000, 0x0000, 0x0000_0000), // half of the smallest subnormal
        (0x3300_0001, 0x0001, 0x3380_0000), // smallest subnormal
        (0x7FA1_2345, 0x7F09, 0x7FE1_2000), // NaN payload
    ];
    let bits = |v: &[f32]| v.iter().map(|x| x.to_bits()).collect::<Vec<_>>();
    let text = |refused| match refused {
        Err(Error::InvalidArgument(text)) => text.to_string(),
        other => panic!("not refused: {other:?}"),
    };
    let (mut prepared, mut scratch) = (PreparedQuery::default(), Vec::new());
    for (warm, (kind, dim)) in [
        (QuantizerKind::Float32, 8usize),
        (QuantizerKind::Float16, 3),
        (QuantizerKind::Float32, 7),
        (QuantizerKind::Float16, 8),
    ]
    .into_iter()
    .enumerate()
    {
        let q = make_quantizer(kind, dim);
        let input: Vec<_> = rows[..dim].iter().map(|r| f32::from_bits(r.0)).collect();
        let (want_code, want): (Vec<_>, Vec<_>) = rows[..dim]
            .iter()
            .map(|r| match kind {
                QuantizerKind::Float16 => (r.1.to_le_bytes().to_vec(), r.2),
                _ => (r.0.to_le_bytes().to_vec(), r.0),
            })
            .unzip();
        let want_code = want_code.concat();
        let (mut code, mut out) = (vec![0xA5; want_code.len()], vec![9.0; dim]);
        q.encode(&input, &mut code, &mut []).unwrap();
        q.decode(&code, &[], &mut out).unwrap();
        assert_eq!((q.kind(), q.dim(), q.meta_bytes()), (kind, dim, 0));
        assert_eq!((&code, bits(&out)), (&want_code, want));

        let size = code.len();
        for (d, c, m) in [(dim - 1, size, 0), (dim, size - 1, 0), (dim, size, 1)] {
            let (mut code, mut meta, mut out) = (vec![0xA5; c], vec![0x5A; m], vec![9.0; d]);
            let refused = [
                q.encode(&input[..d], &mut code, &mut meta),
                q.decode(&code, &meta, &mut out),
            ];
            let want = ["encode", "decode"]
                .map(|call| format!("quantizer {call} buffer dimension mismatch"));
            assert_eq!(refused.map(text), want);
            assert_eq!(
                (code, meta, out),
                (vec![0xA5; c], vec![0x5A; m], vec![9.0; d])
            );
        }

        let (query, vector) = (deterministic_vec(dim, 1), deterministic_vec(dim, 2));
        q.encode(&vector, &mut code, &mut []).unwrap();
        q.decode(&code, &[], &mut out).unwrap();
        let metrics = [
            DistanceMetric::L2,
            DistanceMetric::Cosine,
            DistanceMetric::Dot,
        ];
        let (scores, allocs) = count_thread_allocations(|| {
            q.prepare_query_into(&query, &mut prepared).unwrap();
            metrics.map(|m| q.score_prepared(&prepared, m, &code, &[], &mut scratch))
        });
        assert_eq!(scores, metrics.map(|m| m.distance(&query, &out)));
        assert!(warm == 0 || allocs == 0, "{kind:?} dim={dim}: {allocs}");
        let refused = q.prepare_query_into(&query[1..], &mut prepared);
        assert_eq!(text(refused), "query dimension mismatch");
        let mut score = |code| q.score_prepared(&prepared, metrics[0], code, &[], &mut scratch);
        assert_eq!(score(&code), scores[0], "prepared query changed");
        let short = AssertUnwindSafe(|| score(&code[..size / dim * (dim - 1)]));
        assert!(catch_unwind(short).is_err(), "scored a short code");
    }
    let (a, b) = (deterministic_vec(67, 11), deterministic_vec(67, 13));
    for (o, n) in (0..4).flat_map(|o| [0, 1, 7, 8, 9, 15, 16, 17, 31, 33, 63].map(|n| (o, n))) {
        let (sa, sb) = (&a[o..o + n], &b[o..o + n]);
        let ok = |g: f32, w: f32| assert!((g - w).abs() <= 1e-5 * (1.0 + w.abs()));
        ok(simd::dot_f32(sa, sb), simd::dot_f32_scalar(sa, sb));
        ok(
            simd::l2_squared_f32(sa, sb),
            simd::l2_squared_f32_scalar(sa, sb),
        );
    }
    let s0 = FwhtRotator::default_seed();
    let raw = b"\x3A\xC5\x1E\x72\xB4\x9D\x0F\x5A\x69\x3C\x81\xE2\x47\xBD";
    for (d, s, sc, of, off, want_h) in [
        (3, s0, 0.25f32, -1.5f32, 0, 0x0000_2fd0_bf00_0000u64),
        (8, 42, 0.125, -0.75, 2, 0x4354_ec5e_5f3d_f026),
        (9, 99, 0.0625, -0.375, 6, 0x7af5_ff6f_d03f_bfdb),
    ] {
        let (q, r) = (RaBitQ4Quantizer::with_seed(d, s), FwhtRotator::new(d, s));
        let (n, mut meta, mut out) = (q.code_bytes(), [0u8; 16], vec![9.0; d]);
        let code = &raw[off..off + n];
        meta[8..16].copy_from_slice(&[sc.to_le_bytes(), of.to_le_bytes()].concat());
        let (res, a) = count_thread_allocations(|| q.decode(code, &meta, &mut out));
        let nibs = code.iter().flat_map(|&b| [b & 15, b >> 4]);
        let rv: Vec<_> = nibs.map(|x| of + sc * x as f32).collect();
        let (orig, mut want, mut bad, ok) = (bits(&rv), vec![9.0; d], vec![9.0; d], vec![9.0; d]);
        r.inverse_rotate_into(&rv, &mut want).unwrap();
        let h = Iterator::fold(bits(&out).into_iter(), 0u64, |h, x| {
            h.rotate_left(7) ^ x as u64
        });
        assert!(res.is_ok() && a <= 1 && (bits(&rv), bits(&out), h) == (orig, bits(&want), want_h));
        for (c, m, l) in [(n - 1, 16, d), (n, 15, d), (n, 16, d - 1)] {
            let e = text(q.decode(&code[..c], &meta[..m], &mut bad[..l]));
            assert!(e == "quantizer decode buffer dimension mismatch" && bad == ok);
        }
        let (r0, a0) = count_thread_allocations(|| r.inverse_rotate_into(&rv[1..], &mut bad[1..]));
        assert!(text(r0) == "rotated padded vector length mismatch" && a0 == 0 && bad == ok);
        let (r1, a1) = count_thread_allocations(|| r.inverse_rotate_into(&rv, &mut bad[1..]));
        assert!(text(r1) == "output vector dimension mismatch" && a1 == 0 && bad == ok);
    }
}

/// Compares both ranked searches with a full sort of every allowed score.
fn check_ranked_searches<K: Ord + std::fmt::Debug>(key: impl Fn(u64) -> K) {
    // Few distinct scores, best ones early: ties cross every cutoff and WAND can prune.
    let score = |id: u64| (if id < 40 { 6 + id % 2 } else { 1 + id % 7 }) as f32;
    let mut lists = [PostingList::default(), PostingList::default()];
    let mut index = MultiVectorIndex::new(1, MultiVectorCompression::ExactF32).unwrap();
    for id in (0..600).map(|i| (i * 173) % 600) {
        let (split, params) = ((id % 3) as f32 / 4.0, Bm25Params::default());
        for (list, weight) in lists.iter_mut().zip([score(id) - split, split]) {
            if weight > 0.0 {
                list.upsert(id, weight, 1, 1.0, params, |_| Ok(1)).unwrap();
            }
        }
        index.upsert_doc(id, &[&[score(id) - 4.0]]).unwrap();
    }
    let lists = lists.each_ref().map(|list| (1.0, list.doc_freq, list));
    let (mut wand, mut multi) = (WandSearchScratch::new(), MultiVectorSearchScratch::new());
    let (mut reserved, key_allocs) = (0, count_thread_allocations(|| key(0)).1);
    type Filter = fn(u64) -> bool;
    let rows: [(usize, Filter, usize); 9] = [
        (700, |_| true, 999), // above cardinality, warms both scratches
        (10, |_| true, 999),
        (10, |_| true, 7), // the eighth key fails, before ten are kept
        (0, |_| true, 999),
        (10, |_| true, 25), // a key fails after ten are kept
        (1, |_| true, 999),
        (90, |id| id % 2 == 0, 999),
        (90, |id| id == 599, 999),
        (90, |_| false, 999),
    ];
    for (row, (top_k, allow, fail)) in rows.into_iter().enumerate() {
        let allowed = Vec::from_iter((0..600).filter(|&id| allow(id)));
        // A key is needed unless `top_k` earlier documents have a better score.
        let better = |id| {
            allowed
                .iter()
                .filter(move |&&i| i < id && score(i) > score(id))
        };
        let needed = allowed.iter().filter(|&&id| better(id).count() < top_k);
        let needed = Vec::from_iter(needed.copied().take(fail + 1));
        let mut want = allowed.clone();
        want.sort_by(|&a, &b| score(b).total_cmp(&score(a)).then(key(a).cmp(&key(b))));
        want.truncate(top_k);
        for (path, shift) in [("wand", 0.0), ("multivec", 4.0)] {
            let mut seen = Vec::with_capacity(600);
            let rank_key = |id| {
                seen.push(id);
                if seen.len() > fail {
                    Err(Error::NotFound)
                } else {
                    Ok(key(id))
                }
            };
            let (got, allocs) = count_thread_allocations(|| {
                if path == "wand" {
                    let mode = SparseScoreMode::Dot;
                    wand_search_lists_with_df_and_scratch(
                        &lists, mode, top_k, allow, rank_key, &mut wand,
                    )
                } else {
                    let ids = Some(0..600);
                    index.search_ranked_with_scratch(
                        &[&[1.0]],
                        top_k,
                        ids,
                        allow,
                        rank_key,
                        &mut multi,
                    )
                }
            });
            assert_eq!(seen, needed, "{path} row {row}: key lookups");
            let Ok(got) = got else {
                assert!(needed.len() > fail, "{path} row {row}: {got:?}");
                continue;
            };
            let hits = want.iter().map(|&id| (key(id), score(id) - shift));
            assert_eq!(got, Vec::from_iter(hits), "{path} row {row}");
            let result = needed.len() * key_allocs + usize::from(!got.is_empty());
            assert!(row == 0 || allocs == result, "{path} row {row}: {allocs}");
        }
        assert!(row == 0 || multi.reserved_bytes() == reserved, "row {row}");
        reserved = multi.reserved_bytes();
        assert!(reserved >= 2 * 600 * size_of::<(K, f32)>());
    }
}

#[test]
fn ranked_searches_match_a_full_sort_and_reuse_their_scratch() {
    #[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct Owned(Vec<u8>); // neither Clone nor Copy
    check_ranked_searches(|id| 1000 - id); // later documents win ties
    check_ranked_searches(|id| Owned((id * 389 % 601).to_be_bytes().to_vec()));
    let (dl, e) = (|d: u64| 20 + ((d * 17 + 3) % 41) as u32, || Error::NotFound);
    let (p, mut base) = (Bm25Params::default(), PostingList::default());
    for (id, w) in (0..128u64).map(|i| (2 * i + 10, 1.0 + ((i * 7 + 1) % 13) as f32 * 0.25)) {
        base.upsert(id, w, dl(id), 40.0, p, |d| Ok(dl(d))).unwrap();
    }
    for (id, wl, lo) in [
        (1u64, 0x4000_0d8cu32, 0xe869c1dae1ceedba607495eb70fb1d4cu128),
        (135, 0x4000_0d8c, 0xdf381b3e9e3300a2ef4a0a22ba6cc3f4),
        (137, 0x3fed_2308, 0x0499d67ca76d7b739f05c8a572af22c6),
        (139, 0x3fed_2308, 0xf1e32709097cdad8c5b491b8f4838f16),
        (263, 0x3fed_2308, 0x3967c72e97d214e3e8628f0fb5f3b9c9),
    ] {
        let mut l = base.clone();
        l.blocks.reserve(1);
        let (ptr, cap) = (l.blocks[0].doc_ids.as_ptr(), l.blocks[0].doc_ids.capacity());
        for f in 0..=128 {
            let mut s = Vec::with_capacity(128);
            let mut lk = |d| (s.push(d), s.len() <= f).1.then(|| dl(d)).ok_or_else(e);
            let (r, a) = count_thread_allocations(|| l.upsert(id, 5.5, 11, 40.0, p, &mut lk));
            assert!(r.is_ok() == (f == 128) && s == base.blocks[0].doc_ids[..=f.min(127)]);
            assert!((f < 128 && l == base) || (f == 128 && a == 2));
        }
        let enc = vector::sparse::encode_posting_list(7, &l).unwrap();
        assert!((l.blocks[0].doc_ids.as_ptr(), l.blocks[0].doc_ids.capacity()) == (ptr, cap));
        assert!((l.blocks[0].len(), l.blocks[1].len(), l.doc_freq) == (64, 65, 129));
        assert!(l.blocks[0].block_max_score.to_bits() == wl && enc[1628..1644] == lo.to_le_bytes());
    }
    assert!(base.upsert(136, 0.0, 11, 40.0, p, |_| panic!()).is_err() && base.doc_freq == 128);
    assert!(base.upsert(136, 6.0, 9, 40.0, p, |d| Ok(dl(d))).is_ok() && base.doc_freq == 128);
    assert!(base.upsert(300, 2.0, 15, 40.0, p, |_| panic!()).is_ok() && base.doc_freq == 129);
}
