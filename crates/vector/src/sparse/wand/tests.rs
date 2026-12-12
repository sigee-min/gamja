#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};

use super::{
    BlockMaxWandIndex, DEFAULT_MAX_DENSE_DOCS, DocLenTable, SparseScoreMode, WandSearchScratch,
    wand_search_lists_with_scratch,
};

#[test]
fn doc_len_table_boundaries_mutations_and_promotion() {
    let mut t = DocLenTable::with_dense_limit(8);
    assert!(t.is_empty() && t.get(0).is_none() && t.get_or_one(0) == 1);
    for (k, v) in [(0, 12), (7, 34), (8, 56), (u64::MAX, 78)] {
        assert_eq!(t.insert(k, v), None);
    }
    assert_eq!((t.len(), t.dense_slice().len(), t.sparse_len()), (4, 8, 2));
    assert_eq!(
        (t.get(0), t.get(3), t.get_or_one(3), t.get(u64::MAX)),
        (Some(12), None, 1, Some(78))
    );
    assert_eq!((t.insert(0, 15), t.insert(8, 60)), (Some(12), Some(56)));
    assert_eq!(t.insert(7, 0), Some(34));
    assert_eq!(
        (
            t.dense_slice()[7],
            t.sparse_len(),
            t.get(7),
            t.get_or_one(7)
        ),
        (0, 3, Some(0), 0)
    );
    assert_eq!(t.insert(7, 42), Some(0));
    assert_eq!((t.dense_slice()[7], t.sparse_len()), (42, 2));
    assert_eq!(
        (t.remove(7), t.remove(7), t.remove(u64::MAX), t.remove(999)),
        (Some(42), None, Some(78), None)
    );
    assert_eq!(
        t.iter().collect::<BTreeMap<_, _>>(),
        BTreeMap::from([(0, 15), (8, 60)])
    );

    let mut map: HashMap<u64, u32> = (0..32u64).map(|i| (i, (i as u32 % 10) + 1)).collect();
    map.extend([(50, 0), (5_000_000, 99)]);
    let (d_def, d_cap, d_sp) = (
        DocLenTable::from_map(&map),
        DocLenTable::from_map_with_dense_limit(&map, 16),
        DocLenTable::from_map_with_dense_limit(&map, 0),
    );
    assert!(
        d_def == d_cap
            && d_def == d_sp
            && d_sp.dense_slice().is_empty()
            && d_cap.dense_slice().len() == 16
    );

    let mut grow = DocLenTable::new();
    assert_eq!(grow.insert(1_100, 25), None);
    for id in 0..300u64 {
        grow.insert(id, 10);
    }
    assert_eq!(
        (grow.insert(1_100, 30), grow.sparse_len(), grow.get(1_100)),
        (Some(25), 0, Some(30))
    );
    assert!(grow.dense_slice().len() <= DEFAULT_MAX_DENSE_DOCS);
}

#[test]
fn wand_bm25_table_matches_hashmap_and_brute_force() {
    let mut idx = BlockMaxWandIndex::with_default_bm25();
    for id in 0..600u64 {
        let mut terms = vec![(1u32, 1u32)];
        if id % 4 == 0 {
            terms.push((2, ((id % 3) + 1) as u32));
        }
        if id % 37 == 3 {
            terms.push((3, 5));
        }
        idx.upsert_bm25_doc(id, &terms, ((id % 30) + 5) as u32)
            .unwrap();
    }
    idx.upsert_bm25_doc(2_000_000_000, &[(1, 2), (2, 4), (3, 7)], 12)
        .unwrap();
    idx.upsert_bm25_doc(u64::MAX - 1, &[(2, 3), (3, 9)], 9)
        .unwrap();
    assert!(idx.remove_doc(111));

    let full = idx.doc_len_table();
    let mixed = DocLenTable::from_map_with_dense_limit(&idx.doc_lens, 256);
    let sparse = DocLenTable::from_map_with_dense_limit(&idx.doc_lens, 0);
    assert!(
        full.sparse_len() >= 2
            && mixed.dense_slice().len() == 256
            && sparse.dense_slice().is_empty()
    );

    let mut sc = WandSearchScratch::new();
    for q in [
        vec![(1u32, 1u32), (2, 2), (3, 3)],
        vec![(1, 1), (3, 1)],
        vec![(2, 4)],
    ] {
        let exact = idx.brute_force_bm25(&q, 10, |_| true).unwrap();
        let hash = idx.search_bm25(&q, 10, |_| true).unwrap();
        assert_eq!(
            idx.search_bm25_with_table(&q, &full, 10, |_| true).unwrap(),
            hash
        );
        assert_eq!(
            idx.search_bm25_with_table_and_scratch(&q, &mixed, 10, |_| true, &mut sc)
                .unwrap(),
            hash
        );
        assert_eq!(
            idx.search_bm25_with_table_and_scratch(&q, &sparse, 10, |_| true, &mut sc)
                .unwrap(),
            hash
        );
        assert_eq!(hash.len(), exact.len());
        for (a, b) in hash.iter().zip(&exact) {
            assert!(a.0 == b.0 && (a.1 - b.1).abs() < 1e-5);
        }
        let refs: Vec<_> = q
            .iter()
            .filter_map(|&(tid, qtf)| idx.lists.get(&tid).map(|l| (qtf as f32, l)))
            .collect();
        let (avg_dl, params, num_docs) = (idx.avg_doc_len(), idx.params(), idx.num_docs() as u64);
        let filtered_mixed = wand_search_lists_with_scratch(
            &refs,
            SparseScoreMode::Bm25Table {
                doc_lens: &mixed,
                avg_dl,
                params,
                num_docs,
            },
            10,
            |id| id % 2 == 0,
            &mut sc,
        );
        let filtered_sparse = wand_search_lists_with_scratch(
            &refs,
            SparseScoreMode::Bm25Table {
                doc_lens: &sparse,
                avg_dl,
                params,
                num_docs,
            },
            10,
            |id| id % 2 == 0,
            &mut sc,
        );
        assert_eq!(filtered_mixed, filtered_sparse);
        let filtered_exact = idx.brute_force_bm25(&q, 10, |id| id % 2 == 0).unwrap();
        assert_eq!(filtered_mixed.len(), filtered_exact.len());
        for (a, b) in filtered_mixed.iter().zip(&filtered_exact) {
            assert!(a.0 == b.0 && (a.1 - b.1).abs() < 1e-5);
        }
    }
}

/// Local zero-dependency SplitMix64 PRNG (vector sits below contracts in the Cargo DAG).
struct SplitMix64(u64);

impl SplitMix64 {
    fn from_env(default_seed: u64) -> (u64, Self) {
        let seed = std::env::var("GAMJA_PROP_SEED")
            .ok()
            .and_then(|raw| {
                let s = raw.trim();
                if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16).ok()
                } else {
                    s.parse::<u64>().ok()
                }
            })
            .unwrap_or(default_seed);
        (seed, Self(seed))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(model::hash::SPLITMIX_GAMMA);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() % upper as u64) as usize
        }
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

fn run_wand_prop(
    name: &str,
    cases: usize,
    default_seed: u64,
    mut body: impl FnMut(&mut SplitMix64),
) {
    let (seed, mut master) = SplitMix64::from_env(default_seed);
    for case in 0..cases {
        let mut rng = SplitMix64(master.next_u64());
        if let Err(payload) =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| body(&mut rng)))
        {
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic".to_owned());
            panic!(
                "[prop:{name}] failed on case {case}/{cases} with GAMJA_PROP_SEED=0x{seed:016x} \
                 (reproduce: GAMJA_PROP_SEED=0x{seed:016x} cargo test -p vector {name}): {msg}"
            );
        }
    }
}

/// Independent brute-force dot-product oracle directly over the raw document map.
fn oracle_sparse_dot<F: FnMut(u64) -> bool>(
    corpus: &BTreeMap<u64, BTreeMap<u32, f32>>,
    query: &[(u32, f32)],
    top_k: usize,
    mut filter: F,
) -> Vec<(u64, f32)> {
    if top_k == 0 {
        return Vec::new();
    }
    let mut merged_q: BTreeMap<u32, f32> = BTreeMap::new();
    for &(tid, qw) in query {
        if qw > 0.0 {
            *merged_q.entry(tid).or_insert(0.0) += qw;
        }
    }
    let mut scored: Vec<(u64, f32)> = Vec::new();
    for (&doc_id, terms) in corpus {
        if !filter(doc_id) {
            continue;
        }
        let mut acc = 0.0f32;
        let mut matched = false;
        for (&tid, &qw) in &merged_q {
            if let Some(&dw) = terms.get(&tid) {
                acc += qw * dw;
                matched = true;
            }
        }
        if matched {
            scored.push((doc_id, acc));
        }
    }
    scored.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    scored.truncate(top_k);
    scored
}

#[test]
fn prop_wand_sparse_dot_exact_top_k_parity_with_bruteforce_oracle() {
    run_wand_prop(
        "prop_wand_sparse_dot_exact_top_k_parity_with_bruteforce_oracle",
        24,
        0x5A1D_0001,
        |rng| {
            let mut idx = BlockMaxWandIndex::with_default_bm25();
            let mut corpus: BTreeMap<u64, BTreeMap<u32, f32>> = BTreeMap::new();
            let vocab = 8 + rng.gen_range(24);
            // 260..360 docs ensures multi-block posting lists (>128 postings/list) so Block-Max skipping fires.
            let num_docs = 260 + rng.gen_range(100);
            // Use exact dyadic floats (multiples of 0.25) so IEEE-754 f32 dot products have zero rounding drift.
            let exact_dyadic = rng.next_bool();

            let gen_weight = |rng: &mut SplitMix64| -> f32 {
                if exact_dyadic {
                    ((1 + rng.gen_range(32)) as f32) * 0.25
                } else {
                    0.05 + ((rng.gen_range(500) as f32) * 0.017)
                }
            };

            let mut doc_ids: Vec<u64> = (0..num_docs as u64).collect();
            doc_ids.push(5_000_000);
            doc_ids.push(u64::MAX - 7);

            for &doc_id in &doc_ids {
                let term_count = 1 + rng.gen_range(6);
                let mut raw_terms = Vec::with_capacity(term_count);
                let mut merged = BTreeMap::new();
                for _ in 0..term_count {
                    let tid = rng.gen_range(vocab) as u32;
                    let w = gen_weight(rng);
                    raw_terms.push((tid, w));
                    *merged.entry(tid).or_insert(0.0f32) += w;
                }
                let doc_len = (1 + rng.gen_range(40)) as u32;
                idx.upsert_doc(doc_id, &raw_terms, doc_len).unwrap();
                corpus.insert(doc_id, merged);
            }

            // Dynamic mutations: overwrite ~15% and delete ~15% of documents to stress block-max updates.
            for _ in 0..(num_docs / 6) {
                let doc_id = doc_ids[rng.gen_range(doc_ids.len())];
                if rng.next_bool() {
                    let mut raw_terms = Vec::new();
                    let mut merged = BTreeMap::new();
                    for _ in 0..(1 + rng.gen_range(4)) {
                        let tid = rng.gen_range(vocab) as u32;
                        let w = gen_weight(rng);
                        raw_terms.push((tid, w));
                        *merged.entry(tid).or_insert(0.0f32) += w;
                    }
                    idx.upsert_doc(doc_id, &raw_terms, 12).unwrap();
                    corpus.insert(doc_id, merged);
                } else {
                    let removed = idx.remove_doc(doc_id);
                    let expected = corpus.remove(&doc_id).is_some();
                    assert_eq!(removed, expected);
                }
            }

            let mut scratch = WandSearchScratch::new();
            for q_idx in 0..12 {
                let q_len = 1 + rng.gen_range(6);
                let mut query: Vec<(u32, f32)> = (0..q_len)
                    .map(|_| {
                        // Occasionally include an out-of-vocab term or zero weight.
                        let tid = rng.gen_range(vocab + 3) as u32;
                        let qw = if rng.gen_range(10) == 0 {
                            0.0
                        } else {
                            gen_weight(rng)
                        };
                        (tid, qw)
                    })
                    .collect();
                // Duplicate a query term occasionally to verify query-term coalescing.
                if let Some(&(tid, qw)) = query.first()
                    && rng.next_bool()
                {
                    query.push((tid, qw));
                }

                let top_k = [0usize, 1, 3, 7, 15, 40][q_idx % 6];
                let mod_filter = (q_idx % 3) as u64;
                let filter = |id: u64| match mod_filter {
                    0 => true,
                    1 => id.is_multiple_of(2),
                    _ => id % 3 != 1,
                };

                let wand_hits = idx
                    .search_sparse_dot_with_scratch(&query, top_k, filter, &mut scratch)
                    .unwrap();
                let wand_fresh = idx.search_sparse_dot(&query, top_k, filter).unwrap();
                let bf_method = idx.brute_force_sparse_dot(&query, top_k, filter).unwrap();
                let oracle = oracle_sparse_dot(&corpus, &query, top_k, filter);

                assert_eq!(wand_hits, wand_fresh);
                assert_eq!(wand_hits.len(), oracle.len());
                assert_eq!(bf_method.len(), oracle.len());

                if exact_dyadic {
                    assert_eq!(wand_hits, oracle);
                    assert_eq!(bf_method, oracle);
                } else {
                    for (got, want) in wand_hits.iter().zip(&oracle) {
                        assert!(
                            (got.1 - want.1).abs() < 1e-4,
                            "score mismatch: got={got:?} want={want:?}"
                        );
                    }
                    // Verify scores are monotonically non-increasing.
                    assert!(wand_hits.windows(2).all(|w| w[0].1 >= w[1].1));
                }
            }

            // Adversarial non-finite and negative query/posting weights must cleanly fail.
            for bad_w in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.001, -10.0] {
                assert!(idx.upsert_doc(999_999, &[(1, bad_w)], 5).is_err());
                assert!(idx.search_sparse_dot(&[(1, bad_w)], 5, |_| true).is_err());
                assert!(
                    idx.brute_force_sparse_dot(&[(1, bad_w)], 5, |_| true)
                        .is_err()
                );
            }
        },
    );
}

#[test]
fn prop_wand_bm25_matches_bruteforce_across_doc_len_tables() {
    run_wand_prop(
        "prop_wand_bm25_matches_bruteforce_across_doc_len_tables",
        16,
        0x5A1D_0002,
        |rng| {
            let mut idx = BlockMaxWandIndex::with_default_bm25();
            let vocab = 10 + rng.gen_range(16);
            let num_docs = 200 + rng.gen_range(100);
            for doc_id in 0..num_docs as u64 {
                let mut terms = Vec::new();
                for _ in 0..(1 + rng.gen_range(5)) {
                    terms.push((rng.gen_range(vocab) as u32, (1 + rng.gen_range(5)) as u32));
                }
                idx.upsert_bm25_doc(doc_id, &terms, (3 + rng.gen_range(50)) as u32)
                    .unwrap();
            }
            // Add high sparse doc_ids and remove a few docs.
            idx.upsert_bm25_doc(10_000_000, &[(0, 3), (1, 2)], 15)
                .unwrap();
            idx.remove_doc(rng.gen_range(num_docs) as u64);

            let full = idx.doc_len_table();
            let mixed = DocLenTable::from_map_with_dense_limit(&idx.doc_lens, 64);
            let sparse = DocLenTable::from_map_with_dense_limit(&idx.doc_lens, 0);
            let mut sc = WandSearchScratch::new();

            for q_idx in 0..8 {
                let q: Vec<(u32, u32)> = (0..(1 + rng.gen_range(4)))
                    .map(|_| {
                        (
                            rng.gen_range(vocab + 2) as u32,
                            (1 + rng.gen_range(4)) as u32,
                        )
                    })
                    .collect();
                let top_k = [1usize, 5, 12, 30][q_idx % 4];
                let exact = idx
                    .brute_force_bm25(&q, top_k, |id| !id.is_multiple_of(3))
                    .unwrap();
                let via_full = idx
                    .search_bm25_with_table_and_scratch(
                        &q,
                        &full,
                        top_k,
                        |id| !id.is_multiple_of(3),
                        &mut sc,
                    )
                    .unwrap();
                let via_mixed = idx
                    .search_bm25_with_table_and_scratch(
                        &q,
                        &mixed,
                        top_k,
                        |id| !id.is_multiple_of(3),
                        &mut sc,
                    )
                    .unwrap();
                let via_sparse = idx
                    .search_bm25_with_table_and_scratch(
                        &q,
                        &sparse,
                        top_k,
                        |id| !id.is_multiple_of(3),
                        &mut sc,
                    )
                    .unwrap();
                assert_eq!(via_full, via_mixed);
                assert_eq!(via_full, via_sparse);
                assert_eq!(via_full.len(), exact.len());
                for (a, b) in via_full.iter().zip(&exact) {
                    assert!((a.1 - b.1).abs() < 1e-4);
                }
            }
        },
    );
}
