#![forbid(unsafe_code)]

use crate::tree_support::Pages;
use std::{
    collections::BTreeMap,
    ops::Bound,
    panic::{AssertUnwindSafe, catch_unwind},
};
use volume::{
    PAGE_BYTES, Result,
    tree::{Mutation, Tree},
};

/// Local zero-dependency SplitMix64 PRNG (volume sits below contracts in the Cargo DAG).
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

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }

    fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.gen_range(i + 1);
            slice.swap(i, j);
        }
    }
}

fn run_tree_prop(
    name: &str,
    cases: usize,
    default_seed: u64,
    mut body: impl FnMut(&mut SplitMix64) -> Result<()>,
) {
    let (seed, mut master) = SplitMix64::from_env(default_seed);
    for case in 0..cases {
        let mut rng = SplitMix64(master.next_u64());
        let res = catch_unwind(AssertUnwindSafe(|| body(&mut rng)));
        match res {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!(
                "[prop:{name}] returned Err on case {case}/{cases} with GAMJA_PROP_SEED=0x{seed:016x} \
                 (reproduce: GAMJA_PROP_SEED=0x{seed:016x} cargo test -p volume --test integration {name}): {err:?}"
            ),
            Err(payload) => {
                let msg = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "panic".to_owned());
                panic!(
                    "[prop:{name}] failed on case {case}/{cases} with GAMJA_PROP_SEED=0x{seed:016x} \
                     (reproduce: GAMJA_PROP_SEED=0x{seed:016x} cargo test -p volume --test integration {name}): {msg}"
                );
            }
        }
    }
}

fn gen_key(rng: &mut SplitMix64) -> Vec<u8> {
    match rng.gen_range(5) {
        0 => {
            // Shared prefix keys to stress branch separator keys and binary search.
            let mut k = b"pfx/".to_vec();
            let id = (rng.gen_range(96) as u16).to_be_bytes();
            k.extend_from_slice(&id);
            k
        }
        1 => {
            // Compact key space for frequent overwrites and deletes.
            let id = (rng.gen_range(64) as u16).to_be_bytes();
            id.to_vec()
        }
        2 => {
            // Inline boundary key (~160..310 bytes, straddling 256-byte inline threshold).
            let len = 160 + rng.gen_range(150);
            let mut k = vec![b'k'; len];
            let id = (rng.gen_range(40) as u16).to_be_bytes();
            k[len - 2..].copy_from_slice(&id);
            k
        }
        3 => Vec::new(), // Empty key edge case.
        _ => {
            let len = 1 + rng.gen_range(40);
            let mut k = vec![0u8; len];
            rng.fill_bytes(&mut k);
            k
        }
    }
}

fn gen_value(rng: &mut SplitMix64) -> Vec<u8> {
    let len = match rng.gen_range(8) {
        0 => 0,
        1..=4 => 1 + rng.gen_range(256), // inline values
        5 => 257 + rng.gen_range(700),   // overflow values (> 256B)
        6 => PAGE_BYTES,                 // exact 4 KiB packed value
        _ => 32,
    };
    let mut v = vec![0u8; len];
    rng.fill_bytes(&mut v);
    v
}

fn assert_range_scans_match(
    tree: &Tree,
    pages: &Pages,
    oracle: &BTreeMap<Vec<u8>, Vec<u8>>,
    rng: &mut SplitMix64,
) -> Result<()> {
    let limit = 1 + rng.gen_range(24);
    let boundary = match rng.gen_range(3) {
        0 => None,
        1 if !oracle.is_empty() => {
            let idx = rng.gen_range(oracle.len());
            oracle.keys().nth(idx).cloned()
        }
        _ => Some(gen_key(rng)),
    };

    // Forward scan parity.
    let fwd_page = tree.scan(pages, boundary.as_deref(), limit)?;
    let expected_fwd: Vec<(Vec<u8>, Vec<u8>)> = match &boundary {
        None => oracle
            .iter()
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        Some(after) => oracle
            .range((Bound::Excluded(after.clone()), Bound::Unbounded))
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    };
    assert_eq!(fwd_page.entries, expected_fwd);
    let expected_more_fwd = match &boundary {
        None => oracle.len() > limit,
        Some(after) => oracle
            .range((Bound::Excluded(after.clone()), Bound::Unbounded))
            .nth(limit)
            .is_some(),
    };
    assert_eq!(fwd_page.next_cursor.is_some(), expected_more_fwd);
    if expected_more_fwd {
        assert_eq!(
            fwd_page.next_cursor.as_ref(),
            expected_fwd.last().map(|(k, _)| k)
        );
    }

    // Reverse scan parity.
    let rev_page = tree.scan_reverse(pages, boundary.as_deref(), limit)?;
    let expected_rev: Vec<(Vec<u8>, Vec<u8>)> = match &boundary {
        None => oracle
            .iter()
            .rev()
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        Some(before) => oracle
            .range((Bound::Unbounded, Bound::Excluded(before.clone())))
            .rev()
            .take(limit)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    };
    assert_eq!(rev_page.entries, expected_rev);
    let expected_more_rev = match &boundary {
        None => oracle.len() > limit,
        Some(before) => oracle
            .range((Bound::Unbounded, Bound::Excluded(before.clone())))
            .rev()
            .nth(limit)
            .is_some(),
    };
    assert_eq!(rev_page.next_cursor.is_some(), expected_more_rev);
    if expected_more_rev {
        assert_eq!(
            rev_page.next_cursor.as_ref(),
            expected_rev.last().map(|(k, _)| k)
        );
    }
    Ok(())
}

fn assert_full_cursor_matches(
    tree: &Tree,
    pages: &Pages,
    oracle: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Result<()> {
    let mut cursor = tree.cursor(None)?;
    let mut actual = Vec::new();
    while let Some((k, v)) = cursor.next(pages)? {
        actual.push((k, v));
    }
    let expected: Vec<(Vec<u8>, Vec<u8>)> =
        oracle.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    assert_eq!(actual, expected);
    assert_eq!(tree.root().is_none(), oracle.is_empty());
    Ok(())
}

#[test]
fn prop_btree_insert_overwrite_delete_range_scan_and_splits_match_oracle() {
    run_tree_prop(
        "prop_btree_insert_overwrite_delete_range_scan_and_splits_match_oracle",
        10,
        0xB7EE_0001,
        |rng| {
            let mut pages = Pages::default();
            let mut tree = Tree::empty();
            let mut oracle = BTreeMap::<Vec<u8>, Vec<u8>>::new();
            let mut snapshots = Vec::new();

            for step in 0..160usize {
                match rng.gen_range(10) {
                    0..=4 => {
                        // Insert or overwrite.
                        let key = if !oracle.is_empty() && rng.gen_range(3) == 0 {
                            let idx = rng.gen_range(oracle.len());
                            oracle.keys().nth(idx).unwrap().clone()
                        } else {
                            gen_key(rng)
                        };
                        let val = gen_value(rng);
                        tree = tree.insert(&mut pages, &key, &val)?;
                        oracle.insert(key.clone(), val);
                        assert_eq!(tree.get(&pages, &key)?, oracle.get(&key).cloned());
                    }
                    5..=7 => {
                        // Delete existing or missing key.
                        let key = if !oracle.is_empty() && rng.gen_range(3) != 0 {
                            let idx = rng.gen_range(oracle.len());
                            oracle.keys().nth(idx).unwrap().clone()
                        } else {
                            gen_key(rng)
                        };
                        tree = tree.delete(&mut pages, &key)?;
                        oracle.remove(&key);
                        assert_eq!(tree.get(&pages, &key)?, None);
                    }
                    8 => {
                        // Batched sorted mutations (inserts + overwrites + deletes).
                        let batch_size = 1 + rng.gen_range(12);
                        let mut batch_map: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
                        for _ in 0..batch_size {
                            let k = gen_key(rng);
                            let v = if rng.gen_range(3) == 0 {
                                None
                            } else {
                                Some(gen_value(rng))
                            };
                            batch_map.insert(k, v);
                        }
                        let owned: Vec<(Vec<u8>, Option<Vec<u8>>)> =
                            batch_map.into_iter().collect();
                        let mutations: Vec<Mutation<'_>> = owned
                            .iter()
                            .map(|(k, v)| Mutation {
                                key: k.as_slice(),
                                value: v.as_deref(),
                            })
                            .collect();
                        tree = tree.apply_batch(&mut pages, &mutations)?;
                        for (k, v) in &owned {
                            match v {
                                Some(bytes) => {
                                    oracle.insert(k.clone(), bytes.clone());
                                }
                                None => {
                                    oracle.remove(k);
                                }
                            }
                            assert_eq!(tree.get(&pages, k)?, oracle.get(k).cloned());
                        }
                    }
                    _ => {
                        // Point lookup on random existing or missing key.
                        let key = gen_key(rng);
                        assert_eq!(tree.get(&pages, &key)?, oracle.get(&key).cloned());
                    }
                }

                // Operation-by-operation range scan checks (forward & reverse).
                if step.is_multiple_of(4) {
                    assert_range_scans_match(&tree, &pages, &oracle, rng)?;
                }
                if step.is_multiple_of(40) {
                    assert_full_cursor_matches(&tree, &pages, &oracle)?;
                    snapshots.push((tree, oracle.clone()));
                }
            }

            assert_full_cursor_matches(&tree, &pages, &oracle)?;
            // CoW snapshot immutability check across all earlier roots.
            for (snap_tree, snap_oracle) in snapshots {
                assert_full_cursor_matches(&snap_tree, &pages, &snap_oracle)?;
            }
            Ok(())
        },
    );
}

#[test]
fn prop_btree_forced_split_and_collapse_drain_equivalence() {
    run_tree_prop(
        "prop_btree_forced_split_and_collapse_drain_equivalence",
        4,
        0xB7EE_0002,
        |rng| {
            let mut pages = Pages::default();
            let mut tree = Tree::empty();
            let mut oracle = BTreeMap::<Vec<u8>, Vec<u8>>::new();

            // Insert 220 keys with 120-byte values in random order to guarantee multi-level splits.
            let mut keys: Vec<Vec<u8>> = (0u32..220)
                .map(|i| {
                    let mut k = vec![0u8; 48];
                    k[..4].copy_from_slice(&i.to_be_bytes());
                    rng.fill_bytes(&mut k[4..]);
                    k
                })
                .collect();
            rng.shuffle(&mut keys);

            for (idx, k) in keys.iter().enumerate() {
                let mut v = vec![0u8; 120];
                rng.fill_bytes(&mut v);
                tree = tree.insert(&mut pages, k, &v)?;
                oracle.insert(k.clone(), v);
                assert_eq!(tree.get(&pages, k)?, oracle.get(k).cloned());
                if idx.is_multiple_of(25) {
                    assert_range_scans_match(&tree, &pages, &oracle, rng)?;
                }
            }
            assert_full_cursor_matches(&tree, &pages, &oracle)?;

            // Randomize deletion order and drain completely back to an empty root.
            rng.shuffle(&mut keys);
            for (idx, k) in keys.iter().enumerate() {
                tree = tree.delete(&mut pages, k)?;
                oracle.remove(k);
                assert_eq!(tree.get(&pages, k)?, None);
                if idx.is_multiple_of(25) {
                    assert_range_scans_match(&tree, &pages, &oracle, rng)?;
                }
            }
            assert_eq!(tree.root(), None);
            assert_full_cursor_matches(&tree, &pages, &oracle)?;
            Ok(())
        },
    );
}
