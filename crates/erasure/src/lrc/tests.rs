#![forbid(unsafe_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use super::*;
use crate::{encode_verified, reconstruct_verified};

/// Local zero-dependency SplitMix64 PRNG (erasure sits below contracts in the Cargo DAG).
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

fn run_lrc_prop(
    name: &str,
    cases: usize,
    default_seed: u64,
    mut body: impl FnMut(&mut SplitMix64),
) {
    let (seed, mut master) = SplitMix64::from_env(default_seed);
    for case in 0..cases {
        let mut rng = SplitMix64(master.next_u64());
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| body(&mut rng))) {
            let msg = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "panic".to_owned());
            panic!(
                "[prop:{name}] failed on case {case}/{cases} with GAMJA_PROP_SEED=0x{seed:016x} \
                 (reproduce: GAMJA_PROP_SEED=0x{seed:016x} cargo test -p erasure {name}): {msg}"
            );
        }
    }
}

fn test_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        let bytes = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
    out
}

#[test]
fn lrc_parallel_encode_local_and_plan_match_serial_bit_exact() {
    let lrc = LocalReconstructionCode::new(6, 2, 2).unwrap();
    for &shard_len in &[
        64 * 1024 - 1,
        256 * 1024 - 1,
        256 * 1024,
        300 * 1024 + 137,
        400 * 1024 + 137,
        512 * 1024 + 1,
        640 * 1024 + 17,
    ] {
        let data: Vec<Vec<u8>> = (0..lrc.data_shards())
            .map(|i| test_bytes(0x4C52_4300 + i as u64, shard_len))
            .collect();
        let mut par_parity = vec![vec![0u8; shard_len]; lrc.parity_shards()];
        let mut ser_parity = vec![vec![0u8; shard_len]; lrc.parity_shards()];
        lrc.encode(&data, &mut par_parity).unwrap();
        lrc.encode_with_workers(&data, &mut ser_parity, 1).unwrap();
        assert_eq!(par_parity, ser_parity);

        let mut all_shards = data;
        all_shards.extend(par_parity);

        // Local single-shard XOR repair parallel vs serial.
        let peer_indices = lrc.local_repair_inputs(2).unwrap();
        let peers: Vec<&[u8]> = peer_indices
            .iter()
            .map(|&idx| all_shards[idx].as_slice())
            .collect();
        let mut par_local = vec![0u8; shard_len];
        let mut ser_local = vec![0u8; shard_len];
        lrc.reconstruct_local(2, &peers, &mut par_local).unwrap();
        lrc.reconstruct_local_serial(2, &peers, &mut ser_local)
            .unwrap();
        assert_eq!(par_local, all_shards[2]);
        assert_eq!(par_local, ser_local);

        // Multi-shard matrix + local-peel + parity recovery parallel vs serial.
        let mut present = vec![true; lrc.total_shards()];
        present[0] = false;
        present[3] = false;
        present[6] = false;
        present[8] = false;
        let plan = lrc.plan_reconstruct(&present).unwrap();
        let mut par_shards = all_shards.clone();
        let mut ser_shards = all_shards;
        for &idx in &[0usize, 3, 6, 8] {
            par_shards[idx].fill(0x3C);
            ser_shards[idx].fill(0x3C);
        }
        lrc.reconstruct_with_plan(&plan, &mut par_shards).unwrap();
        lrc.reconstruct_with_plan_workers(&plan, &mut ser_shards, 1)
            .unwrap();
        assert_eq!(par_shards, ser_shards);
    }
}

#[test]
fn prop_lrc_random_geometries_multi_shard_recovery_and_unrecoverable_rejection() {
    const GEOMS: &[(usize, usize, usize)] = &[
        (4, 2, 2),
        (6, 2, 2),
        (6, 3, 2),
        (8, 2, 2),
        (8, 4, 2),
        (9, 3, 3),
        (10, 2, 3),
        (12, 3, 2),
    ];
    const LENS: &[usize] = &[0, 1, 7, 15, 16, 31, 32, 63, 64, 137, 1025, 4096];

    run_lrc_prop(
        "prop_lrc_random_geometries_multi_shard_recovery_and_unrecoverable_rejection",
        100,
        0x4C52_C001,
        |rng| {
            let &(k, l, r) = &GEOMS[rng.gen_range(GEOMS.len())];
            let shard_len = LENS[rng.gen_range(LENS.len())];
            let lrc = LocalReconstructionCode::new(k, l, r).unwrap();
            let total = lrc.total_shards();

            let data: Vec<Vec<u8>> = (0..k)
                .map(|_| {
                    let mut buf = vec![0u8; shard_len];
                    rng.fill_bytes(&mut buf);
                    buf
                })
                .collect();
            let mut parity = vec![vec![0u8; shard_len]; l + r];
            lrc.encode(&data, &mut parity).unwrap();

            let mut original = data;
            original.extend(parity);

            // 1. Single-shard local XOR repair for any data or local-parity shard.
            let target = rng.gen_range(k + l);
            let peer_indices = lrc.local_repair_inputs(target).unwrap();
            assert_eq!(peer_indices.len(), lrc.group_size());
            let peers: Vec<&[u8]> = peer_indices
                .iter()
                .map(|&i| original[i].as_slice())
                .collect();
            let mut repaired = vec![0xA5u8; shard_len];
            lrc.reconstruct_local(target, &peers, &mut repaired)
                .unwrap();
            assert_eq!(repaired, original[target]);

            let mut single_present = vec![true; total];
            single_present[target] = false;
            let single_plan = lrc.plan_reconstruct(&single_present).unwrap();
            assert!(single_plan.is_local_only());
            assert_eq!(single_plan.shards_read().len(), lrc.group_size());

            // 2. Guaranteed-recoverable pattern: 1 data shard lost in EVERY local group.
            let mut per_group_present = vec![true; total];
            let mut working = original.clone();
            for grp in 0..l {
                let idx = grp * lrc.group_size() + rng.gen_range(lrc.group_size());
                per_group_present[idx] = false;
                rng.fill_bytes(&mut working[idx]);
            }
            let plan = lrc.plan_reconstruct(&per_group_present).unwrap();
            assert!(plan.is_local_only());
            lrc.reconstruct_with_plan(&plan, &mut working).unwrap();
            assert_eq!(working, original);

            // 3. Guaranteed-recoverable pattern: any r arbitrary erasures across all shards.
            let mut order: Vec<usize> = (0..total).collect();
            rng.shuffle(&mut order);
            let mut r_present = vec![true; total];
            let mut r_work = original.clone();
            for &idx in &order[..r] {
                r_present[idx] = false;
                rng.fill_bytes(&mut r_work[idx]);
            }
            lrc.reconstruct(&mut r_work, &r_present).unwrap();
            assert_eq!(r_work, original);

            // 4. Random erasure mask soundness: if planner accepts, reconstruction MUST be bit-exact;
            //    if planner rejects, it MUST return Error::Corruption.
            for _ in 0..4 {
                let drop_count = 1 + rng.gen_range(total.min(l + r + 3));
                rng.shuffle(&mut order);
                let mut mask = vec![true; total];
                let mut work = original.clone();
                for &idx in &order[..drop_count] {
                    mask[idx] = false;
                    rng.fill_bytes(&mut work[idx]);
                }
                match lrc.plan_reconstruct(&mask) {
                    Ok(plan) => {
                        lrc.reconstruct_with_plan(&plan, &mut work).unwrap();
                        assert_eq!(work, original);
                    }
                    Err(err) => {
                        assert!(matches!(err, Error::Corruption(_)));
                    }
                }
            }

            // 5. Guaranteed-unrecoverable pattern: erasing > l + r shards always fails closed.
            let mut over_present = vec![true; total];
            rng.shuffle(&mut order);
            for &idx in &order[..(l + r + 1).min(total)] {
                over_present[idx] = false;
            }
            assert!(matches!(
                lrc.plan_reconstruct(&over_present),
                Err(Error::Corruption(_))
            ));
        },
    );
}

#[test]
fn prop_lrc_bit_corruption_detection_and_self_healing() {
    const GEOMS: &[(usize, usize, usize)] = &[(4, 2, 2), (6, 2, 2), (8, 2, 2), (9, 3, 2)];

    run_lrc_prop(
        "prop_lrc_bit_corruption_detection_and_self_healing",
        80,
        0x4C52_C002,
        |rng| {
            let &(k, l, r) = &GEOMS[rng.gen_range(GEOMS.len())];
            let shard_len = 1 + rng.gen_range(2048);
            let lrc = LocalReconstructionCode::new(k, l, r).unwrap();
            let total = lrc.total_shards();

            let data: Vec<Vec<u8>> = (0..k)
                .map(|_| {
                    let mut buf = vec![0u8; shard_len];
                    rng.fill_bytes(&mut buf);
                    buf
                })
                .collect();
            let mut parity = vec![vec![0u8; shard_len]; l + r];
            let hashes = encode_verified(&lrc, &data, &mut parity).unwrap();

            let mut original = data;
            original.extend(parity);

            // 1. Silent bit-flips in up to r shards are detected, demoted, and self-healed.
            let mut order: Vec<usize> = (0..total).collect();
            rng.shuffle(&mut order);
            let corrupt_count = 1 + rng.gen_range(r);
            let mut expected_corrupt: Vec<usize> = order[..corrupt_count].to_vec();
            expected_corrupt.sort_unstable();

            let mut work = original.clone();
            for &idx in &expected_corrupt {
                let byte_pos = rng.gen_range(shard_len);
                work[idx][byte_pos] ^= 1u8 << rng.gen_range(8);
            }
            let present = vec![true; total];
            let report = reconstruct_verified(&lrc, &mut work, &present, &hashes).unwrap();
            assert_eq!(report.corrupted_shards, expected_corrupt);
            assert_eq!(report.reconstructed_shards, expected_corrupt);
            assert_eq!(work, original);

            // 2. Local verified repair detects a single bit-flip in a local peer shard.
            let target = rng.gen_range(k + l);
            let peer_indices = lrc.local_repair_inputs(target).unwrap();
            let mut peer_bufs: Vec<Vec<u8>> =
                peer_indices.iter().map(|&i| original[i].clone()).collect();
            let bad_peer = rng.gen_range(peer_bufs.len());
            let byte_pos = rng.gen_range(shard_len);
            peer_bufs[bad_peer][byte_pos] ^= 1u8 << rng.gen_range(8);
            let mut dst = vec![0u8; shard_len];
            assert!(matches!(
                lrc.reconstruct_local_verified(target, &peer_bufs, &mut dst, &hashes),
                Err(Error::Corruption(_))
            ));

            // 3. Too many silent bit-flips (> l + r) fail closed with Error::Corruption.
            let mut too_many = original.clone();
            rng.shuffle(&mut order);
            for &idx in &order[..(l + r + 1).min(total)] {
                let byte_pos = rng.gen_range(shard_len);
                too_many[idx][byte_pos] ^= 1u8 << rng.gen_range(8);
            }
            assert!(matches!(
                reconstruct_verified(&lrc, &mut too_many, &present, &hashes),
                Err(Error::Corruption(_))
            ));
        },
    );
}
