#![forbid(unsafe_code)]

use crate::{ErasureCodec, ReedSolomon};
use model::{Error, STRIPE_CHUNK_BYTES};

pub(crate) fn det_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut s = (seed ^ 0x9E37_79B9_7F4A_7C15).max(1);
    let mut out = vec![0u8; len];
    for c in out.chunks_mut(8) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        let b = s.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        c.copy_from_slice(&b[..c.len()]);
    }
    out
}

fn encode_all<C: ErasureCodec>(c: &C, len: usize, seed: u64) -> Vec<Vec<u8>> {
    let mut all: Vec<Vec<u8>> = (0..c.data_shards())
        .map(|i| det_bytes(seed + i as u64 + 1, len))
        .collect();
    let mut p: Vec<Vec<u8>> = (0..c.parity_shards()).map(|_| vec![0u8; len]).collect();
    c.encode_with_workers(&all, &mut p, None).unwrap();
    all.extend(p);
    all
}

fn for_each_combo(
    n: usize,
    r: usize,
    start: usize,
    cur: &mut Vec<usize>,
    f: &mut impl FnMut(&[usize]),
) {
    if cur.len() == r {
        f(cur);
        return;
    }
    for i in start..=(n - (r - cur.len())) {
        cur.push(i);
        for_each_combo(n, r, i + 1, cur, f);
        cur.pop();
    }
}

#[test]
fn rs_combinations_pure_xor_and_fail_closed() {
    for (k, m) in [(0, 1), (1, 0), (255, 1)] {
        assert!(matches!(
            ReedSolomon::new(k, m),
            Err(Error::InvalidArgument(_))
        ));
    }
    assert!(ReedSolomon::new(254, 1).is_ok());

    for (k, m, len) in [(2, 1, 1029), (4, 2, 1537), (10, 4, 257)] {
        let rs = ReedSolomon::new(k, m).unwrap();
        assert!(rs.parity_row(0).iter().all(|&c| c == 1));
        let orig = encode_all(&rs, len, (k as u64) * 100 + m as u64);
        let total = rs.total_shards();
        let (mut cur, mut count) = (Vec::new(), 0usize);
        for num in 1..=m {
            for_each_combo(total, num, 0, &mut cur, &mut |miss| {
                let mut present = vec![true; total];
                let mut shards = orig.clone();
                for &i in miss {
                    present[i] = false;
                    shards[i].fill(0xAA);
                }
                let plan = rs.plan_reconstruct(&present).unwrap();
                if miss.len() == 1 && miss[0] < k {
                    assert!(plan.is_pure_xor());
                }
                rs.reconstruct_with_plan(&plan, &mut shards).unwrap();
                assert_eq!(shards, orig);
                count += 1;
            });
        }
        assert!(count > 0);
        let mut p_head = vec![true; total];
        p_head[..=m].fill(false);
        assert!(matches!(
            rs.plan_reconstruct(&p_head),
            Err(Error::Corruption(_))
        ));
        let mut p_tail = vec![true; total];
        p_tail[total - m - 1..].fill(false);
        assert!(matches!(
            rs.plan_reconstruct(&p_tail),
            Err(Error::Corruption(_))
        ));
    }

    let rs21 = ReedSolomon::new(2, 1).unwrap();
    assert!(
        rs21.plan_reconstruct(&[true, true, false])
            .unwrap()
            .is_pure_xor()
    );
    let rs42 = ReedSolomon::new(4, 2).unwrap();
    let mut z = encode_all(&rs42, 0, 1);
    let z_plan = rs42
        .plan_reconstruct(&[false, true, true, false, true, true])
        .unwrap();
    rs42.reconstruct_with_plan(&z_plan, &mut z).unwrap();
    assert!(z.iter().all(Vec::is_empty));
    let orig = encode_all(&rs42, STRIPE_CHUNK_BYTES + 313, 42);
    let mut big = orig.clone();
    big[1].fill(0);
    big[4].fill(0);
    let big_plan = rs42
        .plan_reconstruct(&[true, false, true, true, false, true])
        .unwrap();
    rs42.reconstruct_with_plan(&big_plan, &mut big).unwrap();
    assert_eq!(big, orig);
}

#[test]
fn galois_invert_and_select_contract() {
    use crate::galois::{gf_mul, invert_square, select_and_invert_rows};
    assert_eq!(invert_square(vec![], 0), Some(vec![]));
    for (m, n) in [
        (vec![1, 2, 3], 2),
        (vec![0], 1),
        (vec![1, 2, 1, 2], 2),
        (vec![], usize::MAX),
    ] {
        assert_eq!(invert_square(m, n), None);
    }
    let m = vec![0, 2, 3, 5];
    let inv = invert_square(m.clone(), 2).unwrap();
    for r in 0..2 {
        for c in 0..2 {
            assert_eq!(
                gf_mul(m[r * 2], inv[c]) ^ gf_mul(m[r * 2 + 1], inv[2 + c]),
                u8::from(r == c)
            );
        }
    }
    assert_eq!(select_and_invert_rows(&[], 0), Some((vec![], vec![])));
    assert_eq!(select_and_invert_rows(&[vec![1]], 2), None);
    assert_eq!(select_and_invert_rows(&[vec![1], vec![1, 2]], 2), None);
    let rows = vec![vec![0, 2], vec![0, 4], vec![3, 5], vec![1, 1]];
    assert_eq!(select_and_invert_rows(&rows, 2), Some((vec![0, 2], inv)));
}
