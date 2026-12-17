use std::{ops::Bound, sync::Arc};
use volume::kv::{Database, Error, TableDefinition, Value};
use volume::{Limits, Store, device::Group};

const NUMBERS: TableDefinition<u64, u128> = TableDefinition::new("numbers");
const TEXT: TableDefinition<&str, u64> = TableDefinition::new("text");
const BYTES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("bytes");
const SMALL: TableDefinition<u32, &str> = TableDefinition::new("small");

fn db_open(root: &std::path::Path, create: bool) -> (Database, Arc<Store>) {
    let p = root.join("volume.img");
    let grp = if create {
        Group::create_image(p, 64 << 20).unwrap()
    } else {
        Group::open(&[p]).unwrap()
    };
    let store = Arc::new(Store::new(grp, Limits::default()).unwrap());
    (Database::raw(store.clone(), b"test").unwrap(), store)
}

fn prefix(ns: &[u8], table: &str, reg: bool) -> Vec<u8> {
    let mut p = b"KV01".to_vec();
    p.extend_from_slice(&(ns.len() as u16).to_be_bytes());
    p.extend_from_slice(ns);
    p.push(u8::from(!reg));
    p.extend_from_slice(&(table.len() as u16).to_be_bytes());
    p.extend_from_slice(table.as_bytes());
    if !reg {
        p.push(0);
    }
    p
}

fn kvt1_reg(k_kind: u8, v_kind: u8, rows: u64, k_name: &[u8], v_name: &[u8]) -> Vec<u8> {
    let mut r = b"KVT1".to_vec();
    r.extend_from_slice(&[k_kind, v_kind, 0, 0]);
    r.extend_from_slice(&rows.to_be_bytes());
    r.extend_from_slice(&(k_name.len() as u16).to_be_bytes());
    r.extend_from_slice(k_name);
    r.extend_from_slice(&(v_name.len() as u16).to_be_bytes());
    r.extend_from_slice(v_name);
    r
}

#[test]
fn tables_atomic_ranges_rollback_schema_and_bounds() {
    let root = tempfile::tempdir().unwrap();
    let (db, store) = db_open(root.path(), true);

    // Atomic multi-table commit, double-open rejection, numeric order, reopen durability.
    let w = db.begin_write().unwrap();
    {
        let (mut nums, mut txt) = (w.open_table(NUMBERS).unwrap(), w.open_table(TEXT).unwrap());
        assert!(w.open_table(NUMBERS).is_err());
        for k in [u64::MAX, 65536, 256, 0, 255, 65535, 1, 2] {
            nums.insert(k, k as u128 + 17).unwrap();
        }
        txt.insert("ready", 42).unwrap();
        assert_eq!((nums.len().unwrap(), txt.len().unwrap()), (8, 1));
        let keys: Vec<_> = nums
            .range(1..=65536)
            .unwrap()
            .map(|r| r.unwrap().0.value())
            .collect();
        assert_eq!(keys, [1, 2, 255, 256, 65535, 65536]);
    }
    w.commit().unwrap();

    let rd = db.begin_read().unwrap();
    let nums = rd.open_table(NUMBERS).unwrap();
    assert_eq!(nums.len().unwrap(), 8);
    let mut rng = nums
        .range((Bound::Included(1), Bound::Excluded(u64::MAX)))
        .unwrap();
    assert_eq!(rng.next().unwrap().unwrap().0.value(), 1);
    assert_eq!(rng.next_back().unwrap().unwrap().0.value(), 65536);
    assert_eq!(rng.next().unwrap().unwrap().0.value(), 2);
    assert_eq!(rng.next_back().unwrap().unwrap().0.value(), 65535);
    assert_eq!(
        rng.map(|r| r.unwrap().0.value()).collect::<Vec<_>>(),
        [255, 256]
    );
    assert_eq!(
        rd.open_table(TEXT)
            .unwrap()
            .get("ready")
            .unwrap()
            .unwrap()
            .value(),
        42
    );
    drop((nums, rd, db, store));

    let (db, _store) = db_open(root.path(), false);
    let rd = db.begin_read().unwrap();
    assert_eq!(rd.open_table(NUMBERS).unwrap().len().unwrap(), 8);
    assert_eq!(
        rd.open_table(NUMBERS)
            .unwrap()
            .get(u64::MAX)
            .unwrap()
            .unwrap()
            .value(),
        u64::MAX as u128 + 17
    );
    drop(rd);

    // Rollback, snapshot visibility, row counts, and schema checks.
    let w = db.begin_write().unwrap();
    w.open_table(TEXT).unwrap().insert("stable", 1).unwrap();
    w.commit().unwrap();
    let old = db.begin_read().unwrap();
    {
        let w = db.begin_write().unwrap();
        let mut t = w.open_table(TEXT).unwrap();
        t.insert("stable", 2).unwrap();
        t.insert("discarded", 3).unwrap();
        assert_eq!(t.len().unwrap(), 3);
    }
    assert_eq!(
        db.begin_read()
            .unwrap()
            .open_table(TEXT)
            .unwrap()
            .len()
            .unwrap(),
        2
    );
    {
        let w = db.begin_write().unwrap();
        let mut t = w.open_table(TEXT).unwrap();
        assert_eq!(t.insert("stable", 4).unwrap().unwrap().value(), 1);
        assert!(t.remove("missing").unwrap().is_none());
        t.insert("new", 5).unwrap();
        assert_eq!(t.remove("stable").unwrap().unwrap().value(), 4);
        assert_eq!(t.len().unwrap(), 2);
        drop(t);
        w.commit().unwrap();
    }
    assert_eq!(
        old.open_table(TEXT)
            .unwrap()
            .get("stable")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    let cur = db.begin_read().unwrap();
    let t = cur.open_table(TEXT).unwrap();
    assert!(
        t.get("stable").unwrap().is_none()
            && t.get("new").unwrap().unwrap().value() == 5
            && t.len().unwrap() == 2
    );
    const WRONG: TableDefinition<&str, u32> = TableDefinition::new("text");
    const MISSING: TableDefinition<u64, u64> = TableDefinition::new("missing");
    assert!(matches!(cur.open_table(WRONG), Err(Error::Corruption(_))));
    assert!(matches!(cur.open_table(MISSING), Err(Error::Corruption(_))));
    drop((t, cur, old));

    // Binary/empty keys, all 4 Bound combinations, and reverse iteration.
    let keys: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        vec![0, 0],
        vec![0, 255],
        vec![1],
        vec![255],
        vec![255, 0],
    ];
    let w = db.begin_write().unwrap();
    {
        let mut b = w.open_table(BYTES).unwrap();
        for k in &keys {
            b.insert(k.as_slice(), k.as_slice()).unwrap();
        }
    }
    w.commit().unwrap();
    let rd = db.begin_read().unwrap();
    let b = rd.open_table(BYTES).unwrap();
    assert_eq!(
        b.iter()
            .unwrap()
            .map(|r| r.unwrap().0.value().to_vec())
            .collect::<Vec<_>>(),
        keys
    );
    assert_eq!(
        b.iter()
            .unwrap()
            .rev()
            .map(|r| r.unwrap().0.value().to_vec())
            .collect::<Vec<_>>(),
        keys.iter().rev().cloned().collect::<Vec<_>>()
    );
    let (lo, hi) = (&[0][..], &[255][..]);
    for li in [false, true] {
        for ui in [false, true] {
            let lb = if li {
                Bound::Included(lo)
            } else {
                Bound::Excluded(lo)
            };
            let ub = if ui {
                Bound::Included(hi)
            } else {
                Bound::Excluded(hi)
            };
            let act: Vec<_> = b
                .range::<&[u8]>((lb, ub))
                .unwrap()
                .map(|r| r.unwrap().0.value().to_vec())
                .collect();
            let exp: Vec<_> = keys
                .iter()
                .filter(|k| {
                    (if li {
                        k.as_slice() >= lo
                    } else {
                        k.as_slice() > lo
                    }) && (if ui {
                        k.as_slice() <= hi
                    } else {
                        k.as_slice() < hi
                    })
                })
                .cloned()
                .collect();
            assert_eq!(act, exp);
        }
    }
    let empty: &[u8] = &[];
    let mut exact = b
        .range::<&[u8]>((Bound::Included(empty), Bound::Included(empty)))
        .unwrap();
    assert_eq!(exact.next_back().unwrap().unwrap().0.value(), empty);
    assert!(exact.next().is_none());
}

#[test]
fn kvt1_registry_wire_codec_and_budget_guards() {
    assert_eq!(
        [
            u32::type_name().name(),
            u64::type_name().name(),
            u128::type_name().name(),
            <&str>::type_name().name(),
            <&[u8]>::type_name().name()
        ],
        ["u32", "u64", "u128", "&str", "&[u8]"]
    );

    let root = tempfile::tempdir().unwrap();
    let (db, store) = db_open(root.path(), true);
    let tx = db.begin_write().unwrap();
    tx.open_table(NUMBERS)
        .unwrap()
        .insert(
            0x0102_0304_0506_0708,
            0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00,
        )
        .unwrap();
    tx.open_table(SMALL)
        .unwrap()
        .insert(0x0a0b_0c0d, "hello")
        .unwrap();
    tx.open_table(BYTES)
        .unwrap()
        .insert(&b"\x00\xff"[..], &b"raw"[..])
        .unwrap();
    tx.commit().unwrap();

    assert_eq!(
        store
            .get(&prefix(b"test", "numbers", true))
            .unwrap()
            .unwrap()
            .as_slice(),
        kvt1_reg(1, 2, 1, b"u64", b"u128").as_slice()
    );
    let mut rk = prefix(b"test", "numbers", false);
    rk.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    assert_eq!(
        store.get(&rk).unwrap().unwrap().as_slice(),
        &0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128.to_le_bytes()
    );
    assert_eq!(
        store
            .get(&prefix(b"test", "small", true))
            .unwrap()
            .unwrap()
            .as_slice(),
        kvt1_reg(5, 4, 1, b"u32", b"&str").as_slice()
    );

    // Pre-existing raw KVT1 table decodes cleanly.
    const PRE: TableDefinition<&[u8], u32> = TableDefinition::new("preexisting");
    let mut pk = prefix(b"test", "preexisting", false);
    pk.extend_from_slice(b"k");
    store
        .transaction(|tx| {
            tx.put(
                &prefix(b"test", "preexisting", true),
                &kvt1_reg(3, 5, 1, b"&[u8]", b"u32"),
            )?;
            tx.put(&pk, &0x1234_5678u32.to_le_bytes())
        })
        .unwrap();
    {
        let rd = db.begin_read().unwrap();
        assert_eq!(
            rd.open_table(SMALL)
                .unwrap()
                .get(0x0a0b_0c0d)
                .unwrap()
                .unwrap()
                .value(),
            "hello"
        );
        let pre = rd.open_table(PRE).unwrap();
        assert_eq!(
            (
                pre.len().unwrap(),
                pre.get(&b"k"[..]).unwrap().unwrap().value()
            ),
            (1, 0x1234_5678)
        );
    }

    // Length-delimited namespaces cannot alias; reserved blob keys excluded.
    let (left, right) = (
        Database::raw(store.clone(), b"a").unwrap(),
        Database::raw(store.clone(), b"ab").unwrap(),
    );
    const LEFT: TableDefinition<&str, u64> = TableDefinition::new("bc");
    const RIGHT: TableDefinition<&str, u64> = TableDefinition::new("c");
    for (d, t, v) in [(&left, LEFT, 1), (&right, RIGHT, 2)] {
        let tx = d.begin_write().unwrap();
        tx.open_table(t).unwrap().insert("same", v).unwrap();
        tx.commit().unwrap();
    }
    store
        .transaction(|tx| tx.put(b"\x80pool/blob/v1/example", b"reserved"))
        .unwrap();
    assert_eq!(
        left.begin_read()
            .unwrap()
            .open_table(LEFT)
            .unwrap()
            .get("same")
            .unwrap()
            .unwrap()
            .value(),
        1
    );
    assert_eq!(
        right
            .begin_read()
            .unwrap()
            .open_table(RIGHT)
            .unwrap()
            .get("same")
            .unwrap()
            .unwrap()
            .value(),
        2
    );
    assert_eq!(
        left.begin_read()
            .unwrap()
            .open_table(LEFT)
            .unwrap()
            .iter()
            .unwrap()
            .count(),
        1
    );

    // Corrupt value & registry fail closed.
    store.transaction(|tx| tx.put(&rk, b"bad")).unwrap();
    {
        let rd = db.begin_read().unwrap();
        let t = rd.open_table(NUMBERS).unwrap();
        assert!(matches!(
            t.get(0x0102_0304_0506_0708),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            t.iter().unwrap().next().unwrap(),
            Err(Error::Corruption(_))
        ));
    }
    store
        .transaction(|tx| tx.put(&prefix(b"test", "numbers", true), b"unknown-schema"))
        .unwrap();
    assert!(matches!(
        db.begin_read().unwrap().open_table(NUMBERS),
        Err(Error::Corruption(_))
    ));

    // Retained value & range guards keep budget charges until dropped.
    let grp = Group::create_image(root.path().join("raw.img"), 64 << 20).unwrap();
    let lim = Limits {
        memory_bytes: 8 << 20,
        cache_bytes: 64 << 10,
        max_result_bytes: 4 << 20,
        ..Default::default()
    };
    let st = Arc::new(Store::new(grp, lim).unwrap());
    let bdb = Database::raw(st.clone(), b"budget").unwrap();
    let tx = bdb.begin_write().unwrap();
    tx.open_table(BYTES)
        .unwrap()
        .insert(&b"key"[..], vec![7u8; 60_000].as_slice())
        .unwrap();
    tx.commit().unwrap();
    let rd = bdb.begin_read().unwrap();
    let tbl = rd.open_table(BYTES).unwrap();
    let base = st.budget_stats().used_bytes;
    let mut vals = Vec::new();
    let mut denied = false;
    for _ in 0..256 {
        match tbl.get(&b"key"[..]) {
            Ok(Some(v)) => vals.push(v),
            Err(Error::ResourceExhausted(_)) => {
                denied = true;
                break;
            }
            _ => panic!("unexpected get"),
        }
    }
    let ret = st.budget_stats().used_bytes;
    assert!(denied && ret > base + 60_000);
    drop(vals);
    assert!(
        st.budget_stats().used_bytes < ret
            && tbl.get(&b"key"[..]).unwrap().unwrap().value().len() == 60_000
    );

    let mut rngs = Vec::new();
    denied = false;
    for _ in 0..256 {
        match tbl.iter().and_then(|mut r| r.next().unwrap()) {
            Ok(p) => rngs.push(p),
            Err(Error::ResourceExhausted(_)) => {
                denied = true;
                break;
            }
            _ => panic!("unexpected range"),
        }
    }
    let ret = st.budget_stats().used_bytes;
    drop(rngs);
    assert!(denied && st.budget_stats().used_bytes < ret);
}

#[test]
fn sharded_multi_table_commits_scale_with_exact_row_counts_and_zero_copy_get_with() {
    const TABLE_A: TableDefinition<u64, u64> = TableDefinition::new("sharded_a");
    const TABLE_B: TableDefinition<u64, &str> = TableDefinition::new("sharded_b");

    let root = tempfile::tempdir().unwrap();
    let (db, store) = db_open(root.path(), true);
    let db = Arc::new(db);

    // Run 8 concurrent sharded writers across both shared and disjoint tables.
    std::thread::scope(|s| {
        for shard in 0..8u64 {
            let db = Arc::clone(&db);
            s.spawn(move || {
                for i in 0..16u64 {
                    let key = shard * 100 + i;
                    let tx = db.begin_write_for(shard).unwrap();
                    if shard % 2 == 0 {
                        tx.open_table(TABLE_A)
                            .unwrap()
                            .insert(key, key * 3)
                            .unwrap();
                    } else {
                        let val = format!("v-{key}");
                        tx.open_table(TABLE_B)
                            .unwrap()
                            .insert(key, val.as_str())
                            .unwrap();
                    }
                    // Also concurrently mutate TABLE_A from all 8 shards to verify per-shard deltas.
                    tx.open_table(TABLE_A)
                        .unwrap()
                        .insert(10_000 + key, key)
                        .unwrap();
                    tx.commit().unwrap();
                }
            });
        }
    });

    // Verify exact row counts and zero-copy `ReadOnlyTable::get_with` across all shards.
    let rd = db.begin_read().unwrap();
    let ta = rd.open_table(TABLE_A).unwrap();
    let tb = rd.open_table(TABLE_B).unwrap();
    assert_eq!(ta.len().unwrap(), 4 * 16 + 8 * 16);
    assert_eq!(tb.len().unwrap(), 4 * 16);
    assert_eq!(ta.get_with(200, |v| Ok(v + 1)).unwrap(), Some(601));
    assert_eq!(
        tb.get_with(105, |s| Ok(s.to_owned())).unwrap().as_deref(),
        Some("v-105")
    );
    assert_eq!(tb.get_with(999_999, |s| Ok(s.len())).unwrap(), None);
    drop((ta, tb, rd));

    // Delete every row via sharded writers and assert Exact Zero Residual (0 rows and 0 delta keys).
    for shard in 0..8u64 {
        let tx = db.begin_write_for(shard).unwrap();
        let mut ta = tx.open_table(TABLE_A).unwrap();
        let mut tb = tx.open_table(TABLE_B).unwrap();
        for i in 0..16u64 {
            let key = shard * 100 + i;
            if shard % 2 == 0 {
                assert!(ta.remove(key).unwrap().is_some());
            } else {
                assert!(tb.remove(key).unwrap().is_some());
            }
            assert!(ta.remove(10_000 + key).unwrap().is_some());
        }
        drop((ta, tb));
        tx.commit().unwrap();
    }

    let rd = db.begin_read().unwrap();
    assert_eq!(rd.open_table(TABLE_A).unwrap().len().unwrap(), 0);
    assert_eq!(rd.open_table(TABLE_B).unwrap().len().unwrap(), 0);
    drop(rd);

    // Reopen from disk and confirm row counts survive restart with zero leftover delta keys.
    drop((db, store));
    let (db2, store2) = db_open(root.path(), false);
    let rd2 = db2.begin_read().unwrap();
    assert_eq!(rd2.open_table(TABLE_A).unwrap().len().unwrap(), 0);
    assert_eq!(rd2.open_table(TABLE_B).unwrap().len().unwrap(), 0);
    let snap2 = store2.snapshot().unwrap();
    let mut delta_prefix = b"KV01".to_vec();
    delta_prefix.extend_from_slice(&(4u16).to_be_bytes());
    delta_prefix.extend_from_slice(b"test");
    delta_prefix.push(2);
    let leftover_deltas: Vec<_> = snap2
        .scan_prefix_iter(&delta_prefix, 64)
        .collect::<volume::kv::Result<Vec<_>>>()
        .unwrap();
    assert!(
        leftover_deltas.is_empty(),
        "expected 0 leftover shard delta keys after full delete, got {}",
        leftover_deltas.len()
    );
}
