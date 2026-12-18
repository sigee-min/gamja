use std::{ops::Bound, sync::Arc};
use volume::kv::{Database, Error, TableDefinition};
use volume::{Limits, Store, device::Group};

const NUMBERS: TableDefinition<u64, u128> = TableDefinition::new("numbers");
const TEXT: TableDefinition<&str, u64> = TableDefinition::new("text");
const BYTES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("bytes");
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
