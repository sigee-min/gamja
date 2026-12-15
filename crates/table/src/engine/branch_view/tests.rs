use crate::test_support::{create_branch_meta, temp_store};
use branch::{
    View,
    codec::decode_ref,
    keys::{
        OVERLAY_TOMBSTONE, branch_hist_key, branch_meta_key, branch_overlay_key, encode_live_value,
    },
};
use contracts::branch::BranchSelector;
use model::{Error, binary::Magic};
use std::{collections::BTreeMap, time::Duration};

#[test]
fn scan_merged_range_matches_reference_and_supports_early_exit() {
    let (_dir, store) = temp_store("branch_view.img", 32 << 20).unwrap();
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            for i in 1..=8u8 {
                tx.put(
                    format!("u/{i:02}").as_bytes(),
                    format!("base-{i:02}").as_bytes(),
                )?;
            }
            tx.put(b"\x82branch/ignored", b"internal")
        })
        .unwrap();
    let as_of = store.generation().unwrap();
    let parent = create_branch_meta(&store, "parent", None, "t", Some(as_of), 1_000);
    let child = create_branch_meta(&store, "child", Some("parent"), "t", Some(as_of), 1_000);
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(
                &branch_hist_key(b"u/02", as_of)?,
                &encode_live_value(b"stale-hist")?,
            )?;
            tx.put(&branch_hist_key(b"u/02", as_of + 1)?, &[OVERLAY_TOMBSTONE])?;
            tx.put(
                &branch_hist_key(b"u/03", as_of + 1)?,
                &encode_live_value(b"hist-03")?,
            )?;
            tx.put(&branch_hist_key(b"u/07", as_of + 1)?, &[OVERLAY_TOMBSTONE])?;
            tx.put(
                &branch_overlay_key(&parent, b"u/02")?,
                &encode_live_value(b"parent-02")?,
            )?;
            tx.put(
                &branch_overlay_key(&parent, b"u/04")?,
                &encode_live_value(b"parent-04")?,
            )?;
            tx.put(&branch_overlay_key(&parent, b"u/05")?, &[OVERLAY_TOMBSTONE])?;
            tx.put(
                &branch_overlay_key(&parent, b"u/09")?,
                &encode_live_value(b"parent-09")?,
            )?;
            tx.put(&branch_overlay_key(&child, b"u/04")?, &[OVERLAY_TOMBSTONE])?;
            tx.put(
                &branch_overlay_key(&child, b"u/06")?,
                &encode_live_value(b"child-06")?,
            )?;
            tx.put(
                &branch_overlay_key(&child, b"u/07")?,
                &encode_live_value(b"child-07")?,
            )
        })
        .unwrap();

    let snap = store.snapshot().unwrap();
    let view = View::open(
        &snap,
        &BranchSelector {
            branch_name: Some("child".into()),
            as_of_ms: None,
        },
    )
    .unwrap();
    let reference: BTreeMap<Vec<u8>, Vec<u8>> = [
        ("u/01", "base-01"),
        ("u/02", "parent-02"),
        ("u/03", "hist-03"),
        ("u/06", "child-06"),
        ("u/07", "child-07"),
        ("u/08", "base-08"),
        ("u/09", "parent-09"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();

    for (start, end, after, fwd) in [
        (b"u/01".as_slice(), Some(b"u/99".as_slice()), None, true),
        (b"u/01", Some(b"u/99"), Some(b"u/04".as_slice()), true),
        (b"u/01", Some(b"u/99"), None, false),
        (b"u/01", Some(b"u/99"), Some(b"u/06"), false),
    ] {
        let mut got = vec![];
        view.scan_merged_range(&snap, start, end, after, fwd, |k, v| {
            got.push((k.to_vec(), v.to_vec()));
            Ok(true)
        })
        .unwrap();
        let mut exp: Vec<_> = reference
            .iter()
            .filter(|(k, _)| {
                k.as_slice() >= start
                    && end.is_none_or(|e| k.as_slice() < e)
                    && match after {
                        Some(a) if fwd => k.as_slice() > a,
                        Some(a) => k.as_slice() < a,
                        None => true,
                    }
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !fwd {
            exp.reverse();
        }
        assert_eq!(got, exp);
    }
    let (mut fwd, mut rev) = (vec![], vec![]);
    view.scan_merged_range(&snap, b"u/01", Some(b"u/99"), None, true, |k, v| {
        fwd.push((k.to_vec(), v.to_vec()));
        Ok(fwd.len() < 3)
    })
    .unwrap();
    view.scan_merged_range(&snap, b"u/01", Some(b"u/99"), None, false, |k, v| {
        rev.push((k.to_vec(), v.to_vec()));
        Ok(rev.len() < 2)
    })
    .unwrap();
    assert_eq!(
        (
            fwd.len(),
            rev.len(),
            fwd[2].1.as_slice(),
            rev[0].1.as_slice()
        ),
        (3, 2, b"hist-03".as_slice(), b"parent-09".as_slice())
    );
}

#[test]
fn multi_page_zero_copy_merged_scan_and_point_reads_match_reference() {
    let (_dir, store) = temp_store("branch_view_multipage.img", 64 << 20).unwrap();
    // 280 keys spans > 2 full volume::tree::MAX_SCAN (128) pages in both directions.
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            for i in 0..280u16 {
                tx.put(
                    format!("k/{i:04}").as_bytes(),
                    format!("base-{i:04}").as_bytes(),
                )?;
            }
            Ok(())
        })
        .unwrap();
    let as_of = store.generation().unwrap();
    let child = create_branch_meta(&store, "child", None, "t", Some(as_of), 2_000);

    let mut reference: BTreeMap<Vec<u8>, Vec<u8>> = (0..280u16)
        .map(|i| {
            (
                format!("k/{i:04}").into_bytes(),
                format!("base-{i:04}").into_bytes(),
            )
        })
        .collect();

    // Mutate start key (0), page boundary keys (127, 128, 255, 256), tombstones, and new keys.
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            for i in (0..280u16).step_by(7) {
                let k = format!("k/{i:04}").into_bytes();
                let v = format!("child-{i:04}").into_bytes();
                tx.put(&branch_overlay_key(&child, &k)?, &encode_live_value(&v)?)?;
                reference.insert(k, v);
            }
            for i in [1u16, 127, 128, 200, 255, 279] {
                let k = format!("k/{i:04}").into_bytes();
                tx.put(&branch_overlay_key(&child, &k)?, &[OVERLAY_TOMBSTONE])?;
                reference.remove(&k);
            }
            Ok(())
        })
        .unwrap();

    let snap = store.snapshot().unwrap();
    let view = View::open(
        &snap,
        &BranchSelector {
            branch_name: Some("child".into()),
            as_of_ms: None,
        },
    )
    .unwrap();

    // Verify point `get_key` zero-copy Bytes matches reference for live, overlay, and tombstone keys.
    for i in [0u16, 1, 7, 127, 128, 140, 255, 279] {
        let k = format!("k/{i:04}").into_bytes();
        let got = view.get_key(&snap, &k).unwrap();
        assert_eq!(got.as_deref(), reference.get(&k).map(Vec::as_slice));
    }

    // Verify full multi-page forward and reverse scans.
    for forward in [true, false] {
        let mut got = Vec::new();
        view.scan_merged_range(&snap, b"k/0000", Some(b"k/9999"), None, forward, |k, v| {
            got.push((k.to_vec(), v.to_vec()));
            Ok(true)
        })
        .unwrap();
        let mut expected: Vec<(Vec<u8>, Vec<u8>)> = reference
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !forward {
            expected.reverse();
        }
        assert_eq!(got, expected);
    }

    // Verify start-key tombstone suppression when start_inclusive is deleted in overlay.
    let mut from_tombstone = Vec::new();
    view.scan_merged_range(&snap, b"k/0001", Some(b"k/0005"), None, true, |k, v| {
        from_tombstone.push((k.to_vec(), v.to_vec()));
        Ok(true)
    })
    .unwrap();
    assert_eq!(
        from_tombstone,
        vec![
            (b"k/0002".to_vec(), b"base-0002".to_vec()),
            (b"k/0003".to_vec(), b"base-0003".to_vec()),
            (b"k/0004".to_vec(), b"base-0004".to_vec()),
        ]
    );
}

#[test]
fn branch_ref_hardcut_rejects_corrupt_bad_magic_and_legacy_json() {
    let (_dir, store) = temp_store("branch_ref_hardcut.img", 32 << 20).unwrap();
    let bid = create_branch_meta(&store, "exp/hardcut", None, "orders", Some(1), 5_000);
    let mkey = branch_meta_key(&bid);
    let raw = store.get(&mkey).unwrap().expect("stored branch ref frame");
    assert!(raw.starts_with(Magic::BranchRefV2.as_bytes()));
    let parsed = decode_ref(&raw).unwrap();
    assert_eq!(parsed.branch_id, bid);

    let sel = BranchSelector {
        branch_name: Some("exp/hardcut".into()),
        as_of_ms: None,
    };

    // Corrupted payload fails BLAKE3 verification.
    let mut corrupted = raw.to_vec();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0x01;
    store
        .transaction_wait(Duration::from_secs(5), |tx| tx.put(&mkey, &corrupted))
        .unwrap();
    let snap = store.snapshot().unwrap();
    assert!(matches!(View::open(&snap, &sel), Err(Error::Corruption(_))));

    // Bad magic fails closed.
    let mut bad_magic = raw.to_vec();
    bad_magic[..6].copy_from_slice(b"BADMAG");
    store
        .transaction_wait(Duration::from_secs(5), |tx| tx.put(&mkey, &bad_magic))
        .unwrap();
    let snap = store.snapshot().unwrap();
    assert!(matches!(View::open(&snap, &sel), Err(Error::Corruption(_))));

    // Legacy JSON is strictly rejected without fallback.
    let legacy_json = serde_json::to_vec(&parsed).unwrap();
    store
        .transaction_wait(Duration::from_secs(5), |tx| tx.put(&mkey, &legacy_json))
        .unwrap();
    let snap = store.snapshot().unwrap();
    assert!(matches!(View::open(&snap, &sel), Err(Error::Corruption(_))));
}

#[test]
fn activated_table_write_preserves_legacy_until_adoption() -> model::Result<()> {
    use crate::{
        engine::TableEngine,
        test_support::{branch_ctx, simple_schema},
    };
    use branch::codec::{
        decode_ref_v1, decode_ref_with_format, encode_branch_ref, encode_branch_rewrite,
    };
    use contracts::{
        branch::{BranchFrameFormat, BranchOwner},
        table::{AttributeValue, PutItemReq, ReturnValues, TableId},
    };

    let (_dir, store) = temp_store("pending.img", 64 << 20)?;
    let engine = TableEngine::new_for_test(store.clone());
    let schema = simple_schema(TableId(112), "pending", "pk", false);
    engine.create_table(&schema)?;
    let id = create_branch_meta(&store, "legacy", None, &schema.name, None, 1_000);
    let key = branch_meta_key(&id);
    let read = || store.snapshot()?.get(&key)?.ok_or(Error::NotFound);
    let write = |raw: &[u8]| {
        store.commit_kv_ops(
            &[volume::KvOp::Put(&key, raw)],
            volume::DEFAULT_KV_COMMIT_TIMEOUT,
        )
    };
    let meta = decode_ref(&read()?)?;
    write(&encode_branch_ref(&meta, BranchFrameFormat::Gjbr01)?)?;
    let put = |pk: &str| {
        engine.put_item_branch(
            &PutItemReq {
                table_id: schema.id,
                item: BTreeMap::from([("pk".into(), AttributeValue::S(pk.into()))]),
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&branch_ctx(id.as_str(), None)),
        )
    };
    put("first")?;
    let mut legacy = decode_ref_v1(&read()?)?;
    assert_eq!(legacy.overlay_key_count, 1);
    assert_eq!(legacy.owner, None);
    // Model the catalog adoption outside the table engine's dependency boundary.
    legacy.owner = Some(BranchOwner::parse("v1 https://issuer.test root sub alice")?);
    write(&encode_branch_rewrite(
        &legacy,
        BranchFrameFormat::Gjbr01,
        BranchFrameFormat::Gjbr02,
    )?)?;
    put("second")?;
    let (updated, format) = decode_ref_with_format(&read()?)?;
    assert_eq!(format, BranchFrameFormat::Gjbr02);
    assert_eq!(updated.owner, legacy.owner);
    assert_eq!(updated.overlay_key_count, 2);
    Ok(())
}
