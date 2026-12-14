use super::*;
use contracts::branch::{
    AsOfPoint, BranchId, BranchRef, BranchScope, BranchSelector, BranchStatus,
};
use model::Error;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

fn temp_store(name: &str, size_bytes: u64) -> (tempfile::TempDir, Arc<Store>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let group = Group::create_image(dir.path().join(name), size_bytes).expect("create image");
    let store = Arc::new(Store::new(group, Limits::default()).expect("open store"));
    (dir, store)
}

fn put_branch_meta(
    store: &Store,
    name: &str,
    parent: Option<&str>,
    base_gen: u64,
    status: BranchStatus,
) -> BranchId {
    let bid = BranchId::parse(name).expect("branch id");
    let parent_branch = parent.map(|p| BranchId::parse(p).expect("parent id"));
    let meta = BranchRef {
        branch_id: bid.clone(),
        parent_branch,
        scope: BranchScope::Table("orders".into()),
        base_generation: base_gen,
        base_timestamp_ms: 1_000,
        created_at_ms: 1_000,
        overlay_key_count: 0,
        status,
        owner: None,
    };
    let encoded = codec::encode_ref(&meta).expect("encode branch ref");
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(&keys::branch_meta_key(&bid), &encoded)
        })
        .expect("put branch meta");
    bid
}

#[test]
fn merge_progress_codec_contract_and_key_classification() {
    let key = keys::branch_merge_key("merge-001").unwrap();
    assert!(keys::is_internal_branch_key(&key));
    let sample = codec::MergeProgress {
        merge_id: "merge-001".to_owned(),
        source_branch: BranchId::parse("exp/v2").unwrap(),
        target_branch: BranchId::main(),
        strategy: contracts::branch::MergeStrategy::PreferBranch,
        next_cursor: Some(b"\x82obj/1/hello.txt".to_vec()),
        applied: 42,
        skipped: 3,
        completed: false,
        committed_generation: Some(99),
        merged_at_ms: 1_700_000_000_000,
    };
    model::binary::contract::assert_codec_contract(
        &sample,
        codec::encode_merge_progress,
        codec::decode_merge_progress,
    );
    model::binary::contract::assert_rejects_legacy_json(codec::decode_merge_progress);
}

#[test]
fn merge_progress_rejects_replayed_steps_after_decode() -> model::Result<()> {
    use contracts::branch::{ApplyReport, MergeCtx, MergeStrategy};
    let mut ctx = MergeCtx {
        merge_id: "merge-replay".into(),
        source_branch: BranchId::parse("experiment")?,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::PreferMain,
        now_ms: 1,
        cursor: vec![],
    };
    let mut progress = codec::MergeProgress {
        merge_id: ctx.merge_id.clone(),
        source_branch: ctx.source_branch.clone(),
        target_branch: ctx.target_branch.clone(),
        strategy: ctx.strategy,
        next_cursor: None,
        applied: 0,
        skipped: 0,
        completed: false,
        committed_generation: None,
        merged_at_ms: ctx.now_ms,
    };
    for (cursor, step, counts) in [
        (1, ApplyReport::Applied, (1, 0)),
        (2, ApplyReport::Skipped, (1, 1)),
    ] {
        ctx.cursor = vec![cursor];
        progress.advance(&ctx, step)?;
        let encoded = codec::encode_merge_progress(&progress)?;
        let mut decoded = codec::decode_merge_progress(&encoded)?;
        assert_eq!((decoded.applied, decoded.skipped), counts);
        assert!(matches!(
            decoded.advance(&ctx, step),
            Err(model::Error::Conflict(_))
        ));
        assert_eq!(decoded, progress);
    }
    Ok(())
}

#[test]
fn keyspace_round_trips_and_internal_key_classification() {
    let bid = BranchId::parse("team/exp-1").unwrap();
    assert_eq!(
        keys::branch_meta_key(&bid),
        b"\x82branch/team/exp-1".as_slice()
    );
    assert_eq!(
        keys::branch_state_key(&bid),
        b"\x82branch_state/team/exp-1".as_slice()
    );

    let pin = keys::branch_pin_key(42, &bid);
    assert_eq!(
        keys::decode_branch_pin_key(&pin).unwrap(),
        (42, bid.clone())
    );
    assert!(matches!(
        keys::decode_branch_pin_key(b"\x82branch_pin/short"),
        Err(Error::Corruption(_))
    ));

    let ts = keys::branch_ts_key(1_700_000_000_000, 99);
    assert_eq!(
        keys::decode_branch_ts_key(&ts).unwrap(),
        (1_700_000_000_000, 99)
    );
    assert!(ts.as_slice() < keys::branch_ts_upper_bound(1_700_000_000_000).as_slice());
    assert!(matches!(
        keys::decode_branch_ts_key(b"\x82branch_ts/bad"),
        Err(Error::Corruption(_))
    ));

    let okey = keys::branch_overlay_key(&bid, b"app/k\x00v").unwrap();
    assert!(okey.starts_with(&keys::branch_overlay_prefix(&bid)));
    assert_eq!(
        keys::decode_branch_overlay_key(&okey).unwrap(),
        (bid.clone(), b"app/k\x00v".as_slice())
    );
    assert!(matches!(
        keys::decode_branch_overlay_key(b"\x82br/missing-delim"),
        Err(Error::Corruption(_))
    ));

    let hkey = keys::branch_hist_key(b"app/k\x00v", 123).unwrap();
    assert!(hkey.starts_with(&keys::branch_hist_prefix(b"app/k\x00v").unwrap()));
    assert_eq!(
        keys::decode_branch_hist_key(&hkey).unwrap(),
        (b"app/k\x00v".as_slice(), 123)
    );
    assert!(matches!(
        keys::decode_branch_hist_key(b"\x82branch_hist/short"),
        Err(Error::Corruption(_))
    ));

    let live = keys::encode_live_value(b"payload").unwrap();
    assert_eq!(
        keys::decode_overlay_value(&live).unwrap(),
        keys::OverlayEntry::Live(b"payload")
    );
    assert_eq!(
        keys::decode_overlay_value(&keys::encode_tombstone()).unwrap(),
        keys::OverlayEntry::Tombstone
    );
    assert!(matches!(
        keys::decode_overlay_value(&[]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        keys::decode_overlay_value(&[keys::OVERLAY_TOMBSTONE, 1]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        keys::decode_overlay_value(&[0x7F]),
        Err(Error::Corruption(_))
    ));

    for internal in [
        keys::branch_meta_key(&bid),
        keys::branch_state_key(&bid),
        pin,
        ts.to_vec(),
        okey,
        hkey,
        keys::MAIN_LAST_GEN.to_vec(),
    ] {
        assert!(keys::is_internal_branch_key(&internal));
    }
    assert!(!keys::is_internal_branch_key(b"app/user-key"));
    assert_eq!(
        keys::prefix_end(b"ab\xff").as_deref(),
        Some(b"ac".as_slice())
    );
    assert_eq!(keys::prefix_end(b"\xff\xff"), None);
}

#[test]
fn gjbr01_codec_round_trips_and_rejects_corruption_and_legacy_json() {
    let samples = [
        BranchRef {
            branch_id: BranchId::parse("exp/bin-1").unwrap(),
            parent_branch: Some(BranchId::parse("parent/v1").unwrap()),
            scope: BranchScope::Table("orders".into()),
            base_generation: 7,
            base_timestamp_ms: 1_700_000_000_123,
            created_at_ms: 1_700_000_000_456,
            overlay_key_count: 19,
            status: BranchStatus::Active,
            owner: None,
        },
        BranchRef {
            branch_id: BranchId::parse("exp/bin-2").unwrap(),
            parent_branch: None,
            scope: BranchScope::Bucket("analytics".into()),
            base_generation: 1,
            base_timestamp_ms: 10,
            created_at_ms: 20,
            overlay_key_count: 0,
            status: BranchStatus::Merged,
            owner: None,
        },
        BranchRef {
            branch_id: BranchId::parse("exp/bin-3").unwrap(),
            parent_branch: None,
            scope: BranchScope::Volume("vol-1".into()),
            base_generation: 2,
            base_timestamp_ms: 30,
            created_at_ms: 40,
            overlay_key_count: 5,
            status: BranchStatus::Deleted,
            owner: None,
        },
        BranchRef {
            branch_id: BranchId::parse("exp/bin-4").unwrap(),
            parent_branch: None,
            scope: BranchScope::Namespace("ns-a".into()),
            base_generation: 3,
            base_timestamp_ms: 50,
            created_at_ms: 60,
            overlay_key_count: 8,
            status: BranchStatus::Merging,
            owner: None,
        },
    ];
    for meta in &samples {
        model::binary::assert_sealed_codec_contract(
            meta,
            model::binary::Magic::BranchRef,
            codec::encode_ref,
            codec::decode_ref,
        );
    }

    let legacy_json = serde_json::to_vec(&samples[0]).unwrap();
    assert!(matches!(
        codec::decode_ref(&legacy_json),
        Err(Error::Corruption(_))
    ));

    let state = codec::State {
        base_main_write_gen: 11,
        base_target_overlay_gen: 22,
        last_overlay_gen: 33,
    };
    assert_eq!(codec::State::decode(&state.encode()).unwrap(), state);
    assert_eq!(
        codec::State::decode_pin(&state.encode()).unwrap(),
        Some(state)
    );
    assert_eq!(codec::State::decode_pin(&7u64.to_be_bytes()).unwrap(), None);
    assert!(matches!(
        codec::State::decode_pin(&[0u8; 3]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        codec::State::decode(&[0u8; 8]),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn ancestor_resolution_as_of_depth_limit_and_main_fast_path() {
    let (_dir, store) = temp_store("branch-resolve.img", 32 << 20);
    let gen_v1 = store
        .transaction_wait(Duration::from_secs(5), |tx| {
            let g1 = tx.generation();
            tx.put(b"k", b"v1")?;
            tx.put(&keys::branch_ts_key(1_000, g1), &g1.to_be_bytes())?;
            Ok(g1)
        })
        .unwrap();
    let gen_after_v1 = store.generation().unwrap();
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(b"k", b"v2")?;
            tx.put(
                &keys::branch_ts_key(2_000, gen_after_v1),
                &gen_after_v1.to_be_bytes(),
            )
        })
        .unwrap();

    let snap = store.snapshot().unwrap();
    assert!(matches!(
        BranchView::open(&store, &snap, None, None).unwrap(),
        BranchView::MainFast(_)
    ));
    assert!(matches!(
        BranchView::open(
            &store,
            &snap,
            Some(&BranchId::main()),
            Some(AsOfPoint::Latest)
        )
        .unwrap(),
        BranchView::MainFast(_)
    ));
    assert!(is_main_latest_selector(None));
    assert!(is_main_latest_selector(Some(&BranchSelector::default())));

    assert_eq!(
        resolve_as_of_snapshot(&snap, AsOfPoint::TimestampMs(1_500)).unwrap(),
        gen_v1
    );
    assert_eq!(
        resolve_as_of_snapshot(&snap, AsOfPoint::TimestampMs(2_500)).unwrap(),
        gen_after_v1
    );
    assert!(matches!(
        resolve_as_of_snapshot(&snap, AsOfPoint::TimestampMs(500)),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        resolve_as_of_snapshot(&snap, AsOfPoint::Generation(snap.generation() + 1)),
        Err(Error::NotFound)
    ));

    put_branch_meta(&store, "deleted-b", None, 1, BranchStatus::Deleted);
    let snap = store.snapshot().unwrap();
    assert!(matches!(
        View::open(
            &snap,
            &BranchSelector {
                branch_name: Some("deleted-b".into()),
                as_of_ms: None,
            }
        ),
        Err(Error::NotFound)
    ));

    // Chain exceeding MAX_BRANCH_DEPTH fails cleanly.
    let mut prev: Option<String> = None;
    for i in 0..=MAX_BRANCH_DEPTH {
        let name = format!("d{i}");
        put_branch_meta(&store, &name, prev.as_deref(), 1, BranchStatus::Active);
        prev = Some(name);
    }
    let snap = store.snapshot().unwrap();
    assert!(matches!(
        View::open(
            &snap,
            &BranchSelector {
                branch_name: prev,
                as_of_ms: None,
            }
        ),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn overlay_precedence_tombstones_cow_history_and_multipage_scans() {
    let (_dir, store) = temp_store("branch-iter.img", 64 << 20);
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
    let parent = put_branch_meta(&store, "parent", None, as_of, BranchStatus::Active);
    let child = put_branch_meta(&store, "child", Some("parent"), as_of, BranchStatus::Active);

    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(
                &keys::branch_hist_key(b"u/02", as_of)?,
                &keys::encode_live_value(b"stale-hist")?,
            )?;
            tx.put(
                &keys::branch_hist_key(b"u/02", as_of + 1)?,
                &keys::encode_tombstone(),
            )?;
            tx.put(
                &keys::branch_hist_key(b"u/03", as_of + 1)?,
                &keys::encode_live_value(b"hist-03")?,
            )?;
            tx.put(
                &keys::branch_hist_key(b"u/07", as_of + 1)?,
                &keys::encode_tombstone(),
            )?;
            tx.put(
                &keys::branch_overlay_key(&parent, b"u/02")?,
                &keys::encode_live_value(b"parent-02")?,
            )?;
            tx.put(
                &keys::branch_overlay_key(&parent, b"u/04")?,
                &keys::encode_live_value(b"parent-04")?,
            )?;
            tx.put(
                &keys::branch_overlay_key(&parent, b"u/05")?,
                &keys::encode_tombstone(),
            )?;
            tx.put(
                &keys::branch_overlay_key(&parent, b"u/09")?,
                &keys::encode_live_value(b"parent-09")?,
            )?;
            tx.put(
                &keys::branch_overlay_key(&child, b"u/04")?,
                &keys::encode_tombstone(),
            )?;
            tx.put(
                &keys::branch_overlay_key(&child, b"u/06")?,
                &keys::encode_live_value(b"child-06")?,
            )?;
            tx.put(
                &keys::branch_overlay_key(&child, b"u/07")?,
                &keys::encode_live_value(b"child-07")?,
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
    assert_eq!(view.chain, vec![child.clone(), parent.clone()]);
    assert_eq!(view.as_of_gen, as_of);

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

    for i in 1..=9u8 {
        let k = format!("u/{i:02}").into_bytes();
        assert_eq!(
            view.get_key(&snap, &k).unwrap().as_deref(),
            reference.get(&k).map(Vec::as_slice)
        );
    }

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

    // Verify HistoryIter directly in forward and reverse directions.
    let mut hist_fwd = HistoryIter::new(
        &snap,
        as_of,
        ScanRange {
            start_inclusive: b"u/01",
            end_exclusive: Some(b"u/99"),
            after_exclusive: None,
            forward: true,
        },
    )
    .unwrap();
    let mut h_items = Vec::new();
    loop {
        hist_fwd.ensure_buffered().unwrap();
        let Some((k, v)) = hist_fwd.head_entry() else {
            break;
        };
        h_items.push((k.to_vec(), v.map(<[u8]>::to_vec)));
        hist_fwd.discard_head();
    }
    assert_eq!(
        h_items,
        vec![
            (b"u/02".to_vec(), None),
            (b"u/03".to_vec(), Some(b"hist-03".to_vec())),
            (b"u/07".to_vec(), None),
        ]
    );

    // Verify OverlayView::scan_merged & MainFast scan_prefix filtering.
    let overlay_view = OverlayView::open(Arc::clone(&store), &child, None).unwrap();
    assert_eq!(
        overlay_view.scan_merged(b"u/", None, 64).unwrap(),
        reference.into_iter().collect::<Vec<_>>()
    );
    let fast = BranchView::open(&store, &snap, None, None).unwrap();
    let fast_scanned = fast.scan_prefix(b"", None, 64).unwrap();
    assert!(
        fast_scanned
            .iter()
            .all(|(k, _)| !keys::is_internal_branch_key(k))
    );
}

#[test]
fn corrupt_overlay_record_fails_closed_instead_of_falling_back_to_base() {
    let (_dir, store) = temp_store("corrupt-overlay.img", 16 << 20);
    store
        .transaction(|tx| {
            tx.put(b"u/01", b"base-01")?;
            tx.put(b"u/02", b"base-02")?;
            Ok(())
        })
        .unwrap();

    let base_gen = store.generation().unwrap();
    let bid = put_branch_meta(&store, "corrupt-ov", None, base_gen, BranchStatus::Active);

    // Inject an invalid overlay value tag (0x02) directly into the branch overlay prefix.
    let corrupt_key = keys::branch_overlay_key(&bid, b"u/01").unwrap();
    store
        .transaction(|tx| {
            tx.put(&corrupt_key, &[0x02, b'b', b'a', b'd'])?;
            Ok(())
        })
        .unwrap();

    let view = OverlayView::open(Arc::clone(&store), &bid, None).unwrap();
    assert!(matches!(
        view.scan_merged(b"u/", None, 16),
        Err(Error::Corruption(_))
    ));

    // Also test a corrupt overlay record encountered during paged refill (`u/02` after `u/01`).
    let corrupt_key_2 = keys::branch_overlay_key(&bid, b"u/02").unwrap();
    let live_01 = keys::encode_live_value(b"live-01").unwrap();
    store
        .transaction(|tx| {
            tx.put(&corrupt_key, &live_01)?;
            tx.put(&corrupt_key_2, &[0xFF])?;
            Ok(())
        })
        .unwrap();

    let snap = store.snapshot().unwrap();
    let mut scanner = RangeScanner::new(
        &snap,
        &bid,
        ScanRange {
            start_inclusive: b"u/00",
            end_exclusive: Some(b"u/99"),
            after_exclusive: None,
            forward: true,
        },
    )
    .unwrap();
    scanner.ensure_buffered().unwrap();
    assert_eq!(
        scanner.head_entry().unwrap(),
        Some((b"u/01".as_slice(), Some(b"live-01".as_slice())))
    );
    scanner.discard_head();
    assert!(matches!(
        scanner.ensure_buffered(),
        Err(Error::Corruption(_))
    ));

    let view2 = OverlayView::open(Arc::clone(&store), &bid, None).unwrap();
    assert!(matches!(
        view2.scan_merged(b"u/", None, 16),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn nested_branch_view_respects_parent_base_target_overlay_gen_cutoff() {
    let (_dir, store) = temp_store("branch-cutoff.img", 32 << 20);
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(b"k/main-only", b"main-val")?;
            tx.put(b"k/override", b"main-orig")?;
            Ok(())
        })
        .unwrap();
    let base_gen = store.generation().unwrap();
    let parent = put_branch_meta(&store, "p-cut", None, base_gen, BranchStatus::Active);
    let child = put_branch_meta(
        &store,
        "c-cut",
        Some("p-cut"),
        base_gen,
        BranchStatus::Active,
    );

    // Parent writes at gen 5 before child branches (`base_target_overlay_gen = 5`).
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(
                &keys::branch_overlay_key(&parent, b"k/override")?,
                &keys::encode_live_value(b"parent-at-5")?,
            )?;
            tx.put(
                &keys::branch_overlay_key(&parent, b"k/main-only")?,
                &keys::encode_live_value(b"parent-after-5")?,
            )?;
            tx.put(
                &keys::branch_overlay_key(&parent, b"k/only-after")?,
                &keys::encode_live_value(b"parent-new-7")?,
            )?;
            // Pre-images recorded at gen 6 and 7 (> cutoff 5) for parent's post-branch writes.
            tx.put(
                &keys::branch_ohist_key(&parent, b"k/override", 6)?,
                &keys::encode_live_value(b"parent-at-5")?,
            )?;
            tx.put(
                &keys::branch_overlay_key(&parent, b"k/override")?,
                &keys::encode_live_value(b"parent-at-6")?,
            )?;
            tx.put(
                &keys::branch_ohist_key(&parent, b"k/main-only", 7)?,
                &keys::encode_absent(),
            )?;
            tx.put(
                &keys::branch_ohist_key(&parent, b"k/only-after", 7)?,
                &keys::encode_absent(),
            )?;
            let child_state = codec::State {
                base_main_write_gen: base_gen,
                base_target_overlay_gen: 5,
                last_overlay_gen: 0,
            };
            tx.put(&keys::branch_state_key(&child), &child_state.encode())
        })
        .unwrap();

    let view = OverlayView::open(Arc::clone(&store), &child, None).unwrap();
    assert_eq!(
        view.get(b"k/override").unwrap().as_deref(),
        Some(b"parent-at-5".as_slice())
    );
    assert_eq!(
        view.get(b"k/main-only").unwrap().as_deref(),
        Some(b"main-val".as_slice())
    );
    assert_eq!(view.get(b"k/only-after").unwrap(), None);
    assert_eq!(
        view.scan_merged(b"k/", None, 16).unwrap(),
        vec![
            (b"k/main-only".to_vec(), b"main-val".to_vec()),
            (b"k/override".to_vec(), b"parent-at-5".to_vec()),
        ]
    );
}

#[test]
fn branch_lock_shard_is_deterministic_and_bounded() {
    let main = BranchId::main();
    let exp = BranchId::parse("exp/shard-a").unwrap();
    let other = BranchId::parse("exp/shard-b").unwrap();

    for bid in [&main, &exp, &other] {
        let shard = branch_lock_shard(bid);
        assert!(shard < BRANCH_LOCK_SHARDS);
        assert_eq!(shard, branch_lock_shard(bid));
    }
}

#[test]
fn gjbr01_and_gjbr02_codec_round_trip_and_reject_invalid_owner_bytes() {
    use contracts::branch::{BranchFrameFormat, BranchOwner};
    use model::binary::{
        BinaryWriter, Endian, contract::assert_codec_contract, seal_blake3_frame_with,
    };

    let base = BranchRef {
        branch_id: BranchId::parse("exp/v2-codec").unwrap(),
        parent_branch: Some(BranchId::parse("exp/parent").unwrap()),
        scope: BranchScope::Bucket("analytics".into()),
        base_generation: 99,
        base_timestamp_ms: 1_700_000_000_000,
        created_at_ms: 1_700_000_001_000,
        overlay_key_count: 7,
        status: BranchStatus::Active,
        owner: None,
    };

    // GJBR01 round-trip (owner: None) and strict v1 decoder.
    assert_codec_contract(
        &base,
        |m| encode_branch_ref(m, BranchFrameFormat::Gjbr01),
        decode_ref,
    );
    let v1_bytes = encode_branch_ref(&base, BranchFrameFormat::Gjbr01).unwrap();
    assert!(v1_bytes.starts_with(REF_MAGIC));
    assert_eq!(decode_ref_v1(&v1_bytes).unwrap(), base);

    // GJBR02 round-trip with owner None and Some.
    let v2_none = encode_branch_ref(&base, BranchFrameFormat::Gjbr02).unwrap();
    assert!(v2_none.starts_with(REF_MAGIC_V2));
    assert_eq!(decode_ref(&v2_none).unwrap(), base);
    assert!(decode_ref_v1(&v2_none).is_err());

    let mut owned = base.clone();
    use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind};
    let subject = "é".repeat(contracts::branch::MAX_BRANCH_OWNER_BYTES / 2);
    let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::root:assumed-role/dev/session".into(),
        namespace: "root".into(),
        userid: "uid".into(),
        role_name: Some("dev".into()),
        role_session_name: Some("session".into()),
        source_identity: None,
        issuer: Some("https://idp.example".into()),
        sub: Some(subject.clone()),
        aud: vec![],
        tags: BTreeMap::new(),
        transitive_tag_keys: vec![],
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
    .unwrap();
    let owner = BranchOwner::try_from(&principal).unwrap();
    assert_eq!(owner.as_str(), subject);
    owned.owner = Some(owner);
    assert_codec_contract(
        &owned,
        |m| encode_branch_ref(m, BranchFrameFormat::Gjbr02),
        decode_ref,
    );
    let v2_some = encode_branch_ref(&owned, BranchFrameFormat::Gjbr02).unwrap();
    assert!(v2_some.starts_with(REF_MAGIC_V2));
    assert_eq!(decode_ref(&v2_some).unwrap(), owned);

    // GJBR01 refuses an owned BranchRef fail-closed with FeatureNotActive.
    assert!(matches!(
        encode_branch_ref(&owned, BranchFrameFormat::Gjbr01),
        Err(Error::FeatureNotActive)
    ));

    // Synthesize valid-MAC GJBR02 frames with invalid owner payloads or presence tags;
    // decoder must reject all of them with Error::Corruption.
    let craft_v2 = |presence: u8, bad_owner: Option<&str>| -> Vec<u8> {
        seal_blake3_frame_with(REF_MAGIC_V2, 128, |out| {
            let mut w = BinaryWriter::from_vec(std::mem::take(out));
            w.write_u16_be(REF_VERSION_V2);
            w.write_str_u16("exp/bad", 128, "branch_id", Endian::Big)?;
            w.write_opt_str_u16(None, 128, "parent_branch", Endian::Big)?;
            w.write_u8(0);
            w.write_str_u16("analytics", 256, "branch_scope", Endian::Big)?;
            w.write_u64_be(1);
            w.write_u64_be(1);
            w.write_u64_be(1);
            w.write_u64_be(0);
            w.write_u8(0);
            w.write_u8(presence);
            if let Some(raw) = bad_owner {
                w.write_str_u16(raw, 1024, "owner", Endian::Big)?;
            }
            *out = w.into_bytes();
            Ok::<(), Error>(())
        })
        .unwrap()
    };

    for bad in [
        "",
        "bad space",
        "AnOnYmOuS",
        "ctl\0byte",
        "lead ",
        &format!("{subject}x"),
    ] {
        let frame = craft_v2(1, Some(bad));
        assert!(
            matches!(decode_ref(&frame), Err(Error::Corruption(_))),
            "expected Corruption for bad GJBR02 owner {bad:?}"
        );
    }
    let bad_tag = craft_v2(2, None);
    assert!(matches!(decode_ref(&bad_tag), Err(Error::Corruption(_))));
}

#[test]
fn no_production_path_calls_raw_encode_ref() {
    fn walk(dir: &std::path::Path, violations: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path
                    .file_name()
                    .is_some_and(|n| n == "target" || n == "tests")
                {
                    continue;
                }
                walk(&path, violations);
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                continue;
            }
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if file_name.contains("test") {
                continue;
            }
            let Ok(text) = model::fs::read_text(&path, 2 << 20) else {
                continue;
            };
            let prod_prefix = text.split("#[cfg(test)]").next().unwrap_or(&text);
            for (idx, line) in prod_prefix.lines().enumerate() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("//") {
                    continue;
                }
                if trimmed.contains("encode_ref(") {
                    violations.push(format!("{}:{}", path.display(), idx + 1));
                }
            }
        }
    }

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let mut violations = Vec::new();
    for top in ["crates", "apps"] {
        walk(&root.join(top), &mut violations);
    }
    assert!(
        violations.is_empty(),
        "production paths must call encode_branch_ref(&meta, source.current()), not raw encode_ref: {violations:?}"
    );
}

#[test]
fn reverse_history_reuses_scan_payloads_across_pages_and_cuts() {
    use volume::{KvOp, tree::MAX_SCAN};

    let (_dir, store) = temp_store("history.img", 64 << 20);
    let scan = |snap: &volume::Snapshot, forward, cut, limit| {
        let range = ScanRange {
            start_inclusive: b"",
            end_exclusive: None,
            after_exclusive: None,
            forward,
        };
        let mut iter = HistoryIter::new(snap, cut, range).unwrap();
        let mut rows = Vec::new();
        loop {
            iter.ensure_buffered_with_limit(limit).unwrap();
            let Some((key, value)) = iter.head_entry() else {
                assert!(iter.is_exhausted());
                return rows;
            };
            rows.push((key.to_vec(), value.map(<[u8]>::to_vec)));
            iter.discard_head();
        }
    };
    assert!(scan(&store.snapshot().unwrap(), false, 0, 1).is_empty());
    let single = keys::branch_hist_key(b"a", 2).unwrap();
    let live = keys::encode_live_value(b"only").unwrap();
    store
        .commit_kv_ops(&[KvOp::Put(&single, &live)], Duration::from_secs(5))
        .unwrap();
    {
        let snap = store.snapshot().unwrap();
        assert_eq!(
            scan(&snap, false, 1, 1),
            vec![(b"a".to_vec(), Some(b"only".to_vec()))]
        );
        assert!(scan(&snap, false, 2, 1).is_empty());
    }

    let versions = MAX_SCAN as u64 + 2;
    let history: Vec<_> = (1..=versions)
        .map(|generation| {
            let value = if generation == 5 {
                keys::encode_tombstone().to_vec()
            } else {
                keys::encode_live_value(&vec![generation as u8; 8192]).unwrap()
            };
            (keys::branch_hist_key(b"b", generation).unwrap(), value)
        })
        .collect();
    let ops: Vec<_> = history
        .iter()
        .map(|(key, value)| KvOp::Put(key, value))
        .collect();
    store.commit_kv_ops(&ops, Duration::from_secs(5)).unwrap();
    let snap = store.snapshot().unwrap();
    // Every live replacement checks allocation identity inside the reverse loop.
    for limit in [1, 7, MAX_SCAN] {
        for cut in [0, 1, 2, 4, 5, versions - 1, versions] {
            let mut expected = scan(&snap, true, cut, limit);
            expected.reverse();
            let rows = scan(&snap, false, cut, limit);
            assert_eq!(rows, expected, "limit={limit}, cut={cut}");
            if cut == 4 {
                assert_eq!(rows, vec![(b"b".to_vec(), None)]);
            }
        }
    }
}
