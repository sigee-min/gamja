use super::*;
use crate::{server::test_state, upload};
use contracts::{
    table::{DeleteItemReq, GetItemReq, Item, PutItemReq, ReturnValues},
    test_support::{HookedTable, MemObjects, MemTable},
};
use std::sync::Arc;

fn raw_get_item(state: &State, tid: TableId, key: TableKey) -> Option<Item> {
    state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key,
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
}

fn load_stripe_item(state: &State, tid: TableId, stripe: usize) -> Option<Item> {
    raw_get_item(state, tid, quota_stripe_key(stripe))
}

fn put_stripe_item(state: &State, tid: TableId, item: Item) {
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}

fn delete_stripe_item(state: &State, tid: TableId, stripe: usize) {
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: quota_stripe_key(stripe),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}

fn raw_quota_and_lease_rows(state: &State, tid: TableId) -> Vec<(TableKey, Option<Item>)> {
    (0..QUOTA_STRIPES)
        .map(quota_stripe_key)
        .chain((0..leases::COUNT).map(|i| upload_key(&leases::address(i))))
        .map(|key| {
            let item = raw_get_item(state, tid, key.clone());
            (key, item)
        })
        .collect()
}

fn stripe_item(idx: usize, rev: Option<&str>, extra: Option<(&str, AttributeValue)>) -> Item {
    let mut item = BTreeMap::from([
        (
            "record_kind".to_owned(),
            AttributeValue::S(quota_stripe_pk(idx)),
        ),
        (
            "item_key".to_owned(),
            AttributeValue::S(QUOTA_SK.to_owned()),
        ),
    ]);
    if let Some(r) = rev {
        item.insert("quota_revision".to_owned(), AttributeValue::N(r.into()));
        item.insert("uploads".to_owned(), AttributeValue::N("0".into()));
        item.insert("bytes".to_owned(), AttributeValue::N("0".into()));
    }
    if let Some((k, v)) = extra {
        item.insert(k.to_owned(), v);
    }
    item
}

fn assert_corruption(err: Error, label: &str, secret_sentinels: &[&str]) {
    assert_eq!(err.status, 500, "{label}: expected HTTP 500");
    assert_eq!(err.code, "UNKNOWN", "{label}: expected OCI UNKNOWN");
    for sentinel in secret_sentinels {
        assert!(
            !err.message.contains(sentinel),
            "{label}: wire message must not leak raw payload"
        );
    }
    let lowered = model::Error::from(err);
    assert_eq!(
        lowered.kind(),
        model::ErrorKind::Corruption,
        "{label}: expected model::ErrorKind::Corruption, got {lowered:?}"
    );
    let rendered = lowered.to_string();
    for sentinel in secret_sentinels {
        assert!(
            !rendered.contains(sentinel),
            "{label}: domain error must not leak raw payload"
        );
    }
}

#[test]
fn sparse_real_writer_stripes_missing_stripes_valid_zeros_and_leases_succeed() {
    let mut state = test_state();
    state.objects = Arc::new(MemObjects::new());
    // Pin upload slots to stripe 0 while byte grants spread across all 64 stripes.
    state.config.max_uploads = 1;
    state.config.max_spool_bytes = (QUOTA_STRIPES as u64) * BYTE_STRIPE_UNIT;
    let state = Arc::new(state);
    let tid = state.tables.uploads().unwrap();
    let repo = "team/sparse-stripes";
    let owner = "writer";

    // 1. Real upload writer creates an uploads-only row with quota_revision and no bytes field.
    let created = upload::create(&state, repo, owner).unwrap();
    let id = created.binding.id.clone();

    let stripe0 = load_stripe_item(&state, tid, 0).expect("stripe 0 should exist");
    assert_eq!(stripe0.get("uploads"), Some(&AttributeValue::N("1".into())));
    assert_eq!(
        stripe0.get("quota_revision"),
        Some(&AttributeValue::N("1".into()))
    );
    assert_eq!(
        stripe0.get("bytes"),
        None,
        "real upload writer must produce an uploads-only sparse stripe"
    );

    let snap = snapshot(&state.tables, tid).unwrap();
    assert_eq!(snap.revisions[0], 1);
    assert_eq!(snap.stripes[0], (1, 0));
    assert!(
        snap.stripes[1..].iter().all(|&s| s == (0, 0)),
        "missing stripes must decode as zero"
    );
    assert!(
        snap.revisions[1..].iter().all(|&r| r == 0),
        "missing stripes must have revision 0"
    );
    assert_eq!(
        load_counters(&state.tables)
            .map(|c| (c.uploads, c.bytes))
            .unwrap(),
        (1, 0)
    );
    assert_eq!(check_upload_slot(&state).unwrap_err().status, 429);
    assert_eq!(preflight_bytes(&state, 16).unwrap(), 0);

    // 2. Real byte appends fill one byte stripe cap and open a second byte stripe with an active
    //    lease, guaranteeing at least one bytes-only stripe (stripe != 0, no uploads field).
    let full_stripe = vec![0xABu8; BYTE_STRIPE_UNIT as usize];
    let (value, rev) = upload::get(&state, repo, &id, owner).unwrap();
    upload::append_inline(&state, &id, value, rev, &full_stripe, false).unwrap();
    let (value, rev) = upload::get(&state, repo, &id, owner).unwrap();
    upload::append_inline(&state, &id, value, rev, &[0xCDu8; 16], false).unwrap();

    let mut saw_bytes_only = false;
    let mut saw_missing = false;
    for idx in 0..QUOTA_STRIPES {
        match load_stripe_item(&state, tid, idx) {
            None => saw_missing = true,
            Some(item) => {
                if !item.contains_key("uploads") && item.contains_key("bytes") {
                    assert!(
                        item.contains_key("quota_revision"),
                        "writer-created bytes-only stripe must have quota_revision"
                    );
                    saw_bytes_only = true;
                }
            }
        }
    }
    assert!(
        saw_bytes_only,
        "real writer must produce at least one bytes-only sparse stripe"
    );
    assert!(saw_missing, "untouched stripes must remain absent");

    let snap = snapshot(&state.tables, tid).unwrap();
    assert!(
        !snap.leases.is_empty(),
        "snapshot must preserve active lease decoding"
    );
    let expected_bytes = BYTE_STRIPE_UNIT + 16;
    assert_eq!(
        load_counters(&state.tables)
            .map(|c| (c.uploads, c.bytes))
            .unwrap(),
        (1, expected_bytes)
    );
    assert!(preflight_bytes(&state, 16).unwrap() >= expected_bytes);

    // 3. Canceling and cleaning up decrements counters back to explicit valid zeros while
    //    advancing revisions to nonzero values (>= 2).
    upload::cancel(&state, repo, &id, owner).unwrap();
    upload::cleanup(&state, 64).unwrap();
    recover(&state, 64).unwrap();

    let stripe0_after = load_stripe_item(&state, tid, 0).expect("stripe 0 should persist");
    assert_eq!(
        stripe0_after.get("uploads"),
        Some(&AttributeValue::N("0".into()))
    );
    let rev0 = match stripe0_after.get("quota_revision") {
        Some(AttributeValue::N(n)) => n.parse::<u64>().unwrap(),
        other => panic!("expected numeric quota_revision, got {other:?}"),
    };
    assert!(rev0 >= 2, "increment + decrement must advance revision");

    let mut saw_zero_bytes_stripe = false;
    for idx in 1..QUOTA_STRIPES {
        if let Some(item) = load_stripe_item(&state, tid, idx)
            && item.get("bytes") == Some(&AttributeValue::N("0".into()))
        {
            saw_zero_bytes_stripe = true;
        }
    }
    assert!(
        saw_zero_bytes_stripe,
        "drained byte stripe should retain valid zero with nonzero revision"
    );

    let snap_after = snapshot(&state.tables, tid).unwrap();
    assert_eq!(snap_after.revisions[0], rev0);
    assert_eq!(
        load_counters(&state.tables)
            .map(|c| (c.uploads, c.bytes))
            .unwrap(),
        (0, 0)
    );
    check_upload_slot(&state).unwrap();
    assert_eq!(preflight_bytes(&state, 16).unwrap(), 0);
}

#[test]
fn malformed_stripe_counters_and_missing_revision_fail_closed_with_corruption() {
    let mem = Arc::new(MemTable::new());
    let injected: Arc<parking_lot::Mutex<Option<Item>>> = Arc::new(parking_lot::Mutex::new(None));
    let injected_hook = Arc::clone(&injected);
    let client = HookedTable::new(mem.clone())
        .on_batch_get(move |port, req| {
            let mut resp = port.batch_get(req)?;
            if let Some(item) = injected_hook.lock().clone()
                && let Some(table) = resp.tables.first_mut()
            {
                table.items.push(item);
            }
            Ok(resp)
        })
        .platform_client(mem);
    let mut state = test_state();
    state.tables = RegistryTables::ensure(client).unwrap();
    state.objects = Arc::new(MemObjects::new());
    state.config.max_uploads = 4;
    state.config.max_spool_bytes = (QUOTA_STRIPES as u64) * BYTE_STRIPE_UNIT;
    let state = Arc::new(state);
    let tid = state.tables.uploads().unwrap();
    let repo = "team/corrupt-stripes";
    let owner = "writer";

    // Seed real active balances via real writers so we can confirm corruption never mutates them.
    let created = upload::create(&state, repo, owner).unwrap();
    let id = created.binding.id.clone();
    let (value, rev) = upload::get(&state, repo, &id, owner).unwrap();
    upload::append_inline(&state, &id, value, rev, &[0x55u8; 24], false).unwrap();
    assert_eq!(
        load_counters(&state.tables)
            .map(|c| (c.uploads, c.bytes))
            .unwrap(),
        (1, 24)
    );

    // Pick an untouched stripe for fault injection so real stripes remain intact.
    let corrupt_idx = (0..QUOTA_STRIPES)
        .rev()
        .find(|&idx| load_stripe_item(&state, tid, idx).is_none())
        .expect("at least one untouched stripe must exist");
    let before_rows = raw_quota_and_lease_rows(&state, tid);

    let sentinels = [
        "wrong-type-sentinel",
        "bad-text-sentinel",
        "raw-bytes-sentinel",
    ];
    use AttributeValue as V;
    // (case_name, bad_val, inject_via_wire) — non-decimal N text cannot pass validated put_item.
    let bad_values: [(&str, V, bool); 10] = [
        (
            "string_wrong_type",
            V::S("wrong-type-sentinel".into()),
            false,
        ),
        ("bool_wrong_type", V::Bool(true), false),
        ("null_wrong_type", V::Null, false),
        (
            "binary_wrong_type",
            V::B(b"raw-bytes-sentinel".to_vec()),
            false,
        ),
        ("decimal_text", V::N("1.5".into()), false),
        ("negative", V::N("-1".into()), false),
        ("overflow", V::N("18446744073709551616".into()), false),
        ("invalid_text", V::N("bad-text-sentinel".into()), true),
        ("empty_text", V::N(String::new()), true),
        ("plus_sign", V::N("+1".into()), true),
    ];

    let assert_all_paths_fail = |label: &str| {
        for (path, err) in [
            ("snapshot", snapshot(&state.tables, tid).err().expect(label)),
            (
                "load_counters",
                load_counters(&state.tables).err().expect(label),
            ),
            (
                "check_upload_slot",
                check_upload_slot(&state).expect_err(label),
            ),
            (
                "preflight_bytes",
                preflight_bytes(&state, 24).expect_err(label),
            ),
        ] {
            assert_corruption(err, &format!("{path}:{label}"), &sentinels);
        }
    };

    for attr in ["quota_revision", "uploads", "bytes"] {
        for (case, bad_val, wire_only) in &bad_values {
            let item = stripe_item(corrupt_idx, Some("1"), Some((attr, bad_val.clone())));
            if *wire_only {
                *injected.lock() = Some(item);
                assert_all_paths_fail(&format!("{attr}/{case}"));
                *injected.lock() = None;
            } else {
                put_stripe_item(&state, tid, item);
                assert_all_paths_fail(&format!("{attr}/{case}"));
                delete_stripe_item(&state, tid, corrupt_idx);
            }
        }
    }

    // Missing quota_revision on a present stripe row must also fail closed as corruption.
    for (case, extra_field) in [
        ("uploads_only_no_rev", Some(("uploads", V::N("1".into())))),
        ("bytes_only_no_rev", Some(("bytes", V::N("64".into())))),
        ("empty_row_no_rev", None),
    ] {
        put_stripe_item(&state, tid, stripe_item(corrupt_idx, None, extra_field));
        assert_all_paths_fail(case);
    }

    // Removing the injected corrupt row confirms none of the failing reads mutated balances.
    delete_stripe_item(&state, tid, corrupt_idx);
    assert_eq!(raw_quota_and_lease_rows(&state, tid), before_rows);
    assert_eq!(
        load_counters(&state.tables)
            .map(|c| (c.uploads, c.bytes))
            .unwrap(),
        (1, 24)
    );
}
