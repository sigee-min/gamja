use super::*;
use crate::{server::test_state, upload};
use contracts::{
    table::{
        BatchGetResp, DeleteItemReq, GetItemReq, Item, PlatformTableClient, PutItemReq,
        ReturnValues, TablePort,
    },
    test_support::{MemObjects, MemTable},
};
use std::sync::Arc;

struct CorruptStripeTable {
    inner: Arc<MemTable>,
    injected: parking_lot::Mutex<Option<Item>>,
}

impl CorruptStripeTable {
    fn new(inner: Arc<MemTable>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            injected: parking_lot::Mutex::new(None),
        })
    }

    fn set_injected(&self, item: Option<Item>) {
        *self.injected.lock() = item;
    }
}

impl contracts::test_support::TestTablePort for CorruptStripeTable {
    fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
        Some(self.inner.as_ref())
    }

    fn batch_get(&self, req: &BatchGetReq) -> model::Result<BatchGetResp> {
        let mut resp = self.inner.batch_get(req)?;
        if let Some(item) = self.injected.lock().clone()
            && let Some(table) = resp.tables.first_mut()
        {
            table.items.push(item);
        }
        Ok(resp)
    }
}
contracts::test_support::impl_table_port!(CorruptStripeTable);
contracts::delegate_table_metadata!(CorruptStripeTable, inner);

fn load_stripe_item(state: &State, tid: TableId, stripe: usize) -> Option<Item> {
    state
        .tables
        .client
        .tables()
        .get_item(&GetItemReq {
            table_id: tid,
            key: quota_stripe_key(stripe),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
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
    let keys = (0..QUOTA_STRIPES)
        .map(quota_stripe_key)
        .chain((0..leases::COUNT).map(|i| upload_key(&leases::address(i))));
    keys.map(|key| {
        let item = state
            .tables
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: tid,
                key: key.clone(),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item;
        (key, item)
    })
    .collect()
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
    let fault_table = CorruptStripeTable::new(mem);
    let mut state = test_state();
    state.tables =
        RegistryTables::ensure(PlatformTableClient::from_unified(fault_table.clone())).unwrap();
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
    let persisted_bad_values: [(&str, AttributeValue); 7] = [
        (
            "string_wrong_type",
            AttributeValue::S("wrong-type-sentinel".into()),
        ),
        ("bool_wrong_type", AttributeValue::Bool(true)),
        ("null_wrong_type", AttributeValue::Null),
        (
            "binary_wrong_type",
            AttributeValue::B(b"raw-bytes-sentinel".to_vec()),
        ),
        ("decimal_text", AttributeValue::N("1.5".into())),
        ("negative", AttributeValue::N("-1".into())),
        ("overflow", AttributeValue::N("18446744073709551616".into())),
    ];
    // Non-decimal N text cannot be written via validated put_item, so inject via batch_get.
    let wire_bad_values: [(&str, AttributeValue); 3] = [
        (
            "invalid_text",
            AttributeValue::N("bad-text-sentinel".into()),
        ),
        ("empty_text", AttributeValue::N(String::new())),
        ("plus_sign", AttributeValue::N("+1".into())),
    ];

    let assert_all_paths_fail = |label: &str| {
        assert_corruption(
            snapshot(&state.tables, tid).err().expect(label),
            &format!("snapshot:{label}"),
            &sentinels,
        );
        assert_corruption(
            load_counters(&state.tables).err().expect(label),
            &format!("load_counters:{label}"),
            &sentinels,
        );
        assert_corruption(
            check_upload_slot(&state).expect_err(label),
            &format!("check_upload_slot:{label}"),
            &sentinels,
        );
        assert_corruption(
            preflight_bytes(&state, 24).expect_err(label),
            &format!("preflight_bytes:{label}"),
            &sentinels,
        );
    };

    for attr in ["quota_revision", "uploads", "bytes"] {
        for (case, bad_val) in &persisted_bad_values {
            let mut item = BTreeMap::from([
                (
                    "record_kind".to_owned(),
                    AttributeValue::S(quota_stripe_pk(corrupt_idx)),
                ),
                (
                    "item_key".to_owned(),
                    AttributeValue::S(QUOTA_SK.to_owned()),
                ),
                ("quota_revision".to_owned(), AttributeValue::N("1".into())),
                ("uploads".to_owned(), AttributeValue::N("0".into())),
                ("bytes".to_owned(), AttributeValue::N("0".into())),
            ]);
            item.insert(attr.to_owned(), bad_val.clone());
            put_stripe_item(&state, tid, item);
            assert_all_paths_fail(&format!("{attr}/{case}"));
        }
        delete_stripe_item(&state, tid, corrupt_idx);

        for (case, bad_val) in &wire_bad_values {
            let mut item = BTreeMap::from([
                (
                    "record_kind".to_owned(),
                    AttributeValue::S(quota_stripe_pk(corrupt_idx)),
                ),
                (
                    "item_key".to_owned(),
                    AttributeValue::S(QUOTA_SK.to_owned()),
                ),
                ("quota_revision".to_owned(), AttributeValue::N("1".into())),
                ("uploads".to_owned(), AttributeValue::N("0".into())),
                ("bytes".to_owned(), AttributeValue::N("0".into())),
            ]);
            item.insert(attr.to_owned(), bad_val.clone());
            fault_table.set_injected(Some(item));
            assert_all_paths_fail(&format!("{attr}/{case}"));
            fault_table.set_injected(None);
        }
    }

    // Missing quota_revision on a present stripe row must also fail closed as corruption.
    let missing_rev_cases: [(&str, Option<(&str, &str)>); 3] = [
        ("uploads_only_no_rev", Some(("uploads", "1"))),
        ("bytes_only_no_rev", Some(("bytes", "64"))),
        ("empty_row_no_rev", None),
    ];
    for (case, extra_field) in missing_rev_cases {
        let mut item = BTreeMap::from([
            (
                "record_kind".to_owned(),
                AttributeValue::S(quota_stripe_pk(corrupt_idx)),
            ),
            (
                "item_key".to_owned(),
                AttributeValue::S(QUOTA_SK.to_owned()),
            ),
        ]);
        if let Some((k, v)) = extra_field {
            item.insert(k.to_owned(), AttributeValue::N(v.to_owned()));
        }
        put_stripe_item(&state, tid, item);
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
