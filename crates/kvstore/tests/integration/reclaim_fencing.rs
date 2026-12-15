//! Deterministic two-session regression tests verifying retired-row cleanup fencing
//! against concurrent collection recreation and generation reuse (PR #719 round-2 finding).

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{InMemoryTablePort, MockClock, exec};
use contracts::table::{AttributeValue, Item, PutItemReq, ReturnValues, TableId, TablePort, codec};
use kvstore::engine::schema;
use kvstore::resp::RespValue;
use kvstore::{KvEngine, SessionState};
use model::time::Clock;

fn make_engine(initial_ms: u64) -> (Arc<KvEngine>, Arc<InMemoryTablePort>, Arc<MockClock>) {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(initial_ms));
    let engine = Arc::new(KvEngine::new(
        TableId(99),
        table.clone(),
        clock.clone(),
        None,
    ));
    (engine, table, clock)
}

/// The gateway commits one conditional transaction. Only the table worker
/// owns physical child deletion, tested against the replicated engine.
#[test]
fn del_leaves_old_rows_invisible_without_gateway_cleanup() {
    let (engine, table, _) = make_engine(1000);
    let mut client = SessionState::new(1, "ns", "cl", false);
    let pk = schema::data_pk(&client.keyspace(), b"h").unwrap();
    assert_eq!(
        exec(&engine, &mut client, &["HSET", "h", "old", "secret"]),
        RespValue::integer(1)
    );
    let queries = table.query_calls.load(Ordering::SeqCst);
    let writes = table.transact_write_calls.load(Ordering::SeqCst);
    assert_eq!(
        exec(&engine, &mut client, &["DEL", "h"]),
        RespValue::integer(1)
    );
    assert_eq!(
        table.transact_write_calls.load(Ordering::SeqCst),
        writes + 1
    );
    assert_eq!(table.query_calls.load(Ordering::SeqCst), queries);
    assert_eq!(table.rows_for_pk(&pk).len(), 2);
    assert!(table.get_raw_row(&pk, schema::META_SK).is_none());
    assert_eq!(
        exec(&engine, &mut client, &["HSET", "h", "new", "ok"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut client, &["HGET", "h", "old"]),
        RespValue::Null
    );
    assert_eq!(watermark(&table, &pk), 2);
}

/// Two-session ABA regression spanning root removal and same-type recreation without TTL:
/// Session 1 reads a live hash (`v=1, r=1, t=H, exp_ms=None`) and pauses before its conditional
/// write. Session 2 deletes the hash (CAS removes `R`, preserving `M`) and
/// recreates a hash without TTL (advancing to `v=2, r=1, t=H, exp_ms=None`, but with a fresh
/// lifetime identifier `inc`). Session 1's stale mutation must fail the CAS fence, retry against
/// the recreated hash, and never publish metadata computed from the old hash's fields.
#[test]
fn same_type_recreation_after_root_removal_fences_stale_mutation() {
    let (engine, table, _clock) = make_engine(10_000);
    let mut sess1 = SessionState::new(1, "ns", "cl", false);
    let ks = sess1.keyspace();

    // Case 1: Stale `HSET` updating an existing field in lifetime 1 (`existing_count = 1`,
    // `len = 1`) must not pass the fence on lifetime 2 (`fresh_f`, `len = 1`) and corrupt `HLEN`.
    let pk1 = schema::data_pk(&ks, b"h_aba").unwrap();
    assert_eq!(
        exec(&engine, &mut sess1, &["HSET", "h_aba", "old_f", "old_v"]),
        RespValue::integer(1)
    );
    let old_meta = schema::parse_meta(
        table
            .rows_for_pk(&pk1)
            .into_iter()
            .find(|(sk, _)| sk == schema::META_SK)
            .map(|(_, item)| item)
            .expect("old meta"),
    )
    .unwrap();

    let interleaved = Arc::new(AtomicBool::new(false));
    let interleaved_cb = interleaved.clone();
    let engine_cb = engine.clone();
    let table_cb = table.clone();
    let pk1_cb = pk1.clone();
    table.set_before_write_hook(Box::new(move || {
        let mut sess2 = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&engine_cb, &mut sess2, &["DEL", "h_aba"]),
            RespValue::integer(1)
        );
        assert!(
            table_cb.get_raw_row(&pk1_cb, schema::META_SK).is_none(),
            "DEL must remove root R so recreation advances to v=2, r=1"
        );
        assert_eq!(
            exec(
                &engine_cb,
                &mut sess2,
                &["HSET", "h_aba", "fresh_f", "fresh_v"]
            ),
            RespValue::integer(1)
        );
        interleaved_cb.store(true, Ordering::SeqCst);
    }));

    // In lifetime 1, `old_f` already existed (would have returned 0 and published len=1).
    // After fencing and retrying against lifetime 2, `old_f` is new -> returns 1 and len=2.
    assert_eq!(
        exec(&engine, &mut sess1, &["HSET", "h_aba", "old_f", "stale_v"]),
        RespValue::integer(1)
    );
    assert!(interleaved.load(Ordering::SeqCst));
    assert_eq!(
        exec(&engine, &mut sess1, &["HGETALL", "h_aba"]),
        RespValue::Map(vec![
            (RespValue::bulk("fresh_f"), RespValue::bulk("fresh_v")),
            (RespValue::bulk("old_f"), RespValue::bulk("stale_v")),
        ])
    );
    let new_meta = schema::parse_meta(
        table
            .rows_for_pk(&pk1)
            .into_iter()
            .find(|(sk, _)| sk == schema::META_SK)
            .map(|(_, item)| item)
            .expect("new meta"),
    )
    .unwrap();
    assert_eq!(old_meta.version, 1);
    assert_eq!(new_meta.version, 2);
    assert_eq!(
        new_meta.len, 2,
        "recreated hash metadata len must reflect both fields rather than stale len=1"
    );
    assert_ne!(
        old_meta.incarnation, new_meta.incarnation,
        "recreated key lifetime must allocate a distinct incarnation identifier"
    );
}

#[test]
fn last_row_removal_cannot_retire_a_recreated_collection() {
    for (add, remove, kind) in [
        ("HSET", "HDEL", schema::KeyType::Hash),
        ("SADD", "SREM", schema::KeyType::Set),
    ] {
        let (engine, table, _) = make_engine(10_000);
        let mut client = SessionState::new(1, "ns", "cl", false);
        let ks = client.keyspace();
        let pk = schema::data_pk(&ks, b"key").unwrap();
        let stripe = schema::stripe_pk(&ks, schema::key_stripe(b"key")).unwrap();
        let index = || table.get_raw_row(&stripe, &schema::encode_key_bytes(b"key"));
        let create = move |field| {
            let mut args = vec![add, "key", field];
            if add == "HSET" {
                args.push("value");
            }
            args
        };
        let mut run = |args: &[&str]| exec(&engine, &mut client, args);
        assert_eq!(run(&create("old")), RespValue::integer(1));
        let peer = engine.clone();
        let data = table.clone();
        let partition = pk.clone();
        table.set_before_write_hook(Box::new(move || {
            let mut other = SessionState::new(2, "ns", "cl", false);
            assert_eq!(
                exec(&peer, &mut other, &["DEL", "key"]),
                RespValue::integer(1)
            );
            assert_eq!(data.rows_for_pk(&partition).len(), 2);
            assert_eq!(
                exec(&peer, &mut other, &create("fresh")),
                RespValue::integer(1)
            );
        }));
        assert_eq!(run(&[remove, "key", "old"]), RespValue::integer(0));
        let meta = schema::parse_meta(table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
        assert_eq!((meta.kind, meta.len, meta.version), (kind, 1, 2));
        if add == "HSET" {
            assert_eq!(run(&["HGET", "key", "fresh"]), RespValue::bulk("value"));
        } else {
            assert_eq!(run(&["SISMEMBER", "key", "fresh"]), RespValue::integer(1));
        }
        let before = table.rows_for_pk(&pk);
        let entry = index().unwrap();
        *table.on_prepare.lock() = Some(Box::new(|i, _| {
            if i == 2 {
                Err(model::Error::InvalidArgument("abort".into()))
            } else {
                Ok(())
            }
        }));
        assert!(matches!(
            run(&[remove, "key", "fresh"]),
            RespValue::SimpleError(_)
        ));
        assert_eq!(table.rows_for_pk(&pk), before);
        assert_eq!(index(), Some(entry));
        *table.on_prepare.lock() = None;
        assert_eq!(run(&[remove, "key", "fresh"]), RespValue::integer(1));
        assert!(table.get_raw_row(&pk, schema::META_SK).is_none());
        assert!(index().is_none());
        assert_eq!(watermark(&table, &pk), 2);
    }
}

fn seed(table: &InMemoryTablePort, pk: &str, sk: String) {
    let item = Item::from([
        (schema::ATTR_PK.into(), AttributeValue::S(pk.into())),
        (schema::ATTR_SK.into(), AttributeValue::S(sk)),
        (schema::ATTR_VAL.into(), AttributeValue::B(vec![42; 1024])),
    ]);
    let result = table.put_item(&PutItemReq {
        table_id: TableId(99),
        item,
        condition: None,
        return_values: ReturnValues::None,
    });
    assert!(result.is_ok(), "{result:?}");
}

fn mark(table: &InMemoryTablePort, pk: &str, high: u64) {
    put(
        table,
        Item::from([
            (schema::ATTR_PK.into(), AttributeValue::S(pk.into())),
            (
                schema::ATTR_SK.into(),
                AttributeValue::S(schema::WATERMARK_SK.into()),
            ),
            ("high".into(), AttributeValue::N(high.to_string())),
        ]),
    );
}

#[test]
fn every_orphan_family_blocks_initialization_and_only_mark_allows_allocation() {
    for winner in 0..5 {
        let (engine, table, _) = make_engine(1000);
        let mut session = SessionState::new(1, "ns", "cl", false);
        let key = "meteor-731";
        let pk = schema::data_pk(&session.keyspace(), key.as_bytes()).unwrap();
        let version = u64::MAX - 1;
        let keys = [
            schema::hash_sk(version, b"field").unwrap(),
            schema::list_sk(version, i64::MIN),
            schema::set_sk(version, b"member").unwrap(),
            schema::zset_member_sk(version, b"member").unwrap(),
            schema::zset_score_sk(version, -3.5, b"member").unwrap(),
        ];
        seed(&table, &pk, keys[winner].clone());
        let before = table.rows_for_pk(&pk);
        assert!(matches!(
            exec(&engine, &mut session, &["SET", key, "bad"]),
            RespValue::SimpleError(_)
        ));
        assert_eq!(table.rows_for_pk(&pk), before);
        mark(&table, &pk, version);
        let expected = u64::MAX;
        assert_eq!(
            exec(&engine, &mut session, &["SET", key, "ok"]),
            RespValue::ok()
        );
        let root = table.get_raw_row(&pk, schema::META_SK).unwrap();
        assert_eq!(schema::parse_meta(root.clone()).unwrap().version, expected);
        assert!(matches!(
            exec(&engine, &mut session, &["SET", key, "bad"]),
            RespValue::SimpleError(_)
        ));
        assert_eq!(table.query_calls.load(Ordering::SeqCst), 1);
        assert_eq!(table.get_raw_row(&pk, schema::META_SK), Some(root));
    }
}

#[test]
fn missing_watermark_rejection_bounds_candidate_reads_before_projection() {
    use std::collections::BTreeMap;
    use std::sync::atomic::AtomicUsize;
    let mut first_bytes = None;
    for count in [1, 128, 2048] {
        let (engine, table, clock) = make_engine(10_000);
        let mut session = SessionState::new(1, "ns", "cl", false);
        let key = "meteor-731";
        let pk = schema::data_pk(&session.keyspace(), key.as_bytes()).unwrap();
        let payload = "v".repeat(1024);
        assert_eq!(
            exec(&engine, &mut session, &["HSET", key, "0000", &payload]),
            RespValue::integer(1)
        );
        for i in 1..count {
            seed(
                &table,
                &pk,
                schema::hash_sk(1, format!("{i:04}").as_bytes()).unwrap(),
            );
        }
        assert_eq!(
            exec(&engine, &mut session, &["EXPIRE", key, "5"]),
            RespValue::integer(1)
        );
        clock.advance_ms(6000);
        assert!(table.reap_expired_ttl_secs(clock.now_ms() / 1000) >= 1);
        assert!(table.delete_raw_row(&pk, schema::WATERMARK_SK));
        assert!(table.get_raw_row(&pk, schema::META_SK).is_none());
        let before = table.rows_for_pk(&pk);
        // Model decode-before-projection using real encoded attribute maps.
        let encoded: BTreeMap<_, _> = table
            .rows_for_pk(&pk)
            .into_iter()
            .map(|(sk, item)| {
                (
                    sk,
                    codec::encode_attribute_value(&AttributeValue::M(item)).unwrap(),
                )
            })
            .collect();
        assert_eq!(encoded.len(), count);
        let stats = Arc::new([
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ]);
        let counters = stats.clone();
        table.query_calls.store(0, Ordering::SeqCst);
        *table.query_page.lock() = Some(Box::new(move |req, page| {
            assert_eq!(req.limit, 1);
            assert!(!req.scan_index_forward && req.consistent_read);
            assert_eq!(req.projection_expr.as_deref(), Some(schema::ATTR_SK));
            assert!(req.exclusive_start_key.is_none());
            for item in &mut page.items {
                let AttributeValue::S(sk) = &item[schema::ATTR_SK] else {
                    panic!()
                };
                let bytes = &encoded[sk];
                let AttributeValue::M(mut decoded) = codec::decode_attribute_value(bytes)? else {
                    panic!()
                };
                let AttributeValue::B(payload) = &decoded[schema::ATTR_VAL] else {
                    panic!()
                };
                counters[0].fetch_add(bytes.len(), Ordering::SeqCst);
                counters[1].fetch_add(1, Ordering::SeqCst);
                counters[2].fetch_add(payload.len(), Ordering::SeqCst);
                decoded.retain(|name, _| name == schema::ATTR_SK);
                *item = decoded;
            }
            Ok(())
        }));
        assert!(matches!(
            exec(&engine, &mut session, &["SET", key, "ok"]),
            RespValue::SimpleError(_)
        ));
        let pages = table.query_calls.load(Ordering::SeqCst);
        let [bytes, decodes, payload] = stats.each_ref().map(|n| n.load(Ordering::SeqCst));
        println!("orphans={count} pages={pages} bytes={bytes} decodes={decodes} payload={payload}");
        assert_eq!(bytes, *first_bytes.get_or_insert(bytes));
        assert_eq!((pages, decodes, payload), (1, 1, 1024));
        assert_eq!(table.rows_for_pk(&pk), before);
    }
}

#[test]
fn inconclusive_or_exhausted_recovery_never_publishes() {
    for case in 0..4 {
        let (engine, table, _) = make_engine(1000);
        let mut session = SessionState::new(1, "ns", "cl", false);
        let key = "meteor-731";
        let pk = schema::data_pk(&session.keyspace(), key.as_bytes()).unwrap();
        match case {
            0 => seed(&table, &pk, schema::list_sk(u64::MAX, 0)),
            1 => seed(&table, &pk, "H:broken".into()),
            2 => {
                *table.query_page.lock() = Some(Box::new(|_, _| {
                    Err(model::Error::corruption("query failed"))
                }))
            }
            _ => {
                *table.query_page.lock() = Some(Box::new(move |_, page| {
                    page.last_evaluated_key = Some(schema::table_key("pk", "cursor"));
                    Ok(())
                }))
            }
        }
        assert!(matches!(
            exec(&engine, &mut session, &["SET", key, "bad"]),
            RespValue::SimpleError(_)
        ));
        assert!(table.get_raw_row(&pk, schema::META_SK).is_none());
    }
}

fn watermark(table: &InMemoryTablePort, pk: &str) -> u64 {
    let Some(row) = table.get_raw_row(pk, schema::WATERMARK_SK) else {
        panic!("missing watermark")
    };
    assert!(!row.contains_key(schema::ATTR_TTL_SECS));
    assert!(schema::parse_meta(row.clone()).is_err());
    let Ok(Some(high)) = schema::get_u64_attr(&row, "high") else {
        panic!("invalid watermark")
    };
    high
}

fn put(table: &InMemoryTablePort, item: Item) {
    assert!(
        table
            .put_item(&PutItemReq {
                table_id: TableId(99),
                item,
                condition: None,
                return_values: ReturnValues::None
            })
            .is_ok()
    );
}

fn legacy_string(pk: &str) -> Item {
    Item::from([
        ("pk".into(), AttributeValue::S(pk.to_owned())),
        ("sk".into(), AttributeValue::S("M".into())),
        ("t".into(), AttributeValue::S("S".into())),
        ("v".into(), AttributeValue::N("20".into())),
        ("r".into(), AttributeValue::N("1".into())),
        ("inc".into(), AttributeValue::S(format!("{:032x}", 17))),
        ("val".into(), AttributeValue::B(b"legacy".to_vec())),
    ])
}

#[test]
fn invalid_watermarks_never_serve_migrate_or_retire_data() {
    for child in [3, 41] {
        let (engine, table, _) = make_engine(1000);
        let mut client = SessionState::new(1, "ns", "cl", false);
        let pk = schema::data_pk(&client.keyspace(), b"key").unwrap();
        seed(&table, &pk, schema::list_sk(child, 0));
        let mut mixed = legacy_string(&pk);
        mixed.insert("high".into(), AttributeValue::N("41".into()));
        let mut truncated = mixed.clone();
        truncated.retain(|key, _| key == "pk" || key == "sk");
        for bad in [legacy_string(&pk), mixed, truncated] {
            put(&table, bad);
            let before = table.rows_for_pk(&pk);
            for request in [
                vec!["GET", "key"],
                vec!["MGET", "key", "missing", "key"],
                vec!["EXISTS", "key"],
                vec!["PEXPIRE", "key", "1000"],
                vec!["DEL", "key"],
                vec!["SET", "key", "new"],
                vec!["MSET", "other", "v", "key", "new"],
            ] {
                assert!(
                    matches!(
                        exec(&engine, &mut client, &request),
                        RespValue::SimpleError(_)
                    ),
                    "{request:?}"
                );
                assert_eq!(table.rows_for_pk(&pk), before);
            }
        }
        assert_eq!(table.query_calls.load(Ordering::SeqCst), 0);
        assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn current_mark_permanently_blocks_old_writers() {
    let (engine, table, _) = make_engine(1000);
    let mut client = SessionState::new(1, "ns", "cl", false);
    let pk = schema::data_pk(&client.keyspace(), b"key").unwrap();
    let old = legacy_string(&pk);
    let observed = schema::parse_meta(old.clone()).unwrap();
    assert_eq!(
        exec(&engine, &mut client, &["SET", "key", "current"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut client, &["DEL", "key"]),
        RespValue::integer(1)
    );
    for expected in [None, Some(&observed)] {
        let err = table
            .put_item(&PutItemReq {
                table_id: TableId(99),
                item: old.clone(),
                condition: Some(schema::meta_cas_condition(expected)),
                return_values: ReturnValues::None,
            })
            .unwrap_err();
        assert_eq!(err.kind(), model::ErrorKind::Conflict);
    }
    assert_eq!(watermark(&table, &pk), 1);
}

#[test]
fn expired_binary_key_replans_while_children_are_pending() {
    use bytes::Bytes;
    let (engine, table, clock) = make_engine(1000);
    let mut client = SessionState::new(1, "ns", "cl", false);
    let key = Bytes::from([0, 255, b':', b'M'].repeat(schema::MAX_KEY_BYTES / 4));
    let pk = schema::data_pk(&client.keyspace(), &key).unwrap();
    let write = ["HSET".into(), key.clone(), "old".into(), "secret".into()];
    for cmd in [&write[..], &["PEXPIRE".into(), key.clone(), "1000".into()]] {
        assert_eq!(engine.execute(&mut client, cmd), RespValue::integer(1));
    }
    clock.advance_ms(2000);
    assert_eq!(table.reap_expired_ttl_secs(3), 2);
    let before_cleanup = table.query_calls.load(Ordering::SeqCst);
    let winner = KvEngine::new(TableId(99), table.clone(), clock.clone(), None);
    let mut peer = client.clone();
    let other = key.clone();
    let rows = table.clone();
    let partition = pk.clone();
    table.set_before_write_hook(Box::new(move || {
        assert_eq!(
            winner.execute(&mut peer, &["RPUSH".into(), other.clone(), "x".into()]),
            RespValue::integer(1)
        );
        assert_eq!(
            winner.execute(&mut peer, &["DEL".into(), other]),
            RespValue::integer(1)
        );
        assert_eq!(rows.row_count(), 3);
        assert_eq!(watermark(&rows, &partition), 2);
    }));
    assert_eq!(
        engine.execute(
            &mut client,
            &["HSET".into(), key.clone(), "new".into(), "ok".into()]
        ),
        RespValue::integer(1)
    );
    assert_eq!(watermark(&table, &pk), 3);
    assert_eq!(table.query_calls.load(Ordering::SeqCst), before_cleanup);
    assert_eq!(
        engine.execute(&mut client, &["HGET".into(), key.clone(), "old".into()]),
        RespValue::Null
    );
    assert_eq!(
        engine.execute(&mut client, &["HGET".into(), key, "new".into()]),
        RespValue::bulk("ok")
    );
    assert_eq!(table.row_count(), 6);
}

#[test]
fn full_publications_reject_one_extra_action_and_replayed_commits() {
    use contracts::table::MAX_TRANSACT_WRITE_ITEMS as LIMIT;
    for cmd in ["HSET", "SADD", "ZADD", "LPUSH", "RPUSH"] {
        let (engine, table, clock) = make_engine(1000);
        let mut client = SessionState::new(1, "ns", "cl", false);
        let pk = schema::data_pk(&client.keyspace(), b"key").unwrap();
        let mut args = vec![cmd.to_string(), "key".to_string()];
        let mut add = |name: String| {
            if cmd == "ZADD" {
                args.push("1".into());
            }
            args.push(name);
            if cmd == "HSET" {
                args.push("value".into());
            }
        };
        if cmd == "ZADD" {
            // 47 distinct parents and 50 score entries. The last sibling adds only a score.
            for i in 0..47 {
                add(format!("m{i}."));
            }
            for suffix in ["a", "b", "c", "d"] {
                add(format!("m0{suffix}"));
            }
        } else {
            for i in 0..LIMIT - 2 {
                add(format!("m{i}"));
            }
        }
        let mut request: Vec<_> = args.iter().map(String::as_str).collect();
        assert!(matches!(
            exec(&engine, &mut client, &request),
            RespValue::SimpleError(_)
        ));
        assert_eq!(table.row_count(), 0);
        assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 0);
        request.truncate(request.len() - 1 - usize::from(matches!(cmd, "HSET" | "ZADD")));
        table.lose_commit_reply.store(true, Ordering::SeqCst);
        assert!(matches!(
            exec(&engine, &mut client, &request),
            RespValue::SimpleError(_)
        ));
        assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 1);
        let committed = table.ambiguous_request.lock().take().unwrap();
        assert_eq!(committed.items.len(), LIMIT);
        let before = table.rows_for_pk(&pk);
        assert_eq!(table.row_count(), LIMIT);
        drop(engine);
        let reopened = KvEngine::new(TableId(99), table.clone(), clock, None);
        assert_eq!(
            table.transact_write(&committed).unwrap_err().kind(),
            model::ErrorKind::Conflict
        );
        assert_eq!(table.rows_for_pk(&pk), before);
        assert_eq!(watermark(&table, &pk), 1);
        assert_eq!(
            exec(&reopened, &mut client, &["DEL", "key"]),
            RespValue::integer(1)
        );
        assert_eq!(table.row_count(), LIMIT - 2);
        assert!(table.transact_write(&committed).is_err());
        assert_eq!(watermark(&table, &pk), 1);
        assert_eq!(table.row_count(), LIMIT - 2);
    }
}

#[test]
fn allocation_reads_are_constant_and_unrelated_keys_do_not_conflict() {
    use std::sync::atomic::AtomicUsize;
    let (engine, table, _) = make_engine(1000);
    let mut client = SessionState::new(1, "ns", "cl", false);
    let pk = schema::data_pk(&client.keyspace(), b"g").unwrap();
    mark(&table, &pk, 256);
    for i in 1..=256 {
        seed(&table, &pk, schema::list_sk(i, 0));
    }
    assert_eq!(
        exec(&engine, &mut client, &["SET", "g", "first"]),
        RespValue::ok()
    );
    assert_eq!(watermark(&table, &pk), 257);
    assert_eq!(table.query_calls.load(Ordering::SeqCst), 0);
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    *table.read_observer.lock() = Some(Box::new(move |_, _| {
        count.fetch_add(1, Ordering::SeqCst);
    }));
    for n in 258..=265 {
        assert_eq!(
            exec(&engine, &mut client, &["SET", "g", "next"]),
            RespValue::ok()
        );
        assert_eq!(reads.swap(0, Ordering::SeqCst), 2);
        assert_eq!(watermark(&table, &pk), n);
    }
    assert_eq!(table.query_calls.load(Ordering::SeqCst), 0);
    *table.read_observer.lock() = None;
    let mut peer = client.clone();
    let writer = engine.clone();
    let attempts = table.transact_write_calls.load(Ordering::SeqCst);
    table.set_before_write_hook(Box::new(move || {
        assert_eq!(
            exec(&writer, &mut peer, &["INCR", "g:other"]),
            RespValue::integer(1)
        );
    }));
    assert_eq!(
        exec(&engine, &mut client, &["SET", "g", "last"]),
        RespValue::ok()
    );
    assert_eq!(
        table.transact_write_calls.load(Ordering::SeqCst),
        attempts + 2
    );
    assert_eq!(watermark(&table, &pk), 266);
    assert_eq!(
        watermark(
            &table,
            &schema::data_pk(&client.keyspace(), b"g:other").unwrap()
        ),
        1
    );
}

#[test]
fn mset_checks_all_marks_before_publishing_and_replans_the_whole_batch() {
    use kvstore::engine::string::MAX_MSET_KEYS;
    let (engine, table, _) = make_engine(1000);
    let mut client = SessionState::new(1, "ns", "cl", false);
    let mut args = vec!["MSET".to_string()];
    for i in 0..=MAX_MSET_KEYS {
        args.extend([format!("k{i}"), "ok".into()]);
    }
    let mut request: Vec<_> = args.iter().map(String::as_str).collect();
    assert!(matches!(
        exec(&engine, &mut client, &request),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.row_count(), 0);
    assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 0);
    request.truncate(request.len() - 2);
    let writer = engine.clone();
    let mut peer = client.clone();
    table.set_before_write_hook(Box::new(move || {
        assert_eq!(
            exec(&writer, &mut peer, &["HINCRBY", "k0", "field", "1"]),
            RespValue::integer(1)
        );
        assert_eq!(
            exec(&writer, &mut peer, &["DEL", "k0"]),
            RespValue::integer(1)
        );
    }));
    assert_eq!(exec(&engine, &mut client, &request), RespValue::ok());
    assert_eq!(table.row_count(), 3 * MAX_MSET_KEYS + 1);
    for i in 0..MAX_MSET_KEYS {
        let pk = schema::data_pk(&client.keyspace(), format!("k{i}").as_bytes()).unwrap();
        assert_eq!(watermark(&table, &pk), 1 + u64::from(i == 0));
    }
    let calls = table.query_calls.load(Ordering::SeqCst);
    assert_eq!(exec(&engine, &mut client, &request), RespValue::ok());
    assert_eq!(table.query_calls.load(Ordering::SeqCst), calls);
}

#[test]
fn first_publication_rejects_orphan_without_high_water_mark() {
    let (engine, table, _) = make_engine(1000);
    let mut client = SessionState::new(1, "ns", "cl", false);
    let pk = schema::data_pk(&client.keyspace(), b"retired").unwrap();
    seed(&table, &pk, schema::list_sk(85, 0));
    let before = table.rows_for_pk(&pk);
    assert!(matches!(
        exec(&engine, &mut client, &["INCR", "retired"]),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.rows_for_pk(&pk), before);
    mark(&table, &pk, 85);
    assert_eq!(
        exec(&engine, &mut client, &["INCR", "retired"]),
        RespValue::integer(1)
    );
    assert_eq!(watermark(&table, &pk), 86);
}
