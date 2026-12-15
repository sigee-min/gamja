use crate::common;

use bytes::Bytes;
use common::{InMemoryTablePort, MockClock, exec};
use contracts::table::TableId;
use kvstore::{KvEngine, RespValue, RespVersion, SessionState, resp::encode_to_bytes};
use std::sync::{Arc, atomic::Ordering};

fn fixture(version: RespVersion) -> (KvEngine, SessionState, Arc<InMemoryTablePort>) {
    let table = Arc::new(InMemoryTablePort::new());
    let engine = KvEngine::new(
        TableId(99),
        table.clone(),
        Arc::new(MockClock::new(1000)),
        None,
    );
    let mut session = SessionState::new(27, "orchard", "north", false);
    session.resp_version = version;
    (engine, session, table)
}

fn run(
    engine: &KvEngine,
    session: &mut SessionState,
    parts: &[&str],
    remaining: &mut usize,
) -> RespValue {
    let args: Vec<_> = parts
        .iter()
        .map(|s| Bytes::copy_from_slice(s.as_bytes()))
        .collect();
    engine.execute_with_budget(session, &args, remaining)
}

fn overflow() -> RespValue {
    RespValue::error("ERR collection exceeds response frame limit")
}

#[test]
fn exact_fit_and_one_byte_short_after_prior_pipeline_reply() {
    for version in [RespVersion::Resp2, RespVersion::Resp3] {
        let (engine, mut session, _) = fixture(version);
        for n in 0..10 {
            let member = format!("søl-{n}");
            // Five map pairs use a two-digit count only in RESP2.
            if n < 5 {
                assert_eq!(
                    exec(&engine, &mut session, &["HSET", "mist", &member, "value"]),
                    RespValue::Integer(1)
                );
            }
            for write in [
                &["RPUSH", "drift", &member][..],
                &["SADD", "dew", &member],
                &["ZADD", "hail", &n.to_string(), &member],
            ] {
                assert!(matches!(
                    exec(&engine, &mut session, write),
                    RespValue::Integer(_)
                ));
            }
        }
        for parts in [
            &["LRANGE", "drift", "0", "-1"][..],
            &["SMEMBERS", "dew"],
            &["HGETALL", "mist"],
            &["HMGET", "mist", "søl-2", "none", "søl-2"],
            &["HMGET", "missing", "x", "y"],
            &["ZRANGE", "hail", "0", "-1"],
            &["ZRANGE", "hail", "-5", "-1", "WITHSCORES"],
            &["LRANGE", "drift", "2", "0"],
            &["SMEMBERS", "missing"],
            &["HGETALL", "missing"],
            &["ZRANGE", "missing", "0", "1"],
        ] {
            let expected = exec(&engine, &mut session, parts);
            assert!(matches!(
                expected,
                RespValue::Array(_) | RespValue::Map(_) | RespValue::Set(_)
            ));
            if parts.last() == Some(&"WITHSCORES") {
                let mut pairs = Vec::new();
                for i in 5..10 {
                    let pair = vec![
                        RespValue::BulkString(Bytes::from(format!("søl-{i}"))),
                        RespValue::Double(f64::from(i)),
                    ];
                    if version == RespVersion::Resp3 {
                        pairs.push(RespValue::Array(pair));
                    } else {
                        pairs.extend(pair);
                    }
                }
                assert_eq!(expected, RespValue::Array(pairs));
            }
            let bytes = encode_to_bytes(&expected, version).len();
            for short in [0, 1] {
                let prior = RespValue::Integer(10);
                let mut remaining = encode_to_bytes(&prior, version).len() + bytes - short;
                assert_eq!(
                    run(&engine, &mut session, &["LLEN", "drift"], &mut remaining),
                    prior
                );
                assert_eq!(remaining, bytes - short);
                let actual = run(&engine, &mut session, parts, &mut remaining);
                if short == 0 {
                    assert_eq!(actual, expected);
                    assert_eq!(remaining, 0);
                } else {
                    assert_eq!(actual, overflow(), "{parts:?}");
                }
            }
        }
    }
}

#[test]
fn pop_rejects_before_commit_in_both_directions() {
    for version in [RespVersion::Resp2, RespVersion::Resp3] {
        for command in ["LPOP", "RPOP"] {
            for count in [false, true] {
                let (engine, mut session, _) = fixture(version);
                exec(&engine, &mut session, &["RPUSH", "mist", "α", "β"]);
                let read = ["LRANGE", "mist", "0", "-1"];
                let before = exec(&engine, &mut session, &read);
                let mut parts = vec![command, "mist"];
                if count {
                    parts.push("2");
                }
                let single = RespValue::bulk("α");
                let mut bytes =
                    encode_to_bytes(if count { &before } else { &single }, version).len();
                assert_eq!(
                    run(&engine, &mut session, &parts, &mut (bytes - 1)),
                    RespValue::error("ERR list pop exceeds response frame limit")
                );
                assert_eq!(exec(&engine, &mut session, &read), before);
                let reply = run(&engine, &mut session, &parts, &mut bytes);
                assert!(matches!(
                    reply,
                    RespValue::Array(_) | RespValue::BulkString(_)
                ));
                assert_eq!(bytes, 0);
            }
        }
    }
}

#[test]
fn expired_list_charges_only_the_empty_header() {
    let clock = Arc::new(MockClock::new(1000));
    let engine = KvEngine::new(
        TableId(99),
        Arc::new(InMemoryTablePort::new()),
        clock.clone(),
        None,
    );
    let mut session = SessionState::new(27, "orchard", "north", false);
    exec(&engine, &mut session, &["RPUSH", "gust", "wind"]);
    assert_eq!(
        exec(&engine, &mut session, &["PEXPIRE", "gust", "5"]),
        RespValue::Integer(1)
    );
    clock.advance_ms(6);
    let parts = ["LRANGE", "gust", "0", "-1"];
    assert_eq!(run(&engine, &mut session, &parts, &mut 3), overflow());
    assert_eq!(
        run(&engine, &mut session, &parts, &mut 4),
        RespValue::Array(Vec::new())
    );
}

fn range_stops_at_first_unaffordable_row(count: usize) {
    let (engine, mut session, table) = fixture(RespVersion::Resp3);
    for n in 1..=count {
        assert_eq!(
            exec(&engine, &mut session, &["RPUSH", "gust", "wind"]),
            RespValue::Integer(n as i64)
        );
    }
    table.query_calls.store(0, Ordering::SeqCst);
    assert_eq!(
        run(
            &engine,
            &mut session,
            &["LRANGE", "gust", "0", "-1"],
            &mut 24
        ),
        overflow()
    );
    assert_eq!(table.query_calls.load(Ordering::SeqCst), 3);
}

#[test]
fn range_4() {
    range_stops_at_first_unaffordable_row(4);
}
#[test]
fn range_64() {
    range_stops_at_first_unaffordable_row(64);
}
#[test]
fn range_1024() {
    range_stops_at_first_unaffordable_row(1024);
}

#[test]
fn repeated_fields_charge_each_occurrence_and_respect_direct_limit() {
    let count = 1024;
    let (engine, mut session, table) = fixture(RespVersion::Resp3);
    let value = "q".repeat(64 * 1024);
    exec(&engine, &mut session, &["HSET", "gust", "a", &value]);
    let mut parts = vec!["HMGET", "gust"];
    parts.extend(std::iter::repeat_n("a", count));
    let start = table.batch_get_calls.load(Ordering::SeqCst);
    assert_eq!(
        run(&engine, &mut session, &parts, &mut (128 * 1024)),
        overflow()
    );
    assert_eq!(table.batch_get_calls.load(Ordering::SeqCst) - start, 1);
    assert_eq!(exec(&engine, &mut session, &parts), overflow());
}

#[test]
fn hmget_rejects_mixed_hits_and_misses_after_intervening_write() {
    for version in [RespVersion::Resp2, RespVersion::Resp3] {
        for field in ["f", "missing"] {
            let (engine, mut session, table) = fixture(version);
            let engine = Arc::new(engine);
            assert_eq!(
                exec(
                    &engine,
                    &mut session,
                    &["HSET", "h", "f", "old", "g", "before"]
                ),
                RespValue::Integer(2)
            );
            let writer = engine.clone();
            let mut other = session.clone();
            let hooks = table.clone();
            *table.before_batch_get_hook.lock() = Some(Box::new(move || {
                *hooks.before_batch_get_hook.lock() = Some(Box::new(move || {
                    assert_eq!(
                        exec(
                            &writer,
                            &mut other,
                            &["HSET", "h", "f", "new", "missing", "new", "g", "after"]
                        ),
                        RespValue::Integer(1)
                    );
                }));
            }));
            let start = table.batch_get_calls.load(Ordering::SeqCst);
            assert_eq!(
                run(
                    &engine,
                    &mut session,
                    &["HMGET", "h", field, "g", field],
                    &mut 256
                ),
                conflict()
            );
            // Two distinct HMGET reads plus the intervening HSET preflight.
            assert_eq!(table.batch_get_calls.load(Ordering::SeqCst) - start, 3);
        }
    }
}

#[test]
fn mget_bounds_reads_and_charges_nulls_and_duplicates() {
    for version in [RespVersion::Resp2, RespVersion::Resp3] {
        let (engine, mut session, table) = fixture(version);
        let value = "q".repeat(64 * 1024);
        for key in ["a", "b", "c", "d", "e"] {
            assert_eq!(
                exec(&engine, &mut session, &["SET", key, &value]),
                RespValue::ok()
            );
        }
        let parts = ["MGET", "a", "absent", "a"];
        let expected = RespValue::Array(vec![
            RespValue::bulk(value.clone()),
            RespValue::Null,
            RespValue::bulk(value),
        ]);
        let size = encode_to_bytes(&expected, version).len();
        assert_eq!(
            run(&engine, &mut session, &parts, &mut (size - 1)),
            overflow()
        );
        let mut remaining = size;
        assert_eq!(run(&engine, &mut session, &parts, &mut remaining), expected);
        assert_eq!(remaining, 0);
        let start = table.batch_get_calls.load(Ordering::SeqCst);
        assert_eq!(
            run(
                &engine,
                &mut session,
                &["MGET", "a", "b", "c", "d", "e"],
                &mut (256 * 1024)
            ),
            overflow()
        );
        assert_eq!(table.batch_get_calls.load(Ordering::SeqCst) - start, 4);
    }
}

#[test]
fn scan_charges_nested_array_and_cursor_digit_growth() {
    for version in [RespVersion::Resp2, RespVersion::Resp3] {
        let (engine, mut session, _) = fixture(version);
        for i in 0..256 {
            assert_eq!(
                exec(&engine, &mut session, &["SET", &format!("key-{i}"), "v"]),
                RespValue::ok()
            );
        }
        let parts = ["SCAN", "0", "COUNT", "1"];
        let RespValue::Array(first) = exec(&engine, &mut session, &parts) else {
            panic!("expected SCAN array")
        };
        assert!(matches!(&first[1],RespValue::Array(keys) if keys.len()==1));
        for i in 2..=9 {
            assert_eq!(
                exec(&engine, &mut session, &parts),
                RespValue::Array(vec![RespValue::bulk(i.to_string()), first[1].clone()])
            );
        }
        let expected = RespValue::Array(vec![RespValue::bulk("10"), first[1].clone()]);
        let mut size = encode_to_bytes(&expected, version).len();
        assert_eq!(
            run(&engine, &mut session, &parts, &mut (size - 1)),
            overflow()
        );
        assert_eq!(
            run(&engine, &mut session, &parts, &mut size),
            RespValue::Array(vec![RespValue::bulk("11"), first[1].clone()])
        );
        assert_eq!(size, 0);
    }
}

fn conflict() -> RespValue {
    RespValue::error("ERR concurrent modification conflict; retry command")
}

#[test]
fn atomic_replacement_between_batches_cannot_mix_endpoints() {
    let (engine, mut session, table) = fixture(RespVersion::Resp3);
    let engine = Arc::new(engine);
    let mut args = vec!["MGET".to_owned()];
    for i in 0..=contracts::table::MAX_BATCH_GET_ITEMS {
        let key = format!("k{i}");
        assert_eq!(
            exec(&engine, &mut session, &["SET", &key, "old"]),
            RespValue::ok()
        );
        args.push(key);
    }
    let writer = engine.clone();
    let mut peer = session.clone();
    let hooks = table.clone();
    let last = args.last().unwrap().clone();
    *table.before_batch_get_hook.lock() = Some(Box::new(move || {
        *hooks.before_batch_get_hook.lock() = Some(Box::new(move || {
            assert_eq!(
                exec(&writer, &mut peer, &["MSET", "k0", "new", &last, "new"]),
                RespValue::ok()
            );
        }));
    }));
    let request: Vec<_> = args.iter().map(String::as_str).collect();
    assert_eq!(exec(&engine, &mut session, &request), conflict());
    let RespValue::Array(values) = exec(&engine, &mut session, &request) else {
        panic!("expected stable retry")
    };
    assert_eq!(values[0], RespValue::bulk("new"));
    assert_eq!(values.last(), Some(&RespValue::bulk("new")));
}

#[test]
fn paged_hash_rejects_edits_expiry_and_recreation() {
    for change in ["edit", "expire", "recreate"] {
        let table = Arc::new(InMemoryTablePort::new());
        let clock = Arc::new(MockClock::new(1000));
        let engine = Arc::new(KvEngine::new(
            TableId(99),
            table.clone(),
            clock.clone(),
            None,
        ));
        let mut session = SessionState::new(1, "ns", "cl", false);
        assert_eq!(
            exec(
                &engine,
                &mut session,
                &["HSET", "h", "a", "old", "b", "old"]
            ),
            RespValue::integer(2)
        );
        assert_eq!(
            exec(&engine, &mut session, &["PEXPIRE", "h", "1"]),
            RespValue::integer(1)
        );
        let mut peer = session.clone();
        let writer = engine.clone();
        let hooks = table.clone();
        table.set_before_query_hook(Box::new(move || {
            hooks.set_before_query_hook(Box::new(move || {
                if change == "expire" {
                    clock.advance_ms(1);
                    return;
                }
                if change == "recreate" {
                    assert_eq!(
                        exec(&writer, &mut peer, &["DEL", "h"]),
                        RespValue::integer(1)
                    );
                }
                assert_eq!(
                    exec(&writer, &mut peer, &["HSET", "h", "a", "new", "b", "new"]),
                    RespValue::integer(if change == "edit" { 0 } else { 2 })
                );
            }));
        }));
        assert_eq!(
            run(&engine, &mut session, &["HGETALL", "h"], &mut 256),
            conflict(),
            "{change}"
        );
    }
}

#[test]
fn mset_sizes_only_winners_before_any_storage_call() {
    use contracts::table::{MAX_ITEM_BYTES, validated_item_bytes};
    use kvstore::engine::{schema, string::MAX_MSET_KEYS};
    let (engine, mut session, table) = fixture(RespVersion::Resp3);
    assert_eq!(
        exec(&engine, &mut session, &["SET", "ref", ""]),
        RespValue::ok()
    );
    let pk = schema::data_pk(&session.keyspace(), b"ref").unwrap();
    let root = table.get_raw_row(&pk, schema::META_SK).unwrap();
    let capacity = MAX_ITEM_BYTES - validated_item_bytes(&root, MAX_ITEM_BYTES).unwrap();
    let mut args = vec!["MSET".to_string()];
    for i in 0..MAX_MSET_KEYS {
        args.extend([format!("{i:03}"), "v".to_string()]);
    }
    let writes = table.transact_write_calls.load(Ordering::SeqCst);
    let queries = table.query_calls.load(Ordering::SeqCst);
    *table.read_observer.lock() = Some(Box::new(|_, _| panic!("unexpected read")));
    for size in [MAX_ITEM_BYTES + 1024, capacity + 1] {
        *args.last_mut().unwrap() = "v".repeat(size);
        let request: Vec<_> = args.iter().map(String::as_str).collect();
        assert!(matches!(
            exec(&engine, &mut session, &request),
            RespValue::SimpleError(_)
        ));
    }
    assert_eq!(table.query_calls.load(Ordering::SeqCst), queries);
    assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
    *table.read_observer.lock() = None;
    assert_eq!(
        exec(
            &engine,
            &mut session,
            &[
                "MSET",
                "key",
                &"x".repeat(capacity + 1),
                "key",
                &"y".repeat(capacity)
            ]
        ),
        RespValue::ok()
    );
    let pk = schema::data_pk(&session.keyspace(), b"key").unwrap();
    let root = table.get_raw_row(&pk, schema::META_SK).unwrap();
    assert_eq!(
        validated_item_bytes(&root, MAX_ITEM_BYTES).unwrap(),
        MAX_ITEM_BYTES
    );
}

#[test]
fn set_retries_only_project_fences_even_for_large_previous_values() {
    use std::sync::atomic::AtomicUsize;
    let (engine, mut session, table) = fixture(RespVersion::Resp3);
    let engine = Arc::new(engine);
    assert_eq!(
        exec(
            &engine,
            &mut session,
            &["SET", "k", &"x".repeat(399 * 1024)]
        ),
        RespValue::ok()
    );
    let reads = Arc::new(AtomicUsize::new(0));
    let count = reads.clone();
    *table.read_observer.lock() = Some(Box::new(move |projection, rows| {
        for row in rows {
            assert!(!row.contains_key("val"));
            if row.contains_key("t") {
                assert_eq!(projection, Some("t,v,r,inc,exp_ms"));
                count.fetch_add(1, Ordering::SeqCst);
            }
        }
    }));
    assert_eq!(
        exec(&engine, &mut session, &["SET", "k", "x", "NX"]),
        RespValue::Null
    );
    let writer = engine.clone();
    let mut peer = session.clone();
    table.set_before_write_hook(Box::new(move || {
        assert_eq!(
            exec(&writer, &mut peer, &["SET", "k", "peer"]),
            RespValue::ok()
        );
    }));
    assert_eq!(
        exec(&engine, &mut session, &["SET", "k", "winner", "XX"]),
        RespValue::ok()
    );
    assert_eq!(reads.load(Ordering::SeqCst), 4);
    *table.read_observer.lock() = None;
    assert_eq!(
        exec(&engine, &mut session, &["GET", "k"]),
        RespValue::bulk("winner")
    );
}

#[test]
fn malformed_watermarks_fail_identically_for_single_batch_and_planning() {
    use contracts::table::{
        AttributeValue, PutItemReq, ReturnValues, TablePort, kv_retirement::HIGH,
    };
    use kvstore::engine::schema;
    let (engine, mut session, table) = fixture(RespVersion::Resp3);
    let pk = schema::data_pk(&session.keyspace(), b"k").unwrap();
    assert_eq!(
        exec(&engine, &mut session, &["SET", "k", "old"]),
        RespValue::ok()
    );
    let mut hybrid = table.get_raw_row(&pk, schema::META_SK).unwrap();
    hybrid.insert("sk".into(), AttributeValue::S(schema::WATERMARK_SK.into()));
    hybrid.insert(HIGH.into(), AttributeValue::N("1".into()));
    assert_eq!(
        exec(&engine, &mut session, &["DEL", "k"]),
        RespValue::integer(1)
    );
    let mark = table.get_raw_row(&pk, schema::WATERMARK_SK).unwrap();
    assert_eq!(
        exec(&engine, &mut session, &["MGET", "k"]),
        RespValue::Array(vec![RespValue::Null])
    );
    let writes = table.transact_write_calls.load(Ordering::SeqCst);
    let mut malformed = vec![hybrid];
    for high in [
        AttributeValue::S("1".into()),
        AttributeValue::N("-1".into()),
    ] {
        let mut row = mark.clone();
        row.insert(HIGH.into(), high);
        malformed.push(row);
    }
    for item in malformed {
        table
            .put_item(&PutItemReq {
                table_id: TableId(99),
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        let error = exec(&engine, &mut session, &["GET", "k"]);
        assert!(matches!(error, RespValue::SimpleError(_)));
        for cmd in [
            &["MGET", "k"][..],
            &["SET", "k", "v"],
            &["MSET", "k", "v"],
            &["DEL", "k"],
        ] {
            assert_eq!(exec(&engine, &mut session, cmd), error);
        }
    }
    assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
}

#[test]
fn exists_rejects_create_delete_aba_on_a_miss() {
    let (engine, mut session, table) = fixture(RespVersion::Resp3);
    let engine = Arc::new(engine);
    let writer = engine.clone();
    let mut peer = session.clone();
    let hooks = table.clone();
    // R and M are initially absent. Create and remove R before validation.
    *table.before_batch_get_hook.lock() = Some(Box::new(move || {
        let again = hooks.clone();
        *hooks.before_batch_get_hook.lock() = Some(Box::new(move || {
            *again.before_batch_get_hook.lock() = Some(Box::new(move || {
                assert_eq!(
                    exec(&writer, &mut peer, &["SET", "a", "v"]),
                    RespValue::ok()
                );
                assert_eq!(
                    exec(&writer, &mut peer, &["DEL", "a"]),
                    RespValue::integer(1)
                );
            }));
        }));
    }));
    assert_eq!(
        exec(&engine, &mut session, &["EXISTS", "a", "b"]),
        conflict()
    );
    assert_eq!(
        exec(&engine, &mut session, &["EXISTS", "a", "b"]),
        RespValue::integer(0)
    );
}

#[test]
fn scan_returns_a_cursor_even_after_an_empty_stripe() {
    let (engine, mut session, table) = fixture(RespVersion::Resp3);
    let RespValue::Array(reply) = exec(&engine, &mut session, &["SCAN", "0"]) else {
        panic!("expected page")
    };
    assert_ne!(reply[0], RespValue::bulk("0"));
    assert_eq!(reply[1], RespValue::Array(vec![]));
    assert_eq!(table.query_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn set_preserves_legacy_value_and_rechecks_conditions_after_recreation() {
    use contracts::table::{
        AttributeValue, PutItemReq, ReturnValues, TablePort, kv_retirement::HIGH,
    };
    use kvstore::engine::schema;
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(1000));
    let engine = Arc::new(KvEngine::new(
        TableId(99),
        table.clone(),
        clock.clone(),
        None,
    ));
    let mut session = SessionState::new(1, "ns", "cl", false);
    let pk = schema::data_pk(&session.keyspace(), b"k").unwrap();
    assert_eq!(
        exec(&engine, &mut session, &["SET", "k", "legacy", "PX", "1"]),
        RespValue::ok()
    );
    let mut old = table.get_raw_row(&pk, schema::META_SK).unwrap();
    assert!(table.delete_raw_row(&pk, schema::META_SK));
    old.insert("sk".into(), AttributeValue::S(schema::WATERMARK_SK.into()));
    table
        .put_item(&PutItemReq {
            table_id: TableId(99),
            item: old,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    assert_eq!(
        exec(&engine, &mut session, &["SET", "k", "bad", "NX"]),
        RespValue::Null
    );
    assert_eq!(
        exec(&engine, &mut session, &["GET", "k"]),
        RespValue::bulk("legacy")
    );
    clock.advance_ms(1);
    assert_eq!(
        exec(&engine, &mut session, &["SET", "k", "bad", "XX"]),
        RespValue::Null
    );
    let writer = engine.clone();
    let mut peer = session.clone();
    table.set_before_write_hook(Box::new(move || {
        assert_eq!(
            exec(&writer, &mut peer, &["SET", "k", "winner", "NX"]),
            RespValue::ok()
        );
    }));
    assert_eq!(
        exec(&engine, &mut session, &["SET", "k", "stale", "NX"]),
        RespValue::Null
    );
    assert_eq!(
        exec(&engine, &mut session, &["GET", "k"]),
        RespValue::bulk("winner")
    );
    let mark = table.get_raw_row(&pk, schema::WATERMARK_SK).unwrap();
    assert_eq!(schema::get_u64_attr(&mark, HIGH).unwrap(), Some(2));
}

#[test]
fn scan_rejects_expiry_before_same_stripe_insert() {
    use kvstore::engine::schema::key_stripe;

    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(1000));
    let engine = Arc::new(KvEngine::new(
        TableId(99),
        table.clone(),
        clock.clone(),
        None,
    ));
    let mut session = SessionState::new(1, "ns", "cl", false);
    assert_eq!(key_stripe(b"E"), 0);
    assert_eq!(key_stripe(b"e"), 0);
    assert_eq!(
        exec(&engine, &mut session, &["SET", "E", "old", "PX", "1"]),
        RespValue::ok()
    );

    let writer = engine.clone();
    let mut peer = session.clone();
    table.set_before_query_hook(Box::new(move || {
        // E expired at 1001 ms, but its index TTL rounds up to 2 seconds.
        clock.advance_ms(2);
        assert_eq!(
            exec(&writer, &mut peer, &["SET", "e", "new"]),
            RespValue::ok()
        );
    }));

    let scan = ["SCAN", "0"];
    assert_eq!(exec(&engine, &mut session, &scan), conflict());
    let RespValue::Array(page) = exec(&engine, &mut session, &scan) else {
        panic!("expected a stable retry")
    };
    assert_eq!(page[1], RespValue::Array(vec![RespValue::bulk("e")]));
}
