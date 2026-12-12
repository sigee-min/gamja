//! Regression tests covering all 12 PR #719 round-1 review findings.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bytes::{Bytes, BytesMut};
use common::{InMemoryTablePort, MockClock, exec};
use contracts::table::{
    MAX_ITEM_BYTES, MAX_TRANSACT_WRITE_ITEMS, MAX_WIRE_FRAME_BYTES, TableId, TableRpcRequest,
    TransactWriteAction, TransactWriteReq, encode_rpc_request, validated_item_bytes,
};
use kvstore::engine::schema;
use kvstore::resp::{
    MAX_FRAME_BYTES, MAX_FRAME_NODES, RespDecodeError, RespDecoder, RespValue, RespVersion,
    decode_frame, encode_to_bytes,
};
use kvstore::{KvEngine, SessionState, StaticPasswordAuth};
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

/// Finding #1: Preserve durable key generations through DEL, immediate expiry, and root reaping
/// with retained children + retired-row reclamation.
#[test]
fn durable_key_generations_across_del_immediate_expiry_and_root_reaping() {
    let (engine, table, clock) = make_engine(10_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);
    let ks = sess.keyspace();

    // 1. DEL + recreate hash must never expose old field.
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h", "old_f", "old_v"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["DEL", "h"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h", "new_f", "new_v"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGET", "h", "old_f"]),
        RespValue::Null
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGETALL", "h"]),
        RespValue::Map(vec![(RespValue::bulk("new_f"), RespValue::bulk("new_v"))])
    );

    // 2. Immediate expiry (EXPIRE <= 0) + recreate must not expose old fields.
    assert_eq!(
        exec(&engine, &mut sess, &["EXPIRE", "h", "0"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h", "f3", "v3"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGET", "h", "new_f"]),
        RespValue::Null
    );

    // 3. Natural expiry + physical root reaping while child rows remain retained in TablePort.
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h2", "stale", "secret"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["EXPIRE", "h2", "5"]),
        RespValue::integer(1)
    );
    clock.advance_ms(6_000);
    let reaped = table.reap_expired_ttl_secs(clock.now_ms() / 1_000);
    assert!(reaped >= 1, "root R and/or scan index should be reaped");
    let pk2 = schema::data_pk(&ks, b"h2").unwrap();
    // Child row from gen 1 is still retained in TablePort!
    assert_eq!(table.rows_for_pk(&pk2).len(), 2);

    // Recreate h2: must bump to gen 2 and NOT expose gen-1 "stale" field.
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h2", "fresh", "ok"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGET", "h2", "stale"]),
        RespValue::Null
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGETALL", "h2"]),
        RespValue::Map(vec![(RespValue::bulk("fresh"), RespValue::bulk("ok"))])
    );

    // Reclaim retired gen-1 row explicitly.
    let reclaimed = engine.reclaim_retired_rows(&ks, b"h2", 100).unwrap();
    assert_eq!(reclaimed, 1);
    // Only M + live R + live gen-2 field remain under pk2.
    assert_eq!(table.rows_for_pk(&pk2).len(), 3);
}

/// Finding #2: Single authoritative expiry for live collection rows across TTL extension.
#[test]
fn extending_ttl_prevents_reaper_from_deleting_live_collection_rows() {
    let (engine, table, clock) = make_engine(1_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    // Create list & zset, set short TTL (10s), write elements while short TTL is active.
    assert_eq!(
        exec(&engine, &mut sess, &["RPUSH", "lst", "a"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["EXPIRE", "lst", "10"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["RPUSH", "lst", "b"]),
        RespValue::integer(2)
    );

    assert_eq!(
        exec(&engine, &mut sess, &["ZADD", "zs", "1", "m1"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["EXPIRE", "zs", "10"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["ZADD", "zs", "2", "m2"]),
        RespValue::integer(1)
    );

    // Extend both TTLs to 100s.
    assert_eq!(
        exec(&engine, &mut sess, &["EXPIRE", "lst", "100"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["EXPIRE", "zs", "100"]),
        RespValue::integer(1)
    );

    // Advance past original 10s deadline and run TtlReaper.
    clock.advance_ms(20_000);
    assert_eq!(table.reap_expired_ttl_secs(clock.now_ms() / 1_000), 0);

    assert_eq!(
        exec(&engine, &mut sess, &["LLEN", "lst"]),
        RespValue::integer(2)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["LRANGE", "lst", "0", "-1"]),
        RespValue::Array(vec![RespValue::bulk("a"), RespValue::bulk("b")])
    );
    assert_eq!(
        exec(&engine, &mut sess, &["ZCARD", "zs"]),
        RespValue::integer(2)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["ZRANGE", "zs", "0", "-1"]),
        RespValue::Array(vec![RespValue::bulk("m1"), RespValue::bulk("m2")])
    );
}

/// Finding #3: Conditional/atomic read-modify-write across independent sessions.
#[test]
fn concurrent_session_interleavings_for_incr_set_nx_zadd_and_expire() {
    let (engine, table, _clock) = make_engine(1_000);
    let mut s1 = SessionState::new(1, "ns", "cl", false);
    let mut s2 = SessionState::new(2, "ns", "cl", false);

    // 1. Two interleaved INCR calls on independent sessions must return 1 and 2.
    let eng_c = engine.clone();
    let mut s2_clone = s2.clone();
    table.set_before_write_hook(Box::new(move || {
        assert_eq!(
            exec(&eng_c, &mut s2_clone, &["INCR", "cnt"]),
            RespValue::integer(1)
        );
    }));
    // s1 read None, then s2 committed 1 before s1's conditional write -> s1 retries and returns 2.
    assert_eq!(
        exec(&engine, &mut s1, &["INCR", "cnt"]),
        RespValue::integer(2)
    );
    assert_eq!(
        exec(&engine, &mut s2, &["GET", "cnt"]),
        RespValue::bulk("2")
    );

    // 2. Two interleaved SET NX calls: only one succeeds, the other returns Null.
    let eng_c = engine.clone();
    let mut s2_clone = s2.clone();
    table.set_before_write_hook(Box::new(move || {
        assert_eq!(
            exec(&eng_c, &mut s2_clone, &["SET", "lock", "s2", "NX"]),
            RespValue::ok()
        );
    }));
    assert_eq!(
        exec(&engine, &mut s1, &["SET", "lock", "s1", "NX"]),
        RespValue::Null
    );
    assert_eq!(
        exec(&engine, &mut s2, &["GET", "lock"]),
        RespValue::bulk("s2")
    );

    // 3. Interleaved ZADD score updates must never leave duplicate ZS: score rows.
    assert_eq!(
        exec(&engine, &mut s1, &["ZADD", "z", "1", "m"]),
        RespValue::integer(1)
    );
    let eng_c = engine.clone();
    let mut s2_clone = s2.clone();
    table.set_before_write_hook(Box::new(move || {
        assert_eq!(
            exec(&eng_c, &mut s2_clone, &["ZADD", "z", "2", "m"]),
            RespValue::integer(0)
        );
    }));
    assert_eq!(
        exec(&engine, &mut s1, &["ZADD", "z", "3", "m"]),
        RespValue::integer(0)
    );
    assert_eq!(
        exec(&engine, &mut s1, &["ZCARD", "z"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut s1, &["ZRANGE", "z", "0", "-1", "WITHSCORES"]),
        RespValue::Array(vec![RespValue::bulk("m"), RespValue::Double(3.0)])
    );
    let pk = schema::data_pk(&s1.keyspace(), b"z").unwrap();
    let zs_rows = table
        .rows_for_pk(&pk)
        .into_iter()
        .filter(|(sk, _)| sk.starts_with("ZS:"))
        .count();
    assert_eq!(
        zs_rows, 1,
        "must not leave duplicate ZS rows after concurrent score update"
    );
}

/// Finding #4: Unprocessed batch retry/fail-closed.
#[test]
fn incomplete_batch_reads_retry_then_fail_closed() {
    let (engine, table, _clock) = make_engine(1_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    assert_eq!(
        exec(
            &engine,
            &mut sess,
            &["MSET", "k1", "v1", "k2", "v2", "k3", "v3"]
        ),
        RespValue::ok()
    );

    // Partial-success batch_get (unprocessed_keys returned once): retried transparently.
    table.unprocessed_get_remaining.store(1, Ordering::SeqCst);
    assert_eq!(
        exec(&engine, &mut sess, &["MGET", "k1", "k2", "k3"]),
        RespValue::Array(vec![
            RespValue::bulk("v1"),
            RespValue::bulk("v2"),
            RespValue::bulk("v3"),
        ])
    );

    // Persistent unprocessed batch_get: must fail closed (never return Null for existing keys).
    table.always_unprocessed_get.store(true, Ordering::SeqCst);
    assert!(matches!(
        exec(&engine, &mut sess, &["MGET", "k1", "k2"]),
        RespValue::SimpleError(_)
    ));
    table.always_unprocessed_get.store(false, Ordering::SeqCst);
}

#[test]
fn pushes_budget_the_index_only_on_creation_and_leave_no_rejected_rows() {
    for cmd in ["LPUSH", "RPUSH"] {
        let (engine, table, clock) = make_engine(1000);
        let mut sess = SessionState::new(1, "ns", "cl", false);
        let key = "cobalt:queue/47";
        let pk = schema::data_pk(&sess.keyspace(), key.as_bytes()).unwrap();
        let mut len = 0;
        for limit in [MAX_TRANSACT_WRITE_ITEMS - 3, MAX_TRANSACT_WRITE_ITEMS - 1] {
            let before = table.rows_for_pk(&pk);
            let writes = table.transact_write_calls.load(Ordering::SeqCst);
            let mut push = vec![cmd, key];
            push.extend(std::iter::repeat_n("accepted", limit));
            push.push("rejected");
            assert_eq!(
                exec(&engine, &mut sess, &push),
                RespValue::error("ERR list push exceeds atomic transaction limit")
            );
            assert_eq!(table.rows_for_pk(&pk), before);
            assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
            assert_eq!(table.batch_write_calls.load(Ordering::SeqCst), 0);
            assert_eq!(table.row_count(), if len == 0 { 0 } else { len + 3 });
            push.pop();
            len += limit;
            assert_eq!(
                exec(&engine, &mut sess, &push),
                RespValue::integer(len as i64)
            );
        }
        let reopened = KvEngine::new(TableId(99), table.clone(), clock, None);
        assert_eq!(
            exec(&reopened, &mut sess, &["LRANGE", key, "0", "-1"]),
            RespValue::Array(vec![RespValue::bulk("accepted"); len])
        );
        assert_eq!(
            exec(&reopened, &mut sess, &["DEL", key]),
            RespValue::integer(1)
        );
        assert_eq!(table.row_count(), 1);
    }
}

#[test]
fn full_live_push_replans_after_competing_writer_without_overwriting_slots() {
    for cmd in ["LPUSH", "RPUSH"] {
        let (engine, table, clock) = make_engine(1000);
        let mut sess = SessionState::new(1, "ns", "cl", false);
        let key = "quartz/δ:71";
        assert_eq!(
            exec(&engine, &mut sess, &[cmd, key, "seed"]),
            RespValue::integer(1)
        );
        let other = KvEngine::new(TableId(99), table.clone(), clock.clone(), None);
        table.set_before_write_hook(Box::new(move || {
            let mut writer = SessionState::new(1, "ns", "cl", false);
            assert_eq!(
                exec(&other, &mut writer, &[cmd, key, "winner"]),
                RespValue::integer(2)
            );
        }));
        let values: Vec<_> = (1..MAX_TRANSACT_WRITE_ITEMS)
            .map(|i| format!("slot-{i}"))
            .collect();
        let mut push = vec![cmd, key];
        push.extend(values.iter().map(String::as_str));
        let mut expected = vec![RespValue::bulk("seed"), RespValue::bulk("winner")];
        expected.extend(values.iter().cloned().map(RespValue::bulk));
        if cmd == "LPUSH" {
            expected.reverse();
        }
        assert_eq!(
            exec(&engine, &mut sess, &push),
            RespValue::integer(expected.len() as i64)
        );
        assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 4);
        assert_eq!(table.batch_write_calls.load(Ordering::SeqCst), 0);
        drop(engine);
        let reopened = KvEngine::new(TableId(99), table.clone(), clock, None);
        assert_eq!(table.row_count(), expected.len() + 3);
        assert_eq!(
            exec(&reopened, &mut sess, &["LRANGE", key, "0", "-1"]),
            RespValue::Array(expected)
        );
        assert_eq!(
            exec(&reopened, &mut sess, &["DEL", key]),
            RespValue::integer(1)
        );
        assert_eq!(table.row_count(), 1);
    }
}

#[test]
fn push_preflights_every_slot_before_writing() {
    let (engine, table, _) = make_engine(1000);
    let mut sess = SessionState::new(1, "ns", "cl", false);
    let key = "byte-limit";
    let pk = schema::data_pk(&sess.keyspace(), key.as_bytes()).unwrap();
    assert_eq!(
        exec(&engine, &mut sess, &["RPUSH", key, ""]),
        RespValue::integer(1)
    );
    let empty = table.get_raw_row(&pk, &schema::list_sk(1, 0)).unwrap();
    let limit = MAX_ITEM_BYTES - validated_item_bytes(&empty, MAX_ITEM_BYTES).unwrap();
    let value = "v".repeat(limit);
    assert_eq!(
        exec(&engine, &mut sess, &["LPUSH", key, &value]),
        RespValue::integer(2)
    );
    let before = table.rows_for_pk(&pk);
    let oversized = format!("{value}!");
    assert!(
        matches!(exec(&engine,&mut sess,&["RPUSH",key,"early",&oversized]),
        RespValue::SimpleError(e) if e.starts_with(b"ERR value exceeds storage limit"))
    );
    assert_eq!(table.rows_for_pk(&pk), before);
    assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 2);
    assert_eq!(table.batch_write_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn push_frame_includes_metadata_condition_and_key_index() {
    let (engine, table, _) = make_engine(1000);
    let mut sess = SessionState::new(1, "ns", "cl", false);
    let ks = sess.keyspace();
    let key = "frame-limit";
    let pk = schema::data_pk(&ks, key.as_bytes()).unwrap();
    // Measure the fixed overhead using real rows from an empty-payload push.
    let count = MAX_WIRE_FRAME_BYTES.div_ceil(MAX_ITEM_BYTES);
    let mut probe = vec!["RPUSH", key];
    probe.resize(count + 2, "");
    assert_eq!(
        exec(&engine, &mut sess, &probe),
        RespValue::integer(count as i64)
    );
    let mut items: Vec<_> = table
        .rows_for_pk(&pk)
        .into_iter()
        .map(|(sk, item)| TransactWriteAction::Put {
            table_id: TableId(99),
            item,
            condition: (sk == schema::META_SK || sk == schema::WATERMARK_SK)
                .then(|| schema::meta_cas_condition(None)),
        })
        .collect();
    items.push(TransactWriteAction::Put {
        table_id: TableId(99),
        item: schema::key_index_item(&ks, key.as_bytes(), 1, None).unwrap(),
        condition: None,
    });
    let overhead = encode_rpc_request(&TableRpcRequest::TransactWrite(TransactWriteReq {
        client_request_token: None,
        items,
    }))
    .unwrap()
    .len();
    let payload = MAX_WIRE_FRAME_BYTES - overhead;
    let value = "x".repeat(payload / count);
    let last = "y".repeat(payload / count + payload % count);
    let oversized = format!("{last}!");
    let (engine, table, _) = make_engine(1000);
    let mut push = vec!["RPUSH", key];
    push.resize(count + 1, value.as_str());
    push.push(&oversized);
    assert!(matches!(exec(&engine,&mut sess,&push),
        RespValue::SimpleError(e) if e.starts_with(b"ERR request exceeds TablePort frame budget")));
    assert_eq!(table.row_count(), 0);
    assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 0);
    assert_eq!(table.batch_write_calls.load(Ordering::SeqCst), 0);
    push.pop();
    push.push(&last);
    assert_eq!(
        exec(&engine, &mut sess, &push),
        RespValue::integer(count as i64)
    );
}

#[test]
fn draining_recreated_list_reclaims_orphaned_slots() {
    for command in ["LPOP", "RPOP"] {
        let (engine, table, _) = make_engine(1000);
        let mut sess = SessionState::new(1, "ns", "cl", false);
        let key = "retired-list";
        let pk = schema::data_pk(&sess.keyspace(), key.as_bytes()).unwrap();
        assert_eq!(
            exec(&engine, &mut sess, &["RPUSH", key, "old"]),
            RespValue::integer(1)
        );
        assert!(table.delete_raw_row(&pk, schema::META_SK));
        assert_eq!(
            exec(&engine, &mut sess, &["RPUSH", key, "live"]),
            RespValue::integer(1)
        );
        assert_eq!(
            exec(&engine, &mut sess, &[command, key]),
            RespValue::bulk("live")
        );
        assert_eq!(table.row_count(), 1);
    }
}

/// Finding #5 & #6: Total RESP frame byte/node budgets, incremental decoding, and single-line framing.
#[test]
fn resp_frame_budgets_incremental_decoding_and_single_line_invariants() {
    // 1. Frame exceeding MAX_FRAME_BYTES while each child bulk is < MAX_BULK_BYTES (2 x 3 MiB).
    let mut buf = BytesMut::new();
    let three_mib = 3 * 1024 * 1024;
    buf.extend_from_slice(format!("*2\r\n${three_mib}\r\n").as_bytes());
    buf.extend_from_slice(&vec![b'a'; three_mib]);
    buf.extend_from_slice(format!("\r\n${three_mib}\r\n").as_bytes());
    // Notice the 2nd bulk body hasn't even arrived yet; must fail immediately before allocating/buffering.
    assert!(matches!(
        decode_frame(&mut buf),
        Err(RespDecodeError::FrameTooLarge { max, .. }) if max == MAX_FRAME_BYTES
    ));

    // 2. Frame exceeding MAX_FRAME_NODES while each array is < MAX_ARRAY_LEN (*10 of *500 = 5011 nodes).
    let mut nodes_buf = BytesMut::from("*10\r\n");
    for _ in 0..9 {
        nodes_buf.extend_from_slice(b"*500\r\n");
        for _ in 0..500 {
            nodes_buf.extend_from_slice(b"_\r\n");
        }
    }
    assert!(matches!(
        decode_frame(&mut nodes_buf),
        Err(RespDecodeError::TooManyNodes { max, .. }) if max == MAX_FRAME_NODES
    ));

    // 3. Fragmented input with incremental RespDecoder.
    let wire = b"*3\r\n$3\r\nSET\r\n$3\r\nfoo\r\n$3\r\nbar\r\n";
    let mut dec = RespDecoder::new();
    let mut stream = BytesMut::new();
    let mut decoded = None;
    for &byte in wire {
        stream.extend_from_slice(&[byte]);
        if let Some(v) = dec.decode(&mut stream).unwrap() {
            decoded = Some(v);
        }
    }
    assert_eq!(
        decoded,
        Some(RespValue::Array(vec![
            RespValue::bulk("SET"),
            RespValue::bulk("foo"),
            RespValue::bulk("bar"),
        ]))
    );

    // 4. Single-line encoding invariant: CR/LF in SimpleString and SimpleError are sanitized.
    let bad_err = encode_to_bytes(
        &RespValue::error("ERR bad\r\n+INJECTED"),
        RespVersion::Resp2,
    );
    assert!(bad_err.ends_with(b"\r\n"));
    let body = &bad_err[..bad_err.len() - 2];
    assert!(!body.contains(&b'\r') && !body.contains(&b'\n'));

    let bad_simple = encode_to_bytes(&RespValue::simple_string("OK\r\n+FAKE"), RespVersion::Resp3);
    let sbody = &bad_simple[..bad_simple.len() - 2];
    assert!(!sbody.contains(&b'\r') && !sbody.contains(&b'\n'));

    // 5. BulkString preserves embedded CR/LF verbatim.
    let bulk = encode_to_bytes(&RespValue::bulk("a\r\nb"), RespVersion::Resp2);
    assert_eq!(&bulk[..], b"$4\r\na\r\nb\r\n");

    // 6. Decoder rejects embedded CR in line-oriented frames.
    for malformed in [
        &b"+OK\rEXTRA\r\n"[..],
        &b"-ERR\rBAD\r\n"[..],
        &b"PING \rFOO\r\n"[..],
    ] {
        let mut b = BytesMut::from(malformed);
        assert_eq!(decode_frame(&mut b), Err(RespDecodeError::InvalidCrlf));
    }
}

/// Finding #7: Numeric SCAN cursors, empty key continuation, and lossless binary MATCH.
#[test]
fn scan_numeric_cursors_empty_key_and_lossless_binary_match() {
    let (engine, _table, _clock) = make_engine(1_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    // Insert empty key + distinct non-UTF-8 binary keys + normal keys.
    let binary_keys: Vec<&[u8]> = vec![b"", b"\xffa", b"\xfea", b"\x00\xff", b"alpha", b"beta"];
    for k in &binary_keys {
        assert_eq!(
            engine.execute(
                &mut sess,
                &[
                    Bytes::from_static(b"SET"),
                    Bytes::copy_from_slice(k),
                    Bytes::from_static(b"v"),
                ]
            ),
            RespValue::ok()
        );
    }

    // Paginate with COUNT 1; every returned cursor must parse as u64!
    let mut cursor = "0".to_owned();
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    for step in 0..64 {
        let resp = exec(&engine, &mut sess, &["SCAN", &cursor, "COUNT", "1"]);
        let RespValue::Array(parts) = resp else {
            panic!("expected SCAN array at step {step}");
        };
        let RespValue::BulkString(cur_bytes) = &parts[0] else {
            panic!("expected bulk cursor");
        };
        let cur_str = std::str::from_utf8(cur_bytes).expect("numeric ASCII cursor");
        let parsed: u64 = cur_str.parse().expect("cursor must be numeric u64");
        let RespValue::Array(keys) = &parts[1] else {
            panic!("expected key array");
        };
        for k in keys {
            if let RespValue::BulkString(b) = k {
                assert!(seen.insert(b.to_vec()), "duplicate key in SCAN: {b:?}");
            }
        }
        cursor = cur_str.to_owned();
        if parsed == 0 {
            break;
        }
    }
    assert_eq!(cursor, "0");
    assert_eq!(seen.len(), binary_keys.len());
    for k in &binary_keys {
        assert!(seen.contains(*k), "missing key {k:?}");
    }

    // Lossless binary MATCH: b"\xff*" matches b"\xffa" but NOT b"\xfea".
    let mut matched: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut cur = Bytes::from_static(b"0");
    loop {
        let resp = engine.execute(
            &mut sess,
            &[
                Bytes::from_static(b"SCAN"),
                cur.clone(),
                Bytes::from_static(b"MATCH"),
                Bytes::from_static(b"\xff*"),
                Bytes::from_static(b"COUNT"),
                Bytes::from_static(b"50"),
            ],
        );
        let RespValue::Array(parts) = resp else {
            panic!("expected SCAN array");
        };
        let RespValue::BulkString(next_cur) = &parts[0] else {
            panic!("expected cursor");
        };
        if let RespValue::Array(items) = &parts[1] {
            for item in items {
                if let RespValue::BulkString(b) = item {
                    matched.insert(b.to_vec());
                }
            }
        }
        if next_cur.as_ref() == b"0" {
            break;
        }
        cur = next_cur.clone();
    }
    assert_eq!(matched, BTreeSet::from([b"\xffa".to_vec()]));
}

/// Finding #8 & #9: Bounded ZRANGE work on multi-page ZSet, raw-byte tie-breaking, and RESP2/RESP3 score shapes.
#[test]
fn zrange_bounded_reads_raw_byte_tiebreak_and_resp2_resp3_wire_shapes() {
    let (engine, table, _clock) = make_engine(1_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    // Populate 1,100 members (spans >1 MAX_QUERY_LIMIT=1024 page).
    for batch in (0..1_100).step_by(50) {
        let mut args = vec![Bytes::from_static(b"ZADD"), Bytes::from_static(b"bigz")];
        for i in batch..(batch + 50) {
            args.push(Bytes::from(format!("{i}")));
            args.push(Bytes::from(format!("m{i:04}")));
        }
        assert_eq!(engine.execute(&mut sess, &args), RespValue::integer(50));
    }

    // ZRANGE 0 0 must issue ONLY 1 query (not scan all pages).
    table.query_calls.store(0, Ordering::SeqCst);
    assert_eq!(
        exec(&engine, &mut sess, &["ZRANGE", "bigz", "0", "0"]),
        RespValue::Array(vec![RespValue::bulk("m0000")])
    );
    assert_eq!(table.query_calls.load(Ordering::SeqCst), 1);

    // ZRANGE -1 -1 must ALSO issue ONLY 1 query (reverse scan from back).
    table.query_calls.store(0, Ordering::SeqCst);
    assert_eq!(
        exec(&engine, &mut sess, &["ZRANGE", "bigz", "-1", "-1"]),
        RespValue::Array(vec![RespValue::bulk("m1099")])
    );
    assert_eq!(table.query_calls.load(Ordering::SeqCst), 1);

    // Exact raw-byte tie-breaking on equal scores (0x00 < 0x09 < 0x0a < 0x7f < 0x80 < 0xff).
    let raw_members: Vec<&[u8]> = vec![b"\xff", b"\x0a", b"\x00", b"\x80", b"\x09", b"\x7f"];
    let mut zadd_args = vec![Bytes::from_static(b"ZADD"), Bytes::from_static(b"tie")];
    for m in &raw_members {
        zadd_args.push(Bytes::from_static(b"1.5"));
        zadd_args.push(Bytes::copy_from_slice(m));
    }
    assert_eq!(engine.execute(&mut sess, &zadd_args), RespValue::integer(6));
    assert_eq!(
        exec(&engine, &mut sess, &["ZRANGE", "tie", "0", "-1"]),
        RespValue::Array(vec![
            RespValue::BulkString(Bytes::from_static(b"\x00")),
            RespValue::BulkString(Bytes::from_static(b"\x09")),
            RespValue::BulkString(Bytes::from_static(b"\x0a")),
            RespValue::BulkString(Bytes::from_static(b"\x7f")),
            RespValue::BulkString(Bytes::from_static(b"\x80")),
            RespValue::BulkString(Bytes::from_static(b"\xff")),
        ])
    );

    // RESP2 vs RESP3 wire shapes for ZSCORE and ZRANGE WITHSCORES.
    assert_eq!(
        exec(
            &engine,
            &mut sess,
            &["ZADD", "scores", "1.5", "a", "2.5", "b"]
        ),
        RespValue::integer(2)
    );
    let r2_score = encode_to_bytes(
        &exec(&engine, &mut sess, &["ZSCORE", "scores", "a"]),
        sess.resp_version,
    );
    assert_eq!(&r2_score[..], b"$3\r\n1.5\r\n");
    let r2_range = encode_to_bytes(
        &exec(
            &engine,
            &mut sess,
            &["ZRANGE", "scores", "0", "-1", "WITHSCORES"],
        ),
        sess.resp_version,
    );
    assert_eq!(
        &r2_range[..],
        b"*4\r\n$1\r\na\r\n$3\r\n1.5\r\n$1\r\nb\r\n$3\r\n2.5\r\n"
    );

    // Negotiate RESP3 via HELLO 3.
    assert!(matches!(
        exec(&engine, &mut sess, &["HELLO", "3"]),
        RespValue::Map(_)
    ));
    assert_eq!(sess.resp_version, RespVersion::Resp3);
    let r3_score = encode_to_bytes(
        &exec(&engine, &mut sess, &["ZSCORE", "scores", "a"]),
        sess.resp_version,
    );
    assert_eq!(&r3_score[..], b",1.5\r\n");
    let r3_range = encode_to_bytes(
        &exec(
            &engine,
            &mut sess,
            &["ZRANGE", "scores", "0", "-1", "WITHSCORES"],
        ),
        sess.resp_version,
    );
    assert_eq!(
        &r3_range[..],
        b"*2\r\n*2\r\n$1\r\na\r\n,1.5\r\n*2\r\n$1\r\nb\r\n,2.5\r\n"
    );
}

/// Finding #10 & #12: Preflight 400 KiB item size limit before writing any chunk + Auth Debug redaction.
#[test]
fn preflight_storage_size_limits_and_auth_debug_redaction() {
    let (engine, table, _clock) = make_engine(1_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    // 450 KiB value exceeds 400 KiB MAX_ITEM_BYTES -> rejected before calling TablePort.
    let oversized = Bytes::from(vec![b'x'; 450 * 1024]);
    let resp = engine.execute(
        &mut sess,
        &[
            Bytes::from_static(b"SET"),
            Bytes::from_static(b"big"),
            oversized.clone(),
        ],
    );
    assert!(matches!(resp, RespValue::SimpleError(_)));
    assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 0);
    assert_eq!(table.row_count(), 0);

    // MSET with one valid key and one oversized key -> rejected before writing anything.
    let resp = engine.execute(
        &mut sess,
        &[
            Bytes::from_static(b"MSET"),
            Bytes::from_static(b"ok_key"),
            Bytes::from_static(b"small"),
            Bytes::from_static(b"bad_key"),
            oversized,
        ],
    );
    assert!(matches!(resp, RespValue::SimpleError(_)));
    assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), 0);
    assert_eq!(table.row_count(), 0);

    // Finding #12: StaticPasswordAuth Debug output must redact the stored password.
    let auth = StaticPasswordAuth::new("admin", "super-secret-password-98765");
    let dbg = format!("{auth:?}");
    assert!(!dbg.contains("super-secret-password-98765"));
    assert!(dbg.contains("REDACTED"));
}

#[test]
fn batch_metadata_corruption_matches_get_even_with_absent_keys() {
    use contracts::table::{PutItemReq, ReturnValues, TablePort};

    let (engine, table, _) = make_engine(1_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);
    assert_eq!(
        exec(&engine, &mut sess, &["MSET", "live", "v", "bad", "x"]),
        RespValue::ok()
    );
    let pk = schema::data_pk(&sess.keyspace(), b"bad").unwrap();
    let mut item = table.get_raw_row(&pk, schema::META_SK).unwrap();
    item.remove(schema::ATTR_INCARNATION).unwrap();
    table
        .put_item(&PutItemReq {
            table_id: TableId(99),
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();

    let error = exec(&engine, &mut sess, &["GET", "bad"]);
    assert_eq!(
        error,
        RespValue::error("ERR corrupt key metadata: missing incarnation")
    );
    for cmd in ["MGET", "EXISTS"] {
        assert_eq!(
            exec(&engine, &mut sess, &[cmd, "missing", "live", "bad"]),
            error,
            "{cmd}"
        );
    }
}

#[test]
fn batch_metadata_preserves_absence_expiry_types_and_duplicates() {
    let (engine, _, clock) = make_engine(1_000);
    let mut sess = SessionState::new(1, "ns", "cl", false);
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "live", "v"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "old", "x", "PX", "1"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "hash", "f", "v"]),
        RespValue::integer(1)
    );
    clock.advance_ms(1);
    let mut args = ["MGET", "live", "missing", "old", "hash", "live"];
    assert_eq!(
        exec(&engine, &mut sess, &args),
        RespValue::Array(vec![
            RespValue::bulk("v"),
            RespValue::Null,
            RespValue::Null,
            RespValue::Null,
            RespValue::bulk("v")
        ])
    );
    args[0] = "EXISTS";
    assert_eq!(exec(&engine, &mut sess, &args), RespValue::integer(3));
}
