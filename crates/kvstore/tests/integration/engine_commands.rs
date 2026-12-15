//! Comprehensive integration tests for the `TablePort` DDB command engine.

use crate::common;

use contracts::table::{MAX_ITEM_BYTES, MAX_TRANSACT_WRITE_ITEMS, MAX_WIRE_FRAME_BYTES};
use kvstore::engine::schema::MAX_FIELD_BYTES;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use common::{InMemoryTablePort, MockClock, exec};
use contracts::table::{AttributeValue, TableId};
use kvstore::engine::schema::{ATTR_TTL_SECS, ERR_NOAUTH, ERR_WRONGTYPE, MAX_KEY_BYTES, data_pk};
use kvstore::{Keyspace, KvEngine, RespValue, RespVersion, SessionState, StaticPasswordAuth};

fn make_engine(
    initial_ms: u64,
    auth: Option<Arc<dyn kvstore::AuthVerifier>>,
) -> (KvEngine, Arc<InMemoryTablePort>, Arc<MockClock>) {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(initial_ms));
    let engine = KvEngine::new(TableId(7), table.clone(), clock.clone(), auth);
    (engine, table, clock)
}

#[test]
fn member_scan_bounds_scope_and_match() {
    let (engine, _, _) = make_engine(1000, None);
    let mut s = SessionState::new(1, "ns", "alpha", false);
    let mut other = SessionState::new(2, "ns", "beta", false);
    for (cmd, seed, width) in [
        ("HSCAN", vec!["HSET", "h", "a", "1", "b", "2", "c", "3"], 2),
        ("SSCAN", vec!["SADD", "s", "a", "b", "c"], 1),
    ] {
        let key = seed[1];
        assert_eq!(exec(&engine, &mut s, &seed), RespValue::integer(3));
        assert_eq!(exec(&engine, &mut other, &seed), RespValue::integer(3));
        let mut token = "0".to_string();
        let mut seen = Vec::new();
        for _ in 0..5 {
            let RespValue::Array(parts) = exec(
                &engine,
                &mut s,
                &[cmd, key, &token, "COUNT", "1", "MATCH", "[ac]"],
            ) else {
                panic!()
            };
            let [RespValue::BulkString(next), RespValue::Array(values)] = parts.as_slice() else {
                panic!()
            };
            assert!(values.len() <= width);
            seen.extend_from_slice(values);
            token = String::from_utf8(next.to_vec()).unwrap();
            if token == "0" {
                break;
            }
            assert_eq!(
                exec(&engine, &mut other, &[cmd, key, &token]),
                RespValue::error("ERR invalid cursor")
            );
            assert_eq!(
                exec(&engine, &mut s, &["SCAN", &token]),
                RespValue::error("ERR invalid cursor")
            );
        }
        assert_eq!(token, "0");
        let expected = if width == 2 {
            vec!["a", "1", "c", "3"]
        } else {
            vec!["a", "c"]
        };
        assert_eq!(
            seen,
            expected
                .into_iter()
                .map(RespValue::bulk)
                .collect::<Vec<_>>()
        );
        for bad in ["0", "-1", "bad"] {
            assert!(matches!(
                exec(&engine, &mut s, &[cmd, key, "0", "COUNT", bad]),
                RespValue::SimpleError(_)
            ));
        }
        let args = [
            bytes::Bytes::copy_from_slice(cmd.as_bytes()),
            bytes::Bytes::copy_from_slice(key.as_bytes()),
            bytes::Bytes::from_static(b"0"),
        ];
        let mut budget = 16;
        assert!(matches!(
            engine.execute_with_budget(&mut s, &args, &mut budget),
            RespValue::SimpleError(_)
        ));
    }
    assert_eq!(
        exec(&engine, &mut s, &["SSCAN", "h", "0"]),
        RespValue::error(ERR_WRONGTYPE)
    );
    assert_eq!(
        exec(&engine, &mut s, &["HSCAN", "s", "0"]),
        RespValue::error(ERR_WRONGTYPE)
    );
}

#[test]
fn connection_auth_hello_select_client_and_quit() {
    let auth = Arc::new(StaticPasswordAuth::new("default", "s3cr3t"));
    let (engine, _table, _clock) = make_engine(1_000, Some(auth));
    let mut sess = SessionState::new(42, "tenant-a", "cluster-1", true);

    // Unauthenticated commands return NOAUTH.
    assert_eq!(
        exec(&engine, &mut sess, &["PING"]),
        RespValue::error(ERR_NOAUTH)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["GET", "k"]),
        RespValue::error(ERR_NOAUTH)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HELLO", "3"]),
        RespValue::error(ERR_NOAUTH)
    );

    // Wrong password rejected.
    let bad = exec(&engine, &mut sess, &["AUTH", "wrong"]);
    assert!(matches!(bad, RespValue::SimpleError(ref e) if e.starts_with(b"WRONGPASS")));
    assert!(!sess.authenticated);

    // HELLO 3 with AUTH + SETNAME authenticates and switches protocol version.
    let hello = exec(
        &engine,
        &mut sess,
        &[
            "HELLO", "3", "AUTH", "default", "s3cr3t", "SETNAME", "web-1",
        ],
    );
    assert!(matches!(hello, RespValue::Map(_)));
    assert!(sess.authenticated);
    assert_eq!(sess.resp_version, RespVersion::Resp3);
    assert_eq!(sess.client_name.as_deref(), Some("web-1"));

    // PING, CLIENT, SELECT, HELLO 2, QUIT.
    assert_eq!(exec(&engine, &mut sess, &["PING"]), RespValue::pong());
    assert_eq!(
        exec(&engine, &mut sess, &["PING", "hi"]),
        RespValue::bulk("hi")
    );
    assert_eq!(
        exec(&engine, &mut sess, &["CLIENT", "ID"]),
        RespValue::integer(42)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["CLIENT", "GETNAME"]),
        RespValue::bulk("web-1")
    );
    assert_eq!(
        exec(&engine, &mut sess, &["CLIENT", "SETNAME", "worker"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut sess, &["CLIENT", "GETNAME"]),
        RespValue::bulk("worker")
    );
    assert!(matches!(
        exec(&engine, &mut sess, &["CLIENT", "INFO"]),
        RespValue::BulkString(_)
    ));

    assert_eq!(exec(&engine, &mut sess, &["SELECT", "15"]), RespValue::ok());
    assert_eq!(sess.db, 15);
    assert!(matches!(
        exec(&engine, &mut sess, &["SELECT", "16"]),
        RespValue::SimpleError(_)
    ));
    assert!(matches!(
        exec(&engine, &mut sess, &["SELECT", "-1"]),
        RespValue::SimpleError(_)
    ));

    assert!(matches!(
        exec(&engine, &mut sess, &["HELLO", "99"]),
        RespValue::SimpleError(ref e) if e.starts_with(b"NOPROTO")
    ));
    let hello2 = exec(&engine, &mut sess, &["HELLO", "2"]);
    assert!(matches!(hello2, RespValue::Map(_)));
    assert_eq!(sess.resp_version, RespVersion::Resp2);

    assert_eq!(exec(&engine, &mut sess, &["QUIT"]), RespValue::ok());
    assert!(sess.quit_requested);
}

#[test]
fn tenant_cluster_db_isolation_and_oversized_key_rejection() {
    let (engine, _table, _clock) = make_engine(1_000, None);
    let mut s_a0 = SessionState::new(1, "ns-a", "cl-1", false);
    let mut s_a1 = SessionState::new(2, "ns-a", "cl-1", false);
    let mut s_b0 = SessionState::new(3, "ns-b", "cl-1", false);
    let mut s_c0 = SessionState::new(4, "ns-a", "cl-2", false);

    assert_eq!(exec(&engine, &mut s_a1, &["SELECT", "1"]), RespValue::ok());
    assert_eq!(
        exec(&engine, &mut s_a0, &["SET", "k", "va0"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut s_a1, &["SET", "k", "va1"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut s_b0, &["SET", "k", "vb0"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut s_c0, &["SET", "k", "vc0"]),
        RespValue::ok()
    );

    assert_eq!(
        exec(&engine, &mut s_a0, &["GET", "k"]),
        RespValue::bulk("va0")
    );
    assert_eq!(
        exec(&engine, &mut s_a1, &["GET", "k"]),
        RespValue::bulk("va1")
    );
    assert_eq!(
        exec(&engine, &mut s_b0, &["GET", "k"]),
        RespValue::bulk("vb0")
    );
    assert_eq!(
        exec(&engine, &mut s_c0, &["GET", "k"]),
        RespValue::bulk("vc0")
    );

    // Oversized key rejected fail-closed.
    let big_key = "x".repeat(MAX_KEY_BYTES + 1);
    assert!(matches!(
        exec(&engine, &mut s_a0, &["SET", &big_key, "v"]),
        RespValue::SimpleError(_)
    ));
}

#[test]
fn deterministic_expiry_ttl_secs_and_versioned_recreation() {
    let (engine, table, clock) = make_engine(10_000, None);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    // SET with PX 1500 => exp_ms = 11_500, ttl_secs = 12 (div_ceil(1000)).
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "k", "v1", "PX", "1500"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut sess, &["PTTL", "k"]),
        RespValue::integer(1500)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["TTL", "k"]),
        RespValue::integer(2)
    );

    // Verify ttl_secs stored on metadata row for TtlReaper.
    let ks = Keyspace {
        namespace: "ns".to_owned(),
        cluster: "cl".to_owned(),
        db: 0,
    };
    let pk = match data_pk(&ks, b"k") {
        Ok(pk) => pk,
        Err(e) => panic!("unexpected pk error: {e:?}"),
    };
    let meta_row = table.get_raw_row(&pk, kvstore::engine::schema::META_SK);
    let Some(row) = meta_row else {
        panic!("expected metadata row");
    };
    assert_eq!(
        row.get(ATTR_TTL_SECS),
        Some(&AttributeValue::N("12".to_owned()))
    );

    // 1 ms before expiry: still live.
    clock.set_ms(11_499);
    assert_eq!(
        exec(&engine, &mut sess, &["GET", "k"]),
        RespValue::bulk("v1")
    );
    assert_eq!(
        exec(&engine, &mut sess, &["PTTL", "k"]),
        RespValue::integer(1)
    );

    // Exact boundary now_ms == exp_ms: EXPIRED deterministically.
    clock.set_ms(11_500);
    assert_eq!(exec(&engine, &mut sess, &["GET", "k"]), RespValue::Null);
    assert_eq!(
        exec(&engine, &mut sess, &["EXISTS", "k"]),
        RespValue::integer(0)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["TTL", "k"]),
        RespValue::integer(-2)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["TYPE", "k"]),
        RespValue::simple_string("none")
    );

    // Versioned O(1) recreation for composite types (Hash): old expired fields invisible!
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h", "old_f", "old_v"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["PEXPIRE", "h", "100"]),
        RespValue::integer(1)
    );
    clock.advance_ms(100);
    assert_eq!(
        exec(&engine, &mut sess, &["HGET", "h", "old_f"]),
        RespValue::Null
    );

    // Recreate hash key `h` with a new field: version bumps so old_f is invisible in O(1).
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h", "new_f", "new_v"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGET", "h", "old_f"]),
        RespValue::Null
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGET", "h", "new_f"]),
        RespValue::bulk("new_v")
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGETALL", "h"]),
        RespValue::Map(vec![(RespValue::bulk("new_f"), RespValue::bulk("new_v"))])
    );

    // EXPIRE <= 0 deletes immediately.
    assert_eq!(
        exec(&engine, &mut sess, &["EXPIRE", "h", "0"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["EXISTS", "h"]),
        RespValue::integer(0)
    );
}

#[test]
fn string_commands_and_batch_chunking() {
    let (engine, table, _clock) = make_engine(5_000, None);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    // SET NX / XX
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "a", "1", "XX"]),
        RespValue::Null
    );
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "a", "1", "NX"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "a", "2", "NX"]),
        RespValue::Null
    );
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "a", "2", "XX"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut sess, &["GET", "a"]),
        RespValue::bulk("2")
    );

    // INCR / DECR / INCRBY
    assert_eq!(
        exec(&engine, &mut sess, &["INCR", "a"]),
        RespValue::integer(3)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["DECR", "a"]),
        RespValue::integer(2)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["INCRBY", "a", "10"]),
        RespValue::integer(12)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["INCR", "new_cnt"]),
        RespValue::integer(1)
    );

    // Overflow & non-integer errors.
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "max", &i64::MAX.to_string()]),
        RespValue::ok()
    );
    assert!(matches!(
        exec(&engine, &mut sess, &["INCR", "max"]),
        RespValue::SimpleError(_)
    ));
    assert_eq!(
        exec(&engine, &mut sess, &["SET", "txt", "abc"]),
        RespValue::ok()
    );
    assert!(matches!(
        exec(&engine, &mut sess, &["INCR", "txt"]),
        RespValue::SimpleError(_)
    ));

    // Atomic MSET in batches of 30 keys (= 120 keys total; >33 keys fails closed)
    // + MGET 120 keys (exceeds MAX_BATCH_GET_ITEMS=100) + DEL 120 keys.
    let mut mget_args: Vec<String> = vec!["MGET".to_owned()];
    let mut del_args: Vec<String> = vec!["DEL".to_owned()];
    for chunk_start in (0..120).step_by(30) {
        let mut mset_args: Vec<String> = vec!["MSET".to_owned()];
        for i in chunk_start..(chunk_start + 30) {
            let k = format!("bk:{i:03}");
            let v = format!("bv:{i:03}");
            mset_args.push(k.clone());
            mset_args.push(v);
            mget_args.push(k.clone());
            del_args.push(k);
        }
        let mset_refs: Vec<&str> = mset_args.iter().map(String::as_str).collect();
        assert_eq!(exec(&engine, &mut sess, &mset_refs), RespValue::ok());
    }
    let mget_refs: Vec<&str> = mget_args.iter().map(String::as_str).collect();
    let del_refs: Vec<&str> = del_args.iter().map(String::as_str).collect();
    assert!(
        table
            .transact_write_calls
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 3
    );

    let mget_resp = exec(&engine, &mut sess, &mget_refs);
    assert!(
        table
            .batch_get_calls
            .load(std::sync::atomic::Ordering::SeqCst)
            >= 2
    );
    let RespValue::Array(vals) = mget_resp else {
        panic!("expected Array from MGET");
    };
    assert_eq!(vals.len(), 120);
    assert_eq!(vals[0], RespValue::bulk("bv:000"));
    assert_eq!(vals[119], RespValue::bulk("bv:119"));

    let writes = table.transact_write_calls.load(SeqCst);
    assert!(matches!(
        exec(&engine, &mut sess, &del_refs),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.transact_write_calls.load(SeqCst), writes);
    assert_eq!(
        exec(&engine, &mut sess, &mget_refs),
        RespValue::Array(vals.clone())
    );

    let limit = MAX_TRANSACT_WRITE_ITEMS / 2;
    let mut del = del_refs[..=limit].to_vec();
    del.push(del_refs[limit + 1]);
    assert!(matches!(
        exec(&engine, &mut sess, &del),
        RespValue::SimpleError(_)
    ));
    // One absent root still needs a condition in the full transaction.
    del[limit + 1] = "missing";
    assert!(matches!(
        exec(&engine, &mut sess, &del),
        RespValue::SimpleError(_)
    ));
    let invalid = "k".repeat(MAX_KEY_BYTES + 1);
    del[limit + 1] = &invalid;
    assert!(matches!(
        exec(&engine, &mut sess, &del),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.transact_write_calls.load(SeqCst), writes);
    del[limit + 1] = del_refs[1];
    for fail_at in [
        0,
        MAX_TRANSACT_WRITE_ITEMS / 2,
        MAX_TRANSACT_WRITE_ITEMS - 1,
    ] {
        let mut prepared = [0; 4];
        *table.on_prepare.lock() = Some(Box::new(move |i, shard| {
            prepared[shard] += 1;
            if i == fail_at {
                if i > 0 {
                    assert!(prepared.iter().all(|n| *n > 0));
                }
                return Err(model::Error::InvalidArgument(
                    "injected prepare failure".into(),
                ));
            }
            Ok(())
        }));
        assert!(matches!(
            exec(&engine, &mut sess, &del),
            RespValue::SimpleError(_)
        ));
        assert_eq!(
            exec(&engine, &mut sess, &mget_refs),
            RespValue::Array(vals.clone())
        );
    }
    *table.on_prepare.lock() = None;
    assert_eq!(
        exec(&engine, &mut sess, &del),
        RespValue::integer(limit as i64)
    );
    for keys in del_refs[limit + 1..].chunks(limit) {
        let mut request = vec!["DEL"];
        request.extend_from_slice(keys);
        assert_eq!(
            exec(&engine, &mut sess, &request),
            RespValue::integer(keys.len() as i64)
        );
    }
    assert_eq!(
        exec(&engine, &mut sess, &["EXISTS", "bk:000", "bk:119"]),
        RespValue::integer(0)
    );
}

#[test]
fn hash_list_set_and_zset_end_to_end_with_zero_residual() {
    let (engine, table, _clock) = make_engine(1_000, None);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    // --- HASH ---
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h1", "f1", "v1", "f2", "10"]),
        RespValue::integer(2)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h1", "f1", "v1b"]),
        RespValue::integer(0)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HMGET", "h1", "f1", "missing", "f2"]),
        RespValue::Array(vec![
            RespValue::bulk("v1b"),
            RespValue::Null,
            RespValue::bulk("10"),
        ])
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HINCRBY", "h1", "f2", "-3"]),
        RespValue::integer(7)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HDEL", "h1", "f1", "f2"]),
        RespValue::integer(2)
    );
    assert_eq!(table.row_count(), 1);

    // --- LIST (head/tail crossing 0 with ordered_i64 + negative indices) ---
    assert_eq!(
        exec(&engine, &mut sess, &["RPUSH", "l1", "b", "c"]),
        RespValue::integer(2)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["LPUSH", "l1", "a", "z"]),
        RespValue::integer(4)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["LLEN", "l1"]),
        RespValue::integer(4)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["LRANGE", "l1", "0", "-1"]),
        RespValue::Array(vec![
            RespValue::bulk("z"),
            RespValue::bulk("a"),
            RespValue::bulk("b"),
            RespValue::bulk("c"),
        ])
    );
    assert_eq!(
        exec(&engine, &mut sess, &["LRANGE", "l1", "-2", "-1"]),
        RespValue::Array(vec![RespValue::bulk("b"), RespValue::bulk("c")])
    );
    assert_eq!(
        exec(&engine, &mut sess, &["LPOP", "l1"]),
        RespValue::bulk("z")
    );
    assert_eq!(
        exec(&engine, &mut sess, &["RPOP", "l1"]),
        RespValue::bulk("c")
    );
    assert_eq!(
        exec(&engine, &mut sess, &["LPOP", "l1", "5"]),
        RespValue::Array(vec![RespValue::bulk("a"), RespValue::bulk("b")])
    );
    assert_eq!(table.row_count(), 2);

    // --- SET ---
    assert_eq!(
        exec(&engine, &mut sess, &["SADD", "s1", "m1", "m2", "m1"]),
        RespValue::integer(2)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["SCARD", "s1"]),
        RespValue::integer(2)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["SISMEMBER", "s1", "m1"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["SISMEMBER", "s1", "m3"]),
        RespValue::integer(0)
    );
    let RespValue::Set(members) = exec(&engine, &mut sess, &["SMEMBERS", "s1"]) else {
        panic!("expected Set from SMEMBERS");
    };
    assert_eq!(members.len(), 2);
    assert_eq!(
        exec(&engine, &mut sess, &["SREM", "s1", "m1", "m2"]),
        RespValue::integer(2)
    );
    assert_eq!(table.row_count(), 3);

    // --- ZSET (negative floats, NaN rejection, tie-breaking, score update via TransactWrite) ---
    assert!(matches!(
        exec(&engine, &mut sess, &["ZADD", "z1", "nan", "bad"]),
        RespValue::SimpleError(_)
    ));
    assert_eq!(
        exec(
            &engine,
            &mut sess,
            &[
                "ZADD", "z1", "-2.5", "neg", "1.5", "b", "1.5", "a", "-0.0", "zero"
            ]
        ),
        RespValue::integer(4)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["ZCARD", "z1"]),
        RespValue::integer(4)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["ZSCORE", "z1", "zero"]),
        RespValue::Double(0.0)
    );
    assert_eq!(
        exec(
            &engine,
            &mut sess,
            &["ZRANGE", "z1", "0", "-1", "WITHSCORES"]
        ),
        RespValue::Array(vec![
            RespValue::bulk("neg"),
            RespValue::Double(-2.5),
            RespValue::bulk("zero"),
            RespValue::Double(0.0),
            RespValue::bulk("a"),
            RespValue::Double(1.5),
            RespValue::bulk("b"),
            RespValue::Double(1.5),
        ])
    );
    // Update score of "b" to -10.0: old ZS row must be deleted atomically.
    assert_eq!(
        exec(&engine, &mut sess, &["ZADD", "z1", "-10", "b"]),
        RespValue::integer(0)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["ZRANGE", "z1", "0", "1"]),
        RespValue::Array(vec![RespValue::bulk("b"), RespValue::bulk("neg")])
    );
    assert_eq!(
        exec(&engine, &mut sess, &["ZREM", "z1", "b", "neg", "zero", "a"]),
        RespValue::integer(4)
    );
    assert_eq!(table.row_count(), 4);
}

#[test]
fn striped_scan_pagination_match_and_expiry_filtering() {
    let (engine, _table, clock) = make_engine(1_000, None);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    // Populate 64 keys across all 16 stripes.
    let mut stripes_hit = HashSet::new();
    for i in 0..64 {
        let k = if i % 2 == 0 {
            format!("user:{i:02}")
        } else {
            format!("item:{i:02}")
        };
        stripes_hit.insert(kvstore::engine::schema::key_stripe(k.as_bytes()));
        assert_eq!(exec(&engine, &mut sess, &["SET", &k, "v"]), RespValue::ok());
    }
    assert!(
        stripes_hit.len() >= 12,
        "expected broad stripe distribution"
    );

    // Also insert an expiring key and expire it.
    assert_eq!(
        exec(
            &engine,
            &mut sess,
            &["SET", "user:ephemeral", "v", "PX", "50"]
        ),
        RespValue::ok()
    );
    clock.advance_ms(50);

    // Full paginated SCAN with COUNT 5 -> exact 64 live keys, zero duplicates, no expired key.
    let mut cursor = "0".to_owned();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    loop {
        let RespValue::Array(parts) = exec(&engine, &mut sess, &["SCAN", &cursor, "COUNT", "5"])
        else {
            panic!("expected Array from SCAN");
        };
        assert_eq!(parts.len(), 2);
        let RespValue::BulkString(next) = &parts[0] else {
            panic!("expected bulk cursor");
        };
        let RespValue::Array(keys) = &parts[1] else {
            panic!("expected keys array");
        };
        for k in keys {
            let RespValue::BulkString(b) = k else {
                panic!("expected bulk key");
            };
            let s = String::from_utf8_lossy(b).into_owned();
            *seen.entry(s).or_insert(0) += 1;
        }
        cursor = String::from_utf8_lossy(next).into_owned();
        if cursor == "0" {
            break;
        }
    }
    assert_eq!(seen.len(), 64);
    assert!(seen.values().all(|&c| c == 1));
    assert!(!seen.contains_key("user:ephemeral"));

    // SCAN with MATCH user:* -> exact 32 matching live keys.
    let mut cursor = "0".to_owned();
    let mut matched = HashSet::new();
    loop {
        let RespValue::Array(parts) = exec(
            &engine,
            &mut sess,
            &["SCAN", &cursor, "MATCH", "user:*", "COUNT", "7"],
        ) else {
            panic!("expected Array from SCAN MATCH");
        };
        let RespValue::BulkString(next) = &parts[0] else {
            panic!("expected bulk cursor");
        };
        let RespValue::Array(keys) = &parts[1] else {
            panic!("expected keys array");
        };
        for k in keys {
            if let RespValue::BulkString(b) = k {
                matched.insert(String::from_utf8_lossy(b).into_owned());
            }
        }
        cursor = String::from_utf8_lossy(next).into_owned();
        if cursor == "0" {
            break;
        }
    }
    assert_eq!(matched.len(), 32);
    assert!(matched.iter().all(|k| k.starts_with("user:")));
}

#[test]
fn wrongtype_and_explicit_unsupported_boundaries() {
    let (engine, _table, _clock) = make_engine(1_000, None);
    let mut sess = SessionState::new(1, "ns", "cl", false);

    assert_eq!(
        exec(&engine, &mut sess, &["SET", "str", "v"]),
        RespValue::ok()
    );
    assert_eq!(
        exec(&engine, &mut sess, &["HGET", "str", "f"]),
        RespValue::error(ERR_WRONGTYPE)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["LPUSH", "str", "x"]),
        RespValue::error(ERR_WRONGTYPE)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["SADD", "str", "x"]),
        RespValue::error(ERR_WRONGTYPE)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["ZADD", "str", "1", "x"]),
        RespValue::error(ERR_WRONGTYPE)
    );

    assert_eq!(
        exec(&engine, &mut sess, &["HSET", "h", "f", "v"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["GET", "h"]),
        RespValue::error(ERR_WRONGTYPE)
    );
    assert_eq!(
        exec(&engine, &mut sess, &["INCR", "h"]),
        RespValue::error(ERR_WRONGTYPE)
    );

    // Explicit ERR unsupported for out-of-scope commands.
    for cmd in [
        &["EVAL", "return 1", "0"][..],
        &["EVALSHA", "abc", "0"][..],
        &["GEOADD", "g", "1", "2", "m"][..],
        &["BITFIELD", "k", "GET", "u8", "0"][..],
        &["PFADD", "hll", "a"][..],
        &["XADD", "s", "*", "f", "v"][..],
        &["CLUSTER", "INFO"][..],
        &["MULTI"][..],
        &["EXEC"][..],
        &["BLPOP", "l", "1"][..],
        &["BRPOP", "l", "1"][..],
    ] {
        let resp = exec(&engine, &mut sess, cmd);
        assert!(
            matches!(resp, RespValue::SimpleError(ref e) if e.starts_with(b"ERR unsupported command")),
            "expected ERR unsupported for {cmd:?}, got {resp:?}"
        );
    }
}

#[test]
fn expiry_respects_signed_millisecond_deadline() {
    let seconds = i64::MAX / 1_000;
    let millis = seconds * 1_000;
    let (engine, _, clock) = make_engine((i64::MAX % 1_000) as u64, None);
    let mut sess = SessionState::new(1, "ns", "cl", false);
    let mut run = |args: &[&str]| exec(&engine, &mut sess, args);

    for (opt, cmd, limit) in [("EX", "EXPIRE", seconds), ("PX", "PEXPIRE", millis)] {
        let valid = limit.to_string();
        let invalid = (limit + 1).to_string();
        assert_eq!(run(&["SET", "k", "v", opt, &valid]), RespValue::ok());
        assert_eq!(run(&["PTTL", "k"]), RespValue::integer(millis));
        assert_eq!(run(&["SET", "k", "v", "PX", "1"]), RespValue::ok());
        assert_eq!(run(&[cmd, "k", &valid]), RespValue::integer(1));
        assert_eq!(run(&["TTL", "k"]), RespValue::integer(seconds));
        assert_eq!(
            run(&["SET", "k", "other", opt, &invalid]),
            RespValue::error("ERR invalid expire time in 'set' command")
        );
        assert_eq!(
            run(&[cmd, "k", &invalid]),
            RespValue::error("ERR invalid expire time")
        );
        assert_eq!(run(&["GET", "k"]), RespValue::BulkString("v".into()));
        assert_eq!(run(&["PTTL", "k"]), RespValue::integer(millis));
    }
    clock.set_ms(0);
    assert_eq!(run(&["PTTL", "k"]), RespValue::integer(i64::MAX));
}

fn collection_args(cmd: &str, count: usize) -> Vec<String> {
    let mut args = vec![cmd.to_owned(), "unseen:spindle-47".to_owned()];
    for i in 0..count {
        if cmd == "ZADD" {
            args.push(i.to_string());
        }
        // Distinct parent prefixes keep the worst-case one ZM action per member.
        if matches!(cmd, "ZADD" | "ZREM") {
            args.push(format!("part-{i}."));
        } else {
            args.push(format!("part-{i}"));
        }
        if cmd == "HSET" {
            args.push(format!("v-{i}"));
        }
    }
    args
}

fn run_args(engine: &KvEngine, session: &mut SessionState, args: &[String]) -> RespValue {
    exec(
        engine,
        session,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

#[test]
fn collection_mutations_admit_actual_actions_including_root_and_index() {
    for (add, remove, cost) in [
        ("HSET", "HDEL", 1),
        ("SADD", "SREM", 1),
        ("ZADD", "ZREM", 2),
    ] {
        let (engine, table, _) = make_engine(1000, None);
        let mut session = SessionState::new(1, "ns", "cl", false);
        let limit = (MAX_TRANSACT_WRITE_ITEMS - 3) / cost;
        let mut create = collection_args(add, limit);
        let Ok(pk) = data_pk(&session.keyspace(), create[1].as_bytes()) else {
            panic!("test key")
        };
        let oversized = collection_args(add, limit + 1);
        assert!(matches!(
            run_args(&engine, &mut session, &oversized),
            RespValue::SimpleError(_)
        ));
        assert_eq!(table.row_count(), 0);
        assert_eq!(table.transact_write_calls.load(SeqCst), 0);
        let width = if add == "SADD" { 1 } else { 2 };
        create.extend_from_within(2..2 + width);
        assert_prepare_abort(
            &engine,
            &table,
            &mut session,
            &create,
            &pk,
            limit * cost + 3,
        );
        let writes = table.transact_write_calls.load(SeqCst);
        assert_eq!(
            run_args(&engine, &mut session, &create),
            RespValue::integer(limit as i64)
        );
        assert_eq!(table.transact_write_calls.load(SeqCst), writes + 1);
        let before = table.rows_for_pk(&pk);
        for cmd in [add, remove] {
            let mut invalid = collection_args(cmd, limit + 1);
            let last = invalid.len() - if cmd == "HSET" { 2 } else { 1 };
            invalid[last] = "x".repeat(MAX_FIELD_BYTES + 1);
            assert!(matches!(
                run_args(&engine, &mut session, &invalid),
                RespValue::SimpleError(_)
            ));
            assert_eq!(table.rows_for_pk(&pk), before);
        }
        let mut erase = collection_args(remove, limit);
        erase.extend_from_within(2..3);
        erase.push("absent".into());
        assert_prepare_abort(&engine, &table, &mut session, &erase, &pk, limit * cost + 2);
        assert_eq!(
            run_args(&engine, &mut session, &erase),
            RespValue::integer(limit as i64)
        );
        assert_eq!(table.row_count(), 1);
        assert_eq!(
            run_args(&engine, &mut session, &create),
            RespValue::integer(limit as i64)
        );
        let mut extra = oversized[..2].to_vec();
        extra.extend_from_slice(&oversized[oversized.len() - width..]);
        assert_eq!(
            run_args(&engine, &mut session, &extra),
            RespValue::integer(1)
        );
        let more = collection_args(add, limit + 2);
        let mut last = more[..2].to_vec();
        last.extend_from_slice(&more[more.len() - width..]);
        assert_eq!(
            run_args(&engine, &mut session, &last),
            RespValue::integer(1)
        );
        let before = table.rows_for_pk(&pk);
        let writes = table.transact_write_calls.load(SeqCst);
        let erase = collection_args(remove, limit + 2);
        assert!(matches!(
            run_args(&engine, &mut session, &erase),
            RespValue::SimpleError(_)
        ));
        assert_eq!(table.transact_write_calls.load(SeqCst), writes);
        assert_eq!(table.rows_for_pk(&pk), before);
    }
}

#[test]
fn hash_rejects_invalid_values_and_oversized_frames_before_publication() {
    let (engine, table, _) = make_engine(1000, None);
    let mut session = SessionState::new(1, "ns", "cl", false);
    let count = MAX_TRANSACT_WRITE_ITEMS - 1;
    for i in [0, count / 2, count - 1] {
        let mut args = collection_args("HSET", count);
        args[3 + 2 * i] = "v".repeat(MAX_ITEM_BYTES);
        assert!(matches!(
            run_args(&engine, &mut session, &args),
            RespValue::SimpleError(_)
        ));
        args.extend([format!("part-{i}"), "replacement".into()]);
        assert!(matches!(
            run_args(&engine, &mut session, &args),
            RespValue::SimpleError(_)
        ));
    }
    let mut args = collection_args("HSET", MAX_WIRE_FRAME_BYTES / (MAX_ITEM_BYTES / 2) + 1);
    for value in args.iter_mut().skip(3).step_by(2) {
        *value = "x".repeat(MAX_ITEM_BYTES / 2);
    }
    assert!(matches!(
        run_args(&engine, &mut session, &args),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.transact_write_calls.load(SeqCst), 0);
    assert_eq!(table.row_count(), 0);
}

#[test]
fn zadd_aborts_after_former_chunk_then_preserves_unknown_commit_on_restart() {
    let (engine, table, clock) = make_engine(1000, None);
    let mut session = SessionState::new(1, "ns", "cl", false);
    let count = (MAX_TRANSACT_WRITE_ITEMS - 3) / 2;
    let args = collection_args("ZADD", count);
    *table.on_prepare.lock() = Some(Box::new(|i, _| {
        if i == MAX_TRANSACT_WRITE_ITEMS - 2 {
            return Err(model::Error::InvalidArgument("last prepare".into()));
        }
        Ok(())
    }));
    assert!(matches!(
        run_args(&engine, &mut session, &args),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.row_count(), 0);
    *table.on_prepare.lock() = None;
    table.lose_commit_reply.store(true, SeqCst);
    assert!(matches!(
        run_args(&engine, &mut session, &args),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.transact_write_calls.load(SeqCst), 2);
    drop(engine);
    let reopened = KvEngine::new(TableId(7), table.clone(), clock, None);
    assert_eq!(
        exec(&reopened, &mut session, &["ZCARD", &args[1]]),
        RespValue::integer(count as i64)
    );
    assert_eq!(
        run_args(&reopened, &mut session, &args),
        RespValue::integer(0)
    );
    assert_eq!(table.transact_write_calls.load(SeqCst), 2);
}

fn assert_prepare_abort(
    engine: &KvEngine,
    table: &InMemoryTablePort,
    session: &mut SessionState,
    args: &[String],
    pk: &str,
    count: usize,
) {
    let before = table.rows_for_pk(pk);
    let rows = table.row_count();
    for fail_at in [0, count / 2, count - 1] {
        *table.on_prepare.lock() = Some(Box::new(move |index, _| {
            if index == fail_at {
                return Err(model::Error::InvalidArgument("prepare aborted".into()));
            }
            Ok(())
        }));
        let writes = table.transact_write_calls.load(SeqCst);
        assert!(matches!(
            run_args(engine, session, args),
            RespValue::SimpleError(_)
        ));
        assert_eq!(table.transact_write_calls.load(SeqCst), writes + 1);
        assert_eq!(table.rows_for_pk(pk), before);
        assert_eq!(table.row_count(), rows);
    }
    *table.on_prepare.lock() = None;
}

#[test]
fn conflict_replans_the_whole_hash_against_the_new_root() {
    let (engine, table, clock) = make_engine(1000, None);
    let mut session = SessionState::new(1, "ns", "cl", false);
    let args = collection_args("HSET", MAX_TRANSACT_WRITE_ITEMS - 1);
    assert_eq!(
        exec(&engine, &mut session, &["HSET", &args[1], "seed", "1"]),
        RespValue::integer(1)
    );
    let concurrent = KvEngine::new(TableId(7), table.clone(), clock, None);
    let key = args[1].clone();
    table.set_before_write_hook(Box::new(move || {
        let mut other = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&concurrent, &mut other, &["HSET", &key, "part-98", "other"]),
            RespValue::integer(1)
        );
    }));
    assert_eq!(
        run_args(&engine, &mut session, &args),
        RespValue::integer(98)
    );
    assert_eq!(
        exec(&engine, &mut session, &["HGET", &args[1], "part-98"]),
        RespValue::bulk("v-98")
    );
    assert_eq!(table.transact_write_calls.load(SeqCst), 4);
}

#[test]
fn client_name_validation_is_atomic_for_hello_and_client_setname() {
    use bytes::Bytes;
    let (engine, _, _) = make_engine(1000, None);
    for prefix in [&["HELLO", "3", "SETNAME"][..], &["CLIENT", "SETNAME"][..]] {
        let mut session = SessionState::new(1, "tenant", "default", false);
        let mut cmd: Vec<_> = prefix
            .iter()
            .map(|s| Bytes::from_static(s.as_bytes()))
            .collect();
        let name = "é".repeat(64);
        cmd.push(Bytes::from(name.clone()));
        let _ = engine.execute(&mut session, &cmd);
        assert_eq!(session.client_name.as_deref(), Some(name.as_str()));
        cmd.pop();
        session.resp_version = RespVersion::Resp2;
        let before = session.clone();
        for bad in [
            Bytes::from(format!("{name}a")),
            Bytes::from(vec![0xff]),
            Bytes::from_static(b"control\x00"),
            Bytes::from_static(b"a b"),
        ] {
            cmd.push(bad);
            assert!(matches!(
                engine.execute(&mut session, &cmd),
                RespValue::SimpleError(_)
            ));
            assert_eq!(session, before);
            cmd.pop();
        }
        cmd.push(Bytes::new());
        let _ = engine.execute(&mut session, &cmd);
        assert_eq!(session.client_name, None);
    }
}

#[test]
fn packed_zadd_admits_exactly_one_full_transaction_and_rejects_one_extra_action() {
    let (engine, table, _) = make_engine(1000, None);
    let mut session = SessionState::new(1, "ns", "cl", false);
    // 47 member nodes + 50 ordered entries + root, watermark and key index.
    let nodes = (MAX_TRANSACT_WRITE_ITEMS - 6) / 2;
    let mut args = collection_args("ZADD", nodes);
    args.extend([
        "50".into(),
        "part-0a".into(),
        "51".into(),
        "part-0b".into(),
        "52".into(),
        "part-0c".into(),
    ]);
    let mut over = args.clone();
    over.extend(["52".into(), "part-0d".into()]);
    assert!(matches!(
        run_args(&engine, &mut session, &over),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.transact_write_calls.load(SeqCst), 0);
    assert_eq!(table.row_count(), 0);
    let pk = data_pk(&session.keyspace(), args[1].as_bytes()).unwrap();
    assert_prepare_abort(
        &engine,
        &table,
        &mut session,
        &args,
        &pk,
        MAX_TRANSACT_WRITE_ITEMS,
    );
    let before = table.transact_write_calls.load(SeqCst);
    assert_eq!(
        run_args(&engine, &mut session, &args),
        RespValue::integer(50)
    );
    assert_eq!(table.transact_write_calls.load(SeqCst), before + 1);
    assert_eq!(table.row_count(), MAX_TRANSACT_WRITE_ITEMS);
    assert_eq!(
        exec(&engine, &mut session, &["ZSCORE", &args[1], "part-0a"]),
        RespValue::Double(50.0)
    );
    let mut erase = collection_args("ZREM", nodes);
    erase.extend(["part-0a".into(), "part-0b".into(), "part-0c".into()]);
    assert_prepare_abort(
        &engine,
        &table,
        &mut session,
        &erase,
        &pk,
        MAX_TRANSACT_WRITE_ITEMS - 1,
    );
    assert_eq!(
        run_args(&engine, &mut session, &erase),
        RespValue::integer(50)
    );
    assert_eq!(table.row_count(), 1);
}

#[test]
fn zset_replans_shared_node_after_sibling_update_and_preserves_prefix_score() {
    let (engine, table, clock) = make_engine(1000, None);
    let mut session = SessionState::new(1, "ns", "cl", false);
    assert_eq!(
        exec(&engine, &mut session, &["ZADD", "z", "1", "p"]),
        RespValue::integer(1)
    );
    assert_eq!(
        exec(&engine, &mut session, &["ZADD", "z", "2", "pa", "3", "pb"]),
        RespValue::integer(2)
    );
    let concurrent = KvEngine::new(TableId(7), table.clone(), clock, None);
    table.set_before_write_hook(Box::new(move || {
        let mut other = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&concurrent, &mut other, &["ZADD", "z", "-1", "pb"]),
            RespValue::integer(0)
        );
    }));
    assert_eq!(
        exec(&engine, &mut session, &["ZREM", "z", "pa"]),
        RespValue::integer(1)
    );
    for (member, expected) in [
        ("p", RespValue::Double(1.0)),
        ("pa", RespValue::Null),
        ("pb", RespValue::Double(-1.0)),
    ] {
        assert_eq!(
            exec(&engine, &mut session, &["ZSCORE", "z", member]),
            expected
        );
    }
    assert_eq!(
        exec(&engine, &mut session, &["ZRANGE", "z", "0", "-1"]),
        RespValue::Array(vec![RespValue::bulk("pb"), RespValue::bulk("p")])
    );
    assert_eq!(
        exec(&engine, &mut session, &["ZREM", "z", "p", "pb"]),
        RespValue::integer(2)
    );
    assert_eq!(table.row_count(), 1);
}

#[test]
fn del_replans_after_creation_or_resurrection_before_commit() {
    for resurrection in [false, true] {
        let (engine, table, clock) = make_engine(1000, None);
        let mut session = SessionState::new(1, "ns", "cl", false);
        assert_eq!(
            exec(&engine, &mut session, &["SET", "a", "live"]),
            RespValue::ok()
        );
        let reader = KvEngine::new(TableId(7), table.clone(), clock.clone(), None);
        let writer = KvEngine::new(TableId(7), table.clone(), clock, None);
        let hooks = table.clone();
        let race = move || {
            hooks.set_before_write_hook(Box::new(move || {
                let mut peer = SessionState::new(3, "ns", "cl", false);
                assert_eq!(
                    exec(&writer, &mut peer, &["SET", "b", "new"]),
                    RespValue::ok()
                );
                assert_eq!(
                    exec(&writer, &mut peer, &["GET", "a"]),
                    RespValue::bulk("live")
                );
            }));
            let mut client = SessionState::new(2, "ns", "cl", false);
            assert_eq!(
                exec(&reader, &mut client, &["DEL", "a", "b"]),
                RespValue::integer(2)
            );
        };
        if resurrection {
            assert_eq!(
                exec(&engine, &mut session, &["SET", "b", "old"]),
                RespValue::ok()
            );

            assert_eq!(
                exec(&engine, &mut session, &["DEL", "b"]),
                RespValue::integer(1)
            );
        }
        race();
        assert_eq!(table.row_count(), 2);
    }
}

fn membership_args(cmd: &str, members: &[String]) -> Vec<String> {
    let mut args = vec![cmd.to_owned(), "members".to_owned()];
    for member in members {
        if cmd == "ZADD" {
            args.push("1".into());
        }
        args.push(member.clone());
        if cmd == "HSET" {
            args.push("value".into());
        }
    }
    args
}

#[test]
fn collection_noops_replan_when_membership_moves_between_batches() {
    // Fixed-width, distinct ZM parents keep the endpoints in different batches.
    let members: Vec<_> = (0..=contracts::table::MAX_BATCH_GET_ITEMS)
        .map(|i| format!("{i:04}."))
        .collect();
    let last = members.len() - 1;
    for (add, remove, adding) in [
        ("HSET", "HDEL", false),
        ("SADD", "SREM", false),
        ("SADD", "SREM", true),
        ("ZADD", "ZREM", false),
        ("ZADD", "ZREM", true),
    ] {
        let (engine, table, clock) = make_engine(1000, None);
        let mut session = SessionState::new(1, "ns", "cl", false);
        let (command, inverse, initial) = if adding {
            (add, remove, &members[..last])
        } else {
            (remove, add, &members[last..])
        };
        for chunk in initial.chunks((MAX_TRANSACT_WRITE_ITEMS - 3) / 2) {
            assert_eq!(
                run_args(&engine, &mut session, &membership_args(add, chunk)),
                RespValue::integer(chunk.len() as i64)
            );
        }

        // Move the only hit (or only hole) from the unread end to the already read start.
        let first_change = membership_args(inverse, &members[..1]);
        let last_change = membership_args(command, &members[last..]);
        let peer = KvEngine::new(TableId(7), table.clone(), clock, None);
        let hooks = table.clone();
        *table.before_batch_get_hook.lock() = Some(Box::new(move || {
            *hooks.before_batch_get_hook.lock() = Some(Box::new(move || {
                let mut other = SessionState::new(2, "ns", "cl", false);
                for change in [first_change, last_change] {
                    assert_eq!(run_args(&peer, &mut other, &change), RespValue::integer(1));
                }
            }));
        }));
        let request = membership_args(command, &members);
        assert_eq!(
            run_args(&engine, &mut session, &request),
            RespValue::integer(1),
            "{command}"
        );
        let writes = table.transact_write_calls.load(SeqCst);
        assert_eq!(
            run_args(&engine, &mut session, &request),
            RespValue::integer(0)
        );
        assert_eq!(table.transact_write_calls.load(SeqCst), writes);
        if adding {
            assert_eq!(
                exec(&engine, &mut session, &["DEL", "members"]),
                RespValue::integer(1)
            );
        }
        let deferred = if adding {
            members.len() * if add == "ZADD" { 2 } else { 1 }
        } else {
            0
        };
        assert_eq!(table.row_count(), 1 + deferred);
    }
}

#[test]
fn removal_validates_raw_operands_preserves_expiry_and_bounds_conflicts() {
    use bytes::Bytes;
    use kvstore::engine::schema::MAX_CMD_KEYS;
    for (cmd, noun) in [("HDEL", "fields"), ("SREM", "members")] {
        let (engine, table, clock) = make_engine(1000, None);
        let mut session = SessionState::new(1, "ns", "cl", false);
        let mut run = |args: &[&str]| exec(&engine, &mut session, args);
        assert_eq!(
            run(&[cmd, "key"]),
            RespValue::error(format!("ERR wrong number of arguments for '{cmd}' command"))
        );
        let mut many = vec![cmd, "key"];
        many.resize(MAX_CMD_KEYS + 3, "duplicate");
        assert_eq!(
            run(&many),
            RespValue::error(format!("ERR too many {noun} (max {MAX_CMD_KEYS})"))
        );
        assert!(matches!(
            run(&[cmd, "key", "ok", "ok", &"x".repeat(MAX_FIELD_BYTES + 1)]),
            RespValue::SimpleError(_)
        ));
        assert_eq!(run(&["SET", "other", "payload"]), RespValue::ok());
        assert_eq!(run(&[cmd, "other", "x"]), RespValue::error(ERR_WRONGTYPE));
        let field = Bytes::from_static(b"\0\xff");
        let key = Bytes::from_static(b"k\xff");
        let add = if cmd == "HDEL" {
            vec![
                "HSET".into(),
                key.clone(),
                field.clone(),
                "a".into(),
                "keep".into(),
                "b".into(),
            ]
        } else {
            vec!["SADD".into(), key.clone(), field.clone(), "keep".into()]
        };
        let mut execute = |args: &[Bytes]| engine.execute(&mut session, args);
        assert_eq!(execute(&add), RespValue::integer(2));
        assert_eq!(
            execute(&["PEXPIRE".into(), key.clone(), "12".into()]),
            RespValue::integer(1)
        );
        let request = [cmd.into(), key.clone(), field.clone(), "miss".into(), field];
        let writes = table.transact_write_calls.load(SeqCst);
        *table.on_prepare.lock() = Some(Box::new(|_, _| Err(model::Error::conflict("busy"))));
        assert_eq!(
            execute(&request),
            RespValue::error("ERR concurrent modification conflict; retry command")
        );
        assert_eq!(table.transact_write_calls.load(SeqCst), writes + 8);
        *table.on_prepare.lock() = None;
        assert_eq!(execute(&request), RespValue::integer(1));
        clock.advance_ms(11);
        assert_eq!(
            execute(&["PTTL".into(), key.clone()]),
            RespValue::integer(1)
        );
        clock.advance_ms(1);
        let writes = table.transact_write_calls.load(SeqCst);
        assert_eq!(
            execute(&[cmd.into(), key, "keep".into()]),
            RespValue::integer(0)
        );
        assert_eq!(table.transact_write_calls.load(SeqCst), writes);
    }
}

#[test]
fn removal_fills_exact_transaction_budget_for_live_and_retired_roots() {
    for (add, remove) in [("HSET", "HDEL"), ("SADD", "SREM")] {
        for retire in [true, false] {
            let (engine, table, _) = make_engine(1000, None);
            let mut session = SessionState::new(1, "ns", "cl", false);
            let count = MAX_TRANSACT_WRITE_ITEMS - 1 - usize::from(retire);
            let members: Vec<_> = (0..count + usize::from(!retire))
                .map(|i| i.to_string())
                .collect();
            for chunk in members.chunks(MAX_TRANSACT_WRITE_ITEMS - 3) {
                assert_eq!(
                    run_args(&engine, &mut session, &membership_args(add, chunk)),
                    RespValue::integer(chunk.len() as i64)
                );
            }
            let erase = membership_args(remove, &members[..count]);
            let pk = data_pk(&session.keyspace(), b"members").unwrap();
            assert_prepare_abort(
                &engine,
                &table,
                &mut session,
                &erase,
                &pk,
                MAX_TRANSACT_WRITE_ITEMS,
            );
            assert_eq!(
                run_args(&engine, &mut session, &erase),
                RespValue::integer(count as i64)
            );
            assert_eq!(table.row_count(), if retire { 1 } else { 4 });
        }
    }
}
