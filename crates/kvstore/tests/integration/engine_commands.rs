//! Comprehensive integration tests for the `TablePort` DDB command engine.

use crate::common;

use contracts::table::MAX_TRANSACT_WRITE_ITEMS;
use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use common::{MockClock, RealKvTable, exec};
use contracts::table::{AttributeValue, TableId};
use kvstore::engine::schema::{ATTR_TTL_SECS, ERR_NOAUTH, ERR_WRONGTYPE, MAX_KEY_BYTES, data_pk};
use kvstore::{Keyspace, KvEngine, RespValue, RespVersion, SessionState, StaticPasswordAuth};

fn make_engine(
    initial_ms: u64,
    auth: Option<Arc<dyn kvstore::AuthVerifier>>,
) -> (KvEngine, Arc<RealKvTable>, Arc<MockClock>) {
    let table = Arc::new(RealKvTable::new());
    let clock = Arc::new(MockClock::new(initial_ms));
    let engine = KvEngine::new(TableId(7), table.clone(), clock.clone(), auth);
    (engine, table, clock)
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
fn smembers_and_zrange_fail_on_malformed_rows_under_unchanged_metadata() {
    use contracts::table::{PutItemReq, ReturnValues::None as NoRet, TablePort};
    use kvstore::engine::schema::{ATTR_MEMBER as M, ATTR_SCORE as S, ATTR_SK, META_SK};
    let (engine, table, clock) = make_engine(1_000, None);
    let mut sess = SessionState::new(1, "ns", "cl", false);
    let ks = sess.keyspace();
    let put = |item| {
        let req = PutItemReq {
            table_id: TableId(7),
            item,
            condition: None,
            return_values: NoRet,
        };
        table.put_item(&req).expect("put");
    };
    let load = |k: &[u8], pfx: &str| {
        let pk = data_pk(&ks, k).expect("pk");
        let meta = table.get_raw_row(&pk, META_SK).expect("meta");
        let rows: Vec<_> = table
            .rows_for_pk(&pk)
            .into_iter()
            .filter(|(sk, _)| sk.starts_with(pfx))
            .collect();
        (pk, meta, rows)
    };
    let patch = |row: &BTreeMap<String, AttributeValue>, a: &str, v: Option<AttributeValue>| {
        let mut item = row.clone();
        if let Some(x) = v {
            item.insert(a.into(), x);
        } else {
            item.remove(a);
        }
        put(item);
    };
    exec(&engine, &mut sess, &["SADD", "ms", "", "a"]);
    let (spk, smeta, srows) = load(b"ms", "E:");
    let swant = RespValue::Set(vec![RespValue::bulk(""), RespValue::bulk("a")]);
    assert_eq!(exec(&engine, &mut sess, &["SMEMBERS", "ms"]), swant);
    let (sem, sek) = ("ERR corrupt set member", "ERR corrupt set key");
    let over = vec![b'x'; kvstore::engine::schema::MAX_FIELD_BYTES + 1];
    let scheck = |s: &mut SessionState, err: &'static str, snap: &[_]| {
        for ver in [RespVersion::Resp2, RespVersion::Resp3] {
            s.resp_version = ver;
            for cmd in [
                &["SMEMBERS", "ms"][..],
                &["SSCAN", "ms", "0"],
                &["SSCAN", "ms", "0", "MATCH", "nope*"],
            ] {
                let (q0, b0) = (
                    table.query_calls.load(SeqCst),
                    table.batch_get_calls.load(SeqCst),
                );
                let got = exec(&engine, s, cmd);
                assert_eq!(got, RespValue::error(err), "{cmd:?} {ver:?}");
                assert_eq!(table.query_calls.load(SeqCst) - q0, 1);
                assert_eq!(table.batch_get_calls.load(SeqCst) - b0, 0);
                assert_eq!(table.rows_for_pk(&spk), snap);
            }
        }
    };
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let r_obs = reads.clone();
    *table.read_observer.lock() = Some(Box::new(move |_, _| _ = r_obs.fetch_add(1, SeqCst)));
    let cnt = || {
        (
            table.query_calls.load(SeqCst),
            table.batch_get_calls.load(SeqCst),
            table.transact_write_calls.load(SeqCst),
            reads.load(SeqCst),
        )
    };
    let pcheck = |s: &mut SessionState, err: &'static str, snap: &[_]| {
        for ver in [RespVersion::Resp2, RespVersion::Resp3] {
            s.resp_version = ver;
            for (cmd, bg) in [
                (&["SISMEMBER", "ms", "a"][..], 0),
                (&["SADD", "ms", "a"], 1),
                (&["SADD", "ms", "a", "a"], 1),
                (&["SADD", "ms", "a", "b"], 1),
                (&["SADD", "ms", "b", "a"], 1),
            ] {
                let (a, b) = (cnt(), exec(&engine, s, cmd));
                let c = cnt();
                assert_eq!(b, RespValue::error(err), "{cmd:?} {ver:?}");
                assert_eq!((c.0 - a.0, c.1 - a.1, c.2 - a.2, c.3 - a.3), (0, bg, 0, 2));
                assert_eq!(table.rows_for_pk(&spk), snap);
            }
        }
    };
    for (bad, err) in [
        (None, sem),
        (Some(AttributeValue::S("x".into())), sem),
        (Some(AttributeValue::B(Vec::new())), sek),
        (Some(AttributeValue::B(b"x".to_vec())), sek),
        (Some(AttributeValue::B(over)), sek),
    ] {
        patch(&srows[1].1, M, bad);
        assert_eq!(table.get_raw_row(&spk, META_SK).as_ref(), Some(&smeta));
        let snap = table.rows_for_pk(&spk);
        scheck(&mut sess, err, &snap);
        pcheck(&mut sess, err, &snap);
        put(srows[1].1.clone());
    }
    let snap = table.rows_for_pk(&spk);
    let sk_bad = [
        None,
        Some(AttributeValue::N("1".into())),
        Some(AttributeValue::S(srows[0].0.clone())),
    ];
    for sk in sk_bad {
        *table.query_page.lock() = Some(Box::new(move |_, p| {
            let _ = match &sk {
                Some(v) => p.items[1].insert(ATTR_SK.into(), v.clone()),
                None => p.items[1].remove(ATTR_SK),
            };
            Ok(())
        }));
        scheck(&mut sess, sek, &snap);
    }
    *table.query_page.lock() = None;
    *table.read_observer.lock() = None;
    let bin: &[u8] = b"\x00\xff";
    for (cmd, want) in [
        (&[&b"SISMEMBER"[..], b"ms", b""][..], 1),
        (&[b"SISMEMBER", b"ms", b"a"], 1),
        (&[b"SISMEMBER", b"ms", b"z"], 0),
        (&[b"SADD", b"ms", b"a", bin, bin], 1),
        (&[b"SISMEMBER", b"ms", bin], 1),
        (&[b"SADD", b"ms", b"b", b"a", b"b", b"c"], 2),
        (&[b"SREM", b"ms", bin, b"b", b"c"], 3),
    ] {
        let args: Vec<_> = cmd
            .iter()
            .map(|p| bytes::Bytes::copy_from_slice(p))
            .collect();
        assert_eq!(engine.execute(&mut sess, &args), RespValue::integer(want));
    }
    sess.resp_version = RespVersion::Resp2;
    assert_eq!(exec(&engine, &mut sess, &["SMEMBERS", "ms"]), swant);
    let s1 = [
        RespValue::bulk("1"),
        RespValue::Array(vec![RespValue::bulk("")]),
    ];
    assert_eq!(
        exec(&engine, &mut sess, &["SSCAN", "ms", "0", "COUNT", "1"]),
        RespValue::Array(s1.into())
    );
    let zadd = ["ZADD", "mz", "1", "", "2", "b", "3", "c", "4", "d"];
    exec(&engine, &mut sess, &zadd);
    let (zpk, zmeta, zrows) = load(b"mz", "ZS:");
    let (q0, b0) = (
        table.query_calls.load(SeqCst),
        table.batch_get_calls.load(SeqCst),
    );
    let want = RespValue::Array(["", "b", "c", "d"].map(RespValue::bulk).into());
    assert_eq!(exec(&engine, &mut sess, &["ZRANGE", "mz", "0", "-1"]), want);
    assert_eq!(table.query_calls.load(SeqCst) - q0, 1);
    assert_eq!(table.batch_get_calls.load(SeqCst) - b0, 0);
    let empty = exec(&engine, &mut sess, &["ZRANGE", "mz", "2", "1"]);
    assert_eq!(empty, RespValue::Array(vec![]));
    let em = "ERR corrupt sorted set member";
    let es = "ERR corrupt sorted set score";
    let ek = "ERR corrupt sorted set key";
    let nans = [f64::NAN.to_bits(), 0xfff8_0000_0000_0020].map(|b| b.to_be_bytes().to_vec());
    let nine = 9.0f64.to_be_bytes().to_vec();
    let bads = [
        (M, None, em),
        (M, Some(AttributeValue::S("x".into())), em),
        (M, Some(AttributeValue::B(b"x".to_vec())), ek),
        (S, None, es),
        (S, Some(AttributeValue::S("1".into())), es),
        (S, Some(AttributeValue::B(vec![0; 7])), es),
        (S, Some(AttributeValue::B(nans[0].clone())), es),
        (S, Some(AttributeValue::B(nans[1].clone())), es),
        (S, Some(AttributeValue::B(nine)), ek),
    ];
    for (i, lo, hi) in [(0, "1", "1"), (1, "0", "1"), (3, "2", "2"), (2, "2", "3")] {
        for (a, v, e) in &bads {
            patch(&zrows[i].1, a, v.clone());
            assert_eq!(table.get_raw_row(&zpk, META_SK).as_ref(), Some(&zmeta));
            let snap = table.rows_for_pk(&zpk);
            for ver in [RespVersion::Resp2, RespVersion::Resp3] {
                sess.resp_version = ver;
                for cmd in [
                    &["ZRANGE", "mz", lo, hi][..],
                    &["ZRANGE", "mz", lo, hi, "WITHSCORES"][..],
                ] {
                    let (q0, b0) = (
                        table.query_calls.load(SeqCst),
                        table.batch_get_calls.load(SeqCst),
                    );
                    let got = exec(&engine, &mut sess, cmd);
                    assert_eq!(got, RespValue::error(*e), "{cmd:?} {ver:?} {i} {a}");
                    assert_eq!(table.query_calls.load(SeqCst) - q0, 1);
                    assert_eq!(table.batch_get_calls.load(SeqCst) - b0, 0);
                    assert_eq!(table.rows_for_pk(&zpk), snap, "{cmd:?}");
                }
            }
            put(zrows[i].1.clone());
        }
    }
    sess.resp_version = RespVersion::Resp2;
    assert_eq!(exec(&engine, &mut sess, &["ZRANGE", "mz", "0", "-1"]), want);
    let upper_sk = zrows[1].0.to_ascii_uppercase();
    for sk in [
        None,
        Some(AttributeValue::N("1".into())),
        Some(AttributeValue::S(upper_sk)),
    ] {
        *table.query_page.lock() = Some(Box::new(move |_, p| {
            let _ = match &sk {
                Some(v) => p.items[0].insert(ATTR_SK.into(), v.clone()),
                None => p.items[0].remove(ATTR_SK),
            };
            Ok(())
        }));
        for cmd in [&["ZRANGE", "mz", "0", "1"][..], &["ZRANGE", "mz", "2", "3"]] {
            assert_eq!(exec(&engine, &mut sess, cmd), RespValue::error(ek));
        }
    }
    *table.query_page.lock() = None;
    exec(&engine, &mut sess, &["ZADD", "zt", "2", "b", "2", "a"]);
    let zt = RespValue::Array(vec![RespValue::bulk("a"), RespValue::bulk("b")]);
    assert_eq!(exec(&engine, &mut sess, &["ZRANGE", "zt", "0", "-1"]), zt);
    assert_eq!(
        exec(&engine, &mut sess, &["ZRANGE", "zt", "1", "1"]),
        RespValue::Array(vec![RespValue::bulk("b")])
    );
    let zr_lim = ["ZRANGE", "mz", "0", "1"].map(|s| bytes::Bytes::from_static(s.as_bytes()));
    assert_eq!(
        engine.execute_with_budget(&mut sess, &zr_lim, &mut 4),
        RespValue::error("ERR collection exceeds response frame limit")
    );
    let zadd_ord = ["ZADD", "mz", "-inf", "n0", "-0.0", "z0", "inf", "p0"];
    assert_eq!(exec(&engine, &mut sess, &zadd_ord), RespValue::integer(3));
    let ord = [
        ("n0", f64::NEG_INFINITY),
        ("z0", 0.0),
        ("", 1.0),
        ("b", 2.0),
        ("c", 3.0),
        ("d", 4.0),
        ("p0", f64::INFINITY),
    ];
    let zr = ["ZRANGE", "mz", "0", "-1", "WITHSCORES"];
    let want_ord = ord
        .into_iter()
        .flat_map(|(m, s)| [RespValue::bulk(m), RespValue::Double(s)])
        .collect();
    assert_eq!(exec(&engine, &mut sess, &zr), RespValue::Array(want_ord));
    let snap = table.rows_for_pk(&zpk);
    for (member, sfx, attr) in [("n0", ":6e30", S), ("c", ":", "sc63")] {
        let (_, row) = snap
            .iter()
            .find(|(sk, _)| sk.starts_with("ZM:") && sk.ends_with(sfx))
            .expect("zm");
        assert!(matches!(row.get(attr), Some(AttributeValue::B(b)) if b.len() == 8));
        for nan in &nans {
            patch(row, attr, Some(AttributeValue::B(nan.clone())));
            let before = table.rows_for_pk(&zpk);
            for cmd in [
                &["ZSCORE", "mz", member][..],
                &["ZADD", "mz", "9", "b", "9", member][..],
                &["ZREM", "mz", "b", member][..],
            ] {
                let got = exec(&engine, &mut sess, cmd);
                assert_eq!(got, RespValue::error(es), "{cmd:?}");
                assert_eq!(table.rows_for_pk(&zpk), before, "{cmd:?}");
            }
        }
        put(row.clone());
    }
    let (tf, cf) = (table.clone(), clock.clone());
    table.set_before_query_hook(Box::new(move || {
        let mut s = SessionState::new(2, "ns", "cl", false);
        let e = KvEngine::new(TableId(7), tf.clone(), cf.clone(), None);
        exec(&e, &mut s, &["ZADD", "mz", "5", "e"]);
    }));
    let err = RespValue::error("ERR concurrent modification conflict; retry command");
    assert_eq!(exec(&engine, &mut sess, &["ZRANGE", "mz", "0", "1"]), err);
    use kvstore::engine::schema::ATTR_VAL;
    let hset = ["HSET", "mh", "", "", "b", "vb", "c", "vc"];
    exec(&engine, &mut sess, &hset);
    exec(&engine, &mut sess, &["RPUSH", "ml", "", "b", "c"]);
    let (hpk, hmeta, hrows) = load(b"mh", "H:");
    let (lpk, lmeta, lrows) = load(b"ml", "L:");
    let hok = RespValue::Map(
        [("", ""), ("b", "vb"), ("c", "vc")]
            .map(|(k, v)| (RespValue::bulk(k), RespValue::bulk(v)))
            .into(),
    );
    let hmok = RespValue::Array(vec![
        RespValue::bulk(""),
        RespValue::bulk("vc"),
        RespValue::Null,
        RespValue::bulk("vc"),
    ]);
    let lok = RespValue::Array(["", "b", "c"].map(RespValue::bulk).into());
    let hm = &["HMGET", "mh", "", "c", "miss", "c"][..];
    let check_ok = |s: &mut SessionState| {
        assert_eq!(exec(&engine, s, &["HGET", "mh", ""]), RespValue::bulk(""));
        assert_eq!(exec(&engine, s, &["HGET", "mh", "miss"]), RespValue::Null);
        assert_eq!(exec(&engine, s, hm), hmok);
        assert_eq!(exec(&engine, s, &["HGETALL", "mh"]), hok);
        assert_eq!(exec(&engine, s, &["LRANGE", "ml", "0", "-1"]), lok);
    };
    let check_err = |s: &mut SessionState, cmd: &[&str], msg: &'static str, paged: bool| {
        let a: Vec<_> = cmd
            .iter()
            .map(|c| bytes::Bytes::copy_from_slice(c.as_bytes()))
            .collect();
        for ver in [RespVersion::Resp2, RespVersion::Resp3] {
            s.resp_version = ver;
            let (q0, b0) = (
                table.query_calls.load(SeqCst),
                table.batch_get_calls.load(SeqCst),
            );
            let got = if paged {
                engine.execute_with_budget(s, &a, &mut 1024)
            } else {
                exec(&engine, s, cmd)
            };
            assert_eq!(got, RespValue::error(msg), "{cmd:?} {ver:?}");
            assert_eq!(
                kvstore::resp::encode_to_bytes(&got, ver),
                format!("-{msg}\r\n").as_bytes()
            );
            if paged {
                assert!(
                    table.query_calls.load(SeqCst) - q0 > 1
                        || table.batch_get_calls.load(SeqCst) - b0 > 1
                );
            }
        }
    };
    check_ok(&mut sess);
    for bad in [None, Some(AttributeValue::S("x".into()))] {
        patch(&hrows[2].1, ATTR_VAL, bad.clone());
        assert_eq!(table.get_raw_row(&hpk, META_SK).as_ref(), Some(&hmeta));
        for (cmd, p) in [
            (&["HGET", "mh", "c"][..], false),
            (hm, true),
            (&["HGETALL", "mh"], true),
        ] {
            check_err(&mut sess, cmd, "ERR corrupt hash value", p);
        }
        put(hrows[2].1.clone());
        patch(&lrows[2].1, ATTR_VAL, bad);
        assert_eq!(table.get_raw_row(&lpk, META_SK).as_ref(), Some(&lmeta));
        check_err(
            &mut sess,
            &["LRANGE", "ml", "0", "-1"],
            "ERR corrupt list element",
            true,
        );
        put(lrows[2].1.clone());
    }
    let (mut bad_lrow, bad_lsk) = (lrows[1].1.clone(), format!("{}0", lrows[1].0));
    bad_lrow.insert(ATTR_SK.into(), AttributeValue::S(bad_lsk.clone()));
    put(bad_lrow);
    assert!(table.delete_raw_row(&lpk, &lrows[1].0));
    let (lsnap, lr) = (table.rows_for_pk(&lpk), &["LRANGE", "ml", "0", "-1"][..]);
    assert_eq!(table.get_raw_row(&lpk, META_SK).as_ref(), Some(&lmeta));
    check_err(&mut sess, lr, "ERR corrupt list element", true);
    assert_eq!(table.rows_for_pk(&lpk), lsnap);
    assert!(table.delete_raw_row(&lpk, &bad_lsk));
    put(lrows[1].1.clone());
    let (lsnap, mid) = (table.rows_for_pk(&lpk), lrows[1].0.clone());
    for sk in [
        None,
        Some(AttributeValue::N("1".into())),
        Some(AttributeValue::S(lrows[0].0.clone())),
        Some(AttributeValue::S(lrows[2].0.clone())),
    ] {
        let mid = mid.clone();
        *table.query_page.lock() = Some(Box::new(move |_, p| {
            let hit = p.items.first().and_then(|r| r.get(ATTR_SK));
            if matches!(hit, Some(AttributeValue::S(k)) if *k == mid) {
                let _ = match &sk {
                    Some(v) => p.items[0].insert(ATTR_SK.into(), v.clone()),
                    None => p.items[0].remove(ATTR_SK),
                };
            }
            Ok(())
        }));
        check_err(&mut sess, lr, "ERR corrupt list element", true);
        assert_eq!(table.rows_for_pk(&lpk), lsnap);
    }
    *table.query_page.lock() = None;
    check_ok(&mut sess);
    use kvstore::engine::schema::{ATTR_HEAD, ATTR_TAIL};
    let bounds_err = "ERR corrupt key metadata: invalid list bounds";
    for (attr, val) in [(ATTR_TAIL, "2"), (ATTR_HEAD, "4")] {
        patch(&lmeta, attr, Some(AttributeValue::N(val.into())));
        let before = table.rows_for_pk(&lpk);
        check_err(&mut sess, &["RPUSH", "ml", "d"], bounds_err, false);
        assert_eq!(table.rows_for_pk(&lpk), before);
    }
    put(lmeta.clone());
    check_ok(&mut sess);
    exec(&engine, &mut sess, &["LPUSH", "mx", "b", "a"]);
    exec(&engine, &mut sess, &["RPUSH", "mx", "c"]);
    let (_, mxmeta, _) = load(b"mx", "L:");
    assert_eq!(mxmeta.get(ATTR_HEAD), Some(&AttributeValue::N("-2".into())));
    assert_eq!(mxmeta.get(ATTR_TAIL), Some(&AttributeValue::N("1".into())));
    assert_eq!(
        exec(&engine, &mut sess, &["LRANGE", "mx", "0", "-1"]),
        RespValue::Array(["a", "b", "c"].map(RespValue::bulk).into())
    );
    for sk in [
        None,
        Some(AttributeValue::N("1".into())),
        Some(AttributeValue::S("X:00:".into())),
    ] {
        *table.query_page.lock() = Some(Box::new(move |_, page| {
            let mut r = page.items[0].clone();
            match &sk {
                Some(v) => drop(r.insert(ATTR_SK.into(), v.clone())),
                None => drop(r.remove(ATTR_SK)),
            }
            page.items.push(r);
            Ok(())
        }));
        for cmd in [
            &["HGETALL", "mh"][..],
            &["HSCAN", "mh", "0"],
            &["HSCAN", "mh", "0", "MATCH", "nope*"],
        ] {
            check_err(&mut sess, cmd, "ERR corrupt hash key", false);
        }
    }
    *table.query_page.lock() = None;
    let bs = bytes::Bytes::from_static;
    let bin = bs(&[0, 255]);
    let hprefix = &hrows[0].0;
    let max_f = bytes::Bytes::from(vec![b'a'; kvstore::engine::schema::MAX_FIELD_BYTES]);
    let over_sk = format!("{hprefix}{}", "64".repeat(max_f.len() + 1));
    assert!(table.delete_raw_row(&hpk, &hrows[2].0));
    for (bad_sk, err) in [
        (format!("{hprefix}6A"), "ERR corrupt hash key"),
        (over_sk, "ERR corrupt hash key"),
        (format!("{hprefix}6g"), "ERR corrupt key encoding"),
    ] {
        let mut bad = hrows[2].1.clone();
        bad.insert(ATTR_SK.into(), AttributeValue::S(bad_sk.clone()));
        put(bad);
        let hsnap = table.rows_for_pk(&hpk);
        assert_eq!(table.get_raw_row(&hpk, META_SK).as_ref(), Some(&hmeta));
        check_err(&mut sess, &["HGETALL", "mh"], err, true);
        for cmd in [
            &["HSCAN", "mh", "0"][..],
            &["HSCAN", "mh", "0", "MATCH", "nope*"],
        ] {
            check_err(&mut sess, cmd, err, false);
        }
        assert_eq!(table.rows_for_pk(&hpk), hsnap);
        assert!(table.delete_raw_row(&hpk, &bad_sk));
    }
    put(hrows[2].1.clone());
    check_ok(&mut sess);
    let h1 = vec![RespValue::bulk(""), RespValue::bulk("")];
    assert_eq!(
        exec(&engine, &mut sess, &["HSCAN", "mh", "0", "COUNT", "1"]),
        RespValue::Array(vec![RespValue::bulk("2"), RespValue::Array(h1)])
    );
    let mut want_hb = Vec::new();
    for (f, v) in [
        (bs(b""), bs(b"")),
        (bin.clone(), bin.clone()),
        (max_f, bs(b"vm")),
    ] {
        let set = [bs(b"HSET"), bs(b"hb"), f.clone(), v.clone()];
        assert_eq!(engine.execute(&mut sess, &set), RespValue::integer(1));
        let get = [bs(b"HGET"), bs(b"hb"), f.clone()];
        assert_eq!(
            engine.execute(&mut sess, &get),
            RespValue::BulkString(v.clone())
        );
        want_hb.push((RespValue::BulkString(f), RespValue::BulkString(v)));
    }
    assert_eq!(
        exec(&engine, &mut sess, &["HGETALL", "hb"]),
        RespValue::Map(want_hb)
    );
    exec(&engine, &mut sess, &["SET", "se", ""]);
    exec(&engine, &mut sess, &["MSET", "me", ""]);
    exec(&engine, &mut sess, &["SET", "sd", "7"]);
    exec(&engine, &mut sess, &["SET", "sx", "v", "PX", "5"]);
    let set_b = [bs(b"SET"), bs(b"sb"), bin.clone()];
    assert_eq!(engine.execute(&mut sess, &set_b), RespValue::ok());
    clock.advance_ms(10);
    let (_, xmeta, _) = load(b"sx", "");
    patch(&xmeta, ATTR_VAL, None);
    let e = RespValue::bulk("");
    let n = RespValue::Null;
    let ni = RespValue::error("ERR value is not an integer or out of range");
    let wt = RespValue::error(ERR_WRONGTYPE);
    let mg_ok = RespValue::Array(vec![
        e.clone(),
        e.clone(),
        RespValue::BulkString(bin),
        e.clone(),
        n.clone(),
        n.clone(),
        n,
    ]);
    let mg = &["MGET", "se", "me", "sb", "se", "miss", "sx", "mh"][..];
    for (cmd, want) in [
        (&["GET", "se"][..], e.clone()),
        (&["GET", "me"], e),
        (&["GET", "sx"], RespValue::Null),
        (&["GET", "mh"], wt),
        (mg, mg_ok),
        (&["INCR", "se"], ni),
        (&["INCR", "mi"], RespValue::integer(1)),
    ] {
        assert_eq!(exec(&engine, &mut sess, cmd), want, "{cmd:?}");
    }
    let (dpk, dmeta, _) = load(b"sd", "");
    patch(&dmeta, ATTR_VAL, None);
    let drow = table.get_raw_row(&dpk, META_SK).expect("damaged");
    let bad_err = "ERR corrupt key metadata: missing value";
    check_err(&mut sess, &["GET", "sd"], bad_err, false);
    check_err(&mut sess, &["MGET", "se", "sd"], bad_err, true);
    for cmd in [&["INCR", "sd"][..], &["DECR", "sd"], &["INCRBY", "sd", "5"]] {
        check_err(&mut sess, cmd, bad_err, false);
        assert_eq!(table.get_raw_row(&dpk, META_SK).as_ref(), Some(&drow));
    }
    for cmd in ["EXISTS", "DEL"] {
        assert_eq!(
            exec(&engine, &mut sess, &[cmd, "sd"]),
            RespValue::integer(1)
        );
    }
    // Incomplete collection scans under unchanged live metadata must fail closed.
    put(srows[1].1.clone());
    let (zpk, _, zrows) = load(b"mz", "ZS:");
    let zcmd = "ZRANGE mz 0 -1 WITHSCORES";
    let cols = [
        (&spk, &srows[..], "SMEMBERS ms", 2, "set"),
        (&hpk, &hrows[..], "HGETALL mh", 3, "hash"),
        (&lpk, &lrows[..], "LRANGE ml 0 -1", 3, "list"),
        (&zpk, &zrows[..], zcmd, 16, "sorted set"),
    ];
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let r2 = reads.clone();
    *table.read_observer.lock() = Some(Box::new(move |_, _| {
        r2.fetch_add(1, SeqCst);
    }));
    let io = || {
        (
            table.query_calls.load(SeqCst),
            table.batch_get_calls.load(SeqCst),
            table.put_calls.load(SeqCst) + table.transact_write_calls.load(SeqCst),
            reads.swap(0, SeqCst),
        )
    };
    let cnt = |s: &mut SessionState, pk: &str, cmd: &str, k: &str| {
        let p: Vec<_> = cmd.split(' ').collect();
        let want = RespValue::error(format!("ERR corrupt {k} count"));
        for ver in [RespVersion::Resp2, RespVersion::Resp3] {
            s.resp_version = ver;
            let (i0, snap) = (io(), table.rows_for_pk(pk));
            assert_eq!(exec(&engine, s, &p), want, "{cmd} {ver:?}");
            let i1 = io();
            assert_eq!((i1.0 - i0.0, i1.1 - i0.1, i1.2 - i0.2, i1.3), (1, 0, 0, 2));
            assert_eq!(table.rows_for_pk(pk), snap, "{cmd}");
        }
    };
    for &(_, _, cmd, n, _) in &cols {
        let a: Vec<_> = cmd
            .split(' ')
            .map(|c| bytes::Bytes::copy_from_slice(c.as_bytes()))
            .collect();
        for ver in [RespVersion::Resp2, RespVersion::Resp3] {
            sess.resp_version = ver;
            let q0 = table.query_calls.load(SeqCst);
            let len = match engine.execute_with_budget(&mut sess, &a, &mut 1024) {
                RespValue::Set(v) | RespValue::Array(v) => v.len(),
                RespValue::Map(v) => v.len(),
                o => panic!("{cmd}: {o:?}"),
            };
            assert_eq!(len, n >> usize::from(n == 16 && ver == RespVersion::Resp3));
            assert!(table.query_calls.load(SeqCst) - q0 > 1, "{cmd}");
        }
    }
    cols.iter()
        .for_each(|(pk, rows, _, _, _)| assert!(table.delete_raw_row(pk, &rows[1].0)));
    for (cmd, want) in [
        (&["LRANGE", "ml", "9", "10"][..], vec![]),
        (&["ZRANGE", "mz", "9", "10"], vec![]),
        (&["LRANGE", "ml", "0", "0"], vec![RespValue::bulk("")]),
    ] {
        assert_eq!(exec(&engine, &mut sess, cmd), RespValue::Array(want));
    }
    let zr01 = exec(&engine, &mut sess, &["ZRANGE", "mz", "0", "1"]);
    assert!(matches!(zr01, RespValue::Array(v) if v.len() == 2));
    for (sk, _) in &zrows[2..7] {
        assert!(table.delete_raw_row(&zpk, sk));
    }
    cols.iter()
        .for_each(|(pk, _, c, _, k)| cnt(&mut sess, pk, c, k));
    for cmd in ["ZRANGE mz 0 2", "ZRANGE mz 5 7"] {
        cnt(&mut sess, &zpk, cmd, "sorted set");
        cnt(&mut sess, &zpk, &format!("{cmd} WITHSCORES"), "sorted set");
    }
    cnt(&mut sess, &zpk, "ZRANGE mz 0 -1", "sorted set");
    assert_eq!(
        engine.execute_with_budget(&mut sess, &[bs(b"SMEMBERS"), bs(b"ms")], &mut 4),
        RespValue::error("ERR collection exceeds response frame limit")
    );
    for (pk, rows, cmd, _, k) in cols {
        for (sk, _) in rows {
            let _ = table.delete_raw_row(pk, sk);
        }
        cnt(&mut sess, pk, cmd, k);
    }
    *table.read_observer.lock() = None;
    exec(&engine, &mut sess, &["PEXPIRE", "ms", "1"]);
    let (tf, cf) = (table.clone(), clock.clone());
    table.set_before_query_hook(Box::new(move || {
        let e = KvEngine::new(TableId(7), tf.clone(), cf.clone(), None);
        exec(
            &e,
            &mut SessionState::new(2, "ns", "cl", false),
            &["SADD", "ms", "z"],
        );
    }));
    let sm = &["SMEMBERS", "ms"][..];
    assert_eq!(exec(&engine, &mut sess, sm), err);
    let cf = clock.clone();
    table.set_before_query_hook(Box::new(move || cf.advance_ms(1)));
    assert_eq!(exec(&engine, &mut sess, sm), err);
    assert_eq!(exec(&engine, &mut sess, sm), RespValue::Set(vec![]));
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
    let (engine, _table, clock) = make_engine(1_000, None);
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

    // Wrong arity, WRONGTYPE, absent and expired collection reads share exact replies.
    for seed in ["HSET eh f v", "RPUSH el e", "SADD es m", "ZADD ez 1 m"] {
        let p: Vec<_> = seed.split(' ').collect();
        exec(&engine, &mut sess, &p);
        exec(&engine, &mut sess, &["PEXPIRE", p[1], "1"]);
    }
    clock.advance_ms(1);
    let nulls = RespValue::Array(vec![RespValue::Null, RespValue::Null]);
    for (k, args, empty) in [
        ("eh", "HGET _ f", RespValue::Null),
        ("eh", "HMGET _ f g", nulls),
        ("eh", "HGETALL _", RespValue::Map(Vec::new())),
        ("el", "LRANGE _ 0 -1", RespValue::Array(Vec::new())),
        ("el", "LLEN _", RespValue::integer(0)),
        ("es", "SMEMBERS _", RespValue::Set(Vec::new())),
        ("es", "SISMEMBER _ m", RespValue::integer(0)),
        ("es", "SCARD _", RespValue::integer(0)),
        ("ez", "ZRANGE _ 0 -1", RespValue::Array(Vec::new())),
        ("ez", "ZSCORE _ m", RespValue::Null),
        ("ez", "ZCARD _", RespValue::integer(0)),
    ] {
        let mut p: Vec<_> = args.split(' ').collect();
        let err = RespValue::error(format!(
            "ERR wrong number of arguments for '{}' command",
            p[0]
        ));
        assert_eq!(exec(&engine, &mut sess, &p[..1]), err, "{p:?}");
        if p.len() == 2 {
            assert_eq!(exec(&engine, &mut sess, &[p[0], "a", "b"]), err, "{p:?}");
        } else {
            assert_eq!(exec(&engine, &mut sess, &p[..2]), err, "{p:?}");
        }
        for (target, want) in [
            ("str", RespValue::error(ERR_WRONGTYPE)),
            ("absent", empty.clone()),
            (k, empty),
        ] {
            p[1] = target;
            assert_eq!(exec(&engine, &mut sess, &p), want, "{p:?}");
        }
    }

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

fn run_args(engine: &KvEngine, session: &mut SessionState, args: &[String]) -> RespValue {
    exec(
        engine,
        session,
        &args.iter().map(String::as_str).collect::<Vec<_>>(),
    )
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

#[test]
fn branch_writes_isolation_stale_binding_and_preflight_zero_dispatch() {
    use contracts::table::kv_branch::{Binding, KvBranchPort, Read, Selector};
    use contracts::table::{TablePort as Tp, TableRpcResponse as R, TransactWriteReq as Tx};
    struct Br(Arc<RealKvTable>);
    impl KvBranchPort for Br {
        fn bind(&self, _: &Selector) -> model::Result<String> {
            Ok("s".into())
        }
        fn read(&self, b: &Binding, r: Read) -> model::Result<R> {
            if b.incarnation != "i1" {
                return Err(model::Error::Conflict("stale".into()));
            }
            match r {
                Read::Get(x) => Ok(R::GetItem(self.0.get_item(&x)?)),
                Read::Batch(x) => Ok(R::BatchGet(self.0.batch_get(&x)?)),
                Read::Query(x) => Ok(R::Query(self.0.query(&x)?)),
                Read::Check => Ok(R::Ack),
            }
        }
        fn transact(&self, b: &Binding, r: &Tx) -> model::Result<()> {
            if b.incarnation != "i1" {
                return Err(model::Error::Conflict("stale".into()));
            }
            Tp::transact_write(self.0.as_ref(), r).map(|_| ())
        }
    }
    let ((main, mt, _), bt) = (make_engine(1_000, None), Arc::new(RealKvTable::new()));
    let b: Binding = serde_json::from_str(r#"{"selector":{"owner":"o","namespace":"ns","region":"r","cluster":"cl","stack":"s"},"incarnation":"i1"}"#).unwrap();
    let sb = Binding {
        incarnation: "old".into(),
        ..b.clone()
    };
    let port: Arc<dyn KvBranchPort> = Arc::new(Br(bt.clone()));
    let (br, st) = (
        main.for_branch(port.clone(), b.clone()),
        main.for_branch(port, sb.clone()),
    );
    let mut ms = SessionState::new(1, "ns", "cl", false);
    let mut bs = SessionState::new(2, "ns", "cl", false);
    let mut ss = SessionState::new(3, "ns", "cl", false);
    (bs.branch, ss.branch) = (Some(b), Some(sb));
    let err = |e: &KvEngine, s: &mut _, c| matches!(exec(e, s, c), RespValue::SimpleError(_));
    assert_eq!(exec(&main, &mut ms, &["SET", "k", "m"]), RespValue::ok());
    assert_eq!(exec(&br, &mut bs, &["SET", "k", "b"]), RespValue::ok());
    assert_eq!(exec(&main, &mut ms, &["GET", "k"]), RespValue::bulk("m"));
    assert_eq!(exec(&br, &mut bs, &["GET", "k"]), RespValue::bulk("b"));
    assert!(err(&st, &mut ss, &["SET", "k", "x"]) && !err(&br, &mut bs, &["GET", "k"]));
    let (mw, bw) = (
        mt.transact_write_calls.load(SeqCst),
        bt.transact_write_calls.load(SeqCst),
    );
    let mut big = vec!["MSET".to_owned()];
    (0..22).for_each(|i| big.extend([format!("p{i:02}"), "v".repeat(399_000)]));
    let over = |r| matches!(r, RespValue::SimpleError(m) if m.starts_with(b"ERR request exceeds TablePort frame budget"));
    assert!(over(run_args(&main, &mut ms, &big)) && over(run_args(&br, &mut bs, &big)));
    assert!(err(&br, &mut ms, &["SET", "k", "no"]));
    assert_eq!(
        (
            mt.transact_write_calls.load(SeqCst),
            bt.transact_write_calls.load(SeqCst)
        ),
        (mw, bw)
    );
}
