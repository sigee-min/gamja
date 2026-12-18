use crate::common;

use bytes::Bytes;
use common::{MockClock, RealKvTable, exec};
use contracts::table::TableId;
use kvstore::{KvEngine, RespValue, RespVersion, SessionState, resp::encode_to_bytes};
use std::sync::{Arc, atomic::Ordering};

fn fixture(version: RespVersion) -> (KvEngine, SessionState, Arc<RealKvTable>) {
    let table = Arc::new(RealKvTable::new());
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

