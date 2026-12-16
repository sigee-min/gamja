use crate::common;

use common::{InMemoryTablePort, MockClock, exec};
use contracts::table::{MAX_BATCH_GET_ITEMS, MAX_ITEM_BYTES, TableId, validated_item_bytes};
use kvstore::{
    KvEngine, RespValue, SessionState,
    engine::schema::{ERR_WRONGTYPE, MAX_CMD_KEYS},
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::SeqCst},
};

fn setup() -> (
    KvEngine,
    Arc<InMemoryTablePort>,
    Arc<MockClock>,
    SessionState,
) {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(1000));
    let engine = KvEngine::new(TableId(7), table.clone(), clock.clone(), None);
    (
        engine,
        table,
        clock,
        SessionState::new(1, "tenant", "cluster", false),
    )
}

fn retained_bytes(size: usize) -> usize {
    let (engine, table, _, mut session) = setup();
    let value = "v".repeat(size);
    let keys: Vec<_> = (0..MAX_CMD_KEYS).map(|i| format!("k{i}")).collect();
    for key in &keys {
        assert_eq!(
            exec(&engine, &mut session, &["SET", key, &value]),
            RespValue::ok()
        );
    }
    // The initial read retains its rows through the final chunk. Validation
    // releases each projected page separately, so measure the larger pass.
    let retained = Arc::new(AtomicUsize::new(0));
    let peak = retained.clone();
    let mut total = 0;
    let mut rows = 0;
    *table.read_observer.lock() = Some(Box::new(move |projection, items| {
        assert_eq!(projection, Some("pk,t,v,r,inc,exp_ms,len,head,tail"));
        for item in items {
            assert!(!item.contains_key("val"));
            total += validated_item_bytes(item, MAX_ITEM_BYTES).unwrap_or_else(|e| panic!("{e}"));
            rows += 1;
            if rows == MAX_CMD_KEYS {
                peak.fetch_max(total, SeqCst);
                rows = 0;
                total = 0;
            }
        }
    }));
    table.unprocessed_get_remaining.store(1, SeqCst);
    let mut args = vec!["EXISTS"];
    args.extend(keys.iter().map(String::as_str));
    assert_eq!(exec(&engine, &mut session, &args), RespValue::integer(1024));
    assert_eq!(
        table.batch_get_calls.load(SeqCst),
        2 * MAX_CMD_KEYS.div_ceil(MAX_BATCH_GET_ITEMS) + 1
    );
    retained.load(SeqCst)
}

#[test]
fn exists_retains_only_metadata_across_chunks_and_retry() {
    let small = retained_bytes(1);
    let large = retained_bytes(16 * 1024);
    eprintln!("1024 keys, peak retained item bytes: 1 B values = {small}, 16 KiB values = {large}");
    assert!((1..128 * 1024).contains(&small));
    assert_eq!(large, small);
}

#[test]
fn exists_counts_live_duplicates_and_fails_closed_on_retry_exhaustion() {
    let (engine, table, clock, mut session) = setup();
    let mut run = |args: &[&str]| exec(&engine, &mut session, args);
    assert_eq!(run(&["SET", "live", "v"]), RespValue::ok());
    assert_eq!(run(&["SET", "exp", "v", "PX", "1"]), RespValue::ok());
    assert_eq!(run(&["SET", "dead", "v"]), RespValue::ok());
    assert_eq!(run(&["DEL", "dead"]), RespValue::integer(1));
    clock.advance_ms(1);
    assert_eq!(
        run(&["EXISTS", "live", "dead", "missing", "exp", "live"]),
        RespValue::integer(2)
    );
    table.always_unprocessed_get.store(true, SeqCst);
    assert!(matches!(
        run(&["EXISTS", "live"]),
        RespValue::SimpleError(_)
    ));
}

#[test]
fn hash_overwrites_and_deletes_read_only_fences_length_and_field_keys() {
    let (engine, table, _, mut session) = setup();
    let mut run = |args: &[&str]| exec(&engine, &mut session, args);
    assert_eq!(run(&["SET", "string", "v"]), RespValue::ok());
    assert_eq!(
        run(&["HSET", "h", "a", &"v".repeat(16384)]),
        RespValue::integer(1)
    );
    let fields = Arc::new(AtomicUsize::new(0));
    let calls = fields.clone();
    *table.read_observer.lock() = Some(Box::new(move |projection, items| {
        if projection == Some("sk") {
            calls.fetch_add(1, SeqCst);
            assert!(items.iter().all(|i| i.len() == 1 && i.contains_key("sk")));
        } else {
            assert_eq!(projection, Some("t,v,r,inc,exp_ms,len,head,tail"));
        }
    }));
    assert_eq!(
        run(&["HSET", "string", "a", "1"]),
        RespValue::error(ERR_WRONGTYPE)
    );
    assert_eq!(
        run(&["HSET", "h", "a", "new", "b", "2"]),
        RespValue::integer(1)
    );
    assert_eq!(run(&["HSET", "h", "a", "final"]), RespValue::integer(0));
    assert_eq!(run(&["HDEL", "h", "b", "missing"]), RespValue::integer(1));
    assert_eq!(fields.load(SeqCst), 3);
    *table.read_observer.lock() = None;
    assert_eq!(
        run(&["HMGET", "h", "a", "b"]),
        RespValue::Array(vec![RespValue::bulk("final"), RespValue::Null])
    );
}

#[test]
fn removal_projects_keys_through_chunks_and_unprocessed_retries() {
    for cmd in ["HDEL", "SREM"] {
        let (engine, table, _, mut session) = setup();
        let mut run = |args: &[&str]| exec(&engine, &mut session, args);
        let value = "v".repeat(16384);
        let add: &[&str] = if cmd == "HDEL" {
            &["HSET", "k", "first", &value, "last", &value, "keep", &value]
        } else {
            &["SADD", "k", "first", "last", "keep"]
        };
        assert_eq!(run(add), RespValue::integer(3));
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        *table.read_observer.lock() = Some(Box::new(move |projection, items| {
            if projection == Some("sk") {
                observed.fetch_add(1, SeqCst);
                assert!(
                    items
                        .iter()
                        .all(|item| item.len() == 1 && item.contains_key("sk"))
                );
            } else {
                assert_eq!(projection, Some("t,v,r,inc,exp_ms,len,head,tail"));
            }
        }));
        let misses: Vec<_> = (1..MAX_BATCH_GET_ITEMS).map(|i| i.to_string()).collect();
        let mut args = vec![cmd, "k", "first", "first"];
        args.extend(misses.iter().map(String::as_str));
        args.push("last");
        table.unprocessed_get_remaining.store(1, SeqCst);
        assert_eq!(run(&args), RespValue::integer(2));
        assert_eq!(calls.load(SeqCst), 3);
        *table.read_observer.lock() = None;
        if cmd == "HDEL" {
            assert_eq!(
                run(&["HGETALL", "k"]),
                RespValue::Map(vec![(RespValue::bulk("keep"), RespValue::bulk(value))])
            );
        } else {
            assert_eq!(
                run(&["SMEMBERS", "k"]),
                RespValue::Set(vec![RespValue::bulk("keep")])
            );
        }
    }
}
