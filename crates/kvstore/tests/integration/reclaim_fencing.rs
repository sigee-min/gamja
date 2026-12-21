//! Deterministic two-session regression tests verifying retired-row cleanup fencing
//! against concurrent collection recreation and generation reuse (PR #719 round-2 finding).

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{MockClock, RealKvTable, exec};
use contracts::table::{AttributeValue, Item, PutItemReq, ReturnValues, TableId, TablePort};
use kvstore::engine::schema;
use kvstore::resp::RespValue;
use kvstore::{KvEngine, SessionState};

fn make_engine(initial_ms: u64) -> (Arc<KvEngine>, Arc<RealKvTable>, Arc<MockClock>) {
    let table = Arc::new(RealKvTable::new());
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

fn seed(table: &RealKvTable, pk: &str, sk: String) {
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

#[test]
fn collection_length_bound_rejects_corrupt_reads_and_overflow_growth() {
    let (engine, table, _) = make_engine(1000);
    let mut s = SessionState::new(1, "ns", "cl", false);
    let ks = s.keyspace();
    let (pk, stripe) = (
        schema::data_pk(&ks, b"z").unwrap(),
        schema::stripe_pk(&ks, schema::key_stripe(b"z")).unwrap(),
    );
    let idx_sk = schema::encode_key_bytes(b"z");
    assert_eq!(
        exec(&engine, &mut s, &["ZADD", "z", "1", "m"]),
        RespValue::integer(1)
    );
    let mut meta = schema::parse_meta(table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
    let mut seed_len = |len| {
        meta.len = len;
        put_meta(&table, &pk, &mut meta);
    };
    seed_len(i64::MAX as u64 + 1);
    let (card, range) = (
        exec(&engine, &mut s, &["ZCARD", "z"]),
        exec(&engine, &mut s, &["ZRANGE", "z", "0", "-1"]),
    );
    assert!(
        matches!(
            (&card, &range),
            (RespValue::SimpleError(_), RespValue::SimpleError(_))
        ),
        "ZCARD={card:?} ZRANGE={range:?}"
    );
    seed_len(i64::MAX as u64);
    let snap = || {
        (
            table.rows_for_pk(&pk),
            table.get_raw_row(&stripe, &idx_sk),
            watermark(&table, &pk),
        )
    };
    let before = snap();
    let writes = table.transact_write_calls.load(Ordering::SeqCst);
    assert!(matches!(
        exec(&engine, &mut s, &["ZADD", "z", "2", "new"]),
        RespValue::SimpleError(_)
    ));
    assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
    assert_eq!(snap(), before);
    assert_eq!(
        exec(&engine, &mut s, &["ZADD", "z", "3", "m"]),
        RespValue::integer(0)
    );
    assert_eq!(
        exec(&engine, &mut s, &["ZCARD", "z"]),
        RespValue::integer(i64::MAX)
    );
}

fn put_meta(table: &RealKvTable, pk: &str, meta: &mut schema::KeyMeta) {
    let item = schema::meta_item(pk.to_owned(), meta);
    let result = table.put_item(&PutItemReq {
        table_id: TableId(99),
        item,
        condition: None,
        return_values: ReturnValues::None,
    });
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn collection_remove_underflow_checks_fence_before_retiring() {
    for (add, rem, kind, label) in [
        ("HSET", "HDEL", schema::KeyType::Hash, "hash"),
        ("SADD", "SREM", schema::KeyType::Set, "set"),
        ("ZADD", "ZREM", schema::KeyType::ZSet, "sorted set"),
    ] {
        let (engine, table, _) = make_engine(1000);
        let mut s = SessionState::new(1, "ns", "cl", false);
        let ks = s.keyspace();
        let pk = schema::data_pk(&ks, b"k").unwrap();
        let stripe = schema::stripe_pk(&ks, schema::key_stripe(b"k")).unwrap();
        let idx_sk = schema::encode_key_bytes(b"k");
        let (add_args, check_c) = match kind {
            schema::KeyType::Hash => (
                vec![add, "k", "a", "1", "b", "2", "c", "3"],
                (vec!["HGET", "k", "c"], RespValue::bulk("3")),
            ),
            schema::KeyType::ZSet => (
                vec![add, "k", "1", "a", "2", "b", "3", "c"],
                (vec!["ZSCORE", "k", "c"], RespValue::Double(3.0)),
            ),
            _ => (
                vec![add, "k", "a", "b", "c"],
                (vec!["SISMEMBER", "k", "c"], RespValue::integer(1)),
            ),
        };
        assert_eq!(exec(&engine, &mut s, &add_args), RespValue::integer(3));
        let mut meta =
            schema::parse_meta(table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
        meta.len = 1;
        put_meta(&table, &pk, &mut meta);
        let snap = || {
            (
                table.rows_for_pk(&pk),
                table.get_raw_row(&stripe, &idx_sk),
                watermark(&table, &pk),
            )
        };
        let (before, writes) = (snap(), table.transact_write_calls.load(Ordering::SeqCst));
        assert_eq!(
            exec(&engine, &mut s, &[rem, "k", "a", "b"]),
            RespValue::error(format!("ERR corrupt {label} count"))
        );
        assert_eq!(
            (table.transact_write_calls.load(Ordering::SeqCst), snap()),
            (writes, before)
        );
        let (table_cb, pk_cb, mut repaired) = (table.clone(), pk.clone(), meta.clone());
        table
            .before_batch_get_hook
            .lock()
            .replace(Box::new(move || {
                (repaired.len, repaired.rev) = (3, repaired.rev + 1);
                put_meta(&table_cb, &pk_cb, &mut repaired);
            }));
        let reads = table.batch_get_calls.load(Ordering::SeqCst);
        assert_eq!(
            exec(&engine, &mut s, &[rem, "k", "a", "a", "missing", "b"]),
            RespValue::integer(2)
        );
        assert_eq!(table.batch_get_calls.load(Ordering::SeqCst), reads + 2);
        let after = schema::parse_meta(table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
        assert_eq!(after.len, 1);
        assert_eq!(exec(&engine, &mut s, &check_c.0), check_c.1);
        assert_eq!(
            exec(&engine, &mut s, &[rem, "k", "c", "c", "missing"]),
            RespValue::integer(1)
        );
        assert!(table.get_raw_row(&pk, schema::META_SK).is_none());
        assert!(table.get_raw_row(&stripe, &idx_sk).is_none());
        assert_eq!(watermark(&table, &pk), 1);
    }
}

fn watermark(table: &RealKvTable, pk: &str) -> u64 {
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
