use crate::common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{InMemoryTablePort, MockClock, exec};
use contracts::table::{MAX_TRANSACT_WRITE_ITEMS, PutItemReq, ReturnValues, TableId, TablePort};
use kvstore::engine::schema;
use kvstore::{KvEngine, RespValue, SessionState};

const TABLE: TableId = TableId(99);

fn list(
    values: &[&str],
) -> (
    Arc<KvEngine>,
    Arc<InMemoryTablePort>,
    Arc<MockClock>,
    SessionState,
    String,
) {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(1000));
    let engine = Arc::new(KvEngine::new(TABLE, table.clone(), clock.clone(), None));
    let mut session = SessionState::new(1, "ns", "cl", false);
    let Ok(pk) = schema::data_pk(&session.keyspace(), b"list") else {
        panic!("invalid test list key")
    };
    let mut len = 0;
    for chunk in values.chunks(MAX_TRANSACT_WRITE_ITEMS - 3) {
        let mut push = vec!["RPUSH", "list"];
        push.extend_from_slice(chunk);
        len += chunk.len();
        assert_eq!(
            exec(&engine, &mut session, &push),
            RespValue::integer(len as i64)
        );
    }
    (engine, table, clock, session, pk)
}

#[test]
fn missing_middle_slot_preserves_root_and_every_surviving_row() {
    for count in [3, MAX_TRANSACT_WRITE_ITEMS - 2] {
        let (engine, table, _, mut session, pk) = list(&vec!["value"; count]);
        let root = schema::parse_meta(table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
        let middle = schema::list_sk(root.version, root.head + (count / 2) as i64);
        assert!(table.delete_raw_row(&pk, &middle));
        let before = table.rows_for_pk(&pk);
        let writes = table.transact_write_calls.load(Ordering::SeqCst);
        for command in ["LPOP", "RPOP"] {
            assert_eq!(
                exec(&engine, &mut session, &[command, "list", "0"]),
                RespValue::Array(vec![])
            );
            assert_eq!(
                exec(
                    &engine,
                    &mut session,
                    &[command, "list", &count.to_string()]
                ),
                RespValue::error("ERR corrupt list element")
            );
            assert_eq!(table.rows_for_pk(&pk), before);
            assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
        }
    }
}

#[test]
fn missing_binary_value_cannot_turn_a_single_pop_into_null() {
    let (engine, table, _, mut session, pk) = list(&["a"]);
    let root = schema::parse_meta(table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
    let mut item = table
        .get_raw_row(&pk, &schema::list_sk(root.version, root.head))
        .unwrap();
    item.remove(schema::ATTR_VAL);
    table
        .put_item(&PutItemReq {
            table_id: TABLE,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    let before = table.rows_for_pk(&pk);
    assert_eq!(
        exec(&engine, &mut session, &["RPOP", "list"]),
        RespValue::error("ERR corrupt list element")
    );
    assert_eq!(table.rows_for_pk(&pk), before);
}

#[test]
fn concurrent_pop_retries_from_the_new_root() {
    let (engine, table, _, mut session, pk) = list(&["a", "b", "c"]);
    let other = engine.clone();
    *table.before_batch_get_hook.lock() = Some(Box::new(move || {
        let mut second = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&other, &mut second, &["RPOP", "list"]),
            RespValue::bulk("c")
        );
    }));
    assert_eq!(
        exec(&engine, &mut session, &["RPOP", "list", "3"]),
        RespValue::Array(vec![RespValue::bulk("b"), RespValue::bulk("a")])
    );
    assert_eq!(
        exec(&engine, &mut session, &["LPOP", "list"]),
        RespValue::Null
    );
    assert_eq!(table.rows_for_pk(&pk)[0].0, schema::WATERMARK_SK);
    assert_eq!(table.row_count(), 1);
}

#[test]
fn root_expiry_during_a_short_read_returns_null() {
    let (engine, table, clock, mut session, pk) = list(&["a"]);
    assert_eq!(
        exec(&engine, &mut session, &["EXPIRE", "list", "1"]),
        RespValue::integer(1)
    );
    let root = schema::parse_meta(table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
    assert!(table.delete_raw_row(&pk, &schema::list_sk(root.version, root.head)));
    *table.before_batch_get_hook.lock() = Some(Box::new(move || clock.advance_ms(1000)));
    assert_eq!(
        exec(&engine, &mut session, &["LPOP", "list"]),
        RespValue::Null
    );
}

#[test]
fn pop_count_is_validated_before_lookup_and_only_shortened_by_live_length() {
    for command in ["LPOP", "RPOP"] {
        for long in [false, true] {
            let mut values = vec!["first", "last"];
            if long {
                values.resize(1100, "x");
            }
            let (engine, table, _, mut session, pk) = list(&values);
            let before = table.rows_for_pk(&pk);
            let writes = table.transact_write_calls.load(Ordering::SeqCst);
            let reads = table.batch_get_calls.load(Ordering::SeqCst);
            for count in ["-1", "1025", "1100", "4294967297", "9223372036854775808"] {
                for key in ["missing", "list"] {
                    assert!(matches!(
                        exec(&engine, &mut session, &[command, key, count]),
                        RespValue::SimpleError(_)
                    ));
                }
            }
            assert_eq!(
                exec(&engine, &mut session, &[command, "list", "0"]),
                RespValue::Array(vec![])
            );
            assert_eq!(table.rows_for_pk(&pk), before);
            assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
            let result = exec(&engine, &mut session, &[command, "list", "1024"]);
            if long {
                assert!(matches!(result, RespValue::SimpleError(_)));
                assert_eq!(table.batch_get_calls.load(Ordering::SeqCst), reads);
                assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
                assert_eq!(table.rows_for_pk(&pk), before);
            } else {
                let mut expected = vec![RespValue::bulk("first"), RespValue::bulk("last")];
                if command == "RPOP" {
                    expected.reverse();
                }
                assert_eq!(result, RespValue::Array(expected));
                assert_eq!(
                    table.transact_write_calls.load(Ordering::SeqCst),
                    writes + 1
                );
                assert_eq!(table.row_count(), 1);
            }
        }
    }
}

#[test]
fn pop_budgets_the_index_delete_only_on_drain() {
    for command in ["LPOP", "RPOP"] {
        for drain in [false, true] {
            let len = MAX_TRANSACT_WRITE_ITEMS - usize::from(drain);
            let (engine, table, _, mut session, pk) = list(&vec!["x"; len]);
            let before = table.rows_for_pk(&pk);
            let writes = table.transact_write_calls.load(Ordering::SeqCst);
            let limit = len - 1;
            assert!(matches!(
                exec(&engine, &mut session, &[command, "list", &len.to_string()]),
                RespValue::SimpleError(_)
            ));
            assert_eq!(table.rows_for_pk(&pk), before);
            assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
            if drain {
                assert_eq!(
                    exec(&engine, &mut session, &[command, "list"]),
                    RespValue::bulk("x")
                );
            }
            assert_eq!(
                exec(
                    &engine,
                    &mut session,
                    &[command, "list", &limit.to_string()]
                ),
                RespValue::Array(vec![RespValue::bulk("x"); limit])
            );
            assert_eq!(
                table.transact_write_calls.load(Ordering::SeqCst),
                writes + 1 + usize::from(drain)
            );
            if !drain {
                assert_eq!(
                    exec(&engine, &mut session, &[command, "list"]),
                    RespValue::bulk("x")
                );
            }
            assert_eq!(table.row_count(), 1);
        }
    }
}

#[test]
fn pop_rejects_oversized_encoded_reply_before_writing() {
    let value = "x".repeat(kvstore::resp::MAX_FRAME_BYTES / 16);
    let (engine, table, _, mut session, pk) = list(&[value.as_str(); 16]);
    let before = table.rows_for_pk(&pk);
    let writes = table.transact_write_calls.load(Ordering::SeqCst);
    for command in ["LPOP", "RPOP"] {
        assert_eq!(
            exec(&engine, &mut session, &[command, "list", "16"]),
            RespValue::error("ERR list pop exceeds response frame limit")
        );
        assert_eq!(table.rows_for_pk(&pk), before);
        assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
    }
}

#[test]
fn corrupt_root_stops_pop_and_projected_delete_before_writes() {
    for field in [
        schema::ATTR_REV,
        schema::ATTR_LEN,
        schema::ATTR_HEAD,
        schema::ATTR_TAIL,
    ] {
        let (engine, table, _, mut session, pk) = list(&["a"]);
        let mut item = table.get_raw_row(&pk, schema::META_SK).unwrap();
        assert!(item.remove(field).is_some());
        table
            .put_item(&PutItemReq {
                table_id: TABLE,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        let before = table.rows_for_pk(&pk);
        let writes = table.transact_write_calls.load(Ordering::SeqCst);
        for command in ["LPOP", "DEL"] {
            assert!(matches!(
                exec(&engine, &mut session, &[command, "list"]),
                RespValue::SimpleError(_)
            ));
            assert_eq!(table.rows_for_pk(&pk), before);
            assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
        }
    }
}
