//! Wave 18B tests proving fail-closed `"__*"` reserved-sentinel rejection on platform-managed
//! tables across `PutItem`, `UpdateItem`, `BatchWriteItem`, and `TransactWriteItems`, while
//! allowing normal platform keys and arbitrary user-table keys cleanly.

use crate::test_support::temp_engine;
use contracts::table::{
    AttributeType, AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, KeyAttribute,
    KeyScalar, KeySchema, PlatformService, ProvisionedThroughput, PutItemReq, ReturnValues,
    TableId, TableKey, TableOwnership, TablePort, TableSchema, TransactWriteAction,
    TransactWriteReq, UpdateExpr, UpdateItemReq,
};
use model::{Error, Result};
use std::collections::BTreeMap;

fn schema_with_ownership(id: TableId, name: &str, ownership: TableOwnership) -> TableSchema {
    TableSchema {
        id,
        name: name.to_owned(),
        ownership,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

fn item_kv(pk: &str, sk: &str) -> BTreeMap<String, AttributeValue> {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::S(sk.into())),
        ("v".into(), AttributeValue::S("ok".into())),
    ])
}

fn key_kv(pk: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}

#[test]
fn platform_tables_reject_reserved_double_underscore_keys_across_all_write_ops() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("wave18b-sentinel")?;
    let plat_id = TableId(9101);
    let user_id = TableId(9102);

    engine.create_table(&schema_with_ownership(
        plat_id,
        "_gamja.auth.platform_sentinel",
        TableOwnership::PlatformManaged {
            service: PlatformService::Auth,
        },
    ))?;
    engine.create_table(&schema_with_ownership(
        user_id,
        "user_normal_table",
        TableOwnership::User,
    ))?;

    let prefix = "__";
    let reserved_sentinels = [
        format!("{prefix}quota__"),
        format!("{prefix}meta"),
        format!("{prefix}cu_foo"),
        format!("{prefix}gc__"),
    ];

    for sentinel in &reserved_sentinels {
        let sentinel = sentinel.as_str();
        for (pk, sk) in [(sentinel, "normal-sk"), ("normal-pk", sentinel)] {
            // 1. PutItem
            let put_err = engine.put_item(&PutItemReq {
                table_id: plat_id,
                item: item_kv(pk, sk),
                condition: None,
                return_values: ReturnValues::None,
            });
            assert!(
                matches!(put_err, Err(Error::InvalidArgument(_))),
                "PutItem on platform table must reject ({pk}, {sk}), got {put_err:?}"
            );

            // 2. UpdateItem
            let upd_err = engine.update_item(&UpdateItemReq {
                table_id: plat_id,
                key: key_kv(pk, sk),
                update: UpdateExpr {
                    expression: "SET v = :v".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":v".into(),
                        AttributeValue::S("x".into()),
                    )]),
                },
                condition: None,
                return_values: ReturnValues::None,
            });
            assert!(
                matches!(upd_err, Err(Error::InvalidArgument(_))),
                "UpdateItem on platform table must reject ({pk}, {sk}), got {upd_err:?}"
            );

            // 3. BatchWriteItem
            let batch_err = engine.batch_write(&BatchWriteReq {
                tables: vec![BatchWriteTableOps {
                    table_id: plat_id,
                    ops: vec![BatchWriteOp::Put(item_kv(pk, sk))],
                }],
            });
            assert!(
                matches!(batch_err, Err(Error::InvalidArgument(_))),
                "BatchWriteItem on platform table must reject ({pk}, {sk}), got {batch_err:?}"
            );

            // 4. TransactWriteItems (Put & Update)
            let tx_put_err = engine.transact_write(&TransactWriteReq {
                client_request_token: None,
                items: vec![
                    TransactWriteAction::Put {
                        table_id: plat_id,
                        item: item_kv(pk, sk),
                        condition: None,
                    }
                    .into(),
                ],
            });
            assert!(
                matches!(tx_put_err, Err(Error::InvalidArgument(_))),
                "TransactWriteItems(Put) on platform table must reject ({pk}, {sk}), got {tx_put_err:?}"
            );

            let tx_upd_err = engine.transact_write(&TransactWriteReq {
                client_request_token: None,
                items: vec![
                    TransactWriteAction::Update {
                        table_id: plat_id,
                        key: key_kv(pk, sk),
                        update: UpdateExpr {
                            expression: "SET v = :v".into(),
                            expr_attr_names: BTreeMap::new(),
                            expr_attr_values: BTreeMap::from([(
                                ":v".into(),
                                AttributeValue::S("y".into()),
                            )]),
                        },
                        condition: None,
                    }
                    .into(),
                ],
            });
            assert!(
                matches!(tx_upd_err, Err(Error::InvalidArgument(_))),
                "TransactWriteItems(Update) on platform table must reject ({pk}, {sk}), got {tx_upd_err:?}"
            );
        }
    }

    // Normal keys on platform tables succeed cleanly.
    engine.put_item(&PutItemReq {
        table_id: plat_id,
        item: item_kv("tenant#acme", "record#001"),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    engine.update_item(&UpdateItemReq {
        table_id: plat_id,
        key: key_kv("tenant#acme", "record#001"),
        update: UpdateExpr {
            expression: "SET v = :v".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S("updated".into()))]),
        },
        condition: None,
        return_values: ReturnValues::None,
    })?;

    // User tables may still freely use "__*" keys without interference.
    for sentinel in &reserved_sentinels {
        engine.put_item(&PutItemReq {
            table_id: user_id,
            item: item_kv(sentinel, sentinel),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    Ok(())
}
