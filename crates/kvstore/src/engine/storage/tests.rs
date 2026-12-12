use super::*;

const TABLE: TableId = TableId(7);

#[test]
fn late_invalid_input_rejects_the_entire_plan() {
    let mut keys = vec![schema::table_key("p", "s"); MAX_TRANSACT_WRITE_ITEMS];
    keys.push(schema::table_key("p", "x".repeat(2048)));
    assert!(
        plan_fenced_deletes(
            TABLE,
            schema::table_key("p", META_SK),
            schema::meta_cas_condition(None),
            keys,
            false
        )
        .is_err()
    );
}

#[test]
fn fenced_deletes_reserve_one_action_per_transaction() -> Result<(), RespValue> {
    for delete_tombstone in [false, true] {
        let keys = (0..MAX_TRANSACT_WRITE_ITEMS)
            .map(|i| schema::table_key("p", i.to_string()))
            .collect();
        let chunks = plan_fenced_deletes(
            TABLE,
            schema::table_key("p", META_SK),
            schema::meta_cas_condition(None),
            keys,
            delete_tombstone,
        )?;
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0].items.len(), MAX_TRANSACT_WRITE_ITEMS);
        assert_eq!(chunks[1].items.len(), 2);
        assert!(matches!(
            chunks[0].items[0],
            TransactWriteAction::ConditionCheck { .. }
        ));
        assert_eq!(
            matches!(
                chunks[1].items[0],
                TransactWriteAction::Delete {
                    condition: Some(_),
                    ..
                }
            ),
            delete_tombstone
        );
    }
    Ok(())
}
