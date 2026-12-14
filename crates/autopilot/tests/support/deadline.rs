//! Shared table fixture. Call with the row map locked through the decision.
use contracts::table::{
    AttributeValue, ConditionExpr, Item, KeyScalar, TableId, TransactWriteAction as Action,
    TransactWriteReq,
};
use model::{Error, Result};
use std::collections::BTreeMap;

pub fn condition(cond: &ConditionExpr, existing: Option<&Item>) -> bool {
    let values = &cond.expr_attr_values;
    match cond.expression.as_str() {
        "attribute_not_exists(stream_key) OR payload = :payload" => {
            existing.is_none_or(|row| row.get("payload") == values.get(":payload"))
        }
        "revision = :revision" | "revision = :revision AND last_seq < :seq" => existing
            .is_some_and(|row| {
                if row.get("revision") != values.get(":revision") {
                    return false;
                }
                if cond.expression == "revision = :revision" {
                    return true;
                }
                let (AttributeValue::N(old), AttributeValue::N(new)) =
                    (&row["last_seq"], &values[":seq"])
                else {
                    return false;
                };
                old.parse::<u64>().unwrap() < new.parse::<u64>().unwrap()
            }),
        "holder_id = :me AND fence_epoch = :epoch AND expires_at_ms = :expiry" => existing
            .is_some_and(|row| {
                row.get("holder_id") == values.get(":me")
                    && row.get("fence_epoch") == values.get(":epoch")
                    && row.get("expires_at_ms") == values.get(":expiry")
            }),
        "fence_epoch = :epoch AND revision = :revision"
        | "fence_epoch = :epoch AND mode = :previous AND revision = :revision" => existing
            .is_some_and(|row| {
                row.get("revision") == values.get(":revision")
                    && row.get("fence_epoch") == values.get(":epoch")
                    && values
                        .get(":previous")
                        .is_none_or(|mode| row.get("mode") == Some(mode))
            }),
        _ => false,
    }
}

pub fn decide(
    rows: &mut BTreeMap<(TableId, String), Item>,
    request: &TransactWriteReq,
    before: u64,
    now: u64,
    key: fn(&Item) -> String,
    eval: fn(&ConditionExpr, Option<&Item>) -> bool,
) -> Result<()> {
    assert!(request.client_request_token.is_some());
    if now >= before {
        return Err(Error::Conflict("decision expired".into()));
    }
    let mut writes = Vec::new();
    for (i, action) in request.items.iter().enumerate() {
        match action.as_ref() {
            Action::ConditionCheck {
                table_id,
                key,
                condition,
            } if i == 0 => {
                let KeyScalar::String(pk) = &key.pk else {
                    panic!()
                };
                assert_eq!(
                    condition.expr_attr_values[":expiry"],
                    AttributeValue::N(before.to_string())
                );
                if !eval(condition, rows.get(&(*table_id, pk.clone()))) {
                    return Err(Error::Conflict("lease mismatch".into()));
                }
            }
            Action::Put {
                table_id,
                item,
                condition,
            } => {
                let pk = (*table_id, key(item));
                if !pk.1.starts_with("record/") {
                    assert!(condition.is_some());
                }
                if condition.as_ref().is_some_and(|c| !eval(c, rows.get(&pk))) {
                    return Err(Error::Conflict("CAS mismatch".into()));
                }
                writes.push((pk, Some(item)));
            }
            Action::Delete {
                table_id,
                key,
                condition: None,
            } => {
                let KeyScalar::String(pk) = &key.pk else {
                    panic!()
                };
                assert!(pk.starts_with("record/"));
                writes.push(((*table_id, pk.clone()), None));
            }
            _ => panic!(),
        }
    }
    if writes
        .iter()
        .any(|(_, item)| item.is_some_and(|row| row.contains_key("state_key")))
    {
        assert!(matches!(
            request.items[0].as_ref(),
            Action::ConditionCheck { .. }
        ));
    }
    for (pk, item) in writes {
        if let Some(item) = item {
            rows.insert(pk, item.clone());
        } else {
            rows.remove(&pk);
        }
    }
    Ok(())
}
