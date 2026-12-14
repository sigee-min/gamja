//! Write-once records keyed by incarnation. Restore pins also participate in the deadline index.
use super::*;
use contracts::table::{BatchGetReq, BatchGetTableKeys, MAX_BATCH_GET_ITEMS};
use std::collections::BTreeSet;

pub(super) fn insert(table_id: TableId, item: Item) -> TransactWriteAction {
    TransactWriteAction::Put {
        table_id,
        item,
        condition: Some(ConditionExpr {
            expression: format!("attribute_not_exists({})", attrs::PK),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        }),
    }
}

pub(super) fn record(row: &StackRow, part: StackPlanPart) -> StackBranchResult<Item> {
    let json = match part {
        StackPlanPart::Members => serde_json::to_string(&row.stack.members),
        StackPlanPart::Cuts => serde_json::to_string(&row.shard_cuts),
    }
    .map_err(|e| StackBranchError::Internal(format!("encode stack plan: {e}")))?;
    let item = Item::from([
        (
            attrs::PK.into(),
            AttributeValue::S(part.pk(&row.stack.stack_id)),
        ),
        (part.attribute().into(), AttributeValue::S(json)),
    ]);
    #[cfg(test)]
    super::super::tests::measure_write(&item);
    Ok(item)
}

impl StackRegistry {
    // Fetch only this page's plans, preserving GSI order independently of batch order.
    pub(super) fn hydrate<T>(
        &self,
        table_id: TableId,
        items: Vec<Item>,
        decode: impl Fn(&Item, Vec<StackMember>, Vec<StackShardCut>) -> StackBranchResult<T>,
    ) -> StackBranchResult<Vec<T>> {
        let mut rows = Vec::with_capacity(items.len());
        for chunk in items.chunks(MAX_BATCH_GET_ITEMS / 2) {
            let mut keys = Vec::with_capacity(chunk.len() * 2);
            for item in chunk {
                let id = req_str(item, attrs::STACK_ID)?;
                keys.push(key(StackPlanPart::Members.pk(&id)));
                if published(item)? {
                    keys.push(key(StackPlanPart::Cuts.pk(&id)));
                }
            }
            #[cfg(test)]
            if let Some(action) = super::super::tests::BEFORE_PLAN_READ.take() {
                action();
            }
            let records = self.batch_records(table_id, keys)?;
            // Deletion removes the checkpoint and both immutable plans atomically.
            // Re-read only names with missing records, in one consistent batch.
            let mut missing = BTreeMap::new();
            for item in chunk {
                let id = req_str(item, attrs::STACK_ID)?;
                let read = |part: StackPlanPart| -> StackBranchResult<Option<&str>> {
                    let Some(record) = records.get(&part.pk(&id)) else {
                        return Ok(None);
                    };
                    match record.get(part.attribute()) {
                        Some(AttributeValue::S(json)) => Ok(Some(json)),
                        _ => Err(StackBranchError::Internal(format!(
                            "invalid stack plan for {id}"
                        ))),
                    }
                };
                let Some(member_json) = read(StackPlanPart::Members)? else {
                    missing.insert(req_str(item, attrs::PK)?, id);
                    continue;
                };
                let members: Vec<StackMember> = serde_json::from_str(member_json).map_err(|e| {
                    StackBranchError::Internal(format!("decode stack members: {e}"))
                })?;
                let cuts = if published(item)? {
                    let Some(cut_json) = read(StackPlanPart::Cuts)? else {
                        missing.insert(req_str(item, attrs::PK)?, id);
                        continue;
                    };
                    serde_json::from_str(cut_json).map_err(|e| {
                        StackBranchError::Internal(format!("decode stack cuts: {e}"))
                    })?
                } else {
                    // A Latest claim can crash before sampling. Recreate the sorted
                    // reservation order from durable placement, never from live routing.
                    members
                        .iter()
                        .map(|m| m.shard_id)
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .map(|shard_id| StackShardCut {
                            latest: true,
                            proof: None,
                            shard_id,
                            anchored: false,
                            base_generation: 0,
                            base_timestamp_ms: 0,
                        })
                        .collect()
                };
                rows.push(decode(item, members, cuts)?);
            }
            if !missing.is_empty() {
                let names = missing.keys().cloned().map(key).collect();
                for (name, current) in self.batch_records(table_id, names)? {
                    let id = req_str(&current, attrs::STACK_ID)?;
                    if missing.get(&name) == Some(&id) {
                        return Err(StackBranchError::Internal(format!(
                            "missing stack plan for {id}"
                        )));
                    }
                }
            }
        }
        Ok(rows)
    }

    pub(super) fn batch_records(
        &self,
        table_id: TableId,
        mut keys: Vec<TableKey>,
    ) -> StackBranchResult<BTreeMap<String, Item>> {
        let mut records = BTreeMap::new();
        // A deferred suffix is not evidence that a plan was deleted.
        while !keys.is_empty() {
            let request = BatchGetReq {
                page_bytes: None,
                tables: vec![BatchGetTableKeys {
                    table_id,
                    keys,
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                }],
            };
            let mut resp = self.table.batch_get(&request).map_err(map_table_err)?;
            let Some(table) = resp
                .tables
                .pop()
                .filter(|t| t.table_id == table_id && resp.tables.is_empty())
            else {
                return Err(StackBranchError::Internal(
                    "unexpected stack batch response".into(),
                ));
            };
            keys = table.unprocessed_keys;
            let requested = &request.tables[0].keys;
            if keys.len() >= requested.len() || !requested.ends_with(&keys) {
                return Err(StackBranchError::Internal(
                    "invalid stack batch continuation".into(),
                ));
            }
            for record in table.items {
                records.insert(req_str(&record, attrs::PK)?, record);
            }
        }
        Ok(records)
    }
}

pub(super) fn published(item: &Item) -> StackBranchResult<bool> {
    match item.get(attrs::CUTS_PUBLISHED) {
        Some(AttributeValue::Bool(value)) => Ok(*value),
        _ => Err(StackBranchError::Internal(
            "missing stack publication state".into(),
        )),
    }
}
