#![forbid(unsafe_code)]

use std::{sync::Arc, thread, time::Duration};

use contracts::table::{
    AttributeValue, ConditionExpr, EnsurePlatformTableSpec, GetItemReq, Item, KeyCondition,
    KeyScalar, KeySchema, MAX_QUERY_LIMIT, PlatformTableClient, PutItemReq, QueryReq, ReturnValues,
    TableConflict, TableConflictReason, TableId, TableKey, TransactWriteAction,
    platform_specs::FUNCTION_ROW_PAYLOAD_ATTR,
};
use model::Error;
use serde::{Serialize, de::DeserializeOwned};

use super::{invocations::FUNCTION_INSTANCE_ID_ATTR, service_error};
use crate::{FunctionError, FunctionResult, ports::Page};

pub(super) const REVISION: &str = "revision_id";
pub(super) const ETAG: &str = "row_etag";
const PAYLOAD: &str = FUNCTION_ROW_PAYLOAD_ATTR;

fn condition_failed(error: &Error) -> bool {
    TableConflict::of(error).is_some_and(|c| c.reason() == TableConflictReason::ConditionFailed)
        // The shared MemTable fake uses one sentinel for all failed conditions.
        || matches!(error, Error::Conflict(message) if message.as_ref() == "conditional check failed")
}

// ItemLocked rejects the write before it commits. Other TransactionConflict
// reasons can come from commit, after a different shard has applied its action.
#[allow(clippy::disallowed_methods)] // This backoff runs on a dedicated blocking worker.
pub(super) fn retry_item_lock<T>(
    mut write: impl FnMut() -> model::Result<T>,
) -> FunctionResult<bool> {
    const MAX_LOCK_RETRIES: u32 = 5;
    for attempt in 0..=MAX_LOCK_RETRIES {
        match write() {
            Ok(_) => return Ok(true),
            Err(error) if condition_failed(&error) => return Ok(false),
            Err(error) if TableConflict::of(&error) == Some(TableConflict::ItemLocked) => {
                if attempt == MAX_LOCK_RETRIES {
                    break;
                }
                let mut jitter = [0];
                let _ = getrandom::fill(&mut jitter);
                thread::sleep(Duration::from_micros(
                    (100 << attempt) + u64::from(jitter[0]),
                ));
            }
            Err(error) => return Err(service_error(error)),
        }
    }
    Err(FunctionError::PreconditionFailed(
        "Function metadata is locked by a concurrent transaction; retry the request".into(),
    ))
}

pub(super) fn not_found(kind: &str, name: &str) -> FunctionError {
    FunctionError::ResourceNotFound(format!("{kind} {name} does not exist"))
}

pub(super) fn conflict(kind: &str, name: &str) -> FunctionError {
    FunctionError::ResourceConflict(format!("{kind} {name} already exists"))
}

pub(super) struct Row<T> {
    pub record: T,
    pub(super) etag: String,
}

impl<T> Row<T> {
    pub fn cas(&self, revision: &str) -> ConditionExpr {
        ConditionExpr {
            expression: "#revision = :revision AND #etag = :etag".into(),
            expr_attr_names: [
                ("#revision".into(), REVISION.into()),
                ("#etag".into(), ETAG.into()),
            ]
            .into(),
            expr_attr_values: [
                (":revision".into(), AttributeValue::S(revision.into())),
                (":etag".into(), AttributeValue::S(self.etag.clone())),
            ]
            .into(),
        }
    }
}

pub(super) fn decode<T: DeserializeOwned>(item: Item) -> FunctionResult<Row<T>> {
    let Some(AttributeValue::S(payload)) = item.get(PAYLOAD) else {
        return Err(service_error("missing Function record payload"));
    };
    let etag = match item.get(ETAG) {
        Some(AttributeValue::S(etag)) => etag.clone(),
        _ => return Err(service_error("missing Function row etag")),
    };
    Ok(Row {
        record: serde_json::from_str(payload).map_err(service_error)?,
        etag,
    })
}

/// Only the two generation-bearing tables need a durable on-read migration. Other row
/// types (including cleanup intents in the versions table) use the ordinary decoder.
#[derive(Clone, Default)]
enum Generation {
    #[default]
    None,
    Function,
    Version(Arc<RowTable>),
}

#[derive(Clone)]
pub(super) struct RowTable {
    pub id: TableId,
    schema: Arc<KeySchema>,
    generation: Generation,
}

impl RowTable {
    pub fn new(
        client: &PlatformTableClient,
        spec: EnsurePlatformTableSpec,
    ) -> FunctionResult<Self> {
        let id = client.ensure_table(&spec).map_err(service_error)?;
        Ok(Self {
            id,
            schema: Arc::new(spec.key_schema),
            generation: Generation::None,
        })
    }

    pub fn with_function_generation(mut self) -> Self {
        self.generation = Generation::Function;
        self
    }

    pub fn with_version_generation(mut self, functions: RowTable) -> Self {
        self.generation = Generation::Version(Arc::new(functions));
        self
    }

    /// Upgrade the persisted payload and (for functions) the transaction condition attribute
    /// together, under the existing row CAS. Never expose an inferred generation before commit.
    /// Point reads and partition queries share this path; no global table scan is required.
    pub fn decode_item<T: DeserializeOwned>(
        &self,
        client: &PlatformTableClient,
        mut item: Item,
    ) -> FunctionResult<Option<Row<T>>> {
        let field = match &self.generation {
            Generation::None => return decode(item).map(Some),
            Generation::Function => FUNCTION_INSTANCE_ID_ATTR,
            Generation::Version(_) => {
                if matches!(item.get(&self.pk()), Some(AttributeValue::S(pk)) if pk == super::cleanup::CLEANUP_PARTITION)
                {
                    return decode(item).map(Some);
                }
                "function_instance_id"
            }
        };
        let string_attr = |item: &Item, attr: &str| match item.get(attr) {
            Some(AttributeValue::S(value)) => Ok(value.clone()),
            _ => Err(service_error(format!("missing Function row {attr}"))),
        };
        let key = self.key(
            &string_attr(&item, &self.pk())?,
            &string_attr(&item, &self.sk()?)?,
        );
        for _ in 0..16 {
            let mut payload: serde_json::Value =
                serde_json::from_str(&string_attr(&item, PAYLOAD)?).map_err(service_error)?;
            if let Some(id) = payload.get(field) {
                let id = id
                    .as_str()
                    .filter(|id| !id.is_empty())
                    .ok_or_else(|| service_error("invalid Function generation"))?;
                if matches!(self.generation, Generation::Function)
                    && item.get(FUNCTION_INSTANCE_ID_ATTR) != Some(&AttributeValue::S(id.into()))
                {
                    return Err(service_error(
                        "Function generation condition attribute mismatch",
                    ));
                }
                return Ok(Some(Row {
                    record: serde_json::from_value(payload).map_err(service_error)?,
                    etag: string_attr(&item, ETAG)?,
                }));
            }
            if matches!(self.generation, Generation::Function)
                && item.contains_key(FUNCTION_INSTANCE_ID_ATTR)
            {
                return Err(service_error(
                    "Function generation payload missing despite condition attribute",
                ));
            }
            let row = Row {
                record: (),
                etag: string_attr(&item, ETAG)?,
            };
            let revision = string_attr(&item, REVISION)?;
            let condition = row.cas(&revision);
            let id = match &self.generation {
                Generation::Function => crate::new_uuid_v4()?,
                Generation::Version(functions) => {
                    let namespace = payload
                        .get("namespace")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| service_error("missing Function version namespace"))?;
                    let name = payload
                        .get("name")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| service_error("missing Function version name"))?;
                    let Some(parent) = functions.read::<crate::record::FunctionRecord>(
                        client,
                        functions.key(namespace, name),
                    )?
                    else {
                        return Ok(None);
                    };
                    parent.record.instance_id
                }
                Generation::None => unreachable!(),
            };
            payload
                .as_object_mut()
                .ok_or_else(|| service_error("invalid Function row payload"))?
                .insert(field.into(), serde_json::Value::String(id.clone()));
            // Validate the complete record before committing the storage migration.
            let _: T = serde_json::from_value(payload.clone()).map_err(service_error)?;
            let mut upgraded = self.item(key.clone(), &payload, &revision)?;
            if matches!(self.generation, Generation::Function) {
                upgraded.insert(FUNCTION_INSTANCE_ID_ATTR.into(), AttributeValue::S(id));
            }
            let req = PutItemReq {
                table_id: self.id,
                item: upgraded.clone(),
                condition: Some(condition),
                return_values: ReturnValues::None,
            };
            if retry_item_lock(|| client.tables().put_item(&req))? {
                return decode(upgraded).map(Some);
            }
            let Some(current) = self.raw_read(client, key.clone())? else {
                return Ok(None);
            };
            item = current;
        }
        Err(FunctionError::PreconditionFailed(
            "Function generation migration conflicted; retry".into(),
        ))
    }

    fn pk(&self) -> String {
        self.schema.partition_key.name.clone()
    }

    fn sk(&self) -> FunctionResult<String> {
        self.schema
            .sort_key
            .as_ref()
            .map(|key| key.name.clone())
            .ok_or_else(|| service_error("Function tables require a sort key"))
    }

    pub fn key(&self, pk: &str, sk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::String(sk.into())),
        }
    }

    pub fn item<T: Serialize>(
        &self,
        key: TableKey,
        record: &T,
        revision: &str,
    ) -> FunctionResult<Item> {
        // A fresh storage token also fences writers across delete and recreate.
        let mut item = self.versioned_item(key, revision)?;
        item.insert(
            PAYLOAD.into(),
            AttributeValue::S(serde_json::to_string(record).map_err(service_error)?),
        );
        Ok(item)
    }

    pub fn versioned_item(&self, key: TableKey, revision: &str) -> FunctionResult<Item> {
        let mut token = [0; 16];
        getrandom::fill(&mut token).map_err(service_error)?;
        Ok([
            (self.pk(), key.pk.to_attribute_value()),
            (
                self.sk()?,
                key.sk
                    .ok_or_else(|| service_error("missing Function sort key"))?
                    .to_attribute_value(),
            ),
            (REVISION.into(), AttributeValue::S(revision.into())),
            (ETAG.into(), AttributeValue::S(model::hex::encode(&token))),
        ]
        .into())
    }

    pub fn existence(&self, exists: bool) -> ConditionExpr {
        ConditionExpr {
            expression: if exists {
                "attribute_exists(#pk)"
            } else {
                "attribute_not_exists(#pk)"
            }
            .into(),
            expr_attr_names: [("#pk".into(), self.pk())].into(),
            expr_attr_values: Default::default(),
        }
    }

    pub fn check_exists(&self, key: TableKey) -> TransactWriteAction {
        TransactWriteAction::ConditionCheck {
            table_id: self.id,
            key,
            condition: self.existence(true),
        }
    }

    pub fn check_attr_eq(&self, key: TableKey, attr: &str, value: &str) -> TransactWriteAction {
        TransactWriteAction::ConditionCheck {
            table_id: self.id,
            key,
            condition: ConditionExpr {
                expression: "attribute_exists(#pk) AND #attr = :val".into(),
                expr_attr_names: [("#pk".into(), self.pk()), ("#attr".into(), attr.into())].into(),
                expr_attr_values: [(":val".into(), AttributeValue::S(value.into()))].into(),
            },
        }
    }

    pub fn delete(&self, key: TableKey, condition: Option<ConditionExpr>) -> TransactWriteAction {
        TransactWriteAction::Delete {
            table_id: self.id,
            key,
            condition,
        }
    }

    pub fn read<T: DeserializeOwned>(
        &self,
        client: &PlatformTableClient,
        key: TableKey,
    ) -> FunctionResult<Option<Row<T>>> {
        match self.raw_read(client, key)? {
            Some(item) => self.decode_item(client, item),
            None => Ok(None),
        }
    }

    fn raw_read(
        &self,
        client: &PlatformTableClient,
        key: TableKey,
    ) -> FunctionResult<Option<Item>> {
        Ok(client
            .tables()
            .get_item(&GetItemReq {
                table_id: self.id,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .map_err(service_error)?
            .item)
    }

    // Use a range predicate so a marker still works after its row has been deleted.
    pub fn page<T: DeserializeOwned>(
        &self,
        client: &PlatformTableClient,
        pk: &str,
        marker: Option<&str>,
        max_items: usize,
        matches: impl Fn(&T) -> bool,
    ) -> FunctionResult<Page<T>> {
        let mut key_condition = KeyCondition {
            expression: "#pk = :pk".into(),
            expr_attr_names: [("#pk".into(), self.pk())].into(),
            expr_attr_values: [(":pk".into(), AttributeValue::S(pk.into()))].into(),
        };
        if let Some(marker) = marker {
            key_condition.expression.push_str(" AND #sk > :marker");
            key_condition
                .expr_attr_names
                .insert("#sk".into(), self.sk()?);
            key_condition
                .expr_attr_values
                .insert(":marker".into(), AttributeValue::S(marker.into()));
        }

        self.collect(client, None, key_condition, max_items, 1, matches)
    }

    /// Pages one partition of the local secondary index `index` over the inclusive sort-key
    /// range `[low, high]`, so only rows inside that range are read. `skip` drops at most one
    /// inclusive-bound row (a marker) from the result.
    pub fn page_index_range<T: DeserializeOwned>(
        &self,
        client: &PlatformTableClient,
        index: &str,
        pk: &str,
        (sort_attr, low, high): (&str, String, String),
        max_items: usize,
        skip: impl Fn(&T) -> bool,
    ) -> FunctionResult<Page<T>> {
        let key_condition = KeyCondition {
            expression: "#pk = :pk AND #isk BETWEEN :low AND :high".into(),
            expr_attr_names: [("#pk".into(), self.pk()), ("#isk".into(), sort_attr.into())].into(),
            expr_attr_values: [
                (":pk".into(), AttributeValue::S(pk.into())),
                (":low".into(), AttributeValue::S(low)),
                (":high".into(), AttributeValue::S(high)),
            ]
            .into(),
        };
        self.collect(client, Some(index), key_condition, max_items, 2, |r| {
            !skip(r)
        })
    }

    fn collect<T: DeserializeOwned>(
        &self,
        client: &PlatformTableClient,
        index: Option<&str>,
        key_condition: KeyCondition,
        max_items: usize,
        extra: usize,
        matches: impl Fn(&T) -> bool,
    ) -> FunctionResult<Page<T>> {
        let mut query = QueryReq {
            table_id: self.id,
            key_condition,
            index_name: index.map(str::to_owned),
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: max_items.saturating_add(extra).clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        };
        let mut items = Vec::new();
        loop {
            let page = client.tables().query(&query).map_err(service_error)?;
            for item in page.items {
                let Some(row) = self.decode_item::<T>(client, item)? else {
                    continue;
                };
                let record = row.record;
                if matches(&record) {
                    if items.len() == max_items {
                        return Ok(Page {
                            items,
                            has_more: true,
                        });
                    }
                    items.push(record);
                }
            }
            let Some(cursor) = page.last_evaluated_key else {
                return Ok(Page {
                    items,
                    has_more: false,
                });
            };
            query.exclusive_start_key = Some(cursor);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_only_locks_and_preserves_ambiguous_commit_errors() {
        let mut attempts = 0;
        assert!(
            retry_item_lock(|| {
                attempts += 1;
                if attempts == 1 {
                    Err(TableConflict::ItemLocked.into())
                } else {
                    Ok(())
                }
            })
            .unwrap()
        );
        assert_eq!(attempts, 2);

        for conflict in [
            TableConflict::PreparedItemChanged,
            TableConflict::TransactionAborted,
            TableConflict::TransactionCommitted,
        ] {
            let mut attempts = 0;
            let result = retry_item_lock::<()>(|| {
                attempts += 1;
                Err(conflict.into())
            });
            assert!(matches!(result, Err(FunctionError::Service(_))));
            assert_eq!(attempts, 1);
        }
    }
}
