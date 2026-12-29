#![forbid(unsafe_code)]

use std::{sync::Arc, thread, time::Duration};

use contracts::table::{
    AttributeValue, ConditionExpr, EnsurePlatformTableSpec, GetItemReq, Item, KeyCondition,
    KeyScalar, KeySchema, MAX_QUERY_LIMIT, PlatformTableClient, QueryReq, TableConflict,
    TableConflictReason, TableId, TableKey, TransactWriteAction,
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

pub(super) trait StoredRecord: DeserializeOwned {
    fn validate_generation(&self, _item: &Item) -> FunctionResult<()> {
        Ok(())
    }
}

impl StoredRecord for crate::record::FunctionRecord {
    fn validate_generation(&self, item: &Item) -> FunctionResult<()> {
        if self.instance_id.is_empty()
            || !matches!(item.get(FUNCTION_INSTANCE_ID_ATTR), Some(AttributeValue::S(id)) if id == &self.instance_id)
        {
            return Err(service_error(
                "invalid Function generation condition attribute",
            ));
        }
        Ok(())
    }
}

impl StoredRecord for crate::record::FunctionVersionRecord {
    fn validate_generation(&self, _item: &Item) -> FunctionResult<()> {
        if self.function_instance_id.is_empty() {
            return Err(service_error("invalid Function version generation"));
        }
        Ok(())
    }
}

impl StoredRecord for crate::record::FunctionPolicyRecord {}
impl StoredRecord for crate::record::AliasRecord {}
impl StoredRecord for crate::record::EventInvokeConfigRecord {}
impl StoredRecord for crate::ports::CleanupIntent {}
impl StoredRecord for crate::esm::record::EventSourceMappingRecord {}

pub(super) fn attr_str<'a>(item: &'a Item, name: &str) -> FunctionResult<&'a str> {
    match item.get(name) {
        Some(AttributeValue::S(s)) => Ok(s.as_str()),
        _ => Err(service_error(format!("missing string attribute '{name}'"))),
    }
}

pub(super) fn attr_u64(item: &Item, name: &str) -> FunctionResult<u64> {
    match item.get(name) {
        Some(AttributeValue::N(n)) => n
            .parse::<u64>()
            .map_err(|e| service_error(format!("invalid numeric attribute '{name}': {e}"))),
        _ => Err(service_error(format!("missing numeric attribute '{name}'"))),
    }
}

pub(super) fn row_image(item: &Item) -> FunctionResult<contracts::stack_rpc::function::Row> {
    Ok(contracts::stack_rpc::function::Row {
        payload: attr_str(item, PAYLOAD)?.to_owned(),
        revision: attr_str(item, REVISION)?.to_owned(),
        etag: attr_str(item, ETAG)?.to_owned(),
    })
}

pub(super) fn decode<T: StoredRecord>(item: Item) -> FunctionResult<Row<T>> {
    let payload = attr_str(&item, PAYLOAD)?;
    let etag = attr_str(&item, ETAG)?.to_owned();
    let record: T = serde_json::from_str(payload).map_err(service_error)?;
    record.validate_generation(&item)?;
    Ok(Row { record, etag })
}

#[derive(Clone)]
pub(super) struct RowTable {
    pub id: TableId,
    schema: Arc<KeySchema>,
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
        })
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

    pub fn put(&self, item: Item, condition: Option<ConditionExpr>) -> TransactWriteAction {
        TransactWriteAction::Put {
            table_id: self.id,
            item,
            condition,
        }
    }

    pub fn delete(&self, key: TableKey, condition: Option<ConditionExpr>) -> TransactWriteAction {
        TransactWriteAction::Delete {
            table_id: self.id,
            key,
            condition,
        }
    }

    pub fn get_item(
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

    pub fn read<T: StoredRecord>(
        &self,
        client: &PlatformTableClient,
        key: TableKey,
    ) -> FunctionResult<Option<Row<T>>> {
        self.get_item(client, key)?.map(decode).transpose()
    }

    fn partition_key_condition(&self, pk: &str) -> KeyCondition {
        KeyCondition {
            expression: "#pk = :pk".into(),
            expr_attr_names: [("#pk".into(), self.pk())].into(),
            expr_attr_values: [(":pk".into(), AttributeValue::S(pk.into()))].into(),
        }
    }

    pub fn partition_query(&self, pk: &str, limit: usize) -> QueryReq {
        QueryReq {
            table_id: self.id,
            key_condition: self.partition_key_condition(pk),
            index_name: None,
            filter: None,
            selection: Default::default(),
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit,
            exclusive_start_key: None,
        }
    }

    // Use a range predicate so a marker still works after its row has been deleted.
    pub fn page_items<T>(
        &self,
        client: &PlatformTableClient,
        pk: &str,
        marker: Option<&str>,
        max_items: usize,
        map: impl Fn(Item) -> FunctionResult<Option<T>>,
    ) -> FunctionResult<Page<T>> {
        let mut key_condition = self.partition_key_condition(pk);
        if let Some(marker) = marker {
            key_condition.expression.push_str(" AND #sk > :marker");
            key_condition
                .expr_attr_names
                .insert("#sk".into(), self.sk()?);
            key_condition
                .expr_attr_values
                .insert(":marker".into(), AttributeValue::S(marker.into()));
        }

        self.collect_items(client, None, key_condition, max_items, 1, map)
    }

    pub fn page<T: StoredRecord>(
        &self,
        client: &PlatformTableClient,
        pk: &str,
        marker: Option<&str>,
        max_items: usize,
        matches: impl Fn(&T) -> bool,
    ) -> FunctionResult<Page<T>> {
        self.page_items(client, pk, marker, max_items, |item| {
            let record = decode::<T>(item)?.record;
            Ok(matches(&record).then_some(record))
        })
    }

    /// Pages one partition of the local secondary index `index` over the inclusive sort-key
    /// range `[low, high]`, so only rows inside that range are read. `skip` drops at most one
    /// inclusive-bound row (a marker) from the result.
    pub fn page_index_range<T: StoredRecord>(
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
        self.collect_items(client, Some(index), key_condition, max_items, 2, |item| {
            let record = decode::<T>(item)?.record;
            Ok((!skip(&record)).then_some(record))
        })
    }

    pub fn collect_query<T>(
        client: &PlatformTableClient,
        mut query: QueryReq,
        max_items: usize,
        halve_on_invalid_arg: bool,
        map: impl Fn(Item) -> FunctionResult<Option<T>>,
    ) -> FunctionResult<Page<T>> {
        let mut items = Vec::new();
        loop {
            let page = match client.tables().query(&query) {
                // The Table RPC reports an oversized frame as InvalidArgument.
                // Retry this read with the same cursor and a smaller row budget.
                Err(model::Error::InvalidArgument(_))
                    if halve_on_invalid_arg && query.limit > 1 =>
                {
                    query.limit /= 2;
                    continue;
                }
                result => result.map_err(service_error)?,
            };
            for item in page.items {
                if let Some(mapped) = map(item)? {
                    if items.len() == max_items {
                        return Ok(Page {
                            items,
                            has_more: true,
                        });
                    }
                    items.push(mapped);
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

    fn collect_items<T>(
        &self,
        client: &PlatformTableClient,
        index: Option<&str>,
        key_condition: KeyCondition,
        max_items: usize,
        extra: usize,
        map: impl Fn(Item) -> FunctionResult<Option<T>>,
    ) -> FunctionResult<Page<T>> {
        let query = QueryReq {
            table_id: self.id,
            key_condition,
            index_name: index.map(str::to_owned),
            filter: None,
            selection: Default::default(),
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: max_items.saturating_add(extra).clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        };
        Self::collect_query(client, query, max_items, false, map)
    }
}
