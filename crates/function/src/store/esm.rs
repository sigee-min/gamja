//! Durable `_gamja.function.event_source_mappings` metadata and multi-replica lease store.
#![forbid(unsafe_code)]

mod schedule;
mod stream;
pub(crate) use stream::Checkpoint;

use async_trait::async_trait;
use contracts::{
    authz::parse_arn,
    table::{
        AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition,
        MAX_PLATFORM_WIRE_FRAME_BYTES, QueryReq, TransactWriteAction, TransactWriteReq,
        platform_specs::{ESM_BY_POLL_STATE_INDEX, FUNCTION_ROW_PAYLOAD_ATTR},
    },
};
use std::sync::Arc;

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::{Row, attr_str, attr_u64, decode, not_found, retry_item_lock, row_image},
    service_error,
};
use crate::{
    FunctionError, FunctionResult,
    aws::validation::MAX_ASYNC_PAYLOAD_BYTES,
    esm::{
        record::{
            EsmLease, EventSource, EventSourceMappingRecord, EventSourceMappingState,
            LeasedEventSourceMapping, scoped_source_arn,
        },
        schedule::PendingScheduleDispatch,
    },
    ports::{EsmLeaseRequest, EsmListQuery, EventSourceMappingStore, Page},
};

const POLL_STATE_ATTR: &str = "poll_state";
const LEASE_OWNER_ATTR: &str = "lease_owner";
const LEASE_EXPIRES_ATTR: &str = "lease_expires_at_ms";
const PENDING_SCHEDULE_ATTR: &str = "pending_schedule_dispatch";
const CLAIM_OWNER_ATTR: &str = "owner_uuid";
// Budget for one schedule input per projected row, with room for row and frame overhead.
const DISCOVERY_QUERY_LIMIT: usize = MAX_PLATFORM_WIRE_FRAME_BYTES / MAX_ASYNC_PAYLOAD_BYTES - 1;

fn esm_pair_key(record: &EventSourceMappingRecord) -> FunctionResult<String> {
    let (source, target) = record.parsed_arns()?;
    Ok(contracts::stack_rpc::function::esm_pair_key(
        &source, &target,
    ))
}

fn claim_owner_condition(owner_uuid: &str) -> ConditionExpr {
    ConditionExpr {
        expression: "#owner = :owner".into(),
        expr_attr_names: [("#owner".into(), CLAIM_OWNER_ATTR.into())].into(),
        expr_attr_values: [(":owner".into(), AttributeValue::S(owner_uuid.into()))].into(),
    }
}

fn duplicate_esm_error(event_source_arn: &str, function_arn: &str) -> FunctionError {
    FunctionError::ResourceConflict(format!(
        "An event source mapping already exists for {event_source_arn} and {function_arn}"
    ))
}

struct EsmRow {
    row: Row<EventSourceMappingRecord>,
    lease: EsmLease,
    pending_schedule: Option<PendingScheduleDispatch>,
}

fn decode_esm_row(item: Item) -> FunctionResult<EsmRow> {
    let owner = match item.get(LEASE_OWNER_ATTR) {
        Some(AttributeValue::S(s)) if s.is_empty() => None,
        Some(AttributeValue::S(s)) if !s.trim().is_empty() => Some(s.clone()),
        _ => return Err(service_error("invalid lease owner")),
    };
    let expires_at_ms = attr_u64(&item, LEASE_EXPIRES_ATTR)?;
    if owner.is_none() && expires_at_ms != 0 {
        return Err(service_error("lease expiry without owner"));
    }
    let pending_schedule = match item.get(PENDING_SCHEDULE_ATTR) {
        Some(AttributeValue::S(payload)) => {
            Some(serde_json::from_str(payload).map_err(service_error)?)
        }
        None => None,
        Some(_) => return Err(service_error("invalid pending schedule dispatch attribute")),
    };
    let row = decode::<EventSourceMappingRecord>(item)?;
    Ok(EsmRow {
        row,
        lease: EsmLease {
            owner,
            expires_at_ms,
        },
        pending_schedule,
    })
}

fn preserve_source_progress(current: &EventSource, next: &mut EventSource) {
    match (current, next) {
        // A slot claim can advance row_etag without changing the API revision.
        (EventSource::Schedule(cur), EventSource::Schedule(upd)) => {
            upd.last_fired_ms = cur.last_fired_ms;
        }
        (EventSource::TableStream(cur), EventSource::TableStream(upd)) => {
            upd.positions_initialized = cur.positions_initialized;
            upd.drained_shards.clone_from(&cur.drained_shards);
        }
        _ => {}
    }
}

fn verify_esm_binding(
    record: &EventSourceMappingRecord,
    expected_source_arn: &str,
    expected_fn_name: &str,
) -> FunctionResult<()> {
    if record.event_source_arn != expected_source_arn
        || record.function_name != expected_fn_name
        || record.qualifier.is_some()
    {
        return Err(FunctionError::PreconditionFailed(
            "event source mapping binding mismatch".into(),
        ));
    }
    Ok(())
}

fn matches_filter(record: &EventSourceMappingRecord, query: &EsmListQuery<'_>) -> bool {
    if let Some(src) = query.event_source_arn
        && !parse_arn(&record.event_source_arn).is_ok_and(|stored| stored.to_gamja_arn() == src)
    {
        return false;
    }
    if let Some(arn) = query.function_arn
        && !parse_arn(&record.function_arn).is_ok_and(|stored| stored.to_gamja_arn() == arn)
    {
        return false;
    }
    if let Some(name) = query.function_name
        && record.function_name != name
    {
        return false;
    }
    true
}

impl PlatformFunctionMetadataStore {
    fn esm_item(
        &self,
        record: &EventSourceMappingRecord,
        lease: &EsmLease,
        pending_schedule: Option<&PendingScheduleDispatch>,
    ) -> FunctionResult<Item> {
        let key = self
            .event_source_mappings
            .key(&record.namespace, &record.uuid);
        let mut item = self
            .event_source_mappings
            .item(key, record, &record.revision_id)?;
        item.insert(
            POLL_STATE_ATTR.into(),
            AttributeValue::S(record.state.as_str().into()),
        );
        item.insert(
            LEASE_OWNER_ATTR.into(),
            AttributeValue::S(lease.owner.clone().unwrap_or_default()),
        );
        item.insert(
            LEASE_EXPIRES_ATTR.into(),
            AttributeValue::N(lease.expires_at_ms.to_string()),
        );
        if let Some(pending) = pending_schedule {
            item.insert(
                PENDING_SCHEDULE_ATTR.into(),
                AttributeValue::S(serde_json::to_string(pending).map_err(service_error)?),
            );
        }
        Ok(item)
    }

    fn put_esm_row(&self, row: &EsmRow) -> FunctionResult<bool> {
        let item = self.esm_item(&row.row.record, &row.lease, row.pending_schedule.as_ref())?;
        self.put(
            &self.event_source_mappings,
            item,
            row.row.cas(&row.row.record.revision_id),
        )
    }

    fn read_esm_row(&self, namespace: &str, uuid: &str) -> FunctionResult<Option<EsmRow>> {
        let key = self.event_source_mappings.key(namespace, uuid);
        self.client
            .tables()
            .get_item(&GetItemReq {
                table_id: self.event_source_mappings.id,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .map_err(service_error)?
            .item
            .map(decode_esm_row)
            .transpose()
    }

    fn claim_item(&self, namespace: &str, pair_key: &str, owner_uuid: &str) -> Item {
        let mut item = Item::new();
        item.insert("namespace".into(), AttributeValue::S(namespace.into()));
        item.insert("pair_key".into(), AttributeValue::S(pair_key.into()));
        item.insert(
            CLAIM_OWNER_ATTR.into(),
            AttributeValue::S(owner_uuid.into()),
        );
        item
    }

    fn claim_exists(&self, namespace: &str, pair_key: &str) -> FunctionResult<bool> {
        let key = self.event_source_mapping_claims.key(namespace, pair_key);
        Ok(self
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: self.event_source_mapping_claims.id,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .map_err(service_error)?
            .item
            .is_some())
    }

    fn create_esm_sync(
        &self,
        record: &EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let fn_key = FunctionKey::new(&record.namespace, &record.function_name);
        let pair_key = esm_pair_key(record)?;
        self.retry(|| {
            let parent = self.require_function(&fn_key)?;
            if self.claim_exists(&record.namespace, &pair_key)? {
                return Err(duplicate_esm_error(
                    &record.event_source_arn,
                    &record.function_arn,
                ));
            }
            let actions = vec![
                TransactWriteAction::Put {
                    table_id: self.event_source_mapping_claims.id,
                    item: self.claim_item(&record.namespace, &pair_key, &record.uuid),
                    condition: Some(self.event_source_mapping_claims.existence(false)),
                },
                TransactWriteAction::Put {
                    table_id: self.event_source_mappings.id,
                    item: self.esm_item(record, &EsmLease::default(), None)?,
                    condition: Some(self.event_source_mappings.existence(false)),
                },
            ];
            let parent = self.replace_parent(&fn_key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then(|| record.clone()))
        })
    }

    fn update_esm_sync(
        &self,
        record: &EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let old = self
            .read_esm_row(&record.namespace, &record.uuid)?
            .ok_or_else(|| not_found("EventSourceMapping", &record.uuid))?;
        old.row.record.check_revision(expected_revision_id)?;
        if old.row.record.state == EventSourceMappingState::Deleting {
            return Err(not_found("EventSourceMapping", &record.uuid));
        }
        // Preserve lease ownership across disable so a running batch finishes draining
        // and explicitly releases the lease before another owner can take over.
        let mut record = record.clone();
        preserve_source_progress(&old.row.record.source, &mut record.source);
        let item = self.esm_item(&record, &old.lease, old.pending_schedule.as_ref())?;
        let old_pair = esm_pair_key(&old.row.record)?;
        let new_pair = esm_pair_key(&record)?;
        if old_pair != new_pair {
            if self.claim_exists(&record.namespace, &new_pair)? {
                return Err(duplicate_esm_error(
                    &record.event_source_arn,
                    &record.function_arn,
                ));
            }
            let req = TransactWriteReq {
                client_request_token: None,
                items: vec![
                    Arc::new(TransactWriteAction::Delete {
                        table_id: self.event_source_mapping_claims.id,
                        key: self
                            .event_source_mapping_claims
                            .key(&record.namespace, &old_pair),
                        condition: Some(claim_owner_condition(&record.uuid)),
                    }),
                    Arc::new(TransactWriteAction::Put {
                        table_id: self.event_source_mapping_claims.id,
                        item: self.claim_item(&record.namespace, &new_pair, &record.uuid),
                        condition: Some(self.event_source_mapping_claims.existence(false)),
                    }),
                    Arc::new(TransactWriteAction::Put {
                        table_id: self.event_source_mappings.id,
                        item,
                        condition: Some(old.row.cas(expected_revision_id)),
                    }),
                ],
            };
            if retry_item_lock(|| self.client.tables().transact_write(&req))? {
                return Ok(record);
            }
            if self.claim_exists(&record.namespace, &new_pair)? {
                return Err(duplicate_esm_error(
                    &record.event_source_arn,
                    &record.function_arn,
                ));
            }
            return Err(FunctionError::PreconditionFailed(
                "The Revision Id provided does not match the latest Revision Id".into(),
            ));
        }
        if self.put(
            &self.event_source_mappings,
            item,
            old.row.cas(expected_revision_id),
        )? {
            Ok(record)
        } else {
            Err(FunctionError::PreconditionFailed(
                "The Revision Id provided does not match the latest Revision Id".into(),
            ))
        }
    }

    fn delete_esm_sync(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let key = self.event_source_mappings.key(namespace, uuid);
        self.retry(|| {
            let old = self
                .read_esm_row(namespace, uuid)?
                .ok_or_else(|| not_found("EventSourceMapping", uuid))?;
            if matches!(old.row.record.source, EventSource::TableStream(_)) {
                if old.row.record.state != EventSourceMappingState::Deleting {
                    let mut deleting = old;
                    deleting.row.record.state = EventSourceMappingState::Deleting;
                    deleting.row.record.enabled = false;
                    self.put_esm_row(&deleting)?;
                    return Ok(None);
                }
                self.clear_checkpoints(&old.row.record)?;
            }
            let pair_key = esm_pair_key(&old.row.record)?;
            let req = TransactWriteReq {
                client_request_token: None,
                items: vec![
                    Arc::new(TransactWriteAction::Delete {
                        table_id: self.event_source_mappings.id,
                        key: key.clone(),
                        condition: Some(old.row.cas(&old.row.record.revision_id)),
                    }),
                    Arc::new(TransactWriteAction::Delete {
                        table_id: self.event_source_mapping_claims.id,
                        key: self.event_source_mapping_claims.key(namespace, &pair_key),
                        condition: Some(claim_owner_condition(uuid)),
                    }),
                ],
            };
            Ok(
                retry_item_lock(|| self.client.tables().transact_write(&req))?
                    .then_some(old.row.record),
            )
        })
    }

    fn list_enabled_esms_sync(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let mut key_condition = KeyCondition {
            expression: "#pk = :pk".into(),
            expr_attr_names: [("#pk".into(), POLL_STATE_ATTR.into())].into(),
            expr_attr_values: [(
                ":pk".into(),
                AttributeValue::S(EventSourceMappingState::Enabled.as_str().into()),
            )]
            .into(),
        };
        if let Some(marker) = marker {
            key_condition.expression.push_str(" AND #sk > :marker");
            key_condition
                .expr_attr_names
                .insert("#sk".into(), "uuid".into());
            key_condition
                .expr_attr_values
                .insert(":marker".into(), AttributeValue::S(marker.into()));
        }
        let mut query = QueryReq {
            table_id: self.event_source_mappings.id,
            key_condition,
            index_name: Some(ESM_BY_POLL_STATE_INDEX.into()),
            filter: None,
            projection_expr: Some(format!(
                "namespace, uuid, {POLL_STATE_ATTR}, {FUNCTION_ROW_PAYLOAD_ATTR}, row_etag, {LEASE_OWNER_ATTR}, {LEASE_EXPIRES_ATTR}"
            )),
            expr_attr_names: Default::default(),
            consistent_read: false,
            scan_index_forward: true,
            limit: max_items.saturating_add(1).clamp(1, DISCOVERY_QUERY_LIMIT),
            exclusive_start_key: None,
        };
        let mut items = Vec::new();
        let has_more = 'pages: loop {
            let page = match self.client.tables().query(&query) {
                // The Table RPC reports an oversized frame as InvalidArgument.
                // Retry this read with the same cursor and a smaller row budget.
                Err(model::Error::InvalidArgument(_)) if query.limit > 1 => {
                    query.limit /= 2;
                    continue;
                }
                result => result.map_err(service_error)?,
            };
            for item in page.items {
                let decoded = decode_esm_row(item)?;
                if decoded.row.record.state != EventSourceMappingState::Enabled {
                    continue;
                }
                if items.len() == max_items {
                    break 'pages true;
                }
                items.push(LeasedEventSourceMapping {
                    record: decoded.row.record,
                    lease: decoded.lease,
                });
            }
            let Some(cursor) = page.last_evaluated_key else {
                break false;
            };
            query.exclusive_start_key = Some(cursor);
        };
        Ok(Page { items, has_more })
    }

    fn acquire_or_renew_lease_sync(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        if owner.trim().is_empty() {
            return Err(FunctionError::invalid("missing lease owner"));
        }
        self.retry(|| {
            let Some(mut old) = self.read_esm_row(namespace, uuid)? else {
                return Ok(Some(None));
            };
            if old.row.record.state != EventSourceMappingState::Enabled {
                return Ok(Some(None));
            }
            if !old.lease.is_available_for(owner, now_ms) {
                return Ok(Some(None));
            }
            old.lease = EsmLease {
                owner: Some(owner.to_owned()),
                expires_at_ms: now_ms.saturating_add(ttl_ms),
            };
            Ok(self.put_esm_row(&old)?.then_some(Some(old.row.record)))
        })
    }

    fn release_lease_sync(&self, namespace: &str, uuid: &str, owner: &str) -> FunctionResult<()> {
        self.retry(|| {
            let Some(mut old) = self.read_esm_row(namespace, uuid)? else {
                return Ok(Some(()));
            };
            if old.lease.owner.as_deref() != Some(owner) {
                return Ok(Some(()));
            }
            old.lease = EsmLease::default();
            Ok(self.put_esm_row(&old)?.then_some(()))
        })
    }

    fn update_processing_result_sync(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        self.retry(|| {
            let Some(mut old) = self.read_esm_row(namespace, uuid)? else {
                return Ok(Some(()));
            };
            if old.row.record.last_processing_result == result {
                return Ok(Some(()));
            }
            old.row.record.last_processing_result = result.to_owned();
            old.row.record.last_modified_ms = now_ms;
            Ok(self.put_esm_row(&old)?.then_some(()))
        })
    }
}

fn holds_lease(row: &EsmRow, owner: &str, now_ms: u64) -> bool {
    row.row.record.state == EventSourceMappingState::Enabled
        && row.lease.owner.as_deref() == Some(owner)
        && row.lease.expires_at_ms > now_ms
}

fn esm_row_image(item: &Item) -> FunctionResult<contracts::stack_rpc::function::EsmRow> {
    let base = row_image(item)?;
    let pending_schedule = match item.get(PENDING_SCHEDULE_ATTR) {
        Some(AttributeValue::S(s)) => Some(s.clone()),
        None => None,
        Some(_) => return Err(service_error("invalid pending schedule in ESM projection")),
    };
    Ok(contracts::stack_rpc::function::EsmRow {
        payload: base.payload,
        etag: base.etag,
        revision: base.revision,
        poll_state: attr_str(item, POLL_STATE_ATTR)?.to_owned(),
        lease_owner: attr_str(item, LEASE_OWNER_ATTR)?.to_owned(),
        lease_expires_at_ms: attr_u64(item, LEASE_EXPIRES_ATTR)?,
        pending_schedule,
    })
}

#[async_trait]
impl EventSourceMappingStore for PlatformFunctionMetadataStore {
    async fn create_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.blocking(move |store| store.create_esm_sync(&record))
            .await
    }

    async fn get_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        let (ns, uuid) = (namespace.to_owned(), uuid.to_owned());
        self.blocking(move |store| Ok(store.read_esm_row(&ns, &uuid)?.map(|r| r.row.record)))
            .await
    }

    async fn update_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| store.update_esm_sync(&record, &expected))
            .await
    }

    async fn delete_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let (ns, uuid) = (namespace.to_owned(), uuid.to_owned());
        self.blocking(move |store| store.delete_esm_sync(&ns, &uuid))
            .await
    }

    async fn list_event_source_mappings(
        &self,
        query: EsmListQuery<'_>,
    ) -> FunctionResult<Page<EventSourceMappingRecord>> {
        let ns = query.namespace.to_owned();
        // Normalize filters once, independently of the stored record's spelling.
        let src = query
            .event_source_arn
            .map(|raw| {
                let arn =
                    parse_arn(raw).map_err(|_| FunctionError::invalid("Invalid EventSourceArn"))?;
                scoped_source_arn(raw, &arn.region, query.namespace)
                    .map(|source| source.to_gamja_arn())
            })
            .transpose()?;
        let fn_arn = query
            .function_arn
            .map(|raw| parse_arn(raw).map(|arn| arn.to_gamja_arn()))
            .transpose()?;
        let fn_name = query.function_name.map(str::to_owned);
        let marker = query.marker.map(str::to_owned);
        let max_items = query.max_items;
        self.blocking(move |store| {
            let owned = EsmListQuery {
                namespace: &ns,
                event_source_arn: src.as_deref(),
                function_arn: fn_arn.as_deref(),
                function_name: fn_name.as_deref(),
                marker: marker.as_deref(),
                max_items,
            };
            store.event_source_mappings.page(
                &store.client,
                &ns,
                marker.as_deref(),
                max_items,
                |r| matches_filter(r, &owned),
            )
        })
        .await
    }

    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let marker = marker.map(str::to_owned);
        self.blocking(move |store| store.list_enabled_esms_sync(marker.as_deref(), max_items))
            .await
    }

    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        let (ns, uuid, owner) = (
            req.namespace.to_owned(),
            req.uuid.to_owned(),
            req.owner.to_owned(),
        );
        let (now_ms, ttl_ms) = (req.now_ms, req.ttl_ms);
        self.blocking(move |store| {
            store.acquire_or_renew_lease_sync(&ns, &uuid, &owner, now_ms, ttl_ms)
        })
        .await
    }

    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()> {
        let (ns, uuid, owner) = (namespace.to_owned(), uuid.to_owned(), owner.to_owned());
        self.blocking(move |store| store.release_lease_sync(&ns, &uuid, &owner))
            .await
    }

    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        let (ns, uuid, result) = (namespace.to_owned(), uuid.to_owned(), result.to_owned());
        self.blocking(move |store| store.update_processing_result_sync(&ns, &uuid, &result, now_ms))
            .await
    }
}

impl PlatformFunctionMetadataStore {
    pub(crate) async fn stack_plan_esm_create(
        &self,
        record: EventSourceMappingRecord,
        expected_fn_instance_id: String,
    ) -> FunctionResult<contracts::stack_rpc::function::EsmProjection> {
        use contracts::stack_rpc::function::{EsmParentFence, EsmProjection};
        self.blocking(move |store| {
            let fn_key = FunctionKey::new(&record.namespace, &record.function_name);
            let pair_key = esm_pair_key(&record)?;
            let parent = store.require_function(&fn_key)?;
            if parent.record.instance_id != expected_fn_instance_id {
                return Err(FunctionError::PreconditionFailed(
                    "bound function instance changed".into(),
                ));
            }
            if store.claim_exists(&record.namespace, &pair_key)? {
                return Err(duplicate_esm_error(
                    &record.event_source_arn,
                    &record.function_arn,
                ));
            }
            let esm_item = store.esm_item(&record, &EsmLease::default(), None)?;
            let parent_item = store.function_item(fn_key.parent(&store), &parent.record)?;
            Ok(EsmProjection {
                uuid: record.uuid,
                previous_etag: None,
                previous_revision: None,
                next: Some(esm_row_image(&esm_item)?),
                parent: Some(EsmParentFence {
                    instance_id: parent.record.instance_id,
                    previous_etag: Some(parent.etag),
                    previous_revision: Some(parent.record.revision_id),
                    next: Some(row_image(&parent_item)?),
                }),
                checkpoint_shards: Vec::new(),
            })
        })
        .await
    }

    pub(crate) async fn stack_plan_esm_update(
        &self,
        ns: &str,
        uuid: &str,
        expected_source_arn: &str,
        expected_fn_name: &str,
        expected_fn_instance_id: &str,
        build: impl FnOnce(EventSourceMappingRecord) -> FunctionResult<EventSourceMappingRecord>
        + Send
        + 'static,
    ) -> FunctionResult<contracts::stack_rpc::function::EsmProjection> {
        use contracts::stack_rpc::function::{EsmParentFence, EsmProjection};
        let ns = ns.to_owned();
        let uuid = uuid.to_owned();
        let expected_source_arn = expected_source_arn.to_owned();
        let expected_fn_name = expected_fn_name.to_owned();
        let expected_fn_instance_id = expected_fn_instance_id.to_owned();
        self.blocking(move |store| {
            let old = store
                .read_esm_row(&ns, &uuid)?
                .ok_or_else(|| not_found("EventSourceMapping", &uuid))?;
            if old.row.record.state == EventSourceMappingState::Deleting {
                return Err(not_found("EventSourceMapping", &uuid));
            }
            verify_esm_binding(&old.row.record, &expected_source_arn, &expected_fn_name)?;
            let fn_key = FunctionKey::new(&ns, &expected_fn_name);
            let parent = store.require_function(&fn_key)?;
            if parent.record.instance_id != expected_fn_instance_id {
                return Err(FunctionError::PreconditionFailed(
                    "bound function instance changed".into(),
                ));
            }
            let mut next = build(old.row.record.clone())?;
            preserve_source_progress(&old.row.record.source, &mut next.source);
            let esm_item = store.esm_item(&next, &old.lease, old.pending_schedule.as_ref())?;
            Ok(EsmProjection {
                uuid,
                previous_etag: Some(old.row.etag),
                previous_revision: Some(old.row.record.revision_id),
                next: Some(esm_row_image(&esm_item)?),
                parent: Some(EsmParentFence {
                    instance_id: parent.record.instance_id,
                    previous_etag: None,
                    previous_revision: None,
                    next: None,
                }),
                checkpoint_shards: Vec::new(),
            })
        })
        .await
    }

    pub(crate) async fn stack_plan_esm_delete(
        &self,
        ns: &str,
        uuid: &str,
        expected_source_arn: &str,
        expected_fn_name: &str,
    ) -> FunctionResult<contracts::stack_rpc::function::EsmProjection> {
        use contracts::{
            stack_rpc::{
                function::EsmProjection,
                mutation::{EpochGuards, PUBLICATION_REGISTRY_ITEMS},
            },
            table::MAX_TRANSACT_WRITE_ITEMS,
        };
        let ns = ns.to_owned();
        let uuid = uuid.to_owned();
        let expected_source_arn = expected_source_arn.to_owned();
        let expected_fn_name = expected_fn_name.to_owned();
        self.blocking(move |store| {
            let old = store
                .read_esm_row(&ns, &uuid)?
                .ok_or_else(|| not_found("EventSourceMapping", &uuid))?;
            verify_esm_binding(&old.row.record, &expected_source_arn, &expected_fn_name)?;
            let mut checkpoint_shards = Vec::new();
            if matches!(old.row.record.source, EventSource::TableStream(_)) {
                // Reserve slots for ESM row delete, claim delete, epoch guards,
                // optional operator checks (3), and registry items.
                const CAPACITY: usize = MAX_TRANSACT_WRITE_ITEMS
                    - 2
                    - EpochGuards::MAX_CHECKS
                    - 3
                    - PUBLICATION_REGISTRY_ITEMS;
                let pk = format!("{ns}/{uuid}");
                let page = store
                    .client
                    .tables()
                    .query(&QueryReq {
                        table_id: store.esm_checkpoints.id,
                        key_condition: KeyCondition {
                            expression: "#pk = :pk".into(),
                            expr_attr_names: [("#pk".into(), "esm_key".into())].into(),
                            expr_attr_values: [(":pk".into(), AttributeValue::S(pk))].into(),
                        },
                        index_name: None,
                        filter: None,
                        projection_expr: None,
                        expr_attr_names: Default::default(),
                        consistent_read: true,
                        scan_index_forward: true,
                        limit: CAPACITY + 1,
                        exclusive_start_key: None,
                    })
                    .map_err(service_error)?;
                if page.items.len() > CAPACITY || page.last_evaluated_key.is_some() {
                    return Err(FunctionError::Service(
                        "event source mapping exceeds single-transaction checkpoint delete capacity"
                            .into(),
                    ));
                }
                for item in page.items {
                    checkpoint_shards.push(attr_str(&item, "shard_id")?.to_owned());
                }
            }
            Ok(EsmProjection {
                uuid,
                previous_etag: Some(old.row.etag),
                previous_revision: Some(old.row.record.revision_id),
                next: None,
                parent: None,
                checkpoint_shards,
            })
        })
        .await
    }
}
