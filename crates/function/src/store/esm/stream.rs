//! Lease-fenced table stream positions.
use super::*;
use crate::store::rows::{ETAG, REVISION};
use model::time::now_ms;

const NEXT: &str = "next_sequence_number";

#[derive(Clone)]
pub(crate) struct Checkpoint {
    pub next: u64,
    revision: String,
    etag: String,
}

fn attr(item: &Item, name: &str) -> FunctionResult<String> {
    match item.get(name) {
        Some(AttributeValue::S(value)) => Ok(value.clone()),
        _ => Err(service_error(format!("Invalid stream checkpoint {name}"))),
    }
}

fn mapping_key(mapping: &EventSourceMappingRecord) -> String {
    format!("{}/{}", mapping.namespace, mapping.uuid)
}

impl PlatformFunctionMetadataStore {
    fn leased(&self, m: &EventSourceMappingRecord, owner: &str) -> FunctionResult<EsmRow> {
        let row = self
            .read_esm_row(&m.namespace, &m.uuid)?
            .ok_or_else(|| not_found("EventSourceMapping", &m.uuid))?;
        row.row.record.check_revision(&m.revision_id)?;
        if !holds_lease(&row, owner, now_ms()) {
            return Err(FunctionError::PreconditionFailed(
                "Stream mapping lease expired".into(),
            ));
        }
        Ok(row)
    }

    pub(crate) async fn leased_stream(
        &self,
        m: &EventSourceMappingRecord,
        owner: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let (m, owner) = (m.clone(), owner.to_owned());
        self.blocking(move |store| Ok(store.leased(&m, &owner)?.row.record))
            .await
    }

    pub(crate) async fn checkpoint(
        &self,
        m: &EventSourceMappingRecord,
        shard: &str,
    ) -> FunctionResult<Option<Checkpoint>> {
        let key = self.esm_checkpoints.key(&mapping_key(m), shard);
        self.blocking(move |store| {
            let Some(item) = store
                .client
                .tables()
                .get_item(&GetItemReq {
                    table_id: store.esm_checkpoints.id,
                    key,
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                })
                .map_err(service_error)?
                .item
            else {
                return Ok(None);
            };
            Ok(Some(Checkpoint {
                next: attr(&item, NEXT)?.parse().map_err(service_error)?,
                revision: attr(&item, REVISION)?,
                etag: attr(&item, ETAG)?,
            }))
        })
        .await
    }

    pub(crate) async fn initialize_positions(
        &self,
        m: &EventSourceMappingRecord,
        owner: &str,
    ) -> FunctionResult<()> {
        let (m, owner) = (m.clone(), owner.to_owned());
        self.blocking(move |store| {
            store.retry(|| {
                let mut row = store.leased(&m, &owner)?;
                let EventSource::TableStream(stream) = &mut row.row.record.source else {
                    return Err(service_error("Expected stream mapping"));
                };
                stream.positions_initialized = true;
                Ok(store.put_esm_row(&row)?.then_some(()))
            })
        })
        .await
    }

    // None closes the shard. Remember the drain in the mapping in the same transaction
    // as deleting the checkpoint, so discovery cannot replay a retained closed shard.
    pub(crate) async fn commit_position(
        &self,
        m: &EventSourceMappingRecord,
        owner: &str,
        shard: &str,
        old: Option<&Checkpoint>,
        next: Option<u64>,
    ) -> FunctionResult<Option<Checkpoint>> {
        let key = self.esm_checkpoints.key(&mapping_key(m), shard);
        let table = &self.esm_checkpoints;
        let condition = old.map_or_else(
            || table.existence(false),
            |c| {
                Row {
                    record: (),
                    etag: c.etag.clone(),
                }
                .cas(&c.revision)
            },
        );
        let (action, position) = if let Some(next) = next {
            if old.is_some_and(|c| c.next >= next) {
                return Err(service_error("Stream position did not advance"));
            }
            let revision = crate::new_uuid_v4()?;
            let mut item = table.versioned_item(key, &revision)?;
            item.insert(NEXT.into(), AttributeValue::S(next.to_string()));
            item.insert(
                "updated_at_ms".into(),
                AttributeValue::N(now_ms().to_string()),
            );
            let etag = attr(&item, ETAG)?;
            (
                TransactWriteAction::Put {
                    table_id: table.id,
                    item,
                    condition: Some(condition),
                },
                Some(Checkpoint {
                    next,
                    revision,
                    etag,
                }),
            )
        } else {
            (table.delete(key, Some(condition)), None)
        };
        let (m, owner, shard) = (m.clone(), owner.to_owned(), shard.to_owned());
        self.blocking(move |store| {
            // A heartbeat, status write or concurrent shard drain can change only the
            // mapping etag. Refresh that fence, never the original checkpoint CAS.
            store.retry(|| {
                let mut row = store.leased(&m, &owner)?;
                let condition = row.row.cas(&m.revision_id);
                let EventSource::TableStream(stream) = &mut row.row.record.source else {
                    return Err(service_error("Expected stream mapping"));
                };
                if stream.drained_shards.contains(&shard) {
                    return Err(service_error("Already drained shard"));
                }
                let table = &store.event_source_mappings;
                let fence = if next.is_none() {
                    stream.drained_shards.insert(shard.clone());
                    TransactWriteAction::Put {
                        table_id: table.id,
                        item: store.esm_item(&row.row.record, &row.lease, None)?,
                        condition: Some(condition),
                    }
                } else {
                    TransactWriteAction::ConditionCheck {
                        table_id: table.id,
                        key: table.key(&m.namespace, &m.uuid),
                        condition,
                    }
                };
                Ok(store.transact(vec![action.clone()], fence)?.then_some(()))
            })?;
            Ok(position)
        })
        .await
    }

    // Deleting mappings cannot be leased or updated. Resume a bounded sweep on delete retry.
    pub(super) fn clear_checkpoints(&self, m: &EventSourceMappingRecord) -> FunctionResult<()> {
        let pk = mapping_key(m);
        let query = QueryReq {
            table_id: self.esm_checkpoints.id,
            key_condition: KeyCondition {
                expression: "#pk = :pk".into(),
                expr_attr_names: [("#pk".into(), "esm_key".into())].into(),
                expr_attr_values: [(":pk".into(), AttributeValue::S(pk.clone()))].into(),
            },
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 25,
            exclusive_start_key: None,
        };
        loop {
            let rows = self
                .client
                .tables()
                .query(&query)
                .map_err(service_error)?
                .items;
            if rows.is_empty() {
                return Ok(());
            }
            let items = rows
                .iter()
                .map(|item| {
                    Ok(self.esm_checkpoints.delete(
                        self.esm_checkpoints.key(&pk, &attr(item, "shard_id")?),
                        None,
                    ))
                })
                .collect::<FunctionResult<Vec<_>>>()?;
            let req = TransactWriteReq {
                client_request_token: None,
                items,
            };
            if !retry_item_lock(|| self.client.tables().transact_write(&req))? {
                return Err(service_error("Checkpoint cleanup failed"));
            }
        }
    }
}
