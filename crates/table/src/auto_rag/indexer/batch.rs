#![forbid(unsafe_code)]
//! TableEngine batch upsert, paginated chunk query, and atomic delete operations for [`AutoRagIndexer`].

use super::{
    AutoRagIndexer, AutoRagTableTarget, IndexObjectRequest, PlannedChunk, chunk_sort_key,
    object_partition_key,
};
use crate::auto_rag::schema::{ResolvedRagTableAttrs, chunk_fields};
use contracts::{
    auto_rag::{AutoRagPolicy, DocChunkIndexRecord},
    table::{
        AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, Item, KeyCondition,
        KeyScalar, MAX_BATCH_WRITE_ITEMS, MAX_QUERY_LIMIT, MAX_TRANSACT_WRITE_ITEMS, QueryReq,
        TableId, TableKey, TableName, TableSchema, TransactWriteAction, TransactWriteReq,
    },
};
use model::{Error, Result};
use std::{collections::BTreeMap, rc::Rc};

impl AutoRagIndexer<'_> {
    /// Atomically delete ALL derived chunk items for `(bucket, object_key)` from `target_table`.
    pub fn delete_object_chunks(
        &self,
        policy: &AutoRagPolicy,
        bucket: &str,
        object_key: &str,
        prev_record: Option<&DocChunkIndexRecord>,
    ) -> Result<u64> {
        let table_name = TableName::parse(&policy.target_table)?;
        let schema = match self.target.get_table_schema_by_name(&table_name) {
            Ok(s) => s,
            Err(Error::NotFound) => return Ok(0),
            Err(err) => return Err(err),
        };
        self.delete_object_chunks_from_schema(&schema, bucket, object_key, prev_record)
    }

    /// Atomically delete ALL derived chunk items for `(bucket, object_key)` from an explicit
    /// generation `target_table_id`.
    pub fn delete_object_chunks_from_table_id(
        &self,
        target_table_id: TableId,
        bucket: &str,
        object_key: &str,
        prev_record: Option<&DocChunkIndexRecord>,
    ) -> Result<u64> {
        let schema = match self.target.get_table_schema_by_id(target_table_id) {
            Ok(s) => s,
            Err(Error::NotFound) => return Ok(0),
            Err(err) => return Err(err),
        };
        self.delete_object_chunks_from_schema(&schema, bucket, object_key, prev_record)
    }

    fn delete_object_chunks_from_schema(
        &self,
        schema: &TableSchema,
        bucket: &str,
        object_key: &str,
        prev_record: Option<&DocChunkIndexRecord>,
    ) -> Result<u64> {
        let pk = object_partition_key(bucket, object_key);
        let sk_attr = schema
            .key_schema
            .sort_key
            .as_ref()
            .map(|k| k.name.as_str())
            .unwrap_or("sk");

        let mut keys_to_delete: BTreeMap<(String, String), TableKey> = BTreeMap::new();
        for item in query_object_items(self.target, schema, &pk)? {
            if let Some(AttributeValue::S(sk)) = item.get(sk_attr) {
                keys_to_delete.insert(
                    (pk.clone(), sk.clone()),
                    TableKey {
                        pk: KeyScalar::String(pk.clone()),
                        sk: Some(KeyScalar::String(sk.clone())),
                    },
                );
            }
        }
        if let Some(rec) = prev_record {
            for (rec_pk, rec_sk) in &rec.chunk_item_keys {
                keys_to_delete.insert(
                    (rec_pk.clone(), rec_sk.clone()),
                    TableKey {
                        pk: KeyScalar::String(rec_pk.clone()),
                        sk: Some(KeyScalar::String(rec_sk.clone())),
                    },
                );
            }
        }
        if keys_to_delete.is_empty() {
            return Ok(0);
        }
        let count = keys_to_delete.len() as u64;
        let all_keys: Vec<TableKey> = keys_to_delete.into_values().collect();
        if all_keys.len() <= MAX_TRANSACT_WRITE_ITEMS {
            let actions = all_keys
                .into_iter()
                .map(|key| TransactWriteAction::Delete {
                    table_id: schema.id,
                    key,
                    condition: None,
                })
                .collect();
            self.target
                .transact_write(&TransactWriteReq::untokenized(actions))?;
        } else {
            let ops = all_keys.into_iter().map(BatchWriteOp::Delete).collect();
            apply_batch_ops(self.target, schema.id, ops)?;
        }
        Ok(count)
    }
}

/// A queried row with shareable payload buffers and the remaining attributes intact.
pub(super) struct ExistingItem {
    fields: Item,
    pub(super) body: Option<Rc<String>>,
    pub(super) emb: Option<Rc<Vec<f32>>>,
}

impl ExistingItem {
    pub(super) fn new(
        mut fields: Item,
        body_attr: &str,
        vec_attr_dim: Option<&(String, usize)>,
    ) -> Self {
        let body = match fields.remove_entry(body_attr) {
            Some((_, AttributeValue::S(text))) => Some(Rc::new(text)),
            other => {
                fields.extend(other);
                None
            }
        };
        let emb = vec_attr_dim.and_then(|(attr, _)| match fields.remove_entry(attr) {
            Some((_, AttributeValue::V(vec))) => Some(Rc::new(vec)),
            other => {
                fields.extend(other);
                None
            }
        });
        Self { fields, body, emb }
    }

    fn matches(&self, fields: &Item, chunk: &PlannedChunk<'_>, writes_body: bool) -> bool {
        self.fields == *fields
            && self.body.as_deref() == writes_body.then_some(&*chunk.text)
            && self.emb == chunk.cached_emb
    }
}

fn build_chunk_fields(
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    pk: &str,
    sk: &str,
    idx: usize,
    chunk: &PlannedChunk<'_>,
) -> Item {
    let mut item = Item::new();
    item.insert(attrs.pk_attr.clone(), AttributeValue::S(pk.to_owned()));
    item.insert(attrs.sk_attr.clone(), AttributeValue::S(sk.to_owned()));
    item.insert(
        chunk_fields::BUCKET.to_owned(),
        AttributeValue::S(req.bucket.to_owned()),
    );
    item.insert(
        chunk_fields::OBJECT_KEY.to_owned(),
        AttributeValue::S(req.object_key.to_owned()),
    );
    item.insert(
        chunk_fields::POLICY_ID.to_owned(),
        AttributeValue::S(req.policy.policy_id.clone()),
    );
    item.insert(
        chunk_fields::CHUNK_INDEX.to_owned(),
        AttributeValue::N(idx.to_string()),
    );
    item.insert(
        chunk_fields::CHUNK_HASH.to_owned(),
        AttributeValue::S((*chunk.chunk_hash).clone()),
    );
    item.insert(
        chunk_fields::SOURCE_CHUNK_HASH.to_owned(),
        AttributeValue::S(chunk.source_chunk_hash.to_owned()),
    );
    // Preserve the insertion precedence of payload attributes on custom schemas.
    item.remove(&attrs.body_attr);
    if let Some((vec_attr, _)) = &attrs.vec_attr_dim
        && chunk.cached_emb.is_some()
    {
        item.remove(vec_attr);
    }
    item
}

pub(super) fn build_chunk_write_ops(
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    pk: &str,
    planned: Vec<PlannedChunk<'_>>,
    mut by_sk: BTreeMap<String, ExistingItem>,
) -> (Vec<BatchWriteOp>, Vec<(String, String)>, u64) {
    let mut changed = Vec::new();
    let mut chunk_item_keys: Vec<(String, String)> = Vec::with_capacity(planned.len());

    for (idx, chunk) in planned.into_iter().enumerate() {
        let sk = chunk_sort_key(idx);
        let fields = build_chunk_fields(req, attrs, pk, &sk, idx, &chunk);
        let writes_body = !attrs
            .vec_attr_dim
            .as_ref()
            .is_some_and(|(attr, _)| attr == &attrs.body_attr && chunk.cached_emb.is_some());
        let unchanged_at_slot = by_sk
            .remove(&sk)
            .is_some_and(|old| old.matches(&fields, &chunk, writes_body));
        chunk_item_keys.push((pk.to_owned(), sk));
        if !unchanged_at_slot {
            changed.push((fields, chunk, writes_body));
        }
    }

    // Drop the remaining old rows before taking ownership of changed payloads.
    let stale_keys: Vec<_> = by_sk.into_keys().collect();
    let indexed_chunks = changed.len() as u64;
    let mut ops = Vec::with_capacity(changed.len() + stale_keys.len());
    for (mut fields, chunk, writes_body) in changed {
        if writes_body {
            fields.insert(
                attrs.body_attr.clone(),
                AttributeValue::S(Rc::unwrap_or_clone(chunk.text)),
            );
        }
        if let (Some((vec_attr, _)), Some(emb)) = (&attrs.vec_attr_dim, chunk.cached_emb) {
            fields.insert(
                vec_attr.clone(),
                AttributeValue::V(Rc::unwrap_or_clone(emb)),
            );
        }
        ops.push(BatchWriteOp::Put(fields));
    }
    ops.extend(stale_keys.into_iter().map(|old_sk| {
        BatchWriteOp::Delete(TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::String(old_sk)),
        })
    }));
    (ops, chunk_item_keys, indexed_chunks)
}

pub(super) fn query_object_items(
    target: &dyn AutoRagTableTarget,
    schema: &TableSchema,
    pk: &str,
) -> Result<Vec<Item>> {
    let mut items = Vec::new();
    let mut start_key = None;
    loop {
        let resp = target.query(&QueryReq {
            table_id: schema.id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "#pk = :pk".to_owned(),
                expr_attr_names: BTreeMap::from([(
                    "#pk".to_owned(),
                    schema.key_schema.partition_key.name.clone(),
                )]),
                expr_attr_values: BTreeMap::from([(
                    ":pk".to_owned(),
                    AttributeValue::S(pk.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: MAX_QUERY_LIMIT,
            exclusive_start_key: start_key,
        })?;
        items.extend(resp.items);
        match resp.last_evaluated_key {
            Some(next) => start_key = Some(next),
            None => break,
        }
    }
    Ok(items)
}

pub(crate) fn apply_batch_ops(
    target: &dyn AutoRagTableTarget,
    table_id: TableId,
    ops: Vec<BatchWriteOp>,
) -> Result<()> {
    let mut ops = ops.into_iter();
    for batch_number in 1..=ops.len().div_ceil(MAX_BATCH_WRITE_ITEMS) {
        let batch: Vec<_> = ops.by_ref().take(MAX_BATCH_WRITE_ITEMS).collect();
        let requested = batch.len();
        let resp = target.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id,
                ops: batch,
            }],
        })?;
        // Do not publish a successful index/delete outcome for a partially applied batch.
        // The worker's existing DLQ handling can replay the event against the actual table state.
        if !resp.unprocessed.is_empty() {
            let unprocessed: usize = resp.unprocessed.iter().map(|table| table.ops.len()).sum();
            return Err(Error::backend_message(format!(
                "auto-rag incomplete batch write: {unprocessed} unprocessed operations in batch {batch_number} ({requested} requested)",
            )));
        }
    }
    Ok(())
}
