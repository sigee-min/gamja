#![forbid(unsafe_code)]
//! TableEngine batch upsert, paginated chunk query, and atomic delete operations for [`AutoRagIndexer`].

use super::{
    AutoRagIndexer, AutoRagTableTarget, IndexObjectRequest, PlannedChunk, chunk_sort_key,
    object_partition_key, pipeline::is_canonical_usize,
};
use crate::auto_rag::schema::{ChunkHashProof, ResolvedRagTableAttrs, chunk_fields};
use contracts::{
    auto_rag::{AutoRagPolicy, DocChunkIndexRecord},
    table::{
        AttributeValue, BatchWriteOp, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT, QueryReq,
        TableKey, TableSchema,
    },
};
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

impl AutoRagIndexer<'_> {
    pub(crate) fn plan_delete(
        &self,
        schema: &TableSchema,
        policy: &AutoRagPolicy,
        bucket: &str,
        object_key: &str,
        prev_record: Option<&DocChunkIndexRecord>,
    ) -> Result<Vec<BatchWriteOp>> {
        if prev_record.is_some_and(|rec| {
            rec.policy_id != policy.policy_id
                || rec.bucket != bucket
                || rec.object_key != object_key
        }) {
            return Err(Error::conflict("foreign Auto-RAG manifest"));
        }
        let ks = &schema.key_schema;
        let names: BTreeMap<_, _> = [
            ks.partition_key.name.as_str(),
            chunk_fields::POLICY_ID,
            chunk_fields::BUCKET,
            chunk_fields::OBJECT_KEY,
        ]
        .into_iter()
        .chain(ks.sort_key.as_ref().map(|k| k.name.as_str()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .enumerate()
        .map(|(i, attr)| (format!("#d{i}"), attr.to_owned()))
        .collect();
        let expr = names
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        let mut ops = Vec::new();
        let mut first_key_err = None;
        fold_owned_items(
            self.target,
            schema,
            policy,
            bucket,
            object_key,
            Some((expr, names)),
            |row| {
                if first_key_err.is_none() {
                    match TableKey::from_item(&row, &schema.key_schema) {
                        Ok(key) => ops.push(BatchWriteOp::Delete(key)),
                        Err(err) => {
                            ops.clear();
                            first_key_err = Some(err);
                        }
                    }
                }
            },
        )?;
        if let Some(err) = first_key_err {
            return Err(err);
        }
        Ok(ops)
    }
}

fn is_owned_row(row: &Item, policy: &AutoRagPolicy, bucket: &str, object_key: &str) -> bool {
    [
        (chunk_fields::POLICY_ID, policy.policy_id.as_str()),
        (chunk_fields::BUCKET, bucket),
        (chunk_fields::OBJECT_KEY, object_key),
    ]
    .into_iter()
    .all(|(attr, expected)| {
        matches!(row.get(attr), Some(AttributeValue::S(value)) if value == expected)
    })
}

/// Stream every row in `(bucket, object_key)`'s partition in forward cursor order, checking
/// ownership per row while preserving base failure precedence: query error > foreign row > caller error.
pub(super) fn fold_owned_items(
    target: &dyn AutoRagTableTarget,
    schema: &TableSchema,
    policy: &AutoRagPolicy,
    bucket: &str,
    object_key: &str,
    projection: Option<(String, BTreeMap<String, String>)>,
    mut on_row: impl FnMut(Item),
) -> Result<()> {
    let pk = object_partition_key(bucket, object_key);
    let (projection_expr, expr_attr_names) = projection.unzip();
    let mut req = QueryReq {
        table_id: schema.id,
        index_name: None,
        key_condition: KeyCondition {
            expression: "#pk = :pk".to_owned(),
            expr_attr_names: BTreeMap::from([(
                "#pk".to_owned(),
                schema.key_schema.partition_key.name.clone(),
            )]),
            expr_attr_values: BTreeMap::from([(":pk".to_owned(), AttributeValue::S(pk))]),
        },
        filter: None,
        projection_expr,
        expr_attr_names: expr_attr_names.unwrap_or_default(),
        consistent_read: true,
        scan_index_forward: true,
        limit: MAX_QUERY_LIMIT,
        exclusive_start_key: None,
    };
    let mut foreign = false;
    loop {
        let resp = target.query(&req)?;
        if !foreign {
            for row in resp.items {
                if is_owned_row(&row, policy, bucket, object_key) {
                    on_row(row);
                } else {
                    foreign = true;
                    break;
                }
            }
        }
        match resp.last_evaluated_key {
            Some(next) => req.exclusive_start_key = Some(next),
            None if foreign => return Err(Error::conflict("foreign Auto-RAG chunk")),
            None => return Ok(()),
        }
    }
}

/// A queried row with shareable payload buffers and the remaining attributes intact.
/// An empty `fields` map marks a slot whose metadata was proven by `FastPathTracker::observe`
/// (`is_owned_row` guarantees every owned row retains `bucket`, `object_key`, and `policy_id`).
pub(super) struct ExistingItem {
    pub(super) fields: Item,
    pub(super) body: Option<Rc<String>>,
    pub(super) emb: Option<Rc<Vec<f32>>>,
}

enum Field<'a> {
    S(&'a str),
    N(usize),
}

fn chunk_meta_fields<'a>(
    req: &'a IndexObjectRequest<'_>,
    attrs: &'a ResolvedRagTableAttrs,
    pk: &'a str,
    sk: &'a str,
    idx: usize,
    chunk: &'a PlannedChunk<'_>,
) -> [(&'a str, Field<'a>); 8] {
    use chunk_fields::*;
    [
        (&attrs.pk_attr, Field::S(pk)),
        (&attrs.sk_attr, Field::S(sk)),
        (BUCKET, Field::S(req.bucket)),
        (OBJECT_KEY, Field::S(req.object_key)),
        (POLICY_ID, Field::S(&req.policy.policy_id)),
        (CHUNK_INDEX, Field::N(idx)),
        (CHUNK_HASH, Field::S(&chunk.chunk_hash)),
        (SOURCE_CHUNK_HASH, Field::S(chunk.source_chunk_hash)),
    ]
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
    for (k, v) in chunk_meta_fields(req, attrs, pk, sk, idx, chunk) {
        let val = match v {
            Field::S(s) => AttributeValue::S(s.to_owned()),
            Field::N(n) => AttributeValue::N(n.to_string()),
        };
        item.insert(k.to_owned(), val);
    }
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
    // Distinct metadata/payload keys let ordinary schemas compare without an owned Item.
    let distinct_meta = attrs.chunk_hash_proof == ChunkHashProof::Available;

    for (idx, chunk) in planned.into_iter().enumerate() {
        let sk = chunk_sort_key(idx);
        let writes_body = !attrs
            .vec_attr_dim
            .as_ref()
            .is_some_and(|(attr, _)| attr == &attrs.body_attr && chunk.cached_emb.is_some());
        let fields = (!distinct_meta).then(|| build_chunk_fields(req, attrs, pk, &sk, idx, &chunk));
        let unchanged_at_slot = by_sk.remove(&sk).is_some_and(|old| {
            let meta_ok = match &fields {
                None if old.fields.is_empty() => true,
                None => {
                    let meta = chunk_meta_fields(req, attrs, pk, &sk, idx, &chunk);
                    old.fields.len() == meta.len()
                        && meta.iter().all(|(k, v)| match (v, old.fields.get(*k)) {
                            (Field::S(e), Some(AttributeValue::S(g))) => g == e,
                            (Field::N(e), Some(AttributeValue::N(g))) => {
                                is_canonical_usize(g, *e, 1)
                            }
                            _ => false,
                        })
                }
                Some(expected) => &old.fields == expected,
            };
            meta_ok
                && old.body.as_deref() == writes_body.then_some(&*chunk.text)
                && old.emb == chunk.cached_emb
        });
        chunk_item_keys.push((pk.to_owned(), sk));
        if !unchanged_at_slot {
            changed.push((idx, fields, chunk, writes_body));
        }
    }

    // Drop the remaining old rows before taking ownership of changed payloads.
    let stale_keys: Vec<_> = by_sk.into_keys().collect();
    let indexed_chunks = changed.len() as u64;
    let mut ops = Vec::with_capacity(changed.len() + stale_keys.len());
    for (idx, owned, chunk, writes_body) in changed {
        let mut fields = owned.unwrap_or_else(|| {
            build_chunk_fields(req, attrs, pk, &chunk_item_keys[idx].1, idx, &chunk)
        });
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
