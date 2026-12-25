#![forbid(unsafe_code)]
//! TableEngine batch upsert, paginated chunk query, and atomic delete operations for [`AutoRagIndexer`].

use super::{
    AutoRagIndexer, AutoRagTableTarget, IndexObjectRequest, PlannedChunk, chunk_sort_key,
    object_partition_key,
    pipeline::{BodyEntry, Proven, is_canonical_usize},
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
        selection: projection_expr
            .map(contracts::table::QuerySelection::Specific)
            .unwrap_or_default(),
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

/// Queried rows, split by whether their exact key names a planned slot.
#[derive(Default)]
pub(super) struct Existing {
    /// Rows at planned slots, in scan order.
    pub(super) slots: Vec<(usize, ExistingItem)>,
    /// Keys outside the plan, deleted in key order.
    pub(super) stale: BTreeSet<String>,
}

/// A queried row with its body and vector split off and the remaining attributes intact.
pub(super) struct ExistingItem {
    fields: Item,
    body: Option<String>,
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
    entry: &'a BodyEntry<'_>,
) -> [(&'a str, Field<'a>); 8] {
    use chunk_fields::*;
    [
        (&attrs.pk_attr, Field::S(pk)),
        (&attrs.sk_attr, Field::S(sk)),
        (BUCKET, Field::S(req.bucket)),
        (OBJECT_KEY, Field::S(req.object_key)),
        (POLICY_ID, Field::S(&req.policy.policy_id)),
        (CHUNK_INDEX, Field::N(idx)),
        (CHUNK_HASH, Field::S(&entry.chunk_hash)),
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
            Some((_, AttributeValue::S(text))) => Some(text),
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
    entry: &BodyEntry<'_>,
) -> Item {
    let mut item = Item::new();
    for (k, v) in chunk_meta_fields(req, attrs, pk, sk, idx, chunk, entry) {
        let val = match v {
            Field::S(s) => AttributeValue::S(s.to_owned()),
            Field::N(n) => AttributeValue::N(n.to_string()),
        };
        item.insert(k.to_owned(), val);
    }
    // Preserve the insertion precedence of payload attributes on custom schemas.
    item.remove(&attrs.body_attr);
    if let Some((vec_attr, _)) = &attrs.vec_attr_dim
        && entry.cached_emb.get().is_some()
    {
        item.remove(vec_attr);
    }
    item
}

/// Text is stored unless a dense-only vector takes the body slot.
fn stores_text(attrs: &ResolvedRagTableAttrs, entry: &BodyEntry<'_>) -> bool {
    entry.cached_emb.get().is_none() || attrs.writes_body()
}

pub(super) fn build_chunk_write_ops(
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    pk: &str,
    planned: Vec<PlannedChunk<'_>>,
    mut entries: Vec<BodyEntry<'_>>,
    existing: Existing,
    mut proven: Proven,
) -> (Vec<BatchWriteOp>, Vec<(String, String)>, u64, u64) {
    let (mut changed, mut custom_fields) = (Vec::new(), Vec::new());
    let mut chunk_item_keys = Vec::with_capacity(planned.len());
    // Distinct metadata/payload keys let ordinary schemas compare without an owned Item.
    let distinct_meta = attrs.chunk_hash_proof == ChunkHashProof::Available;
    let requires_dense_emb = attrs.vec_attr_dim.is_some();
    let mut skipped = 0u64;
    let Existing { mut slots, stale } = existing;
    // Scan order need not be slot order. Check first: the stable sort allocates even when sorted.
    if !slots.is_sorted_by_key(|row| row.0) {
        slots.sort_by_key(|row| row.0);
    }
    let mut slots = slots.into_iter().peekable();

    for (idx, chunk) in planned.iter().enumerate() {
        let entry = &entries[chunk.body_id];
        skipped += u64::from(entry.cache.is_reused(requires_dense_emb));
        let sk = chunk_sort_key(idx);
        let fields =
            (!distinct_meta).then(|| build_chunk_fields(req, attrs, pk, &sk, idx, chunk, entry));
        // The stable sort leaves a slot's last row last.
        let row = std::iter::from_fn(|| slots.next_if(|row| row.0 == idx)).last();
        let ordinary = row.map(|(_, old)| {
            let meta_ok = match &fields {
                None => {
                    let meta = chunk_meta_fields(req, attrs, pk, &sk, idx, chunk, entry);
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
                && old.body.as_deref() == stores_text(attrs, entry).then_some(entry.text)
                && old.emb.as_ref() == entry.cached_emb.get()
        });
        // An ordinary row at this slot followed the proof, so it replaces it.
        let emb = proven.vectors.get_mut(idx).and_then(Option::take);
        let unchanged_at_slot = ordinary.unwrap_or_else(|| {
            proven.seen.get(idx) == Some(&true) && emb.as_ref() == entry.cached_emb.get()
        });
        chunk_item_keys.push((pk.to_owned(), sk));
        if !unchanged_at_slot {
            changed.push(idx);
            custom_fields.extend(fields);
        }
    }

    // Release the row buffer before allocating changed payloads.
    drop(slots);
    let indexed_chunks = changed.len() as u64;
    let delete_op = |old_sk| {
        BatchWriteOp::Delete(TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::String(old_sk)),
        })
    };
    if changed.is_empty() {
        // Release body entries and occurrence scratch before assembling stale deletes.
        drop((entries, planned, custom_fields, changed));
        let ops = stale.into_iter().map(delete_op).collect();
        return (ops, chunk_item_keys, 0, skipped);
    }
    let mut remaining = vec![0usize; entries.len()];
    for &idx in &changed {
        remaining[planned[idx].body_id] += 1;
    }
    // Before allocating ops, release unchanged-only hashes and vectors.
    for (entry, &count) in entries.iter_mut().zip(&remaining) {
        if count == 0 {
            entry.chunk_hash = Box::default();
            let _ = entry.cached_emb.take();
        }
    }
    let mut ops = Vec::with_capacity(changed.len() + stale.len());
    let mut custom_fields = custom_fields.into_iter();
    for idx in changed {
        let chunk = &planned[idx];
        let entry = &mut entries[chunk.body_id];
        remaining[chunk.body_id] -= 1;
        let mut fields = custom_fields.next().unwrap_or_else(|| {
            build_chunk_fields(req, attrs, pk, &chunk_item_keys[idx].1, idx, chunk, entry)
        });
        let is_last = remaining[chunk.body_id] == 0;
        insert_payloads(&mut fields, attrs, entry, is_last);
        ops.push(BatchWriteOp::Put(fields));
    }
    drop((entries, planned, remaining));
    ops.extend(stale.into_iter().map(delete_op));
    (ops, chunk_item_keys, indexed_chunks, skipped)
}

fn insert_payloads(
    fields: &mut Item,
    attrs: &ResolvedRagTableAttrs,
    entry: &mut BodyEntry<'_>,
    is_last: bool,
) {
    if stores_text(attrs, entry) {
        let text = AttributeValue::S(entry.text.to_owned());
        fields.insert(attrs.body_attr.clone(), text);
    }
    let emb = if is_last {
        entry.chunk_hash = Box::default();
        entry.cached_emb.take().map(Rc::unwrap_or_clone)
    } else {
        entry.cached_emb.get().map(|v| v.as_ref().clone())
    };
    if let (Some((a, _)), Some(v)) = (&attrs.vec_attr_dim, emb) {
        fields.insert(a.clone(), AttributeValue::V(v));
    }
}
