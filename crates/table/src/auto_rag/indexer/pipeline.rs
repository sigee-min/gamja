#![forbid(unsafe_code)]
//! Incremental chunk planning, diffing, cache reuse, and embedding population for [`AutoRagIndexer`].

use super::{
    AutoRagIndexer, Embedder, IndexObjectRequest, IndexedObjectOutcome, PlannedChunk,
    batch::{ExistingItem, build_chunk_write_ops, query_owned_items},
    chunk_sort_key, object_partition_key,
};
use crate::auto_rag::{
    chunker::{self, ContentFormat},
    diff::{self, SourceChunk},
    schema::{ChunkHashProof, ResolvedRagTableAttrs, resolve_table_attrs},
    store::encode_tagged_index,
};
use contracts::{
    auto_rag::{DerivationFingerprint, DocChunkIndexRecord},
    table::{AttributeValue, BatchWriteOp, Item, TableName, TableSchema},
};
use model::{Error, Result};
use std::{
    borrow::Borrow,
    collections::{BTreeMap, HashMap},
    hash::{Hash, Hasher},
    rc::Rc,
};

impl AutoRagIndexer<'_> {
    /// Incrementally chunk, diff, optionally embed, and upsert object chunks into `target_table`.
    pub fn index_object(&self, req: IndexObjectRequest<'_>) -> Result<IndexedObjectOutcome> {
        let table_name = TableName::parse(&req.policy.target_table)?;
        let schema = self.target.get_table_schema_by_name(&table_name)?;
        self.index_object_into_schema(req, &schema)
    }

    fn index_object_into_schema(
        &self,
        req: IndexObjectRequest<'_>,
        schema: &TableSchema,
    ) -> Result<IndexedObjectOutcome> {
        use crate::auto_rag::publication::{Admission, Completion, Plan, Publication};
        let owner = self.target.publication_owner()?;
        let publication = Publication {
            owner,
            target: self.target,
            schema,
            policy: req.policy,
            bucket: req.bucket,
            key: req.object_key,
            admission: Admission::Standalone,
            completion: Completion::Normal,
        };
        let seen = publication.observe()?;
        let (ops, outcome) = self.plan_object_write_ops(req, schema)?;
        let intent = publication.publish(
            seen,
            Plan {
                ops,
                record: Some(outcome.record.clone()),
                indexed: outcome.indexed_chunks,
                skipped: outcome.skipped_unchanged_chunks,
                timestamp: req.now_ms,
            },
        )?;
        intent.finish(owner)?;
        Ok(outcome)
    }

    /// Plan incremental chunk write operations and resulting [`IndexedObjectOutcome`]
    /// for an explicit `schema` without yet committing the [`BatchWriteOp`]s.
    pub(crate) fn plan_object_write_ops(
        &self,
        req: IndexObjectRequest<'_>,
        schema: &TableSchema,
    ) -> Result<(Vec<BatchWriteOp>, IndexedObjectOutcome)> {
        validate_object_request(&req)?;
        let attrs = resolve_table_attrs(schema, req.policy)?;

        let derivation = DerivationFingerprint::new(
            req.policy,
            schema,
            ContentFormat::detect(req.content_type, req.object_key) as u8,
            req.exact_source_chunks.is_none().then_some(self.fastcdc),
        );
        // Both reuse paths consume only a record proven to describe this derivation.
        let mut req = req;
        req.prev_record = req.prev_record.filter(|prev| {
            prev.permits_reuse(
                &req.policy.policy_id,
                req.bucket,
                req.object_key,
                derivation,
            )
        });
        let source_chunks: Vec<SourceChunk<'_>> = match req.exact_source_chunks {
            Some(chunks) => diff::from_exact_source_chunks(chunks),
            None => diff::split_fastcdc_source_chunks(req.payload, self.fastcdc),
        };

        let pk = object_partition_key(req.bucket, req.object_key);
        let existing_items = query_owned_items(
            self.target,
            schema,
            &pk,
            req.policy,
            req.bucket,
            req.object_key,
        )?;

        let (mut planned, mut body_index) = plan_chunks(
            &req,
            &source_chunks,
            attrs.vec_attr_dim.as_ref().map(|_| derivation),
        );
        if let Some(prev) = req.prev_record
            && diff::digests_match(&prev.source_chunk_hashes, &source_chunks)
            && fast_path_matches_target(&req, &attrs, &pk, &planned, &existing_items)
        {
            let chunk_item_keys = prev.chunk_item_keys.clone();
            drop(body_index);
            drop(planned);
            return Ok((
                Vec::new(),
                IndexedObjectOutcome {
                    record: build_chunk_record(
                        &req,
                        derivation,
                        take_source_chunk_hashes(source_chunks),
                        chunk_item_keys,
                    )?,
                    indexed_chunks: 0,
                    skipped_unchanged_chunks: existing_items.len() as u64,
                },
            ));
        }

        let by_sk = index_existing_items(existing_items, &req, &attrs, &mut body_index);
        let BodyIndex {
            by_text,
            mut entries,
            occurrence_ids,
        } = body_index;
        drop(by_text);
        if let Some((_, expected_dim)) = &attrs.vec_attr_dim {
            populate_missing_embeddings(
                &mut entries,
                self.embedder,
                self.embed_batch_size,
                *expected_dim,
            )?;
        }
        let requires_dense_emb = attrs.vec_attr_dim.is_some();
        let mut skipped_unchanged_chunks = 0u64;
        for (chunk, body_id) in planned.iter_mut().zip(occurrence_ids) {
            let entry = &entries[body_id];
            if entry.cache.is_reused(requires_dense_emb) {
                skipped_unchanged_chunks += 1;
            }
            chunk.cached_emb = entry.cached_emb.clone();
        }
        // Release index Rc clones so build_chunk_write_ops can move unique payloads in place.
        drop(entries);

        let (ops, chunk_item_keys, indexed_chunks) =
            build_chunk_write_ops(&req, &attrs, &pk, planned, by_sk);
        Ok((
            ops,
            IndexedObjectOutcome {
                record: build_chunk_record(
                    &req,
                    derivation,
                    take_source_chunk_hashes(source_chunks),
                    chunk_item_keys,
                )?,
                indexed_chunks,
                skipped_unchanged_chunks,
            },
        ))
    }
}

/// Embed each uncached distinct body in first-occurrence order using the request-local table.
fn populate_missing_embeddings(
    entries: &mut [BodyEntry],
    embedder: Option<&dyn Embedder>,
    batch_size: usize,
    expected_dim: usize,
) -> Result<()> {
    let missing: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(id, entry)| entry.cached_emb.is_none().then_some(id))
        .collect();
    for batch in missing.chunks(batch_size) {
        let texts: Vec<&str> = batch.iter().map(|&id| entries[id].text.as_str()).collect();
        let vecs = embedder
            .ok_or_else(|| Error::InvalidArgument("embedding provider unavailable".into()))?
            .embed(&texts)?;
        assign_vectors(entries, batch, vecs, expected_dim)?;
    }
    Ok(())
}

fn assign_vectors(
    entries: &mut [BodyEntry],
    batch: &[usize],
    vecs: Vec<Vec<f32>>,
    expected_dim: usize,
) -> Result<()> {
    if vecs.len() != batch.len() {
        return Err(Error::backend_message(
            "Embedder returned mismatched embedding count",
        ));
    }
    for (&id, vec) in batch.iter().zip(vecs) {
        if vec.len() != expected_dim || vec.iter().any(|x| !x.is_finite()) {
            return Err(Error::InvalidArgument(
                "Embedder returned invalid dimension or non-finite vector".into(),
            ));
        }
        entries[id].cached_emb = Some(Rc::new(vec));
    }
    Ok(())
}

fn validate_object_request(req: &IndexObjectRequest<'_>) -> Result<()> {
    req.policy.validate()?;
    let total_bytes = req
        .exact_source_chunks
        .map(|chunks| chunks.iter().map(|c| c.len() as u64).sum::<u64>())
        .unwrap_or(req.payload.len() as u64);
    if total_bytes > req.policy.max_object_bytes {
        return Err(Error::InvalidArgument(
            "object payload exceeds policy max_object_bytes".into(),
        ));
    }
    Ok(())
}

fn take_source_chunk_hashes(source_chunks: Vec<SourceChunk<'_>>) -> Vec<String> {
    // Avoid `into_iter().map().collect()` in-place reuse leaving `SourceChunk`-sized slack capacity.
    let mut hashes = Vec::with_capacity(source_chunks.len());
    for chunk in source_chunks {
        hashes.push(chunk.blake3_hex);
    }
    hashes
}

pub(super) fn build_chunk_record(
    req: &IndexObjectRequest<'_>,
    derivation: DerivationFingerprint,
    source_chunk_hashes: Vec<String>,
    chunk_item_keys: Vec<(String, String)>,
) -> Result<DocChunkIndexRecord> {
    let record = DocChunkIndexRecord {
        derivation,
        committed: true,
        policy_id: req.policy.policy_id.clone(),
        bucket: req.bucket.to_owned(),
        object_key: req.object_key.to_owned(),
        source_etag: req.etag.map(str::to_owned),
        source_chunk_hashes,
        chunk_item_keys,
        updated_at_ms: req.now_ms,
    };
    // Validate the final record before either direct writes or backfill can
    // dispatch even the first delete. Encoding alone allocates no slab extent.
    encode_tagged_index(&record)?;
    Ok(record)
}

struct BodyKey(Rc<String>);

impl Borrow<str> for BodyKey {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
}

impl PartialEq for BodyKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

impl Eq for BodyKey {}

impl Hash for BodyKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.as_str().hash(state);
    }
}

#[derive(Clone, Copy)]
enum CacheState {
    Miss,
    Body,
    Vector,
}

impl CacheState {
    fn is_reused(self, requires_dense_emb: bool) -> bool {
        matches!(self, Self::Vector) || (!requires_dense_emb && matches!(self, Self::Body))
    }
}

struct BodyEntry {
    text: Rc<String>,
    chunk_hash: Rc<String>,
    cache: CacheState,
    cached_emb: Option<Rc<Vec<f32>>>,
}

struct BodyIndex {
    by_text: HashMap<BodyKey, usize>,
    entries: Vec<BodyEntry>,
    occurrence_ids: Vec<usize>,
}

fn plan_chunks<'src>(
    req: &IndexObjectRequest<'_>,
    source_chunks: &'src [SourceChunk<'_>],
    dense: Option<DerivationFingerprint>,
) -> (Vec<PlannedChunk<'src>>, BodyIndex) {
    let format = ContentFormat::detect(req.content_type, req.object_key);
    let mut planned = Vec::new();
    let mut body_index = BodyIndex {
        by_text: HashMap::new(),
        entries: Vec::new(),
        occurrence_ids: Vec::new(),
    };
    for src in source_chunks {
        let Some(text) = src.as_text() else {
            continue;
        };
        let src_hash = src.blake3_hex.as_str();
        let chunks = chunker::chunk_text(
            text,
            format,
            req.policy.chunk_tokens,
            req.policy.chunk_overlap,
        );
        if body_index.entries.is_empty() && !chunks.is_empty() {
            let cap = source_chunks.len();
            planned.reserve(cap);
            body_index.by_text.reserve(cap);
            body_index.entries.reserve(cap);
            body_index.occurrence_ids.reserve(cap);
        }
        for tc in chunks {
            let (id, text, chunk_hash) = match body_index.by_text.get(tc.text.as_str()) {
                Some(&id) => {
                    let entry = &body_index.entries[id];
                    (id, Rc::clone(&entry.text), Rc::clone(&entry.chunk_hash))
                }
                None => {
                    let text = Rc::new(tc.text);
                    // Bind dense rows to the same derivation even if a direct caller
                    // retries with an in-memory record from before a partial write.
                    let chunk_hash = Rc::new(match dense {
                        Some(proof) => blake3::keyed_hash(proof.as_bytes(), text.as_bytes())
                            .to_hex()
                            .to_string(),
                        None => diff::blake3_hex(text.as_bytes()),
                    });
                    let id = body_index.entries.len();
                    body_index.by_text.insert(BodyKey(Rc::clone(&text)), id);
                    body_index.entries.push(BodyEntry {
                        text: Rc::clone(&text),
                        chunk_hash: Rc::clone(&chunk_hash),
                        cache: CacheState::Miss,
                        cached_emb: None,
                    });
                    (id, text, chunk_hash)
                }
            };
            body_index.occurrence_ids.push(id);
            planned.push(PlannedChunk {
                text,
                chunk_hash,
                source_chunk_hash: src_hash,
                cached_emb: None,
            });
        }
    }
    (planned, body_index)
}

impl ResolvedRagTableAttrs {
    fn writes_body(&self) -> bool {
        !self
            .vec_attr_dim
            .as_ref()
            .is_some_and(|(attr, _)| attr == &self.body_attr)
    }

    fn payload_overrides(&self, attr: &str) -> bool {
        (self.writes_body() && attr == self.body_attr)
            || self.vec_attr_dim.as_ref().is_some_and(|(v, _)| v == attr)
    }
}

fn expected_item_attr_count(attrs: &ResolvedRagTableAttrs) -> usize {
    let writes_body = attrs.writes_body();
    let mut keys = [""; 6];
    let mut count = 0usize;
    let mut insert = |key: &'static str| {
        if !keys[..count].contains(&key) {
            keys[count] = key;
            count += 1;
        }
    };
    insert("bucket");
    insert("object_key");
    insert("policy_id");
    insert("chunk_index");
    insert("chunk_hash");
    insert("source_chunk_hash");

    let mut extra = 0usize;
    let dyn_keys: [Option<&str>; 4] = [
        Some(attrs.pk_attr.as_str()),
        Some(attrs.sk_attr.as_str()),
        writes_body.then_some(attrs.body_attr.as_str()),
        attrs.vec_attr_dim.as_ref().map(|(attr, _)| attr.as_str()),
    ];
    for (idx, key) in dyn_keys.into_iter().enumerate() {
        let Some(key) = key else { continue };
        if keys[..count].contains(&key) {
            continue;
        }
        if dyn_keys[..idx].contains(&Some(key)) {
            continue;
        }
        extra += 1;
    }
    count + extra
}

fn parse_chunk_slot(sk: &str, expected_keys: &[(String, String)]) -> Option<usize> {
    let idx = sk.strip_prefix("chunk#")?.parse::<usize>().ok()?;
    let (_, expected_sk) = expected_keys.get(idx)?;
    (expected_sk == sk).then_some(idx)
}

fn is_canonical_usize(raw: &str, expected: usize) -> bool {
    raw.bytes().all(|b| b.is_ascii_digit())
        && (raw.len() == 1 || !raw.starts_with('0'))
        && raw.parse::<usize>().ok() == Some(expected)
}

fn fast_path_matches_target(
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    pk: &str,
    planned: &[PlannedChunk<'_>],
    existing_items: &[Item],
) -> bool {
    if attrs.chunk_hash_proof != ChunkHashProof::Available {
        return false;
    }
    let Some(prev) = req.prev_record else {
        return false;
    };

    let expected_len = planned.len();
    if prev.chunk_item_keys.len() != expected_len || existing_items.len() != expected_len {
        return false;
    }
    if !prev
        .chunk_item_keys
        .iter()
        .enumerate()
        .all(|(idx, (rec_pk, rec_sk))| rec_pk == pk && *rec_sk == chunk_sort_key(idx))
    {
        return false;
    }

    let writes_body = attrs.writes_body();
    let expected_attr_count = expected_item_attr_count(attrs);

    let mut seen_slots = vec![false; expected_len];
    for item in existing_items {
        if item.len() != expected_attr_count {
            return false;
        }
        let Some(AttributeValue::S(sk)) = item.get(&attrs.sk_attr) else {
            return false;
        };
        let Some(idx) = parse_chunk_slot(sk, &prev.chunk_item_keys) else {
            return false;
        };
        if seen_slots[idx] {
            return false;
        }
        seen_slots[idx] = true;
        let expected = &planned[idx];
        if !attrs.payload_overrides(&attrs.pk_attr)
            && !matches!(item.get(&attrs.pk_attr), Some(AttributeValue::S(v)) if v == pk)
        {
            return false;
        }
        if !attrs.payload_overrides("chunk_index")
            && !matches!(
                item.get("chunk_index"),
                Some(AttributeValue::N(n)) if is_canonical_usize(n, idx)
            )
        {
            return false;
        }
        if writes_body
            && !matches!(item.get(&attrs.body_attr), Some(AttributeValue::S(body)) if body == &*expected.text)
        {
            return false;
        }
        if !verify_chunk_hash(item, attrs, &expected.chunk_hash) {
            return false;
        }
        if !attrs.payload_overrides("source_chunk_hash")
            && !matches!(item.get("source_chunk_hash"), Some(AttributeValue::S(h)) if h == expected.source_chunk_hash)
        {
            return false;
        }
        if let Some((vec_attr, dim)) = &attrs.vec_attr_dim
            && !matches!(
                item.get(vec_attr),
                Some(AttributeValue::V(v)) if v.len() == *dim && v.iter().all(|x| x.is_finite())
            )
        {
            return false;
        }
    }

    true
}

/// Verify that `item` carries independent `chunk_hash` proof for `expected_hash`.
///
/// Proof is only available when no resolved key, body, or vector attribute aliases `"chunk_hash"`.
fn verify_chunk_hash(item: &Item, attrs: &ResolvedRagTableAttrs, expected_hash: &str) -> bool {
    attrs.chunk_hash_proof == ChunkHashProof::Available
        && matches!(
            item.get("chunk_hash"),
            Some(AttributeValue::S(hash)) if hash == expected_hash
        )
}

fn index_existing_items(
    items: Vec<Item>,
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    body_index: &mut BodyIndex,
) -> BTreeMap<String, ExistingItem> {
    // A row may move to another slot after editing. Reuse a single deduplicated payload
    // template per exact planned text only when the row's source/policy identity and
    // independent chunk-hash proof both match the current request.
    let mut by_sk = BTreeMap::new();
    let vec_attr_dim = attrs.vec_attr_dim.as_ref();

    for item in items {
        let Some(AttributeValue::S(sk)) = item.get(&attrs.sk_attr) else {
            continue;
        };
        let sk = sk.clone();
        let matched_body = req
            .prev_record
            .and_then(|_| match item.get(&attrs.body_attr) {
                Some(AttributeValue::S(body)) => body_index
                    .by_text
                    .get(body.as_str())
                    .copied()
                    .filter(|&id| {
                        verify_chunk_hash(&item, attrs, &body_index.entries[id].chunk_hash)
                    }),
                _ => None,
            });
        let existing = ExistingItem::new(item, &attrs.body_attr, vec_attr_dim);
        if let Some(id) = matched_body {
            let entry = &mut body_index.entries[id];
            if entry.cached_emb.is_none() {
                if let Some(emb) = existing.emb.as_ref().filter(|v| {
                    vec_attr_dim
                        .is_some_and(|(_, dim)| v.len() == *dim && v.iter().all(|x| x.is_finite()))
                }) {
                    entry.cache = CacheState::Vector;
                    entry.cached_emb = Some(Rc::clone(emb));
                } else {
                    entry.cache = CacheState::Body;
                }
            }
        }
        by_sk.insert(sk, existing);
    }
    by_sk
}
