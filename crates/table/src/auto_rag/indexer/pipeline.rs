#![forbid(unsafe_code)]
//! Incremental chunk planning, diffing, cache reuse, and embedding population for [`AutoRagIndexer`].

use super::{
    AutoRagIndexer, Embedder, IndexObjectRequest, IndexedObjectOutcome, PlannedChunk,
    batch::{ExistingItem, build_chunk_write_ops, fold_owned_items},
    object_partition_key,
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
    cell::OnceCell,
    collections::{BTreeMap, HashMap},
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
        let (mut planned, mut body_index) = plan_chunks(
            &req,
            &source_chunks,
            attrs.vec_attr_dim.as_ref().map(|_| derivation),
        );
        let mut fast_path = FastPathTracker::new(&req, &attrs, &pk, &source_chunks, &planned);
        let mut by_sk = BTreeMap::new();
        fold_owned_items(
            self.target,
            schema,
            &pk,
            req.policy,
            req.bucket,
            req.object_key,
            |mut item| {
                if let Some(mut fp) = fast_path.take() {
                    if fp.observe(&mut item, &attrs, &pk, &planned) {
                        fast_path = Some(fp);
                        return;
                    }
                    fp.drain_into(&planned, &mut body_index, &mut by_sk);
                }
                index_existing_item(item, &req, &attrs, &mut body_index, &mut by_sk);
            },
        )?;
        let (ops, chunk_item_keys, indexed_chunks, skipped_unchanged_chunks) = if let Some(ref fp) =
            fast_path
            && fp.is_complete(planned.len())
        {
            let prev = fp.prev;
            let skipped = planned.len() as u64;
            drop((fast_path, body_index, planned));
            (Vec::new(), prev.chunk_item_keys.clone(), 0, skipped)
        } else {
            if let Some(fp) = fast_path {
                fp.drain_into(&planned, &mut body_index, &mut by_sk);
            }
            drop(body_index.by_text);
            if let Some((_, expected_dim)) = &attrs.vec_attr_dim {
                populate_missing_embeddings(
                    &body_index.entries,
                    self.embedder,
                    self.embed_batch_size,
                    *expected_dim,
                )?;
            }
            let requires_dense_emb = attrs.vec_attr_dim.is_some();
            let mut skipped = 0u64;
            for (chunk, body_id) in planned.iter_mut().zip(body_index.occurrence_ids) {
                let entry = &body_index.entries[body_id];
                if entry.cache.is_reused(requires_dense_emb) {
                    skipped += 1;
                }
                chunk.cached_emb = entry.cached_emb.get().cloned();
            }
            // Release index Rc clones so build_chunk_write_ops can move unique payloads in place.
            drop(body_index.entries);
            let (ops, keys, indexed) = build_chunk_write_ops(&req, &attrs, &pk, planned, by_sk);
            (ops, keys, indexed, skipped)
        };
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

/// Embed each uncached distinct body in first-occurrence order using one reused batch.
fn populate_missing_embeddings(
    entries: &[BodyEntry],
    embedder: Option<&dyn Embedder>,
    batch_size: usize,
    expected_dim: usize,
) -> Result<()> {
    let it = entries.iter().enumerate();
    let mut missing = it.filter(|(_, e)| e.cached_emb.get().is_none()).peekable();
    if missing.peek().is_none() {
        return Ok(());
    }
    let emb =
        embedder.ok_or_else(|| Error::InvalidArgument("embedding provider unavailable".into()))?;
    let cap = batch_size.min(entries.len());
    let (mut batch, mut texts) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
    loop {
        batch.clear();
        texts.clear();
        for (id, e) in missing.by_ref().take(batch_size) {
            batch.push(id);
            texts.push(e.text.as_str());
        }
        if batch.is_empty() {
            return Ok(());
        }
        assign_vectors(entries, &batch, emb.embed(&texts)?, expected_dim)?;
    }
}

fn assign_vectors(
    entries: &[BodyEntry],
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
        let _ = entries[id].cached_emb.set(Rc::new(vec));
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
    cached_emb: OnceCell<Rc<Vec<f32>>>,
}

/// Allows probing `HashMap<BodyKey, usize>` with `&str` while sharing `Rc<String>` with
/// `PlannedChunk::text` (`Rc<String>` does not implement `Borrow<str>`).
#[derive(PartialEq, Eq, Hash)]
struct BodyKey(Rc<String>);

impl std::borrow::Borrow<str> for BodyKey {
    fn borrow(&self) -> &str {
        self.0.as_str()
    }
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
        chunker::for_each_chunk(
            text,
            format,
            req.policy.chunk_tokens,
            req.policy.chunk_overlap,
            |_, slice, _, _| {
                if body_index.entries.is_empty() {
                    let cap = source_chunks.len();
                    planned.reserve(cap);
                    body_index.occurrence_ids.reserve(cap);
                }
                let (id, text, chunk_hash) = match body_index.by_text.get(slice) {
                    Some(&id) => {
                        let entry = &body_index.entries[id];
                        (id, Rc::clone(&entry.text), Rc::clone(&entry.chunk_hash))
                    }
                    None => {
                        let text = Rc::new(slice.to_owned());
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
                            cached_emb: OnceCell::new(),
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
            },
        );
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

pub(super) fn is_canonical_usize(raw: &str, expected: usize, min_width: usize) -> bool {
    raw.bytes().all(|b| b.is_ascii_digit())
        && raw.len() >= min_width
        && (raw.len() == min_width || !raw.starts_with('0'))
        && raw.parse::<usize>().ok() == Some(expected)
}

struct FastPathTracker<'a> {
    prev: &'a DocChunkIndexRecord,
    expected_attr_count: usize,
    writes_body: bool,
    seen_slots: Vec<bool>,
    seen_count: usize,
    vectors: Option<Vec<(usize, Vec<f32>)>>,
}

impl<'a> FastPathTracker<'a> {
    fn new(
        req: &IndexObjectRequest<'a>,
        attrs: &ResolvedRagTableAttrs,
        pk: &str,
        source_chunks: &[SourceChunk<'_>],
        planned: &[PlannedChunk<'_>],
    ) -> Option<Self> {
        if attrs.chunk_hash_proof != ChunkHashProof::Available {
            return None;
        }
        let prev = req.prev_record?;
        if !diff::digests_match(&prev.source_chunk_hashes, source_chunks) {
            return None;
        }
        let expected_len = planned.len();
        if prev.chunk_item_keys.len() != expected_len {
            return None;
        }
        if !prev
            .chunk_item_keys
            .iter()
            .enumerate()
            .all(|(idx, (rec_pk, rec_sk))| {
                rec_pk == pk
                    && rec_sk
                        .strip_prefix("chunk#")
                        .is_some_and(|raw| is_canonical_usize(raw, idx, 6))
            })
        {
            return None;
        }
        Some(Self {
            prev,
            expected_attr_count: expected_item_attr_count(attrs),
            writes_body: attrs.writes_body(),
            seen_slots: vec![false; expected_len],
            seen_count: 0,
            vectors: attrs
                .vec_attr_dim
                .as_ref()
                .map(|_| Vec::with_capacity(expected_len)),
        })
    }

    fn is_complete(&self, expected_len: usize) -> bool {
        self.seen_count == expected_len
    }

    fn observe(
        &mut self,
        item: &mut Item,
        attrs: &ResolvedRagTableAttrs,
        pk: &str,
        planned: &[PlannedChunk<'_>],
    ) -> bool {
        if self.seen_count == planned.len() || item.len() != self.expected_attr_count {
            return false;
        }
        let Some(AttributeValue::S(sk)) = item.get(&attrs.sk_attr) else {
            return false;
        };
        let Some(idx) = parse_chunk_slot(sk, &self.prev.chunk_item_keys) else {
            return false;
        };
        if self.seen_slots[idx] {
            return false;
        }
        let expected = &planned[idx];
        if !attrs.payload_overrides(&attrs.pk_attr)
            && !matches!(item.get(&attrs.pk_attr), Some(AttributeValue::S(v)) if v == pk)
        {
            return false;
        }
        if !attrs.payload_overrides("chunk_index")
            && !matches!(
                item.get("chunk_index"),
                Some(AttributeValue::N(n)) if is_canonical_usize(n, idx, 1)
            )
        {
            return false;
        }
        if self.writes_body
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
        self.seen_slots[idx] = true;
        self.seen_count += 1;
        if let (Some((vec_attr, _)), Some(vectors)) = (&attrs.vec_attr_dim, &mut self.vectors)
            && let Some(AttributeValue::V(v)) = item.remove(vec_attr)
        {
            vectors.push((idx, v));
        }
        true
    }

    fn drain_into(
        self,
        planned: &[PlannedChunk<'_>],
        body_index: &mut BodyIndex,
        by_sk: &mut BTreeMap<String, ExistingItem>,
    ) {
        let sparse = self.vectors.is_none().then_some(self.seen_slots);
        let vectors = self
            .vectors
            .into_iter()
            .flatten()
            .map(|(i, v)| (i, Some(v)));
        let sparse = sparse
            .into_iter()
            .flatten()
            .enumerate()
            .filter_map(|(i, seen)| seen.then_some((i, None)));
        for (idx, emb) in vectors.chain(sparse) {
            let sk = self.prev.chunk_item_keys[idx].1.clone();
            let chunk = &planned[idx];
            let emb = emb.map(Rc::new);
            let body = self.writes_body.then(|| {
                let valid = emb.is_some();
                record_cached_body(
                    &mut body_index.entries[body_index.occurrence_ids[idx]],
                    emb.as_ref(),
                    valid,
                );
                Rc::clone(&chunk.text)
            });
            by_sk.insert(
                sk,
                ExistingItem {
                    fields: Item::new(),
                    body,
                    emb,
                },
            );
        }
    }
}

fn record_cached_body(entry: &mut BodyEntry, emb: Option<&Rc<Vec<f32>>>, valid_emb: bool) {
    if entry.cached_emb.get().is_none() {
        if let (true, Some(emb)) = (valid_emb, emb) {
            entry.cache = CacheState::Vector;
            let _ = entry.cached_emb.set(Rc::clone(emb));
        } else {
            entry.cache = CacheState::Body;
        }
    }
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

fn index_existing_item(
    item: Item,
    req: &IndexObjectRequest<'_>,
    attrs: &ResolvedRagTableAttrs,
    body_index: &mut BodyIndex,
    by_sk: &mut BTreeMap<String, ExistingItem>,
) {
    // A row may move to another slot after editing. Reuse a single deduplicated payload
    // template per exact planned text only when the row's source/policy identity and
    // independent chunk-hash proof both match the current request.
    let Some(AttributeValue::S(sk)) = item.get(&attrs.sk_attr) else {
        return;
    };
    let sk = sk.clone();
    let vec_attr_dim = attrs.vec_attr_dim.as_ref();
    let matched_body = req
        .prev_record
        .and_then(|_| match item.get(&attrs.body_attr) {
            Some(AttributeValue::S(body)) => body_index
                .by_text
                .get(body.as_str())
                .copied()
                .filter(|&id| verify_chunk_hash(&item, attrs, &body_index.entries[id].chunk_hash)),
            _ => None,
        });
    let existing = ExistingItem::new(item, &attrs.body_attr, vec_attr_dim);
    if let Some(id) = matched_body {
        let valid_emb = existing.emb.as_deref().is_some_and(|v| {
            vec_attr_dim.is_some_and(|(_, dim)| v.len() == *dim && v.iter().all(|x| x.is_finite()))
        });
        record_cached_body(
            &mut body_index.entries[id],
            existing.emb.as_ref(),
            valid_emb,
        );
    }
    by_sk.insert(sk, existing);
}
