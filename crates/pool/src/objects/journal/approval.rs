//! Bounded S3 PUT preparation, publication, typed checkpoint staging, and read projection.

use super::entry::{self, DESCRIPTOR_MEMORY, Entry, MUTATION_BYTES, encode_descriptor, key_hash};
use crate::{
    Pool,
    approval::{
        Footprint, ObjectKey, Resource,
        runtime::{EncodedDecision, PreparedPayload, PreparedWrite, Reference},
        slot_window::{ProjectedEntry, ProjectedKind, ProjectionWindow, is_dataset_retired},
    },
    blob::{MAX_SMALL_BYTES, MaterializedGuard, NativeBlob, journal},
    storage::check_condition,
};
use bytes::Bytes;
use contracts::{
    s3_events::{S3EventPublicationSource, S3EventSeqGuard},
    shard::{ReadBody, ReadReply},
};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, MAX_META_BYTES, MAX_OBJECT_KEY_BYTES, ObjectCommit,
    ObjectCondition, ObjectInfo, ObjectPage, ObjectReference, OperationId, PreparedReceipt, Result,
    cdc::{FastCdcParams, Sketch, slice_with_super_features},
};
use std::{cmp::Ordering, io::Write, ops::Range, sync::Arc};
use volume::{
    Snapshot, Store, Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Access, BatchPublication, Decision, Payload},
    },
};

/// Validated S3 ingress target held between admission and chunk staging.
pub(crate) struct PutTarget {
    dataset: DatasetId,
    key: ObjectKey,
    condition: ObjectCondition,
    pub(crate) deleted: u64,
    pub(crate) clone_source: Option<Box<ObjectInfo>>,
    pub(crate) binding: Option<contracts::storage::RequestBinding>,
    metadata: Vec<u8>,
    source: Option<S3EventPublicationSource>,
    store: [u8; 16],
    _memory: MemoryLease,
}

impl PutTarget {
    pub(crate) fn new(
        pool: &Pool,
        dataset: DatasetId,
        key: String,
        condition: ObjectCondition,
        metadata: Vec<u8>,
    ) -> Result<Self> {
        contracts::validation::validate_object_key_len(&key)?;
        if pool.metadata.is_retired(dataset)? {
            return Err(Error::DatasetRetiring);
        }
        contracts::object_meta::validate_application_metadata(&metadata)?;
        let source = pool
            .object_storage(dataset)
            .metadata
            .s3_event_publication_source(dataset, &key)?;
        let source_bytes = source
            .as_ref()
            .map_or(0, |s| s.bucket.capacity() + s.principal.capacity());
        let memory = pool
            .store
            .reserve_memory(metadata.capacity() + source_bytes)?;
        Ok(Self {
            dataset,
            deleted: pool
                .object_storage(dataset)
                .metadata
                .removal_fence(dataset, &key)?
                .0,
            binding: None,
            clone_source: None,
            key: ObjectKey::new(&pool.store, key)?,
            condition,
            metadata,
            source,
            store: pool.store.id(),
            _memory: memory,
        })
    }

    pub(crate) fn footprint(&self) -> Footprint {
        let key = Access {
            resource: Resource::Object(self.dataset.0, self.key.clone()),
            start: 0,
            end: 1,
            write: true,
        };
        match self.binding {
            Some(b) => Footprint::two(
                key,
                Access {
                    resource: Resource::Publication(self.dataset.0, b.id.0),
                    start: 0,
                    end: 1,
                    write: true,
                },
            ),
            None => Footprint::Single([key]),
        }
    }

    fn finalize(&mut self, logical_bytes: u64, content_hash: ChunkId) -> Result<()> {
        if contracts::object_meta::active_metadata_finalizer() {
            let finalized = contracts::object_meta::finalize_metadata(
                &self.metadata,
                logical_bytes,
                content_hash,
            )?;
            self._memory.resize(
                self._memory
                    .bytes()
                    .saturating_sub(self.metadata.capacity())
                    .saturating_add(finalized.capacity()),
            )?;
            self.metadata = finalized;
        }
        Ok(())
    }

    pub(crate) fn staged_stream(
        mut self,
        pool: &Pool,
        stream: &journal::Stream,
    ) -> Result<StagedPut> {
        let content_hash = stream.stage.hash;
        let logical_bytes = stream.stage.logical;
        self.finalize(logical_bytes, content_hash)?;
        Ok(StagedPut {
            target: self,
            content_hash,
            logical_bytes,
            attempt: (logical_bytes != 0).then_some(stream.attempt),
            stored_bytes: stream.stored,
            staging: MaterializedGuard::new(Arc::clone(pool.blob.slab()), Vec::new()),
        })
    }

    /// Slice and write object chunks directly into `SlabFabric` before acquiring a proof lane.
    pub(crate) fn stage(mut self, pool: &Pool, body: &Bytes) -> Result<StagedPut> {
        if self.store != pool.store.id() {
            return Err(Error::Conflict(
                "object request belongs to another Store".into(),
            ));
        }
        let body_bytes = body.as_ref();
        if body_bytes.len() > MAX_SMALL_BYTES {
            return Err(Error::InvalidArgument(
                "atomic native input exceeds 1 MiB".into(),
            ));
        }
        let _active = pool.blob.enter()?;
        let mut slices: Vec<(&[u8], Sketch)> = Vec::new();
        slice_with_super_features(body_bytes, FastCdcParams::DEFAULT, |raw, sketch| {
            slices.push((raw, sketch));
            Ok(())
        })?;
        let content_hash = match slices.as_slice() {
            [(single, _)] if single.len() == body_bytes.len() => ChunkId::from_bytes(single),
            _ => ChunkId::from_bytes(body_bytes),
        };
        let logical_bytes = body_bytes.len() as u64;
        let ptrs = if slices.is_empty() {
            Vec::new()
        } else {
            pool.blob.slab().put_batch(&slices)?
        };
        let staging = MaterializedGuard::new(Arc::clone(pool.blob.slab()), ptrs);
        self.finalize(logical_bytes, content_hash)?;
        Ok(StagedPut {
            target: self,
            content_hash,
            logical_bytes,
            attempt: None,
            stored_bytes: crate::blob::stored_bytes(staging.ptrs()),
            staging,
        })
    }
}

pub(crate) struct StagedPut {
    target: PutTarget,
    content_hash: ChunkId,
    logical_bytes: u64,
    staging: MaterializedGuard,
    attempt: Option<OperationId>,
    stored_bytes: u64,
}

impl StagedPut {
    pub(crate) fn dataset(&self) -> model::DatasetId {
        self.target.dataset
    }

    /// Body bytes this decision can keep in memory while it waits.
    pub(crate) fn bytes(&self) -> usize {
        self.logical_bytes.min(crate::blob::MAX_SMALL_BYTES as u64) as usize
    }
}

/// Phase 1: check the object condition before deriving `operation_id`
/// at `survivor_offset` so rejected items never skew sibling sequence identities.
pub(crate) fn prepare_write(
    pool: &Pool,
    projection: &ProjectionWindow,
    publication: &BatchPublication<'_>,
    survivor_offset: usize,
    staged: StagedPut,
) -> Result<PreparedWrite> {
    let target = &staged.target;
    if !publication.belongs_to(&pool.store)
        || !projection.belongs_to(&pool.store)
        || target.store != pool.store.id()
    {
        return Err(Error::Conflict(
            "S3 request requires this Store's shared approval view".into(),
        ));
    }
    let key = target.key.as_str();
    if let Some(source) = &target.clone_source
        && head(projection, pool, target.dataset, &source.key)? != **source
    {
        return Err(Error::conflict("clone source version or receipt changed"));
    }
    if let Some(binding) = target.binding {
        if has_request(projection, target.dataset, binding.id)? {
            return Err(Error::conflict("publication already approved"));
        }
        pool.object_storage(target.dataset)
            .metadata
            .check_unpublished(target.dataset, binding.id)?;
    }
    let current = match head(projection, pool, target.dataset, key) {
        Ok(object) => Some(object),
        Err(Error::NotFound) => None,
        Err(error) => return Err(error),
    };
    check_condition(target.condition, current.as_ref())?;
    let prev_size = current.as_ref().map_or(0, |object| object.size);
    if target.deleted
        != pool
            .object_storage(target.dataset)
            .metadata
            .removal_fence(target.dataset, key)?
            .0
    {
        return Err(Error::conflict("key deleted during PUT"));
    }
    let generation = current
        .as_ref()
        .map_or(target.deleted, |object| object.generation)
        .checked_add(1)
        .ok_or_else(|| Error::Conflict("namespace generation exhausted".into()))?;
    drop(current);
    let usage = contracts::storage::Replacement::new(
        target.dataset,
        generation - 1,
        prev_size,
        staged.logical_bytes,
    )?;
    let epoch = 1;
    let receipt = PreparedReceipt {
        dataset_id: target.dataset,
        operation_id: OperationId(publication.operation_id(survivor_offset, 0)?),
        content_hash: staged.content_hash,
        logical_bytes: staged.logical_bytes,
    };
    let memory = pool.store.reserve_memory(DESCRIPTOR_MEMORY)?;
    let object = ObjectInfo::committed(
        ObjectCommit::applied(CommittedObject {
            dataset_id: target.dataset,
            key: key.to_owned(),
            generation,
            receipt: receipt.clone(),
        }),
        target.metadata.clone(),
    )?;
    let descriptor = encode_descriptor(
        &object,
        staged.staging.ptrs(),
        staged.attempt,
        target.binding,
        target.source.as_ref(),
    )?;
    let cost = checkpoint_cost(
        pool,
        &object,
        &receipt,
        staged.staging.ptrs().len(),
        target.source.as_ref(),
    )?;
    if !cost.fits(pool.store.limits().write_limit()) {
        return Err(volume::journal::approval::ApprovalJournal::request_unfit(
            "S3",
        ));
    }
    let mut encoded = [0; Decision::HEADER_BYTES + MUTATION_BYTES];
    encoded[Decision::HEADER_BYTES..].copy_from_slice(&Entry::mutation(
        key_hash(target.dataset, key),
        &descriptor,
    )?);
    let stored_bytes = staged.stored_bytes;
    Ok(PreparedWrite {
        epoch,
        encoded: EncodedDecision::from_slice(&encoded),
        payload: PreparedPayload::Storage {
            image: usage,
            admission: None,
            payload: Bytes::from(descriptor),
            reference: Reference::Immutable {
                object: Box::new(model::PutOutcome::Committed {
                    info: object,
                    stored_bytes,
                }),
                staging: staged.staging,
                _memory: memory,
            },
        },
    })
}

/// The body pointers an object publication record carries inline. A staged
/// object carries none: its manifest rows were their own records.
pub(crate) fn record_pointers(
    mutation: &[u8],
    payload: &[u8],
) -> Result<Vec<contracts::slab::ExtentPtr>> {
    if !mutation.starts_with(super::OBJ2_MAGIC) {
        return Ok(Vec::new());
    }
    Ok(entry::parse_descriptor(payload)?.2.ptrs)
}

pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(super::OBJ2_MAGIC)
}

pub(crate) fn checkpoint_growth(
    store: &Store,
    payload: &[u8],
    growth: &mut volume::tree::Growth,
) -> Result<()> {
    let _memory = store.reserve_memory(DESCRIPTOR_MEMORY)?;
    let (object, source, root) = entry::parse_descriptor(payload)?;
    namespace_growth(
        growth,
        object.key.len(),
        Some(object.application_metadata.len()),
        source.is_some(),
    );
    journal::checkpoint_growth(growth, root.ptrs.len(), 1);
    if root.binding.is_some() {
        growth.add(128, Some(49), 1);
    }
    if root.attempt.is_some() {
        journal::transfer_growth(growth);
    }
    Ok(())
}

/// Namespace and operation records, possible prior receipt, both history indexes,
/// registry, quota, watermark, timestamp and optional event with its sequence.
pub(crate) fn namespace_growth(
    growth: &mut volume::tree::Growth,
    key: usize,
    metadata: Option<usize>,
    event: bool,
) {
    let namespace = 128 + key;
    if let Some(meta) = metadata {
        growth.bounded(namespace, 256 + key + meta, 2);
    } else {
        growth.add(namespace, None, 1);
        growth.add(namespace, Some(41), 1);
    }
    growth.bounded(2 * namespace, 256 + MAX_META_BYTES, 1);
    growth.bounded(2 * namespace, 1, 1);
    growth.bounded(128, 128, 8);
    if event {
        growth.bounded(
            256,
            512 + key
                + contracts::s3_events::codec::MAX_SOURCE_BYTES
                + contracts::s3_events::codec::MAX_CONTENT_TYPE_BYTES,
            1,
        );
    }
}

fn checkpoint_cost(
    pool: &Pool,
    object: &ObjectInfo,
    receipt: &PreparedReceipt,
    ptr_count: usize,
    source: Option<&S3EventPublicationSource>,
) -> Result<WriteCost> {
    let (registry, object_cost) = pool
        .object_storage(object.dataset_id)
        .metadata
        .checkpoint_object_cost(object, source)?;
    Ok(registry
        + object_cost
        + journal::checkpoint_cost(receipt, ptr_count)
        + if ptr_count == 0 && object.size != 0 {
            WriteCost {
                operations: 5,
                bytes: 4 * crate::blob::keys::MANIFEST_PREFIX_BYTES
                    + 49
                    + crate::blob::gc::retired_key(receipt.dataset_id, receipt.operation_id).len(),
            }
        } else {
            WriteCost::default()
        }
        + WriteCost {
            operations: 6,
            bytes: 576,
        })
}

pub fn checkpoint<'store>(
    mut tx: Transaction<'store>,
    pool: &Pool,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
    event_guards: &mut Vec<S3EventSeqGuard>,
) -> Result<(Transaction<'store>, bool)> {
    if !payload.belongs_to(&pool.store) {
        return Err(Error::corruption(
            "S3 checkpoint received proof from another Store",
        ));
    }
    let (_, description) = describe(&pool.store, &payload, record, &decision)?;
    if crate::approval::dataset::drop_retired(&mut tx, description.object.dataset_id)? {
        return Ok((tx, true));
    }
    let ObjectReference::Blob(receipt) = &description.object.reference else {
        return Err(Error::corruption("S3 approval has no Blob receipt"));
    };
    let cost = checkpoint_cost(
        pool,
        &description.object,
        receipt,
        description.root.ptrs.len(),
        description.source.as_ref(),
    )?;
    if !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    pool.object_storage(description.object.dataset_id)
        .metadata
        .stage_native_object(
            tx,
            &description.object,
            description.root.binding,
            description.source.as_ref(),
            event_guards,
            |raw| {
                pool.blob.checkpoint_extents_in(
                    raw,
                    receipt,
                    &description.root.ptrs,
                    description.root.attempt,
                )
            },
        )
        .map(|tx| (tx, true))
}

fn describe(
    store: &Store,
    payload: &Payload<'_>,
    record: &Record,
    decision: &Decision<'_>,
) -> Result<(Entry, entry::Descriptor)> {
    let entry = Entry::decode_shared(record, decision.mutation)?;
    let description = entry.describe_with(store, |out| payload.read_part(0, out))?;
    let ObjectReference::Blob(receipt) = &description.object.reference else {
        return Err(Error::corruption("S3 approval has no Blob identity"));
    };
    if receipt.operation_id != OperationId(decision.logical_id()?.operation(0)) {
        return Err(Error::corruption(
            "S3 approval operation differs from its lane",
        ));
    }
    Ok((entry, description))
}

pub(crate) struct Installed {
    pub(crate) object: ObjectInfo,
    root: entry::Root,
    _memory: MemoryLease,
}

impl Installed {
    pub(crate) fn pending_body(
        &self,
    ) -> Result<(
        &PreparedReceipt,
        Option<OperationId>,
        &[contracts::slab::ExtentPtr],
    )> {
        let ObjectReference::Blob(receipt) = &self.object.reference else {
            return Err(Error::corruption("S3 projection has no Blob identity"));
        };
        Ok((receipt, self.root.attempt, &self.root.ptrs))
    }
}

fn check_pool(projection: &ProjectionWindow, pool: &Pool) -> Result<()> {
    if !projection.belongs_to(&pool.store) {
        return Err(Error::Conflict("S3 view belongs to another Store".into()));
    }
    Ok(())
}

pub(crate) fn decode(
    store: &Store,
    payload: &Payload<'_>,
    record: &Record,
    decision: &Decision<'_>,
) -> Result<Option<Installed>> {
    let (_, description) = describe(store, payload, record, decision)?;
    if store
        .get(&filesystem::metadata::MetadataStore::retired_key(
            description.object.dataset_id,
        ))?
        .is_some()
    {
        return Ok(None);
    }
    Ok(Some(Installed {
        object: description.object,
        root: description.root,
        _memory: description.memory,
    }))
}

pub(crate) fn has_request(
    projection: &ProjectionWindow,
    dataset: DatasetId,
    id: ChunkId,
) -> Result<bool> {
    projection.any(|row| matches!(&row.kind, ProjectedKind::Object(obj) if obj.object.dataset_id == dataset && obj.root.binding.is_some_and(|b| b.id == id)))
}

pub(crate) fn has_pending_key(
    projection: &ProjectionWindow,
    dataset: DatasetId,
    key: &str,
) -> Result<bool> {
    projection.any(|row| object_at(&row.kind, dataset, key).is_some())
}

pub(crate) fn object_at<'a>(
    kind: &'a ProjectedKind,
    dataset: DatasetId,
    key: &str,
) -> Option<&'a Arc<Installed>> {
    match kind {
        ProjectedKind::Object(row) if row.object.dataset_id == dataset && row.object.key == key => {
            Some(row)
        }
        _ => None,
    }
}

fn latest_objects(rows: &[Arc<ProjectedEntry>]) -> impl Iterator<Item = &Installed> {
    let mut objects: Vec<_> = rows
        .iter()
        .filter_map(|e| match &e.kind {
            ProjectedKind::Object(row) => Some((e.order, row.as_ref())),
            _ => None,
        })
        .collect();
    objects.sort_by(|(a_order, a), (b_order, b)| {
        (a.object.dataset_id, &a.object.key)
            .cmp(&(b.object.dataset_id, &b.object.key))
            .then_with(|| b_order.cmp(a_order))
    });
    objects.dedup_by(|(_, a), (_, b)| {
        a.object.dataset_id == b.object.dataset_id && a.object.key == b.object.key
    });
    objects.into_iter().map(|(_, row)| row)
}

fn describe_committed(
    pool: &Pool,
    snapshot: Snapshot,
    dataset: DatasetId,
    key: &str,
) -> Result<(ObjectInfo, model::PreparedReceipt, Snapshot)> {
    let (object, metadata, snapshot) = pool
        .object_storage(dataset)
        .metadata
        .describe_at(snapshot, dataset, key)?;
    let receipt = object.receipt.clone();
    Ok((ObjectInfo::from_blob(object, metadata)?, receipt, snapshot))
}

fn reference<'a>(kind: &'a ProjectedKind, object: &ObjectInfo) -> Option<&'a Arc<Installed>> {
    match kind {
        ProjectedKind::Object(row)
            if row.object.dataset_id == object.dataset_id
                && row.object.reference == object.reference =>
        {
            Some(row)
        }
        _ => None,
    }
}

pub(crate) fn is_pending_reference(
    projection: &ProjectionWindow,
    object: &ObjectInfo,
) -> Result<bool> {
    projection.pending_reference(|kind| reference(kind, object).is_some())
}

fn capture(
    projection: &ProjectionWindow,
    pool: &Pool,
    dataset: DatasetId,
    key: &str,
) -> Result<(Snapshot, Option<Arc<Installed>>)> {
    check_pool(projection, pool)?;
    projection.snapshot_pending_one(dataset, |kind| object_at(kind, dataset, key))
}

pub(crate) fn head(
    projection: &ProjectionWindow,
    pool: &Pool,
    dataset: DatasetId,
    key: &str,
) -> Result<ObjectInfo> {
    let (snapshot, selected) = capture(projection, pool, dataset, key)?;
    if let Some(row) = selected.as_deref() {
        return Ok(row.object.clone());
    }
    describe_committed(pool, snapshot, dataset, key).map(|(object, _, _)| object)
}

pub(crate) fn open_read(
    projection: &ProjectionWindow,
    pool: &Pool,
    dataset: DatasetId,
    key: &str,
) -> Result<ReadReply> {
    let (snapshot, selected) = capture(projection, pool, dataset, key)?;
    if let Some(row) = selected {
        if !matches!(row.object.reference, ObjectReference::Blob(_)) {
            return Err(Error::corruption("S3 projection has no Blob identity"));
        }
        let memory = projection.store().reserve_memory(
            row.object.key.capacity()
                + row.object.application_metadata.capacity()
                + size_of::<ObjectInfo>()
                + 1024,
        )?;
        let object = row.object.clone();
        let body: Box<dyn ReadBody> = Box::new(ApprovedReadBody {
            blob: pool.blob.clone(),
            entry: row,
            _head_memory: memory,
        });
        return Ok(ReadReply { object, body });
    }
    let mut memory = pool
        .store
        .reserve_memory(MAX_META_BYTES + 4 * MAX_OBJECT_KEY_BYTES)?;
    let (object, receipt, snapshot) = describe_committed(pool, snapshot, dataset, key)?;
    memory.resize(
        object.key.capacity()
            + object.application_metadata.capacity()
            + size_of::<ObjectInfo>()
            + 1024,
    )?;
    let body = pool.blob.pinned_body(snapshot, receipt, memory, true)?;
    Ok(ReadReply { object, body })
}

pub(crate) fn get_range(
    projection: &ProjectionWindow,
    pool: &Pool,
    object: &ObjectInfo,
    offset: u64,
    length: u64,
    output: &mut dyn Write,
) -> Result<()> {
    check_pool(projection, pool)?;
    let ObjectReference::Blob(receipt) = &object.reference else {
        return Err(Error::InvalidArgument(
            "object reference belongs to another backend".into(),
        ));
    };
    if object.dataset_id != receipt.dataset_id
        || object.size != receipt.logical_bytes
        || object.content_hash != Some(receipt.content_hash)
    {
        return Err(Error::Corruption("invalid object reference".into()));
    }
    let end = offset
        .checked_add(length)
        .filter(|&end| end <= object.size)
        .ok_or(Error::InvalidArgument("read range exceeds object".into()))?;
    let (snapshot, selected) =
        projection.snapshot_pending_one(object.dataset_id, |kind| reference(kind, object))?;
    if let Some(row) = selected.as_deref() {
        return read_installed(&pool.blob, row, offset..end, output);
    }
    pool.blob
        .read_range_at(&snapshot, receipt, offset, length, output)
}

pub(crate) fn list_objects(
    projection: &ProjectionWindow,
    pool: &Pool,
    dataset: DatasetId,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<ObjectPage> {
    check_pool(projection, pool)?;
    let (snapshot, candidates, _memory) = projection.snapshot_pending_entries(
        |entry| {
            matches!(&entry.kind, ProjectedKind::Object(row)
                if row.object.dataset_id == dataset && row.object.key.starts_with(prefix)
                    && after.is_none_or(|cursor| row.object.key.as_str() > cursor))
        },
        "S3 list",
    )?;
    if is_dataset_retired(&snapshot, dataset)? {
        return Ok(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        });
    }
    let cow_page = pool
        .object_storage(dataset)
        .metadata
        .list_objects_at(&snapshot, dataset, prefix, after, limit)?;
    if candidates.is_empty() {
        return Ok(cow_page);
    }
    let rows = latest_objects(&candidates);
    let mut cow_iter = cow_page.objects.into_iter().peekable();
    let mut pending_iter = rows.map(|row| row.object.clone()).peekable();
    let mut objects = Vec::with_capacity(limit);
    while objects.len() < limit {
        let next = match (cow_iter.peek(), pending_iter.peek()) {
            (Some(cow), Some(pending)) => match cow.key.cmp(&pending.key) {
                Ordering::Less => cow_iter.next(),
                Ordering::Greater => pending_iter.next(),
                Ordering::Equal => {
                    let _ = cow_iter.next();
                    pending_iter.next()
                }
            },
            (Some(_), None) => cow_iter.next(),
            (None, Some(_)) => pending_iter.next(),
            (None, None) => break,
        };
        if let Some(obj) = next {
            objects.push(obj);
        }
    }
    let has_more = cow_iter.peek().is_some()
        || pending_iter.peek().is_some()
        || cow_page.next_cursor.is_some();
    let next_cursor = if has_more {
        objects.last().map(|object| object.key.clone())
    } else {
        None
    };
    Ok(ObjectPage {
        objects,
        next_cursor,
    })
}

pub(crate) fn copy(
    projection: &ProjectionWindow,
    pool: &Pool,
    dataset: DatasetId,
    key: &str,
    output: &mut dyn Write,
) -> Result<ObjectInfo> {
    let (snapshot, selected) = capture(projection, pool, dataset, key)?;
    if let Some(row) = selected.as_deref() {
        read_installed(&pool.blob, row, 0..row.object.size, output)?;
        return Ok(row.object.clone());
    }
    let (object, receipt, snapshot) = describe_committed(pool, snapshot, dataset, key)?;
    pool.blob
        .read_range_at(&snapshot, &receipt, 0, receipt.logical_bytes, output)?;
    Ok(object)
}

struct ApprovedReadBody {
    blob: Arc<NativeBlob>,
    entry: Arc<Installed>,
    _head_memory: MemoryLease,
}

impl ReadBody for ApprovedReadBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let row = &self.entry;
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= row.object.size)
            .ok_or(Error::InvalidArgument("read range exceeds object".into()))?;
        read_installed(&self.blob, row, offset..end, output)
    }

    fn supports_frames(&self) -> bool {
        false
    }
}

fn read_installed(
    blob: &NativeBlob,
    row: &Installed,
    range: Range<u64>,
    output: &mut dyn Write,
) -> Result<()> {
    let (receipt, attempt, ptrs) = row.pending_body()?;
    if range.start == range.end {
        return Ok(());
    }
    let _work = blob.store().reserve_memory(model::cdc::MAX_BYTES + 4096)?;
    if let Some(attempt) = attempt {
        let snapshot = blob.store().snapshot()?;
        let mut body = receipt.clone();
        if snapshot
            .get(&crate::blob::keys::stage(
                body.dataset_id,
                body.operation_id,
            ))?
            .is_none()
        {
            body.operation_id = attempt;
        }
        return blob.read_range_at(
            &snapshot,
            &body,
            range.start,
            range.end - range.start,
            output,
        );
    }
    blob.read_journal(receipt, ptrs, range, output)
}
