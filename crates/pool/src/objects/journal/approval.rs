//! Bounded S3 PUT preparation, publication, typed checkpoint staging, and read projection.

use super::entry::{self, DESCRIPTOR_MEMORY, Entry, MUTATION_BYTES, encode_descriptor, key_hash};
use crate::{
    Pool,
    approval::{
        Footprint, ObjectKey, Resource,
        runtime::{EncodedDecision, PreparedPayload, PreparedWrite},
        slot_window::{
            ProjectedEntry, ProjectedKind, ProjectionWindow, is_dataset_retired,
            record_pending_usage_delta,
        },
    },
    blob::{MAX_SMALL_BYTES, NativeBlob, journal},
    storage::check_condition,
};
use bytes::Bytes;
use contracts::{
    s3_events::{S3EventPublicationSource, S3EventSeqGuard},
    shard::{ReadBody, ReadReply},
    slab::{ExtentPtr, StagedExtents},
};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, MAX_META_BYTES, MAX_OBJECT_KEY_BYTES, ObjectCommit,
    ObjectCondition, ObjectInfo, ObjectPage, ObjectReference, OperationId, PreparedReceipt, Result,
    cdc::{FastCdcParams, Sketch, slice_with_super_features},
};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    io::Write,
    ops::Range,
    sync::Arc,
};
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
        allow_system: bool,
    ) -> Result<Self> {
        if !allow_system && dataset == crate::SYSTEM_DATASET {
            return Err(Error::InvalidArgument(
                "dataset is reserved for protocol state".into(),
            ));
        }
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
            key: ObjectKey::new(&pool.store, key)?,
            condition,
            metadata,
            source,
            store: pool.store.id(),
            _memory: memory,
        })
    }

    pub(crate) fn footprint(&self) -> Footprint {
        Footprint::Single([Access {
            resource: Resource::Object(self.dataset.0, self.key.clone()),
            start: 0,
            end: 1,
            write: true,
        }])
    }

    /// Slice and write object chunks directly into `SlabFabric` before acquiring a proof lane.
    pub(crate) fn stage(self, pool: &Pool, body: &Bytes) -> Result<StagedPut> {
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
        let staging = StagedExtents::from_extents(Arc::clone(pool.blob.slab()), ptrs);
        Ok(StagedPut {
            target: self,
            content_hash,
            logical_bytes,
            staging,
        })
    }
}

pub(crate) struct StagedPut {
    target: PutTarget,
    content_hash: ChunkId,
    logical_bytes: u64,
    staging: StagedExtents,
}

/// Phase 1: check object condition and `validate_epoch` BEFORE deriving `operation_id`
/// at `survivor_offset` so rejected items never skew sibling sequence identities.
pub(crate) fn prepare_write(
    pool: &Pool,
    projection: &ProjectionWindow,
    publication: &BatchPublication<'_>,
    survivor_offset: usize,
    staged: StagedPut,
    validate_epoch: impl FnOnce() -> Result<u64>,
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
    let current = match head(projection, pool, target.dataset, key) {
        Ok(object) => Some(object),
        Err(Error::NotFound) => None,
        Err(error) => return Err(error),
    };
    check_condition(target.condition, current.as_ref())?;
    let prev_size = current.as_ref().map_or(0, |object| object.size);
    let generation = current
        .as_ref()
        .map_or(0, |object| object.generation)
        .checked_add(1)
        .ok_or_else(|| Error::Conflict("namespace generation exhausted".into()))?;
    drop(current);
    let delta = contracts::ops::signed_usage_delta(staged.logical_bytes, prev_size);
    if target.dataset != DatasetId::SYSTEM {
        volume::kv::check_guarded_u64_delta_preflight(
            &pool.store,
            &contracts::ops::quota_dataset_bytes_key(target.dataset),
            delta,
        )?;
    }
    let epoch = validate_epoch()?;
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
    let descriptor = encode_descriptor(&object, staged.staging.extents(), target.source.as_ref())?;
    let cost = checkpoint_cost(
        pool,
        &object,
        &receipt,
        staged.staging.extents().len(),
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
    let stored_bytes = crate::blob::stored_bytes(staged.staging.extents());
    Ok(PreparedWrite {
        epoch,
        encoded: EncodedDecision::from_slice(&encoded),
        payload: PreparedPayload::Put {
            descriptor: Bytes::from(descriptor),
            object: model::PutOutcome::Committed {
                info: object,
                stored_bytes,
            },
            staging: staged.staging,
            _memory: memory,
        },
    })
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
    let (object, source, ptrs) = entry::parse_descriptor(payload)?;
    namespace_growth(
        growth,
        object.key.len(),
        Some(object.application_metadata.len()),
        source.is_some(),
    );
    journal::checkpoint_growth(growth, ptrs.len(), 1);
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
    }
    growth.bounded(2 * namespace, 256 + MAX_META_BYTES, 1);
    growth.bounded(2 * namespace, 1, 1);
    growth.bounded(128, 128, 6);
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
        + journal::checkpoint_counter_cost(object.dataset_id)
        + WriteCost {
            operations: 4,
            bytes: 320,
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
        description.ptrs.len(),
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
            description.source.as_ref(),
            event_guards,
            |raw| {
                pool.blob
                    .checkpoint_extents_in(raw, receipt, &description.ptrs)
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
    if receipt.operation_id != OperationId(payload.operation_id_for(decision, 0)) {
        return Err(Error::corruption(
            "S3 approval operation differs from its lane",
        ));
    }
    Ok((entry, description))
}

pub(crate) struct Installed {
    pub(crate) object: ObjectInfo,
    ptrs: Vec<ExtentPtr>,
    _memory: MemoryLease,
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
        ptrs: description.ptrs,
        _memory: description.memory,
    }))
}

pub(crate) fn has_pending(projection: &ProjectionWindow) -> Result<bool> {
    projection.any(|row| matches!(row.kind, ProjectedKind::Object(_)))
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

/// Accumulate pending logical byte deltas per dataset from an already-captured snapshot.
pub(crate) fn accumulate_pending_dataset_deltas(
    pool: &Pool,
    snapshot: &Snapshot,
    rows: &[Arc<ProjectedEntry>],
    deltas: &mut BTreeMap<DatasetId, i64>,
    seen: &mut BTreeSet<DatasetId>,
) -> Result<()> {
    for row in latest_objects(rows) {
        let dataset = row.object.dataset_id;
        if is_dataset_retired(snapshot, dataset)? {
            continue;
        }
        seen.insert(dataset);
        let base_size =
            match pool
                .metadata
                .describe_at(snapshot.try_clone()?, dataset, &row.object.key)
            {
                Ok((obj, _, _)) => obj.receipt.logical_bytes,
                Err(Error::NotFound) => 0,
                Err(err) => return Err(err),
            };
        record_pending_usage_delta(deltas, dataset, row.object.size, base_size);
    }
    Ok(())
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
    let ObjectReference::Blob(receipt) = &row.object.reference else {
        return Err(Error::corruption("S3 projection has no Blob identity"));
    };
    if range.start == range.end {
        return Ok(());
    }
    let _work = blob.store().reserve_memory(model::cdc::MAX_BYTES + 4096)?;
    blob.read_journal(receipt, &row.ptrs, range, output)
}
