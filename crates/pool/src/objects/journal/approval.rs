//! Bounded S3 PUT preparation, publication, typed checkpoint staging, and read projection.

use super::{
    entry::{self, DESCRIPTOR_MEMORY, Entry, MUTATION_BYTES, encode_descriptor, key_hash},
    validate_key,
};
use crate::{
    Pool,
    approval::{
        Footprint, ObjectKey, Resource,
        runtime::{EncodedDecision, PreparedPayload, PreparedWrite},
        slot_window::{SlotEntry, SlotWindow},
    },
    blob::{MAX_SMALL_BYTES, MaterializedGuard, NativeBlob, journal},
    storage::check_condition,
};
use bytes::Bytes;
use contracts::{
    s3_events::{S3EventPublicationSource, S3EventSeqGuard},
    shard::{ReadBody, ReadReply},
    slab::ExtentPtr,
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
        approval::{Access, BatchPublication, Checkpoint, Decision, LaneCheckpoint, Payload},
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
        validate_key(&key)?;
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
        let staging = MaterializedGuard::new(Arc::clone(pool.blob.slab()), ptrs);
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
    staging: MaterializedGuard,
}

/// Phase 1: check object condition and `validate_epoch` BEFORE deriving `operation_id`
/// at `survivor_offset` so rejected items never skew sibling sequence identities.
pub(crate) fn prepare_write(
    pool: &Pool,
    view: &View,
    publication: &BatchPublication<'_>,
    survivor_offset: usize,
    staged: StagedPut,
    validate_epoch: impl FnOnce() -> Result<u64>,
) -> Result<PreparedWrite> {
    let target = &staged.target;
    if !publication.belongs_to(&pool.store)
        || !view.belongs_to(pool)
        || target.store != pool.store.id()
    {
        return Err(Error::Conflict(
            "S3 request requires this Store's shared approval view".into(),
        ));
    }
    let key = target.key.as_str();
    let current = match view.head(pool, target.dataset, key) {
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
    let descriptor = encode_descriptor(&object, staged.staging.ptrs(), target.source.as_ref())?;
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
    let stored_bytes = crate::blob::stored_bytes(staged.staging.ptrs());
    Ok(PreparedWrite {
        epoch,
        encoded: EncodedDecision::from_slice(&encoded),
        payload: PreparedPayload::Put {
            descriptor,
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

struct Installed {
    incarnation: [u8; 16],
    sequence: u64,
    order: u64,
    reader: LaneCheckpoint,
    object: ObjectInfo,
    ptrs: Vec<ExtentPtr>,
    _memory: MemoryLease,
}

impl SlotEntry for Installed {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }
}

pub struct View {
    store: Arc<Store>,
    slots: SlotWindow<Installed>,
}

impl View {
    pub fn new(store: Arc<Store>) -> Result<Self> {
        let slots = SlotWindow::new(store.clone(), "S3 approval projection")?;
        Ok(Self { store, slots })
    }

    fn belongs_to(&self, pool: &Pool) -> bool {
        Arc::ptr_eq(&self.store, &pool.store)
    }

    pub fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        self.slots.check_payload(&payload)?;
        let (_, description) = describe(&self.store, &payload, record, &decision)?;
        if self
            .store
            .get(&filesystem::metadata::MetadataStore::retired_key(
                description.object.dataset_id,
            ))?
            .is_some()
        {
            return Ok(());
        }
        let row = Arc::new(Installed {
            incarnation: payload.incarnation(),
            sequence: record.sequence(),
            order: decision.order,
            reader: payload.checkpoint_reader(),
            object: description.object,
            ptrs: description.ptrs,
            _memory: description.memory,
        });
        self.slots.insert(&payload, record, row)
    }

    pub fn retire(&self, checkpoint: &Checkpoint) -> Result<()> {
        self.slots.retire(checkpoint)
    }

    pub(crate) fn has_pending(&self) -> Result<bool> {
        self.slots.any(|_| true)
    }

    pub(crate) fn has_pending_dataset(&self, dataset: DatasetId) -> Result<bool> {
        self.slots.any(|row| row.object.dataset_id == dataset)
    }

    pub fn has_pending_key(&self, dataset: DatasetId, key: &str) -> Result<bool> {
        self.slots
            .any(|row| row.object.dataset_id == dataset && row.object.key == key)
    }

    /// Snapshot-atomic pending logical byte deltas per dataset for all uncheckpointed
    /// approval-journal entries (optionally filtered to `only_dataset`).
    pub(crate) fn capture_pending_dataset_deltas(
        &self,
        pool: &Pool,
        only_dataset: Option<DatasetId>,
    ) -> Result<(Snapshot, BTreeMap<DatasetId, i64>, BTreeSet<DatasetId>)> {
        if !self.belongs_to(pool) {
            return Err(Error::Conflict("S3 view belongs to another Store".into()));
        }
        let (snapshot, mut candidates, _memory) = self.slots.snapshot_pending(
            |row| {
                row.object.dataset_id != DatasetId::SYSTEM
                    && only_dataset.is_none_or(|ds| row.object.dataset_id == ds)
            },
            |row| row.reader,
            "S3 quota",
        )?;
        if candidates.is_empty() {
            return Ok((snapshot, BTreeMap::new(), BTreeSet::new()));
        }
        candidates.sort_by(|a, b| {
            a.object
                .dataset_id
                .cmp(&b.object.dataset_id)
                .then_with(|| a.object.key.cmp(&b.object.key))
                .then_with(|| b.order.cmp(&a.order))
        });
        candidates.dedup_by(|later, earlier| {
            earlier.object.dataset_id == later.object.dataset_id
                && earlier.object.key == later.object.key
        });
        let mut deltas = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for row in candidates {
            let dataset = row.object.dataset_id;
            if snapshot
                .get(&filesystem::metadata::MetadataStore::retired_key(dataset))?
                .is_some()
            {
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
            let delta = contracts::ops::signed_usage_delta(row.object.size, base_size);
            let entry = deltas.entry(dataset).or_insert(0i64);
            *entry = entry.saturating_add(delta);
        }
        Ok((snapshot, deltas, seen))
    }

    pub fn is_pending_reference(&self, object: &ObjectInfo) -> Result<bool> {
        let (snapshot, row) = self.slots.read_slots(
            || (None, None),
            |slots| {
                let row = slots
                    .iter()
                    .flatten()
                    .find(|row| {
                        row.object.dataset_id == object.dataset_id
                            && row.object.reference == object.reference
                    })
                    .cloned();
                let snapshot = match &row {
                    Some(_) => Some(self.store.snapshot()?),
                    None => None,
                };
                Ok((snapshot, row))
            },
        )?;
        let Some(row) = row else {
            return Ok(false);
        };
        let snapshot = snapshot
            .ok_or_else(|| Error::Corruption("snapshot missing for pending reference".into()))?;
        Ok(row.sequence > row.reader.sequence(&self.store, &snapshot)?)
    }

    fn filter_pending(
        &self,
        snapshot: &Snapshot,
        selected: Option<Arc<Installed>>,
    ) -> Result<Option<Arc<Installed>>> {
        match selected {
            Some(row) if row.sequence <= row.reader.sequence(&self.store, snapshot)? => Ok(None),
            other => Ok(other),
        }
    }

    fn capture(
        &self,
        pool: &Pool,
        dataset: DatasetId,
        key: &str,
    ) -> Result<(Snapshot, Option<Arc<Installed>>)> {
        if !self.belongs_to(pool) {
            return Err(Error::Conflict("S3 view belongs to another Store".into()));
        }
        let (snapshot, selected) = self.slots.snapshot_and_read(
            || None,
            |slots| {
                Ok(slots
                    .iter()
                    .flatten()
                    .filter(|row| row.object.dataset_id == dataset && row.object.key == key)
                    .max_by_key(|row| row.order)
                    .cloned())
            },
        )?;
        if snapshot
            .get(&filesystem::metadata::MetadataStore::retired_key(dataset))?
            .is_some()
        {
            return Err(Error::NotFound);
        }
        let selected = self.filter_pending(&snapshot, selected)?;
        Ok((snapshot, selected))
    }

    pub fn head(&self, pool: &Pool, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let (snapshot, selected) = self.capture(pool, dataset, key)?;
        if let Some(row) = selected {
            return Ok(row.object.clone());
        }
        let (object, metadata, _) = pool
            .object_storage(dataset)
            .metadata
            .describe_at(snapshot, dataset, key)?;
        ObjectInfo::from_blob(object, metadata)
    }

    pub fn open_read(&self, pool: &Pool, dataset: DatasetId, key: &str) -> Result<ReadReply> {
        let (snapshot, selected) = self.capture(pool, dataset, key)?;
        if let Some(row) = selected {
            if !matches!(row.object.reference, ObjectReference::Blob(_)) {
                return Err(Error::corruption("S3 projection has no Blob identity"));
            }
            let retained = row.object.key.capacity()
                + row.object.application_metadata.capacity()
                + size_of::<ObjectInfo>()
                + 1024;
            let memory = self.store.reserve_memory(retained)?;
            let object = row.object.clone();
            let body: Box<dyn ReadBody> = Box::new(ApprovedReadBody {
                blob: pool.blob.clone(),
                row,
                _head_memory: memory,
            });
            return Ok(ReadReply { object, body });
        }
        let mut memory = pool
            .store
            .reserve_memory(MAX_META_BYTES + 4 * MAX_OBJECT_KEY_BYTES)?;
        let (object, metadata, snapshot) = pool
            .object_storage(dataset)
            .metadata
            .describe_at(snapshot, dataset, key)?;
        let object = ObjectInfo::from_blob(object, metadata)?;
        let retained = object.key.capacity()
            + object.application_metadata.capacity()
            + size_of::<ObjectInfo>()
            + 1024;
        memory.resize(retained)?;
        let ObjectReference::Blob(receipt) = &object.reference else {
            return Err(Error::Corruption(
                "native namespace is not Blob data".into(),
            ));
        };
        let body = pool
            .blob
            .pinned_body(snapshot, receipt.clone(), memory, true)?;
        Ok(ReadReply { object, body })
    }

    pub fn get_range(
        &self,
        pool: &Pool,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        if !self.belongs_to(pool) {
            return Err(Error::Conflict("S3 view belongs to another Store".into()));
        }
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
        let (snapshot, selected) = self.slots.snapshot_and_read(
            || None,
            |slots| {
                Ok(slots
                    .iter()
                    .flatten()
                    .find(|row| {
                        row.object.dataset_id == object.dataset_id
                            && row.object.reference == object.reference
                    })
                    .cloned())
            },
        )?;
        if snapshot
            .get(&filesystem::metadata::MetadataStore::retired_key(
                object.dataset_id,
            ))?
            .is_some()
        {
            return Err(Error::NotFound);
        }
        let selected = self.filter_pending(&snapshot, selected)?;
        if let Some(row) = selected {
            return read_installed(&pool.blob, &row, offset..end, output);
        }
        pool.blob
            .read_range_at(&snapshot, receipt, offset, length, output)
    }

    pub fn list_objects(
        &self,
        pool: &Pool,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        if !self.belongs_to(pool) {
            return Err(Error::Conflict("S3 view belongs to another Store".into()));
        }
        let (snapshot, mut candidates, _memory) = self.slots.snapshot_pending(
            |row| {
                row.object.dataset_id == dataset
                    && row.object.key.starts_with(prefix)
                    && after.is_none_or(|cursor| row.object.key.as_str() > cursor)
            },
            |row| row.reader,
            "S3 list",
        )?;
        if snapshot
            .get(&filesystem::metadata::MetadataStore::retired_key(dataset))?
            .is_some()
        {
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
        candidates.sort_by(|a, b| {
            a.object
                .key
                .cmp(&b.object.key)
                .then_with(|| b.order.cmp(&a.order))
        });
        candidates.dedup_by(|later, earlier| earlier.object.key == later.object.key);
        let mut cow_iter = cow_page.objects.into_iter().peekable();
        let mut pending_iter = candidates
            .into_iter()
            .map(|row| row.object.clone())
            .peekable();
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

    pub fn copy(
        &self,
        pool: &Pool,
        dataset: DatasetId,
        key: &str,
        output: &mut dyn Write,
    ) -> Result<ObjectInfo> {
        let (snapshot, selected) = self.capture(pool, dataset, key)?;
        if let Some(row) = selected {
            read_installed(&pool.blob, &row, 0..row.object.size, output)?;
            return Ok(row.object.clone());
        }
        let (object, metadata, snapshot) = pool
            .object_storage(dataset)
            .metadata
            .describe_at(snapshot, dataset, key)?;
        pool.blob.read_range_at(
            &snapshot,
            &object.receipt,
            0,
            object.receipt.logical_bytes,
            output,
        )?;
        ObjectInfo::from_blob(object, metadata)
    }
}

struct ApprovedReadBody {
    blob: Arc<NativeBlob>,
    row: Arc<Installed>,
    _head_memory: MemoryLease,
}

impl ReadBody for ApprovedReadBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= self.row.object.size)
            .ok_or(Error::InvalidArgument("read range exceeds object".into()))?;
        read_installed(&self.blob, &self.row, offset..end, output)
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
