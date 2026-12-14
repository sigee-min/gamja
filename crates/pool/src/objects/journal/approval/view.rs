//! Snapshot-relative projection of acknowledged S3 versions.
use super::{Pool, describe};
use crate::{
    approval::slot_window::{
        LANES, SlotEntry, SlotWindow, lane_of, record_lane_reader, resolve_lane_cuts,
    },
    blob::NativeBlob,
};
use contracts::{
    shard::{ReadBody, ReadReply},
    slab::ExtentPtr,
};
use model::{
    DatasetId, Error, MAX_META_BYTES, MAX_OBJECT_KEY_BYTES, ObjectInfo, ObjectPage,
    ObjectReference, Result,
};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    io::Write,
    ops::Range,
    sync::Arc,
};
use volume::{
    Snapshot, Store,
    budget::MemoryLease,
    journal::{
        Record,
        approval::{Checkpoint, Decision, LaneCheckpoint, Payload},
    },
};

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

    pub(super) fn belongs_to(&self, pool: &Pool) -> bool {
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
            .get(&metadata::MetadataStore::retired_key(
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
        let (snapshot, (mut candidates, _memory)) = self.slots.snapshot_and_read(
            || (Vec::new(), None),
            |slots| {
                let matching = || {
                    slots.iter().enumerate().filter_map(|(slot, row)| {
                        row.as_ref()
                            .filter(|row| {
                                row.object.dataset_id != DatasetId::SYSTEM
                                    && only_dataset.is_none_or(|ds| row.object.dataset_id == ds)
                            })
                            .map(|row| (lane_of(slot), row))
                    })
                };
                let count = matching().count();
                if count == 0 {
                    return Ok((Vec::new(), None));
                }
                let memory = self
                    .store
                    .reserve_memory(count * size_of::<(usize, Arc<Installed>)>() + 128)?;
                let mut candidates = Vec::new();
                candidates.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted("S3 quota projection allocation failed".into())
                })?;
                for (lane, row) in matching() {
                    candidates.push((lane, row.clone()));
                }
                Ok((candidates, Some(memory)))
            },
        )?;
        if candidates.is_empty() {
            return Ok((snapshot, BTreeMap::new(), BTreeSet::new()));
        }
        let mut readers = [None; LANES];
        for &(lane, ref row) in &candidates {
            record_lane_reader(&mut readers, lane, row.reader, "S3")?;
        }
        let cuts = resolve_lane_cuts(&self.store, &snapshot, readers)?;
        candidates.retain(|(lane, row)| row.sequence > cuts[*lane]);
        if candidates.is_empty() {
            return Ok((snapshot, BTreeMap::new(), BTreeSet::new()));
        }
        candidates.sort_by(|(_, a), (_, b)| {
            a.object
                .dataset_id
                .cmp(&b.object.dataset_id)
                .then_with(|| a.object.key.cmp(&b.object.key))
                .then_with(|| b.order.cmp(&a.order))
        });
        candidates.dedup_by(|(_, later), (_, earlier)| {
            earlier.object.dataset_id == later.object.dataset_id
                && earlier.object.key == later.object.key
        });
        let mut deltas = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (_, row) in candidates {
            let dataset = row.object.dataset_id;
            if snapshot
                .get(&metadata::MetadataStore::retired_key(dataset))?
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
            .get(&metadata::MetadataStore::retired_key(dataset))?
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
            .get(&metadata::MetadataStore::retired_key(object.dataset_id))?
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
        let (snapshot, (mut candidates, _memory)) = self.slots.snapshot_and_read(
            || (Vec::new(), None),
            |slots| {
                let matching = || {
                    slots.iter().enumerate().filter_map(|(slot, row)| {
                        row.as_ref()
                            .filter(|row| {
                                row.object.dataset_id == dataset
                                    && row.object.key.starts_with(prefix)
                                    && after.is_none_or(|cursor| row.object.key.as_str() > cursor)
                            })
                            .map(|row| (lane_of(slot), row))
                    })
                };
                let count = matching().count();
                if count == 0 {
                    return Ok((Vec::new(), None));
                }
                let memory = self
                    .store
                    .reserve_memory(count * size_of::<(usize, Arc<Installed>)>() + 128)?;
                let mut candidates = Vec::new();
                candidates.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted("S3 list projection allocation failed".into())
                })?;
                for (lane, row) in matching() {
                    candidates.push((lane, row.clone()));
                }
                Ok((candidates, Some(memory)))
            },
        )?;
        if snapshot
            .get(&metadata::MetadataStore::retired_key(dataset))?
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
        let mut readers = [None; LANES];
        for &(lane, ref row) in &candidates {
            record_lane_reader(&mut readers, lane, row.reader, "S3")?;
        }
        let cuts = resolve_lane_cuts(&self.store, &snapshot, readers)?;
        candidates.retain(|(lane, row)| row.sequence > cuts[*lane]);
        if candidates.is_empty() {
            return Ok(cow_page);
        }
        candidates.sort_by(|(_, a), (_, b)| {
            a.object
                .key
                .cmp(&b.object.key)
                .then_with(|| b.order.cmp(&a.order))
        });
        candidates.dedup_by(|(_, later), (_, earlier)| earlier.object.key == later.object.key);
        let mut cow_iter = cow_page.objects.into_iter().peekable();
        let mut pending_iter = candidates
            .into_iter()
            .map(|(_, row)| row.object.clone())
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
