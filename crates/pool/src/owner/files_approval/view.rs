//! Bounded Files read projection and snapshot-relative checkpoint visibility.
use super::{Files, Pool, corrupt, dataset, range};
use crate::approval::slot_window::{
    LANES, SlotEntry, SlotWindow, WINDOW, lane_of, record_lane_reader, resolve_lane_cuts,
};
use contracts::files::FileAttributes;
use filesystem::{ApprovedBatch, ApprovedEdit, ApprovedView};
use model::{DatasetId, Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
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
    dataset: DatasetId,
    inode: u64,
    end: u64,
    order: u64,
    sequence: u64,
    incarnation: [u8; 16],
    reader: LaneCheckpoint,
    batch: ApprovedBatch,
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
    pub(super) store: Arc<Store>,
    slots: SlotWindow<Installed>,
}

impl View {
    pub fn new(store: Arc<Store>) -> Result<Self> {
        let slots = SlotWindow::new(store.clone(), "Files approval projection")?;
        Ok(Self { store, slots })
    }

    pub fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        let memory = reserve_range(&self.store)?;
        self.install(payload, record, decision, memory)
    }

    pub(super) fn install(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
        memory: MemoryLease,
    ) -> Result<()> {
        if !payload.belongs_to(&self.store) {
            return Err(corrupt());
        }
        let dataset = dataset(&decision)?;
        let (edit, hashes) = range::decode(record, decision.mutation, decision.epoch)?;
        let body = range::RangeBody::new(edit, &payload, hashes, memory)?;
        let inode = edit.inode;
        let end = edit.offset + u64::from(edit.bytes);
        let edit = ApprovedEdit::write(edit, Arc::new(body))?;
        let installed = Installed {
            dataset,
            inode,
            end,
            order: decision.order,
            sequence: record.sequence(),
            incarnation: payload.incarnation(),
            reader: payload.checkpoint_reader(),
            batch: Arc::new([edit]),
        };
        self.slots.insert(&payload, record, Arc::new(installed))
    }

    /// Enumerate the Files namespaces in the captured visible prefixes.
    pub(crate) fn checkpoint_datasets(
        &self,
        through: [u64; LANES],
    ) -> Result<[Option<DatasetId>; WINDOW]> {
        self.slots.read_slots(
            || [None; WINDOW],
            |slots| {
                let mut datasets = std::array::from_fn(|index| {
                    let record = slots[index].as_ref()?;
                    (record.sequence <= through[lane_of(index)]).then_some(record.dataset)
                });
                datasets.sort_unstable_by_key(|dataset| dataset.map(|dataset| dataset.0));
                Ok(datasets)
            },
        )
    }

    pub fn retire(&self, checkpoint: &Checkpoint) -> Result<()> {
        self.slots.retire(checkpoint)
    }

    pub fn has_pending_inode(&self, dataset: DatasetId, inode: u64) -> Result<bool> {
        self.slots
            .any(|row| row.dataset == dataset && row.inode == inode)
    }

    pub fn has_pending_dataset(&self, dataset: DatasetId) -> Result<bool> {
        self.slots.any(|row| row.dataset == dataset)
    }

    pub fn capture(
        &self,
        dataset: DatasetId,
        inode: u64,
    ) -> Result<(Snapshot, Option<ApprovedView>)> {
        self.capture_matching(dataset, |row| row.dataset == dataset && row.inode == inode)
    }

    pub fn capture_dataset(&self, dataset: DatasetId) -> Result<(Snapshot, Option<ApprovedView>)> {
        self.capture_matching(dataset, |row| row.dataset == dataset)
    }

    /// Snapshot-atomic `(snapshot, pending_edit_count)` for `FileSystem::live_epoch`.
    pub fn pending_dataset_count(&self, dataset: DatasetId) -> Result<(Snapshot, u64)> {
        let (snapshot, (readers, entries, len)) = self.slots.snapshot_and_read(
            || ([None; LANES], [(0usize, 0u64); WINDOW], 0usize),
            |slots| {
                let mut readers = [None; LANES];
                let mut entries = [(0usize, 0u64); WINDOW];
                let mut len = 0usize;
                for (slot, row) in slots.iter().enumerate() {
                    let Some(row) = row.as_ref().filter(|row| row.dataset == dataset) else {
                        continue;
                    };
                    let lane = lane_of(slot);
                    record_lane_reader(&mut readers, lane, row.reader, "Files")?;
                    entries[len] = (lane, row.sequence);
                    len += 1;
                }
                Ok((readers, entries, len))
            },
        )?;
        if len == 0
            || snapshot
                .get(&metadata::MetadataStore::retired_key(dataset))?
                .is_some()
        {
            return Ok((snapshot, 0));
        }
        let cuts = resolve_lane_cuts(&self.store, &snapshot, readers)?;
        let count = entries[..len]
            .iter()
            .filter(|&&(lane, sequence)| sequence > cuts[lane])
            .count() as u64;
        Ok((snapshot, count))
    }

    /// Snapshot-atomic pending file-size growth deltas per dataset for all uncheckpointed
    /// Files approval-journal entries (optionally filtered to `only_dataset`).
    pub(crate) fn capture_pending_dataset_deltas(
        &self,
        pool: &Pool,
        only_dataset: Option<DatasetId>,
    ) -> Result<(Snapshot, BTreeMap<DatasetId, i64>, BTreeSet<DatasetId>)> {
        if !Arc::ptr_eq(&self.store, &pool.store) {
            return Err(Error::Conflict(
                "Files view belongs to another Store".into(),
            ));
        }
        type Row = (usize, u64, DatasetId, u64, u64);
        let (snapshot, (readers, entries, len)) = self.slots.snapshot_and_read(
            || {
                (
                    [None; LANES],
                    [(0usize, 0u64, DatasetId(0), 0u64, 0u64); WINDOW],
                    0usize,
                )
            },
            |slots| {
                let mut readers = [None; LANES];
                let mut entries: [Row; WINDOW] = [(0, 0, DatasetId(0), 0, 0); WINDOW];
                let mut len = 0usize;
                for (slot, row) in slots.iter().enumerate() {
                    let Some(row) = row
                        .as_ref()
                        .filter(|row| only_dataset.is_none_or(|ds| row.dataset == ds))
                    else {
                        continue;
                    };
                    let lane = lane_of(slot);
                    record_lane_reader(&mut readers, lane, row.reader, "Files")?;
                    entries[len] = (lane, row.sequence, row.dataset, row.inode, row.end);
                    len += 1;
                }
                Ok((readers, entries, len))
            },
        )?;
        if len == 0 {
            return Ok((snapshot, BTreeMap::new(), BTreeSet::new()));
        }
        let cuts = resolve_lane_cuts(&self.store, &snapshot, readers)?;
        let mut max_end = BTreeMap::<(DatasetId, u64), u64>::new();
        let mut seen = BTreeSet::new();
        for &(lane, sequence, dataset, inode, end) in &entries[..len] {
            if sequence <= cuts[lane]
                || snapshot
                    .get(&metadata::MetadataStore::retired_key(dataset))?
                    .is_some()
            {
                continue;
            }
            seen.insert(dataset);
            max_end
                .entry((dataset, inode))
                .and_modify(|cur| *cur = (*cur).max(end))
                .or_insert(end);
        }
        let mut deltas = BTreeMap::new();
        for ((dataset, inode), end) in max_end {
            let base_size = match pool.filesystem_for_checkpoint(dataset) {
                Ok(files) => files
                    .live_file_size_at(&snapshot, inode)
                    .map_err(Error::from)?,
                Err(Error::NotFound) => None,
                Err(err) => return Err(err),
            };
            let Some(base_size) = base_size else { continue };
            let delta = contracts::ops::signed_usage_delta(base_size.max(end), base_size);
            let entry = deltas.entry(dataset).or_insert(0i64);
            *entry = entry.saturating_add(delta);
        }
        Ok((snapshot, deltas, seen))
    }

    fn capture_matching(
        &self,
        dataset: DatasetId,
        predicate: impl Fn(&Installed) -> bool,
    ) -> Result<(Snapshot, Option<ApprovedView>)> {
        type Batch = (usize, u64, u64, ApprovedBatch);
        let (snapshot, captured) = self.slots.snapshot_and_read(
            || None,
            |slots| {
                let matching = || {
                    slots.iter().enumerate().filter_map(|(slot, row)| {
                        row.as_ref()
                            .filter(|row| predicate(row))
                            .map(|row| (lane_of(slot), row))
                    })
                };
                let count = matching().count();
                if count == 0 {
                    return Ok(None);
                }
                let memory = self.store.reserve_memory(
                    count * (size_of::<Batch>() + size_of::<ApprovedBatch>()) + 128,
                )?;
                let mut pending = Vec::<Batch>::new();
                pending.try_reserve_exact(count).map_err(|_| exhausted())?;
                let mut readers = [None; LANES];
                for (lane, row) in matching() {
                    record_lane_reader(&mut readers, lane, row.reader, "Files")?;
                    pending.push((lane, row.sequence, row.order, row.batch.clone()));
                }
                Ok(Some((readers, pending, memory)))
            },
        )?;
        if snapshot
            .get(&metadata::MetadataStore::retired_key(dataset))?
            .is_some()
        {
            return Err(Error::NotFound);
        }
        let Some((readers, mut pending, mut memory)) = captured else {
            return Ok((snapshot, None));
        };
        let cuts = resolve_lane_cuts(&self.store, &snapshot, readers)?;
        // The durable root can advance before the retirement callback gets the
        // projection lock. Resolve cuts from this exact view before replaying inodes.
        pending.retain(|(lane, sequence, _, _)| *sequence > cuts[*lane]);
        pending.sort_unstable_by_key(|(_, _, order, _)| *order);
        let mut batches = Vec::new();
        batches
            .try_reserve_exact(pending.len())
            .map_err(|_| exhausted())?;
        batches.extend(pending.into_iter().map(|(_, _, _, batch)| batch));
        memory.resize(batches.capacity() * size_of::<ApprovedBatch>() + 128)?;
        Ok((snapshot, ApprovedView::budgeted(batches, memory)))
    }

    pub fn read(
        &self,
        files: &Files,
        inode: u64,
        offset: u64,
        output: &mut [u8],
        check: impl FnOnce(&FileAttributes) -> filesystem::model::Result<()>,
    ) -> Result<usize> {
        let (snapshot, pending) = self.capture(files.dataset_id(), inode)?;
        files
            .read_approved_at(snapshot, pending, inode, offset, output, check)
            .map_err(Error::from)
    }
}

pub(super) fn reserve_range(store: &Store) -> Result<MemoryLease> {
    store.reserve_memory(size_of::<range::RangeBody>() + size_of::<ApprovedEdit>() + 128)
}

fn exhausted() -> Error {
    Error::ResourceExhausted("Files approval projection allocation failed".into())
}
