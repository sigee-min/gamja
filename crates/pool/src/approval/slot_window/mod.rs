//! Fixed-table allocation-free bounded approval projection window with
//! upfront `MemoryLease` accounting, 128-bit occupancy bitmap, and seqlock readers.

mod window;

pub(crate) use window::{LANES, SlotEntry, SlotWindow, WINDOW, lane_of};

use crate::{approval::object_merge, block, files_approval, object_approval};
use model::{DatasetId, Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use volume::{Snapshot, Store, budget::MemoryLease, journal::approval::LaneCheckpoint};

/// Unified projected entry stored in the Pool's single bounded approval [`SlotWindow`].
pub(crate) struct ProjectedEntry {
    pub(crate) incarnation: [u8; 16],
    pub(crate) sequence: u64,
    pub(crate) reader: LaneCheckpoint,
    pub(crate) kind: ProjectedKind,
}

pub(crate) enum ProjectedKind {
    Block(Box<block::approval::Entry>),
    Files(files_approval::Installed),
    Object(Box<object_approval::Installed>),
    Merge(Box<object_merge::Installed>),
}

impl SlotEntry for ProjectedEntry {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }
}

impl ProjectedEntry {
    pub(crate) fn new(
        incarnation: [u8; 16],
        sequence: u64,
        reader: LaneCheckpoint,
        kind: ProjectedKind,
    ) -> Self {
        Self {
            incarnation,
            sequence,
            reader,
            kind,
        }
    }

    pub(crate) fn is_pending_at(&self, store: &Store, snapshot: &Snapshot) -> Result<bool> {
        Ok(self.sequence > self.reader.sequence(store, snapshot)?)
    }

    pub(crate) fn as_block(&self) -> Option<&block::approval::Entry> {
        match &self.kind {
            ProjectedKind::Block(entry) => Some(entry),
            _ => None,
        }
    }

    pub(crate) fn as_files(&self) -> Option<&files_approval::Installed> {
        match &self.kind {
            ProjectedKind::Files(row) => Some(row),
            _ => None,
        }
    }

    pub(crate) fn as_object(&self) -> Option<&object_approval::Installed> {
        match &self.kind {
            ProjectedKind::Object(row) => Some(row),
            _ => None,
        }
    }

    pub(crate) fn as_merge(&self) -> Option<&object_merge::Installed> {
        match &self.kind {
            ProjectedKind::Merge(row) => Some(row),
            _ => None,
        }
    }
}

pub(crate) type ProjectionWindow = SlotWindow<ProjectedEntry>;

pub(crate) fn is_dataset_retired(snapshot: &Snapshot, dataset: DatasetId) -> Result<bool> {
    Ok(snapshot
        .get(&filesystem::metadata::MetadataStore::retired_key(dataset))?
        .is_some())
}

pub(crate) fn record_pending_usage_delta(
    deltas: &mut BTreeMap<DatasetId, i64>,
    dataset: DatasetId,
    new_bytes: u64,
    base_bytes: u64,
) {
    let delta = contracts::ops::signed_usage_delta(new_bytes, base_bytes);
    let entry = deltas.entry(dataset).or_insert(0i64);
    *entry = entry.saturating_add(delta);
}

pub(crate) struct PendingDataset {
    pub(crate) snapshot: Snapshot,
    pub(crate) retired: bool,
    pub(crate) rows: Vec<Arc<ProjectedEntry>>,
    pub(crate) memory: Option<MemoryLease>,
}

impl ProjectionWindow {
    /// Return the first occupied slot matching `predicate` under a consistent seqlock read.
    pub(crate) fn find_slot(
        &self,
        mut predicate: impl FnMut(&ProjectedEntry) -> bool,
    ) -> Result<Option<Arc<ProjectedEntry>>> {
        self.read_slots(
            || None,
            |slots| Ok(slots.iter().flatten().find(|row| predicate(row)).cloned()),
        )
    }

    /// Capture a `Store` snapshot linearized with a single selected slot for `dataset`,
    /// failing with `NotFound` if `dataset` is retired and dropping entries already
    /// covered by the snapshot's lane checkpoint cut.
    pub(crate) fn snapshot_pending_one(
        &self,
        dataset: DatasetId,
        select: impl FnOnce(&[Option<Arc<ProjectedEntry>>]) -> Option<Arc<ProjectedEntry>>,
    ) -> Result<(Snapshot, Option<Arc<ProjectedEntry>>)> {
        let (snapshot, selected) = self.snapshot_and_read(|| None, |slots| Ok(select(slots)))?;
        if is_dataset_retired(&snapshot, dataset)? {
            return Err(Error::NotFound);
        }
        let pending = match selected {
            Some(entry) if entry.is_pending_at(self.store(), &snapshot)? => Some(entry),
            _ => None,
        };
        Ok((snapshot, pending))
    }

    /// Capture a `Store` snapshot and all matching projected entries strictly above
    /// that snapshot's persisted lane checkpoint cuts.
    pub(crate) fn snapshot_pending_entries(
        &self,
        predicate: impl Fn(&ProjectedEntry) -> bool,
        label: &str,
    ) -> Result<(Snapshot, Vec<Arc<ProjectedEntry>>, Option<MemoryLease>)> {
        let (snapshot, (mut candidates, memory)) = self.snapshot_and_read(
            || (Vec::new(), None),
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
                    return Ok((Vec::new(), None));
                }
                let memory = self
                    .store()
                    .reserve_memory(count * size_of::<(usize, Arc<ProjectedEntry>)>() + 128)?;
                let mut candidates = Vec::new();
                candidates.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted(format!("{label} projection allocation failed").into())
                })?;
                for (lane, row) in matching() {
                    candidates.push((lane, row.clone()));
                }
                Ok((candidates, Some(memory)))
            },
        )?;
        if candidates.is_empty() {
            return Ok((snapshot, Vec::new(), None));
        }
        let mut readers: [Option<LaneCheckpoint>; LANES] = [None; LANES];
        for &(lane, ref row) in &candidates {
            let slot = readers.get_mut(lane).ok_or_else(|| {
                Error::Corruption(format!("{label} lane is outside projection window").into())
            })?;
            if slot.is_some_and(|existing| existing != row.reader) {
                return Err(Error::Corruption(
                    format!("{label} lane checkpoint reader mismatch").into(),
                ));
            }
            *slot = Some(row.reader);
        }
        let mut cuts = [0u64; LANES];
        for (cut, reader) in cuts.iter_mut().zip(readers) {
            if let Some(reader) = reader {
                *cut = reader.sequence(self.store(), &snapshot)?;
            }
        }
        candidates.retain(|(lane, row)| row.sequence > cuts[*lane]);
        let rows = candidates.into_iter().map(|(_, row)| row).collect();
        Ok((snapshot, rows, memory))
    }

    /// Capture a `Store` snapshot, retirement flag, and all pending projected entries for `dataset`.
    pub(crate) fn snapshot_dataset_entries(
        &self,
        dataset: DatasetId,
        predicate: impl Fn(&ProjectedEntry) -> bool,
        label: &str,
    ) -> Result<PendingDataset> {
        let (snapshot, rows, memory) = self.snapshot_pending_entries(predicate, label)?;
        let retired = is_dataset_retired(&snapshot, dataset)?;
        Ok(PendingDataset {
            snapshot,
            retired,
            rows,
            memory,
        })
    }

    /// Project occupied slots whose lane sequence is at or below `through` into a stack array.
    pub(crate) fn pending_through<R: Copy>(
        &self,
        through: [u64; LANES],
        mut map: impl FnMut(&ProjectedEntry) -> Option<R>,
    ) -> Result<[Option<R>; WINDOW]> {
        self.read_slots(
            || [None; WINDOW],
            |slots| {
                Ok(std::array::from_fn(|index| {
                    let record = slots[index].as_ref()?;
                    (record.sequence <= through[lane_of(index)])
                        .then(|| map(record))
                        .flatten()
                }))
            },
        )
    }
}
