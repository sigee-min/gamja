//! Fixed-table allocation-free bounded approval projection window with
//! upfront `MemoryLease` accounting, 128-bit occupancy bitmap, and seqlock readers.

mod window;

pub(crate) use window::{LANES, ProjectionWindow, lane_of};

use crate::{approval::object_merge, block, object_approval};
use model::{DatasetId, Error, Result};
use std::sync::Arc;
use volume::{
    Snapshot, Store,
    budget::MemoryLease,
    journal::{
        Record,
        approval::{Decision, LaneCheckpoint, Payload},
    },
};

/// Unified projected entry stored in the Pool's single bounded approval [`ProjectionWindow`].
pub(crate) struct ProjectedEntry {
    incarnation: [u8; 16],
    sequence: u64,
    reader: LaneCheckpoint,
    pub(crate) order: u64,
    pub(super) usage: Option<contracts::storage::Replacement>,
    pub(crate) kind: ProjectedKind,
}

pub(crate) enum ProjectedKind {
    Block(Box<block::approval::Entry>),
    Object(Arc<object_approval::Installed>),
    Merge(Box<object_merge::Installed>),
}

impl ProjectedEntry {
    pub(super) fn is_pending_at(&self, store: &Store, snapshot: &Snapshot) -> Result<bool> {
        Ok(self.sequence > self.reader.sequence(store, snapshot)?)
    }

    pub(crate) fn dataset(&self) -> Result<Option<DatasetId>> {
        Ok(match &self.kind {
            ProjectedKind::Block(_) => None,
            ProjectedKind::Object(row) => Some(row.object.dataset_id),
            ProjectedKind::Merge(row) => Some(object_merge::entry_dataset(row)?),
        })
    }
}

pub(crate) fn is_dataset_retired(snapshot: &Snapshot, dataset: DatasetId) -> Result<bool> {
    Ok(snapshot
        .get(&filesystem::metadata::MetadataStore::retired_key(dataset))?
        .is_some())
}

impl ProjectionWindow {
    pub(crate) fn has_dataset(&self, dataset: DatasetId) -> Result<bool> {
        self.read_slots(
            || false,
            |slots| {
                for row in slots.iter().flatten() {
                    if row.dataset()? == Some(dataset) {
                        return Ok(true);
                    }
                }
                Ok(false)
            },
        )
    }

    /// Prepared writes and replay publish the same proof only after decoding succeeds.
    pub(crate) fn project(
        &self,
        pool: &crate::Pool,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        let (decision, usage) = super::transaction_record(&decision)?;
        let slot = self.proof_slot(&payload, record)?;
        let kind = if block::approval::matches(&decision) {
            ProjectedKind::Block(Box::new(block::approval::Entry::decode(
                &payload, record, &decision,
            )?))
        } else if object_approval::matches(&decision) {
            let Some(row) = object_approval::decode(self.store(), &payload, record, &decision)?
            else {
                return Ok(());
            };
            ProjectedKind::Object(Arc::new(row))
        } else if object_merge::matches(&decision) {
            ProjectedKind::Merge(Box::new(object_merge::decode(
                pool, &payload, record, &decision,
            )?))
        } else {
            return Err(super::unknown_decision());
        };
        let entry = ProjectedEntry {
            incarnation: payload.incarnation(),
            sequence: record.sequence(),
            reader: payload.checkpoint_reader(),
            order: decision.order,
            usage,
            kind,
        };
        if entry.dataset()? != entry.usage.map(|image| image.dataset) {
            return Err(Error::corruption("replacement dataset changed"));
        }
        if let (ProjectedKind::Object(row), Some(image)) = (&entry.kind, entry.usage)
            && (row.object.size != image.next
                || image.version.checked_add(1) != Some(row.object.generation))
        {
            return Err(Error::corruption("object differs from replacement"));
        }
        self.insert(slot, Arc::new(entry))
    }

    pub(crate) fn proof(
        &self,
        payload: &Payload<'_>,
        record: &Record,
    ) -> Result<Option<Arc<ProjectedEntry>>> {
        let index = self.proof_slot(payload, record)?;
        self.read_slots(
            || None,
            |slots| {
                Ok(slots[index]
                    .as_ref()
                    .filter(|row| {
                        row.incarnation == payload.incarnation()
                            && row.sequence == record.sequence()
                    })
                    .cloned())
            },
        )
    }

    pub(crate) fn pending_reference(
        &self,
        matches: impl Fn(&ProjectedKind) -> bool,
    ) -> Result<bool> {
        self.read_slots(
            || false,
            |slots| {
                let Some(entry) = slots.iter().flatten().find(|e| matches(&e.kind)) else {
                    return Ok(false);
                };
                entry.is_pending_at(self.store(), &self.store().snapshot()?)
            },
        )
    }

    pub(crate) fn snapshot_pending_one<T>(
        &self,
        dataset: DatasetId,
        select: impl Fn(&ProjectedKind) -> Option<&Arc<T>>,
    ) -> Result<(Snapshot, Option<Arc<T>>)> {
        let (snapshot, selected) = self.snapshot_and_read(
            || None,
            |snapshot, slots| {
                let selected = slots
                    .iter()
                    .flatten()
                    .filter_map(|entry| Some((entry, select(&entry.kind)?)))
                    .max_by_key(|(entry, _)| entry.order);
                match selected {
                    Some((entry, row)) if entry.is_pending_at(self.store(), snapshot)? => {
                        Ok(Some(row.clone()))
                    }
                    _ => Ok(None),
                }
            },
        )?;
        if is_dataset_retired(&snapshot, dataset)? {
            return Err(Error::NotFound);
        }
        Ok((snapshot, selected))
    }

    /// Capture a `Store` snapshot and all matching projected entries strictly above
    /// that snapshot's persisted lane checkpoint cuts.
    pub(crate) fn snapshot_pending_entries(
        &self,
        predicate: impl Fn(&ProjectedEntry) -> bool,
        label: &str,
    ) -> Result<(Snapshot, Vec<Arc<ProjectedEntry>>, Option<MemoryLease>)> {
        let (snapshot, (rows, memory)) = self.snapshot_and_read(
            || (Vec::new(), None),
            |snapshot, slots| {
                let matching = || {
                    slots.iter().enumerate().filter_map(|(slot, row)| {
                        Some((lane_of(slot), row.as_ref().filter(|row| predicate(row))?))
                    })
                };
                let count = matching().count();
                if count == 0 {
                    return Ok((Vec::new(), None));
                }
                // Include the per-row order used while folding pending objects and file batches.
                let memory = self
                    .store()
                    .reserve_memory(count * size_of::<(u64, Arc<ProjectedEntry>)>() + 128)?;
                let mut rows = Vec::new();
                rows.try_reserve_exact(count).map_err(|_| {
                    Error::ResourceExhausted(format!("{label} projection allocation failed").into())
                })?;
                let mut cuts = [None; LANES];
                for (lane, row) in matching() {
                    let cut = match cuts[lane] {
                        Some((reader, _)) if reader != row.reader => {
                            return Err(Error::Corruption(
                                format!("{label} lane checkpoint reader mismatch").into(),
                            ));
                        }
                        Some((_, cut)) => cut,
                        None => {
                            let cut = row.reader.sequence(self.store(), snapshot)?;
                            cuts[lane] = Some((row.reader, cut));
                            cut
                        }
                    };
                    if row.sequence > cut {
                        rows.push(row.clone());
                    }
                }
                Ok((rows, Some(memory)))
            },
        )?;
        Ok((snapshot, rows, memory))
    }
}
