//! Fixed-table allocation-free bounded approval projection window with
//! upfront `MemoryLease` accounting, 128-bit occupancy bitmap, and seqlock readers.

mod window;

pub(crate) use window::{LANES, ProjectionWindow, WINDOW, lane_of};

use crate::{approval::object_merge, block, files_approval, object_approval};
use model::{DatasetId, Error, Result};
use std::{collections::BTreeMap, sync::Arc};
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
    pub(crate) kind: ProjectedKind,
}

pub(crate) enum ProjectedKind {
    Block(Box<block::approval::Entry>),
    Files(files_approval::Installed),
    Object(Arc<object_approval::Installed>),
    Merge(Box<object_merge::Installed>),
}

impl ProjectedEntry {
    fn is_pending_at(&self, store: &Store, snapshot: &Snapshot) -> Result<bool> {
        Ok(self.sequence > self.reader.sequence(store, snapshot)?)
    }

    pub(crate) fn dataset(&self) -> Result<Option<DatasetId>> {
        Ok(match &self.kind {
            ProjectedKind::Block(_) => None,
            ProjectedKind::Files(row) => Some(row.dataset),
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

impl ProjectionWindow {
    /// Prepared writes and replay publish the same proof only after decoding succeeds.
    pub(crate) fn project(
        &self,
        pool: &crate::Pool,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
        files_memory: Option<MemoryLease>,
    ) -> Result<()> {
        let decision = Decision {
            mutation: decision.descriptor()?,
            ..decision
        };
        let slot = self.proof_slot(&payload, record)?;
        let kind = if block::approval::matches(&decision) {
            ProjectedKind::Block(Box::new(block::approval::Entry::decode(
                &payload, record, &decision,
            )?))
        } else if files_approval::matches(&decision) {
            let dataset = files_approval::dataset(&decision)?;
            if files_memory.is_none() && pool.metadata.is_retired(dataset)? {
                return Ok(());
            }
            ProjectedKind::Files(files_approval::decode(
                self.store(),
                &payload,
                record,
                &decision,
                dataset,
                files_memory,
            )?)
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
        self.insert(
            slot,
            Arc::new(ProjectedEntry {
                incarnation: payload.incarnation(),
                sequence: record.sequence(),
                reader: payload.checkpoint_reader(),
                order: decision.order,
                kind,
            }),
        )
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
