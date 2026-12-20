//! Files approval projection installation, bounded reads, and pending usage deltas.

use super::{FRAGMENTS, corrupt, dataset, decode_descriptor};
use crate::approval::slot_window::{
    LANES, ProjectedEntry, ProjectedKind, ProjectionWindow, WINDOW, is_dataset_retired,
    record_pending_usage_delta,
};
use crate::owner::{Files, Pool};
use contracts::files::FileAttributes;
use filesystem::{
    ApprovedBatch, ApprovedEdit, ApprovedPayload, ApprovedView, ApprovedWrite, BLOCK_BYTES,
};
use model::{ChunkId, DatasetId, Error, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::sync::Arc;
use volume::journal::{
    Record,
    approval::{Decision, Payload},
};
use volume::{Address, Snapshot, Store, budget::MemoryLease};

struct RangeBody {
    edit: ApprovedWrite,
    address: Address,
    hashes: [ChunkId; FRAGMENTS],
    _memory: MemoryLease,
}

impl ApprovedPayload for RangeBody {
    fn copy_range(
        &self,
        snapshot: &Snapshot,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= u64::from(self.edit.bytes))
            .ok_or_else(corrupt)?;
        let wanted = offset as usize..end as usize;
        let _scratch = snapshot.reserve_memory(BLOCK_BYTES)?;
        let mut block = [0; BLOCK_BYTES];
        for (fragment, hash) in self.edit.fragments()?.zip(&self.hashes) {
            let from = wanted.start.max(fragment.payload.start);
            let through = wanted.end.min(fragment.payload.end);
            if from >= through {
                continue;
            }
            let mut address = self.address;
            address.offset += fragment.payload.start as u32;
            let bytes = &mut block[..fragment.payload.len()];
            snapshot.read_bytes(address, bytes)?;
            if ChunkId::from_bytes(bytes) != *hash {
                return Err(corrupt());
            }
            output.write_all(
                &bytes[from - fragment.payload.start..through - fragment.payload.start],
            )?;
        }
        Ok(())
    }
}

pub(super) fn reserve_range(store: &Store) -> Result<MemoryLease> {
    store.reserve_memory(size_of::<RangeBody>() + size_of::<ApprovedEdit>() + 128)
}

pub(crate) struct Installed {
    pub(crate) dataset: DatasetId,
    pub(crate) inode: u64,
    pub(crate) end: u64,
    order: u64,
    batch: ApprovedBatch,
}

fn matches_target(row: &ProjectedEntry, dataset: DatasetId, inode: Option<u64>) -> bool {
    row.as_files()
        .is_some_and(|f| f.dataset == dataset && inode.is_none_or(|id| f.inode == id))
}

pub(crate) fn install(
    projection: &ProjectionWindow,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
    memory: Option<MemoryLease>,
) -> Result<()> {
    if !payload.belongs_to(projection.store()) {
        return Err(corrupt());
    }
    let dataset = dataset(&decision)?;
    let (edit, parsed_hashes) = decode_descriptor(record, &decision)?;
    let address = payload.segment_address(0, edit.bytes as usize)?;
    let memory = memory.map_or_else(|| reserve_range(projection.store()), Ok)?;
    let mut hashes = [ChunkId([0; 32]); FRAGMENTS];
    for (target, hash) in hashes.iter_mut().zip(parsed_hashes) {
        *target = hash;
    }
    let (inode, end) = (edit.inode, edit.offset + u64::from(edit.bytes));
    let edit = ApprovedEdit::write(
        edit,
        Arc::new(RangeBody {
            edit,
            address,
            hashes,
            _memory: memory,
        }),
    )?;
    projection.insert(
        &payload,
        record,
        Arc::new(ProjectedEntry::new(
            payload.incarnation(),
            record.sequence(),
            payload.checkpoint_reader(),
            ProjectedKind::Files(Installed {
                dataset,
                inode,
                end,
                order: decision.order,
                batch: Arc::new([edit]),
            }),
        )),
    )
}

/// Enumerate the Files namespaces in the captured visible prefixes.
pub(crate) fn checkpoint_datasets(
    projection: &ProjectionWindow,
    through: [u64; LANES],
) -> Result<[Option<DatasetId>; WINDOW]> {
    let mut datasets =
        projection.pending_through(through, |record| record.as_files().map(|f| f.dataset))?;
    datasets.sort_unstable_by_key(|dataset| dataset.map(|dataset| dataset.0));
    Ok(datasets)
}

pub(crate) fn has_pending(
    projection: &ProjectionWindow,
    dataset: DatasetId,
    inode: Option<u64>,
) -> Result<bool> {
    projection.any(|row| matches_target(row, dataset, inode))
}

pub(crate) fn capture(
    projection: &ProjectionWindow,
    dataset: DatasetId,
    inode: Option<u64>,
) -> Result<(Snapshot, Option<ApprovedView>)> {
    let pending = projection.snapshot_dataset_entries(
        dataset,
        |row| matches_target(row, dataset, inode),
        "Files approval",
    )?;
    if pending.retired {
        return Err(Error::NotFound);
    }
    let mut rows = pending.rows;
    let Some(mut memory) = pending.memory.filter(|_| !rows.is_empty()) else {
        return Ok((pending.snapshot, None));
    };
    rows.sort_unstable_by_key(|row| row.as_files().map_or(0, |f| f.order));
    let mut batches = Vec::new();
    batches.try_reserve_exact(rows.len()).map_err(|_| {
        Error::ResourceExhausted("Files approval projection allocation failed".into())
    })?;
    batches.extend(
        rows.into_iter()
            .filter_map(|row| row.as_files().map(|f| f.batch.clone())),
    );
    memory.resize(batches.capacity() * size_of::<ApprovedBatch>() + 128)?;
    Ok((pending.snapshot, ApprovedView::budgeted(batches, memory)))
}

/// Snapshot-atomic `(snapshot, pending_edit_count)` for `FileSystem::live_epoch`.
pub(crate) fn pending_dataset_count(
    projection: &ProjectionWindow,
    dataset: DatasetId,
) -> Result<(Snapshot, u64)> {
    let pending = projection.snapshot_dataset_entries(
        dataset,
        |row| matches_target(row, dataset, None),
        "Files",
    )?;
    let count = if pending.retired {
        0
    } else {
        pending.rows.len() as u64
    };
    Ok((pending.snapshot, count))
}

/// Accumulate pending file-size growth deltas per dataset from an already-captured snapshot.
pub(crate) fn accumulate_pending_dataset_deltas(
    pool: &Pool,
    snapshot: &Snapshot,
    rows: &[Arc<ProjectedEntry>],
    deltas: &mut BTreeMap<DatasetId, i64>,
    seen: &mut BTreeSet<DatasetId>,
) -> Result<()> {
    let mut max_end = BTreeMap::<(DatasetId, u64), u64>::new();
    for row in rows.iter().filter_map(|entry| entry.as_files()) {
        if !is_dataset_retired(snapshot, row.dataset)? {
            seen.insert(row.dataset);
            let entry = max_end.entry((row.dataset, row.inode)).or_insert(row.end);
            *entry = (*entry).max(row.end);
        }
    }
    for ((dataset, inode), end) in max_end {
        let base_size = match pool.filesystem_for_checkpoint(dataset) {
            Ok(files) => files.live_file_size_at(snapshot, inode)?,
            Err(Error::NotFound) => None,
            Err(err) => return Err(err),
        };
        if let Some(base_size) = base_size {
            record_pending_usage_delta(deltas, dataset, base_size.max(end), base_size);
        }
    }
    Ok(())
}

pub(crate) fn read(
    projection: &ProjectionWindow,
    files: &Files,
    inode: u64,
    offset: u64,
    output: &mut [u8],
    check: impl FnOnce(&FileAttributes) -> filesystem::model::Result<()>,
) -> Result<usize> {
    let (snapshot, pending) = capture(projection, files.dataset_id(), Some(inode))?;
    Ok(files.read_approved_at(snapshot, pending, inode, offset, output, check)?)
}
