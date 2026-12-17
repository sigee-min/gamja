//! Files publication, exact write descriptors, typed checkpoint staging, and bounded read projection.

use super::{Files, Pool};
use crate::approval::{
    Footprint, Resource,
    runtime::{EncodedDecision, PreparedPayload, PreparedWrite},
    slot_window::{LANES, SlotEntry, SlotWindow, WINDOW, lane_of},
};
use bytes::Bytes;
use contracts::files::{FileAttributes, FileTime};
use filesystem::{
    ApprovedBatch, ApprovedEdit, ApprovedPayload, ApprovedView, ApprovedWrite, BLOCK_BYTES,
    WriteFragment, WriteSource,
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    io::Write,
    sync::Arc,
};
use volume::{
    Address, Snapshot, Store, Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Access, BatchPublication, Checkpoint, Decision, LaneCheckpoint, Payload},
    },
};

const KIND: &[u8; 4] = &model::binary::Magic::PoolFilesApproval.as_4();
const HEADER: usize = 56;
const FRAGMENTS: usize = ApprovedWrite::MAX_BYTES.div_ceil(BLOCK_BYTES) + 1;
const MAX_DESCRIPTOR: usize = HEADER + FRAGMENTS * 32;

pub(crate) fn commit_barrier(dataset: DatasetId, inode: u64) -> Result<Footprint> {
    Ok(Footprint::Single([inode_access(dataset, inode, false)?]))
}

pub(crate) fn inode_cow_barrier(dataset: DatasetId, inode: u64) -> Result<Footprint> {
    Ok(Footprint::InodeAndData([
        inode_access(dataset, inode, true)?,
        Access {
            resource: Resource::FilesData(dataset.0, inode),
            start: 0,
            end: u64::MAX,
            write: true,
        },
    ]))
}

pub(crate) fn dataset_cow_barrier(dataset: DatasetId) -> Footprint {
    Footprint::Single([Access {
        resource: Resource::FilesInode(dataset.0),
        start: 0,
        end: u64::MAX,
        write: true,
    }])
}

pub(crate) fn validate_commit(files: &Files, inode: u64, offset: u64, count: u32) -> Result<()> {
    files
        .validate_commit(inode, offset, count)
        .map_err(Error::from)
}

fn inode_access(dataset: DatasetId, inode: u64, write: bool) -> Result<Access<Resource>> {
    if dataset == crate::SYSTEM_DATASET || inode == 0 || inode == u64::MAX {
        return Err(Error::InvalidArgument(
            "invalid Files approval inode".into(),
        ));
    }
    Ok(Access {
        resource: Resource::FilesInode(dataset.0),
        start: inode,
        end: inode + 1,
        write,
    })
}

fn check_range(offset: u64, bytes: usize) -> Result<u64> {
    if bytes == 0 || bytes > ApprovedWrite::MAX_BYTES {
        return Err(Error::InvalidArgument(
            "Files WRITE outside transfer bound".into(),
        ));
    }
    offset
        .checked_add(bytes as u64)
        .filter(|&end| end <= i64::MAX as u64)
        .ok_or(Error::InvalidArgument("Files WRITE overflow".into()))
}

fn fragment_count(offset: u64, bytes: usize) -> usize {
    ((offset % BLOCK_BYTES as u64) as usize + bytes).div_ceil(BLOCK_BYTES)
}

fn stored_hashes(fragments: usize) -> usize {
    if fragments == 1 { 0 } else { fragments }
}

fn descriptor_bytes(fragments: usize) -> usize {
    HEADER + 32 * stored_hashes(fragments)
}

pub(crate) fn validate_write(
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
) -> Result<()> {
    if dataset == crate::SYSTEM_DATASET || inode == 0 || inode == u64::MAX {
        return Err(Error::InvalidArgument(
            "invalid Files approval inode".into(),
        ));
    }
    check_range(offset, bytes)?;
    Ok(())
}

pub(crate) fn write_footprint(
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
) -> Footprint {
    Footprint::InodeAndData([
        Access {
            resource: Resource::FilesInode(dataset.0),
            start: inode,
            end: inode + 1,
            write: true,
        },
        Access {
            resource: Resource::FilesData(dataset.0, inode),
            start: offset,
            end: offset + bytes as u64,
            write: true,
        },
    ])
}

pub(crate) struct StagedFileWrite {
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
    body: Bytes,
    hashes: [ChunkId; FRAGMENTS],
}

/// The ingress caller retains its existing byte credit for this payload.
pub(crate) fn stage_write(
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
    body: Bytes,
) -> Result<StagedFileWrite> {
    if body.len() != bytes {
        return Err(Error::InvalidArgument(
            "Files body differs from admitted range".into(),
        ));
    }
    let mut hashes = [ChunkId([0; 32]); FRAGMENTS];
    let first = (BLOCK_BYTES - (offset % BLOCK_BYTES as u64) as usize).min(body.len());
    if first < body.len() {
        hashes[0] = ChunkId::from_bytes(&body[..first]);
        for (hash, block) in hashes[1..]
            .iter_mut()
            .zip(body[first..].chunks(BLOCK_BYTES))
        {
            *hash = ChunkId::from_bytes(block);
        }
    }
    Ok(StagedFileWrite {
        dataset,
        inode,
        offset,
        bytes,
        body,
        hashes,
    })
}

/// Returns `Ok(None)` ONLY when `allow_fallback` is true and the inode legitimately
/// requires COW write fallback before any side effects. All backend errors propagate.
pub(crate) fn prepare_write(
    pool: &Pool,
    files: &Files,
    view: &View,
    publication: &BatchPublication<'_>,
    staged: StagedFileWrite,
    check: impl Fn(&FileAttributes) -> filesystem::model::Result<()>,
    allow_fallback: bool,
) -> Result<Option<PreparedWrite>> {
    if staged.dataset != files.dataset_id()
        || !publication.belongs_to(&pool.store)
        || !Arc::ptr_eq(&view.store, &pool.store)
    {
        return Err(Error::Conflict(
            "Files request requires this Store's shared approval view".into(),
        ));
    }
    let now = FileTime::now();
    let (snapshot, pending) = view.capture(staged.dataset, staged.inode)?;
    Pool::check_files_move_with(staged.dataset, |key| snapshot.get(key))?;
    let range = staged.offset..staged.offset + staged.bytes as u64;
    let (edit, prev_size) = match files.describe_approved_write_with_size(
        snapshot,
        pending,
        staged.inode,
        range,
        now,
        &check,
    )? {
        Some(pair) => pair,
        None if allow_fallback => return Ok(None),
        None => return Err(filesystem::model::Error::Conflict.into()),
    };
    let new_size = prev_size.max(edit.offset + u64::from(edit.bytes));
    let delta = contracts::ops::signed_usage_delta(new_size, prev_size);
    volume::kv::check_guarded_u64_delta_preflight(
        &pool.store,
        &contracts::ops::quota_dataset_bytes_key(staged.dataset),
        delta,
    )?;
    let fragments = fragment_count(staged.offset, staged.bytes);
    let cost = checkpoint_cost(files, edit)?;
    if !cost.fits(pool.store.limits().write_limit()) {
        return Err(volume::journal::approval::ApprovalJournal::request_unfit(
            "Files",
        ));
    }
    let memory = reserve_range(&pool.store)?;
    let encoded_len = Decision::HEADER_BYTES + descriptor_bytes(fragments);
    let mut encoded = [0u8; Decision::HEADER_BYTES + MAX_DESCRIPTOR];
    encode_descriptor(
        staged.dataset,
        edit,
        &staged.hashes[..stored_hashes(fragments)],
        &mut encoded[Decision::HEADER_BYTES..encoded_len],
    );
    Ok(Some(PreparedWrite {
        epoch: edit.generation,
        encoded: EncodedDecision::from_slice(&encoded[..encoded_len]),
        payload: PreparedPayload::Files {
            body: staged.body,
            projection_memory: Cell::new(Some(memory)),
        },
    }))
}

pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(KIND)
}

pub(crate) fn dataset(decision: &Decision<'_>) -> Result<DatasetId> {
    if !matches(decision) || decision.mutation.len() < 12 {
        return Err(corrupt());
    }
    let dataset = DatasetId(model::binary::read_u64_be(&decision.mutation[4..12])?);
    if dataset == crate::SYSTEM_DATASET {
        return Err(corrupt());
    }
    Ok(dataset)
}

pub fn checkpoint<'store>(
    tx: Transaction<'store>,
    pool: &Pool,
    files: &Files,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    let dataset = dataset(&decision)?;
    if dataset != files.dataset_id() || !payload.belongs_to(&pool.store) {
        return Err(corrupt());
    }
    Pool::check_files_move_with(dataset, |key| tx.get_committed(key))?;
    let (edit, hashes) = decode_descriptor(record, decision.mutation, decision.epoch)?;
    if !(tx.write_cost() + checkpoint_cost(files, edit)?).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    stage_checkpoint(tx, pool, files, payload, &decision, edit, hashes).map(|tx| (tx, true))
}

fn encode_descriptor(
    dataset: DatasetId,
    edit: ApprovedWrite,
    hashes: &[ChunkId],
    bytes: &mut [u8],
) {
    bytes[..4].copy_from_slice(KIND);
    bytes[4..12].copy_from_slice(&dataset.0.to_be_bytes());
    bytes[12..20].copy_from_slice(&edit.inode.to_be_bytes());
    bytes[20..28].copy_from_slice(&edit.generation.to_be_bytes());
    bytes[28..36].copy_from_slice(&edit.predecessor_change.to_be_bytes());
    bytes[36..44].copy_from_slice(&edit.offset.to_be_bytes());
    bytes[44..52].copy_from_slice(&edit.timestamp.seconds.to_be_bytes());
    bytes[52..56].copy_from_slice(&edit.timestamp.nanos.to_be_bytes());
    for (hash, target) in hashes.iter().zip(bytes[HEADER..].as_chunks_mut::<32>().0) {
        *target = hash.0;
    }
}

struct Hashes<'a> {
    singleton: Option<ChunkId>,
    explicit: &'a [[u8; 32]],
}

impl Hashes<'_> {
    fn iter(&self) -> impl Iterator<Item = ChunkId> {
        self.singleton
            .into_iter()
            .chain(self.explicit.iter().copied().map(ChunkId))
    }
}

fn decode_descriptor<'a>(
    record: &Record,
    bytes: &'a [u8],
    epoch: u64,
) -> Result<(ApprovedWrite, Hashes<'a>)> {
    if bytes.len() < HEADER || !bytes.starts_with(KIND) {
        return Err(corrupt());
    }
    let read64 = |at| model::binary::read_u64_be(&bytes[at..at + 8]);
    let edit = ApprovedWrite {
        inode: read64(12)?,
        generation: read64(20)?,
        predecessor_change: read64(28)?,
        offset: read64(36)?,
        timestamp: FileTime {
            seconds: read64(44)? as i64,
            nanos: model::binary::read_u32_be(&bytes[52..56])?,
        },
        bytes: u32::try_from(record.payload_bytes()).map_err(|_| corrupt())?,
    };
    let (hashes, tail) = bytes[HEADER..].as_chunks::<32>();
    if edit.inode == 0
        || edit.generation == 0
        || edit.generation != epoch
        || edit.timestamp.nanos >= 1_000_000_000
        || check_range(edit.offset, edit.bytes as usize).is_err()
        || !tail.is_empty()
    {
        return Err(corrupt());
    }
    let fragments = fragment_count(edit.offset, edit.bytes as usize);
    if hashes.len() != stored_hashes(fragments) {
        return Err(corrupt());
    }
    Ok((
        edit,
        Hashes {
            singleton: (fragments == 1).then(|| ChunkId(record.extent().hash())),
            explicit: hashes,
        },
    ))
}

struct RangeBody {
    edit: ApprovedWrite,
    address: Address,
    hashes: [ChunkId; FRAGMENTS],
    _memory: MemoryLease,
}

impl RangeBody {
    fn new(
        edit: ApprovedWrite,
        payload: &Payload<'_>,
        hashes: Hashes<'_>,
        memory: MemoryLease,
    ) -> Result<Self> {
        let address = payload.segment_address(0, edit.bytes as usize)?;
        let mut retained = [ChunkId([0; 32]); FRAGMENTS];
        for (target, hash) in retained.iter_mut().zip(hashes.iter()) {
            *target = hash;
        }
        Ok(Self {
            edit,
            address,
            hashes: retained,
            _memory: memory,
        })
    }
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
            verify(bytes, *hash)?;
            output.write_all(
                &bytes[from - fragment.payload.start..through - fragment.payload.start],
            )?;
        }
        Ok(())
    }
}

fn verify(bytes: &[u8], hash: ChunkId) -> Result<()> {
    if ChunkId::from_bytes(bytes) == hash {
        Ok(())
    } else {
        Err(corrupt())
    }
}

fn checkpoint_cost(files: &Files, edit: ApprovedWrite) -> Result<WriteCost> {
    let receipt = PreparedReceipt {
        dataset_id: files.dataset_id(),
        operation_id: OperationId(1),
        content_hash: ChunkId([0; 32]),
        logical_bytes: BLOCK_BYTES as u64,
    };
    let fragments = fragment_count(edit.offset, edit.bytes as usize);
    let (operations, bytes) = files.approved_write_checkpoint_cost(edit)?;
    let per_block = crate::blob::journal::checkpoint_cost(&receipt, 1)
        + crate::blob::journal::checkpoint_counter_cost(files.dataset_id());
    let edges = edit.fragments()?.filter(|part| !part.is_full()).count();
    let block_cost = WriteCost {
        operations: (per_block.operations + 5) * fragments,
        bytes: (per_block.bytes + 256 + 2 * BLOCK_BYTES) * fragments,
    };
    let edge_cost = WriteCost {
        operations: 24 * edges,
        bytes: 3 * BLOCK_BYTES * edges + 4096 * edges,
    };
    Ok(WriteCost {
        operations: operations + 9,
        bytes: bytes + 576,
    } + block_cost
        + edge_cost)
}

fn stage_checkpoint<'store>(
    tx: Transaction<'store>,
    pool: &Pool,
    files: &Files,
    payload: Payload<'_>,
    decision: &Decision<'_>,
    edit: ApprovedWrite,
    hashes: Hashes<'_>,
) -> Result<Transaction<'store>> {
    let writer = files.adopt_journal_checkpoint(tx)?;
    let mut hashes = hashes.iter().enumerate();
    let mut edge_scratch: Option<(Vec<u8>, MemoryLease)> = None;
    files.stage_approved_write(&writer, edit, |fragment, source| {
        let (part, hash) = hashes
            .next()
            .ok_or_else(|| filesystem::model::Error::Storage(corrupt()))?;
        writer
            .with_native(|raw| {
                stage_fragment(
                    raw,
                    pool,
                    &payload,
                    fragment,
                    source,
                    PreparedReceipt {
                        dataset_id: files.dataset_id(),
                        operation_id: OperationId(payload.operation_id_for(decision, part as u8)),
                        content_hash: hash,
                        logical_bytes: BLOCK_BYTES as u64,
                    },
                    &mut edge_scratch,
                )
            })
            .map_err(filesystem::model::Error::from)
    })?;
    writer.into_staged_native()
}

fn stage_fragment(
    tx: &mut Transaction<'_>,
    pool: &Pool,
    payload: &Payload<'_>,
    fragment: WriteFragment,
    source: Option<WriteSource>,
    mut receipt: PreparedReceipt,
    edge_scratch: &mut Option<(Vec<u8>, MemoryLease)>,
) -> Result<PreparedReceipt> {
    let start = fragment.payload.start as u64;
    let hash = receipt.content_hash;
    let (mut block, memory) = match edge_scratch.take() {
        Some((mut reused, lease)) => {
            if !fragment.is_full() {
                reused.fill(0);
            }
            (reused, lease)
        }
        None => {
            let lease = pool.store.reserve_memory(BLOCK_BYTES)?;
            (vec![0; BLOCK_BYTES], lease)
        }
    };
    if !fragment.is_full() {
        match source {
            Some(WriteSource::Block(old)) => {
                let block_arr: &mut [u8; BLOCK_BYTES] =
                    block.as_mut_slice().try_into().map_err(|_| corrupt())?;
                pool.blob.read_files_block_in(tx, &old, block_arr)?;
            }
            Some(WriteSource::Base {
                receipt,
                offset,
                visible,
            }) => {
                let view = pool.store.snapshot()?;
                pool.blob.read_range_at(
                    &view,
                    &receipt,
                    offset,
                    visible as u64,
                    &mut std::io::Cursor::new(&mut block[..visible]),
                )?;
            }
            None => {}
        }
    }
    let modified = &mut block[fragment.within..fragment.within + fragment.payload.len()];
    payload.read_part(start, modified)?;
    verify(modified, hash)?;
    let encoded = pool
        .blob
        .encode_checkpoint_block(receipt.dataset_id, block, memory)?;
    receipt.content_hash = encoded.content_hash();
    let prepared = pool
        .blob
        .prepare_files_encoded_in(tx, &[&encoded], &[receipt.operation_id])?;
    *edge_scratch = encoded.reclaim_checkpoint_block();
    if prepared.as_slice() != std::slice::from_ref(&receipt) {
        return Err(corrupt());
    }
    Ok(receipt)
}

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
    store: Arc<Store>,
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

    pub(crate) fn install(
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
        let (edit, hashes) = decode_descriptor(record, decision.mutation, decision.epoch)?;
        let body = RangeBody::new(edit, &payload, hashes, memory)?;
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
        let (snapshot, rows, _memory) =
            self.slots
                .snapshot_pending(|row| row.dataset == dataset, |row| row.reader, "Files")?;
        if rows.is_empty()
            || snapshot
                .get(&filesystem::metadata::MetadataStore::retired_key(dataset))?
                .is_some()
        {
            return Ok((snapshot, 0));
        }
        Ok((snapshot, rows.len() as u64))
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
        let (snapshot, rows, _memory) = self.slots.snapshot_pending(
            |row| only_dataset.is_none_or(|ds| row.dataset == ds),
            |row| row.reader,
            "Files",
        )?;
        if rows.is_empty() {
            return Ok((snapshot, BTreeMap::new(), BTreeSet::new()));
        }
        let mut max_end = BTreeMap::<(DatasetId, u64), u64>::new();
        let mut seen = BTreeSet::new();
        for row in rows {
            if snapshot
                .get(&filesystem::metadata::MetadataStore::retired_key(
                    row.dataset,
                ))?
                .is_some()
            {
                continue;
            }
            seen.insert(row.dataset);
            max_end
                .entry((row.dataset, row.inode))
                .and_modify(|cur| *cur = (*cur).max(row.end))
                .or_insert(row.end);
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
        let (snapshot, mut rows, memory) =
            self.slots
                .snapshot_pending(predicate, |row| row.reader, "Files approval")?;
        if snapshot
            .get(&filesystem::metadata::MetadataStore::retired_key(dataset))?
            .is_some()
        {
            return Err(Error::NotFound);
        }
        let Some(mut memory) = memory else {
            return Ok((snapshot, None));
        };
        if rows.is_empty() {
            return Ok((snapshot, None));
        }
        rows.sort_unstable_by_key(|row| row.order);
        let mut batches = Vec::new();
        batches.try_reserve_exact(rows.len()).map_err(|_| {
            Error::ResourceExhausted("Files approval projection allocation failed".into())
        })?;
        batches.extend(rows.into_iter().map(|row| row.batch.clone()));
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

fn reserve_range(store: &Store) -> Result<MemoryLease> {
    store.reserve_memory(size_of::<RangeBody>() + size_of::<ApprovedEdit>() + 128)
}

fn corrupt() -> Error {
    Error::Corruption("invalid shared Files approval".into())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::{
        approval::{Outcome, Runtime},
        test_support::{create_file_inode, setup_block_vol},
    };
    use contracts::{
        admission::Credits,
        block::{Access as BlockAccess, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };
    use model::{ObjectCondition, io::Class};
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        path::Path,
        process::Command as ChildCommand,
        sync::mpsc,
        thread,
        time::{Duration, Instant},
    };
    use volume::Limits;

    const DATASET: DatasetId = DatasetId(23);
    const BUCKET: DatasetId = DatasetId(24);
    const KEY: &str = "mixed/object";
    const SHARD: ShardId = ShardId(1);
    const BLOCK: BlockAccess = BlockAccess {
        volume: VolumeId([9; 16]),
        shard: SHARD,
        owner_epoch: OwnerEpoch(12),
        attachment: Attachment {
            generation: 1,
            writer: [8; 16],
        },
    };

    fn approve_mixed(dir: &Path, acknowledged: impl FnOnce(u64) -> Result<()>) -> Result<()> {
        let image = dir.join("group");
        let inode = {
            let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
            let inode = create_file_inode(&pool, DATASET, "file")?;
            pool.filesystem(DATASET, false)?
                .write(inode, 0, &[1; BLOCK_BYTES])?;
            setup_block_vol(&pool, SHARD, 9, 12, 1, 8, SECTOR_BYTES as u64)?;
            pool.user_objects().put_object_bytes(
                BUCKET,
                "before-binding",
                b"existing object",
                ObjectCondition::Missing,
                &[3],
            )?;
            inode
        };
        let rt = Runtime::open(std::slice::from_ref(&image), Limits::default())?;
        let block = rt.block_owner(SHARD);
        let credits = Credits::new(16, 4 << 20, 4 << 20, [true; 3])?;

        let (rechecking, staged) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let ow_done = rt
            .admit_file(
                DATASET,
                inode,
                0,
                BLOCK_BYTES,
                credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
            )?
            .submit(Bytes::from_static(&[4; BLOCK_BYTES]), move |_| {
                rechecking.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(3)).unwrap();
                Ok(())
            })?;
        let app_done = rt
            .admit_file(
                DATASET,
                inode,
                BLOCK_BYTES as u64 - 3,
                BLOCK_BYTES + 3,
                credits.acquire(Class::Nfs, 1, BLOCK_BYTES + 3)?,
            )?
            .submit(Bytes::from_static(&[5; BLOCK_BYTES + 3]), |_| Ok(()))?;

        let raw = rt.pool().raw_store();
        let writer = raw.begin_write()?;
        thread::scope(|scope| -> Result<()> {
            let blocked = scope.spawn(|| rt.dispatch_batch(Duration::ZERO));
            staged.recv_timeout(Duration::from_secs(3)).unwrap();

            scope
                .spawn(|| -> Result<()> {
                    let b_done = block
                        .admit_write(
                            BLOCK,
                            0,
                            SECTOR_BYTES,
                            credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
                        )?
                        .submit(Bytes::from_static(&[7; SECTOR_BYTES]))?;
                    let p_done = rt
                        .admit_put(
                            BUCKET,
                            KEY.into(),
                            ObjectCondition::Missing,
                            vec![9],
                            credits.acquire(Class::S3, 1, 64 * 1024)?,
                        )?
                        .submit(&Bytes::from_static(&[9; 64 * 1024]), || Ok(11))?;

                    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 2);
                    assert!(matches!(b_done.blocking_wait_raw()?, Outcome::Complete));
                    let Outcome::Object(s_res) = p_done.blocking_wait_raw()? else {
                        unreachable!()
                    };
                    assert_eq!(s_res.info().application_metadata, [9]);

                    resume.send(()).unwrap();
                    assert_eq!(blocked.join().unwrap()?, 1);
                    assert!(matches!(ow_done.blocking_wait_raw()?, Outcome::Complete));
                    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
                    assert!(matches!(app_done.blocking_wait_raw()?, Outcome::Complete));
                    Ok(())
                })
                .join()
                .unwrap()
        })?;
        writer.abort()?;

        let old = rt.head_object(BUCKET, KEY)?;
        let p2 = rt
            .admit_put(
                BUCKET,
                KEY.into(),
                ObjectCondition::Version(old.version),
                vec![10],
                credits.acquire(Class::S3, 1, 64 * 1024)?,
            )?
            .submit(&Bytes::from_static(&[10; 64 * 1024]), || Ok(11))?;
        assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
        let Outcome::Object(res) = p2.blocking_wait_raw()? else {
            unreachable!()
        };
        assert_eq!(res.info().generation, 2);

        assert_eq!(rt.checkpoint(3)?, 3);
        check_files(&rt, inode)?;
        assert_eq!(rt.head_object(BUCKET, KEY)?.generation, 2);
        acknowledged(inode)
    }

    fn check_files(rt: &Runtime, inode: u64) -> Result<()> {
        let mut output = [0; 2 * BLOCK_BYTES];
        assert_eq!(
            rt.read_file(DATASET, inode, 0, &mut output, |_| Ok(()))?,
            output.len()
        );
        assert!(
            output
                .iter()
                .enumerate()
                .all(|(off, b)| *b == if off < BLOCK_BYTES - 3 { 4 } else { 5 })
        );
        Ok(())
    }

    #[test]
    #[ignore = "executed by the mixed approval SIGKILL test"]
    fn mixed_approval_crash_child() -> Result<()> {
        let dir = std::env::var_os("GAMJA_MIXED_APPROVAL_CRASH")
            .ok_or(Error::InvalidArgument("missing fixture".into()))?;
        let dir = Path::new(&dir);
        approve_mixed(dir, |inode| {
            fs::write(dir.join("ready"), inode.to_be_bytes())?;
            fs::rename(dir.join("ready"), dir.join("acknowledged"))?;
            loop {
                thread::park();
            }
        })
    }

    #[test]
    fn one_store_checkpoints_block_files_and_s3_and_replays_pending_decisions_after_sigkill()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("acknowledged");
        let mut child = ChildCommand::new(std::env::current_exe()?)
            .args([
                "--exact",
                "owner::files_approval::tests::mixed_approval_crash_child",
                "--ignored",
            ])
            .env("GAMJA_MIXED_APPROVAL_CRASH", dir.path())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while !marker.exists() {
            if child.try_wait()?.is_some() || Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("mixed fixture did not acknowledge");
            }
            thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        assert_eq!(child.wait()?.signal(), Some(9));
        let inode = u64::from_be_bytes(model::fs::read_bounded(&marker, 64)?.try_into().unwrap());
        let image = dir.path().join("group");
        assert!(matches!(
            Pool::open(std::slice::from_ref(&image), Limits::default()),
            Err(Error::Conflict(_))
        ));
        let rt = Runtime::open(&[image], Limits::default())?;
        let mut block_data = [0; SECTOR_BYTES];
        rt.block_owner(SHARD).read(BLOCK, 0, &mut block_data)?;
        assert_eq!(block_data, [7; SECTOR_BYTES]);
        check_files(&rt, inode)?;

        let mut obj_bytes = Vec::new();
        let object = rt.copy_object(BUCKET, KEY, &mut obj_bytes)?;
        assert_eq!(
            (
                object.application_metadata.as_slice(),
                object.generation,
                obj_bytes.clone()
            ),
            (&[10][..], 2, vec![10; 64 * 1024])
        );
        let mut existing = Vec::new();
        let orig = rt.copy_object(BUCKET, "before-binding", &mut existing)?;
        assert_eq!(
            (existing.as_slice(), orig.application_metadata.as_slice()),
            (b"existing object".as_slice(), &[3][..])
        );

        assert_eq!(rt.checkpoint(2)?, 2);
        assert_eq!(
            rt.filesystem(DATASET, false)?.getattr(inode)?.size,
            2 * BLOCK_BYTES as u64
        );
        check_files(&rt, inode)?;
        let mut actual = Vec::new();
        assert_eq!(rt.copy_object(BUCKET, KEY, &mut actual)?, object);
        assert_eq!(actual, obj_bytes);

        let limit = i64::MAX as u64;
        validate_write(DATASET, 1, limit - 4, 4)?;
        for (off, bytes) in [
            (0, 0),
            (limit - 4, 5),
            (limit, 1),
            (u64::MAX, 1),
            (0, ApprovedWrite::MAX_BYTES + 1),
        ] {
            assert!(matches!(
                validate_write(DATASET, 1, off, bytes),
                Err(Error::InvalidArgument(_))
            ));
        }
        Ok(())
    }
}
