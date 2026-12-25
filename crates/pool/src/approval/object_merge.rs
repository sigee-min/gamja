//! A merge decision carries a sealed cursor, the typed object entry and its bytes.
//! Replicas build their own extents. The journal cut, receipt, namespace, history and
//! cursor all move in the same checkpoint writer, including during recovery.
use super::{
    Footprint, Resource, Runtime,
    runtime::Action,
    slot_window::{ProjectedEntry, ProjectedKind, ProjectionWindow},
};
use crate::{
    Pool,
    blob::{EncodedBlob, MAX_SMALL_BYTES, NativeBlob},
};
use branch::{
    codec::{MERGE_PROGRESS_MAGIC, MergeProgress, decode_merge_progress, encode_merge_progress},
    keys,
};
use bytes::Bytes;
use contracts::{
    BlobPort,
    branch::ApplyReport,
    branch_cow::{BRANCH_OBJ_PREFIX, branch_obj_key, encode_object_preimage_bytes},
    branch_merge::ObjectMerge,
    s3_events::{ObjectRemovedKind, S3EventPublicationSource, codec::MAX_SOURCE_BYTES},
};
use filesystem::objects::{BranchObjectEntry, decode_branch_entry, parse_dataset_obj_key};
use model::{CommittedObject, Error, ObjectInfo, OperationId, Result, binary};
use std::sync::Arc;
use volume::{
    Transaction,
    budget::MemoryLease,
    journal::{
        Record,
        approval::{Access, Decision, Payload},
    },
};

const DELETE: &[u8; PREFIX] = binary::Magic::PoolObjectDelete
    .as_bytes()
    .first_chunk()
    .unwrap();
const HEADER: usize = Decision::HEADER_BYTES;
const PREFIX: usize = MERGE_PROGRESS_MAGIC.len();

pub(super) struct Stage {
    pub encoded: [u8; HEADER + PREFIX + 16],
    pub payload: Bytes,
    pub(super) memory: MemoryLease,
}

pub(super) fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(MERGE_PROGRESS_MAGIC) || decision.mutation.starts_with(DELETE)
}

/// Size both typed frames before fencing the source, including its exact raw cursor.
/// A record that cannot fit the journal must leave the branch editable.
pub(crate) fn merge_frames(
    store: &volume::Store,
    progress: &MergeProgress,
    receipt: Option<&model::PreparedReceipt>,
    metadata: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let cursor = encode_merge_progress(progress)?;
    let entry = encode_object_preimage_bytes(receipt.map(|r| (r, metadata)))?;
    let size = receipt.map_or(0, |r| r.logical_bytes);
    if size > MAX_SMALL_BYTES as u64
        || size.saturating_add((cursor.len() + entry.len()) as u64)
            > store.limits().max_transfer_bytes as u64
    {
        return Err(Error::ResourceExhausted(
            "object merge exceeds approval payload limit".into(),
        ));
    }
    Ok((cursor, entry))
}

impl Runtime {
    pub(super) fn settle_merges(&self) -> Result<()> {
        self.settle_pending(|| {
            self.bound
                .shared
                .projection
                .any(|row| row.as_merge().is_some())
        })
        .map_err(|e| {
            self.fence_poisoned(&format!(
                "approved merge checkpoint failed, reopen required: {e}"
            ))
        })
    }

    // Hold the object barrier from this check through checkpoint. A rejected
    // quota delta must never become a committed journal decision.
    pub(super) fn preflight_namespace_change(
        &self,
        dataset: model::DatasetId,
        key: &str,
        condition: model::ObjectCondition,
        new_size: u64,
    ) -> Result<Option<ObjectInfo>> {
        self.settle_object(dataset, key)?;
        let current = match self.head_object(dataset, key) {
            Ok(info) => Some(info),
            Err(Error::NotFound) => None,
            Err(error) => return Err(error),
        };
        crate::storage::check_condition(condition, current.as_ref())?;
        if dataset != model::DatasetId::SYSTEM {
            let old_size = current.as_ref().map_or(0, |o| o.size);
            volume::kv::check_guarded_u64_delta_preflight(
                &self.bound.pool.store,
                &contracts::ops::quota_dataset_bytes_key(dataset),
                contracts::ops::signed_usage_delta(new_size, old_size),
            )?;
        }
        Ok(current)
    }

    pub(super) fn approve_delete(&self, dataset: model::DatasetId, key: &str) -> Result<()> {
        let store = &self.bound.pool.store;
        let cursor = branch_obj_key(dataset, key)?;
        let source = self
            .bound
            .pool
            .object_storage(dataset)
            .metadata
            .capture_s3_source(dataset, key, ObjectRemovedKind::Delete)?;
        let payload = if let Some(source) = source {
            let mut bytes = binary::BinaryWriter::with_capacity(MAX_SOURCE_BYTES + cursor.len());
            source.write_identity(&mut bytes)?;
            bytes.write_bytes(&cursor);
            Bytes::from(bytes.into_bytes())
        } else {
            Bytes::from(cursor)
        };
        let mut encoded = [0; HEADER + PREFIX + 16];
        encoded[HEADER..HEADER + PREFIX].copy_from_slice(DELETE);
        encoded[HEADER + PREFIX..].copy_from_slice(&blake3::hash(&payload).as_bytes()[..16]);
        let stage = Stage {
            encoded,
            memory: store.reserve_memory(payload.len() + 1024)?,
            payload,
        };
        self.submit_namespace_change(dataset, stage)
    }

    pub(crate) fn settled_object_snapshot(
        &self,
        dataset: model::DatasetId,
        key: &str,
        read_only: bool,
    ) -> Result<volume::Snapshot> {
        let _barrier = self.enter_barrier(self.object_footprint(dataset, key)?)?;
        if read_only {
            if self.bound.shared.projection.any(|row| {
                row.as_merge().is_some()
                    || row
                        .as_object()
                        .is_some_and(|o| o.object.dataset_id == dataset && o.object.key == key)
            })? {
                return Err(Error::conflict("object approval pending"));
            }
        } else {
            self.settle_object(dataset, key)?;
        }
        self.bound.pool.store.snapshot()
    }

    fn settle_object(&self, dataset: model::DatasetId, key: &str) -> Result<()> {
        self.settle_merges()?;
        self.settle_pending(|| {
            crate::object_approval::has_pending_key(&self.bound.shared.projection, dataset, key)
        })
    }

    pub(super) fn merge_object(&self, req: ObjectMerge<'_>) -> Result<()> {
        self.require_writable()?;
        let ObjectMerge {
            dataset,
            key,
            condition,
            receipt,
            metadata,
            ctx,
        } = req;
        if !ctx.target_branch.is_main()
            || ctx.cursor != branch_obj_key(dataset, key)?
            || receipt.is_some_and(|r| r.dataset_id != dataset)
        {
            return Err(Error::InvalidArgument(
                "invalid merge object identity".into(),
            ));
        }
        contracts::object_meta::validate_application_metadata(metadata)?;
        // The inline barrier owns the exact object through checkpoint. Its journal
        // submission only takes the merge resource, never a second object lock.
        let barrier = self.enter_barrier(self.object_footprint(dataset, key)?)?;
        let size = receipt.map_or(0, |r| r.logical_bytes);
        let current = self.preflight_namespace_change(dataset, key, condition, size)?;
        let pool = &self.bound.pool;
        let snap = pool.store.snapshot()?;
        let mut progress = snap
            .get_with(
                &keys::branch_merge_key(&ctx.merge_id)?,
                decode_merge_progress,
            )?
            .ok_or(Error::NotFound)?;
        if snap.get_with(&keys::branch_merge_binding_key(&ctx.source_branch), |v| {
            Ok(v == ctx.merge_id.as_bytes())
        })? != Some(true)
        {
            return Err(Error::conflict("merge source binding changed"));
        }
        progress.advance(ctx, ApplyReport::Applied)?;
        drop(snap);
        let generation = current
            .as_ref()
            .map_or(0, |o| o.generation)
            .checked_add(1)
            .ok_or_else(|| Error::conflict("namespace generation exhausted"))?;
        let (cursor, entry) = merge_frames(&pool.store, &progress, receipt, metadata)?;
        let overhead = cursor.len() + entry.len();
        let memory = pool.store.reserve_memory(overhead + size as usize)?;
        let mut body = Vec::with_capacity(overhead + size as usize);
        body.extend_from_slice(&cursor);
        body.extend_from_slice(&entry);
        if let Some(receipt) = receipt {
            pool.blob.read_range(receipt, 0, size, &mut body)?;
            if body.len() != overhead + size as usize
                || model::ChunkId::from_bytes(&body[overhead..]) != receipt.content_hash
            {
                return Err(Error::corruption(
                    "merge body does not match the frozen receipt",
                ));
            }
        }
        let mut encoded = [0; HEADER + PREFIX + 16];
        encoded[HEADER..HEADER + PREFIX].copy_from_slice(MERGE_PROGRESS_MAGIC);
        let header = &mut encoded[HEADER + PREFIX..];
        header[..4]
            .copy_from_slice(&binary::checked_u32_len(cursor.len(), "merge cursor")?.to_be_bytes());
        header[4..8]
            .copy_from_slice(&binary::checked_u32_len(entry.len(), "merge entry")?.to_be_bytes());
        header[8..].copy_from_slice(&generation.to_be_bytes());
        let stage = Stage {
            encoded,
            payload: Bytes::from(body),
            memory,
        };
        let result = self.submit_namespace_change(dataset, stage);
        drop(barrier);
        result
    }

    fn submit_namespace_change(&self, dataset: model::DatasetId, stage: Stage) -> Result<()> {
        let footprint = Footprint::Single([Access {
            resource: Resource::Merge(dataset),
            start: 0,
            end: 1,
            write: true,
        }]);
        self.admit(footprint, None, 0)?
            .submit(Action::Merge(Box::new(stage)), 0)?
            .blocking_wait()?;
        self.settle_merges()
    }
}

enum Change {
    Merge(MergeProgress),
    Delete(
        model::DatasetId,
        String,
        Option<S3EventPublicationSource<ObjectRemovedKind>>,
    ),
}

impl Change {
    fn target(&self) -> Result<(model::DatasetId, &str)> {
        match self {
            Self::Merge(progress) => target(progress),
            Self::Delete(dataset, key, _) => Ok((*dataset, key)),
        }
    }
}

// A raw chunk can retain the entire journal allocation, including the
// cursor and receipt. Charge it once until the last Bytes slice drops.
struct ReplayFrame {
    bytes: Vec<u8>,
    _memory: MemoryLease,
}

impl AsRef<[u8]> for ReplayFrame {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl ReplayFrame {
    fn encode_body(
        self,
        blob: &NativeBlob,
        dataset: model::DatasetId,
        offset: usize,
    ) -> Result<EncodedBlob> {
        let body = Bytes::from_owner(self).slice(offset..);
        blob.encode_frozen_small(dataset, &body)
    }
}

pub(crate) struct Installed {
    change: Change,
    put: Option<(ObjectInfo, EncodedBlob, OperationId)>,
    _memory: MemoryLease,
}

fn target(progress: &MergeProgress) -> Result<(model::DatasetId, &str)> {
    progress
        .next_cursor
        .as_deref()
        .and_then(parse_dataset_obj_key)
        .ok_or_else(|| Error::corruption("missing approved object cursor"))
}

pub(crate) fn entry_dataset(installed: &Installed) -> Result<model::DatasetId> {
    installed.change.target().map(|(dataset, _)| dataset)
}

pub(super) fn project(
    projection: &ProjectionWindow,
    pool: &Pool,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<()> {
    projection.check_payload(&payload)?;
    let store = pool.blob.store();
    if record.payload_bytes() > store.limits().max_transfer_bytes as u64 {
        return Err(Error::corruption("oversized object merge"));
    }
    let size = record.payload_bytes() as usize;
    let mut memory = store.reserve_memory(size + 1024)?;
    let mut bytes = vec![0; size];
    payload.read(&mut bytes)?;
    if let Some(tag) = decision.mutation.strip_prefix(DELETE) {
        if tag != &blake3::hash(&bytes).as_bytes()[..16] {
            return Err(Error::corruption("invalid approved namespace deletion"));
        }
        // A bare cursor begins with 0x82. An event identity begins with a
        // bounded big-endian bucket length (at most 256).
        let mut input = binary::BinaryReader::new(&bytes, "approved deletion");
        let source = if bytes.starts_with(BRANCH_OBJ_PREFIX) {
            None
        } else {
            Some(S3EventPublicationSource::read_identity(
                &mut input,
                ObjectRemovedKind::Delete,
            )?)
        };
        let cursor = input.remaining();
        let (dataset, key) =
            parse_dataset_obj_key(cursor).ok_or_else(|| Error::corruption("bad delete key"))?;
        if branch_obj_key(dataset, key)? != cursor {
            return Err(Error::corruption("invalid approved delete cursor"));
        }
        return projection.insert(
            &payload,
            record,
            Arc::new(ProjectedEntry::new(
                payload.incarnation(),
                record.sequence(),
                payload.checkpoint_reader(),
                ProjectedKind::Merge(Box::new(Installed {
                    change: Change::Delete(dataset, key.to_owned(), source),
                    put: None,
                    _memory: memory,
                })),
            )),
        );
    }
    let header = decision
        .mutation
        .strip_prefix(MERGE_PROGRESS_MAGIC)
        .filter(|v| v.len() == 16)
        .ok_or_else(|| Error::corruption("invalid merge decision"))?;
    let cursor_len = binary::read_u32_be(&header[..4])? as usize;
    let entry_len = binary::read_u32_be(&header[4..8])? as usize;
    let generation = binary::read_u64_be(&header[8..])?;
    memory.resize(size)?;
    let (cursor, rest) = bytes
        .split_at_checked(cursor_len)
        .ok_or_else(|| Error::corruption("short merge cursor"))?;
    let (entry, body) = rest
        .split_at_checked(entry_len)
        .ok_or_else(|| Error::corruption("short merge entry"))?;
    let installed = store.reserve_memory(cursor_len * 2 + entry_len + 1024)?;
    let progress = decode_merge_progress(cursor)?;
    let (dataset, key) = target(&progress)?;
    let put = if store
        .get(&filesystem::metadata::MetadataStore::retired_key(dataset))?
        .is_some()
    {
        None
    } else {
        match decode_branch_entry(entry)? {
            BranchObjectEntry::Deleted if body.is_empty() => None,
            BranchObjectEntry::LiveReceipt {
                mut receipt,
                application_metadata,
                ..
            } => {
                let encoded = ReplayFrame {
                    bytes,
                    _memory: memory,
                }
                .encode_body(&pool.blob, dataset, cursor_len + entry_len)?;
                if receipt.dataset_id != dataset
                    || encoded.logical_bytes() != receipt.logical_bytes
                    || encoded.content_hash() != receipt.content_hash
                {
                    return Err(Error::corruption("approved merge receipt mismatch"));
                }
                let operation = OperationId(payload.operation_id_for(&decision, 0));
                receipt.operation_id = operation;
                let object = ObjectInfo::from_blob(
                    CommittedObject {
                        dataset_id: dataset,
                        key: key.to_owned(),
                        generation,
                        receipt,
                    },
                    application_metadata,
                )?;
                Some((object, encoded, operation))
            }
            _ => return Err(Error::corruption("merge delete carried data")),
        }
    };
    projection.insert(
        &payload,
        record,
        Arc::new(ProjectedEntry::new(
            payload.incarnation(),
            record.sequence(),
            payload.checkpoint_reader(),
            ProjectedKind::Merge(Box::new(Installed {
                change: Change::Merge(progress),
                put,
                _memory: installed,
            })),
        )),
    )
}

pub(super) fn checkpoint_growth(
    decision: &Decision<'_>,
    payload: &[u8],
    growth: &mut volume::tree::Growth,
) -> Result<()> {
    if decision.mutation.starts_with(DELETE) {
        crate::object_approval::namespace_growth(
            growth,
            payload.len().min(model::MAX_OBJECT_KEY_BYTES),
            None,
            true,
        );
        return Ok(());
    }
    let header = decision
        .mutation
        .get(PREFIX..PREFIX + 8)
        .ok_or_else(|| Error::corruption("short merge header"))?;
    let cursor = binary::read_u32_be(&header[..4])? as usize;
    let entry = binary::read_u32_be(&header[4..])? as usize;
    let progress = decode_merge_progress(
        payload
            .get(..cursor)
            .ok_or_else(|| Error::corruption("short merge cursor"))?,
    )?;
    let (_, key) = target(&progress)?;
    growth.add(
        keys::branch_merge_key(&progress.merge_id)?.len(),
        Some(cursor),
        1,
    );
    crate::object_approval::namespace_growth(
        growth,
        key.len(),
        Some(entry.min(model::MAX_META_BYTES)),
        false,
    );
    let body = payload.len().saturating_sub(cursor + entry);
    crate::blob::journal::checkpoint_growth(growth, body.div_ceil(model::cdc::MIN_BYTES), 1);
    Ok(())
}

pub(super) fn checkpoint<'a>(
    projection: &ProjectionWindow,
    mut tx: Transaction<'a>,
    pool: &Pool,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
    event_guards: &mut Vec<contracts::s3_events::S3EventSeqGuard>,
) -> Result<(Transaction<'a>, bool)> {
    projection.check_payload(&payload)?;
    let entry = projection
        .find_slot(|row| {
            row.as_merge().is_some()
                && row.incarnation == payload.incarnation()
                && row.sequence == record.sequence()
        })?
        .ok_or_else(|| Error::corruption("merge approval missing from projection"))?;
    let row = entry
        .as_merge()
        .ok_or_else(|| Error::corruption("merge approval missing from projection"))?;
    let (dataset, key) = row.change.target()?;
    if super::dataset::drop_retired(&mut tx, dataset)? {
        return Ok((tx, true));
    }
    let progress = match &row.change {
        Change::Merge(progress) => progress,
        Change::Delete(_, _, source) => {
            return Ok((
                pool.object_storage(dataset).metadata.stage_native_delete(
                    tx,
                    dataset,
                    key,
                    source.as_ref(),
                    event_guards,
                )?,
                true,
            ));
        }
    };
    let merge_key = keys::branch_merge_key(&progress.merge_id)?;
    let current = decode_merge_progress(
        &tx.get(&merge_key)?
            .ok_or_else(|| Error::corruption("missing merge intent"))?,
    )?;
    if current.source_branch != progress.source_branch
        || current.target_branch != progress.target_branch
    {
        return Err(Error::corruption("approved merge identity changed"));
    }
    let mut tx = if let Some((object, encoded, operation)) = &row.put {
        if operation.0 != payload.operation_id_for(&decision, 0) {
            return Err(Error::corruption("wrong approved merge identity"));
        }
        // Branch merges have no S3 publication source.
        pool.metadata
            .stage_native_object(tx, object, None, event_guards, |raw| {
                pool.blob
                    .prepare_named_encoded_in(raw, &[encoded], Some(&[*operation]))
            })?
    } else {
        pool.metadata
            .stage_native_delete(tx, dataset, key, None, event_guards)?
    };
    // A follower may learn a later completion in the same commit prefix.
    if !current.completed && current.next_cursor < progress.next_cursor {
        tx.put(&merge_key, &encode_merge_progress(progress)?)?;
    }
    Ok((tx, true))
}
