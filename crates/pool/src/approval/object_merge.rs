//! A merge decision carries a sealed cursor, the typed object entry and its bytes.
//! Replicas build their own extents. The journal cut, receipt, namespace, history and
//! cursor all move in the same checkpoint writer, including during recovery.
use super::{
    Footprint, Resource, Runtime,
    runtime::Action,
    slot_window::{SlotEntry, SlotWindow},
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
use model::{CommittedObject, Error, ObjectInfo, OperationId, Result, binary};
use objects::{BranchObjectEntry, decode_branch_entry, parse_dataset_obj_key};
use std::sync::Arc;
use volume::{
    Transaction,
    budget::MemoryLease,
    journal::{
        Record,
        approval::{Access, Checkpoint, Decision, Payload},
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
    _memory: MemoryLease,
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
        self.settle_pending(|| self.bound.shared.merges.slots.any(|_| true))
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
            kv::check_guarded_u64_delta_preflight(
                &self.bound.pool.store,
                &contracts::ops::quota_dataset_bytes_key(dataset),
                contracts::ops::QUOTA_BASELINE_READY_KEY,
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
            _memory: store.reserve_memory(payload.len() + 1024)?,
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
            if self.bound.shared.merges.slots.any(|_| true)?
                || self.bound.shared.objects.has_pending_key(dataset, key)?
            {
                return Err(Error::conflict("object approval pending"));
            }
        } else {
            self.settle_object(dataset, key)?;
        }
        self.bound.pool.store.snapshot()
    }

    fn settle_object(&self, dataset: model::DatasetId, key: &str) -> Result<()> {
        self.settle_merges()?;
        self.settle_pending(|| self.bound.shared.objects.has_pending_key(dataset, key))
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
            _memory: memory,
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

struct Installed {
    incarnation: [u8; 16],
    sequence: u64,
    change: Change,
    put: Option<(ObjectInfo, EncodedBlob, OperationId)>,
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

pub(super) struct View {
    blob: Arc<NativeBlob>,
    slots: SlotWindow<Installed>,
}

fn target(progress: &MergeProgress) -> Result<(model::DatasetId, &str)> {
    progress
        .next_cursor
        .as_deref()
        .and_then(parse_dataset_obj_key)
        .ok_or_else(|| Error::corruption("missing approved object cursor"))
}

impl View {
    pub(super) fn new(pool: &Pool) -> Result<Self> {
        Ok(Self {
            blob: pool.blob(),
            slots: SlotWindow::new(pool.store.clone(), "object merge")?,
        })
    }
    pub(super) fn has_pending_dataset(&self, dataset: model::DatasetId) -> Result<bool> {
        self.slots.read_slots(
            || false,
            |slots| {
                for row in slots.iter().flatten() {
                    if row.change.target()?.0 == dataset {
                        return Ok(true);
                    }
                }
                Ok(false)
            },
        )
    }

    pub(super) fn retire(&self, cut: &Checkpoint) -> Result<()> {
        self.slots.retire(cut)
    }

    pub(super) fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        self.slots.check_payload(&payload)?;
        let store = self.blob.store();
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
            return self.slots.insert(
                &payload,
                record,
                Arc::new(Installed {
                    incarnation: payload.incarnation(),
                    sequence: record.sequence(),
                    change: Change::Delete(dataset, key.to_owned(), source),
                    put: None,
                    _memory: memory,
                }),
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
            .get(&metadata::MetadataStore::retired_key(dataset))?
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
                    .encode_body(
                        &self.blob,
                        dataset,
                        cursor_len + entry_len,
                    )?;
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
        self.slots.insert(
            &payload,
            record,
            Arc::new(Installed {
                incarnation: payload.incarnation(),
                sequence: record.sequence(),
                change: Change::Merge(progress),
                put,
                _memory: installed,
            }),
        )
    }

    pub(super) fn checkpoint<'a>(
        &self,
        mut tx: Transaction<'a>,
        pool: &Pool,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
        event_guards: &mut Vec<contracts::s3_events::S3EventSeqGuard>,
    ) -> Result<(Transaction<'a>, bool)> {
        self.slots.check_payload(&payload)?;
        let row = self
            .slots
            .read_slots(
                || None,
                |slots| {
                    Ok(slots
                        .iter()
                        .flatten()
                        .find(|row| {
                            row.incarnation == payload.incarnation()
                                && row.sequence == record.sequence()
                        })
                        .cloned())
                },
            )?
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
}

#[test]
fn journal_body_shares_raw_chunks_and_releases_the_whole_frame() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(dir.path().join("replay.img"), 64 << 20)?,
        volume::Limits {
            cache_bytes: 0,
            ..Default::default()
        },
    )?);
    let blob = NativeBlob::initialize(store.clone())?;
    let dataset = model::DatasetId(77);
    let prefix = 273;
    let size = prefix + MAX_SMALL_BYTES;
    for seed in [1, 2] {
        let baseline = store.budget_stats().used_bytes;
        let memory = store.reserve_memory(size)?;
        let mut bytes = vec![0; size];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut bytes[prefix..]);
        let ptr = bytes.as_ptr();
        let expected = model::ChunkId::from_bytes(&bytes[prefix..]);
        let encoded = ReplayFrame {
            bytes,
            _memory: memory,
        }
        .encode_body(&blob, dataset, prefix)?;
        assert_eq!(encoded.content_hash(), expected);
        let mut offset = prefix;
        for chunk in &encoded.chunks {
            let raw = chunk.payload.as_ref().expect("distinct chunk").as_slice();
            assert_eq!(raw.as_ptr(), ptr.wrapping_add(offset));
            assert_eq!(model::ChunkId::from_bytes(raw), chunk.hash);
            offset += raw.len();
        }
        assert_eq!(offset, size);
        assert!(store.budget_stats().used_bytes >= baseline + size);
        drop(encoded);
        assert_eq!(store.budget_stats().used_bytes, baseline);
    }

    // A compressible body must still round-trip. Replaying it again should
    // take the verified dedup path and release the frame immediately.
    let repeat = || -> Result<EncodedBlob> {
        ReplayFrame {
            _memory: store.reserve_memory(size)?,
            bytes: vec![7; size],
        }
        .encode_body(&blob, dataset, prefix)
    };
    let first = repeat()?;
    let mut tx = store.begin_write()?;
    let receipt = blob.prepare_encoded_in(&mut tx, &first)?;
    drop(first);
    tx.commit()?;
    let mut actual = Vec::new();
    blob.read_range(&receipt, 0, receipt.logical_bytes, &mut actual)?;
    assert_eq!(actual, vec![7; MAX_SMALL_BYTES]);
    let baseline = store.budget_stats().used_bytes;
    let reused = repeat()?;
    assert!(
        reused
            .chunks
            .iter()
            .all(|chunk| chunk.verified.is_some() && chunk.payload.is_none())
    );
    assert!(store.budget_stats().used_bytes < baseline + size);
    drop(reused);
    assert_eq!(store.budget_stats().used_bytes, baseline);
    Ok(())
}
