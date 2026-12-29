//! Bounded journal extent manifest and SlabFabric-backed checkpoint helpers.
use super::{
    NativeBlob,
    batch::write_manifest,
    format::{MAX_BLOCK_CHUNKS, Stage, StageKind},
    keys,
};
use contracts::slab::{ExtentPtr, PTR_DELTA_BYTES};
use model::{DatasetId, Error, PreparedReceipt, Result, cdc};
use std::{io::Write, ops::Range};
use volume::kv::RawKv;
use volume::{Transaction, budget::WriteCost};

/// Compare and advance the immutable body's existing epoch when an additional
/// logical root names it. Never let a stale publisher resurrect a retired body.
pub(crate) struct RootProof {
    key: [u8; keys::MANIFEST_PREFIX_BYTES],
    retired: [u8; super::gc::RETIRED.len() + 24],
    before: [u8; Stage::ENCODED_BYTES],
    after: [u8; Stage::ENCODED_BYTES],
}

impl RootProof {
    pub(crate) fn capture(snapshot: &volume::Snapshot, receipt: &PreparedReceipt) -> Result<Self> {
        let dataset = receipt.dataset_id;
        let op = receipt.operation_id;
        let key = keys::stage(dataset, op);
        let retired = super::gc::retired_key(dataset, op);
        let mut stage = snapshot
            .get_with(&key, Stage::decode)?
            .ok_or(Error::NotFound)?;
        if stage.kind != StageKind::Committed
            || stage.receipt(dataset, op)? != *receipt
            || snapshot.get(&retired)?.is_some()
        {
            return Err(Error::conflict("immutable root changed"));
        }
        let before = stage.encode();
        stage.republish()?;
        Ok(Self {
            key,
            retired,
            before,
            after: stage.encode(),
        })
    }

    pub(crate) fn stage<'a>(
        &'a self,
        guards: &mut Vec<volume::KvGuard<'a>>,
        ops: &mut Vec<volume::KvOp<'a>>,
    ) {
        guards.push(volume::KvGuard::Equal(&self.key, &self.before));
        guards.push(volume::KvGuard::Absent(&self.retired));
        ops.push(volume::KvOp::Put(&self.key, &self.after));
    }
}

pub(crate) const MAX_FRAMES: usize = super::MAX_SMALL_BYTES.div_ceil(cdc::MIN_BYTES);

/// Named approvals publish one stage and one manifest row per group of pointers.
pub(crate) fn checkpoint_growth(growth: &mut volume::tree::Growth, pointers: usize, count: usize) {
    let stage = keys::stage(DatasetId(1), model::OperationId(1));
    growth.add(stage.len(), Some(Stage::ENCODED_BYTES), count);
    growth.bounded(
        keys::MANIFEST_KEY_BYTES,
        10 + pointers.min(MAX_BLOCK_CHUNKS) * (2 + PTR_DELTA_BYTES),
        pointers.div_ceil(MAX_BLOCK_CHUNKS) * count,
    );
}

/// Charge for checking the name of an approval with no surviving Blob receipt.
pub(crate) fn checkpoint_operation_identity_cost(receipt: &PreparedReceipt) -> WriteCost {
    use super::{gc::retired_key, keys};
    let dataset = receipt.dataset_id;
    let operation = receipt.operation_id;
    WriteCost {
        operations: 3,
        bytes: keys::stage(dataset, operation).len()
            + keys::shared_manifest(dataset, operation.into()).len()
            + retired_key(dataset, operation).len(),
    }
}

/// Cost of checkpointing a journal projection into compact Manifest + Stage KV rows.
pub(crate) fn checkpoint_cost(receipt: &PreparedReceipt, ptr_count: usize) -> WriteCost {
    let dataset = receipt.dataset_id;
    let operation = receipt.operation_id;
    let stage = keys::stage(dataset, operation).len();
    let mut cost = checkpoint_operation_identity_cost(receipt)
        + WriteCost {
            operations: 1,
            bytes: stage + Stage::ENCODED_BYTES,
        };
    let mut remaining = ptr_count;
    while remaining > 0 {
        let block_len = remaining.min(MAX_BLOCK_CHUNKS);
        remaining -= block_len;
        cost = cost
            + WriteCost {
                operations: 1,
                bytes: keys::MANIFEST_KEY_BYTES + 10 + block_len * (2 + PTR_DELTA_BYTES),
            };
    }
    cost
}

pub(crate) fn transfer_growth(growth: &mut volume::tree::Growth) {
    growth.add(keys::MANIFEST_PREFIX_BYTES, None, 1);
    growth.add(keys::MANIFEST_PREFIX_BYTES, Some(49), 1);
}

impl NativeBlob {
    pub(crate) fn read_journal(
        &self,
        receipt: &PreparedReceipt,
        ptrs: &[ExtentPtr],
        range: Range<u64>,
        output: &mut dyn Write,
    ) -> Result<()> {
        let Range { start: offset, end } = range;
        if end > receipt.logical_bytes {
            return Err(Error::InvalidArgument(
                "range exceeds Native S3 object".into(),
            ));
        }
        if offset == end {
            return Ok(());
        }
        let mut position = 0u64;
        for &ptr in ptrs {
            let logical = u64::from(ptr.raw_len);
            let next = position
                .checked_add(logical)
                .ok_or_else(|| Error::corruption("journal extent offset overflow"))?;
            if next > offset && position < end {
                let start = offset.saturating_sub(position) as usize;
                let stop = (end.min(next) - position) as usize;
                let bytes = self.inner.slab.get(&ptr)?;
                if bytes.len() != ptr.raw_len as usize {
                    return Err(Error::corruption(
                        "slab extent length differs from journal manifest",
                    ));
                }
                output.write_all(&bytes[start..stop])?;
            }
            position = next;
            if position >= end {
                return Ok(());
            }
        }
        Err(Error::corruption(
            "journal extent manifest shorter than requested range",
        ))
    }

    pub(crate) fn checkpoint_extents_in(
        &self,
        tx: &mut Transaction<'_>,
        receipt: &PreparedReceipt,
        ptrs: &[ExtentPtr],
        attempt: Option<model::OperationId>,
    ) -> Result<Vec<PreparedReceipt>> {
        let _active = self.enter()?;
        if tx.store_id() != self.inner.store.id() {
            return Err(Error::InvalidArgument(
                "journal transaction belongs to another pool".into(),
            ));
        }
        let dataset = receipt.dataset_id;
        let operation = receipt.operation_id;
        if tx
            .get(&super::gc::retired_key(dataset, operation))?
            .is_some()
        {
            return Err(Error::conflict("body retired"));
        }
        if let Some(existing) = tx.get(&keys::stage(dataset, operation))? {
            let stage = Stage::decode(&existing)?;
            if stage.kind == StageKind::Committed
                && stage.logical == receipt.logical_bytes
                && (attempt.is_some() || stage.chunks == ptrs.len() as u64)
                && stage.hash == receipt.content_hash
                && stage.shared == attempt.map(Into::into)
            {
                return Ok(vec![receipt.clone()]);
            }
            return Err(Error::Corruption(
                "journal Blob operation identity is occupied".into(),
            ));
        }
        if tx
            .get(&keys::shared_manifest(dataset, operation.into()))?
            .is_some()
        {
            return Err(Error::Corruption(
                "journal Blob operation identity is occupied".into(),
            ));
        }
        if let Some(attempt) = attempt {
            let key = keys::stage(dataset, attempt);
            let mut stage = Stage::decode(
                &tx.get(&key)?
                    .ok_or_else(|| Error::corruption("missing staged manifest"))?,
            )?;
            let shared = keys::shared_manifest(dataset, attempt.into());
            if stage.kind != StageKind::Prepared
                || tx.get(&super::gc::retired_key(dataset, attempt))?.is_some()
                || stage.hash != receipt.content_hash
                || stage.logical != receipt.logical_bytes
                || stage.shared.is_some()
                || stage.chunks == 0
                || tx.get(&shared)?.is_some()
            {
                return Err(Error::corruption("staged manifest differs from approval"));
            }
            stage.kind = StageKind::Committed;
            stage.shared = Some(attempt.into());
            tx.put(
                &shared,
                &super::format::SharedManifest::from_stage(&stage).encode(),
            )?;
            tx.put(&keys::stage(dataset, operation), &stage.encode())?;
            tx.delete(&key)?;
            return Ok(vec![receipt.clone()]);
        }
        let logical: u64 = ptrs.iter().map(|ptr| u64::from(ptr.raw_len)).sum();
        if logical != receipt.logical_bytes {
            return Err(Error::corruption(
                "journal extent lengths differ from Blob receipt",
            ));
        }
        write_manifest(tx, dataset, operation, 0, ptrs)?;
        let stage = Stage {
            kind: StageKind::Committed,
            merkle_digest: false,
            epoch: 1,
            logical: receipt.logical_bytes,
            chunks: ptrs.len() as u64,
            hash: receipt.content_hash,
            shared: None,
        };
        tx.put(&keys::stage(dataset, operation), &stage.encode())?;
        Ok(vec![stage.receipt(dataset, operation)?])
    }
}

/// Only internal publications may compare a retirement marker or edit a manifest.
pub(crate) fn manifest_key(key: &[u8]) -> bool {
    use super::keys::*;
    key.strip_prefix(super::gc::RETIRED)
        .is_some_and(|suffix| suffix.len() == 24)
        || key
            .strip_prefix(PREFIX)
            .is_some_and(|suffix| match suffix.first() {
                Some(&STAGE) => suffix.len() == 25,
                Some(&MANIFEST) => key.len() == MANIFEST_KEY_BYTES,
                _ => false,
            })
}

pub(crate) struct Stream {
    pub attempt: model::OperationId,
    pub stage: Stage,
    pub stored: u64,
    dataset: DatasetId,
}

impl Stream {
    pub fn new(dataset: DatasetId) -> Result<Self> {
        Ok(Self::named(dataset, super::identity::mint()?))
    }

    pub(crate) fn named(dataset: DatasetId, attempt: model::OperationId) -> Self {
        Self {
            attempt,
            stage: Stage::pending(1),
            stored: 0,
            dataset,
        }
    }

    pub fn prepare(
        &mut self,
        blob: &NativeBlob,
        input: &mut dyn std::io::Read,
        submit: impl Fn(Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        let _memory = blob
            .store()
            .reserve_memory(super::MAX_SMALL_BYTES + cdc::MAX_BYTES)?;
        let mut batch = super::StreamChunkBatcher::new();
        let mut hash = blake3::Hasher::new();
        let mut flush = |batch: &mut super::StreamChunkBatcher, digest| {
            let guard = batch.flush_into_scoped(blob.slab().as_ref())?;
            let result = self.append(blob, guard.extents(), digest, false, &submit);
            if result.is_ok() || matches!(result, Err(Error::OutcomeUnknown(_))) {
                let _ = guard.disarm_after_kv_commit();
            }
            result
        };
        super::stream_fastcdc_with_sketch(input, |raw, sketch| {
            if batch.should_flush_before(raw.len()) {
                flush(&mut batch, None)?;
            }
            batch.push(raw, sketch);
            hash.update(raw);
            Ok(())
        })?;
        flush(
            &mut batch,
            Some(model::ChunkId(*hash.finalize().as_bytes())),
        )
    }

    pub fn compose(
        &mut self,
        blob: &NativeBlob,
        sources: &[model::ObjectInfo],
        submit: impl Fn(Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        use model::{ChunkId, ObjectReference};
        let _memory = blob
            .store()
            .reserve_memory(2 * MAX_FRAMES * size_of::<ExtentPtr>())?;
        let mut ptrs = Vec::with_capacity(MAX_FRAMES);
        let mut hash = super::format::manifest_hasher();
        let mut merkle = sources.len() > 1;
        let flush = |stream: &mut Self, ptrs: &mut Vec<ExtentPtr>, digest, merkle| {
            let pins =
                super::MaterializedGuard::new(blob.slab().clone(), blob.slab().pin_batch(ptrs)?);
            let result = stream.append(blob, pins.ptrs(), digest, merkle, &submit);
            if result.is_ok() || matches!(result, Err(Error::OutcomeUnknown(_))) {
                pins.disarm();
            }
            ptrs.clear();
            result
        };
        let snapshot = blob.store().snapshot()?;
        for source in sources {
            let ObjectReference::Blob(receipt) = &source.reference else {
                return Err(Error::InvalidArgument(
                    "compose requires immutable sources".into(),
                ));
            };
            if receipt.dataset_id != self.dataset
                || source.dataset_id != self.dataset
                || receipt.logical_bytes != source.size
                || source.content_hash != Some(receipt.content_hash)
            {
                return Err(Error::InvalidArgument(
                    "compose source identity changed".into(),
                ));
            }
            let stage = super::read::stage(&snapshot, self.dataset, receipt.operation_id)?;
            if stage.kind != StageKind::Committed
                || stage.receipt(self.dataset, receipt.operation_id)? != *receipt
                || super::gc::retired(&snapshot, self.dataset, receipt.operation_id)?.is_some()
            {
                return Err(Error::conflict("compose source is no longer live"));
            }
            merkle |= stage.merkle_digest;
            let mut cursor = blob.manifest_borrowed(&snapshot, receipt, 0)?;
            while let Some((_, ptr)) = cursor.next_extent()? {
                if ptrs.len() == MAX_FRAMES {
                    flush(self, &mut ptrs, None, false)?;
                }
                let ptr = ptr.ok_or_else(|| Error::corruption("missing compose extent"))?;
                hash.update(&ptr.content_id.0);
                hash.update(&ptr.raw_len.to_be_bytes());
                ptrs.push(ptr);
            }
        }
        if ptrs.is_empty() {
            self.stage.hash = ChunkId::from_bytes(&[]);
            return Ok(());
        }
        let digest = if sources.len() == 1 {
            sources[0].content_hash.ok_or(Error::Unauthorized)?
        } else {
            ChunkId(*hash.finalize().as_bytes())
        };
        flush(self, &mut ptrs, Some(digest), merkle)
    }

    fn append(
        &mut self,
        blob: &NativeBlob,
        ptrs: &[ExtentPtr],
        hash: Option<model::ChunkId>,
        merkle: bool,
        submit: impl Fn(Vec<u8>) -> Result<()>,
    ) -> Result<()> {
        use contracts::storage::{KvBatchOp as Op, encode_tkv1_ops};
        let key = keys::stage(self.dataset, self.attempt);
        let prior = self.stage.encode();
        let mut next = self.stage.clone();
        let mut pages = Vec::new();
        let generation = blob.store().generation()?.max(1);
        for group in ptrs.chunks(MAX_BLOCK_CHUNKS) {
            pages.push((
                keys::manifest_key(self.dataset, self.attempt, next.logical),
                super::format::Block::encode_extents(generation, group)?,
            ));
            for ptr in group {
                next.logical = next
                    .logical
                    .checked_add(ptr.raw_len.into())
                    .ok_or_else(|| Error::InvalidArgument("manifest length overflow".into()))?;
                next.chunks += 1;
            }
        }
        if let Some(hash) = hash {
            next.kind = StageKind::Prepared;
            next.hash = hash;
            next.merkle_digest = merkle;
        }
        let encoded = next.encode();
        let retired = super::gc::retired_key(self.dataset, self.attempt);
        let mut ops = vec![
            Op::AssertAbsent(&retired),
            if self.stage.chunks == 0 {
                Op::AssertAbsent(&key)
            } else {
                Op::AssertEq(&key, &prior)
            },
        ];
        for (k, v) in &pages {
            ops.push(Op::AssertAbsent(k));
            ops.push(Op::Put(k, v));
        }
        ops.push(Op::Put(&key, &encoded));
        submit(encode_tkv1_ops(ops, 0)?)?;
        self.stage = next;
        self.stored += super::stored_bytes(ptrs);
        Ok(())
    }

    pub(crate) fn publish(
        &self,
        runtime: &crate::approval::Runtime,
        dataset: DatasetId,
        owner: Option<volume::KvGuard<'_>>,
        edits: &[volume::KvOp<'_>],
    ) -> Result<bool> {
        if dataset != self.dataset || self.stage.kind != StageKind::Prepared {
            return Err(Error::conflict("invalid prepared manifest"));
        }
        let key = keys::stage(dataset, self.attempt);
        let retired = super::gc::retired_key(dataset, self.attempt);
        let prepared = self.stage.encode();
        let mut root = self.stage.clone();
        root.kind = StageKind::Committed;
        let encoded = root.encode();
        let mut guards = vec![
            volume::KvGuard::Equal(&key, &prepared),
            volume::KvGuard::Absent(&retired),
        ];
        guards.extend(owner);
        let mut ops = edits.to_vec();
        ops.push(volume::KvOp::Put(&key, &encoded));
        runtime.publish_roots(&guards, &ops)
    }

    pub fn cancel(&self, submit: impl FnOnce(Vec<u8>) -> Result<()>) -> Result<()> {
        use contracts::storage::{KvBatchOp as Op, encode_tkv1_ops};
        if self.stage.chunks == 0 && self.stage.kind != StageKind::Prepared {
            return Ok(());
        }
        let key = keys::stage(self.dataset, self.attempt);
        let mut cancelled = self.stage.clone();
        cancelled.kind = StageKind::Aborted;
        submit(encode_tkv1_ops(
            [
                Op::AssertEq(&key, &self.stage.encode()),
                Op::Put(&key, &cancelled.encode()),
            ],
            0,
        )?)
    }
}
