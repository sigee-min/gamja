//! Internal TKV1 commands. A dataset ID is its incarnation and is never reused.
//! Each replica consumes its own bounded prefix (extent locations are local).
//! The durable batch number, unlike the row count, is identical across replicas.
use super::{Runtime, table_kv};
use crate::{BlobPurgeBatch, Pool};
use contracts::{
    binary_serde::{LenWidth, WireConfig, decode_exact, encode_into},
    storage::{KvBatchOp, encode_tkv1_ops},
};
use filesystem::metadata::MetadataStore;
use model::{
    DatasetId, Error, Result,
    binary::{Endian, seal_blake3_frame, verify_blake3_frame},
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use volume::journal::approval::ProjectionOrigin;

const PREFIX: &[u8] = b"\x80pool/retire/command/v1/";
const LIMIT: usize = 64;
static DROPPED: AtomicU64 = AtomicU64::new(0);
pub(super) fn retired_dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}
pub(crate) fn drop_retired(tx: &mut volume::Transaction<'_>, dataset: DatasetId) -> Result<bool> {
    let retired = tx.get(&MetadataStore::retired_key(dataset))?.is_some();
    if retired {
        DROPPED.fetch_add(1, Ordering::Relaxed);
    }
    Ok(retired)
}

pub(super) fn is_command(key: &[u8]) -> bool {
    key.starts_with(PREFIX) && key.len() == PREFIX.len() + 8
}
fn command_key(ds: DatasetId) -> Vec<u8> {
    [PREFIX, &ds.0.to_be_bytes()].concat()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
enum Stage {
    Outbox,
    Metadata,
    Filesystem,
    Blobs,
    Finish,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Cursor {
    shard: u32,
    sequence: u64,
    stage: Stage,
    deleted: u8,
}

const CURSOR_WIRE: WireConfig = WireConfig {
    endian: Endian::Big,
    str_len: LenWidth::U16,
    seq_len: LenWidth::U16,
    max_str_bytes: 0,
    max_bytes: 0,
    max_seq_len: 0,
    max_depth: 2,
    reject_non_finite_floats: false,
    label: "dataset purge cursor",
};

impl Cursor {
    fn encode(self, key: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(14);
        let _ = encode_into(&mut buf, &self, CURSOR_WIRE);
        seal_blake3_frame(key, &buf)
    }
    fn decode(key: &[u8], value: &[u8]) -> Result<Self> {
        let cursor: Self = decode_exact(verify_blake3_frame(value, key, 14)?, CURSOR_WIRE)?;
        if cursor.sequence == 0 || usize::from(cursor.deleted) > LIMIT {
            return Err(Error::corruption("invalid purge cursor"));
        }
        Ok(cursor)
    }
}

fn current(pool: &Pool, ds: DatasetId, key: &[u8]) -> Result<Option<Cursor>> {
    let snapshot = pool.store.snapshot()?;
    let value = match snapshot.get(&MetadataStore::retired_key(ds))? {
        Some(value) => Some(value),
        None => snapshot.get(key)?,
    };
    value.as_deref().map(|v| Cursor::decode(key, v)).transpose()
}

fn fenced(pool: &Pool, ds: DatasetId) -> Result<()> {
    if ds == DatasetId::SYSTEM
        || !branch::history_pins::dataset_is_retiring(&pool.store.snapshot()?, ds)?
    {
        return Err(Error::Conflict("missing dataset retirement fence".into()));
    }
    Ok(())
}

fn prepare_stage(pool: &Pool, ds: DatasetId, previous: Option<Cursor>, next: Stage) -> Result<()> {
    // The proposer may have dropped uncheckpointed approvals while this
    // replica checkpointed them. Keep the old cursor and projection origin
    // until the next stage can commit. Replay resumes at the remaining prefix.
    if let Some(prev) = previous {
        match (prev.stage, next) {
            (Stage::Metadata, Stage::Filesystem) if prev.deleted != 0 => {
                while pool
                    .metadata
                    .purge_dataset_batch(ds, LIMIT, |_, _| Ok(()))?
                    != 0
                {}
            }
            (Stage::Filesystem, Stage::Blobs) if prev.deleted != 0 => {
                while pool.apply_filesystem_purge(ds, LIMIT, false, |_| Vec::new())? != 0 {}
            }
            _ => {}
        }
    }
    if next == Stage::Finish && !previous.is_some_and(|p| p.stage == Stage::Blobs) {
        return Err(Error::corruption("dataset completion before blob purge"));
    }
    // A terminal marker is installed on the first metadata batch. Its
    // presence alone does not prove that the last live root is gone.
    if matches!(next, Stage::Filesystem | Stage::Blobs | Stage::Finish)
        && (!pool.metadata.is_retired(ds)? || pool.metadata.dataset_key_count(ds)? != 0)
    {
        return Err(Error::Conflict("dataset metadata purge incomplete".into()));
    }
    Ok(())
}

pub(super) fn command_growth(growth: &mut volume::tree::Growth) {
    // One purge cut and its acknowledgement. Deleted rows can widen separators.
    growth.add(0, None, LIMIT + 3);
    // Metadata can register five tables. A blob cut keeps one pending
    // pointer and one release intent until the next cut consumes them.
    growth.bounded(128, 128, 6);
    growth.bounded(
        contracts::slab::release_intent::RELEASE_INTENT_KEY_LEN,
        volume::tree::MAX_VALUE_BYTES,
        1,
    );
    growth.add(
        MetadataStore::retired_key(DatasetId(1)).len(),
        Some(volume::tree::WISK_KEY_INLINE_MAX_BYTES),
        1,
    );
}

pub(super) fn project(
    pool: &Pool,
    key: &[u8],
    value: &[u8],
    origin: Option<ProjectionOrigin>,
) -> Result<()> {
    let ds = DatasetId(model::binary::read_u64_be(&key[PREFIX.len()..])?);
    let cmd = Cursor::decode(key, value)?;
    let previous = current(pool, ds, key)?;
    let sequence = previous.map_or(0, |p| p.sequence);
    if sequence >= cmd.sequence {
        return Ok(());
    }
    if sequence + 1 != cmd.sequence
        || cmd.deleted != 0
        || previous.is_some_and(|p| p.shard != cmd.shard || p.stage > cmd.stage)
        || crate::microstore::read_persisted_shard_id(&pool.store)?
            .is_some_and(|id| id != cmd.shard)
    {
        return Err(Error::corruption(
            "dataset purge outside fenced shard cursor",
        ));
    }
    fenced(pool, ds)?;
    prepare_stage(pool, ds, previous, cmd.stage)?;
    let marker = MetadataStore::retired_key(ds);
    let destination = if cmd.stage == Stage::Outbox {
        key
    } else {
        &marker
    };
    let ack = |count: usize| {
        let mut writes = vec![(
            destination.to_vec(),
            Cursor {
                deleted: count as u8,
                ..cmd
            }
            .encode(key),
        )];
        if let Some(mark) = &origin {
            writes.push((mark.key().to_vec(), mark.value().to_vec()));
        }
        writes
    };
    let stage = |raw: &mut dyn volume::kv::RawKv, count: usize| -> Result<()> {
        let before = match raw.get(&marker)? {
            Some(v) => Some(v),
            None => raw.get(key)?,
        };
        if before
            .as_deref()
            .map(|v| Cursor::decode(key, v))
            .transpose()?
            != previous
        {
            return Err(Error::Conflict("concurrent dataset purge".into()));
        }
        if cmd.stage == Stage::Metadata && previous.is_some_and(|p| p.stage == Stage::Outbox) {
            raw.delete(key)?;
        }
        for (k, v) in ack(count) {
            raw.put(&k, &v)?;
        }
        Ok(())
    };
    match cmd.stage {
        Stage::Outbox => pool.metadata.purge_dataset_outbox_batch(ds, LIMIT, stage)?,
        Stage::Metadata => pool.metadata.purge_dataset_batch(ds, LIMIT, stage)?,
        Stage::Filesystem => pool.apply_filesystem_purge(ds, LIMIT, origin.is_some(), ack)?,
        Stage::Blobs | Stage::Finish => {
            if pool.contains_filesystem(ds)? || pool.dataset_payload_hold(ds)?.is_some() {
                return Err(Error::Conflict(
                    "dataset still has live payload roots".into(),
                ));
            }
            // Only acknowledge Finish in the empty transaction. Every earlier
            // batch persists its own release intent and the next call finishes
            // any outstanding slab acknowledgement before scanning again.
            loop {
                let deleted = pool.blob.apply_dataset_purge(ds, LIMIT, |raw, count| {
                    if cmd.stage == Stage::Finish && count != 0 {
                        Ok(())
                    } else {
                        stage(raw, count)
                    }
                })?;
                if cmd.stage != Stage::Finish || deleted == 0 {
                    break deleted;
                }
            }
        }
    };
    Ok(())
}

impl Runtime {
    fn purge(&self, ds: DatasetId, stage: Stage) -> Result<usize> {
        self.require_writable()?;
        let pool = self.pool();
        fenced(pool, ds)?;
        let key = command_key(ds);
        let previous = current(pool, ds, &key)?;
        if previous.is_some_and(|p| p.shard != self.shard_id()) {
            return Err(Error::Conflict("purge shard changed".into()));
        }
        if previous.is_some_and(|p| p.stage > stage) {
            return Ok(0);
        }
        if previous.is_some_and(|p| p.stage == stage && p.deleted == 0) {
            return Ok(0);
        }
        let sequence = previous
            .map_or(0, |p| p.sequence)
            .checked_add(1)
            .ok_or_else(|| Error::corruption("purge sequence exhausted"))?;
        let cursor = Cursor {
            shard: self.shard_id(),
            sequence,
            stage,
            deleted: 0,
        };
        let value = cursor.encode(&key);
        if let Some(coord) = self.quorum() {
            let payload = encode_tkv1_ops([KvBatchOp::Put(&key, &value)], 256)?;
            let batch =
                table_kv::ValidatedTableKvBatch::purge(&pool.store, payload.into(), coord.term())?;
            self.submit_kv_batch(ds.0, batch)?;
        } else {
            self.require_writable()?;
            project(pool, &key, &value, None)?;
        }
        self.require_writable()?;
        let ack = current(pool, ds, &key)?
            .filter(|p| p.sequence == sequence && p.stage == stage && p.shard == cursor.shard)
            .ok_or_else(|| Error::outcome_unknown("missing shard purge acknowledgement"))?;
        Ok(usize::from(ack.deleted))
    }

    pub fn purge_dataset_outbox_batch(&self, ds: DatasetId) -> Result<usize> {
        self.purge(ds, Stage::Outbox)
    }
    pub fn purge_dataset_metadata_batch(&self, ds: DatasetId) -> Result<usize> {
        if !self.checkpoint_for_retirement(ds)? {
            return Err(Error::Conflict("dataset checkpoint pending".into()));
        }
        self.purge(ds, Stage::Metadata)
    }
    pub fn purge_filesystem_dataset_batch(&self, ds: DatasetId) -> Result<usize> {
        self.purge(ds, Stage::Filesystem)
    }
    /// Caller holds the retention fence across checks on all mounted shards.
    pub fn purge_dataset_blobs_batch(
        &self,
        ds: DatasetId,
        _fence: &crate::backup::WormRetentionFence,
    ) -> Result<BlobPurgeBatch> {
        if let Some(reason) = self.pool().dataset_payload_hold(ds)? {
            return Ok(BlobPurgeBatch::Deferred(reason));
        }
        let deleted = self.purge(ds, Stage::Blobs)?;
        if deleted == 0 {
            self.purge(ds, Stage::Finish)?;
        }
        Ok(BlobPurgeBatch::Purged(deleted))
    }
}
