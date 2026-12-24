use super::active::{ControlRecord, decode, encode};
use contracts::{
    containers::UploadActivity,
    storage::{CATALOG_PROTOCOL_KV_PREFIX, KvBatchOp, KvDurabilityPort},
    table::{AttributeValue, KeyCondition, PartitionDirectoryPort, QueryReq, TableName, TablePort},
};
use model::{ChunkId, DatasetId, Error, Result};
use parking_lot::Mutex;
use pool::ReadSnapshotPort;
use std::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};

/// Catalog `control` row key; written only by [`CatalogKv::init_control`] and [`CatalogKv::commit`].
pub(super) const CONTROL_KEY: &str = "control";
const MAX_CATALOG_VALUE_BYTES: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum KvCondition {
    Any,
    Missing,
}

pub(super) struct KvMutation {
    pub(super) key: String,
    pub(super) condition: KvCondition,
    pub(super) value: Option<Vec<u8>>,
}

pub(super) fn put_kv(key: String, value: Vec<u8>) -> KvMutation {
    KvMutation {
        key,
        condition: KvCondition::Any,
        value: Some(value),
    }
}

/// Atomic pure-KV store over shard-scoped [`KvDurabilityPort`] and read-only [`ReadSnapshotPort`]
/// for cluster-durable container catalog metadata.
pub(super) struct CatalogKv {
    reads: Arc<dyn ReadSnapshotPort>,
    durability: Arc<dyn KvDurabilityPort>,
    write_lock: Mutex<()>,
}

impl CatalogKv {
    pub(super) fn new(
        reads: Arc<dyn ReadSnapshotPort>,
        durability: Arc<dyn KvDurabilityPort>,
    ) -> Self {
        Self {
            reads,
            durability,
            write_lock: Mutex::new(()),
        }
    }

    fn full_key(key: &str) -> Result<Vec<u8>> {
        if key.is_empty()
            || CATALOG_PROTOCOL_KV_PREFIX.len() + key.len() > volume::tree::MAX_KEY_BYTES
        {
            return Err(Error::InvalidArgument("invalid catalog record key".into()));
        }
        let mut out = Vec::with_capacity(CATALOG_PROTOCOL_KV_PREFIX.len() + key.len());
        out.extend_from_slice(CATALOG_PROTOCOL_KV_PREFIX);
        out.extend_from_slice(key.as_bytes());
        Ok(out)
    }

    fn encode_inline(bytes: &[u8]) -> Result<Vec<u8>> {
        if bytes.len() > MAX_CATALOG_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "catalog record exceeds bound".into(),
            ));
        }
        let mut row = Vec::with_capacity(42 + bytes.len());
        row.extend([1, 0]);
        row.extend(ChunkId::from_bytes(bytes).0);
        row.extend((bytes.len() as u64).to_be_bytes());
        row.extend(bytes);
        Ok(row)
    }

    fn decode_inline(row: &[u8]) -> Result<Vec<u8>> {
        if row.len() < 42 || row[0] != 1 || row[1] != 0 {
            return Err(Error::Corruption("invalid catalog record envelope".into()));
        }
        let len_bytes: [u8; 8] = row[34..42]
            .try_into()
            .map_err(|_| Error::Corruption("invalid catalog record length".into()))?;
        let len = u64::from_be_bytes(len_bytes) as usize;
        if len > MAX_CATALOG_VALUE_BYTES || row.len() != 42 + len {
            return Err(Error::Corruption("invalid catalog record length".into()));
        }
        let payload = &row[42..];
        if ChunkId::from_bytes(payload).0 != row[2..34] {
            return Err(Error::Corruption("catalog record checksum mismatch".into()));
        }
        Ok(payload.to_vec())
    }

    pub(super) fn load(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let full = Self::full_key(key)?;
        let snapshot = self.reads.snapshot()?;
        snapshot.get_with(&full, Self::decode_inline)
    }

    pub(super) fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<String>, Option<String>)> {
        let full_prefix = if prefix.is_empty() {
            CATALOG_PROTOCOL_KV_PREFIX.to_vec()
        } else {
            Self::full_key(prefix)?
        };
        let full_after = after.map(Self::full_key).transpose()?;
        let snapshot = self.reads.snapshot()?;
        let page = snapshot.scan_prefix(&full_prefix, full_after.as_deref(), limit)?;
        let mut keys = Vec::with_capacity(page.entries.len());
        for (raw_key, _) in &page.entries {
            let suffix = raw_key
                .strip_prefix(CATALOG_PROTOCOL_KV_PREFIX)
                .ok_or_else(|| Error::Corruption("invalid catalog prefix key".into()))?;
            let key = std::str::from_utf8(suffix)
                .map_err(|_| Error::Corruption("non-utf8 catalog key".into()))?
                .to_owned();
            keys.push(key);
        }
        let next_cursor = page.next_cursor.as_ref().and_then(|_| keys.last().cloned());
        Ok((keys, next_cursor))
    }

    /// Durably create the epoch-0 `control` row exactly once; a no-op when it already exists.
    pub(super) fn init_control(&self, initial: &ControlRecord) -> Result<()> {
        let _guard = self.write_lock.lock();
        let snapshot = self.reads.snapshot()?;
        if snapshot
            .get_with(&Self::full_key(CONTROL_KEY)?, |_| Ok(()))?
            .is_some()
        {
            return Ok(());
        }
        self.apply_locked(
            &[KvMutation {
                key: CONTROL_KEY.into(),
                condition: KvCondition::Missing,
                value: Some(encode(initial)?),
            }],
            &[],
        )
    }

    /// The single catalog write path: `build` edits the current `control` row and returns the
    /// record mutations, and the commit advances `control.epoch` in the same atomic batch.
    ///
    /// `control.epoch` is therefore the one change signal for every durable catalog record: a
    /// replica that cached epoch `E` has observed every record as of `E` (#893).
    pub(super) fn commit(
        &self,
        build: impl FnOnce(&mut ControlRecord) -> Result<Vec<KvMutation>>,
    ) -> Result<ControlRecord> {
        self.commit_with_raw_deletes(build, &[])
    }

    /// Like [`Self::commit`], appending raw key deletions (such as a colocated dataset quota
    /// counter) into the exact same replicated `TKV1` batch.
    pub(super) fn commit_with_raw_deletes(
        &self,
        build: impl FnOnce(&mut ControlRecord) -> Result<Vec<KvMutation>>,
        raw_deletes: &[&[u8]],
    ) -> Result<ControlRecord> {
        let _guard = self.write_lock.lock();
        let raw = self
            .reads
            .snapshot()?
            .get_with(&Self::full_key(CONTROL_KEY)?, Self::decode_inline)?
            .ok_or_else(|| Error::Corruption("catalog control record missing".into()))?;
        let mut control: ControlRecord = decode(&raw)?;
        let mut changes = build(&mut control)?;
        if changes.iter().any(|change| change.key == CONTROL_KEY) {
            return Err(Error::InvalidArgument(
                "catalog control record is owned by CatalogKv::commit".into(),
            ));
        }
        control.epoch = control
            .epoch
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?;
        changes.push(put_kv(CONTROL_KEY.into(), encode(&control)?));
        self.apply_locked(&changes, raw_deletes)?;
        Ok(control)
    }

    fn apply_locked(&self, changes: &[KvMutation], raw_deletes: &[&[u8]]) -> Result<()> {
        self.durability.before_write(DatasetId::SYSTEM.0)?;
        let mut encoded = Vec::with_capacity(changes.len());
        let snapshot = self.reads.snapshot()?;
        for change in changes {
            let full = Self::full_key(&change.key)?;
            if change.condition == KvCondition::Missing
                && snapshot.get_with(&full, |_| Ok(()))?.is_some()
            {
                return Err(Error::Conflict("catalog record already exists".into()));
            }
            let val = change
                .value
                .as_deref()
                .map(Self::encode_inline)
                .transpose()?;
            encoded.push((full, val));
        }
        let mut ops: Vec<KvBatchOp<'_>> = Vec::with_capacity(encoded.len() + raw_deletes.len());
        for (k, v) in &encoded {
            ops.push(match v {
                Some(bytes) => KvBatchOp::Put(k.as_slice(), bytes.as_slice()),
                None => KvBatchOp::Delete(k.as_slice()),
            });
        }
        for raw_key in raw_deletes {
            ops.push(KvBatchOp::Delete(raw_key));
        }
        self.durability
            .commit_replicated_batch(DatasetId::SYSTEM.0, &ops, 128)?;
        self.durability
            .after_commit(DatasetId::SYSTEM.0, self.reads.generation()?)
    }
}

/// Checks active S3/Web uploads by querying `_gamja.s3.uploads` `by_dataset` GSI
/// without depending on the `s3` crate.
///
/// Holds [`Weak`] references so `Catalog` (`uploads`) <-> `TableRuntime` (`AutoRag`)
/// never forms an `Arc` cycle that keeps `Owner` / `Pool` device locks open on shutdown.
pub struct TableUploadActivity {
    tables: Weak<dyn TablePort>,
    directory: Weak<dyn PartitionDirectoryPort>,
}

impl TableUploadActivity {
    pub fn new(tables: Arc<dyn TablePort>, directory: Arc<dyn PartitionDirectoryPort>) -> Self {
        Self {
            tables: Arc::downgrade(&tables),
            directory: Arc::downgrade(&directory),
        }
    }
}

impl UploadActivity for TableUploadActivity {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool> {
        let (Some(tables), Some(directory)) = (self.tables.upgrade(), self.directory.upgrade())
        else {
            return Ok(false);
        };
        let name = TableName::parse("_gamja.s3.uploads")?;
        let schema = match directory.get_table_schema_by_name(&name) {
            Ok(schema) => schema,
            Err(Error::NotFound) => return Ok(false),
            Err(err) => return Err(err),
        };
        let resp = tables.query(&QueryReq {
            table_id: schema.id,
            index_name: Some("by_dataset".to_owned()),
            key_condition: KeyCondition {
                expression: "dataset_key = :ds".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":ds".to_owned(),
                    AttributeValue::S(format!("{:020}", dataset.0)),
                )]),
            },
            filter: None,
            selection: Default::default(),
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: false,
            limit: 1,
            exclusive_start_key: None,
        })?;
        Ok(!resp.items.is_empty())
    }
}
