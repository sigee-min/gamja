use super::format::*;
use ::model::{DatasetId, Error, Result, cache::ShardedCache};
use std::{ops::Bound, sync::Arc};
use volume::kv::Database;

const OP_BATCH_SHARDS: usize = 16;
const OP_BATCH_CAPACITY: usize = 1024;
pub(crate) const COUNTER_CAS_RETRIES: usize = 16;

#[derive(Clone, Copy, Debug)]
pub(crate) struct OpBatch {
    pub next: u128,
    pub end: u128,
}

pub struct MetadataStore {
    pub(crate) database: Database,
    pub(crate) allocator: Option<Arc<dyn contracts::OperationAllocator>>,
    pub(crate) op_batches: Arc<ShardedCache<u64, OpBatch>>,
    pub(crate) s3_events: Arc<super::s3_events::S3EventOutboxState>,
}

fn collect_prefix_keys(
    table: &volume::kv::Table<'_, '_, &[u8], &[u8]>,
    prefix: &[u8; 8],
    limit: usize,
) -> Result<Vec<Vec<u8>>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let mut keys = Vec::new();
    for row in table.range::<&[u8]>((Bound::Included(prefix.as_slice()), Bound::Unbounded))? {
        let (k, _) = row?;
        if !k.value().starts_with(prefix) {
            break;
        }
        keys.push(k.value().to_vec());
        if keys.len() >= limit {
            break;
        }
    }
    Ok(keys)
}

fn remove_prefix_keys(
    table: &mut volume::kv::Table<'_, '_, &[u8], &[u8]>,
    prefix: &[u8; 8],
    limit: usize,
) -> Result<usize> {
    let keys = collect_prefix_keys(table, prefix, limit)?;
    let mut removed = 0usize;
    for k in &keys {
        if table.remove(k.as_slice())?.is_some() {
            removed += 1;
        }
    }
    Ok(removed)
}

fn count_prefix_keys(
    table: &volume::kv::ReadOnlyTable<&[u8], &[u8]>,
    prefix: &[u8; 8],
) -> Result<usize> {
    let mut count = 0usize;
    for row in table.range::<&[u8]>((Bound::Included(prefix.as_slice()), Bound::Unbounded))? {
        let (k, _) = row?;
        if !k.value().starts_with(prefix) {
            break;
        }
        count += 1;
    }
    Ok(count)
}

impl MetadataStore {
    /// Dataset identifiers are single-use. This tombstone outlives every replica's journal.
    pub fn retired_key(dataset: DatasetId) -> Vec<u8> {
        [b"\x80pool/retired/v1/".as_slice(), &dataset.0.to_be_bytes()].concat()
    }

    pub fn is_retired(&self, dataset: DatasetId) -> Result<bool> {
        Ok(self
            .database
            .raw_store()
            .get(&Self::retired_key(dataset))?
            .is_some())
    }

    pub(crate) fn check_active(
        tx: &volume::kv::WriteTransaction<'_>,
        dataset: DatasetId,
    ) -> Result<()> {
        tx.with_raw_kv(|raw| {
            if raw.get(&Self::retired_key(dataset))?.is_some() {
                return Err(Error::DatasetRetiring);
            }
            Ok(())
        })
    }

    pub fn initialize(database: Database) -> Result<Self> {
        let transaction = database.begin_write()?;
        {
            let mut system = transaction.open_table(SYSTEM)?;
            system.insert("schema_version", SCHEMA_VERSION)?;
            system.insert("object_publication_version", 1)?;
        }
        transaction.open_table(OP_COUNTERS)?;
        transaction.open_table(OPERATIONS)?;
        transaction.open_table(OBJECTS)?;
        transaction.open_table(super::publication::PUBLICATIONS)?;
        transaction.commit()?;
        let s3_events = Arc::new(super::s3_events::S3EventOutboxState::recover_from_store(
            &database.raw_store(),
        )?);
        Ok(Self {
            database,
            allocator: None,
            op_batches: Arc::new(ShardedCache::with_shards(
                OP_BATCH_CAPACITY,
                OP_BATCH_SHARDS,
            )),
            s3_events,
        })
    }

    pub fn open_database(database: Database) -> Result<Self> {
        let s3_events = Arc::new(super::s3_events::S3EventOutboxState::recover_from_store(
            &database.raw_store(),
        )?);
        let store = Self {
            database,
            allocator: None,
            op_batches: Arc::new(ShardedCache::with_shards(
                OP_BATCH_CAPACITY,
                OP_BATCH_SHARDS,
            )),
            s3_events,
        };
        if store.schema_version()? != SCHEMA_VERSION {
            return Err(Error::corruption("unsupported metadata schema"));
        }
        {
            let transaction = store.database.begin_read()?;
            transaction.open_table(OP_COUNTERS)?;
            transaction.open_table(OPERATIONS)?;
            transaction.open_table(OBJECTS)?;
            super::publication::verify_schema(&transaction)?;
        };
        Ok(store)
    }

    pub fn schema_version(&self) -> Result<u64> {
        let transaction = self.database.begin_read()?;
        let table = transaction.open_table(SYSTEM)?;
        let version = table
            .get("schema_version")?
            .ok_or_else(|| Error::corruption("missing metadata schema"))?;
        Ok(version.value())
    }

    pub fn with_immutable_references(
        mut self,
        allocator: Arc<dyn contracts::OperationAllocator>,
    ) -> Self {
        self.allocator = Some(allocator);
        self
    }

    /// Evict cached per-dataset operation batch state during dataset retirement.
    pub fn evict_dataset(&self, dataset: DatasetId) {
        self.op_batches.remove(&dataset.0);
    }

    /// Delete up to `batch_limit` metadata keys belonging to `dataset` across
    /// `PUBLICATIONS`, `OPERATIONS`, `OBJECTS`, and `OP_COUNTERS`.
    ///
    /// Returns the number of keys deleted in this step (`0` proves complete reclamation).
    pub fn purge_dataset_batch(
        &self,
        dataset: DatasetId,
        batch_limit: usize,
        acknowledge: impl FnOnce(&mut dyn volume::kv::RawKv, usize) -> Result<()>,
    ) -> Result<usize> {
        if batch_limit == 0 {
            return Err(Error::InvalidArgument(
                "purge batch limit must be >= 1".into(),
            ));
        }
        self.evict_dataset(dataset);
        let prefix = dataset.0.to_be_bytes();
        let tx = self.database.begin_write_for(dataset.0)?;
        let mut remaining = batch_limit;
        let mut deleted = 0usize;
        for def in [super::publication::PUBLICATIONS, OBJECTS, OPERATIONS] {
            if remaining == 0 {
                break;
            }
            let mut table = tx.open_table(def)?;
            let removed = remove_prefix_keys(&mut table, &prefix, remaining)?;
            deleted += removed;
            remaining = remaining.saturating_sub(removed);
        }
        if remaining > 0 && tx.open_table(OP_COUNTERS)?.remove(dataset.0)?.is_some() {
            deleted += 1;
        }
        tx.with_raw_kv(|raw| acknowledge(raw, deleted))?;
        tx.commit()?;
        Ok(deleted)
    }

    /// Count all metadata keys currently stored for `dataset` across all metadata tables.
    pub fn dataset_key_count(&self, dataset: DatasetId) -> Result<usize> {
        let prefix = dataset.0.to_be_bytes();
        let tx = self.database.begin_read()?;
        let mut total = 0usize;
        for def in [super::publication::PUBLICATIONS, OPERATIONS, OBJECTS] {
            total += count_prefix_keys(&tx.open_table(def)?, &prefix)?;
        }
        if tx.open_table(OP_COUNTERS)?.get(dataset.0)?.is_some() {
            total += 1;
        }
        Ok(total)
    }
}
