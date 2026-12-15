//! In-memory `PersistentState` test helpers for unit tests in `crates/s3`.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::Arc,
};

use contracts::{
    ObjectService,
    table::{
        AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesRequest, GetItemReq,
        GetItemResp, MAX_QUERY_LIMIT, PartitionDirectoryPort, PlatformTableClient,
        PlatformTableEnsurePort, PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp,
        QueryReq, QueryResp, ReturnValues, ScanReq, TableId, TableMetricsSnapshot, TableName,
        TablePort, TableScanPort, TransactWriteReq, TransactWriteResp, UpdateItemReq,
        UpdateItemResp,
        platform_specs::{s3_multipart_spec, s3_parts_spec, s3_uploads_spec},
    },
    test_support::MemTable,
};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
    OperationId, PreparedReceipt, Result,
};
use parking_lot::Mutex;

use crate::PersistentState;

pub(crate) fn mem_tables() -> PlatformTableClient {
    PlatformTableClient::from_unified(Arc::new(MemTable::new()))
}

struct PoolTables {
    inner: parking_lot::RwLock<MemTable>,
    objects: Arc<dyn ObjectService>,
    disk_version: Mutex<Option<model::ObjectVersion>>,
    flush_lock: Mutex<()>,
}

impl PoolTables {
    fn open(p: &pool::Pool) -> Arc<Self> {
        let objects = p.tenant_protocol_objects("s3-test-tables").unwrap();
        let inner = MemTable::new();
        let specs = [s3_multipart_spec(), s3_uploads_spec(), s3_parts_spec()];
        inner
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: specs.to_vec(),
            })
            .unwrap();
        let tables = Arc::new(Self {
            inner: parking_lot::RwLock::new(inner),
            objects,
            disk_version: Mutex::new(None),
            flush_lock: Mutex::new(()),
        });
        tables.sync_from_disk();
        tables
    }

    fn sync_from_disk(&self) {
        let Ok(info) = self.objects.head_object(DatasetId(1), "snapshot.json") else {
            return;
        };
        let mut ver = self.disk_version.lock();
        if *ver == Some(info.version) {
            return;
        }
        let mut raw = Vec::new();
        self.objects
            .get_range(&info, 0, info.size, &mut raw)
            .unwrap();
        let dump: Vec<(String, Vec<contracts::table::Item>)> =
            serde_json::from_slice(&raw).unwrap();
        let fresh = MemTable::new();
        let specs = [s3_multipart_spec(), s3_uploads_spec(), s3_parts_spec()];
        fresh
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: specs.to_vec(),
            })
            .unwrap();
        for (name, items) in dump {
            let tid = fresh
                .get_table_schema_by_name(&TableName::parse(&name).unwrap())
                .unwrap()
                .id;
            for item in items {
                fresh
                    .put_item(&PutItemReq {
                        table_id: tid,
                        item,
                        condition: None,
                        return_values: ReturnValues::None,
                    })
                    .unwrap();
            }
        }
        *self.inner.write() = fresh;
        *ver = Some(info.version);
    }

    fn flush(&self) {
        let guard = self.inner.read();
        let mut dump = Vec::new();
        for spec in [s3_multipart_spec(), s3_uploads_spec(), s3_parts_spec()] {
            let Ok(schema) = guard.get_table_schema_by_name(&TableName::parse(&spec.name).unwrap())
            else {
                continue;
            };
            let mut items = Vec::new();
            let mut start = None;
            loop {
                let page = guard
                    .scan(&ScanReq {
                        table_id: schema.id,
                        index_name: None,
                        filter: None,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                        consistent_read: true,
                        segment: 0,
                        total_segments: 1,
                        limit: MAX_QUERY_LIMIT,
                        exclusive_start_key: start,
                    })
                    .unwrap();
                items.extend(page.items);
                if page.last_evaluated_key.is_none() {
                    break;
                }
                start = page.last_evaluated_key;
            }
            dump.push((spec.name, items));
        }
        let bytes = serde_json::to_vec(&dump).unwrap();
        let info = self
            .objects
            .put_object_bytes(
                DatasetId(1),
                "snapshot.json",
                &bytes,
                ObjectCondition::Any,
                &[],
            )
            .unwrap()
            .into_info();
        *self.disk_version.lock() = Some(info.version);
    }
}

impl TablePort for PoolTables {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let _g = self.flush_lock.lock();
        self.sync_from_disk();
        let res = self.inner.read().put_item(req)?;
        self.flush();
        Ok(res)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let _g = self.flush_lock.lock();
        self.sync_from_disk();
        self.inner.read().get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let _g = self.flush_lock.lock();
        self.sync_from_disk();
        let res = self.inner.read().update_item(req)?;
        self.flush();
        Ok(res)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let _g = self.flush_lock.lock();
        self.sync_from_disk();
        let res = self.inner.read().delete_item(req)?;
        self.flush();
        Ok(res)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        let _g = self.flush_lock.lock();
        self.sync_from_disk();
        self.inner.read().query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        let _g = self.flush_lock.lock();
        self.sync_from_disk();
        self.inner.read().batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let _g = self.flush_lock.lock();
        self.sync_from_disk();
        let res = self.inner.read().batch_write(req)?;
        self.flush();
        Ok(res)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let _g = self.flush_lock.lock();
        self.sync_from_disk();
        let res = self.inner.read().transact_write(req)?;
        self.flush();
        Ok(res)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.inner.read().prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.inner.read().commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.inner.read().abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.inner.read().table_metrics(table_id)
    }
}

contracts::delegate_table_metadata!(PoolTables, inner.read());

pub(crate) fn pool_tables(p: &pool::Pool) -> PlatformTableClient {
    PlatformTableClient::from_unified(PoolTables::open(p))
}

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemPartStore {
    objects: Mutex<ObjectMap>,
    next_op: std::sync::atomic::AtomicU64,
}

impl ObjectService for MemPartStore {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.objects
            .lock()
            .get(&(dataset.0, key.to_owned()))
            .map(|(info, _)| info.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        reader: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes)?;
        let mut map = self.objects.lock();
        let prev = map.get(&(dataset.0, key.to_owned())).map(|(info, _)| info);
        let allowed = match condition {
            ObjectCondition::Any => true,
            ObjectCondition::Missing => prev.is_none(),
            ObjectCondition::Version(v) => prev.is_some_and(|info| info.version == v),
        };
        if !allowed {
            return Err(Error::Conflict("version".into()));
        }
        let generation = prev.map_or(0, |info| info.generation) + 1;
        let op = OperationId(
            self.next_op
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed) as u128
                + 1,
        );
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: op,
            content_hash: ChunkId::from_bytes(&bytes),
            logical_bytes: bytes.len() as u64,
        };
        let info = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: key.to_owned(),
                generation,
                receipt,
            },
            metadata.to_vec(),
        )?;
        map.insert((dataset.0, key.to_owned()), (info.clone(), bytes));
        Ok(model::PutOutcome::Committed {
            stored_bytes: info.size,
            info,
        })
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let map = self.objects.lock();
        let (_, bytes) = map
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("range".into()))?;
        let slice = bytes
            .get(offset as usize..end as usize)
            .ok_or(Error::InvalidArgument("range".into()))?;
        output.write_all(slice)?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let mut map = self.objects.lock();
        let prev = map.get(&(dataset.0, key.to_owned())).map(|(info, _)| info);
        let allowed = match condition {
            ObjectCondition::Any => true,
            ObjectCondition::Missing => prev.is_none(),
            ObjectCondition::Version(v) => prev.is_some_and(|info| info.version == v),
        };
        if !allowed {
            return Err(Error::Conflict("version".into()));
        }
        map.remove(&(dataset.0, key.to_owned()));
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let map = self.objects.lock();
        let mut objects: Vec<ObjectInfo> = map
            .iter()
            .filter(|((ds, k), _)| {
                *ds == dataset.0 && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(limit + 1)
            .map(|(_, (info, _))| info.clone())
            .collect();
        let has_more = objects.len() > limit;
        objects.truncate(limit);
        let next_cursor = has_more
            .then(|| objects.last().map(|info| info.key.clone()))
            .flatten();
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }

    fn rename_object(&self, dataset: DatasetId, src: &str, dst: &str) -> Result<()> {
        let mut map = self.objects.lock();
        let (mut info, bytes) = map
            .remove(&(dataset.0, src.to_owned()))
            .ok_or(Error::NotFound)?;
        info.key = dst.to_owned();
        map.insert((dataset.0, dst.to_owned()), (info, bytes));
        Ok(())
    }
}

pub(crate) fn in_memory_persistent_state() -> PersistentState {
    PersistentState {
        tables: mem_tables(),
        parts: Arc::new(MemPartStore::default()),
    }
}

pub(crate) struct StaticBucketDirectory {
    buckets: parking_lot::RwLock<BTreeMap<String, DatasetId>>,
    next_id: std::sync::atomic::AtomicU64,
}

impl StaticBucketDirectory {
    pub(crate) fn new(buckets: impl IntoIterator<Item = (&'static str, DatasetId)>) -> Arc<Self> {
        let map: BTreeMap<String, DatasetId> = buckets
            .into_iter()
            .map(|(name, ds)| (name.to_owned(), ds))
            .collect();
        let max_id = map.values().map(|d| d.0).max().unwrap_or(0);
        Arc::new(Self {
            buckets: parking_lot::RwLock::new(map),
            next_id: std::sync::atomic::AtomicU64::new(max_id + 1),
        })
    }

    pub(crate) fn empty() -> Arc<Self> {
        Self::new([])
    }
}

impl contracts::containers::Directory for StaticBucketDirectory {
    fn containers(
        &self,
        kind: contracts::containers::Kind,
    ) -> Result<Vec<contracts::containers::Container>> {
        if kind != contracts::containers::Kind::Bucket {
            return Ok(Vec::new());
        }
        Ok(self
            .buckets
            .read()
            .iter()
            .map(|(name, ds)| contracts::containers::Container {
                kind: contracts::containers::Kind::Bucket,
                id: name.clone(),
                name: name.clone(),
                dataset: ds.0,
                revision: 1,
                slot: 0,
                read_only: false,
                creation_token: None,
            })
            .collect())
    }

    fn create(
        &self,
        req: contracts::containers::Create,
    ) -> Result<contracts::containers::Container> {
        let mut map = self.buckets.write();
        if map.contains_key(&req.name) {
            return Err(Error::Conflict("bucket exists".into()));
        }
        let id = self
            .next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        map.insert(req.name.clone(), DatasetId(id));
        Ok(contracts::containers::Container {
            kind: contracts::containers::Kind::Bucket,
            id: req.name.clone(),
            name: req.name,
            dataset: id,
            revision: 1,
            slot: 0,
            read_only: req.read_only,
            creation_token: None,
        })
    }

    fn delete(&self, _kind: contracts::containers::Kind, name: &str, _revision: u64) -> Result<()> {
        self.buckets
            .write()
            .remove(name)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.buckets
            .read()
            .get(name)
            .copied()
            .ok_or(Error::NotFound)
    }
}

pub(crate) struct AllowAllTestProvider {
    pub(crate) access_key: String,
    pub(crate) secret_key: String,
}

impl AllowAllTestProvider {
    pub(crate) fn arc(access_key: &str, secret_key: &str) -> Arc<dyn crate::CredentialProvider> {
        Arc::new(Self {
            access_key: access_key.to_owned(),
            secret_key: secret_key.to_owned(),
        })
    }
}

#[async_trait::async_trait]
impl crate::CredentialProvider for AllowAllTestProvider {
    async fn lookup(&self, access_key: &str) -> Result<Option<crate::SigningCredential>> {
        Ok(
            (access_key == self.access_key).then(|| crate::SigningCredential {
                secret_key: self.secret_key.as_str().into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{access_key}"),
            }),
        )
    }

    async fn authorize(&self, access_key: &str, _: Option<&str>, _: &str, _: &str) -> Result<bool> {
        Ok(access_key == self.access_key)
    }
}
