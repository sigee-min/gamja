//! Deterministic `table` (`table::engine::TableEngine`) and `s3` (`s3::Gateway`) scenarios.

use super::{DeterministicRng, Result, build_current_thread_rt, open_temp_store};
use bytes::Bytes;
use contracts::{
    ObjectService,
    shard::{ReadBody, ReadReply},
    table::{
        AttributeType, AttributeValue, GetItemReq, Item, KeyAttribute, KeyCondition, KeyScalar,
        KeySchema, PlatformTableClient, ProvisionedThroughput, PutItemReq, QueryReq, ReturnValues,
        TableId, TableKey, TableOwnership, TablePort, TableSchema,
    },
    test_support::MemTable,
};
use futures_util::StreamExt;
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
    OperationId, PreparedReceipt,
};
use parking_lot::RwLock;
use s3s::{
    S3, S3Request,
    auth::Credentials,
    dto::{GetObjectInput, PutObjectInput, StreamingBlob},
};
use std::{
    collections::BTreeMap,
    hint::black_box,
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use table::engine::TableEngine;

const TABLE_ITEMS: usize = 8;
const TABLE_PARTITIONS: usize = 4;

const S3_BUCKET: &str = "ci-metrics-bucket";
const S3_DATASET: DatasetId = DatasetId(11);
const S3_ACCESS_KEY: &str = "AKCIMETRICS1";
const S3_SECRET_KEY: &str = "SKCIMETRICS1SECRET";
const S3_SEED: u64 = 0x5300_0526_0004;
const S3_ITERS: usize = 24;
const S3_OBJECT_LEN: usize = 4096;

fn build_table_schema(id: TableId) -> TableSchema {
    TableSchema {
        id,
        name: "ci_metrics_kv".into(),
        ownership: TableOwnership::default(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

pub(super) fn run_table(
    branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<u64> {
    let dir = tempfile::tempdir()?;
    let store = open_temp_store(dir.path(), "table-metrics.img", 16 << 20)?;
    let slab = Arc::new(replication::slab::SlabFabric::open_embedded_container(
        store.block_container(),
        Some(Arc::clone(&store)),
    )?);
    let engine = TableEngine::new(store, slab, branch_frame_format.clone());
    let table_id = TableId(526);
    engine.create_table(&build_table_schema(table_id))?;

    let mut ops = 0u64;
    let payload_suffix = "a".repeat(64);
    for i in 0..TABLE_ITEMS {
        let mut item: Item = BTreeMap::new();
        item.insert(
            "pk".into(),
            AttributeValue::S(format!("part-{}", i % TABLE_PARTITIONS)),
        );
        item.insert("sk".into(), AttributeValue::N(i.to_string()));
        item.insert(
            "payload".into(),
            AttributeValue::S(format!("row-{i:06}-{payload_suffix}")),
        );
        let req = PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        };
        engine.put_item(&req)?;
        ops += 1;
    }

    for i in 0..TABLE_ITEMS {
        let req = GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(format!("part-{}", i % TABLE_PARTITIONS)),
                sk: Some(KeyScalar::Number(i.to_string())),
            },
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        };
        let resp = engine.get_item(&req)?;
        if resp.item.is_none() {
            return Err("table get_item returned None".into());
        }
        black_box(resp.item);
        ops += 1;
    }

    for p in 0..TABLE_PARTITIONS {
        let req = QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :p".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":p".into(),
                    AttributeValue::S(format!("part-{p}")),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 16,
            exclusive_start_key: None,
        };
        let resp = engine.query(&req)?;
        if resp.items.len() != TABLE_ITEMS / TABLE_PARTITIONS {
            return Err("table query item count mismatch".into());
        }
        black_box(resp.items.len());
        ops += 1;
    }

    Ok(ops)
}

#[derive(Clone)]
struct StoredObj {
    info: ObjectInfo,
    data: Bytes,
}

struct MemReadBody(Bytes);

impl ReadBody for MemReadBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, out: &mut dyn Write) -> model::Result<()> {
        let start = usize::try_from(offset).map_err(|_| Error::InvalidArgument("offset".into()))?;
        let len = usize::try_from(length).map_err(|_| Error::InvalidArgument("length".into()))?;
        let end = start
            .checked_add(len)
            .filter(|&e| e <= self.0.len())
            .ok_or(Error::InvalidArgument("range".into()))?;
        out.write_all(&self.0[start..end])?;
        Ok(())
    }
}

/// Deterministic `BTreeMap`-backed in-memory object store (no `HashMap` `RandomState` drift).
#[derive(Default)]
struct DeterministicMemObjects {
    map: RwLock<BTreeMap<(DatasetId, String), StoredObj>>,
    next_op: AtomicU64,
}

impl DeterministicMemObjects {
    fn store_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        data: Bytes,
        metadata: &[u8],
    ) -> model::Result<ObjectInfo> {
        let op = self.next_op.fetch_add(1, Ordering::Relaxed) + 1;
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: OperationId(op as u128),
            logical_bytes: data.len() as u64,
            content_hash: ChunkId::from_bytes(&data),
        };
        let committed = CommittedObject {
            dataset_id: dataset,
            key: key.to_owned(),
            generation: op,
            receipt,
        };
        let info = ObjectInfo::from_blob(committed, metadata.to_vec())?;
        self.map.write().insert(
            (dataset, key.to_owned()),
            StoredObj {
                info: info.clone(),
                data,
            },
        );
        Ok(info)
    }
}

impl ObjectService for DeterministicMemObjects {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<model::Result<ReadReply>> {
        let guard = self.map.read();
        let entry = match guard.get(&(dataset, key.to_owned())) {
            Some(e) => e.clone(),
            None => return Some(Err(Error::NotFound)),
        };
        Some(Ok(ReadReply {
            object: entry.info,
            body: Box::new(MemReadBody(entry.data)),
        }))
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> model::Result<ObjectInfo> {
        self.map
            .read()
            .get(&(dataset, key.to_owned()))
            .map(|e| e.info.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        _condition: ObjectCondition,
        metadata: &[u8],
    ) -> model::Result<model::PutOutcome> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        self.store_bytes(dataset, key, Bytes::from(buf), metadata)
            .map(|info| model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        _condition: ObjectCondition,
        metadata: &[u8],
    ) -> model::Result<model::PutOutcome> {
        self.store_bytes(dataset, key, Bytes::copy_from_slice(input), metadata)
            .map(|info| model::PutOutcome::Committed {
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
    ) -> model::Result<()> {
        let guard = self.map.read();
        let entry = guard
            .get(&(object.dataset_id, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let start = usize::try_from(offset).map_err(|_| Error::InvalidArgument("offset".into()))?;
        let len = usize::try_from(length).map_err(|_| Error::InvalidArgument("length".into()))?;
        let end = start
            .checked_add(len)
            .filter(|&e| e <= entry.data.len())
            .ok_or(Error::InvalidArgument("range".into()))?;
        output.write_all(&entry.data[start..end])?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        _condition: ObjectCondition,
    ) -> model::Result<()> {
        self.map.write().remove(&(dataset, key.to_owned()));
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        _after: Option<&str>,
        limit: usize,
    ) -> model::Result<ObjectPage> {
        let guard = self.map.read();
        let objects: Vec<ObjectInfo> = guard
            .iter()
            .filter(|((ds, k), _)| *ds == dataset && k.starts_with(prefix))
            .take(limit)
            .map(|(_, v)| v.info.clone())
            .collect();
        Ok(ObjectPage {
            objects,
            next_cursor: None,
        })
    }

    fn rename_object(
        &self,
        dataset: DatasetId,
        source: &str,
        destination: &str,
    ) -> model::Result<()> {
        let mut guard = self.map.write();
        let mut entry = guard
            .remove(&(dataset, source.to_owned()))
            .ok_or(Error::NotFound)?;
        entry.info.key = destination.to_owned();
        guard.insert((dataset, destination.to_owned()), entry);
        Ok(())
    }
}

struct StaticBucketDirectory;

impl contracts::containers::Directory for StaticBucketDirectory {
    fn containers(
        &self,
        kind: contracts::containers::Kind,
    ) -> model::Result<Vec<contracts::containers::Container>> {
        if kind != contracts::containers::Kind::Bucket {
            return Ok(Vec::new());
        }
        Ok(vec![contracts::containers::Container {
            kind: contracts::containers::Kind::Bucket,
            id: S3_BUCKET.to_owned(),
            name: S3_BUCKET.to_owned(),
            dataset: S3_DATASET.0,
            revision: 1,
            slot: 0,
            read_only: false,
            creation_token: None,
        }])
    }

    fn create(
        &self,
        _: contracts::containers::Create,
    ) -> model::Result<contracts::containers::Container> {
        Err(Error::InvalidArgument("static directory".into()))
    }

    fn delete(&self, _: contracts::containers::Kind, _: &str, _: u64) -> model::Result<()> {
        Err(Error::InvalidArgument("static directory".into()))
    }

    fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }

    fn bucket(&self, name: &str) -> model::Result<DatasetId> {
        (name == S3_BUCKET)
            .then_some(S3_DATASET)
            .ok_or(Error::NotFound)
    }
}

struct AllowAllCredentials;

impl s3::CredentialProvider for AllowAllCredentials {
    fn lookup<'life0, 'life1, 'async_trait>(
        &'life0 self,
        access_key: &'life1 str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = model::Result<Option<s3::SigningCredential>>>
                + Send
                + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let matched = access_key == S3_ACCESS_KEY;
        Box::pin(std::future::ready(Ok(matched.then(|| {
            s3::SigningCredential {
                secret_key: S3_SECRET_KEY.into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{S3_ACCESS_KEY}"),
            }
        }))))
    }

    fn authorize<'life0, 'life1, 'life2, 'life3, 'life4, 'async_trait>(
        &'life0 self,
        access_key: &'life1 str,
        _: Option<&'life2 str>,
        _: &'life3 str,
        _: &'life4 str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = model::Result<bool>> + Send + 'async_trait>,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        'life4: 'async_trait,
        Self: 'async_trait,
    {
        let matched = access_key == S3_ACCESS_KEY;
        Box::pin(std::future::ready(Ok(matched)))
    }
}

fn make_s3_request<T>(input: T, method: http::Method, path: &str) -> S3Request<T> {
    let uri = path
        .parse::<http::Uri>()
        .unwrap_or_else(|_| http::Uri::from_static("/"));
    S3Request {
        input,
        method,
        uri,
        headers: http::HeaderMap::new(),
        extensions: http::Extensions::new(),
        credentials: Some(Credentials {
            access_key: S3_ACCESS_KEY.into(),
            secret_key: S3_SECRET_KEY.into(),
        }),
        region: None,
        service: Some("s3".into()),
        trailing_headers: None,
    }
}

pub(super) fn run_s3(
    _branch_frame_format: &contracts::branch::BranchFrameFormatSource,
) -> Result<u64> {
    let objects = Arc::new(DeterministicMemObjects::default());
    let parts = Arc::new(DeterministicMemObjects::default());
    let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let mut cfg = s3::Config::new(
        s3::PersistentState { tables, parts },
        Arc::new(StaticBucketDirectory),
    );
    cfg.security.credential_provider = Some(Arc::new(AllowAllCredentials));
    cfg.limits.storage_workers = 1;
    cfg.limits.read_workers = 1;
    cfg.limits.max_active_requests = 8;
    let gateway = s3::Gateway::new(objects, cfg)?;

    let mut rng = DeterministicRng::new(S3_SEED);
    let payload = Bytes::from(rng.fill_bytes(S3_OBJECT_LEN));
    let rt = build_current_thread_rt()?;

    rt.block_on(async {
        let mut ops = 0u64;
        for i in 0..S3_ITERS {
            let key = format!("ci/obj-{i:04}.bin");
            let put_input = PutObjectInput::builder()
                .bucket(S3_BUCKET.to_owned())
                .key(key.clone())
                .content_length(Some(payload.len() as i64))
                .body(Some(StreamingBlob::from(payload.clone())))
                .build()?;
            let mut put_req =
                make_s3_request(put_input, http::Method::PUT, &format!("/{S3_BUCKET}/{key}"));
            s3::authenticate_in_process(&gateway, &mut put_req, S3_BUCKET, "s3:PutObject").await?;
            gateway.put_object(put_req).await?;
            ops += 1;

            let get_input = GetObjectInput::builder()
                .bucket(S3_BUCKET.to_owned())
                .key(key.clone())
                .build()?;
            let mut get_req =
                make_s3_request(get_input, http::Method::GET, &format!("/{S3_BUCKET}/{key}"));
            s3::authenticate_in_process(
                &gateway,
                &mut get_req,
                S3_BUCKET,
                contracts::iam_actions::s3::GET_OBJECT,
            )
            .await?;
            let resp = gateway.get_object(get_req).await?;
            let mut body = resp.output.body.ok_or("missing s3 get_object body")?;
            let mut total = 0usize;
            while let Some(chunk) = body.next().await {
                total += chunk?.len();
            }
            if total != S3_OBJECT_LEN {
                return Err("s3 get_object byte count mismatch".into());
            }
            black_box(total);
            ops += 1;
        }
        Ok(ops)
    })
}
