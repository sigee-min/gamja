//! In-memory S3 fixture shared by the metrics library and suite binary.
//! Each target supplies its own fixed identity and map type.
use super::{ACCESS_KEY, BUCKET, DATASET, DIRECTORY_ERROR, ObjectMap, SECRET_KEY};
use bytes::Bytes;
use contracts::{
    ObjectService,
    shard::{ReadBody, ReadReply},
    table::PlatformTableClient,
};
use contracts_test_support::MemTable;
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
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone)]
struct StoredObj {
    info: ObjectInfo,
    data: Bytes,
}

struct MemReadBody(Bytes);

impl ReadBody for MemReadBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, out: &mut dyn Write) -> model::Result<()> {
        copy_range(&self.0, offset, length, out)
    }
}

fn copy_range(data: &[u8], offset: u64, length: u64, out: &mut dyn Write) -> model::Result<()> {
    let start = usize::try_from(offset).map_err(|_| Error::InvalidArgument("offset".into()))?;
    let len = usize::try_from(length).map_err(|_| Error::InvalidArgument("length".into()))?;
    let end = start
        .checked_add(len)
        .filter(|&e| e <= data.len())
        .ok_or(Error::InvalidArgument("range".into()))?;
    out.write_all(&data[start..end])?;
    Ok(())
}

#[derive(Default)]
struct MemObjects {
    map: RwLock<ObjectMap<(DatasetId, String), StoredObj>>,
    next_op: AtomicU64,
}

impl MemObjects {
    fn store_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        data: Bytes,
        metadata: &[u8],
    ) -> model::Result<model::PutOutcome> {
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
        Ok(model::PutOutcome::Committed {
            stored_bytes: info.size,
            info,
        })
    }
}

impl ObjectService for MemObjects {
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
        copy_range(&entry.data, offset, length, output)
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
            id: BUCKET.to_owned(),
            name: BUCKET.to_owned(),
            dataset: DATASET.0,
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
        Err(Error::InvalidArgument(DIRECTORY_ERROR.into()))
    }

    fn delete(&self, _: contracts::containers::Kind, _: &str, _: u64) -> model::Result<()> {
        Err(Error::InvalidArgument(DIRECTORY_ERROR.into()))
    }

    fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }

    fn bucket(&self, name: &str) -> model::Result<DatasetId> {
        (name == BUCKET).then_some(DATASET).ok_or(Error::NotFound)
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
        let matched = access_key == ACCESS_KEY;
        Box::pin(std::future::ready(Ok(matched.then(|| {
            s3::SigningCredential {
                secret_key: SECRET_KEY.into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{ACCESS_KEY}"),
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
        let matched = access_key == ACCESS_KEY;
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
            access_key: ACCESS_KEY.into(),
            secret_key: SECRET_KEY.into(),
        }),
        region: None,
        service: Some("s3".into()),
        trailing_headers: None,
    }
}

pub(super) fn gateway(
    workers: usize,
    max_active: usize,
    reserve: Option<Arc<s3::MemoryReserve>>,
) -> Result<s3::Gateway> {
    let objects = Arc::new(MemObjects::default());
    let parts = Arc::new(MemObjects::default());
    let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let mut cfg = s3::Config::new(
        s3::PersistentState { tables, parts },
        Arc::new(StaticBucketDirectory),
    );
    cfg.security.credential_provider = Some(Arc::new(AllowAllCredentials));
    cfg.limits.storage_workers = workers;
    cfg.limits.read_workers = workers;
    cfg.limits.max_active_requests = max_active;
    cfg.admission.memory_reserve = reserve;
    Ok(s3::Gateway::new(objects, cfg)?)
}
pub(super) async fn put(gateway: &s3::Gateway, key: &str, payload: Bytes) -> Result<()> {
    let input = PutObjectInput::builder()
        .bucket(BUCKET.to_owned())
        .key(key.to_owned())
        .content_length(Some(payload.len() as i64))
        .body(Some(StreamingBlob::from(payload)))
        .build()?;
    let mut req = make_s3_request(input, http::Method::PUT, &format!("/{BUCKET}/{key}"));
    s3::authenticate_in_process(
        gateway,
        &mut req,
        BUCKET,
        contracts::iam_actions::s3::PUT_OBJECT,
    )
    .await?;
    gateway.put_object(req).await?;
    Ok(())
}
pub(super) async fn get(gateway: &s3::Gateway, key: &str) -> Result<StreamingBlob> {
    let input = GetObjectInput::builder()
        .bucket(BUCKET.to_owned())
        .key(key.to_owned())
        .build()?;
    let mut req = make_s3_request(input, http::Method::GET, &format!("/{BUCKET}/{key}"));
    s3::authenticate_in_process(
        gateway,
        &mut req,
        BUCKET,
        contracts::iam_actions::s3::GET_OBJECT,
    )
    .await?;
    gateway
        .get_object(req)
        .await?
        .output
        .body
        .ok_or_else(|| "missing s3 get_object body".into())
}
pub(super) async fn drain(gateway: &s3::Gateway, key: &str, len: usize) -> Result<usize> {
    let mut body = get(gateway, key).await?;
    let mut total = 0;
    while let Some(chunk) = body.next().await {
        total += chunk?.len();
    }
    if total != len {
        return Err("s3 get_object byte count mismatch".into());
    }
    Ok(total)
}

#[test]
fn snapshot_and_unconditional_writes() -> Result<()> {
    let store = MemObjects::default();
    let other = DatasetId(DATASET.0 + 1);
    store.put_object(DATASET, "k", &mut &b"old"[..], ObjectCondition::Any, b"m")?;
    let read = store.open_read(DATASET, "k").ok_or("missing reader")??;
    assert_eq!(read.object.application_metadata, b"m");
    assert!(matches!(
        read.object.reference,
        model::ObjectReference::Blob(PreparedReceipt {
            operation_id: OperationId(1),
            ..
        })
    ));
    // Both benchmark stores intentionally ignore preconditions.
    store.put_object_bytes(DATASET, "k", b"next", ObjectCondition::Missing, b"")?;
    let info = store.head_object(DATASET, "k")?;
    assert_eq!(info.generation, 2);
    let mut out = Vec::new();
    read.body.copy(0, 3, &mut out)?;
    store.get_range(&info, 1, 2, &mut out)?;
    assert_eq!(out, b"oldex");
    assert!(matches!(
        store.get_range(&info, 3, 2, &mut out),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        store.head_object(other, "k"),
        Err(Error::NotFound)
    ));
    store.delete_object(DATASET, "k", ObjectCondition::Missing)?;
    assert!(matches!(
        store.open_read(DATASET, "k"),
        Some(Err(Error::NotFound))
    ));
    Ok(())
}
