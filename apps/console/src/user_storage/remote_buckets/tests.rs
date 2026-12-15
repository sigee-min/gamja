#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]

use super::*;
use contracts::containers::{Create, Kind as CK};
use model::{ChunkId, FileReference, ObjectPage};
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::atomic::AtomicUsize,
};

struct StubCatalog {
    buckets: RwLock<Vec<Container>>,
    shares: RwLock<Vec<Container>>,
    fail_enter: RwLock<BTreeSet<u64>>,
    conflict_enter: RwLock<BTreeSet<u64>>,
    fail_share_list: AtomicBool,
    bucket_calls: AtomicUsize,
    share_calls: AtomicUsize,
}

impl StubCatalog {
    fn new(buckets: Vec<Container>, shares: Vec<Container>) -> Self {
        Self {
            buckets: RwLock::new(buckets),
            shares: RwLock::new(shares),
            fail_enter: Default::default(),
            conflict_enter: Default::default(),
            fail_share_list: AtomicBool::new(false),
            bucket_calls: 0.into(),
            share_calls: 0.into(),
        }
    }

    fn calls(&self) -> (usize, usize) {
        (
            self.bucket_calls.load(Ordering::Acquire),
            self.share_calls.load(Ordering::Acquire),
        )
    }
}

impl ContainerDirectory for StubCatalog {
    fn containers(&self, kind: CK) -> Result<Vec<Container>> {
        Ok(match kind {
            CK::Bucket => {
                self.bucket_calls.fetch_add(1, Ordering::AcqRel);
                self.buckets.read().clone()
            }
            CK::Share => {
                self.share_calls.fetch_add(1, Ordering::AcqRel);
                if self.fail_share_list.load(Ordering::Acquire) {
                    return Err(Error::ResourceExhausted("share catalog unavailable".into()));
                }
                self.shares.read().clone()
            }
        })
    }

    fn create(&self, _: Create) -> Result<Container> {
        Err(Error::Unauthorized)
    }

    fn delete(&self, _: CK, _: &str, _: u64) -> Result<()> {
        Err(Error::Unauthorized)
    }

    fn enter(&self, ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if self.fail_enter.read().contains(&ds.0) {
            return Err(Error::ResourceExhausted("busy".into()));
        }
        if self.conflict_enter.read().contains(&ds.0) {
            return Err(Error::Conflict("closing".into()));
        }
        self.buckets
            .read()
            .iter()
            .chain(self.shares.read().iter())
            .any(|c| c.dataset == ds.0)
            .then(|| Box::new(()) as Box<dyn Send + Sync>)
            .ok_or(Error::NotFound)
    }
}

struct StoredRow {
    data: Vec<u8>,
    meta: Vec<u8>,
    mtime: u64,
    change: u64,
}

#[derive(Default)]
struct MemObjectStore {
    rows: RwLock<BTreeMap<(u64, String), StoredRow>>,
}

impl MemObjectStore {
    fn insert(&self, ds: u64, key: &str, data: &[u8], meta: Vec<u8>, mtime: u64) {
        self.rows.write().insert(
            (ds, key.to_owned()),
            StoredRow {
                data: data.to_vec(),
                meta,
                mtime,
                change: 1,
            },
        );
    }

    fn build_info(
        ds: DatasetId,
        key: String,
        data: &[u8],
        meta: Vec<u8>,
        mtime: u64,
        change: u64,
    ) -> Result<ObjectInfo> {
        ObjectInfo::from_file(
            ds,
            key,
            FileReference {
                export_id: [1; 16],
                inode: 1,
                generation: 1,
                change,
            },
            data.len() as u64,
            Some(ChunkId::from_bytes(data)),
            meta,
            Some(mtime),
        )
    }
}

impl ObjectService for MemObjectStore {
    fn head_object(&self, ds: DatasetId, key: &str) -> Result<ObjectInfo> {
        let g = self.rows.read();
        let row = g.get(&(ds.0, key.to_owned())).ok_or(Error::NotFound)?;
        Self::build_info(
            ds,
            key.to_owned(),
            &row.data,
            row.meta.clone(),
            row.mtime,
            row.change,
        )
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let g = self.rows.read();
        let row = g
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let start = offset as usize;
        let end = (offset + length) as usize;
        output.write_all(&row.data[start..end])?;
        Ok(())
    }

    fn list_objects(
        &self,
        ds: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let g = self.rows.read();
        let mut objects: Vec<_> = g
            .iter()
            .filter(|((d, k), _)| {
                *d == ds.0 && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(limit + 1)
            .map(|((_, k), row)| {
                Self::build_info(
                    ds,
                    k.clone(),
                    &row.data,
                    row.meta.clone(),
                    row.mtime,
                    row.change,
                )
                .unwrap()
            })
            .collect();
        let next_cursor = (objects.len() > limit)
            .then(|| {
                objects.pop();
                objects.last().map(|o| o.key.clone())
            })
            .flatten();
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }

    fn put_object(
        &self,
        ds: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        let mut g = self.rows.write();
        let next_change = match (condition, g.get(&(ds.0, key.to_owned()))) {
            (ObjectCondition::Missing, Some(_)) => {
                return Err(Error::Conflict("already exists".into()));
            }
            (ObjectCondition::Missing, None) => 1,
            (ObjectCondition::Version(expected), Some(row)) => {
                let info = Self::build_info(
                    ds,
                    key.to_owned(),
                    &row.data,
                    row.meta.clone(),
                    row.mtime,
                    row.change,
                )?;
                if info.version != expected {
                    return Err(Error::Conflict("version mismatch".into()));
                }
                row.change + 1
            }
            (ObjectCondition::Version(_), None) => return Err(Error::NotFound),
            (ObjectCondition::Any, existing) => existing.map_or(1, |row| row.change + 1),
        };
        g.insert(
            (ds.0, key.to_owned()),
            StoredRow {
                data: data.clone(),
                meta: metadata.to_vec(),
                mtime: 100,
                change: next_change,
            },
        );
        Self::build_info(
            ds,
            key.to_owned(),
            &data,
            metadata.to_vec(),
            100,
            next_change,
        )
        .map(|info| model::PutOutcome::Committed {
            stored_bytes: info.size,
            info,
        })
    }

    fn delete_object(&self, ds: DatasetId, key: &str, condition: ObjectCondition) -> Result<()> {
        let mut g = self.rows.write();
        if let ObjectCondition::Version(expected) = condition {
            let Some(row) = g.get(&(ds.0, key.to_owned())) else {
                return Err(Error::NotFound);
            };
            let info = Self::build_info(
                ds,
                key.to_owned(),
                &row.data,
                row.meta.clone(),
                row.mtime,
                row.change,
            )?;
            if info.version != expected {
                return Err(Error::Conflict("version mismatch".into()));
            }
        }
        g.remove(&(ds.0, key.to_owned()))
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Err(Error::Unauthorized)
    }
}

fn ctr(kind: CK, name: &str, dataset: u64, slot: u32, read_only: bool) -> Container {
    Container {
        kind,
        name: name.into(),
        id: name.into(),
        dataset,
        revision: 1,
        slot,
        read_only,
        creation_token: None,
    }
}

#[test]
fn mkdir_refuses_when_root_share_lookup_fails() {
    let catalog = Arc::new(StubCatalog::new(
        vec![ctr(CK::Bucket, "bucket", 1, 0, false)],
        vec![ctr(CK::Share, "root", 1, 0, false)],
    ));
    catalog.fail_share_list.store(true, Ordering::Release);
    let objects = Arc::new(MemObjectStore::default());
    let storage = RemoteBucketStorage::new(Arc::clone(&catalog) as _, Arc::clone(&objects) as _);

    assert!(!storage.supports_mkdir("bucket"));
    assert!(matches!(
        storage.mkdir("bucket", "folder"),
        Err(Error::ResourceExhausted(message)) if message == "share catalog unavailable"
    ));
    assert!(objects.rows.read().is_empty());

    catalog.fail_share_list.store(false, Ordering::Release);
    assert!(!storage.supports_mkdir("bucket"));
    assert!(matches!(
        storage.mkdir("bucket", "folder"),
        Err(Error::InvalidArgument(_))
    ));
    assert!(objects.rows.read().is_empty());
}

#[cfg(feature = "user")]
#[test]
fn preview_reads_only_the_first_four_kib() {
    let cat = Arc::new(StubCatalog::new(
        vec![ctr(CK::Bucket, "src", 1, 0, false)],
        vec![],
    ));
    let objs = Arc::new(MemObjectStore::default());
    objs.insert(1, "data", &[255; 8192], vec![], 1);
    let storage = RemoteBucketStorage::new(cat, objs);
    let (entry, bytes) = storage.preview("src", "data").unwrap();
    assert_eq!(entry.size, 8192);
    assert_eq!(bytes, vec![255; 4096]);
}

#[test]
fn upload_replace_copy_move_delete_and_metadata_roundtrip() {
    let cat = Arc::new(StubCatalog::new(
        vec![
            ctr(CK::Bucket, "src", 1, 0, false),
            ctr(CK::Bucket, "dst", 2, 1, false),
        ],
        vec![ctr(CK::Share, "root", 99, 0, false)],
    ));
    let objs = Arc::new(MemObjectStore::default());
    let storage = RemoteBucketStorage::new(Arc::clone(&cat) as _, Arc::clone(&objs) as _);

    assert!(storage.supports_mkdir("src"));
    storage.mkdir("src", "folder").unwrap();
    assert_eq!(storage.stat("src", "folder/").unwrap().size, 0);

    let uploaded = storage
        .upload_typed("src", "doc.txt", &mut &b"hello"[..], "text/plain")
        .unwrap();
    assert_eq!(uploaded.size, 5);
    assert!(matches!(
        storage.upload("src", "doc.txt", &mut &b"dup"[..]),
        Err(Error::Conflict(_))
    ));

    let replaced = storage
        .replace(
            "src",
            "doc.txt",
            &uploaded.version,
            &mut &b"hello world"[..],
            "text/markdown",
        )
        .unwrap();
    assert_eq!(replaced.size, 11);

    let mut downloaded = Vec::new();
    storage
        .download("src", "doc.txt", &replaced.version, &mut downloaded)
        .unwrap();
    assert_eq!(downloaded, b"hello world");

    let cancel = AtomicBool::new(false);
    let copied = storage
        .copy(
            "src",
            "doc.txt",
            &replaced.version,
            "dst",
            "copy.txt",
            &cancel,
        )
        .unwrap();
    assert_eq!(copied.size, 11);
    let copied_info = objs.head_object(DatasetId(2), "copy.txt").unwrap();
    let decoded = object_meta::decode_object(&copied_info).unwrap();
    assert_eq!(decoded.content_type, "text/markdown");

    let outcome = storage
        .move_item(
            "src",
            "doc.txt",
            &replaced.version,
            "dst",
            "moved.txt",
            &cancel,
        )
        .unwrap();
    assert!(outcome.source_removed);
    assert!(matches!(
        storage.stat("src", "doc.txt"),
        Err(Error::NotFound)
    ));
    assert_eq!(storage.stat("dst", "moved.txt").unwrap().size, 11);

    let page = UserCatalog::list(&storage, "dst", "", None, 16).unwrap();
    assert_eq!(page.objects.len(), 2);
    assert!(page.objects[0].content_hash.is_some());
}

#[test]
fn cache_invalidation_stale_retry_and_usage_scan_cap() {
    let cat = Arc::new(StubCatalog::new(
        vec![
            ctr(CK::Bucket, "empty", 1, 0, false),
            ctr(CK::Bucket, "large", 2, 1, false),
            ctr(CK::Bucket, "offline", 3, 2, true),
        ],
        vec![],
    ));
    cat.fail_enter.write().insert(3);
    let objs = Arc::new(MemObjectStore::default());
    objs.insert(2, "k1", &[0u8; 100], vec![], 10);
    objs.insert(2, "k2", &[0u8; 200], vec![], 20);
    objs.insert(2, "k3", &[0u8; 300], vec![], 30);

    let st = RemoteBucketStorage::new(Arc::clone(&cat) as _, Arc::clone(&objs) as _);
    let (spaces, list_truncated) = st.collect_usage(None, 2).unwrap();
    assert!(!list_truncated);
    assert_eq!(spaces.len(), 3);
    let get = |name: &str| spaces.iter().find(|s| s.name == name).unwrap();
    assert_eq!(get("empty").logical_bytes, Some(0));
    assert!(!get("empty").truncated);
    assert_eq!(get("large").logical_bytes, Some(300));
    assert_eq!(get("large").item_count, Some(2));
    assert_eq!(get("large").updated_at_ms, Some(20_000));
    assert!(get("large").truncated);
    assert_eq!(get("offline").logical_bytes, None);
    assert!(get("offline").truncated);

    assert_eq!(cat.calls().0, 1);
    st.invalidate_cache();
    st.set_cache_ttl(Duration::ZERO);
    assert_eq!(st.buckets().len(), 3);
    assert_eq!(cat.calls().0, 2);
}
