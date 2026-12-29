pub use contracts::{BlobPort, ObjectService};
pub use filesystem::FileSystem;
pub use filesystem::metadata::MetadataStore;
pub use model::*;
pub use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

pub const DATASET: DatasetId = DatasetId(2);
pub const SLICE: usize = 64 * 1024 - 32;

pub struct TestBlob(pub Arc<volume::Store>);

impl TestBlob {
    fn key(tag: &[u8], ds: DatasetId, op: OperationId, idx: Option<u64>) -> Vec<u8> {
        let mut k = Vec::from(tag);
        k.extend_from_slice(&ds.0.to_be_bytes());
        k.extend_from_slice(&op.0.to_be_bytes());
        if let Some(i) = idx {
            k.extend_from_slice(&i.to_be_bytes());
        }
        k
    }
    fn tx(&self, f: impl FnOnce(&mut volume::Transaction<'_>) -> Result<()>) -> Result<()> {
        self.0.transaction_wait(Duration::from_secs(2), f)
    }
}

impl contracts::storage::ImmutableReferences for TestBlob {
    fn publish(
        &self,
        _: &dyn contracts::storage::Transaction,
        receipt: &PreparedReceipt,
    ) -> Result<()> {
        self.read_range(receipt, 0, 0, &mut std::io::sink())
    }
    fn cancel(
        &self,
        _: &dyn contracts::storage::Transaction,
        dataset_id: DatasetId,
        operation_id: OperationId,
    ) -> Result<()> {
        self.apply_decision(&OperationDecision::Aborted(model::UploadRequest {
            dataset_id,
            operation_id,
            key: "block".into(),
            expected_generation: 0,
        }))
    }
}
impl BlobPort for TestBlob {
    fn prepare_with_size(
        &self,
        ds: DatasetId,
        op: OperationId,
        r: &mut dyn Read,
    ) -> Result<contracts::PreparedBlob> {
        let mut data = Vec::new();
        r.read_to_end(&mut data)?;
        let (hash, len) = (ChunkId::from_bytes(&data), data.len() as u64);
        for (i, ch) in data.chunks(SLICE).enumerate() {
            let sk = Self::key(b"\x81tb/d/", ds, op, Some(i as u64));
            self.tx(|tx| tx.put(&sk, ch))?;
        }
        let mk = Self::key(b"\x81tb/m/", ds, op, None);
        self.tx(|tx| tx.put(&mk, &len.to_be_bytes()))?;
        Ok(contracts::PreparedBlob {
            receipt: PreparedReceipt {
                dataset_id: ds,
                operation_id: op,
                content_hash: hash,
                logical_bytes: len,
            },
            stored_bytes: len,
        })
    }
    fn read_range(
        &self,
        r: &PreparedReceipt,
        off: u64,
        len: u64,
        out: &mut dyn Write,
    ) -> Result<()> {
        let mk = Self::key(b"\x81tb/m/", r.dataset_id, r.operation_id, None);
        let raw = self.0.get(&mk)?.ok_or(Error::NotFound)?;
        let total = u64::from_be_bytes(raw.as_slice().try_into().unwrap());
        let end = off
            .checked_add(len)
            .filter(|e| *e <= total)
            .ok_or(Error::InvalidArgument("range".into()))?;
        if len == 0 {
            return Ok(());
        }
        for idx in (off / SLICE as u64)..=((end - 1) / SLICE as u64) {
            let sk = Self::key(b"\x81tb/d/", r.dataset_id, r.operation_id, Some(idx));
            let b = self.0.get(&sk)?.ok_or(Error::NotFound)?;
            let orig = idx * SLICE as u64;
            let (s, e) = (
                off.saturating_sub(orig) as usize,
                (end - orig).min(b.as_slice().len() as u64) as usize,
            );
            out.write_all(&b.as_slice()[s..e])?;
        }
        Ok(())
    }
    fn apply_decision(&self, dec: &OperationDecision) -> Result<()> {
        if let OperationDecision::Aborted(r) = dec {
            let mk = Self::key(b"\x81tb/m/", r.dataset_id, r.operation_id, None);
            let _ = self.tx(|tx| tx.delete(&mk));
        }
        Ok(())
    }
}

pub type Fs = FileSystem<MetadataStore, TestBlob>;

pub fn open_fs_ports(
    img: &Path,
    create: bool,
) -> (
    Arc<volume::Store>,
    Arc<MetadataStore>,
    Arc<TestBlob>,
    Arc<Fs>,
) {
    let grp = if create {
        volume::device::Group::create_image(img, 64 << 20).unwrap()
    } else {
        volume::device::Group::open(&[img.to_path_buf()]).unwrap()
    };
    let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
    let mdb = volume::kv::Database::raw(store.clone(), b"metadata").unwrap();
    let fdb = volume::kv::Database::raw(store.clone(), b"filesystem").unwrap();
    let meta = Arc::new(
        if create {
            MetadataStore::initialize(mdb)
        } else {
            MetadataStore::open_database(mdb)
        }
        .unwrap(),
    );
    let blob = Arc::new(TestBlob(store.clone()));
    let fs = if create {
        FileSystem::initialize(fdb, DATASET, Arc::clone(&meta), Arc::clone(&blob))
    } else {
        FileSystem::open_database(fdb, DATASET, Arc::clone(&meta), Arc::clone(&blob))
    }
    .unwrap();
    (store, meta, blob, Arc::new(fs))
}

pub fn open_fs(img: &Path, create: bool) -> (Arc<volume::Store>, Arc<Fs>) {
    let (store, _, _, fs) = open_fs_ports(img, create);
    (store, fs)
}

pub fn read_all(svc: &dyn ObjectService, key: &str) -> Result<Vec<u8>> {
    let info = svc.head_object(DATASET, key)?;
    let mut out = Vec::new();
    svc.get_range(&info, 0, info.size, &mut out)?;
    Ok(out)
}

pub fn put_any(svc: &dyn ObjectService, key: &str, body: &[u8], meta: &[u8]) -> ObjectInfo {
    svc.put_object(DATASET, key, &mut &body[..], ObjectCondition::Any, meta)
        .unwrap()
        .into_info()
}

#[test]
fn put_object_rejects_reserved_double_underscore_user_metadata_keys() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("sentinel-meta.img");
    let (_store, fs) = open_fs(&img, true);
    let svc = filesystem::objects::FileObjects::new(fs).unwrap();

    let prefix = "__";
    let bad_keys = [
        format!("{prefix}gamja_sse_key"),
        format!("{prefix}gamja_sse_nonce"),
        format!("{prefix}cu_flag"),
        format!("{prefix}meta"),
    ];
    for bad_key in &bad_keys {
        let bad_key = bad_key.as_str();
        // 1. contracts::object_meta::encode rejects "__*" user-metadata keys directly.
        let mut meta = contracts::object_meta::ObjectMeta {
            checksums: std::collections::BTreeMap::new(),
            content_encoding: None,
            content_type: "application/octet-stream".into(),
            etag: "etag-1".into(),
            metadata: std::collections::BTreeMap::from([(bad_key.into(), "smuggled".into())]),
            modified: 1_700_000_000,
            sse_kms: None,
            storage_profile: None,
            version: contracts::object_meta::S3_METADATA_VERSION,
        };
        assert!(
            matches!(
                contracts::object_meta::encode(&meta),
                Err(Error::InvalidArgument(_))
            ),
            "object_meta::encode must reject reserved key {bad_key}"
        );

        // 2. Raw GAMJA_S3_META\0 bytes smuggling "__*" into ObjectService::put_object must fail closed.
        let mut raw = contracts::object_meta::S3_METADATA_MAGIC.to_vec();
        raw.extend_from_slice(
            format!(
                r#"{{"checksums":{{}},"content_type":"text/plain","etag":"e","metadata":{{"{bad_key}":"v"}},"modified":1,"version":1}}"#
            )
            .as_bytes(),
        );
        let err = svc.put_object(
            DATASET,
            "k1",
            &mut &b"hello"[..],
            ObjectCondition::Any,
            &raw,
        );
        assert!(
            matches!(err, Err(Error::InvalidArgument(_))),
            "FileObjects::put_object must reject reserved user-metadata key {bad_key}, got {err:?}"
        );

        // Normal user-metadata key succeeds cleanly.
        meta.metadata.clear();
        meta.metadata.insert("owner".into(), "alice".into());
        let ok_raw = contracts::object_meta::encode(&meta).unwrap();
        let info = put_any(&svc, "k-ok", b"hello", &ok_raw);
        assert_eq!(info.application_metadata, ok_raw);
    }
}
