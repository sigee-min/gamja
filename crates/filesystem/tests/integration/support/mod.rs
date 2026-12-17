#![allow(clippy::disallowed_methods)]
use filesystem::FileSystem;
use filesystem::metadata::MetadataStore;
use model::DatasetId;
use std::{path::Path, sync::Arc};

mod blob;
pub use blob::TestBlob;

pub const BLOCK: usize = 64 * 1024;
pub const DATASET: DatasetId = DatasetId(42);
pub type Fs = FileSystem<MetadataStore, TestBlob>;

pub fn create_store(root: &Path) -> Arc<volume::Store> {
    let grp = volume::device::Group::create_image(root.join("pool.img"), 64 << 20).unwrap();
    Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap())
}
pub fn open_store(root: &Path) -> Arc<volume::Store> {
    let grp = volume::device::Group::open(&[root.join("pool.img")]).unwrap();
    Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap())
}
pub fn create(root: &Path) -> Fs {
    create_with_blob(root).0
}
pub fn create_with_blob(root: &Path) -> (Fs, Arc<TestBlob>) {
    let store = create_store(root);
    let meta = Arc::new(
        MetadataStore::initialize(volume::kv::Database::raw(store.clone(), b"metadata").unwrap())
            .unwrap(),
    );
    let blob = Arc::new(TestBlob::new(root));
    let fs = FileSystem::initialize(
        volume::kv::Database::raw(store, b"filesystem").unwrap(),
        DATASET,
        meta,
        blob.clone(),
    )
    .unwrap();
    (fs, blob)
}
pub fn open_with_store(root: &Path) -> (Arc<volume::Store>, Fs) {
    let store = open_store(root);
    let meta = Arc::new(
        MetadataStore::open_database(
            volume::kv::Database::raw(store.clone(), b"metadata").unwrap(),
        )
        .unwrap(),
    );
    let blob = Arc::new(TestBlob::new(root));
    let fs = FileSystem::open_database(
        volume::kv::Database::raw(store.clone(), b"filesystem").unwrap(),
        DATASET,
        meta,
        blob,
    )
    .unwrap();
    (store, fs)
}
pub fn open(root: &Path) -> Fs {
    open_with_store(root).1
}
pub fn pending_decision_count(store: &Arc<volume::Store>) -> usize {
    let db = volume::kv::Database::raw(store.clone(), b"filesystem").unwrap();
    let tx = db.begin_read().unwrap();
    let mut count = 0usize;
    filesystem::roots::visit_snapshot_receipts(&tx, DATASET, &mut |root| {
        if root.reason == filesystem::roots::ReceiptReason::DecisionReplay {
            count += 1;
        }
        Ok(())
    })
    .unwrap();
    count
}
pub fn bytes(mut s: u64, len: usize) -> Vec<u8> {
    (0..len)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        })
        .collect()
}
pub fn read(fs: &Fs, inode: u64) -> Vec<u8> {
    let size = fs.getattr(inode).unwrap().size as usize;
    let (mut out, mut off) = (vec![0; size], 0);
    while off < size {
        let n = (size - off).min(BLOCK);
        assert_eq!(
            fs.read(inode, off as u64, &mut out[off..off + n]).unwrap(),
            n
        );
        off += n;
    }
    out
}
