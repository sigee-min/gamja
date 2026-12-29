use crate::support::*;
use contracts::BlobPort;
use contracts::files::{FileKind, FileSetAttributes};
use filesystem::FileSystem;
use filesystem::metadata::MetadataStore;
use model::{DatasetId, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    env, fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

struct BoundaryBlob {
    inner: TestBlob,
    point: String,
    ready: PathBuf,
}
impl BoundaryBlob {
    fn stop(&self) {
        let mut f = fs::File::create(&self.ready).unwrap();
        f.write_all(b"boundary").unwrap();
        f.sync_all().unwrap();
        loop {
            thread::park();
        }
    }
}
impl contracts::storage::ImmutableReferences for BoundaryBlob {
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
impl BlobPort for BoundaryBlob {
    fn prepare_with_size(
        &self,
        d: DatasetId,
        o: OperationId,
        input: &mut dyn Read,
    ) -> Result<contracts::PreparedBlob> {
        let r = self.inner.prepare_with_size(d, o, input)?;
        if self.point == "prepared" {
            self.stop();
        }
        if self.point == "aborting" {
            return Err(io::Error::new(io::ErrorKind::ConnectionReset, "lost").into());
        }
        Ok(r)
    }
    fn read_range(&self, r: &PreparedReceipt, o: u64, n: u64, out: &mut dyn Write) -> Result<()> {
        self.inner.read_range(r, o, n, out)
    }
    fn apply_decision(&self, d: &OperationDecision) -> Result<()> {
        if matches!(d, OperationDecision::Aborted(_)) && self.point == "aborting" {
            self.stop();
        }
        self.inner.apply_decision(d)
    }
}

#[test]
#[ignore = "subprocess worker invoked at explicit prepare/publication/abort crash boundaries"]
fn crash_worker() {
    let root = PathBuf::from(env::var_os("GAMJA_FS_CRASH_ROOT").unwrap());
    let point = env::var("GAMJA_FS_CRASH_POINT").unwrap();
    let store = open_store(&root);
    let meta = Arc::new(
        MetadataStore::open_database(
            volume::kv::Database::raw(store.clone(), b"metadata").unwrap(),
        )
        .unwrap(),
    );
    let blob = Arc::new(BoundaryBlob {
        inner: TestBlob::new(&root),
        point: point.clone(),
        ready: root.join("ready"),
    });
    let fs = FileSystem::open_database(
        volume::kv::Database::raw(store, b"filesystem").unwrap(),
        DATASET,
        meta,
        blob.clone(),
    )
    .unwrap();
    let inode = fs.lookup(1, "file").unwrap();
    if point == "truncate" {
        fs.setattr(
            inode,
            &FileSetAttributes {
                size: Some(BLOCK as u64 + 13),
                ..Default::default()
            },
        )
        .unwrap();
    } else {
        fs.write(inode, 0, &bytes(31, 3 * BLOCK)).unwrap();
    }
    blob.stop();
}

fn kill_at(root: &Path, point: &str) {
    let fs = create(root);
    let inode = fs
        .create_node(1, "file", FileKind::File, &Default::default(), None)
        .unwrap();
    fs.write(inode, 0, &bytes(29, 3 * BLOCK)).unwrap();
    drop(fs);
    let mut child = Command::new(env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "recovery::crash_worker",
            "--nocapture",
        ])
        .env("GAMJA_FS_CRASH_ROOT", root)
        .env("GAMJA_FS_CRASH_POINT", point)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    while !root.join("ready").exists() {
        if let Some(st) = child.try_wait().unwrap() {
            panic!("worker exited before {point}: {st}");
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("timeout {point}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn kill_at_prepare_publish_abort_and_truncate_boundaries_recovers_cleanly() {
    for (point, seed, reopen_check) in [
        ("prepared", 29, true),
        ("published", 31, true),
        ("aborting", 29, false),
    ] {
        let root = tempfile::tempdir().unwrap();
        kill_at(root.path(), point);
        let (store, fs) = open_with_store(root.path());
        let inode = fs.lookup(1, "file").unwrap();
        assert_eq!(read(&fs, inode), bytes(seed, 3 * BLOCK), "point {point}");
        if reopen_check {
            drop((fs, store));
            assert_eq!(read(&open(root.path()), inode), bytes(seed, 3 * BLOCK));
        }
    }
    let root = tempfile::tempdir().unwrap();
    kill_at(root.path(), "truncate");
    let fs = open(root.path());
    let inode = fs.lookup(1, "file").unwrap();
    let kept = BLOCK + 13;
    assert_eq!(fs.getattr(inode).unwrap().size, kept as u64);
    fs.setattr(
        inode,
        &FileSetAttributes {
            size: Some(3 * BLOCK as u64),
            ..Default::default()
        },
    )
    .unwrap();
    let res = read(&fs, inode);
    assert!(res[..kept] == bytes(29, 3 * BLOCK)[..kept] && res[kept..].iter().all(|&b| b == 0));
}
