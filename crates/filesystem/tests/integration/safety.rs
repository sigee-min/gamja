use crate::support::{self, *};
use contracts::BlobPort;
use contracts::files::{
    FileKind, FileSetAttributes, FilesError, FilesHandlePort, FilesNamespaceReadPort,
    FilesWriteIoPort, WriteGroupError, WriteSlice,
};
use filesystem::metadata::MetadataStore;
use filesystem::{AtomicBlockPlan, AtomicBlockWriter, FileSystem, model::Error};
use model::{DatasetId, OperationDecision, OperationId, PreparedReceipt, Result};
use std::{
    io::{self, Cursor, Read, Write},
    path::Path,
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
};

struct FaultBlob {
    inner: TestBlob,
    prepares: AtomicUsize,
    fail_prepare: AtomicUsize,
    fail_abort: AtomicBool,
    last_receipt: Mutex<Option<PreparedReceipt>>,
    wrong_receipt: AtomicBool,
}
impl contracts::storage::ImmutableReferences for FaultBlob {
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
impl BlobPort for FaultBlob {
    fn prepare_with_size(
        &self,
        d: DatasetId,
        o: OperationId,
        i: &mut dyn Read,
    ) -> Result<contracts::PreparedBlob> {
        let mut r = self.inner.prepare_with_size(d, o, i)?;
        *self.last_receipt.lock().unwrap() = Some(r.receipt.clone());
        if self.prepares.fetch_add(1, Ordering::SeqCst) + 1
            == self.fail_prepare.load(Ordering::SeqCst)
        {
            return Err(model::Error::OutcomeUnknown("lost prepare".into()));
        }
        if self.wrong_receipt.load(Ordering::SeqCst) {
            r.receipt.operation_id = OperationId(o.0 + 1);
        }
        Ok(r)
    }
    fn read_range(&self, r: &PreparedReceipt, o: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        if n > BLOCK as u64 {
            return Err(model::Error::InvalidArgument("exceeds block".into()));
        }
        self.inner.read_range(r, o, n, w)
    }
    fn apply_decision(&self, d: &OperationDecision) -> Result<()> {
        if self.fail_abort.load(Ordering::SeqCst) && matches!(d, OperationDecision::Aborted(_)) {
            return Err(model::Error::ResourceExhausted("abort".into()));
        }
        self.inner.apply_decision(d)
    }
}

fn fault_fs(
    root: &Path,
) -> (
    FileSystem<MetadataStore, FaultBlob>,
    Arc<FaultBlob>,
    Arc<volume::Store>,
) {
    let store = create_store(root);
    let meta = Arc::new(
        MetadataStore::initialize(volume::kv::Database::raw(store.clone(), b"metadata").unwrap())
            .unwrap(),
    );
    let blob = Arc::new(FaultBlob {
        inner: TestBlob::new(root),
        prepares: 0.into(),
        fail_prepare: 0.into(),
        fail_abort: false.into(),
        last_receipt: Mutex::default(),
        wrong_receipt: false.into(),
    });
    let fs = FileSystem::initialize(
        volume::kv::Database::raw(store.clone(), b"filesystem").unwrap(),
        DATASET,
        meta,
        blob.clone(),
    )
    .unwrap();
    (fs, blob, store)
}
fn mk<B: BlobPort>(fs: &FileSystem<MetadataStore, B>, name: &str) -> u64 {
    fs.create_node(1, name, FileKind::File, &Default::default(), None)
        .unwrap()
}
fn set_sz<B: BlobPort>(fs: &FileSystem<MetadataStore, B>, inode: u64, sz: usize) {
    fs.setattr(
        inode,
        &FileSetAttributes {
            size: Some(sz as u64),
            ..Default::default()
        },
    )
    .unwrap();
}

#[test]
fn corruption_detection_and_truncate_boundaries_across_reopen() {
    let root = tempfile::tempdir().unwrap();
    let (fs, blob) = create_with_blob(root.path());
    let inode = mk(&fs, "file");
    fs.write(inode, 0, &bytes(43, BLOCK * 2 + 17)).unwrap();
    blob.corrupt_first_slice();
    let mut out = vec![0; BLOCK * 2 + 17];
    assert!(matches!(
        fs.read(inode, 0, &mut out),
        Err(Error::Storage(model::Error::Corruption(_)))
    ));
    drop((fs, blob));
    assert!(matches!(
        open(root.path()).read(inode, 0, &mut out),
        Err(Error::Storage(model::Error::Corruption(_)))
    ));

    let root = tempfile::tempdir().unwrap();
    let fs = create(root.path());
    let src = bytes(17, 3 * BLOCK + 17);
    let cuts = [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK - 1];
    let inodes: Vec<_> = cuts
        .into_iter()
        .enumerate()
        .map(|(idx, cut)| {
            let i = mk(&fs, &format!("f-{idx}"));
            fs.write(i, 0, &src).unwrap();
            set_sz(&fs, i, cut);
            (i, cut)
        })
        .collect();
    drop(fs);
    let fs = open(root.path());
    for (i, cut) in inodes {
        set_sz(&fs, i, src.len());
        let res = read(&fs, i);
        assert!(
            res[..cut] == src[..cut] && res[cut..].iter().all(|&b| b == 0),
            "cut {cut}"
        );
    }
}

#[test]
fn prepare_abort_misrouted_receipt_and_orphan_grace() {
    let root = tempfile::tempdir().unwrap();
    let (fs, blob, store) = fault_fs(root.path());

    // Bounded reads + multi-block prepare rollback + retryable abort + retryable finalize.
    let bounded_src = bytes(17, 3 * BLOCK + 23);
    let (ba, _, _) = fs
        .replace_object(
            fs.root(),
            "bounded",
            &mut bounded_src.as_slice(),
            contracts::files::EntryCondition::Any,
            &[],
        )
        .unwrap();
    let mut bout = vec![0; 3 * BLOCK];
    assert_eq!(fs.read(ba.inode, 17, &mut bout).unwrap(), bout.len());
    assert_eq!(bout, bounded_src[17..17 + bout.len()]);

    let rb = mk(&fs, "rollback");
    fs.write(rb, 0, b"old").unwrap();
    blob.prepares.store(0, Ordering::SeqCst);
    blob.fail_prepare.store(2, Ordering::SeqCst);
    assert!(fs.write(rb, 0, &bytes(19, 2 * BLOCK)).is_err());
    let mut old_buf = [0; 3];
    fs.read(rb, 0, &mut old_buf).unwrap();
    assert!(fs.getattr(rb).unwrap().size == 3 && &old_buf == b"old");

    blob.prepares.store(0, Ordering::SeqCst);
    blob.fail_prepare.store(1, Ordering::SeqCst);
    blob.fail_abort.store(true, Ordering::SeqCst);
    assert!(fs.write(rb, 0, &bytes(41, BLOCK)).is_err());
    let prep = blob.last_receipt.lock().unwrap().clone().unwrap();
    blob.inner
        .read_range(&prep, 0, prep.logical_bytes, &mut io::sink())
        .unwrap();
    assert!(fs.reconcile().is_err());
    blob.fail_prepare.store(0, Ordering::SeqCst);
    blob.fail_abort.store(false, Ordering::SeqCst);
    fs.reconcile().unwrap();
    assert!(blob.inner.read_range(&prep, 0, 0, &mut io::sink()).is_err());

    let fin = mk(&fs, "finalized");
    let payload = bytes(23, BLOCK + 37);
    assert_eq!(fs.write(fin, 0, &payload).unwrap(), payload.len());
    let mut out = vec![0; payload.len()];
    assert_eq!(fs.read(fin, 0, &mut out).unwrap(), payload.len());
    assert_eq!(out, payload);
    // Misrouted receipt cannot publish or abort next allocated op; restart grace protects open-unlinked orphans.
    let retry = mk(&fs, "retry");
    blob.wrong_receipt.store(true, Ordering::SeqCst);
    assert!(fs.write(retry, 0, b"wrong").is_err() && fs.getattr(retry).unwrap().size == 0);
    blob.wrong_receipt.store(false, Ordering::SeqCst);
    fs.reconcile().unwrap();
    fs.write(retry, 0, b"valid retry").unwrap();

    let (old, named) = (mk(&fs, "old-orphan"), mk(&fs, "was-open"));
    fs.write(old, 0, b"old content").unwrap();
    fs.write(named, 0, b"named content").unwrap();
    FilesHandlePort::open(&fs, old).unwrap();
    FilesHandlePort::open(&fs, named).unwrap();
    fs.remove(1, "old-orphan").unwrap();
    assert!(matches!(fs.write(old, 0, b"x"), Err(Error::Stale)));
    drop((fs, blob, store));

    let fs = open(root.path());
    assert_eq!(
        (
            support::read(&fs, rb),
            support::read(&fs, fin),
            read(&fs, retry)
        ),
        (b"old".to_vec(), payload, b"valid retry".to_vec())
    );
    fs.suspend_reclamation();
    for _ in 0..2 {
        assert_eq!(read(&fs, old), b"old content");
        FilesHandlePort::open(&fs, old).unwrap();
        FilesHandlePort::close(&fs, old).unwrap();
    }
    fs.remove(1, "was-open").unwrap();
    assert_eq!(read(&fs, named), b"named content");
    FilesHandlePort::open(&fs, named).unwrap();
    fs.resume_reclamation();
    let mut cur = None;
    while let Some(next) = fs.reap_orphans(cur, 1).unwrap() {
        cur = Some(next);
    }
    assert!(matches!(fs.getattr(old), Err(Error::Stale)));
    assert_eq!(read(&fs, named), b"named content");
    FilesHandlePort::close(&fs, named).unwrap();
    assert!(matches!(fs.getattr(named), Err(Error::Stale)));
}

#[test]
fn concurrent_disjoint_writes_and_atomic_batch_rollback() {
    #[derive(Default)]
    struct Obs {
        ptrs: Vec<usize>,
        bytes: Vec<Vec<u8>>,
        reserved: usize,
    }
    struct Encoder {
        blob: Arc<TestBlob>,
        store: Arc<volume::Store>,
        next: AtomicU64,
        reject: AtomicBool,
        corrupt: AtomicUsize,
        max_blocks: AtomicUsize,
        obs: Mutex<Obs>,
    }
    const BAD_TABLE: volume::kv::TableDefinition<u64, u64> =
        volume::kv::TableDefinition::new("bad-pair-publisher");
    struct Plan(Vec<PreparedReceipt>, bool);
    impl AtomicBlockPlan for Plan {
        fn publish(
            &self,
            tx: &volume::kv::WriteTransaction<'_>,
        ) -> filesystem::model::Result<Vec<PreparedReceipt>> {
            if self.1 {
                tx.open_table(BAD_TABLE)
                    .map_err(|_| Error::Resource)?
                    .insert(1, 1)
                    .map_err(|_| Error::Resource)?;
            }
            Ok(self.0.clone())
        }
    }
    impl AtomicBlockWriter for Encoder {
        fn prepare_encode(
            &self,
            d: DatasetId,
            blocks: &[&[u8]],
        ) -> filesystem::model::Result<Option<Box<dyn AtomicBlockPlan>>> {
            self.encode(d, blocks).map(Some)
        }
        fn max_batch_blocks(&self) -> usize {
            self.max_blocks.load(Ordering::Relaxed)
        }
        fn encode(
            &self,
            d: DatasetId,
            blocks: &[&[u8]],
        ) -> filesystem::model::Result<Box<dyn AtomicBlockPlan>> {
            if self.reject.load(Ordering::Relaxed) {
                *self.obs.lock().unwrap() = Obs {
                    ptrs: blocks.iter().map(|b| b.as_ptr() as usize).collect(),
                    bytes: blocks.iter().map(|b| b.to_vec()).collect(),
                    reserved: self.store.budget_stats().used_bytes,
                };
                return Err(Error::Invalid);
            }
            let mut rs: Vec<_> = blocks
                .iter()
                .map(|b| {
                    let op = OperationId(u128::from(self.next.fetch_add(1, Ordering::Relaxed)));
                    self.blob
                        .prepare(d, op, &mut Cursor::new(b))
                        .map_err(Error::Storage)
                })
                .collect::<std::result::Result<_, _>>()?;
            let c = self.corrupt.load(Ordering::Relaxed);
            match c {
                1 => rs.last_mut().unwrap().content_hash.0[0] ^= 1,
                2 => rs.last_mut().unwrap().dataset_id = DatasetId(999),
                3 => rs.last_mut().unwrap().logical_bytes -= 1,
                4 => rs.last_mut().unwrap().operation_id = rs[0].operation_id,
                5 => {
                    rs.pop();
                }
                _ => {}
            }
            Ok(Box::new(Plan(rs, c != 0)))
        }
    }
    fn atomic_fx(root: &Path, mut lim: volume::Limits) -> (Fs, Arc<volume::Store>, Arc<TestBlob>) {
        lim.cache_bytes = 0;
        let grp = volume::device::Group::create_image(root.join("raw.img"), 64 << 20).unwrap();
        let store = Arc::new(volume::Store::new(grp, lim).unwrap());
        let meta = Arc::new(
            MetadataStore::initialize(
                volume::kv::Database::raw(store.clone(), b"metadata").unwrap(),
            )
            .unwrap(),
        );
        let blob = Arc::new(TestBlob::create(root.join("blob.img")));
        let fs = FileSystem::initialize(
            volume::kv::Database::raw(store.clone(), b"filesystem-test").unwrap(),
            DATASET,
            meta,
            blob.clone(),
        )
        .unwrap();
        (fs, store, blob)
    }

    let root = tempfile::tempdir().unwrap();
    let (files, store, blob) = atomic_fx(root.path(), volume::Limits::default());

    // 1. Concurrent non-atomic disjoint writes preserve shared block updates.
    let shared = mk(&files, "shared");
    let files = Arc::new(files);
    let b = Arc::new(Barrier::new(5));
    let ws: Vec<_> = (0..4u64)
        .map(|p| {
            let (fs, b) = (files.clone(), b.clone());
            thread::spawn(move || {
                b.wait();
                for v in 1..=3 {
                    fs.write(shared, p * 4096, &vec![(p * 10 + v) as u8; 4096])
                        .unwrap();
                }
            })
        })
        .collect();
    b.wait();
    for w in ws {
        w.join().unwrap();
    }
    let sb = read(&files, shared);
    for p in 0..4 {
        assert!(
            sb[p * 4096..(p + 1) * 4096]
                .iter()
                .all(|&x| x == (p * 10 + 3) as u8)
        );
    }
    let files = Arc::try_unwrap(files).ok().unwrap();

    // 2. Borrowed full-block slices + 2*BLOCK edge reservation + corrupt receipt rollback.
    let inode = mk(&files, "file");
    let orig = vec![7; 3 * BLOCK];
    files.write(inode, 0, &orig).unwrap();
    store.flush_delta_overlay().unwrap();
    let before = store.generation().unwrap();
    assert_eq!(files.export_info().unwrap().write_batch_limit, None);
    let enc = Arc::new(Encoder {
        blob: blob.clone(),
        store: store.clone(),
        next: 10_000.into(),
        reject: true.into(),
        corrupt: 0.into(),
        max_blocks: 2.into(),
        obs: Mutex::default(),
    });
    let files = files.with_atomic_writer(enc.clone()).unwrap();
    let base = store.budget_stats().used_bytes;
    let input = vec![9; 2 * BLOCK];
    let slice = |offset, data| WriteSlice {
        inode,
        offset,
        data,
        precondition: None,
    };
    let pair = [
        slice(0, &input[..BLOCK]),
        slice(BLOCK as u64, &input[BLOCK..]),
    ];
    assert!(matches!(
        files.write_group_slices(&pair),
        Err(WriteGroupError::Failed {
            error: FilesError::Invalid { .. }
        })
    ));
    {
        let s = enc.obs.lock().unwrap();
        assert_eq!(
            (&s.ptrs, s.reserved),
            (
                &vec![input.as_ptr() as usize, input[BLOCK..].as_ptr() as usize],
                base
            )
        );
    }
    assert!(matches!(files.write(inode, 3, &input), Err(Error::Invalid)));
    {
        let s = enc.obs.lock().unwrap();
        assert!(s.ptrs[1] == input[BLOCK - 3..].as_ptr() as usize && s.bytes.len() == 3);
        assert!(
            s.bytes[0][..3] == [7; 3]
                && s.bytes[2][..3] == [9; 3]
                && s.reserved == base + 2 * BLOCK
        );
    }
    assert_eq!(
        (store.budget_stats().used_bytes, read(&files, inode)),
        (base, orig.clone())
    );

    enc.reject.store(false, Ordering::Relaxed);
    let four = [
        (inode, 0, &orig[..BLOCK]),
        (inode, BLOCK as u64, &orig[..BLOCK]),
        (inode, (2 * BLOCK) as u64, &orig[..BLOCK]),
        (inode, (3 * BLOCK) as u64, &orig[..BLOCK]),
    ];
    assert_eq!(files.export_info().unwrap().write_batch_limit, Some(2));
    assert!(files.prepare_write_group(&four).unwrap().is_none());

    enc.max_blocks.store(4, Ordering::Relaxed);
    assert!(
        files.export_info().unwrap().write_batch_limit == Some(4)
            && files.prepare_write_group(&four[..1]).unwrap().is_none()
            && files.prepare_write_group(&[four[0]; 5]).unwrap().is_none()
    );
    let four_slices: Vec<_> = four.iter().map(|&(_, off, d)| slice(off, d)).collect();
    for mode in 1..=5 {
        enc.corrupt.store(mode, Ordering::Relaxed);
        assert!(matches!(
            files.write_group_slices(&four_slices),
            Err(WriteGroupError::Failed {
                error: FilesError::Io { .. }
            })
        ));
        assert_eq!(
            (
                store.generation().unwrap(),
                read(&files, inode),
                store.budget_stats().used_bytes
            ),
            (before, orig.clone(), base)
        );
    }
    assert!(
        volume::kv::Database::raw(store.clone(), b"filesystem-test")
            .unwrap()
            .begin_read()
            .unwrap()
            .open_table(BAD_TABLE)
            .is_err()
    );
    enc.corrupt.store(0, Ordering::Relaxed);

    // 3. Concurrent atomic partial + full writes + truncate preserve bytes and clean activity.
    let ai = mk(&files, "atomic");
    store.flush_delta_overlay().unwrap();
    let files = Arc::new(files);
    let g0 = store.generation().unwrap();
    let b = Arc::new(Barrier::new(5));
    let ws: Vec<_> = (0..4u64)
        .map(|p| {
            let (fs, b) = (files.clone(), b.clone());
            thread::spawn(move || {
                b.wait();
                for v in 1..=3 {
                    fs.write(ai, p * 4096, &vec![(p * 10 + v) as u8; 4096])
                        .unwrap();
                }
                fs.write(ai, (p + 1) * BLOCK as u64, &vec![(p + 100) as u8; BLOCK])
                    .unwrap();
            })
        })
        .collect();
    b.wait();
    for w in ws {
        w.join().unwrap();
    }
    assert_eq!(store.generation().unwrap(), g0 + 16);
    let mut exp = vec![0; 5 * BLOCK];
    for p in 0..4 {
        exp[p * 4096..(p + 1) * 4096].fill((p * 10 + 3) as u8);
        exp[(p + 1) * BLOCK..(p + 2) * BLOCK].fill((p + 100) as u8);
    }
    assert_eq!(read(&files, ai), exp);
    set_sz(&files, ai, BLOCK + 5);
    set_sz(&files, ai, exp.len());
    exp[BLOCK + 5..].fill(0);
    let act = store.activity();
    assert_eq!(
        (read(&files, ai), act.transactions, act.write_waiters),
        (exp, 0, 0)
    );

    // 4. Small memory budget falls back before encode.
    let sr = tempfile::tempdir().unwrap();
    let (sf, ss, sb) = atomic_fx(
        sr.path(),
        volume::Limits::for_memory_budget(16 << 20).unwrap(),
    );
    let se = Arc::new(Encoder {
        blob: sb,
        store: ss,
        next: 1.into(),
        reject: true.into(),
        corrupt: 0.into(),
        max_blocks: 2.into(),
        obs: Mutex::default(),
    });
    let sf = sf.with_atomic_writer(se.clone()).unwrap();
    assert!(sf.export_info().unwrap().write_batch_limit.is_none());
    assert!(
        sf.prepare_write_group(&[(1, 0, &orig[..BLOCK]), (1, BLOCK as u64, &orig[..BLOCK])])
            .unwrap()
            .is_none()
    );
    assert!(se.obs.lock().unwrap().bytes.is_empty());
}
