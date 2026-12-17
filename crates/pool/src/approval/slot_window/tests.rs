use super::{
    SlotEntry, SlotWindow, WINDOW,
    window::{SlotCell, WriteSeqGuard},
};
use crate::{
    Pool,
    approval::{Block, Completion, Footprint, Outcome, Resource, Runtime},
    test_support::{create_file_inode, create_image, setup_block_vol},
};
use bytes::Bytes;
use contracts::{
    admission::Credits,
    block::{Access as BlockAccess, BlockOwner, SECTOR_BYTES},
    routing::ShardId,
};
use filesystem::BLOCK_BYTES;
use model::{DatasetId, Error, ObjectCondition, ObjectVersion, Result, io::Class};
use std::{
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use volume::{
    Limits, Store,
    budget::MemoryLease,
    device::Group,
    journal::{
        SLOTS, Shard,
        approval::{Access, ApprovalJournal, BatchOutcomes, BatchRecord, Decision, Executor, Work},
    },
};

const WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const FILES_DS: DatasetId = DatasetId(41);
const S3_DS: DatasetId = DatasetId(42);
const S3_KEY: &str = "concurrent/obj";

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + timeout;
    while !cond() {
        assert!(
            Instant::now() < deadline,
            "timed out after {timeout:?} waiting for {what}"
        );
        thread::yield_now();
    }
}

#[derive(Clone)]
struct TestRow {
    incarnation: [u8; 16],
    sequence: u64,
    tag: u64,
}
impl SlotEntry for TestRow {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
}

struct SlotWindowFixture {
    _dir: tempfile::TempDir,
    store: Arc<Store>,
    executor: Executor<Footprint, u64, 4>,
    window: SlotWindow<TestRow>,
    wrong: SlotWindow<TestRow>,
}

impl SlotWindowFixture {
    fn new() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("pool"), 64 << 20)?,
            Limits::default(),
        )?);
        let backings = store
            .stable_backing_ids()?
            .expect("image store has stable backing id");
        store.approve_backings(&backings)?;
        let other = Arc::new(Store::new(
            Group::create_image(dir.path().join("other"), 64 << 20)?,
            Limits::default(),
        )?);
        let container = store.block_container();
        let journal = ApprovalJournal::recover(
            [
                Shard::create_embedded(container, store.clone(), 0)?,
                Shard::create_embedded(container, store.clone(), 1)?,
            ],
            |_, _, _| unreachable!("fresh journal"),
        )?;
        let executor = Executor::<Footprint, u64, 4>::new(journal)?;
        let window = SlotWindow::<TestRow>::new(store.clone(), "window")?;
        let wrong = SlotWindow::<TestRow>::new(other, "wrong")?;
        Ok(Self {
            _dir: dir,
            store,
            executor,
            window,
            wrong,
        })
    }

    fn commit_tag(&self, key_idx: u64, tag: u64, check_wrong: bool) -> Result<()> {
        let r = self.executor.register(Footprint::Single([Access {
            resource: Resource::TableKv(key_idx),
            start: 0,
            end: 1,
            write: true,
        }]))?;
        self.executor.prepared(r, tag)?;
        self.executor
            .dispatch_batch(Duration::ZERO, |work| match work {
                Work::Mutations(items, pub_) => {
                    let (rec, tag) = items.into_iter().next().unwrap();
                    let mut encoded = [0u8; Decision::HEADER_BYTES + 4];
                    encoded[Decision::HEADER_BYTES..].copy_from_slice(b"TST1");
                    let mut records = [BatchRecord {
                        batch_index: 0,
                        epoch: tag,
                        encoded: &mut encoded,
                        descriptor: &[],
                        frames: &[],
                    }];
                    let res = pub_
                        .commit_batch(&mut records, |_, payload, record| {
                            let row = Arc::new(TestRow {
                                incarnation: payload.incarnation(),
                                sequence: record.sequence(),
                                tag,
                            });
                            if check_wrong {
                                assert!(matches!(
                                    self.wrong.insert(&payload, record, row.clone()),
                                    Err(Error::Corruption(_))
                                ));
                            }
                            self.window.insert(&payload, record, row)
                        })
                        .map(|_| ());
                    BatchOutcomes::single((rec, res))
                }
                Work::Barrier(..) => unreachable!(),
            })?
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .1
    }

    fn retire_window(&self, n: usize, check_wrong: bool) -> Result<usize> {
        let summary = self.executor.checkpoint_prepared(
            n,
            |_| Ok(()),
            |_, tx, _, _, _| Ok((tx, true)),
            |cut| {
                if check_wrong {
                    assert!(matches!(self.wrong.retire(cut), Err(Error::Conflict(_))));
                }
                self.window.retire(cut)
            },
        )?;
        Ok(summary.count())
    }
}

#[test]
fn slot_window_idle_fast_path_skips_scan() -> Result<()> {
    let fx = SlotWindowFixture::new()?;
    assert_eq!(fx.window.occupied_count(), 0);
    assert!(!fx.window.any(|_| unreachable!())?);
    assert_eq!(fx.window.read_slots(|| 99usize, |_| unreachable!())?, 99);
    assert_eq!(
        fx.window
            .snapshot_and_read(|| 42usize, |_| unreachable!())?
            .1,
        42
    );
    Ok(())
}

#[test]
fn slot_window_insert_rejects_foreign_store_and_retires_to_idle() -> Result<()> {
    let fx = SlotWindowFixture::new()?;
    for k in 0..3u64 {
        fx.commit_tag(k, k + 1, true)?;
    }
    assert_eq!(fx.window.occupied_count(), 3);
    assert!(fx.window.any(|r| r.tag == 2)? && fx.window.any(|r| r.tag == 3)?);

    assert_eq!(fx.retire_window(3, true)?, 3);
    assert_eq!(fx.window.occupied_count(), 0);
    assert!(!fx.window.any(|_| unreachable!())?);
    Ok(())
}

#[test]
fn slot_window_wraparound_replaces_and_retires_across_slot_cycles() -> Result<()> {
    let fx = SlotWindowFixture::new()?;
    for round in 0..(SLOTS + 10) {
        fx.commit_tag(round % 2, round + 4, false)?;
        if round % (SLOTS / 2) == (SLOTS / 2) - 1 {
            fx.retire_window((SLOTS / 2) as usize, false)?;
        }
    }
    assert!(fx.retire_window(SLOTS as usize, false)? > 0);
    assert_eq!(fx.window.occupied_count(), 0);
    Ok(())
}

#[test]
fn slot_window_held_readers_keep_store_budget_constant() -> Result<()> {
    let fx = SlotWindowFixture::new()?;

    // Verify SlotWindow::new reserves exactly one fixed table lease and releases it on drop.
    let before_new = fx.store.budget_stats().used_bytes;
    let extra = SlotWindow::<TestRow>::new(fx.store.clone(), "budget-probe")?;
    let expected_lease = WINDOW * size_of::<SlotCell<TestRow>>();
    assert_eq!(
        fx.store.budget_stats().used_bytes - before_new,
        expected_lease
    );
    drop(extra);
    assert_eq!(fx.store.budget_stats().used_bytes, before_new);

    // Warm up both journal lanes and seed one entry so the parked reader enters read_slots.
    fx.commit_tag(0, 1, false)?;
    fx.commit_tag(1, 2, false)?;
    fx.retire_window(1, false)?;
    let pinned_bytes = |store: &Store| {
        let stats = store.budget_stats();
        stats.used_bytes.saturating_sub(stats.cache_bytes)
    };
    let baseline_pinned = pinned_bytes(&fx.store);

    let reader_entered = AtomicBool::new(false);
    let release_reader = AtomicBool::new(false);
    let mut retained_rows: Vec<Arc<TestRow>> = Vec::new();
    thread::scope(|s| -> Result<()> {
        let _release_guard = StopOnDrop(&release_reader);
        let reader = s.spawn(|| -> Result<usize> {
            fx.window.read_slots(
                || 0usize,
                |slots| {
                    reader_entered.store(true, Ordering::Release);
                    wait_until(
                        WAIT_TIMEOUT,
                        || release_reader.load(Ordering::Acquire),
                        "reader release signal",
                    );
                    Ok(slots.iter().flatten().count())
                },
            )
        });

        wait_until(
            WAIT_TIMEOUT,
            || reader_entered.load(Ordering::Acquire),
            "reader to enter read_slots",
        );

        for round in 0..32u64 {
            // Verify SlotWindow::insert itself reserves zero Store budget bytes.
            let r = fx.executor.register(Footprint::Single([Access {
                resource: Resource::TableKv(round % 2),
                start: 0,
                end: 1,
                write: true,
            }]))?;
            fx.executor.prepared(r, round + 10)?;
            fx.executor
                .dispatch_batch(Duration::ZERO, |work| match work {
                    Work::Mutations(items, pub_) => {
                        let (rec, tag) = items.into_iter().next().unwrap();
                        let mut encoded = [0u8; Decision::HEADER_BYTES + 4];
                        encoded[Decision::HEADER_BYTES..].copy_from_slice(b"TST1");
                        let mut records = [BatchRecord {
                            batch_index: 0,
                            epoch: tag,
                            encoded: &mut encoded,
                            descriptor: &[],
                            frames: &[],
                        }];
                        let res = pub_
                            .commit_batch(&mut records, |_, payload, record| {
                                let row = Arc::new(TestRow {
                                    incarnation: payload.incarnation(),
                                    sequence: record.sequence(),
                                    tag,
                                });
                                let before = fx.store.budget_stats().used_bytes;
                                fx.window.insert(&payload, record, row)?;
                                assert_eq!(fx.store.budget_stats().used_bytes, before);
                                Ok(())
                            })
                            .map(|_| ());
                        BatchOutcomes::single((rec, res))
                    }
                    Work::Barrier(..) => unreachable!(),
                })?
                .unwrap()
                .into_iter()
                .next()
                .unwrap()
                .1?;

            fx.window.read_slots(
                || (),
                |slots| {
                    retained_rows.extend(slots.iter().flatten().cloned());
                    Ok(())
                },
            )?;
            if round % 4 == 3 {
                // Verify SlotWindow::retire itself reserves zero Store budget bytes.
                fx.executor.checkpoint_prepared(
                    4,
                    |_| Ok(()),
                    |_, tx, _, _, _| Ok((tx, true)),
                    |cut| {
                        let before = fx.store.budget_stats().used_bytes;
                        fx.window.retire(cut)?;
                        assert_eq!(fx.store.budget_stats().used_bytes, before);
                        Ok(())
                    },
                )?;
            }
        }

        release_reader.store(true, Ordering::Release);
        assert_eq!(reader.join().expect("reader thread panicked")?, 1);
        Ok(())
    })?;

    assert!(!retained_rows.is_empty());
    assert!(fx.retire_window(SLOTS as usize, false)? > 0);
    assert_eq!(fx.window.occupied_count(), 0);
    // Overall pinned Store memory leases remain constant (zero leaked slot-array leases).
    assert_eq!(pinned_bytes(&fx.store), baseline_pinned);
    drop(retained_rows);
    Ok(())
}

fn exhaust_store_budget(store: &Store) -> Result<Vec<MemoryLease>> {
    let mut pins = Vec::new();
    let budget = store.memory_telemetry().budget;
    let mut step = usize::try_from(budget.budget_bytes).expect("budget fits usize");
    while step > 0 {
        match store.reserve_memory(step) {
            Ok(lease) => pins.push(lease),
            Err(Error::ResourceExhausted(_)) => step /= 2,
            Err(err) => return Err(err),
        }
    }
    assert!(matches!(
        store.reserve_memory(1),
        Err(Error::ResourceExhausted(_))
    ));
    Ok(pins)
}

#[test]
fn slot_window_zero_remaining_budget_allows_insert_and_retire() -> Result<()> {
    let fx = SlotWindowFixture::new()?;

    for round in 0..8u64 {
        let r = fx.executor.register(Footprint::Single([Access {
            resource: Resource::TableKv(round % 2),
            start: 0,
            end: 1,
            write: true,
        }]))?;
        fx.executor.prepared(r, round + 1)?;
        fx.executor
            .dispatch_batch(Duration::ZERO, |work| match work {
                Work::Mutations(items, pub_) => {
                    let (rec, tag) = items.into_iter().next().unwrap();
                    let mut encoded = [0u8; Decision::HEADER_BYTES + 4];
                    encoded[Decision::HEADER_BYTES..].copy_from_slice(b"TST1");
                    let mut records = [BatchRecord {
                        batch_index: 0,
                        epoch: tag,
                        encoded: &mut encoded,
                        descriptor: &[],
                        frames: &[],
                    }];
                    let res = pub_
                        .commit_batch(&mut records, |_, payload, record| {
                            let row = Arc::new(TestRow {
                                incarnation: payload.incarnation(),
                                sequence: record.sequence(),
                                tag,
                            });
                            let _pins = exhaust_store_budget(&fx.store)?;
                            fx.window.insert(&payload, record, row)
                        })
                        .map(|_| ());
                    BatchOutcomes::single((rec, res))
                }
                Work::Barrier(..) => unreachable!(),
            })?
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .1?;
    }
    assert_eq!(fx.window.occupied_count(), 8);

    {
        let _pins = exhaust_store_budget(&fx.store)?;
        assert!(fx.window.any(|r| r.tag == 8)?);
        assert_eq!(
            fx.window
                .read_slots(|| 0usize, |slots| Ok(slots.iter().flatten().count()))?,
            8
        );
    }

    let summary = fx.executor.checkpoint_prepared(
        8,
        |_| Ok(()),
        |_, tx, _, _, _| Ok((tx, true)),
        |cut| {
            let _pins = exhaust_store_budget(&fx.store)?;
            fx.window.retire(cut)
        },
    )?;
    assert_eq!(summary.count(), 8);
    assert_eq!(fx.window.occupied_count(), 0);
    assert!(!fx.window.any(|_| unreachable!())?);

    // Confirm ApprovalJournal remains unfenced and accepts follow-up commits + retirement.
    fx.commit_tag(0, 99, false)?;
    assert_eq!(fx.retire_window(1, false)?, 1);
    Ok(())
}

#[test]
fn slot_window_poisoned_lock_fails_closed_for_readers_and_retire() -> Result<()> {
    let fx = SlotWindowFixture::new()?;
    fx.commit_tag(0, 1, false)?;

    // Poison write_lock mid-WriteSeqGuard so generation stays odd and lock is poisoned.
    let join = thread::scope(|s| {
        s.spawn(|| {
            let _write = fx.window.write_lock.lock().unwrap();
            let _seq = WriteSeqGuard::enter(&fx.window.generation);
            panic!("simulated SlotWindow write panic");
        })
        .join()
    });
    assert!(join.is_err());
    assert!(fx.window.write_lock.is_poisoned());
    assert_eq!(fx.window.generation.load(Ordering::Acquire) & 1, 1);

    assert!(matches!(
        fx.window.any(|_| true),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        fx.window.read_slots(|| (), |_| Ok(())),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        fx.window.snapshot_and_read(|| (), |_| Ok(())),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        fx.retire_window(1, false),
        Err(Error::OutcomeUnknown(_))
    ));

    // Also verify an idle window with even generation fails closed when poisoned.
    let idle = SlotWindow::<TestRow>::new(fx.store.clone(), "idle-poisoned")?;
    let idle_join = thread::scope(|s| {
        s.spawn(|| {
            let _write = idle.write_lock.lock().unwrap();
            panic!("simulated idle poison");
        })
        .join()
    });
    assert!(idle_join.is_err());
    assert!(idle.write_lock.is_poisoned());
    assert_eq!(idle.generation.load(Ordering::Acquire) & 1, 0);

    assert!(matches!(idle.any(|_| true), Err(Error::OutcomeUnknown(_))));
    assert!(matches!(
        idle.read_slots(|| (), |_| Ok(())),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        idle.snapshot_and_read(|| (), |_| Ok(())),
        Err(Error::OutcomeUnknown(_))
    ));
    let idle_retire = fx.executor.checkpoint_prepared(
        1,
        |_| Ok(()),
        |_, tx, _, _, _| Ok((tx, true)),
        |cut| idle.retire(cut),
    );
    assert!(matches!(idle_retire, Err(Error::OutcomeUnknown(_))));
    Ok(())
}

struct StopOnDrop<'a>(&'a AtomicBool);
impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

struct SharedViewsHarness {
    _dir: tempfile::TempDir,
    rt: Arc<Runtime>,
    block: Block,
    credits: Arc<Credits>,
    inode: u64,
    block_access: BlockAccess,
}

impl SharedViewsHarness {
    fn open() -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let image = create_image(dir.path(), "pool", 128 << 20, Limits::default())?;
        let (inode, block_access) = {
            let pool = Pool::open(std::slice::from_ref(&image), Limits::default())?;
            let inode = create_file_inode(&pool, FILES_DS, "file")?;
            pool.filesystem(FILES_DS, false)?
                .write(inode, 0, &[0u8; BLOCK_BYTES])
                .unwrap();
            let (blk, access) =
                setup_block_vol(&pool, ShardId(2), 21, 3, 1, 22, (4 * SECTOR_BYTES) as u64)?;
            blk.write(access, 0, &[0u8; 2 * SECTOR_BYTES])?;
            (inode, access)
        };
        let rt = Runtime::open(std::slice::from_ref(&image), Limits::default())?;
        let block = rt.block_owner(ShardId(2));
        let credits = Credits::new(32, 8 << 20, 8 << 20, [true; 3])?;
        Ok(Self {
            _dir: dir,
            rt,
            block,
            credits,
            inode,
            block_access,
        })
    }

    fn dispatch(
        &self,
        pending: Vec<Completion>,
        s3_version: &mut Option<ObjectVersion>,
    ) -> Result<()> {
        let settled = self.rt.dispatch_batch(Duration::ZERO)?;
        assert_eq!(settled, pending.len());
        for completion in pending {
            match completion.blocking_wait_raw()? {
                Outcome::Complete => {}
                Outcome::Object(obj) => *s3_version = Some(obj.info().version),
                Outcome::FallbackCow => unreachable!("unexpected fallback"),
            }
        }
        Ok(())
    }

    fn seed_s3(&self) -> Result<Option<ObjectVersion>> {
        let mut s3_version = None;
        let done = self.enqueue_s3(ObjectCondition::Missing, 1)?;
        self.dispatch(vec![done], &mut s3_version)?;
        Ok(s3_version)
    }

    fn enqueue_block(&self, byte: u8) -> Result<Completion> {
        self.block
            .admit_write(
                self.block_access,
                0,
                2 * SECTOR_BYTES,
                self.credits.acquire(Class::Block, 1, 2 * SECTOR_BYTES)?,
            )?
            .submit(Bytes::from(vec![byte; 2 * SECTOR_BYTES]))
    }

    fn enqueue_files(&self, byte: u8) -> Result<Completion> {
        self.rt
            .admit_file(
                FILES_DS,
                self.inode,
                0,
                BLOCK_BYTES,
                self.credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
            )?
            .submit(Bytes::from(vec![byte; BLOCK_BYTES]), |_| Ok(()))
    }

    fn enqueue_s3(&self, cond: ObjectCondition, byte: u8) -> Result<Completion> {
        let body = Bytes::from(vec![byte; 4096]);
        let deadline = Instant::now() + WAIT_TIMEOUT;
        loop {
            match self
                .rt
                .admit_put(
                    S3_DS,
                    S3_KEY.into(),
                    cond,
                    vec![byte],
                    self.credits.acquire(Class::S3, 1, body.len())?,
                )
                .and_then(|put| put.submit(&body, || Ok(1)))
            {
                Ok(done) => return Ok(done),
                Err(Error::ResourceExhausted(_)) => {
                    assert!(
                        Instant::now() < deadline,
                        "timed out waiting for S3 prepare memory budget"
                    );
                    thread::yield_now();
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn read_s3_step(&self, last_s3: &mut u64) -> Result<()> {
        let (pool, shared) = (&self.rt.bound.pool, &self.rt.bound.shared);
        let info = shared.objects.head(pool, S3_DS, S3_KEY)?;
        assert!(info.generation >= *last_s3);
        match shared.objects.open_read(pool, S3_DS, S3_KEY) {
            Ok(reply) => {
                *last_s3 = reply.object.generation;
                let mut rbuf = Vec::new();
                reply.body.copy(0, 64, &mut rbuf)?;
                assert_eq!(rbuf, vec![reply.object.application_metadata[0]; 64]);
            }
            Err(Error::ResourceExhausted(_)) => {
                *last_s3 = info.generation;
                thread::yield_now();
            }
            Err(e) => return Err(e),
        }
        assert_eq!(
            shared
                .objects
                .list_objects(pool, S3_DS, "", None, 10)?
                .objects
                .len(),
            1
        );
        let _ = shared.objects.has_pending_key(S3_DS, S3_KEY)?;
        Ok(())
    }

    fn read_files_step(&self, fbuf: &mut [u8; 512]) -> Result<()> {
        let shared = &self.rt.bound.shared;
        assert_eq!(
            self.rt
                .read_file(FILES_DS, self.inode, 0, fbuf, |_| Ok(()))?,
            fbuf.len()
        );
        assert!(fbuf.iter().all(|&b| b == fbuf[0]));
        let _ = (
            shared.files.pending_dataset_count(FILES_DS)?,
            shared.files.has_pending_inode(FILES_DS, self.inode)?,
        );
        Ok(())
    }

    fn read_block_step(&self, buf: &mut [u8; 2 * SECTOR_BYTES]) -> Result<()> {
        self.block.read(self.block_access, 0, buf)?;
        assert!(buf.iter().all(|&b| b == buf[0]));
        let _ = self
            .rt
            .bound
            .shared
            .block
            .has_pending_volume(ShardId(2), self.block_access.volume)?;
        Ok(())
    }

    fn run_with_readers(
        &self,
        reader_kinds: &[u8],
        mut drive_writers: impl FnMut() -> Result<()>,
    ) -> Result<u64> {
        let stop = AtomicBool::new(false);
        let observed_reads = AtomicU64::new(0);
        let ready = Barrier::new(reader_kinds.len() + 1);
        thread::scope(|scope| -> Result<()> {
            let _guard = StopOnDrop(&stop);
            let readers: Vec<_> = reader_kinds
                .iter()
                .copied()
                .map(|kind| {
                    let (stop, observed_reads, ready) = (&stop, &observed_reads, &ready);
                    scope.spawn(move || -> Result<()> {
                        let (mut buf, mut fbuf, mut last_s3) =
                            ([0u8; 2 * SECTOR_BYTES], [0u8; 512], 0u64);
                        ready.wait();
                        while !stop.load(Ordering::Acquire) {
                            match kind {
                                0 => self.read_s3_step(&mut last_s3)?,
                                1 => self.read_files_step(&mut fbuf)?,
                                _ => self.read_block_step(&mut buf)?,
                            }
                            observed_reads.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(())
                    })
                })
                .collect();

            ready.wait();
            drive_writers()?;
            let _ = self.rt.checkpoint(128)?;
            let after = observed_reads.load(Ordering::Relaxed);
            wait_until(
                WAIT_TIMEOUT,
                || observed_reads.load(Ordering::Relaxed) >= after + 64,
                "post-checkpoint reader observations",
            );
            stop.store(true, Ordering::Release);
            for h in readers {
                h.join().unwrap()?;
            }
            Ok(())
        })?;
        Ok(observed_reads.load(Ordering::Relaxed))
    }
}

#[test]
fn concurrent_s3_object_projection_reads_and_retirement() -> Result<()> {
    let fx = SharedViewsHarness::open()?;
    let mut s3_version = fx.seed_s3()?;
    let reads = fx.run_with_readers(&[0, 0], || {
        for round in 2..=25u64 {
            let done = fx.enqueue_s3(ObjectCondition::Version(s3_version.unwrap()), round as u8)?;
            fx.dispatch(vec![done], &mut s3_version)?;
            if round % 3 == 0 {
                let _ = fx.rt.checkpoint(16)?;
            }
        }
        Ok(())
    })?;
    assert!(reads > 0);
    assert!(!fx.rt.bound.shared.objects.has_pending_key(S3_DS, S3_KEY)?);
    assert_eq!(
        fx.rt.head_object(S3_DS, S3_KEY)?.application_metadata,
        [25u8]
    );
    Ok(())
}

#[test]
fn concurrent_files_and_block_projection_reads_and_retirement() -> Result<()> {
    let fx = SharedViewsHarness::open()?;
    let mut s3_version = None;
    let reads = fx.run_with_readers(&[1, 1, 2, 2], || {
        for round in 2..=25u64 {
            let byte = round as u8;
            let b = fx.enqueue_block(byte)?;
            let f = fx.enqueue_files(byte)?;
            fx.dispatch(vec![b, f], &mut s3_version)?;
            if round % 3 == 0 {
                let _ = fx.rt.checkpoint(16)?;
            }
        }
        Ok(())
    })?;
    assert!(reads > 0);
    assert!(
        !fx.rt
            .bound
            .shared
            .files
            .has_pending_inode(FILES_DS, fx.inode)?
    );
    assert!(
        !fx.rt
            .bound
            .shared
            .block
            .has_pending_volume(ShardId(2), fx.block_access.volume)?
    );
    Ok(())
}

#[test]
fn concurrent_all_3_views_batched_commit_and_retire() -> Result<()> {
    let fx = SharedViewsHarness::open()?;
    let mut s3_version = fx.seed_s3()?;
    let reads = fx.run_with_readers(&[0, 1, 2, 0, 1, 2], || {
        for round in 2..=25u64 {
            let byte = round as u8;
            let b = fx.enqueue_block(byte)?;
            let f = fx.enqueue_files(byte)?;
            let s = fx.enqueue_s3(ObjectCondition::Version(s3_version.unwrap()), byte)?;
            fx.dispatch(vec![b, f, s], &mut s3_version)?;
            if round % 3 == 0 {
                let _ = fx.rt.checkpoint(16)?;
            }
        }
        Ok(())
    })?;
    assert!(reads > 0);
    assert!(
        !fx.rt.bound.shared.objects.has_pending_key(S3_DS, S3_KEY)?
            && !fx
                .rt
                .bound
                .shared
                .files
                .has_pending_inode(FILES_DS, fx.inode)?
            && !fx
                .rt
                .bound
                .shared
                .block
                .has_pending_volume(ShardId(2), fx.block_access.volume)?
    );
    assert_eq!(
        fx.rt.head_object(S3_DS, S3_KEY)?.application_metadata,
        [25u8]
    );
    Ok(())
}

#[test]
fn slot_window_failed_validation_drops_rejected_state_and_slots_before_retry() -> Result<()> {
    struct DropCounter<'a>(&'a AtomicUsize);
    impl Drop for DropCounter<'_> {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    let fx = SlotWindowFixture::new()?;

    // 1. Idle fast path: a generation mismatch drops the rejected state before the next attempt.
    let idle_attempts = AtomicUsize::new(0);
    let idle_drops = AtomicUsize::new(0);
    let (state, result) = fx.window.capture_and_apply(
        || {
            let attempt = idle_attempts.fetch_add(1, Ordering::AcqRel);
            if attempt == 0 {
                fx.window.generation.fetch_add(2, Ordering::AcqRel);
            } else {
                assert_eq!(
                    idle_drops.load(Ordering::Acquire),
                    attempt,
                    "rejected idle snapshot must be dropped before retry"
                );
            }
            Ok(DropCounter(&idle_drops))
        },
        || 7usize,
        |_| unreachable!("idle window must take empty fast path"),
    )?;
    assert_eq!(result, 7);
    assert_eq!(idle_attempts.load(Ordering::Acquire), 2);
    assert_eq!(idle_drops.load(Ordering::Acquire), 1);
    drop(state);
    assert_eq!(idle_drops.load(Ordering::Acquire), 2);

    // 2. Non-idle path: a generation mismatch drops both rejected slot Arcs and state before retry.
    fx.commit_tag(0, 123, false)?;
    let observed_entry = fx
        .window
        .read_slots(|| None, |slots| Ok(slots.iter().flatten().next().cloned()))?;
    let entry_ref = observed_entry.expect("occupied slot entry");
    assert_eq!(Arc::strong_count(&entry_ref), 2);

    let active_attempts = AtomicUsize::new(0);
    let active_drops = AtomicUsize::new(0);
    let (state, tag) = fx.window.capture_and_apply(
        || {
            let attempt = active_attempts.fetch_add(1, Ordering::AcqRel);
            if attempt == 0 {
                fx.window.generation.fetch_add(2, Ordering::AcqRel);
            } else {
                assert_eq!(
                    active_drops.load(Ordering::Acquire),
                    attempt,
                    "rejected non-idle snapshot must be dropped before retry"
                );
                assert_eq!(
                    Arc::strong_count(&entry_ref),
                    2,
                    "rejected slot Arc references must be dropped before retry"
                );
            }
            Ok(DropCounter(&active_drops))
        },
        || unreachable!("occupied window must not take empty fast path"),
        |slots| {
            let found = slots.iter().flatten().next().expect("occupied entry").tag;
            Ok(found)
        },
    )?;
    assert_eq!(tag, 123);
    assert_eq!(active_attempts.load(Ordering::Acquire), 2);
    assert_eq!(active_drops.load(Ordering::Acquire), 1);
    drop(state);
    assert_eq!(active_drops.load(Ordering::Acquire), 2);
    assert_eq!(Arc::strong_count(&entry_ref), 2);
    Ok(())
}

#[test]
fn slot_window_odd_generation_reader_backs_off_and_completes() -> Result<()> {
    let fx = SlotWindowFixture::new()?;
    fx.commit_tag(0, 77, false)?;

    let writer_in_seq = AtomicBool::new(false);
    let release_writer = AtomicBool::new(false);
    thread::scope(|s| -> Result<()> {
        let _release = StopOnDrop(&release_writer);
        let writer = s.spawn(|| {
            let _write = fx.window.write_lock.lock().expect("write lock");
            let _seq = WriteSeqGuard::enter(&fx.window.generation);
            writer_in_seq.store(true, Ordering::Release);
            wait_until(
                WAIT_TIMEOUT,
                || release_writer.load(Ordering::Acquire),
                "release odd-generation writer",
            );
        });

        wait_until(
            WAIT_TIMEOUT,
            || writer_in_seq.load(Ordering::Acquire),
            "writer to enter odd generation",
        );

        let reader = s.spawn(|| -> Result<u64> {
            fx.window.read_slots(
                || 0,
                |slots| Ok(slots.iter().flatten().next().map_or(0, |r| r.tag)),
            )
        });

        // Give the reader time to spin past BACKOFF_SPIN_LIMIT and yield while generation is odd.
        #[allow(clippy::disallowed_methods)]
        thread::sleep(Duration::from_millis(5));
        release_writer.store(true, Ordering::Release);

        writer.join().expect("writer panicked");
        assert_eq!(reader.join().expect("reader panicked")?, 77);
        Ok(())
    })
}
