//! Embedded Region-2 `RingLane::OverlayWal` write-ahead log for RPO=0 recovery of buffered delta overlays.

use std::sync::Arc;

use model::binary::ByteCursor;

use super::{
    delta_overlay::{KvCommitFailure, KvOp},
    overlay_wal_ring,
};
use crate::{
    Error, PAGE_BYTES, Result,
    block_container::{BlockContainer, RingFrameBuf, RingLane, RingWal},
    tree,
};

/// Ring frame payload prefix carrying the little-endian `u32` op count.
pub(super) const OP_COUNT_BYTES: usize = 4;

/// Frame buffer capacity retained across checkpoints; larger epochs release it.
const RETAINED_FRAME_BYTES: usize = 256 * 1024;

/// Largest encoded op body one overlay WAL epoch may carry, derived solely from the formatted
/// `RingLane::OverlayWal` geometry. Batch routing and group-commit coalescing use this bound so
/// every batch routed to the WAL fits an empty ring; larger batches take the atomic CoW path.
pub(super) fn max_batch_body_len(container: &BlockContainer) -> usize {
    container
        .ring_wal(RingLane::OverlayWal)
        .max_payload_len()
        .saturating_sub(OP_COUNT_BYTES)
}

pub(super) fn wal_op_bytes(op: KvOp<'_>) -> Option<usize> {
    match op {
        KvOp::Put(key, value) => 1usize
            .checked_add(4)?
            .checked_add(key.len())?
            .checked_add(4)?
            .checked_add(value.len()),
        KvOp::Delete(key) => 1usize.checked_add(4)?.checked_add(key.len()),
    }
}

pub(super) struct OverlayWal {
    ring: Arc<RingWal>,
    ring_last_seq: u64,
    frame: RingFrameBuf,
    #[cfg(any(test, feature = "test-fast-sync"))]
    fail_next_checkpoint: bool,
    #[cfg(test)]
    syncs: usize,
}

impl OverlayWal {
    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn ring_capacity(&self) -> u64 {
        self.ring.data_capacity()
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn ring_used_bytes(&self) -> u64 {
        self.ring.used_bytes()
    }

    pub(super) fn needs_ring_flush(&self, body_len: usize) -> bool {
        let Some(padded) = OP_COUNT_BYTES
            .checked_add(body_len)
            .and_then(|payload| RingWal::padded_frame_len(payload).ok())
        else {
            return true;
        };
        self.ring
            .used_bytes()
            .saturating_add(padded)
            .saturating_add(PAGE_BYTES as u64)
            >= self.ring.data_capacity()
    }

    pub(super) fn open_and_replay_each<F>(container: &Arc<BlockContainer>, on_op: F) -> Result<Self>
    where
        F: FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    {
        let ring = Arc::clone(container.ring_wal(RingLane::OverlayWal));
        let ring_last_seq = overlay_wal_ring::replay_ring_each(&ring, on_op)?;
        Ok(Self {
            ring,
            ring_last_seq,
            frame: RingFrameBuf::default(),
            #[cfg(any(test, feature = "test-fast-sync"))]
            fail_next_checkpoint: false,
            #[cfg(test)]
            syncs: 0,
        })
    }

    pub(super) fn append_batch(
        &mut self,
        ops: &[KvOp<'_>],
    ) -> std::result::Result<(), KvCommitFailure> {
        let mut body_len = 0usize;
        for &op in ops {
            let op_bytes = wal_op_bytes(op).ok_or_else(|| {
                KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit".into(),
                ))
            })?;
            body_len = body_len.checked_add(op_bytes).ok_or_else(|| {
                KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit".into(),
                ))
            })?;
        }
        self.append_batch_iter(ops.iter().copied(), ops.len(), body_len)
    }

    pub(super) fn append_batch_iter<'a, I>(
        &mut self,
        ops: I,
        op_len: usize,
        body_len: usize,
    ) -> std::result::Result<(), KvCommitFailure>
    where
        I: IntoIterator<Item = KvOp<'a>>,
    {
        let reject = |msg: &'static str| {
            KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(msg.into()))
        };
        let payload_len = OP_COUNT_BYTES
            .checked_add(body_len)
            .filter(|&len| len <= self.ring.max_payload_len())
            .ok_or_else(|| reject("delta overlay WAL batch exceeds formatted lane capacity"))?;
        let op_count =
            u32::try_from(op_len).map_err(|_| reject("overlay batch op count overflow"))?;
        let payload = self
            .frame
            .prepare(payload_len)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        overlay_wal_ring::encode_ring_ops(payload, ops, op_count)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let seq = self
            .ring
            .append_prepared(&mut self.frame)
            .map_err(|error| {
                if matches!(error, Error::OutcomeUnknown(_)) {
                    KvCommitFailure::MayBeDurable(error)
                } else {
                    KvCommitFailure::RejectedBeforeDurability(error)
                }
            })?;
        #[cfg(test)]
        {
            self.syncs += 1;
        }
        self.ring_last_seq = seq;
        Ok(())
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn inject_next_checkpoint_failure(&mut self) {
        self.fail_next_checkpoint = true;
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn inject_next_sync_failure_after_write(&self) {
        self.ring.inject_next_sync_failure_after_write();
    }

    #[cfg(test)]
    pub(super) fn syncs(&self) -> usize {
        self.syncs
    }

    pub(super) fn checkpoint(&mut self) -> Result<()> {
        #[cfg(any(test, feature = "test-fast-sync"))]
        if std::mem::take(&mut self.fail_next_checkpoint) {
            return Err(Error::Io(std::io::Error::other(
                "injected overlay WAL checkpoint failure",
            )));
        }
        self.frame.release_above(RETAINED_FRAME_BYTES);
        if self.ring_last_seq > self.ring.checkpoint_seq() {
            self.ring.checkpoint(self.ring_last_seq, None)?;
        }
        Ok(())
    }
}

fn validate_wal_ops(body: &[u8], op_count: usize) -> Result<()> {
    let mut cursor = ByteCursor::new(body);
    for _ in 0..op_count {
        let kind = cursor.read_u8()?;
        let key_len = cursor.read_u32_le()? as usize;
        if key_len > tree::MAX_KEY_BYTES {
            return Err(Error::Corruption("overlay WAL key exceeds limit".into()));
        }
        let _ = cursor.read_slice(key_len)?;
        match kind {
            0 => {}
            1 => {
                let val_len = cursor.read_u32_le()? as usize;
                if val_len > tree::MAX_VALUE_BYTES {
                    return Err(Error::Corruption("overlay WAL value exceeds limit".into()));
                }
                let _ = cursor.read_slice(val_len)?;
            }
            _ => return Err(Error::Corruption("invalid overlay WAL op tag".into())),
        }
    }
    cursor.finish()?;
    Ok(())
}

pub(super) fn decode_wal_ops_each<F>(body: &[u8], op_count: usize, mut on_op: F) -> Result<()>
where
    F: FnMut(&[u8], Option<&[u8]>) -> Result<()>,
{
    validate_wal_ops(body, op_count)?;
    let mut cursor = ByteCursor::new(body);
    for _ in 0..op_count {
        let kind = cursor.read_u8()?;
        let key_len = cursor.read_u32_le()? as usize;
        let key = cursor.read_slice(key_len)?;
        let value = match kind {
            0 => None,
            1 => {
                let val_len = cursor.read_u32_le()? as usize;
                Some(cursor.read_slice(val_len)?)
            }
            _ => return Err(Error::Corruption("invalid overlay WAL op tag".into())),
        };
        on_op(key, value)?;
    }
    cursor.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Limits, Store, StoreRuntimeProfile,
        device::{DeviceQueueRegistry, FaultAction, FaultInjection, Group},
        test_support::{create_store, open_store},
        transaction::delta_overlay::{
            DEFAULT_KV_COMMIT_TIMEOUT, default_flush_threshold_bytes, entry_charge,
        },
    };
    use std::fs;

    #[test]
    fn embedded_ring_wal_recovery_and_corruption_detection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let store = create_store(dir.path(), "wal-unit.img", 32 << 20, limits.clone());
        let ring_bounds = store
            .block_container()
            .layout()
            .lane_bounds(RingLane::OverlayWal);
        store.commit_kv_ops(
            &[KvOp::Put(b"k1", b"v1"), KvOp::Put(b"k2", b"v2")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.put_kv(b"k3", b"v3")?;
        drop(store);

        let img_path = dir.path().join("wal-unit.img");
        for entry in fs::read_dir(dir.path())? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(
                !name.ends_with(".overlay.wal") && !name.ends_with(".wal"),
                "unexpected external WAL sidecar created: {name}"
            );
        }
        let reopened = open_store(dir.path(), "wal-unit.img", limits.clone());
        assert_eq!(
            (
                reopened.get(b"k1")?.unwrap().as_slice(),
                reopened.get(b"k2")?.unwrap().as_slice(),
                reopened.get(b"k3")?.unwrap().as_slice(),
            ),
            (b"v1".as_slice(), b"v2".as_slice(), b"v3".as_slice())
        );
        drop(reopened);

        // Flip a byte inside the embedded RingWal header and confirm fail-closed recovery.
        {
            use std::os::unix::fs::FileExt;
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&img_path)?;
            let corrupt_off = ring_bounds.offset + 24;
            let mut byte = [0u8];
            file.read_exact_at(&mut byte, corrupt_off)?;
            byte[0] ^= 0xFF;
            file.write_all_at(&byte, corrupt_off)?;
            file.sync_all()?;
        }
        assert!(matches!(
            Store::open(std::slice::from_ref(&img_path), limits),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn group_commit_coalesces_concurrent_writers_and_recovers_all_epochs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(
            dir.path(),
            "wal-group-commit.img",
            64 << 20,
            Limits::default(),
        );
        let (threads, ops_per_thread) = (8usize, 12usize);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let syncs_before = store.overlay_wal_sync_count()?;
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let (s, b) = (store.clone(), barrier.clone());
                std::thread::spawn(move || {
                    b.wait();
                    for step in 0..ops_per_thread {
                        let key = format!("gc/{tid:02}/{step:03}");
                        if step % 5 == 4 {
                            let victim = format!("gc/{tid:02}/{:03}", step - 1);
                            s.commit_kv_ops(
                                &[
                                    KvOp::Put(key.as_bytes(), b"live"),
                                    KvOp::Delete(victim.as_bytes()),
                                ],
                                DEFAULT_KV_COMMIT_TIMEOUT,
                            )
                            .unwrap();
                        } else {
                            s.put_kv(
                                key.as_bytes(),
                                &vec![(tid * 13 + step) as u8; 128 + (step % 3) * 2048],
                            )
                            .unwrap();
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        // Put unrelated syncs inside the measurement window so a global counter
        // would exceed the upper bound even if the tested writers coalesce.
        let unrelated_store =
            create_store(dir.path(), "wal-unrelated.img", 32 << 20, Limits::default());
        let max_syncs = threads * ops_per_thread;
        for _ in 0..max_syncs {
            unrelated_store.put_kv(b"unrelated", b"value")?;
        }
        assert_eq!(unrelated_store.overlay_wal_sync_count()?, max_syncs);
        drop(unrelated_store);

        let total_syncs = store.overlay_wal_sync_count()? - syncs_before;
        assert!(
            (1..=max_syncs).contains(&total_syncs),
            "expected 1..={max_syncs} syncs, observed {total_syncs}"
        );
        drop(store);

        let reopened = open_store(dir.path(), "wal-group-commit.img", Limits::default());
        for tid in 0..threads {
            for step in 0..ops_per_thread {
                let key = format!("gc/{tid:02}/{step:03}");
                if step % 5 == 3 {
                    assert!(
                        reopened.get(key.as_bytes())?.is_none(),
                        "deleted key {key} should stay deleted"
                    );
                } else if step % 5 == 4 {
                    assert_eq!(reopened.get(key.as_bytes())?.unwrap().as_slice(), b"live");
                } else {
                    assert_eq!(
                        reopened.get(key.as_bytes())?.unwrap().as_slice(),
                        vec![(tid * 13 + step) as u8; 128 + (step % 3) * 2048].as_slice()
                    );
                }
            }
        }

        reopened.flush_delta_overlay()?;
        let barrier2 = std::sync::Arc::new(std::sync::Barrier::new(4));
        let handles2: Vec<_> = (0..4usize)
            .map(|tid| {
                let (s, b) = (reopened.clone(), barrier2.clone());
                std::thread::spawn(move || {
                    b.wait();
                    s.put_kv(format!("gc2/{tid:02}").as_bytes(), b"epoch2-ok")
                        .unwrap();
                })
            })
            .collect();
        for h in handles2 {
            h.join().unwrap();
        }
        drop(reopened);

        let reopened2 = open_store(dir.path(), "wal-group-commit.img", Limits::default());
        for tid in 0..4usize {
            assert_eq!(
                reopened2
                    .get(format!("gc2/{tid:02}").as_bytes())?
                    .unwrap()
                    .as_slice(),
                b"epoch2-ok"
            );
        }
        assert_eq!(
            reopened2.get(b"gc/00/000")?.unwrap().as_slice(),
            vec![0u8; 128].as_slice()
        );
        Ok(())
    }

    #[test]
    fn store_open_validates_each_live_overlay_frame_once_across_reopen_checkpoint_and_torn_tail()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let store = create_store(dir.path(), "wal-single-pass.img", 32 << 20, limits.clone());
        let ring_bounds = store
            .block_container()
            .layout()
            .lane_bounds(RingLane::OverlayWal);

        // Commit 6 distinct live overlay WAL frames (puts, overwrites, and a delete).
        for i in 0..4u8 {
            store.put_kv(format!("k/{i}").as_bytes(), &[i + 1; 512])?;
        }
        store.commit_kv_ops(
            &[KvOp::Put(b"k/1", b"overwritten-1"), KvOp::Delete(b"k/2")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.put_kv(b"k/5", &[0x55; 6000])?;
        drop(store);

        let reopened = open_store(dir.path(), "wal-single-pass.img", limits.clone());
        let ring = reopened.block_container().ring_wal(RingLane::OverlayWal);
        assert_eq!(ring.scan_passes(), 1, "overlay WAL must be scanned once");
        assert_eq!(
            ring.validated_frames(),
            6,
            "each live overlay frame must be validated once"
        );
        assert_eq!(reopened.get(b"k/0")?.unwrap().as_slice(), &[1u8; 512]);
        assert_eq!(reopened.get(b"k/1")?.unwrap().as_slice(), b"overwritten-1");
        assert!(reopened.get(b"k/2")?.is_none());
        assert_eq!(reopened.get(b"k/3")?.unwrap().as_slice(), &[4u8; 512]);
        assert_eq!(reopened.get(b"k/5")?.unwrap().as_slice(), &[0x55; 6000]);

        // Checkpoint the WAL, append 4 new frames, and inject a torn tail after frame 4.
        reopened.flush_delta_overlay()?;
        reopened.put_kv(b"k/6", b"post-ckpt-6")?;
        reopened.put_kv(b"k/7", &[0x77; 5000])?;
        reopened.commit_kv_ops(
            &[KvOp::Put(b"k/0", b"updated-0"), KvOp::Delete(b"k/3")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        reopened.put_kv(b"k/8", b"post-ckpt-8")?;
        let used_after_4 = reopened
            .block_container()
            .ring_wal(RingLane::OverlayWal)
            .used_bytes();
        drop(reopened);

        {
            use std::os::unix::fs::FileExt;
            let img_path = dir.path().join("wal-single-pass.img");
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&img_path)?;
            let torn_offset = ring_bounds.offset + (2 * PAGE_BYTES) as u64 + used_after_4;
            let mut torn = [0u8; 64];
            torn[..8].copy_from_slice(model::binary::Magic::VolumeRingWalFrame.as_bytes());
            torn[8..].fill(0xA5);
            file.write_all_at(&torn, torn_offset)?;
            file.sync_all()?;
        }

        let reopened2 = open_store(dir.path(), "wal-single-pass.img", limits);
        let ring2 = reopened2.block_container().ring_wal(RingLane::OverlayWal);
        assert_eq!(ring2.scan_passes(), 1);
        assert_eq!(ring2.validated_frames(), 4);
        assert_eq!(reopened2.get(b"k/0")?.unwrap().as_slice(), b"updated-0");
        assert_eq!(reopened2.get(b"k/1")?.unwrap().as_slice(), b"overwritten-1");
        assert!(reopened2.get(b"k/2")?.is_none());
        assert!(reopened2.get(b"k/3")?.is_none());
        assert_eq!(reopened2.get(b"k/5")?.unwrap().as_slice(), &[0x55; 6000]);
        assert_eq!(reopened2.get(b"k/6")?.unwrap().as_slice(), b"post-ckpt-6");
        assert_eq!(reopened2.get(b"k/7")?.unwrap().as_slice(), &[0x77; 5000]);
        assert_eq!(reopened2.get(b"k/8")?.unwrap().as_slice(), b"post-ckpt-8");
        Ok(())
    }

    #[test]
    fn store_open_with_profile_retains_below_budget_and_spills_at_budget() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let name = "wal-profile-budget.img";
        let path = dir.path().join(name);
        let wide_limits = Limits::default();
        let low_limits = Limits::for_memory_budget(3 << 20)?;
        let store = create_store(dir.path(), name, 32 << 20, wide_limits.clone());
        let keys = [b"row0", b"row1", b"row2", b"row3"];
        let mut value = vec![0; 48 * 1024];
        let charge = keys.len() * entry_charge(keys[0].len(), Some(&value));
        assert!(default_flush_threshold_bytes(&low_limits) < charge);
        assert!(charge < store.overlay_flush_threshold_bytes());
        assert!(charge < store.overlay_soft_watermark_bytes());

        for (i, key) in keys.iter().enumerate() {
            value.fill(i as u8);
            store.put_kv(*key, &value)?;
        }
        let wal_bytes = store
            .block_container()
            .ring_wal(RingLane::OverlayWal)
            .used_bytes();
        assert!(wal_bytes > 0);
        assert_eq!(store.overlay_pending_bytes(), charge);
        let original_generation = store.generation()?;
        drop(store);

        // Retain the WAL at one byte below budget, spill at the exact budget,
        // then reopen again after the checkpoint.
        for (limits, threshold, retain) in [
            (low_limits, charge + 1, true),
            (wide_limits.clone(), charge, false),
            (wide_limits, charge, false),
        ] {
            let mut profile = StoreRuntimeProfile::from_limits(&limits);
            profile.per_shard_memtable_budget = threshold;
            let reopened = DeviceQueueRegistry::new().scope(|| {
                Store::open_with_profile(std::slice::from_ref(&path), limits, &profile)
            })?;
            let ring = reopened.block_container().ring_wal(RingLane::OverlayWal);
            assert_eq!(reopened.overlay_flush_threshold_bytes(), threshold);
            assert_eq!(
                reopened.overlay_pending_bytes(),
                if retain { charge } else { 0 }
            );
            assert_eq!(ring.used_bytes(), if retain { wal_bytes } else { 0 });
            assert_eq!(reopened.generation()? == original_generation, retain);
            for (i, key) in keys.iter().enumerate() {
                value.fill(i as u8);
                assert_eq!(reopened.get(*key)?.as_deref(), Some(value.as_slice()));
            }
        }
        Ok(())
    }

    #[test]
    fn store_open_with_profile_failed_spill_leaves_wal_for_retry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let name = "wal-profile-retry.img";
        let path = [dir.path().join(name)];
        let limits = Limits::default();
        let store = create_store(dir.path(), name, 32 << 20, limits.clone());
        let (key, value) = (b"row", b"value");
        store.put_kv(key, value)?;
        let wal_bytes = store
            .block_container()
            .ring_wal(RingLane::OverlayWal)
            .used_bytes();
        assert!(wal_bytes > 0);
        drop(store);

        let mut profile = StoreRuntimeProfile::from_limits(&limits);
        profile.per_shard_memtable_budget = entry_charge(key.len(), Some(value));
        let queues = DeviceQueueRegistry::new();
        let mut group = queues.scope(|| Group::open(&path))?;
        group.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        let result = Store::new_with_profile(group, limits.clone(), &profile);
        assert!(
            matches!(result, Err(Error::Io(error)) if error.to_string() == "injected device I/O failure")
        );

        let group = queues.scope(|| Group::open(&path))?;
        assert_eq!(
            group
                .block_container()
                .ring_wal(RingLane::OverlayWal)
                .used_bytes(),
            wal_bytes
        );
        assert!(group.root().is_none());
        let reopened = Store::new_with_profile(group, limits, &profile)?;
        assert_eq!(reopened.get(key)?.as_deref(), Some(value.as_slice()));
        assert_eq!(reopened.overlay_pending_ops(), 0);
        assert_eq!(
            reopened
                .block_container()
                .ring_wal(RingLane::OverlayWal)
                .used_bytes(),
            0
        );
        Ok(())
    }

    #[test]
    fn store_open_bounds_recovery_memory_and_spills_to_group_under_tight_limits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let wide_limits = Limits::default();
        let tight_limits = Limits::for_memory_budget(Limits::min_memory_bytes() + 512 * 1024)?;
        let tight_threshold = default_flush_threshold_bytes(&tight_limits);
        let initial_keys = (tight_threshold / (16 * 1024)) + 4;
        let expected_frames = initial_keys + 2;
        let store = create_store(
            dir.path(),
            "wal-bounded-spill.img",
            32 << 20,
            wide_limits.clone(),
        );

        // Write enough uncheckpointed frames to exceed tight_limits' flush threshold
        // while staying under wide_limits' threshold so they remain live in the WAL.
        for i in 0..initial_keys {
            let key = format!("spill/{i:03}");
            let val = vec![((i % 250) + 1) as u8; 16 * 1024];
            store.put_kv(key.as_bytes(), &val)?;
        }
        store.commit_kv_ops(
            &[
                KvOp::Put(b"spill/000", &[0xEE; 16 * 1024]),
                KvOp::Delete(b"spill/005"),
            ],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.put_kv(b"spill/last", &[0xAB; 16 * 1024])?;
        assert!(
            store
                .block_container()
                .ring_wal(RingLane::OverlayWal)
                .used_bytes() as usize
                > tight_threshold,
            "expected uncheckpointed overlay WAL frames exceeding tight threshold before reopen"
        );
        drop(store);

        let reopened = open_store(dir.path(), "wal-bounded-spill.img", tight_limits.clone());
        let ring = reopened.block_container().ring_wal(RingLane::OverlayWal);
        assert_eq!(ring.scan_passes(), 1);
        assert_eq!(ring.validated_frames(), expected_frames);
        assert_eq!(
            ring.used_bytes(),
            0,
            "spilled recovery must checkpoint the overlay WAL"
        );

        assert_eq!(
            reopened.get(b"spill/000")?.unwrap().as_slice(),
            &[0xEE; 16 * 1024]
        );
        assert!(reopened.get(b"spill/005")?.is_none());
        assert_eq!(
            reopened.get(b"spill/last")?.unwrap().as_slice(),
            &[0xAB; 16 * 1024]
        );
        for i in 1..initial_keys {
            if i == 5 {
                continue;
            }
            let key = format!("spill/{i:03}");
            assert_eq!(
                reopened.get(key.as_bytes())?.unwrap().as_slice(),
                vec![((i % 250) + 1) as u8; 16 * 1024].as_slice()
            );
        }
        drop(reopened);

        // Reopen again after spill+checkpoint: 0 live frames left, state intact.
        let reopened2 = open_store(dir.path(), "wal-bounded-spill.img", tight_limits);
        let ring2 = reopened2.block_container().ring_wal(RingLane::OverlayWal);
        assert_eq!(ring2.scan_passes(), 1);
        assert_eq!(ring2.validated_frames(), 0);
        assert_eq!(
            reopened2.get(b"spill/000")?.unwrap().as_slice(),
            &[0xEE; 16 * 1024]
        );
        assert!(reopened2.get(b"spill/005")?.is_none());
        assert_eq!(
            reopened2.get(b"spill/last")?.unwrap().as_slice(),
            &[0xAB; 16 * 1024]
        );
        Ok(())
    }
}
