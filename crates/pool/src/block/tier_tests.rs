#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::super::{NativeBlockShard, Scope};
use super::{ColdConfig, FRAME_FLAG, ReadFrames, SectorRead, heat::Heat};
use crate::{Pool, test_support::create_image};
use contracts::{
    block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
    routing::{OwnerEpoch, ShardId},
    slab::ExtentPtr,
};
use model::Result;
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use volume::{
    Limits, SEGMENT_BYTES,
    device::{FaultAction, FaultInjection},
};

const ACCESS: Access = Access {
    volume: VolumeId([4; 16]),
    shard: ShardId(1),
    owner_epoch: OwnerEpoch(1),
    attachment: Attachment {
        generation: 1,
        writer: [5; 16],
    },
};
const CAPACITY: u64 = 768 << 20;

fn fixture(path: &Path, bytes: usize) -> Result<(Pool, NativeBlockShard, Scope)> {
    let img = create_image(
        path.parent().unwrap(),
        path.file_name().unwrap().to_str().unwrap(),
        CAPACITY,
        Limits::default(),
    )?;
    let pool = Pool::open(&[img], Limits::default())?;
    let owner = pool.block_owner(
        ACCESS.shard,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    owner.create_volume(ACCESS.volume, ACCESS.owner_epoch, bytes as u64)?;
    owner.attach(ACCESS.volume, ACCESS.owner_epoch, ACCESS.attachment)?;
    Ok((pool, owner, Scope::new(ACCESS.shard, ACCESS.volume)?))
}

#[test]
fn cold_switch_checks_racing_writes_and_preserves_pinned_roots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let frame_size = SECTOR_BYTES * 4;
    let (_pool, owner, scope) = fixture(&dir.path().join("image"), frame_size)?;
    let gen_before = owner.store.generation()?;
    let tracker = Heat::new(&owner.store, 1, true)?;
    let id = VolumeId([5; 16]);
    assert!(tracker.eligible(id, 0));
    tracker.access(id, 4096, 4096);
    tracker.access(id, 8192, 4096);
    assert!(
        !tracker.eligible(id, 0)
            && !tracker.eligible(id, SEGMENT_BYTES - 4096)
            && tracker.eligible(id, SEGMENT_BYTES)
    );
    for index in [0, 5, 9, 14] {
        tracker.read(id, index * 4096, 4096);
        tracker.read(id, SEGMENT_BYTES + index * 65536, 65536);
    }
    assert_eq!(
        (
            tracker.frame_bytes(id, 0),
            tracker.frame_bytes(id, SEGMENT_BYTES),
            owner.store.generation()?
        ),
        (4096, 65536, gen_before)
    );
    drop(tracker);

    let owner = owner.with_cold_storage(ColdConfig::new(frame_size, 0)?)?;
    let frame = scope.sector(FRAME_FLAG);
    let mut raw = vec![7; frame_size];
    owner.write_and_flush(ACCESS, 0, &raw)?;
    let old = owner.store.snapshot()?;
    owner.checkpoint_background()?;
    owner.checkpoint_background()?;
    let patch = [9; SECTOR_BYTES];
    owner.write_and_flush(ACCESS, 0, &patch)?;
    owner.checkpoint_background()?;
    assert!(owner.store.get(&frame)?.is_none());
    raw[..SECTOR_BYTES].copy_from_slice(&patch);
    for _ in 0..4 {
        owner.checkpoint_background()?;
    }
    let frame_bytes = owner.store.get(&frame)?.unwrap();
    let ptr = ExtentPtr::decode(&frame_bytes)?;
    assert_eq!(ptr.raw_len as usize, frame_size);
    assert_eq!(
        old.get(&scope.sector(0))?.unwrap().as_ref(),
        vec![7; SECTOR_BYTES]
    );
    drop(old);

    let pinned = owner.store.snapshot()?;
    let stored = pinned.get(&frame)?.unwrap();
    let before = owner.store.telemetry().commit.io.write_completed_bytes;
    let mut output = vec![0; frame_size];
    owner.read(ACCESS, 0, &mut output)?;
    assert_eq!(
        (
            &output,
            owner.store.telemetry().commit.io.write_completed_bytes
        ),
        (&raw, before)
    );
    owner.discard(ACCESS, 0, SECTOR_BYTES)?;
    owner.write_and_flush(ACCESS, SECTOR_BYTES as u64, &[8; SECTOR_BYTES])?;
    owner.read(ACCESS, 0, &mut output)?;
    assert_eq!(
        (
            &output[..SECTOR_BYTES],
            &output[SECTOR_BYTES..2 * SECTOR_BYTES],
            &output[2 * SECTOR_BYTES..]
        ),
        (
            &vec![0; SECTOR_BYTES][..],
            &vec![8; SECTOR_BYTES][..],
            &vec![7; 2 * SECTOR_BYTES][..]
        )
    );
    assert_eq!(owner.store.get(&frame)?.unwrap().as_ref(), stored.as_ref());

    owner.discard(ACCESS, 0, frame_size)?;
    for _ in 0..5 {
        owner.checkpoint_background()?;
    }
    assert!(owner.store.get(&frame)?.is_none());
    let mut pinned_output = [0; SECTOR_BYTES];
    ReadFrames::default().sector(
        &pinned,
        SectorRead {
            slab: owner.slab.as_ref(),
            scope: &scope,
            index: 0,
            limit: 4,
        },
        &pinned.get(&scope.sector(0))?.unwrap(),
        &mut pinned_output,
    )?;
    assert_eq!(pinned_output, patch);
    Ok(())
}

#[test]
#[ignore = "child entry point for SIGKILL during Cold frame publication"]
fn cold_crash_child() -> Result<()> {
    let Some(dir) = std::env::var_os("GAMJA_COLD_CRASH_FIXTURE") else {
        return Ok(());
    };
    let (dir, stage, size) = (
        Path::new(&dir),
        std::env::var("GAMJA_COLD_CRASH_STAGE").unwrap(),
        16 * 1024,
    );
    let (pool, owner, scope) = fixture(&dir.join("image"), size)?;
    let owner = owner.with_cold_storage(ColdConfig::new(size, 0)?)?;
    owner.write_and_flush(ACCESS, 0, &vec![7; size])?;
    owner.write_and_flush(ACCESS, SECTOR_BYTES as u64, &[9; SECTOR_BYTES])?;
    owner.checkpoint_background()?;
    owner.checkpoint_background()?;
    if stage == "conversion-io" {
        let mut tx = owner.store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()?;
        assert!(owner.checkpoint_background().is_err());
    } else {
        owner.checkpoint_background()?;
        assert!(owner.store.get(&scope.sector(FRAME_FLAG))?.is_some());
        owner.write_and_flush(ACCESS, 0, &[8; SECTOR_BYTES])?;
    }
    if stage == "gc-online" {
        drop(owner);
        let engine = crate::gc::OnlineGcEngine::for_pool(&pool, Default::default())?;
        assert!(engine.run_once(Default::default())?.ran);
    }
    fs::write(dir.join("ready"), b"ready")?;
    loop {
        std::thread::park();
    }
}

#[test]
fn cold_frame_crash_recovers_latest_acknowledged_data() -> Result<()> {
    for stage in ["conversion-io", "converted", "gc-online"] {
        let dir = tempfile::tempdir()?;
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "block::tier::tests::cold_crash_child",
                "--ignored",
            ])
            .env("GAMJA_COLD_CRASH_FIXTURE", dir.path())
            .env("GAMJA_COLD_CRASH_STAGE", stage)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while !dir.path().join("ready").exists() {
            if child.try_wait()?.is_some() || Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("Cold Block crash fixture failed to reach its publication boundary");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        assert!(!child.wait()?.success());
        let pool = Pool::open(&[dir.path().join("image")], Limits::default())?;
        let owner = pool.block_owner(
            ACCESS.shard,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let mut actual = vec![0; 16 * 1024];
        owner.read(ACCESS, 0, &mut actual)?;
        let expected0 = if stage == "conversion-io" { 7 } else { 8 };
        assert_eq!(
            (
                &actual[..SECTOR_BYTES],
                &actual[SECTOR_BYTES..2 * SECTOR_BYTES],
                &actual[2 * SECTOR_BYTES..]
            ),
            (
                &vec![expected0; SECTOR_BYTES][..],
                &vec![9; SECTOR_BYTES][..],
                &vec![7; 2 * SECTOR_BYTES][..]
            )
        );
    }
    Ok(())
}

#[test]
fn block_move_preserves_cold_data_and_hot_overlay_under_the_new_epoch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let frame = SECTOR_BYTES * 4;
    let (_pool, source, scope) = fixture(&dir.path().join("source"), frame)?;
    let source = source.with_cold_storage(ColdConfig::new(frame, 0)?)?;
    let mut expected = vec![3; frame];
    source.write_and_flush(ACCESS, 0, &expected)?;
    for _ in 0..3 {
        source.checkpoint_background()?;
    }
    assert!(source.store.get(&scope.sector(FRAME_FLAG))?.is_some());
    expected[SECTOR_BYTES..2 * SECTOR_BYTES].fill(7);
    source.write_and_flush(
        ACCESS,
        SECTOR_BYTES as u64,
        &expected[SECTOR_BYTES..2 * SECTOR_BYTES],
    )?;

    let target_img = create_image(dir.path(), "target", CAPACITY, Limits::default())?;
    let pool = Pool::open(&[target_img], Limits::default())?;
    let target = pool.block_owner(
        ACCESS.shard,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    assert!(
        source
            .move_volume_to(&target, ACCESS.volume, ACCESS.owner_epoch)
            .is_err()
    );
    source.detach(ACCESS.volume, ACCESS.owner_epoch, ACCESS.attachment)?;
    let epoch = source.move_volume_to(&target, ACCESS.volume, ACCESS.owner_epoch)?;
    let successor = Access {
        owner_epoch: epoch,
        attachment: Attachment {
            generation: 2,
            writer: [6; 16],
        },
        ..ACCESS
    };
    assert!(
        source.write(ACCESS, 0, &[8; SECTOR_BYTES]).is_err()
            && target
                .attach(ACCESS.volume, epoch, ACCESS.attachment)
                .is_err()
    );
    target.attach(
        successor.volume,
        successor.owner_epoch,
        successor.attachment,
    )?;
    let mut actual = vec![0; frame];
    target.read(successor, 0, &mut actual)?;
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
fn cold_stats_reads_are_wait_free_and_monotonic_during_concurrent_sweeps() -> Result<()> {
    assert_eq!(
        std::mem::align_of::<model::CachePadded<arc_swap::ArcSwap<super::ColdStats>>>(),
        model::CACHE_LINE_ALIGN
    );
    let dir = tempfile::tempdir()?;
    let frame = SECTOR_BYTES * 4;
    let total_bytes = frame * 4;
    let (_pool, owner, _scope) = fixture(&dir.path().join("cold-stress"), total_bytes)?;
    let owner = Arc::new(owner.with_cold_storage(ColdConfig::new(frame, 0)?)?);
    for i in 0..4usize {
        owner.write_and_flush(ACCESS, (i * frame) as u64, &vec![(i + 1) as u8; frame])?;
    }

    let barrier = std::sync::Barrier::new(5);
    let done = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(5);
        for _ in 0..4 {
            let owner = Arc::clone(&owner);
            let barrier = &barrier;
            let done = &done;
            handles.push(scope.spawn(move || -> Result<()> {
                barrier.wait();
                let mut prev_pub = 0u64;
                let mut prev_rec = 0u64;
                let mut reads = 0usize;
                while !done.load(std::sync::atomic::Ordering::Acquire) || reads < 64 {
                    let stats = owner
                        .cold_stats()
                        .expect("wait-free cold_stats must remain available during sweep");
                    assert!(stats.frames_published >= prev_pub);
                    assert!(stats.frames_reclaimed >= prev_rec);
                    prev_pub = stats.frames_published;
                    prev_rec = stats.frames_reclaimed;
                    reads += 1;
                }
                Ok(())
            }));
        }
        {
            let owner = Arc::clone(&owner);
            let barrier = &barrier;
            let done = &done;
            struct DoneGuard<'a>(&'a std::sync::atomic::AtomicBool);
            impl Drop for DoneGuard<'_> {
                fn drop(&mut self) {
                    self.0.store(true, std::sync::atomic::Ordering::Release);
                }
            }
            handles.push(scope.spawn(move || -> Result<()> {
                let _guard = DoneGuard(done);
                barrier.wait();
                for _ in 0..24 {
                    owner.checkpoint_background()?;
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join().expect("cold stats stress worker panicked")?;
        }
        Ok(())
    })?;

    let final_stats = owner.cold_stats().expect("cold stats");
    assert!(final_stats.frames_published >= 1);
    Ok(())
}
