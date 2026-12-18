#![allow(clippy::disallowed_types)]
use super::*;
use crate::Pool;
use contracts::block::{BufferedSectorWrite, ReadySectorPairing, VolumeLayout};
use std::{path::Path, time::Duration};
use volume::Limits;

const VOLUME: VolumeId = VolumeId([5; 16]);
const EPOCH: OwnerEpoch = OwnerEpoch(7);
const OLD: Attachment = Attachment {
    generation: 1,
    writer: [3; 16],
};
const NEW: Attachment = Attachment {
    generation: 2,
    writer: [9; 16],
};

fn buffered(access: Access, offset: u64, value: u8) -> BufferedSectorWrite {
    BufferedSectorWrite {
        access,
        offset,
        body: bytes::Bytes::from(vec![value; SECTOR_BYTES]),
    }
}

fn access(shard: ShardId, attachment: Attachment) -> Access {
    Access {
        volume: VOLUME,
        shard,
        owner_epoch: EPOCH,
        attachment,
    }
}

fn create(path: &Path, shard: ShardId, layout: &VolumeLayout) -> Result<NativeBlockShard> {
    let pool = Pool::create_image(path, 128 << 20, Limits::default())?;
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, layout.shard_bytes(shard).unwrap())?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    Ok(owner)
}

#[test]
fn cow_peer_claim_waits_for_the_writer_and_recovers_both_sectors() -> Result<()> {
    use std::{os::unix::process::ExitStatusExt, process::Command};
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("block");
    let status = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "block::tests::cow_peer_claim_crash_child",
            "--ignored",
        ])
        .env("GAMJA_COW_PEER_FIXTURE", &path)
        .status()?;
    assert_eq!(status.signal(), Some(9));

    let shard = ShardId(3);
    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard).with_coalesced_writes();
    let mut read = [[0; SECTOR_BYTES]; 2];
    owner.read(access(shard, OLD), 0, read.as_flattened_mut())?;
    assert_eq!(read, [[7; SECTOR_BYTES], [9; SECTOR_BYTES]]);

    let gen_before = owner.store.generation()?;
    let commits_before = owner.store.telemetry().commit.device_commit.count;
    owner.write_and_flush(access(shard, OLD), 0, read.as_flattened())?;
    assert_eq!(
        (
            owner.store.generation()?,
            owner.store.telemetry().commit.device_commit.count
        ),
        (gen_before, commits_before)
    );

    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    drop((owner, pool));

    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard).with_coalesced_writes();
    let stale = access(shard, OLD);
    let before = owner.store.generation()?;
    assert!(matches!(
        owner.write_and_flush(stale, 0, read.as_flattened()),
        Err(Error::Unauthorized)
    ));
    let (first, peer) = owner.write_and_claim_ready_peer(buffered(stale, 0, 11), &mut || {
        Some(buffered(stale, SECTOR_BYTES as u64, 13))
    });
    assert!(
        matches!(first, Err(Error::Unauthorized)) && matches!(peer, Some(Err(Error::Unauthorized)))
    );
    assert_eq!(owner.store.generation()?, before);
    owner.read(access(shard, NEW), 0, read.as_flattened_mut())?;
    assert_eq!(read, [[7; SECTOR_BYTES], [9; SECTOR_BYTES]]);

    let paired =
        NativeBlockShard::new_for_test(pool.raw_store(), shard).with_cross_volume_coalescing();
    let first_vol = access(shard, NEW);
    let second_vol = Access {
        volume: VolumeId([6; 16]),
        ..first_vol
    };
    paired.create_volume(
        second_vol.volume,
        second_vol.owner_epoch,
        SECTOR_BYTES as u64,
    )?;
    paired.attach(
        second_vol.volume,
        second_vol.owner_epoch,
        second_vol.attachment,
    )?;
    paired.write(second_vol, 0, &[2; SECTOR_BYTES])?;
    for stale_peer in [false, true] {
        let before = paired.store.generation()?;
        let peer_req = if stale_peer {
            Access {
                attachment: OLD,
                ..second_vol
            }
        } else {
            second_vol
        };
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|threads| -> Result<()> {
            let leader = threads.spawn(|| {
                barrier.wait();
                paired.write_buffered(
                    first_vol,
                    0,
                    bytes::Bytes::from(vec![if stale_peer { 13 } else { 7 }; SECTOR_BYTES]),
                )
            });
            let follower = threads.spawn(|| {
                barrier.wait();
                paired.write_buffered(
                    peer_req,
                    0,
                    bytes::Bytes::from(vec![if stale_peer { 17 } else { 9 }; SECTOR_BYTES]),
                )
            });
            leader.join().unwrap()?;
            if stale_peer {
                assert!(matches!(follower.join().unwrap(), Err(Error::Unauthorized)));
            } else {
                follower.join().unwrap()?;
            }
            Ok(())
        })?;
        assert_eq!(paired.store.generation()?, before);
    }
    let mut sector = [0; SECTOR_BYTES];
    paired.read(first_vol, 0, &mut sector)?;
    assert_eq!(sector, [13; SECTOR_BYTES]);
    paired.read(second_vol, 0, &mut sector)?;
    assert_eq!(sector, [9; SECTOR_BYTES]);

    owner.store.drain(Duration::from_secs(1))?;
    let current = access(shard, NEW);
    let mut claims = 0;
    let (first, peer) = owner.write_and_claim_ready_peer(buffered(current, 0, 11), &mut || {
        claims += 1;
        Some(buffered(current, SECTOR_BYTES as u64, 13))
    });
    assert_eq!(claims, 1);
    assert!(
        matches!(first, Err(Error::ResourceExhausted(_)))
            && matches!(peer, Some(Err(Error::ResourceExhausted(_))))
    );
    Ok(())
}

#[test]
#[ignore = "child process for SIGKILL after a shared COW approval"]
fn cow_peer_claim_crash_child() -> Result<()> {
    let Some(path) = std::env::var_os("GAMJA_COW_PEER_FIXTURE") else {
        return Ok(());
    };
    let pool = Pool::create_image(path, 64 << 20, Limits::default())?;
    let owner =
        NativeBlockShard::new_for_test(pool.raw_store(), ShardId(3)).with_coalesced_writes();
    let cap = 2 * SECTOR_BYTES as u64;
    owner.create_volume(VOLUME, EPOCH, cap)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    assert_eq!(owner.ready_sector_pairing(), ReadySectorPairing::AtWriter);
    let access = access(ShardId(3), OLD);

    for bad_first in [false, true] {
        let before = owner.store.generation()?;
        let (first, second) = if bad_first { (cap, 0) } else { (0, cap) };
        let (f, p) = owner.write_and_claim_ready_peer(buffered(access, first, 4), &mut || {
            Some(buffered(access, second, 5))
        });
        let (valid, invalid) = if bad_first {
            (p.unwrap(), f)
        } else {
            (f, p.unwrap())
        };
        valid?;
        assert!(
            matches!(invalid, Err(Error::InvalidArgument(_)))
                && owner.store.generation()? == before
        );
    }

    owner.store.flush_delta_overlay()?;
    let before = owner.store.generation()?;
    let peer = std::sync::Mutex::new(None);
    let entered = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|threads| -> Result<()> {
        let writer = owner.store.begin_write()?;
        let req = threads.spawn(|| {
            entered.store(true, Ordering::Release);
            owner.write_and_claim_ready_peer(buffered(access, 0, 7), &mut || {
                peer.lock().unwrap().take()
            })
        });
        while !entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // Sync OS-thread test waits briefly so the spawned thread enters `begin_overlay_write_wait`.
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(20));
        *peer.lock().unwrap() = Some(buffered(access, SECTOR_BYTES as u64, 9));
        writer.abort()?;
        let (first, second) = req.join().unwrap();
        first?;
        second.unwrap()?;
        Ok(())
    })?;
    assert_eq!(owner.store.generation()?, before);
    assert!(owner.store.overlay_pending_ops() > 0);
    std::process::Command::new("kill")
        .args(["-KILL", &std::process::id().to_string()])
        .status()?;
    panic!("crash fixture survived SIGKILL");
}

#[test]
fn stripes_survive_reopen_and_the_expired_writer_cannot_overwrite_them() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (first, second) = (ShardId(1), ShardId(3));
    let paths = [dir.path().join("first.img"), dir.path().join("second.img")];
    let layout = VolumeLayout::new(
        VOLUME,
        (SECTOR_BYTES * 6) as u64,
        (SECTOR_BYTES * 2) as u64,
        vec![first, second],
    )?;
    let owners = [
        create(&paths[0], first, &layout)?,
        create(&paths[1], second, &layout)?,
    ];
    let mut input = vec![0; SECTOR_BYTES * 3];
    for (i, sector) in input
        .as_chunks_mut::<SECTOR_BYTES>()
        .0
        .iter_mut()
        .enumerate()
    {
        sector.fill(i as u8 + 1);
    }
    for span in layout.segments(SECTOR_BYTES as u64, input.len())? {
        let o = if span.shard == first {
            &owners[0]
        } else {
            &owners[1]
        };
        o.write(
            access(span.shard, OLD),
            span.offset,
            &input[span.buffer_offset..][..span.len],
        )?;
        o.flush(access(span.shard, OLD))?;
    }
    assert!(owners[0].attach(VOLUME, EPOCH, NEW).is_err());
    for (o, shard) in owners.iter().zip([first, second]) {
        o.detach(VOLUME, EPOCH, OLD)?;
        o.detach(VOLUME, EPOCH, OLD)?;
        assert!(o.attach(VOLUME, EPOCH, OLD).is_err() && o.flush(access(shard, OLD)).is_err());
        o.attach(VOLUME, EPOCH, NEW)?;
        o.attach(VOLUME, EPOCH, NEW)?;
    }
    drop(owners);

    let (p0, p1) = (
        Pool::open(std::slice::from_ref(&paths[0]), Limits::default())?,
        Pool::open(std::slice::from_ref(&paths[1]), Limits::default())?,
    );
    let owners = [
        NativeBlockShard::new_for_test(p0.raw_store(), first),
        NativeBlockShard::new_for_test(p1.raw_store(), second),
    ];
    let mut output = vec![0xFF; layout.size() as usize];
    for span in layout.segments(0, output.len())? {
        let o = if span.shard == first {
            &owners[0]
        } else {
            &owners[1]
        };
        o.read(
            access(span.shard, NEW),
            span.offset,
            &mut output[span.buffer_offset..][..span.len],
        )?;
    }
    assert!(
        output[..SECTOR_BYTES].iter().all(|&b| b == 0)
            && output[SECTOR_BYTES..SECTOR_BYTES * 4] == input[..]
            && output[SECTOR_BYTES * 4..].iter().all(|&b| b == 0)
    );
    assert!(
        owners[0]
            .write(access(first, OLD), 0, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[0]
            .write(access(second, NEW), 0, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[0]
            .write(access(first, NEW), u64::MAX, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[1]
            .write(
                access(second, NEW),
                SECTOR_BYTES as u64,
                &input[..SECTOR_BYTES * 2]
            )
            .is_err()
    );

    let mut sector = [0; SECTOR_BYTES];
    owners[1].read(access(second, NEW), SECTOR_BYTES as u64, &mut sector)?;
    assert!(sector.iter().all(|&b| b == 3));
    owners[1].discard(access(second, NEW), SECTOR_BYTES as u64, SECTOR_BYTES)?;
    owners[1].read(access(second, NEW), SECTOR_BYTES as u64, &mut sector)?;
    assert_eq!(sector, [0; SECTOR_BYTES]);

    owners[1].detach(VOLUME, EPOCH, NEW)?;
    owners[1].retire_volume(VOLUME, EPOCH)?;
    drop((owners, p1));
    let p1 = Pool::open(std::slice::from_ref(&paths[1]), Limits::default())?;
    let o = NativeBlockShard::new_for_test(p1.raw_store(), second);
    assert!(
        o.attach(
            VOLUME,
            EPOCH,
            Attachment {
                generation: 3,
                writer: [7; 16]
            }
        )
        .is_err()
    );
    assert!(
        o.create_volume(VOLUME, OwnerEpoch(8), (SECTOR_BYTES * 2) as u64)
            .is_err()
    );
    Ok(())
}

#[test]
fn unpinned_block_writes_bypass_cow_and_recover_via_overlay_wal() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("wal-fastpath.img");
    let shard = ShardId(3);
    let capacity = 8 * SECTOR_BYTES as u64;
    let gen_before;
    {
        let pool = Pool::create_image(&path, 64 << 20, Limits::default())?;
        let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
        owner.create_volume(VOLUME, EPOCH, capacity)?;
        owner.attach(VOLUME, EPOCH, OLD)?;

        gen_before = owner.store.generation()?;
        let commits_before = owner.store.telemetry().commit.device_commit.count;
        let acc = access(shard, OLD);

        owner.write(acc, 0, &[0x11; SECTOR_BYTES])?;
        owner.write_buffered(
            acc,
            SECTOR_BYTES as u64,
            bytes::Bytes::from(vec![0x22; SECTOR_BYTES]),
        )?;
        owner.write(acc, (2 * SECTOR_BYTES) as u64, &[0x33; SECTOR_BYTES])?;
        owner.write(acc, (3 * SECTOR_BYTES) as u64, &[0x44; SECTOR_BYTES])?;
        // Overwrite sector 2 with zeros and discard sector 3; both stay on WAL fast path.
        owner.write(acc, (2 * SECTOR_BYTES) as u64, &[0x00; SECTOR_BYTES])?;
        owner.discard(acc, (3 * SECTOR_BYTES) as u64, SECTOR_BYTES)?;

        assert_eq!(
            owner.store.generation()?,
            gen_before,
            "unpinned 4 KiB block writes must not trigger CoW B+Tree flushes"
        );
        assert_eq!(
            owner.store.telemetry().commit.device_commit.count,
            commits_before
        );
        assert!(owner.store.overlay_pending_ops() > 0);

        // Single-sector zero-copy get_with read + flush check.
        owner.flush(acc)?;
        let mut s = [0u8; SECTOR_BYTES];
        owner.read(acc, 0, &mut s)?;
        assert_eq!(s, [0x11; SECTOR_BYTES]);
        owner.read(acc, SECTOR_BYTES as u64, &mut s)?;
        assert_eq!(s, [0x22; SECTOR_BYTES]);
        owner.read(acc, (2 * SECTOR_BYTES) as u64, &mut s)?;
        assert_eq!(s, [0x00; SECTOR_BYTES]);
        owner.read(acc, (3 * SECTOR_BYTES) as u64, &mut s)?;
        assert_eq!(s, [0x00; SECTOR_BYTES]);
        // Drop without flushing overlay -> simulates crash before CoW checkpoint.
    }

    let reopened = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    assert_eq!(reopened.raw_store().generation()?, gen_before);
    let owner = NativeBlockShard::new_for_test(reopened.raw_store(), shard);
    let acc = access(shard, OLD);
    let mut all = vec![0xffu8; 4 * SECTOR_BYTES];
    owner.read(acc, 0, &mut all)?;
    assert_eq!(&all[..SECTOR_BYTES], &[0x11; SECTOR_BYTES][..]);
    assert_eq!(
        &all[SECTOR_BYTES..2 * SECTOR_BYTES],
        &[0x22; SECTOR_BYTES][..]
    );
    assert_eq!(
        &all[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
        &[0x00; SECTOR_BYTES][..]
    );
    assert_eq!(
        &all[3 * SECTOR_BYTES..4 * SECTOR_BYTES],
        &[0x00; SECTOR_BYTES][..]
    );
    Ok(())
}

#[test]
fn pinned_cow_branch_snapshot_records_preimages_via_cow_mutate() -> Result<()> {
    use contracts::branch::BranchId;
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("pinned.img"), 64 << 20, Limits::default())?;
    let shard = ShardId(5);
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, (4 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let acc = access(shard, OLD);

    let gen_before_writes = owner.store.generation()?;
    owner.write(acc, 0, &[0xA0; SECTOR_BYTES])?;
    owner.write(acc, SECTOR_BYTES as u64, &[0xB0; SECTOR_BYTES])?;
    owner.write(acc, (2 * SECTOR_BYTES) as u64, &[0xC0; SECTOR_BYTES])?;
    assert_eq!(owner.store.generation()?, gen_before_writes);

    let branch = owner.clone_volume_cow_branch(VOLUME, BranchId::parse("snap-1")?, None)?;
    let gen_after_clone = owner.store.generation()?;

    // Mutate main while pinned -> must go through CoW mutate() and record preimages.
    owner.write(acc, 0, &[0xA1; SECTOR_BYTES])?;
    owner.write(acc, SECTOR_BYTES as u64, &[0x00; SECTOR_BYTES])?;
    owner.discard(acc, (2 * SECTOR_BYTES) as u64, SECTOR_BYTES)?;
    assert!(owner.store.generation()? > gen_after_clone);

    let mut main_buf = vec![0xffu8; 3 * SECTOR_BYTES];
    owner.read(acc, 0, &mut main_buf)?;
    assert_eq!(&main_buf[..SECTOR_BYTES], &[0xA1; SECTOR_BYTES][..]);
    assert_eq!(
        &main_buf[SECTOR_BYTES..2 * SECTOR_BYTES],
        &[0x00; SECTOR_BYTES][..]
    );
    assert_eq!(
        &main_buf[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
        &[0x00; SECTOR_BYTES][..]
    );

    let mut snap_buf = vec![0xffu8; 3 * SECTOR_BYTES];
    branch.read(0, &mut snap_buf)?;
    assert_eq!(&snap_buf[..SECTOR_BYTES], &[0xA0; SECTOR_BYTES][..]);
    assert_eq!(
        &snap_buf[SECTOR_BYTES..2 * SECTOR_BYTES],
        &[0xB0; SECTOR_BYTES][..]
    );
    assert_eq!(
        &snap_buf[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
        &[0xC0; SECTOR_BYTES][..]
    );

    // Deleting the branch returns unpinned writes to the WAL fast path.
    branch.delete()?;
    let gen_after_delete = owner.store.generation()?;
    owner.write(acc, (3 * SECTOR_BYTES) as u64, &[0xD1; SECTOR_BYTES])?;
    assert_eq!(owner.store.generation()?, gen_after_delete);
    let mut s3 = [0u8; SECTOR_BYTES];
    owner.read(acc, (3 * SECTOR_BYTES) as u64, &mut s3)?;
    assert_eq!(s3, [0xD1; SECTOR_BYTES]);
    Ok(())
}

#[test]
fn concurrent_detach_and_write_serialize_via_per_volume_rwlock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("rwlock.img"), 64 << 20, Limits::default())?;
    let shard = ShardId(6);
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
    let vol_a = VolumeId([0x10; 16]);
    let vol_b = VolumeId([0x11; 16]);
    assert_ne!(
        VolumeLocks::shard_index(vol_a),
        VolumeLocks::shard_index(vol_b)
    );
    owner.create_volume(vol_a, EPOCH, (8 * SECTOR_BYTES) as u64)?;
    owner.attach(vol_a, EPOCH, OLD)?;
    owner.create_volume(vol_b, EPOCH, (8 * SECTOR_BYTES) as u64)?;
    owner.attach(vol_b, EPOCH, OLD)?;

    let acc_a = Access {
        volume: vol_a,
        shard,
        owner_epoch: EPOCH,
        attachment: OLD,
    };
    let acc_b = Access {
        volume: vol_b,
        shard,
        owner_epoch: EPOCH,
        attachment: OLD,
    };

    // Part 1: holding vol_a write lock blocks vol_a writes while vol_b writes complete immediately.
    let write_guard = owner.volume_locks.write(vol_a);
    let a_started = std::sync::atomic::AtomicBool::new(false);
    let a_finished = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| -> Result<()> {
        let a_handle = scope.spawn(|| -> Result<()> {
            a_started.store(true, Ordering::Release);
            let res = owner.write(acc_a, 0, &[0x41; SECTOR_BYTES]);
            a_finished.store(true, Ordering::Release);
            res
        });
        while !a_started.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // vol_b on a distinct shard must succeed immediately while vol_a write lock is held.
        owner.write(acc_b, 0, &[0x42; SECTOR_BYTES])?;
        assert!(
            !a_finished.load(Ordering::Acquire),
            "vol_a write must remain serialized behind vol_a write lock"
        );
        drop(write_guard);
        a_handle.join().unwrap()?;
        Ok(())
    })?;

    // Part 2: concurrent write/discard race against detach(vol_a).
    let detached = AtomicBool::new(false);
    let succeeded_sectors = parking_lot::Mutex::new(Vec::<(usize, u8)>::new());
    let barrier = std::sync::Barrier::new(5);
    std::thread::scope(|scope| -> Result<()> {
        let mut writers = Vec::new();
        for tid in 0..4usize {
            let owner = &owner;
            let barrier = &barrier;
            let detached = &detached;
            let succeeded_sectors = &succeeded_sectors;
            writers.push(scope.spawn(move || -> Result<()> {
                barrier.wait();
                for iter in 0..32usize {
                    let s = tid * 2 + (iter % 2);
                    let fill = (tid * 32 + iter + 1) as u8;
                    let saw_detached = detached.load(Ordering::Acquire);
                    match owner.write(acc_a, (s * SECTOR_BYTES) as u64, &[fill; SECTOR_BYTES]) {
                        Ok(()) => {
                            assert!(
                                !saw_detached,
                                "stale attachment write succeeded after detach returned"
                            );
                            succeeded_sectors.lock().push((s, fill));
                        }
                        Err(Error::Unauthorized) => {}
                        Err(other) => return Err(other),
                    }
                    owner.write(acc_b, (s * SECTOR_BYTES) as u64, &[fill; SECTOR_BYTES])?;
                }
                Ok(())
            }));
        }
        let detacher = scope.spawn(|| -> Result<()> {
            barrier.wait();
            std::thread::yield_now();
            owner.detach(vol_a, EPOCH, OLD)?;
            detached.store(true, Ordering::Release);
            Ok(())
        });
        detacher.join().unwrap()?;
        for w in writers {
            w.join().unwrap()?;
        }
        Ok(())
    })?;

    assert!(matches!(
        owner.write(acc_a, 0, &[0x99; SECTOR_BYTES]),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        owner.discard(acc_a, 0, SECTOR_BYTES),
        Err(Error::Unauthorized)
    ));

    owner.attach(vol_a, EPOCH, NEW)?;
    let mut expected_last = [None::<u8>; 8];
    for &(s, fill) in succeeded_sectors.lock().iter() {
        expected_last[s] = Some(fill);
    }
    let mut sector = [0u8; SECTOR_BYTES];
    for (s, expected) in expected_last.into_iter().enumerate() {
        if let Some(fill) = expected {
            owner.read(
                Access {
                    attachment: NEW,
                    ..acc_a
                },
                (s * SECTOR_BYTES) as u64,
                &mut sector,
            )?;
            assert_eq!(sector, [fill; SECTOR_BYTES]);
        }
    }
    Ok(())
}
