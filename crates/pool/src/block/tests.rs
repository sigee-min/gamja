#![allow(clippy::disallowed_types)]
use super::*;
use crate::{Pool, test_support::create_image};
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
fn scope_cache_reuses_fence_only_at_the_same_root_and_fences_a_reattached_writer() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("block.img"),
        128 << 20,
        Limits {
            cache_bytes: 0,
            max_read_views: 1,
            ..Limits::default()
        },
    )?;
    let store = pool.raw_store();
    let shard = ShardId(3);
    let owner = NativeBlockShard::new_for_test(store.clone(), shard);
    let other = VolumeId([6; 16]);
    owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    owner.create_volume(other, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(other, EPOCH, NEW)?;
    let old = access(shard, OLD);

    owner.checked_journal_scope(old)?;
    assert!(matches!(
        owner.checked_journal_scope(Access {
            volume: other,
            ..old
        }),
        Err(Error::Unauthorized)
    ));
    let reads = store.telemetry().reads;
    owner.checked_journal_scope(old)?;
    owner.checked_journal_scope(old)?;
    assert_eq!(store.telemetry().reads, reads);

    store.transaction(|tx| tx.put(b"unrelated", b"new root"))?;
    let reads = store.telemetry().reads;
    owner.checked_journal_scope(old)?;
    owner.checked_journal_scope(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);

    let remaining = store.limits().memory_bytes - store.budget_stats().used_bytes;
    let held = store.reserve_memory(remaining - SECTOR_BYTES)?;
    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
    owner.checked_journal_scope(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);
    drop(held);

    let view = store.snapshot()?;
    assert!(
        matches!(owner.checked_journal_scope(old), Err(Error::ResourceExhausted(m)) if m == "raw read-view limit reached")
    );
    drop(view);

    let writer = store.begin_write()?;
    std::thread::scope(|threads| {
        let (sent, checked) = std::sync::mpsc::channel();
        threads.spawn({
            let sent = sent.clone();
            let owner = &owner;
            move || {
                sent.send(owner.checked_journal_scope(old).map(|_| ()))
                    .unwrap()
            }
        });
        let res = checked.recv_timeout(Duration::from_secs(2));
        drop(writer);
        res.unwrap()
    })?;

    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    assert!(matches!(
        owner.checked_journal_scope(old),
        Err(Error::Unauthorized)
    ));
    owner.checked_journal_scope(access(shard, NEW))?;
    Ok(())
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

fn fill_block_metadata(path: &Path, remaining: u64) -> Result<()> {
    use volume::{PAGE_BYTES, device::Group};
    let shard = ShardId(3);
    let pool = Pool::create_image(path, 768 << 20, Limits::default())?;
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.create_volume(VolumeId([6; 16]), EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    owner.write_and_flush(access(shard, OLD), 0, &[7; SECTOR_BYTES])?;
    owner.store.flush_delta_overlay()?;
    owner.store.drain(WRITE_WAIT)?;
    owner.store.maintenance(|session| {
        let group = session.group();
        let root = group.root();
        let empty = group.empty_segment_capacity(PAGE_BYTES)?;
        assert!(empty > remaining);
        let segments = empty - remaining;
        let before = group.io_events();
        // Reserve policy counts empty extents. Seal each cursor so the next
        // allocation needs a new segment without writing its entire payload.
        group.seal_metadata_segments()?;
        for _ in 0..segments {
            group.append_page(&[0; PAGE_BYTES])?;
            group.seal_metadata_segments()?;
        }
        // One header and one page per segment, independent of device speed.
        let events = group.io_events() - before;
        assert!(
            events as u64 <= 2 * segments,
            "{events} I/O events for {segments} segments"
        );
        assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, remaining);
        group.commit(root)
    })?;
    drop((owner, pool));

    // Maintenance bypasses the reserve. Verify ordinary admission after reopen.
    let mut group = Group::open(&[path.to_path_buf()])?;
    assert!(
        group
            .append_page(&[0; PAGE_BYTES])
            .unwrap_err()
            .is_reserve_exhausted()
    );
    Ok(())
}

#[test]
fn block_revoke_reserve_headroom_collection_extent_and_failed_write_safety() -> Result<()> {
    use contracts::block::BlockAdmin;
    use volume::{
        PAGE_BYTES, SEGMENT_BYTES,
        device::{FaultAction, FaultInjection, Group},
    };
    let directory = tempfile::tempdir()?;
    let shard = ShardId(3);
    let (current, absent) = (access(shard, OLD), VolumeId([6; 16]));

    {
        let pool = Pool::open(
            &[create_image(
                directory.path(),
                "flush.img",
                128 << 20,
                Limits::default(),
            )?],
            Limits::default(),
        )?;
        let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
        owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
        owner.attach(VOLUME, EPOCH, OLD)?;
        let alias = NativeBlockShard::new_for_test(owner.store.clone(), shard);
        owner.write(current, 0, &[7; SECTOR_BYTES])?;
        std::thread::scope(|scope| {
            let ((began, admitted), (release, waiting)) =
                (std::sync::mpsc::channel(), std::sync::mpsc::channel());
            let writer = scope.spawn(move || {
                owner.store.transaction_wait(WRITE_WAIT, |tx| {
                    tx.put(b"unrelated", b"entry")?;
                    began.send(()).unwrap();
                    waiting.recv().unwrap();
                    Ok(())
                })
            });
            admitted.recv().unwrap();
            let before = alias.store.telemetry().commit.io;
            let flushed = alias.flush(current);
            let after = alias.store.telemetry().commit.io;
            release.send(()).unwrap();
            writer.join().unwrap()?;
            assert_eq!(
                (after.flush_calls, after.write_calls),
                (before.flush_calls, before.write_calls)
            );
            flushed
        })?;
        alias.detach(VOLUME, EPOCH, OLD)?;
        assert!(alias.flush(current).is_err());
    }

    let path = directory.path().join("block.img");
    fill_block_metadata(&path, 2)?;
    {
        let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
        let store = pool.raw_store();
        let owner = NativeBlockShard::new_for_test(store.clone(), shard);
        let generation = store.generation()?;
        let failure =
            owner.change_state(VOLUME, EPOCH, WriterTransition::Revoke, |state, _, tx| {
                assert_eq!(state.attachment, OLD);
                state.status = Status::Detached;
                tx.inject_fault(Some(FaultInjection {
                    event: 1,
                    action: FaultAction::FailBefore,
                }))?;
                Ok(true)
            });
        assert!(
            matches!(failure, Err(Error::Io(_) | Error::OutcomeUnknown(_))) && store.is_fenced(),
            "unexpected failure={failure:?} fenced={}",
            store.is_fenced()
        );
        drop((owner, store, pool));

        let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
        let store = pool.raw_store();
        let owner = NativeBlockShard::new_for_test(store.clone(), shard);
        assert_eq!(store.generation()?, generation);
        assert!(matches!(
            owner.detach(VOLUME, EPOCH, NEW),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            owner.detach(VOLUME, OwnerEpoch(EPOCH.0 + 1), OLD),
            Err(Error::Conflict(_))
        ));
        let scope = Scope::new(shard, VOLUME)?;
        assert!(
            owner
                .mutate_locked(&scope, current, 0, SECTOR_BYTES, |tx| {
                    write_sector(tx, &scope.sector(0), &[8; SECTOR_BYTES])
                })
                .unwrap_err()
                .is_reserve_exhausted()
        );
        owner.detach(VOLUME, EPOCH, OLD)?;
        assert_eq!(store.generation()?, generation + 1);
        assert!(
            store
                .transaction(|tx| tx.put(b"ordinary", b"value"))
                .unwrap_err()
                .is_reserve_exhausted()
        );
    }

    {
        let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
        let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
        let generation = pool.raw_store().generation()?;
        assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
        assert!(matches!(
            owner.write_and_flush(current, 0, &[9; SECTOR_BYTES]),
            Err(Error::Unauthorized)
        ));
        owner.detach(VOLUME, EPOCH, OLD)?;
        assert_eq!(pool.raw_store().generation()?, generation);
        owner.revoke(absent, EPOCH, NEW)?;
        assert!(matches!(
            owner.grant(absent, EPOCH, NEW),
            Err(Error::Conflict(_))
        ));
        drop((owner, pool));

        let mut group = Group::open(std::slice::from_ref(&path))?;
        assert_eq!(
            group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
            1
        );
        assert!(
            group
                .append_page(&[0; PAGE_BYTES])
                .unwrap_err()
                .is_reserve_exhausted()
        );
        assert!(group.collect_segments(|_, _| Ok(()))?.free_segments >= 1);
        group.append_page(&[0; PAGE_BYTES])?;
        group.rollback_uncommitted()?;
        drop(group);

        let pool = Pool::open(&[path], Limits::default())?;
        let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
        owner.attach(VOLUME, EPOCH, NEW)?;
        let mut page = [0; SECTOR_BYTES];
        owner.read(access(shard, NEW), 0, &mut page)?;
        assert_eq!(page, [7; SECTOR_BYTES]);
        assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    }

    let full_path = directory.path().join("full.img");
    fill_block_metadata(&full_path, 1)?;
    let pool = Pool::open(&[full_path], Limits::default())?;
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
    let before = pool.raw_store().generation()?;
    assert!(
        owner
            .detach(VOLUME, EPOCH, OLD)
            .unwrap_err()
            .is_reserve_exhausted()
    );
    assert_eq!(pool.raw_store().generation()?, before);
    let mut page = [0; SECTOR_BYTES];
    owner.read(current, 0, &mut page)?;
    assert_eq!(page, [7; SECTOR_BYTES]);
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
fn concurrent_4k_block_writes_across_same_and_different_volumes_preserve_integrity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("concurrent.img"),
        64 << 20,
        Limits::default(),
    )?;
    let shard = ShardId(4);
    let owner =
        NativeBlockShard::new_for_test(pool.raw_store(), shard).with_cross_volume_coalescing();
    let vol_a = VolumeId([0xA1; 16]);
    let vol_b = VolumeId([0xB2; 16]);
    let sectors_per_vol = 64usize;
    for vol in [vol_a, vol_b] {
        owner.create_volume(vol, EPOCH, (sectors_per_vol * SECTOR_BYTES) as u64)?;
        owner.attach(vol, EPOCH, OLD)?;
    }
    let gen_before = owner.store.generation()?;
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

    let workers = 8usize;
    let barrier = std::sync::Barrier::new(workers);
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(workers);
        for tid in 0..workers {
            let owner = &owner;
            let barrier = &barrier;
            handles.push(scope.spawn(move || -> Result<()> {
                let acc = if tid % 2 == 0 { acc_a } else { acc_b };
                let chunk = sectors_per_vol / 4;
                let base_sector = (tid / 2) * chunk;
                barrier.wait();
                for local in 0..chunk {
                    let s = base_sector + local;
                    let off = (s * SECTOR_BYTES) as u64;
                    let fill = ((tid * 19 + local) % 250 + 1) as u8;
                    if local % 5 == 4 {
                        owner.write(acc, off, &[fill; SECTOR_BYTES])?;
                        owner.discard(acc, off, SECTOR_BYTES)?;
                    } else if local % 3 == 0 {
                        owner.write_buffered(
                            acc,
                            off,
                            bytes::Bytes::from(vec![fill; SECTOR_BYTES]),
                        )?;
                    } else {
                        owner.write(acc, off, &[fill; SECTOR_BYTES])?;
                    }
                }
                Ok(())
            }));
        }
        for h in handles {
            h.join().expect("concurrent writer panicked")?;
        }
        Ok(())
    })?;

    assert_eq!(owner.store.generation()?, gen_before);
    for (vol_idx, acc) in [acc_a, acc_b].into_iter().enumerate() {
        let mut expected = vec![0u8; sectors_per_vol * SECTOR_BYTES];
        for tid in (vol_idx..workers).step_by(2) {
            let chunk = sectors_per_vol / 4;
            let base_sector = (tid / 2) * chunk;
            for local in 0..chunk {
                if local % 5 == 4 {
                    continue;
                }
                let s = base_sector + local;
                let fill = ((tid * 19 + local) % 250 + 1) as u8;
                expected[s * SECTOR_BYTES..(s + 1) * SECTOR_BYTES].fill(fill);
            }
        }
        let mut actual = vec![0xffu8; expected.len()];
        owner.read(acc, 0, &mut actual)?;
        assert_eq!(actual, expected);
        // Verify single-sector zero-copy reads match as well.
        let mut single = [0xffu8; SECTOR_BYTES];
        for s in 0..sectors_per_vol {
            owner.read(acc, (s * SECTOR_BYTES) as u64, &mut single)?;
            assert_eq!(
                &single[..],
                &expected[s * SECTOR_BYTES..(s + 1) * SECTOR_BYTES]
            );
        }
    }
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

#[test]
fn unpinned_paired_writes_use_wal_with_zero_cow_bumps_and_preserve_parity() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("pair-wal.img");
    let shard = ShardId(7);
    let vol_a = VolumeId([0x21; 16]);
    let vol_b = VolumeId([0x22; 16]);
    assert_ne!(
        VolumeLocks::shard_index(vol_a),
        VolumeLocks::shard_index(vol_b)
    );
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
    let cap = 4 * SECTOR_BYTES as u64;
    let gen_before;
    {
        let pool = Pool::create_image(&path, 64 << 20, Limits::default())?;
        let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard).with_coalesced_writes();
        assert_eq!(owner.ready_sector_pairing(), ReadySectorPairing::AtWriter);
        for vol in [vol_a, vol_b] {
            owner.create_volume(vol, EPOCH, cap)?;
            owner.attach(vol, EPOCH, OLD)?;
        }

        gen_before = owner.store.generation()?;
        let commits_before = owner.store.telemetry().commit.device_commit.count;

        // 1. Same-volume pair commits both sectors with 0 CoW generation bumps.
        let (f, p) = owner.write_and_claim_ready_peer(buffered(acc_a, 0, 0x11), &mut || {
            Some(buffered(acc_a, SECTOR_BYTES as u64, 0x22))
        });
        f?;
        p.unwrap()?;
        assert_eq!(owner.store.generation()?, gen_before);
        assert_eq!(
            owner.store.telemetry().commit.device_commit.count,
            commits_before
        );
        assert!(owner.store.overlay_pending_ops() > 0);

        // 2. Distinct-volume pair (in both shard-index orders) commits both with 0 CoW bumps.
        let (f, p) = owner.write_and_claim_ready_peer(
            buffered(acc_a, (2 * SECTOR_BYTES) as u64, 0x33),
            &mut || Some(buffered(acc_b, 0, 0x44)),
        );
        f?;
        p.unwrap()?;
        let (f, p) = owner
            .write_and_claim_ready_peer(buffered(acc_b, SECTOR_BYTES as u64, 0x55), &mut || {
                Some(buffered(acc_a, (3 * SECTOR_BYTES) as u64, 0x66))
            });
        f?;
        p.unwrap()?;
        assert_eq!(owner.store.generation()?, gen_before);

        // 3. Same-volume overlapping sector: first commits, peer fails InvalidArgument.
        let (f, p) = owner.write_and_claim_ready_peer(buffered(acc_a, 0, 0x77), &mut || {
            Some(buffered(acc_a, 0, 0x88))
        });
        f?;
        assert!(matches!(p, Some(Err(Error::InvalidArgument(_)))));
        assert_eq!(owner.store.generation()?, gen_before);

        // 4. Zero-sector pair deletes the persisted key cleanly via KvOp::Delete.
        let (f, p) = owner
            .write_and_claim_ready_peer(buffered(acc_a, SECTOR_BYTES as u64, 0x00), &mut || {
                Some(buffered(acc_b, (2 * SECTOR_BYTES) as u64, 0x99))
            });
        f?;
        p.unwrap()?;
        let scope_a = Scope::new(shard, vol_a)?;
        assert!(owner.store.get(&scope_a.sector(1))?.is_none());
        assert_eq!(owner.store.generation()?, gen_before);

        // 5. Error isolation: first invalid vs peer valid, and cross-volume unauthorized isolation.
        let (f, p) = owner.write_and_claim_ready_peer(buffered(acc_a, cap, 0xAA), &mut || {
            Some(buffered(acc_b, (3 * SECTOR_BYTES) as u64, 0xBB))
        });
        assert!(matches!(f, Err(Error::InvalidArgument(_))));
        p.unwrap()?;

        let stale_a = Access {
            attachment: NEW,
            ..acc_a
        };
        let (f, p) = owner.write_and_claim_ready_peer(buffered(stale_a, 0, 0xCC), &mut || {
            Some(buffered(acc_b, 0, 0xDD))
        });
        assert!(matches!(f, Err(Error::Unauthorized)));
        p.unwrap()?;

        let (f, p) = owner.write_and_claim_ready_peer(buffered(stale_a, 0, 0xEE), &mut || {
            Some(buffered(stale_a, SECTOR_BYTES as u64, 0xFF))
        });
        assert!(matches!(f, Err(Error::Unauthorized)));
        assert!(matches!(p, Some(Err(Error::Unauthorized))));
        assert_eq!(owner.store.generation()?, gen_before);
        assert_eq!(
            owner.store.telemetry().commit.device_commit.count,
            commits_before
        );
    }

    // Reopen without flushing delta overlay -> RPO=0 WAL replay recovers all committed pairs.
    let reopened = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    assert_eq!(reopened.raw_store().generation()?, gen_before);
    let owner = NativeBlockShard::new_for_test(reopened.raw_store(), shard).with_coalesced_writes();
    let mut buf_a = vec![0xffu8; cap as usize];
    let mut buf_b = vec![0xffu8; cap as usize];
    owner.read(acc_a, 0, &mut buf_a)?;
    owner.read(acc_b, 0, &mut buf_b)?;

    assert_eq!(&buf_a[..SECTOR_BYTES], &[0x77; SECTOR_BYTES][..]);
    assert_eq!(
        &buf_a[SECTOR_BYTES..2 * SECTOR_BYTES],
        &[0x00; SECTOR_BYTES][..]
    );
    assert_eq!(
        &buf_a[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
        &[0x33; SECTOR_BYTES][..]
    );
    assert_eq!(
        &buf_a[3 * SECTOR_BYTES..4 * SECTOR_BYTES],
        &[0x66; SECTOR_BYTES][..]
    );

    assert_eq!(&buf_b[..SECTOR_BYTES], &[0xDD; SECTOR_BYTES][..]);
    assert_eq!(
        &buf_b[SECTOR_BYTES..2 * SECTOR_BYTES],
        &[0x55; SECTOR_BYTES][..]
    );
    assert_eq!(
        &buf_b[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
        &[0x99; SECTOR_BYTES][..]
    );
    assert_eq!(
        &buf_b[3 * SECTOR_BYTES..4 * SECTOR_BYTES],
        &[0xBB; SECTOR_BYTES][..]
    );
    Ok(())
}

#[test]
fn pinned_paired_writes_capture_preimages_and_return_to_wal_after_unpin() -> Result<()> {
    use contracts::branch::BranchId;
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("pair-pinned.img"),
        64 << 20,
        Limits::default(),
    )?;
    let shard = ShardId(8);
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard).with_coalesced_writes();
    let cap = 4 * SECTOR_BYTES as u64;
    owner.create_volume(VOLUME, EPOCH, cap)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let acc = access(shard, OLD);

    let gen_initial = owner.store.generation()?;
    let (f, p) = owner.write_and_claim_ready_peer(buffered(acc, 0, 0xA0), &mut || {
        Some(buffered(acc, SECTOR_BYTES as u64, 0xB0))
    });
    f?;
    p.unwrap()?;
    assert_eq!(owner.store.generation()?, gen_initial);

    // Pin via COW branch -> paired writes must take begin_write_wait() and record preimages.
    let branch = owner.clone_volume_cow_branch(VOLUME, BranchId::parse("pair-snap")?, None)?;
    let gen_after_clone = owner.store.generation()?;
    let (f, p) = owner.write_and_claim_ready_peer(buffered(acc, 0, 0xA1), &mut || {
        Some(buffered(acc, SECTOR_BYTES as u64, 0x00))
    });
    f?;
    p.unwrap()?;
    assert!(owner.store.generation()? > gen_after_clone);

    let mut main_buf = vec![0xffu8; 2 * SECTOR_BYTES];
    owner.read(acc, 0, &mut main_buf)?;
    assert_eq!(&main_buf[..SECTOR_BYTES], &[0xA1; SECTOR_BYTES][..]);
    assert_eq!(
        &main_buf[SECTOR_BYTES..2 * SECTOR_BYTES],
        &[0x00; SECTOR_BYTES][..]
    );

    let mut snap_buf = vec![0xffu8; 2 * SECTOR_BYTES];
    branch.read(0, &mut snap_buf)?;
    assert_eq!(&snap_buf[..SECTOR_BYTES], &[0xA0; SECTOR_BYTES][..]);
    assert_eq!(
        &snap_buf[SECTOR_BYTES..2 * SECTOR_BYTES],
        &[0xB0; SECTOR_BYTES][..]
    );

    // Deleting the branch returns paired writes to the unpinned WAL fast path.
    branch.delete()?;
    let gen_after_delete = owner.store.generation()?;
    let (f, p) = owner
        .write_and_claim_ready_peer(buffered(acc, (2 * SECTOR_BYTES) as u64, 0xC1), &mut || {
            Some(buffered(acc, (3 * SECTOR_BYTES) as u64, 0xD1))
        });
    f?;
    p.unwrap()?;
    assert_eq!(owner.store.generation()?, gen_after_delete);
    Ok(())
}

#[test]
fn cross_volume_paired_writes_and_concurrent_detach_do_not_deadlock() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("pair-cross-detach.img"),
        64 << 20,
        Limits::default(),
    )?;
    let shard = ShardId(9);
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard).with_coalesced_writes();
    let vol_a = VolumeId([0x31; 16]);
    let vol_b = VolumeId([0x32; 16]);
    assert_ne!(
        VolumeLocks::shard_index(vol_a),
        VolumeLocks::shard_index(vol_b)
    );
    let cap = 2 * SECTOR_BYTES as u64;
    for vol in [vol_a, vol_b] {
        owner.create_volume(vol, EPOCH, cap)?;
        owner.attach(vol, EPOCH, OLD)?;
    }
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

    // Hold vol_b write lock while a cross-volume pair starts with vol_a and claims vol_b,
    // forcing the contended canonical-lock fallback path, then detach vol_b.
    let write_b = owner.volume_locks.write(vol_b);
    let entered = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| -> Result<()> {
        let paired = scope.spawn(|| {
            entered.store(true, Ordering::Release);
            owner.write_and_claim_ready_peer(buffered(acc_a, 0, 0x5A), &mut || {
                Some(buffered(acc_b, 0, 0x6B))
            })
        });
        while !entered.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        // Sync OS-thread test waits briefly so the paired thread enters `try_read_if_distinct` / fallback.
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(20));
        drop(write_b);
        owner.detach(vol_b, EPOCH, OLD)?;
        let (res_a, res_b) = paired.join().expect("cross-volume pair panicked");
        res_a?;
        match res_b.unwrap() {
            Ok(()) | Err(Error::Unauthorized) => {}
            Err(other) => return Err(other),
        }
        Ok(())
    })?;
    let mut sector_a = [0u8; SECTOR_BYTES];
    owner.read(acc_a, 0, &mut sector_a)?;
    assert_eq!(sector_a, [0x5A; SECTOR_BYTES]);
    Ok(())
}
