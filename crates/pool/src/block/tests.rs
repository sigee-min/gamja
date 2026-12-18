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
