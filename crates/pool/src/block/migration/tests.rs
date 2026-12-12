#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use contracts::block::BlockImport;
use std::{path::Path, time::Duration};
use volume::{Limits, device::Group};

const LIVE_ACCESS: Access = Access {
    volume: VolumeId([5; 16]),
    shard: ShardId(4),
    owner_epoch: OwnerEpoch(9),
    attachment: Attachment {
        generation: 8,
        writer: [3; 16],
    },
};
const NEXT_ACCESS: Access = Access {
    owner_epoch: OwnerEpoch(10),
    attachment: Attachment {
        generation: 9,
        writer: [3; 16],
    },
    ..LIVE_ACCESS
};
const LIVE_CAPACITY: u64 = 64 << 20;

fn open_shard(path: &Path, create: bool) -> Result<NativeBlockShard> {
    let group = if create {
        Group::create_image(path, LIVE_CAPACITY)?
    } else {
        Group::open(&[path.to_path_buf()])?
    };
    Ok(NativeBlockShard::new_for_test(
        Arc::new(Store::new(group, Limits::default())?),
        LIVE_ACCESS.shard,
    ))
}

fn live_owners(dir: &Path, create: bool) -> Result<(NativeBlockShard, NativeBlockShard)> {
    Ok((
        open_shard(&dir.join("source"), create)?,
        open_shard(&dir.join("target"), create)?,
    ))
}

fn kill_self() -> Result<()> {
    std::process::Command::new("kill")
        .args(["-KILL", &std::process::id().to_string()])
        .status()?;
    panic!("crash fixture survived SIGKILL");
}

#[test]
fn live_cow_relocation_recovers_acknowledged_writes_after_sigkill() -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    for stop_after in ["0", "1", "2"] {
        let dir = tempfile::tempdir()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "block::migration::tests::live_cow_crash_child",
                "--ignored",
            ])
            .env("GAMJA_BLOCK_COPY_FIXTURE", dir.path())
            .env("GAMJA_BLOCK_COPY_CUT", stop_after)
            .status()?;
        assert_eq!(status.signal(), Some(9));
        let (source, target) = live_owners(dir.path(), false)?;
        let (next, access) = (NEXT_ACCESS, LIVE_ACCESS);
        if stop_after == "0" {
            source.flush(access)?;
        } else {
            assert!(source.flush(access).is_err());
        }
        assert!(
            target
                .attach(access.volume, next.owner_epoch, next.attachment)
                .is_err()
        );
        let resumed = source.prepare_cow_relocation(&target, access)?;
        assert_eq!(resumed.check_abort().is_ok(), stop_after == "0");
        assert_eq!(resumed.finish()?, next.owner_epoch);
        target.check_relocation(
            access.volume,
            next.owner_epoch,
            contracts::block::Relocation {
                source_pool: source.store.id(),
                bytes: LIVE_CAPACITY,
                writer_generation: access.attachment.generation,
            },
        )?;
        assert_eq!(
            source.move_volume_to(&target, access.volume, access.owner_epoch)?,
            next.owner_epoch
        );
        assert!(
            source.flush(access).is_err()
                && target
                    .attach(access.volume, next.owner_epoch, access.attachment)
                    .is_err()
        );
        target.attach(access.volume, next.owner_epoch, next.attachment)?;
        let mut output = [0; 4 * SECTOR_BYTES];
        target.read(next, 0, &mut output)?;
        assert_eq!(
            (
                &output[..SECTOR_BYTES],
                &output[SECTOR_BYTES..3 * SECTOR_BYTES],
                &output[3 * SECTOR_BYTES..]
            ),
            (
                &[5; SECTOR_BYTES][..],
                &[0; 2 * SECTOR_BYTES][..],
                &[6; SECTOR_BYTES][..]
            )
        );
    }
    Ok(())
}

#[test]
fn moved_writer_recovers_interruption_activates_once_and_cannot_reactivate_after_revoke()
-> Result<()> {
    use contracts::block::{BlockAdmin, Relocation};
    exercise_move(tempfile::tempdir()?.path())?;

    for revoke_before_activation in [false, true] {
        let dir = tempfile::tempdir()?;
        let (source, target) = live_owners(dir.path(), true)?;
        let (access, next) = (
            LIVE_ACCESS,
            Access {
                owner_epoch: NEXT_ACCESS.owner_epoch,
                ..LIVE_ACCESS
            },
        );
        source.create_volume(access.volume, access.owner_epoch, LIVE_CAPACITY)?;
        source.attach(access.volume, access.owner_epoch, access.attachment)?;
        source.write_and_flush(access, 0, &[9; SECTOR_BYTES])?;
        let proof = Relocation {
            source_pool: source.store.id(),
            bytes: LIVE_CAPACITY,
            writer_generation: access.attachment.generation,
        };
        let copy = source.prepare_cow_relocation(&target, access)?;
        assert!(
            target
                .activate_relocation(next.volume, next.owner_epoch, proof, next.attachment)
                .is_err()
        );
        copy.finish()?;
        assert!(source.flush(access).is_err());
        if !revoke_before_activation {
            assert!(
                target
                    .activate_relocation(
                        next.volume,
                        next.owner_epoch,
                        proof,
                        Attachment {
                            writer: [15; 16],
                            ..access.attachment
                        }
                    )
                    .is_err()
            );
            target.activate_relocation(next.volume, next.owner_epoch, proof, next.attachment)?;
            target.activate_relocation(next.volume, next.owner_epoch, proof, next.attachment)?;
            let mut data = [0; SECTOR_BYTES];
            target.read(next, 0, &mut data)?;
            assert_eq!(data, [9; SECTOR_BYTES]);
        }
        target.revoke(next.volume, next.owner_epoch, next.attachment)?;
        drop((source, target));
        let (_, target) = live_owners(dir.path(), false)?;
        assert!(
            target
                .activate_relocation(next.volume, next.owner_epoch, proof, next.attachment)
                .is_err()
                && target.flush(next).is_err()
        );
        target.grant(next.volume, next.owner_epoch, NEXT_ACCESS.attachment)?;
        target.flush(NEXT_ACCESS)?;
    }
    Ok(())
}

#[test]
#[ignore = "child entry point for SIGKILL during COW relocation"]
fn live_cow_crash_child() -> Result<()> {
    let Some(path) = std::env::var_os("GAMJA_BLOCK_COPY_FIXTURE") else {
        return Ok(());
    };
    let stop_after: u8 = std::env::var("GAMJA_BLOCK_COPY_CUT")
        .unwrap()
        .parse()
        .unwrap();
    let (access, next) = (LIVE_ACCESS, NEXT_ACCESS);
    let unrelated = Access {
        volume: VolumeId([6; 16]),
        ..access
    };
    let (source, target) = live_owners(Path::new(&path), true)?;
    for grant in [access, unrelated] {
        source.create_volume(grant.volume, grant.owner_epoch, LIVE_CAPACITY)?;
        source.attach(grant.volume, grant.owner_epoch, grant.attachment)?;
    }
    let page = SECTOR_BYTES as u64;
    source.write_and_flush(access, 0, &[1; 2 * SECTOR_BYTES])?;
    let stale = source.prepare_cow_at(&target, access, || {
        std::thread::scope(|t| {
            t.spawn(|| source.write_and_flush(access, 0, &[2; SECTOR_BYTES]))
                .join()
                .unwrap()
        })
    })?;
    assert!(
        target
            .attach(access.volume, next.owner_epoch, next.attachment)
            .is_err()
    );
    source.discard(access, page, SECTOR_BYTES)?;
    let prepared = source.prepare_cow_relocation(&target, access)?;
    assert!(stale.finish().is_err());
    source.write_and_flush(access, 0, &[3; SECTOR_BYTES])?;
    source.write_and_flush(access, 2 * page, &[4; SECTOR_BYTES])?;
    let prepared = prepared.catch_up()?;
    source.write_and_flush(access, 0, &[5; 2 * SECTOR_BYTES])?;
    source.discard(access, page, SECTOR_BYTES)?;
    source.discard(access, 2 * page, SECTOR_BYTES)?;
    source.write_and_flush(access, 3 * page, &[6; SECTOR_BYTES])?;
    source.flush(access)?;
    assert!(
        target
            .attach(access.volume, next.owner_epoch, next.attachment)
            .is_err()
    );
    if stop_after == 0 {
        return kill_self();
    }
    let mut boundaries = 0;
    prepared.finish_at(|| {
        boundaries += 1;
        assert!(
            source.write(access, 0, &[9; SECTOR_BYTES]).is_err()
                && target
                    .attach(access.volume, next.owner_epoch, next.attachment)
                    .is_err()
        );
        source.write_and_flush(unrelated, 0, &[7; SECTOR_BYTES])?;
        if boundaries == stop_after {
            kill_self()?;
        }
        Ok(())
    })?;
    panic!("missed cutover");
}

fn exercise_move(dir: &Path) -> Result<()> {
    let (source_path, target_path, alternate_path) = (
        dir.join("source"),
        dir.join("target"),
        dir.join("alternate"),
    );
    let (shard, volume, epoch, successor) =
        (ShardId(4), VolumeId([2; 16]), OwnerEpoch(9), OwnerEpoch(10));
    let attachment = Attachment {
        generation: 8,
        writer: [3; 16],
    };
    let next_att = Attachment {
        generation: 9,
        writer: [4; 16],
    };
    let (source, target, alternate) = (
        open_shard(&source_path, true)?,
        open_shard(&target_path, true)?,
        open_shard(&alternate_path, true)?,
    );
    source.create_volume(volume, epoch, LIVE_CAPACITY)?;
    source.attach(volume, epoch, attachment)?;
    let access = Access {
        volume,
        shard,
        owner_epoch: epoch,
        attachment,
    };
    let offset = LIVE_CAPACITY - SECTOR_BYTES as u64;
    let data = [17; SECTOR_BYTES];
    source.write_and_flush(access, 0, &[23; 2 * SECTOR_BYTES])?;
    source.discard(access, 0, SECTOR_BYTES)?;
    source.write_and_flush(access, offset, &data)?;
    assert!(source.move_volume_to(&target, volume, epoch).is_err());
    source.detach(volume, epoch, attachment)?;
    assert!(
        source
            .move_volume(&target, volume, epoch, || Err(Error::conflict("copied")))
            .is_err()
    );
    drop((source, target));

    let (source, target) = (
        open_shard(&source_path, false)?,
        open_shard(&target_path, false)?,
    );
    assert!(
        source.attach(volume, epoch, next_att).is_err()
            && target.attach(volume, successor, next_att).is_err()
            && source.move_volume_to(&alternate, volume, epoch).is_err()
    );
    let mut boundaries = 0;
    assert!(
        matches!(source.move_volume(&target, volume, epoch, || { boundaries += 1; if boundaries == 2 { Err(Error::conflict("retired")) } else { Ok(()) } }), Err(Error::Conflict(m)) if m == "retired")
    );
    drop((source, target));

    let (source, target) = (
        open_shard(&source_path, false)?,
        open_shard(&target_path, false)?,
    );
    assert!(
        source.attach(volume, epoch, next_att).is_err()
            && target.attach(volume, successor, next_att).is_err()
    );
    assert_eq!(source.move_volume_to(&target, volume, epoch)?, successor);
    assert!(target.attach(volume, successor, attachment).is_err());
    target.attach(volume, successor, next_att)?;
    assert_eq!(source.move_volume_to(&target, volume, epoch)?, successor);
    let access = Access {
        owner_epoch: successor,
        attachment: next_att,
        ..access
    };
    drop(target);
    let target = open_shard(&target_path, false)?;
    let mut read = [0; SECTOR_BYTES];
    for (off, exp) in [
        (offset, data),
        (0, [0; SECTOR_BYTES]),
        (SECTOR_BYTES as u64, [23; SECTOR_BYTES]),
    ] {
        target.read(access, off, &mut read)?;
        assert_eq!(read, exp);
    }
    Ok(())
}

#[test]
fn relocation_drain_and_budget_limits_negotiation() -> Result<()> {
    use contracts::block::{
        MAX_RELOCATION_SECTORS, RelocationAction, RelocationChange, RelocationImport,
        RelocationRequest, RelocationState,
    };
    let dir = tempfile::tempdir()?;
    let (source_path, target_path) = (dir.path().join("source.img"), dir.path().join("target.img"));
    let (limits, access) = (Limits::default(), LIVE_ACCESS);
    {
        let pool = crate::Pool::create_image(&source_path, LIVE_CAPACITY, limits.clone())?;
        let owner = pool.block_owner(
            access.shard,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        owner.create_volume(access.volume, access.owner_epoch, LIVE_CAPACITY)?;
        owner.attach(access.volume, access.owner_epoch, access.attachment)?;
        owner.write_and_flush(access, 0, &[6; SECTOR_BYTES])?;
    }
    let target_pool = crate::Pool::create_image(&target_path, LIVE_CAPACITY, limits.clone())?;
    let target = Arc::new(target_pool.block_owner(
        access.shard,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let source_rt = crate::approval::Runtime::open(std::slice::from_ref(&source_path), limits)?;
    let source = Arc::new(source_rt.block_owner(
        access.shard,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    ));
    let source_store = source_rt.pool().raw_store();
    let request = RelocationRequest {
        id: [18; 16],
        source: access,
        target_pool: target.store.id(),
    };
    let admin = RelocationAdmin::new(source.clone(), target.clone())?;

    std::thread::scope(|threads| -> Result<()> {
        let tw = target.store.begin_write()?;
        let copy = threads.spawn(|| admin.relocate(request, RelocationAction::Prepare));
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        while (source_store.activity().read_views == 0
            || target.store.activity().write_waiters == 0)
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        let blocked =
            source_store.activity().read_views > 0 && target.store.activity().write_waiters > 0;
        admin.begin_drain();
        let busy = admin.try_quiesce();
        drop(tw);
        assert!(blocked && !busy? && copy.join().unwrap()? == RelocationState::Prepared);
        Ok(())
    })?;
    assert!(
        source_store.activity().read_views > 0
            && admin.try_quiesce()?
            && source_store.activity().read_views == 0
    );
    assert!(
        matches!(admin.relocate(request, RelocationAction::Prepare), Err(Error::ResourceExhausted(m)) if m == "Block relocation is draining")
    );
    drop((admin, source, source_store));
    source_rt.close_admission()?;
    Arc::try_unwrap(source_rt)
        .ok()
        .unwrap()
        .drain(Duration::from_secs(2))?;

    for (transfer_sectors, expected) in [(64, 36), (32, 32)] {
        let store = Arc::new(Store::new(
            Group::create_image(
                dir.path().join(format!("limit-{transfer_sectors}")),
                LIVE_CAPACITY,
            )?,
            Limits {
                max_write_operations: 40,
                max_transfer_bytes: transfer_sectors * SECTOR_BYTES,
                ..Limits::default()
            },
        )?);
        let limited = NativeBlockShard::new_for_test(store, LIVE_ACCESS.shard);
        let import = RelocationImport {
            volume: LIVE_ACCESS.volume,
            epoch: NEXT_ACCESS.owner_epoch,
            source_pool: [17; 16],
            bytes: LIVE_CAPACITY,
            attachment: LIVE_ACCESS.attachment,
        };
        let ticket = limited.begin_import(import, false)?;
        assert_eq!(ticket.batch_sectors, expected);
        let page = [41; SECTOR_BYTES];
        let changes: Vec<_> = (0..expected as u64)
            .map(|index| RelocationChange {
                index,
                data: Some(&page),
            })
            .collect();
        limited.import_batch(import, ticket.revision, 1, &changes)?;
        limited.check_import(import, ticket.revision, 1)?;
    }

    let refit_dir = tempfile::tempdir()?;
    let (source, _) = live_owners(refit_dir.path(), true)?;
    let tight = NativeBlockShard::new_for_test(
        Arc::new(Store::new(
            Group::create_image(refit_dir.path().join("small-append"), LIVE_CAPACITY)?,
            Limits {
                max_write_bytes: MAX_RELOCATION_SECTORS * (SECTOR_BYTES + SECTOR_KEY_BYTES) + 2048,
                ..Limits::default()
            },
        )?),
        LIVE_ACCESS.shard,
    );
    source.create_volume(LIVE_ACCESS.volume, LIVE_ACCESS.owner_epoch, LIVE_CAPACITY)?;
    source.attach(
        LIVE_ACCESS.volume,
        LIVE_ACCESS.owner_epoch,
        LIVE_ACCESS.attachment,
    )?;
    let input = vec![42; MAX_RELOCATION_SECTORS * SECTOR_BYTES];
    source.write_and_flush(LIVE_ACCESS, 0, &input)?;
    let before = tight.store.telemetry().commit.device_commit.count;
    let copied = source.prepare_cow_relocation(&tight, LIVE_ACCESS)?;
    assert_eq!(
        tight.store.telemetry().commit.device_commit.count - before,
        3
    );
    copied.finish()?;
    tight.attach(
        NEXT_ACCESS.volume,
        NEXT_ACCESS.owner_epoch,
        NEXT_ACCESS.attachment,
    )?;
    let mut actual = vec![0; input.len()];
    tight.read(NEXT_ACCESS, 0, &mut actual)?;
    assert_eq!(actual, input);
    Ok(())
}

fn import_full_window(
    target: &NativeBlockShard,
    import: contracts::block::RelocationImport,
    revision: u64,
    body: &[u8; SECTOR_BYTES],
) -> Result<()> {
    let changes: Vec<_> = (0..contracts::block::MAX_RELOCATION_SECTORS as u64)
        .map(|index| contracts::block::RelocationChange {
            index,
            data: (index != 3).then_some(body),
        })
        .collect();
    target.import_batch(import, revision, 1, &changes)
}

#[test]
fn target_import_window_replays_or_retries_atomically_after_sigkill() -> Result<()> {
    use contracts::block::{MAX_RELOCATION_SECTORS, RelocationImport};
    use std::os::unix::process::ExitStatusExt;
    for cut in ["before-publication", "after-publication"] {
        let dir = tempfile::tempdir()?;
        let status = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "block::migration::tests::target_import_window_crash_child",
                "--ignored",
            ])
            .env("GAMJA_BLOCK_IMPORT_FIXTURE", dir.path())
            .env("GAMJA_BLOCK_IMPORT_CUT", cut)
            .status()?;
        assert_eq!(status.signal(), Some(9));
        let (source, target) = live_owners(dir.path(), false)?;
        let import = RelocationImport {
            volume: LIVE_ACCESS.volume,
            epoch: NEXT_ACCESS.owner_epoch,
            source_pool: source.store.id(),
            bytes: LIVE_CAPACITY,
            attachment: LIVE_ACCESS.attachment,
        };
        let durable = cut == "after-publication";
        target.check_import(import, 1, u64::from(durable))?;
        if !durable {
            assert!(target.import_rows(import, 1, None)?.is_empty());
        }
        let before = target.store.telemetry().commit.device_commit.count;
        import_full_window(&target, import, 1, &[0x82; SECTOR_BYTES])?;
        assert_eq!(
            target.store.telemetry().commit.device_commit.count - before,
            u64::from(!durable)
        );
        assert!(matches!(
            import_full_window(&target, import, 1, &[0x91; SECTOR_BYTES]),
            Err(Error::Conflict(_))
        ));
        let rows = target.import_rows(import, 1, None)?;
        assert_eq!(rows.len(), MAX_RELOCATION_SECTORS - 1);
        assert!(
            rows.iter().all(
                |r| r.index != 3 && r.digest == *blake3::hash(&[0x82; SECTOR_BYTES]).as_bytes()
            )
        );
    }
    Ok(())
}

#[test]
#[ignore = "child process for interrupted target import"]
fn target_import_window_crash_child() -> Result<()> {
    use contracts::block::{MAX_RELOCATION_SECTORS, RelocationImport};
    use volume::device::{FaultAction, FaultInjection};
    let Some(dir) = std::env::var_os("GAMJA_BLOCK_IMPORT_FIXTURE") else {
        return Ok(());
    };
    let (source, target) = live_owners(Path::new(&dir), true)?;
    let import = RelocationImport {
        volume: LIVE_ACCESS.volume,
        epoch: NEXT_ACCESS.owner_epoch,
        source_pool: source.store.id(),
        bytes: LIVE_CAPACITY,
        attachment: LIVE_ACCESS.attachment,
    };
    let ticket = target.begin_import(import, false)?;
    assert_eq!(ticket.batch_sectors, MAX_RELOCATION_SECTORS);
    let before_pub = std::env::var("GAMJA_BLOCK_IMPORT_CUT").as_deref() == Ok("before-publication");
    if before_pub {
        let mut tx = target.store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()?;
    }
    assert_eq!(
        import_full_window(&target, import, ticket.revision, &[0x82; SECTOR_BYTES]).is_err(),
        before_pub
    );
    kill_self()
}
