#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use contracts::block::BlockImport;
use std::path::Path;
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
