//! Ordered File mutation and COMMIT footprints.
use super::Files;
use crate::approval::{Footprint, Resource};
use model::{DatasetId, Error, Result};
use volume::journal::approval::Access;

fn inode_access(dataset: DatasetId, start: u64, end: u64, write: bool) -> Access<Resource> {
    Access {
        resource: Resource::FilesInode(dataset.0),
        start,
        end,
        write,
    }
}

fn inode_and_data(dataset: DatasetId, inode: u64, start: u64, end: u64) -> Footprint {
    Footprint::InodeAndData([
        inode_access(dataset, inode, inode + 1, true),
        Access {
            resource: Resource::FilesData(dataset.0, inode),
            start,
            end,
            write: true,
        },
    ])
}

fn valid_inode(dataset: DatasetId, inode: u64) -> Result<()> {
    if dataset == crate::SYSTEM_DATASET || inode == 0 || inode == u64::MAX {
        return Err(Error::InvalidArgument(
            "invalid Files approval inode".into(),
        ));
    }
    Ok(())
}

pub(crate) fn commit_barrier(dataset: DatasetId, inode: u64) -> Result<Footprint> {
    valid_inode(dataset, inode)?;
    Ok(Footprint::Single([inode_access(
        dataset,
        inode,
        inode + 1,
        false,
    )]))
}

pub(crate) fn cow_barrier(dataset: DatasetId, inode: Option<u64>) -> Result<Footprint> {
    let Some(inode) = inode else {
        return Ok(Footprint::Single([inode_access(
            dataset,
            0,
            u64::MAX,
            true,
        )]));
    };
    valid_inode(dataset, inode)?;
    Ok(inode_and_data(dataset, inode, 0, u64::MAX))
}

pub(crate) fn validate_commit(files: &Files, inode: u64, offset: u64, count: u32) -> Result<()> {
    Ok(files.validate_commit(inode, offset, count)?)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::super::Pool;
    use super::*;
    use crate::{
        approval::Runtime,
        test_support::{create_file_inode, setup_block_vol},
    };
    use bytes::Bytes;
    use contracts::{
        admission::Credits,
        block::{Access as BlockAccess, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };
    use filesystem::BLOCK_BYTES;
    use model::{ObjectCondition, io::Class};
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        path::Path,
        process::Command as ChildCommand,
        thread,
        time::{Duration, Instant},
    };
    use volume::Limits;

    const DATASET: DatasetId = DatasetId(23);
    const BUCKET: DatasetId = DatasetId(24);
    const KEY: &str = "mixed/object";
    const SHARD: ShardId = ShardId(1);
    const BLOCK: BlockAccess = BlockAccess {
        volume: VolumeId([9; 16]),
        shard: SHARD,
        owner_epoch: OwnerEpoch(12),
        attachment: Attachment {
            generation: 1,
            writer: [8; 16],
        },
    };

    fn approve_mixed(dir: &Path, acknowledged: impl FnOnce(u64) -> Result<()>) -> Result<()> {
        let image = dir.join("group");
        let inode = {
            let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
            let inode = create_file_inode(&pool, DATASET, "file")?;
            pool.filesystem(DATASET, false)?
                .write(inode, 0, &[1; BLOCK_BYTES])?;
            setup_block_vol(&pool, SHARD, 9, 12, 1, 8, SECTOR_BYTES as u64)?;
            pool.user_objects().put_object_bytes(
                BUCKET,
                "before-binding",
                b"existing object",
                ObjectCondition::Missing,
                &[3],
            )?;
            inode
        };
        let rt = Runtime::open(std::slice::from_ref(&image), Limits::default())?;
        let block = rt.block_owner(SHARD);
        let credits = Credits::new(16, 4 << 20, 4 << 20, [true; 3])?;

        thread::scope(|scope| -> Result<()> {
            let writer = scope.spawn(|| -> Result<()> {
                let files = rt.filesystem(DATASET, false)?;
                let objects = rt.user_objects();
                files.write(inode, 0, &[4; BLOCK_BYTES])?;
                block
                    .admit_write(
                        BLOCK,
                        0,
                        SECTOR_BYTES,
                        credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
                    )?
                    .submit(Bytes::from_static(&[7; SECTOR_BYTES]))?
                    .blocking_wait()?;
                let first = objects.put_object_bytes(
                    BUCKET,
                    KEY,
                    &[9; 64 * 1024],
                    ObjectCondition::Missing,
                    &[9],
                )?;
                files.write(inode, BLOCK_BYTES as u64 - 3, &[5; BLOCK_BYTES + 3])?;
                objects.put_object_bytes(
                    BUCKET,
                    KEY,
                    &[10; 64 * 1024],
                    ObjectCondition::Version(first.info().version),
                    &[10],
                )?;
                Ok(())
            });
            while !writer.is_finished() {
                rt.dispatch_batch(Duration::from_millis(10))?;
            }
            writer.join().unwrap()
        })?;
        assert_eq!(rt.checkpoint(3)?, 3);
        check_files(&rt, inode)?;
        assert_eq!(rt.head_object(BUCKET, KEY)?.generation, 2);
        acknowledged(inode)
    }

    fn check_files(rt: &Runtime, inode: u64) -> Result<()> {
        let mut output = [0; 2 * BLOCK_BYTES];
        assert_eq!(
            rt.read_file(DATASET, inode, 0, &mut output, |_| Ok(()))?,
            output.len()
        );
        assert!(
            output
                .iter()
                .enumerate()
                .all(|(off, b)| *b == if off < BLOCK_BYTES - 3 { 4 } else { 5 })
        );
        Ok(())
    }

    #[test]
    #[ignore = "executed by the mixed approval SIGKILL test"]
    fn mixed_approval_crash_child() -> Result<()> {
        let dir = std::env::var_os("GAMJA_MIXED_APPROVAL_CRASH")
            .ok_or(Error::InvalidArgument("missing fixture".into()))?;
        let dir = Path::new(&dir);
        approve_mixed(dir, |inode| {
            fs::write(dir.join("ready"), inode.to_be_bytes())?;
            fs::rename(dir.join("ready"), dir.join("acknowledged"))?;
            loop {
                thread::park();
            }
        })
    }

    #[test]
    fn one_store_checkpoints_block_files_and_s3_and_replays_pending_decisions_after_sigkill()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let marker = dir.path().join("acknowledged");
        let mut child = ChildCommand::new(std::env::current_exe()?)
            .args([
                "--exact",
                "owner::files_approval::tests::mixed_approval_crash_child",
                "--ignored",
            ])
            .env("GAMJA_MIXED_APPROVAL_CRASH", dir.path())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while !marker.exists() {
            if child.try_wait()?.is_some() || Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("mixed fixture did not acknowledge");
            }
            thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        assert_eq!(child.wait()?.signal(), Some(9));
        let inode = u64::from_be_bytes(model::fs::read_bounded(&marker, 64)?.try_into().unwrap());
        let image = dir.path().join("group");
        assert!(matches!(
            Pool::open(std::slice::from_ref(&image), Limits::default()),
            Err(Error::Conflict(_))
        ));
        let rt = Runtime::open(&[image], Limits::default())?;
        let mut block_data = [0; SECTOR_BYTES];
        rt.block_owner(SHARD).read(BLOCK, 0, &mut block_data)?;
        assert_eq!(block_data, [7; SECTOR_BYTES]);
        check_files(&rt, inode)?;

        let mut obj_bytes = Vec::new();
        let object = rt.copy_object(BUCKET, KEY, &mut obj_bytes)?;
        assert_eq!(
            (
                object.application_metadata.as_slice(),
                object.generation,
                obj_bytes.clone()
            ),
            (&[10][..], 2, vec![10; 64 * 1024])
        );
        let mut existing = Vec::new();
        let orig = rt.copy_object(BUCKET, "before-binding", &mut existing)?;
        assert_eq!(
            (existing.as_slice(), orig.application_metadata.as_slice()),
            (b"existing object".as_slice(), &[3][..])
        );

        assert_eq!(
            rt.durable_dataset_bytes(DATASET)?,
            Some(2 * BLOCK_BYTES as u64)
        );
        let scanned = (obj_bytes.len() + existing.len()) as u64;
        assert_eq!(rt.durable_dataset_bytes(BUCKET)?, Some(scanned));
        assert_eq!(rt.checkpoint(2)?, 2);
        assert_eq!(rt.durable_dataset_bytes(BUCKET)?, Some(scanned));
        assert_eq!(
            rt.durable_dataset_bytes(DATASET)?,
            Some(2 * BLOCK_BYTES as u64)
        );
        assert_eq!(
            rt.filesystem(DATASET, false)?.getattr(inode)?.size,
            2 * BLOCK_BYTES as u64
        );
        check_files(&rt, inode)?;
        let mut actual = Vec::new();
        assert_eq!(rt.copy_object(BUCKET, KEY, &mut actual)?, object);
        assert_eq!(actual, obj_bytes);

        Ok(())
    }
}
