//! Files publication, exact write descriptors, typed checkpoint staging, and bounded read projection.

mod checkpoint;
mod projection;

pub use checkpoint::checkpoint;
pub(crate) use projection::{
    Installed, accumulate_pending_dataset_deltas, capture, checkpoint_datasets, has_pending,
    install, pending_dataset_count, read,
};

use super::{Files, Pool};
use crate::approval::{
    Footprint, Resource,
    runtime::{EncodedDecision, PreparedPayload, PreparedWrite},
    slot_window::ProjectionWindow,
};
use bytes::Bytes;
use contracts::files::{FileAttributes, FileTime};
use filesystem::{ApprovedWrite, BLOCK_BYTES};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use std::cell::Cell;
use volume::budget::WriteCost;
use volume::journal::{
    Record,
    approval::{Access, BatchPublication, Decision},
};

const KIND: &[u8; 4] = &model::binary::Magic::PoolFilesApproval.as_4();
const HEADER: usize = 56;
const FRAGMENTS: usize = ApprovedWrite::MAX_BYTES.div_ceil(BLOCK_BYTES) + 1;
const MAX_DESCRIPTOR: usize = HEADER + FRAGMENTS * 32;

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

fn check_range(offset: u64, bytes: usize) -> Result<u64> {
    if bytes == 0 || bytes > ApprovedWrite::MAX_BYTES {
        return Err(Error::InvalidArgument(
            "Files WRITE outside transfer bound".into(),
        ));
    }
    offset
        .checked_add(bytes as u64)
        .filter(|&end| end <= i64::MAX as u64)
        .ok_or(Error::InvalidArgument("Files WRITE overflow".into()))
}

fn fragment_count(offset: u64, bytes: usize) -> usize {
    ((offset % BLOCK_BYTES as u64) as usize + bytes).div_ceil(BLOCK_BYTES)
}

pub(crate) fn validate_write(
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
) -> Result<()> {
    valid_inode(dataset, inode)?;
    check_range(offset, bytes).map(drop)
}

pub(crate) fn write_footprint(
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
) -> Footprint {
    inode_and_data(dataset, inode, offset, offset + bytes as u64)
}

pub(crate) struct StagedFileWrite {
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
    body: Bytes,
    hashes: [ChunkId; FRAGMENTS],
}

/// The ingress caller retains its existing byte credit for this payload.
pub(crate) fn stage_write(
    dataset: DatasetId,
    inode: u64,
    offset: u64,
    bytes: usize,
    body: Bytes,
) -> Result<StagedFileWrite> {
    if body.len() != bytes {
        return Err(Error::InvalidArgument(
            "Files body differs from admitted range".into(),
        ));
    }
    let mut hashes = [ChunkId([0; 32]); FRAGMENTS];
    let first = (BLOCK_BYTES - (offset % BLOCK_BYTES as u64) as usize).min(body.len());
    if first < body.len() {
        hashes[0] = ChunkId::from_bytes(&body[..first]);
        for (hash, block) in hashes[1..]
            .iter_mut()
            .zip(body[first..].chunks(BLOCK_BYTES))
        {
            *hash = ChunkId::from_bytes(block);
        }
    }
    Ok(StagedFileWrite {
        dataset,
        inode,
        offset,
        bytes,
        body,
        hashes,
    })
}

/// Returns `Ok(None)` ONLY when `allow_fallback` is true and the inode legitimately
/// requires COW write fallback before any side effects. All backend errors propagate.
pub(crate) fn prepare_write(
    pool: &Pool,
    files: &Files,
    projection: &ProjectionWindow,
    publication: &BatchPublication<'_>,
    staged: StagedFileWrite,
    check: impl Fn(&FileAttributes) -> filesystem::model::Result<()>,
    allow_fallback: bool,
) -> Result<Option<PreparedWrite>> {
    if staged.dataset != files.dataset_id()
        || !publication.belongs_to(&pool.store)
        || !projection.belongs_to(&pool.store)
    {
        return Err(Error::Conflict(
            "Files request requires this Store's shared approval view".into(),
        ));
    }
    let now = FileTime::now();
    let (snapshot, pending) = projection::capture(projection, staged.dataset, Some(staged.inode))?;
    Pool::check_files_move_with(staged.dataset, |key| snapshot.get(key))?;
    let range = staged.offset..staged.offset + staged.bytes as u64;
    let (edit, prev_size) = match files.describe_approved_write_with_size(
        snapshot,
        pending,
        staged.inode,
        range,
        now,
        &check,
    )? {
        Some(pair) => pair,
        None if allow_fallback => return Ok(None),
        None => return Err(filesystem::model::Error::Conflict.into()),
    };
    let new_size = prev_size.max(edit.offset + u64::from(edit.bytes));
    let delta = contracts::ops::signed_usage_delta(new_size, prev_size);
    volume::kv::check_guarded_u64_delta_preflight(
        &pool.store,
        &contracts::ops::quota_dataset_bytes_key(staged.dataset),
        delta,
    )?;
    let fragments = fragment_count(staged.offset, staged.bytes);
    let stored = if fragments == 1 { 0 } else { fragments };
    if !checkpoint_cost(files, edit)?.fits(pool.store.limits().write_limit()) {
        return Err(volume::journal::approval::ApprovalJournal::request_unfit(
            "Files",
        ));
    }
    let memory = projection::reserve_range(&pool.store)?;
    let encoded_len = Decision::HEADER_BYTES + HEADER + 32 * stored;
    let mut encoded = [0u8; Decision::HEADER_BYTES + MAX_DESCRIPTOR];
    let dst = &mut encoded[Decision::HEADER_BYTES..encoded_len];
    dst[..4].copy_from_slice(KIND);
    dst[4..12].copy_from_slice(&staged.dataset.0.to_be_bytes());
    dst[12..20].copy_from_slice(&edit.inode.to_be_bytes());
    dst[20..28].copy_from_slice(&edit.generation.to_be_bytes());
    dst[28..36].copy_from_slice(&edit.predecessor_change.to_be_bytes());
    dst[36..44].copy_from_slice(&edit.offset.to_be_bytes());
    dst[44..52].copy_from_slice(&edit.timestamp.seconds.to_be_bytes());
    dst[52..56].copy_from_slice(&edit.timestamp.nanos.to_be_bytes());
    for (hash, target) in staged.hashes[..stored]
        .iter()
        .zip(dst[HEADER..].as_chunks_mut::<32>().0)
    {
        *target = hash.0;
    }
    Ok(Some(PreparedWrite {
        epoch: edit.generation,
        encoded: EncodedDecision::from_slice(&encoded[..encoded_len]),
        payload: PreparedPayload::Files {
            body: staged.body,
            projection_memory: Cell::new(Some(memory)),
        },
    }))
}

pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(KIND)
}

pub(crate) fn dataset(decision: &Decision<'_>) -> Result<DatasetId> {
    if !matches(decision) || decision.mutation.len() < 12 {
        return Err(corrupt());
    }
    let dataset = DatasetId(model::binary::read_u64_be(&decision.mutation[4..12])?);
    if dataset == crate::SYSTEM_DATASET {
        return Err(corrupt());
    }
    Ok(dataset)
}

fn decode_descriptor<'a>(
    record: &Record,
    decision: &Decision<'a>,
) -> Result<(ApprovedWrite, impl Iterator<Item = ChunkId> + use<'a>)> {
    let bytes = decision.mutation;
    if bytes.len() < HEADER || !bytes.starts_with(KIND) {
        return Err(corrupt());
    }
    let read64 = |at| model::binary::read_u64_be(&bytes[at..at + 8]);
    let edit = ApprovedWrite {
        inode: read64(12)?,
        generation: read64(20)?,
        predecessor_change: read64(28)?,
        offset: read64(36)?,
        timestamp: FileTime {
            seconds: read64(44)? as i64,
            nanos: model::binary::read_u32_be(&bytes[52..56])?,
        },
        bytes: u32::try_from(record.payload_bytes()).map_err(|_| corrupt())?,
    };
    let (hashes, tail) = bytes[HEADER..].as_chunks::<32>();
    if edit.inode == 0
        || edit.generation == 0
        || edit.generation != decision.epoch
        || edit.timestamp.nanos >= 1_000_000_000
        || check_range(edit.offset, edit.bytes as usize).is_err()
        || !tail.is_empty()
    {
        return Err(corrupt());
    }
    let fragments = fragment_count(edit.offset, edit.bytes as usize);
    if hashes.len() != if fragments == 1 { 0 } else { fragments } {
        return Err(corrupt());
    }
    let singleton = (fragments == 1).then(|| ChunkId(record.extent().hash()));
    Ok((
        edit,
        singleton
            .into_iter()
            .chain(hashes.iter().copied().map(ChunkId)),
    ))
}

pub(crate) fn checkpoint_growth(
    decision: &Decision<'_>,
    bytes: usize,
    growth: &mut volume::tree::Growth,
) -> Result<()> {
    let offset = model::binary::read_u64_be(decision.mutation.get(36..44).ok_or_else(corrupt)?)?;
    let fragments = fragment_count(offset, bytes);
    // Seven table registrations, live epoch, quota and a block receipt per fragment.
    // Both partial edges materialize a full block. The old block is read only.
    growth.bounded(128, 128, 9 + fragments);
    growth.bounded(128, filesystem::MAX_NODE_BYTES, 1);
    crate::blob::journal::checkpoint_growth(
        growth,
        BLOCK_BYTES.div_ceil(model::cdc::MIN_BYTES),
        fragments,
    );
    Ok(())
}

fn checkpoint_cost(files: &Files, edit: ApprovedWrite) -> Result<WriteCost> {
    let receipt = PreparedReceipt {
        dataset_id: files.dataset_id(),
        operation_id: OperationId(1),
        content_hash: ChunkId([0; 32]),
        logical_bytes: BLOCK_BYTES as u64,
    };
    let fragments = fragment_count(edit.offset, edit.bytes as usize);
    let (operations, bytes) = files.approved_write_checkpoint_cost(edit)?;
    let per_block = crate::blob::journal::checkpoint_cost(&receipt, 1)
        + crate::blob::journal::checkpoint_counter_cost(files.dataset_id());
    let edges = edit.fragments()?.filter(|part| !part.is_full()).count();
    Ok(WriteCost {
        operations: operations + 9 + (per_block.operations + 5) * fragments + 24 * edges,
        bytes: bytes
            + 576
            + (per_block.bytes + 256 + 2 * BLOCK_BYTES) * fragments
            + (3 * BLOCK_BYTES + 4096) * edges,
    })
}

fn corrupt() -> Error {
    Error::Corruption("invalid shared Files approval".into())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::{
        approval::{Outcome, Runtime},
        test_support::{create_file_inode, setup_block_vol},
    };
    use contracts::{
        admission::Credits,
        block::{Access as BlockAccess, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
        routing::{OwnerEpoch, ShardId},
    };
    use model::{ObjectCondition, io::Class};
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        path::Path,
        process::Command as ChildCommand,
        sync::mpsc,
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

        let (rechecking, staged) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let ow_done = rt
            .admit_file(
                DATASET,
                inode,
                0,
                BLOCK_BYTES,
                credits.acquire(Class::Nfs, 1, BLOCK_BYTES)?,
            )?
            .submit(Bytes::from_static(&[4; BLOCK_BYTES]), move |_| {
                rechecking.send(()).unwrap();
                released.recv_timeout(Duration::from_secs(3)).unwrap();
                Ok(())
            })?;
        let app_done = rt
            .admit_file(
                DATASET,
                inode,
                BLOCK_BYTES as u64 - 3,
                BLOCK_BYTES + 3,
                credits.acquire(Class::Nfs, 1, BLOCK_BYTES + 3)?,
            )?
            .submit(Bytes::from_static(&[5; BLOCK_BYTES + 3]), |_| Ok(()))?;

        let raw = rt.pool().raw_store();
        let writer = raw.begin_write()?;
        thread::scope(|scope| -> Result<()> {
            let blocked = scope.spawn(|| rt.dispatch_batch(Duration::ZERO));
            staged.recv_timeout(Duration::from_secs(3)).unwrap();

            scope
                .spawn(|| -> Result<()> {
                    let b_done = block
                        .admit_write(
                            BLOCK,
                            0,
                            SECTOR_BYTES,
                            credits.acquire(Class::Block, 1, SECTOR_BYTES)?,
                        )?
                        .submit(Bytes::from_static(&[7; SECTOR_BYTES]))?;
                    let p_done = rt
                        .admit_put(
                            BUCKET,
                            KEY.into(),
                            ObjectCondition::Missing,
                            vec![9],
                            credits.acquire(Class::S3, 1, 64 * 1024)?,
                        )?
                        .submit(&Bytes::from_static(&[9; 64 * 1024]), || Ok(11))?;

                    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 2);
                    assert!(matches!(b_done.blocking_wait_raw()?, Outcome::Complete));
                    let Outcome::Object(s_res) = p_done.blocking_wait_raw()? else {
                        unreachable!()
                    };
                    assert_eq!(s_res.info().application_metadata, [9]);

                    resume.send(()).unwrap();
                    assert_eq!(blocked.join().unwrap()?, 1);
                    assert!(matches!(ow_done.blocking_wait_raw()?, Outcome::Complete));
                    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
                    assert!(matches!(app_done.blocking_wait_raw()?, Outcome::Complete));
                    Ok(())
                })
                .join()
                .unwrap()
        })?;
        writer.abort()?;

        let old = rt.head_object(BUCKET, KEY)?;
        let p2 = rt
            .admit_put(
                BUCKET,
                KEY.into(),
                ObjectCondition::Version(old.version),
                vec![10],
                credits.acquire(Class::S3, 1, 64 * 1024)?,
            )?
            .submit(&Bytes::from_static(&[10; 64 * 1024]), || Ok(11))?;
        assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
        let Outcome::Object(res) = p2.blocking_wait_raw()? else {
            unreachable!()
        };
        assert_eq!(res.info().generation, 2);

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
            (
                rt.durable_dataset_bytes(DATASET)?,
                pending_dataset_count(&rt.bound.shared.projection, DATASET)?.1
            ),
            (Some(2 * BLOCK_BYTES as u64), 1)
        );
        assert_eq!(rt.checkpoint(2)?, 2);
        assert_eq!(
            (
                rt.durable_dataset_bytes(DATASET)?,
                pending_dataset_count(&rt.bound.shared.projection, DATASET)?.1
            ),
            (Some(2 * BLOCK_BYTES as u64), 0)
        );
        assert_eq!(
            rt.filesystem(DATASET, false)?.getattr(inode)?.size,
            2 * BLOCK_BYTES as u64
        );
        check_files(&rt, inode)?;
        let mut actual = Vec::new();
        assert_eq!(rt.copy_object(BUCKET, KEY, &mut actual)?, object);
        assert_eq!(actual, obj_bytes);

        let limit = i64::MAX as u64;
        validate_write(DATASET, 1, limit - 4, 4)?;
        for (off, bytes) in [
            (0, 0),
            (limit - 4, 5),
            (limit, 1),
            (u64::MAX, 1),
            (0, ApprovedWrite::MAX_BYTES + 1),
        ] {
            assert!(matches!(
                validate_write(DATASET, 1, off, bytes),
                Err(Error::InvalidArgument(_))
            ));
        }
        let mut sys = [0u8; 12];
        sys[..4].copy_from_slice(KIND);
        sys[4..12].copy_from_slice(&DatasetId::SYSTEM.0.to_be_bytes());
        for bad in [b"XXXX12345678".as_slice(), sys.as_slice(), &sys[..11]] {
            assert!(matches!(
                dataset(&Decision {
                    order: 1,
                    epoch: 1,
                    term: 1,
                    origin: None,
                    mutation: bad,
                }),
                Err(Error::Corruption(_))
            ));
        }
        Ok(())
    }
}
