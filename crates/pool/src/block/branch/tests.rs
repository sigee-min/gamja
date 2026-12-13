use super::{
    BlockBranchVolume, SCOPE_BYTES, SECTOR_KEY_BYTES, Scope, clone_volume_cow_branch,
    open_volume_cow_branch,
};
use crate::{
    Pool,
    approval::Runtime,
    block::{NativeBlockShard, max_io_bytes_for, tier::FRAME_FLAG},
    branch::BranchStore,
};
use bytes::Bytes;
use contracts::{
    block::{
        Access, Attachment, BlockImport, BlockOwner, RelocationChange, RelocationImport,
        SECTOR_BYTES, VolumeId,
    },
    branch::{BranchId, BranchScope, CreateBranchReq},
    routing::{OwnerEpoch, ShardId},
    slab::{CompactReport, ExtentPtr, SlabPort, ZERO_BYTES},
};
use model::{Error, Result, cdc::Sketch};
use std::{cell::Cell, io::Read, sync::Arc};
use volume::{Limits, Store, device::Group};

const VOLUME: VolumeId = VolumeId([42; 16]);
const SHARD: ShardId = ShardId(3);
const CAPACITY: usize = 32 * SECTOR_BYTES;

fn create(limits: Limits) -> Result<(tempfile::TempDir, Arc<Store>, BlockBranchVolume)> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("branch.img"), 128 << 20)?,
        limits,
    )?);
    let owner = NativeBlockShard::new_for_test(Arc::clone(&store), SHARD);
    owner.create_volume(VOLUME, OwnerEpoch(1), CAPACITY as u64)?;
    let branch = owner.clone_volume_cow_branch(VOLUME, BranchId::parse("branch")?, None)?;
    Ok((dir, store, branch))
}

fn create_child(branches: BranchStore, parent: &BlockBranchVolume) -> Result<BlockBranchVolume> {
    let child = BranchId::parse("child")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: child.clone(),
        parent_branch: Some(parent.branch_id().clone()),
        scope: BranchScope::Volume(VOLUME.to_hex()),
        as_of: None,
        owner: None,
    })?;
    let owner = NativeBlockShard::new_for_test(Arc::clone(branches.store()), SHARD);
    open_volume_cow_branch(
        branches,
        SHARD,
        VOLUME,
        child,
        None,
        Arc::clone(owner.slab_port()),
    )
}

fn assert_contents(branch: &BlockBranchVolume, expected: &[u8]) -> Result<()> {
    let mut output = vec![0; expected.len()];
    branch.read(0, &mut output)?;
    assert_eq!(output, expected);
    Ok(())
}

const COLD_AND_HOT: [[u8; SECTOR_BYTES]; 2] = [[0; SECTOR_BYTES], [7; SECTOR_BYTES]];
const REPLACEMENT: [[u8; SECTOR_BYTES]; 2] = [[8; SECTOR_BYTES], [9; SECTOR_BYTES]];

fn seed_cold_and_hot(store: Arc<Store>, branch: &BlockBranchVolume) -> Result<()> {
    let scope = Scope::new(SHARD, VOLUME)?;
    let overlay = BranchStore::new(
        store,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .open_view(branch.branch_id(), None)?;
    overlay.write_batch(&[
        (&scope.sector(0), Some(&0u64.to_be_bytes())),
        (
            &scope.sector(FRAME_FLAG),
            Some(&ExtentPtr::zero(SECTOR_BYTES as u32).encode()?),
        ),
        (&scope.sector(1), Some(&COLD_AND_HOT[1])),
    ])
}

#[test]
fn branch_read_uses_one_view_for_sectors_and_frame_metadata() -> Result<()> {
    let (_dir, store, branch) = create(Limits {
        max_read_views: 1,
        ..Limits::default()
    })?;
    seed_cold_and_hot(store, &branch)?;
    assert_contents(&branch, COLD_AND_HOT.as_flattened())
}

/// Commit a replacement batch while the first sector's cold read is in progress.
struct WriteDuringSlabRead(BlockBranchVolume);

impl SlabPort for WriteDuringSlabRead {
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        assert_eq!(*ptr, ExtentPtr::zero(SECTOR_BYTES as u32));
        self.0.write(0, REPLACEMENT.as_flattened())?;
        Ok(Bytes::from_static(&ZERO_BYTES[..SECTOR_BYTES]))
    }

    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        unreachable!()
    }

    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        unreachable!()
    }

    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        unreachable!()
    }

    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        unreachable!()
    }

    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        unreachable!()
    }

    fn get_batch(&self, _: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        unreachable!()
    }

    fn release(&self, _: &ExtentPtr) -> Result<()> {
        unreachable!()
    }

    fn release_batch(&self, _: &[ExtentPtr]) -> Result<()> {
        unreachable!()
    }

    fn compact(&self) -> Result<CompactReport> {
        unreachable!()
    }
}

#[test]
fn branch_read_keeps_one_generation_across_a_batch_commit() -> Result<()> {
    let (_dir, store, branch) = create(Limits::default())?;
    seed_cold_and_hot(store, &branch)?;
    let reader = branch
        .clone()
        .with_slab_port(Arc::new(WriteDuringSlabRead(branch)));
    assert_contents(&reader, COLD_AND_HOT.as_flattened())?;
    assert_contents(&reader, REPLACEMENT.as_flattened())
}

#[test]
fn branch_mutations_enforce_transfer_limit() -> Result<()> {
    let limit = 2 * SECTOR_BYTES;
    let (_dir, store, branch) = create(Limits {
        max_transfer_bytes: limit,
        ..Limits::default()
    })?;
    assert_eq!(max_io_bytes_for(store.limits()), limit);
    let initial = [7; 2 * SECTOR_BYTES];
    let too_large = [9; 3 * SECTOR_BYTES];
    branch.write(0, &initial)?;

    for error in [
        branch.write(0, &too_large).unwrap_err(),
        branch.discard(0, too_large.len()).unwrap_err(),
    ] {
        assert!(
            matches!(error, Error::InvalidArgument(msg) if msg == "block transfer exceeds owner limit")
        );
    }
    assert_contents(&branch, &initial)?;
    assert_eq!(branch.modified_sector_count()?, 2);

    branch.discard(0, limit)?;
    assert_contents(&branch, &[0; 2 * SECTOR_BYTES])
}

#[test]
fn branch_mutations_count_catalog_and_child_history_operations() -> Result<()> {
    let (_dir, store, branch) = create(Limits {
        max_write_operations: 6,
        ..Limits::default()
    })?;
    let initial = [7; 3 * SECTOR_BYTES];
    assert!(max_io_bytes_for(store.limits()) >= initial.len());
    branch.write(0, &initial)?;
    let child = create_child(
        BranchStore::new(
            store,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ),
        &branch,
    )?;

    // Three sectors fit the native transfer cap but require eight branch operations.
    assert!(matches!(
        branch.write(0, &[9; 3 * SECTOR_BYTES]),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        branch.discard(0, initial.len()),
        Err(Error::ResourceExhausted(_))
    ));
    assert_contents(&branch, &initial)?;
    assert_contents(&child, &initial)?;

    // Two sectors use exactly six operations, including catalog and history puts.
    branch.write(0, &[9; 2 * SECTOR_BYTES])?;
    assert_contents(&branch, &[9; 2 * SECTOR_BYTES])?;
    branch.discard(0, 2 * SECTOR_BYTES)?;
    assert_contents(&branch, &[0; 2 * SECTOR_BYTES])?;
    assert_contents(&child, &initial)
}

#[test]
fn branch_mutations_charge_encoded_values_and_previous_sector_bytes() -> Result<()> {
    // Allow enough page appends for branch creation while constraining the logical byte budget.
    let sectors = 16;
    let (_dir, store, branch) = create(Limits {
        max_write_bytes: sectors * (SECTOR_BYTES + SECTOR_KEY_BYTES) + SCOPE_BYTES,
        ..Limits::default()
    })?;
    let live = [7; SECTOR_BYTES];
    let all_live = vec![7; sectors * SECTOR_BYTES];
    let last_sector_offset = all_live.len() - SECTOR_BYTES;
    let mut mixed = all_live.clone();
    mixed[last_sector_offset..].fill(0);
    assert_eq!(max_io_bytes_for(store.limits()), all_live.len());
    // The failing byte check consumes the lazy batch once. Entry construction would
    // revisit the same sectors, which would increment this counter a second time.
    let visits = Cell::new(0);
    let scope = Scope::new(SHARD, VOLUME)?;
    let ops = (0..sectors).map(|index| {
        visits.set(visits.get() + 1);
        (scope.sector(index as u64), Some(live.as_slice()))
    });
    let overlay = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )
    .open_view(branch.branch_id(), None)?;
    assert!(matches!(
        overlay.write_distinct_batch(ops),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(visits.get(), sectors);

    assert!(matches!(
        branch.write(0, &all_live),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(branch.modified_sector_count()?, 0);
    branch.write(0, &mixed)?;
    assert_contents(&branch, &mixed)?;
    branch.write(last_sector_offset as u64, &live)?;
    let child = create_child(
        BranchStore::new(
            store,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ),
        &branch,
    )?;

    // Tombstones are small, but discarding the range would save full live pre-images.
    assert!(matches!(
        branch.discard(0, all_live.len()),
        Err(Error::ResourceExhausted(_))
    ));
    assert_contents(&branch, &all_live)?;
    branch.discard(last_sector_offset as u64, SECTOR_BYTES)?;
    assert_contents(&branch, &mixed)?;
    assert_contents(&child, &all_live)
}

#[test]
fn runtime_backed_branch_preflights_encoded_transfer_before_materialization() -> Result<()> {
    let limits = Limits {
        max_transfer_bytes: 2 * SECTOR_BYTES,
        ..Limits::default()
    };
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("runtime.img");
    drop(Pool::create_image(&path, 128 << 20, limits.clone())?);
    let runtime = Runtime::open(&[path], limits)?;
    let store = runtime.pool().raw_store();
    let owner = NativeBlockShard::new_for_test(Arc::clone(&store), SHARD);
    owner.create_volume(VOLUME, OwnerEpoch(1), CAPACITY as u64)?;
    let branches = BranchStore::with_runtime(
        store,
        runtime,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let branch = clone_volume_cow_branch(
        branches.clone(),
        SHARD,
        VOLUME,
        BranchId::parse("runtime-branch")?,
        None,
        Arc::clone(owner.slab_port()),
    )?;
    let overlay = branches.open_view(branch.branch_id(), None)?;
    let visits = Cell::new(0);
    let scope = Scope::new(SHARD, VOLUME)?;
    let live = [7; SECTOR_BYTES];
    let ops = (0..2usize).map(|index| {
        visits.set(visits.get() + 1);
        (scope.sector(index as u64), Some(live.as_slice()))
    });
    let all_live = [live, live];
    for error in [
        overlay.write_distinct_batch(ops).unwrap_err(),
        branch.write(0, all_live.as_flattened()).unwrap_err(),
    ] {
        assert!(
            matches!(error, Error::InvalidArgument(msg) if msg == "TKV1 batch exceeds store transfer limit")
        );
    }
    assert_eq!(visits.get(), 2);
    assert_eq!(branch.modified_sector_count()?, 0);

    branch.write(0, &live)?;
    branch.write(SECTOR_BYTES as u64, &live)?;
    let child = create_child(branches, &branch)?;
    assert!(matches!(
        branch.discard(0, 2 * SECTOR_BYTES),
        Err(Error::InvalidArgument(msg)) if msg == "TKV1 batch exceeds store transfer limit"
    ));
    assert_contents(&branch, all_live.as_flattened())?;
    branch.discard(0, SECTOR_BYTES)?;
    assert_contents(&branch, [[0; SECTOR_BYTES], live].as_flattened())?;
    assert_contents(&child, all_live.as_flattened())
}

#[test]
fn clone_rejects_staging_volume_during_incomplete_import() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("staging.img"), 128 << 20)?,
        Limits::default(),
    )?);
    let owner = NativeBlockShard::new_for_test(Arc::clone(&store), SHARD);
    let branches = BranchStore::new(
        Arc::clone(&store),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let import = RelocationImport {
        volume: VOLUME,
        epoch: OwnerEpoch(2),
        source_pool: [9; 16],
        bytes: CAPACITY as u64,
        attachment: Attachment {
            generation: 1,
            writer: [7; 16],
        },
    };

    let ticket = owner.begin_import(import, false)?;
    assert!(matches!(
        owner.clone_volume_cow_branch(VOLUME, BranchId::parse("staging-initial")?, None),
        Err(Error::Conflict(_))
    ));
    assert!(branches.list_branches(None)?.is_empty());

    let sector_zero = [0xA5; SECTOR_BYTES];
    owner.import_batch(
        import,
        ticket.revision,
        1,
        &[RelocationChange {
            index: 0,
            data: Some(&sector_zero),
        }],
    )?;
    assert!(matches!(
        owner.clone_volume_cow_branch(VOLUME, BranchId::parse("staging-partial")?, None),
        Err(Error::Conflict(_))
    ));
    assert!(branches.list_branches(None)?.is_empty());

    let sector_one = [0x5A; SECTOR_BYTES];
    owner.import_batch(
        import,
        ticket.revision,
        2,
        &[RelocationChange {
            index: 1,
            data: Some(&sector_one),
        }],
    )?;
    owner.publish_import(import, ticket.revision, 2)?;

    let branch = owner.clone_volume_cow_branch(VOLUME, BranchId::parse("post-publish")?, None)?;
    assert_contents(&branch, [sector_zero, sector_one].as_flattened())
}

#[test]
fn clone_allows_attached_and_detached_volumes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("attached-detached.img"), 128 << 20)?,
        Limits::default(),
    )?);
    let owner = NativeBlockShard::new_for_test(Arc::clone(&store), SHARD);
    let epoch = OwnerEpoch(1);
    let attachment = Attachment {
        generation: 1,
        writer: [3; 16],
    };
    let access = Access {
        volume: VOLUME,
        shard: SHARD,
        owner_epoch: epoch,
        attachment,
    };

    owner.create_volume(VOLUME, epoch, CAPACITY as u64)?;
    owner.attach(VOLUME, epoch, attachment)?;

    let initial = [0x11; SECTOR_BYTES];
    owner.write(access, 0, &initial)?;
    let attached_branch =
        owner.clone_volume_cow_branch(VOLUME, BranchId::parse("attached-snap")?, None)?;
    assert_contents(&attached_branch, &initial)?;

    let updated = [0x22; SECTOR_BYTES];
    owner.write(access, 0, &updated)?;
    assert_contents(&attached_branch, &initial)?;

    owner.detach(VOLUME, epoch, attachment)?;
    let detached_branch =
        owner.clone_volume_cow_branch(VOLUME, BranchId::parse("detached-snap")?, None)?;
    assert_contents(&detached_branch, &updated)
}
