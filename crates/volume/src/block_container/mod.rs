//! Self-contained 4-region raw-block container (`BlockContainer`):
//! - Region 1 (`0..64 KiB`): Dual-slot 4 KiB `BlockSuperblock` + dual-slot 28 KiB `SlabSlotIndex`.
//! - Region 2 (`64 KiB..`): 4 preallocated circular `RingWal` lanes (`OverlayWal`, `ApprovalLane0`, `ApprovalLane1`, `MetaWal`).
//! - Region 3: COW B+Tree metadata region (`btree_window()`).
//! - Region 4: `SlabFabric` shard segment slots (`BlockSlabRegion`).

pub mod layout;
pub mod ring_wal;
mod ring_wal_codec;
mod slab_index;
pub mod slab_region;

pub use layout::{
    BlockLayout, BlockLayoutConfig, BlockSuperblock, MAX_DISK_ID_BYTES, MIN_CONTAINER_CAPACITY,
    REGION1_BYTES, RegionBounds, RingLane, compute_layout,
};
pub use ring_wal::{RingFrameBuf, RingWal, RingWalHeader};
pub use slab_region::{
    BlockSlabAppendItem, BlockSlabRegion, MAX_SLAB_INDEX_ENTRIES, SlabSlotEntry, SlabSlotIndex,
};

use crate::{
    Error, PAGE_BYTES, Result,
    device::{IoFile, Physical, direct_io, io},
};
use contracts::slab::StoreId;
use model::binary::Magic;
use std::{path::Path, sync::Arc};

/// Parameters for formatting a fresh self-contained 4-region [`BlockContainer`].
#[derive(Clone, Debug)]
pub struct BlockContainerFormat {
    pub pool_id: [u8; 16],
    pub replica_id: [u8; 16],
    pub disk_id: String,
    pub slab_slot_bytes: Option<u64>,
}

/// Self-contained 4-region storage container unifying B+Tree metadata, embedded WALs, and slab shards.
pub struct BlockContainer {
    superblock: BlockSuperblock,
    layout: BlockLayout,
    file: Arc<IoFile>,
    lanes: [Arc<RingWal>; 4],
    slab_region: Arc<BlockSlabRegion>,
}

impl BlockContainer {
    /// Create and format a new sparse image file as a self-contained 4-region [`BlockContainer`].
    pub fn format_file(
        path: impl AsRef<Path>,
        capacity: u64,
        params: BlockContainerFormat,
    ) -> Result<Self> {
        let physical = Physical::create_image(path.as_ref(), capacity)?;
        let container = Self::format_physical(&physical, params)?;
        io::parent_sync(path.as_ref())?;
        Ok(container)
    }

    /// Destructively format an existing raw Linux block device as a self-contained [`BlockContainer`].
    pub fn format_raw(path: impl AsRef<Path>, params: BlockContainerFormat) -> Result<Self> {
        let physical = Physical::open(path.as_ref())?;
        if physical.image {
            return Err(Error::InvalidArgument(
                "format_raw requires a Linux block device; use format_file for images".into(),
            ));
        }
        Self::format_physical(&physical, params)
    }

    /// Format an existing raw Linux block device only if every byte on the device is zero.
    pub fn format_raw_if_blank(
        path: impl AsRef<Path>,
        params: BlockContainerFormat,
    ) -> Result<Self> {
        let physical = Physical::open(path.as_ref())?;
        if physical.image {
            return Err(Error::InvalidArgument(
                "format_raw_if_blank requires a Linux block device".into(),
            ));
        }
        physical.require_blank()?;
        Self::format_physical(&physical, params)
    }

    pub(crate) fn format_physical(
        physical: &Physical,
        params: BlockContainerFormat,
    ) -> Result<Self> {
        let layout = compute_layout(physical.capacity, params.slab_slot_bytes)?;
        let superblock = BlockSuperblock {
            generation: 1,
            store_id: mint_store_id()?.0,
            pool_id: params.pool_id,
            replica_id: params.replica_id,
            disk_id: params.disk_id,
            capacity: layout.capacity,
            slab_slot_bytes: layout.slab_slot_bytes,
            wal_region: layout.wal_region,
            btree_region: layout.btree_region,
            slab_region: layout.slab_region,
            slab_index_region: layout.slab_index_region,
        };
        let encoded_sb = superblock.encode()?;
        let zero_page = [0u8; PAGE_BYTES];
        physical.file.write_all_at(&encoded_sb, 0)?;
        physical.file.write_all_at(&zero_page, PAGE_BYTES as u64)?;
        physical.file.sync_data()?;

        let lane0 = Arc::new(RingWal::format_lane(
            Arc::clone(&physical.file),
            layout.lane_bounds(RingLane::OverlayWal),
        )?);
        let lane1 = Arc::new(RingWal::format_lane(
            Arc::clone(&physical.file),
            layout.lane_bounds(RingLane::ApprovalLane0),
        )?);
        let lane2 = Arc::new(RingWal::format_lane(
            Arc::clone(&physical.file),
            layout.lane_bounds(RingLane::ApprovalLane1),
        )?);
        let lane3 = Arc::new(RingWal::format_lane(
            Arc::clone(&physical.file),
            layout.lane_bounds(RingLane::MetaWal),
        )?);
        let slab_region = Arc::new(BlockSlabRegion::format_region(
            Arc::clone(&physical.file),
            layout.slab_region,
            layout.slab_index_region,
            layout.slab_slot_bytes,
        )?);
        physical.file.sync_all()?;

        Ok(Self {
            superblock,
            layout,
            file: Arc::clone(&physical.file),
            lanes: [lane0, lane1, lane2, lane3],
            slab_region,
        })
    }

    /// Open an existing self-contained 4-region [`BlockContainer`] by path.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let physical = Physical::open(path.as_ref())?;
        Self::open_with_file(physical.file, physical.capacity)
    }

    /// Open an existing [`BlockContainer`] on an already-locked [`IoFile`] handle.
    pub(crate) fn open_with_file(file: Arc<IoFile>, observed_capacity: u64) -> Result<Self> {
        let superblock = read_superblock_for(&file, observed_capacity)?;
        let layout = superblock.layout()?;
        let lane0 = Arc::new(RingWal::open_lane(
            Arc::clone(&file),
            layout.lane_bounds(RingLane::OverlayWal),
            false,
        )?);
        let lane1 = Arc::new(RingWal::open_lane(
            Arc::clone(&file),
            layout.lane_bounds(RingLane::ApprovalLane0),
            true,
        )?);
        let lane2 = Arc::new(RingWal::open_lane(
            Arc::clone(&file),
            layout.lane_bounds(RingLane::ApprovalLane1),
            true,
        )?);
        let lane3 = Arc::new(RingWal::open_lane(
            Arc::clone(&file),
            layout.lane_bounds(RingLane::MetaWal),
            false,
        )?);
        let slab_region = Arc::new(BlockSlabRegion::open_region(
            Arc::clone(&file),
            layout.slab_region,
            layout.slab_index_region,
            layout.slab_slot_bytes,
        )?);

        Ok(Self {
            superblock,
            layout,
            file,
            lanes: [lane0, lane1, lane2, lane3],
            slab_region,
        })
    }

    /// Read-only superblock probe without acquiring an exclusive device lock.
    pub fn probe_superblock(path: impl AsRef<Path>) -> Result<Option<BlockSuperblock>> {
        direct_io::verify_io_backend()?;
        let file = IoFile::new(direct_io::open_device_file(
            path.as_ref(),
            direct_io::DirectOpenFlags::read_only(),
        )?);
        let mut s0 = [0u8; PAGE_BYTES];
        let mut s1 = [0u8; PAGE_BYTES];
        file.read_exact_at(&mut s0, 0)?;
        let magic = Magic::VolumeBlockSuperblock.as_bytes();
        let has_s0 = &s0[..magic.len()] == magic;
        let has_s1 =
            file.read_exact_at(&mut s1, PAGE_BYTES as u64).is_ok() && &s1[..magic.len()] == magic;
        if !has_s0 && !has_s1 {
            return Ok(None);
        }
        let best = [BlockSuperblock::decode(&s0), BlockSuperblock::decode(&s1)]
            .into_iter()
            .flatten()
            .max_by_key(|sb| sb.generation)
            .ok_or_else(|| Error::Corruption("corrupt block container superblock".into()))?;
        Ok(Some(best))
    }

    pub fn superblock(&self) -> &BlockSuperblock {
        &self.superblock
    }

    pub(crate) fn raw_file(&self) -> &IoFile {
        &self.file
    }

    pub fn layout(&self) -> &BlockLayout {
        &self.layout
    }

    /// Identity of this formatted store.
    pub fn store_id(&self) -> StoreId {
        StoreId(self.superblock.store_id)
    }

    pub fn pool_id(&self) -> [u8; 16] {
        self.superblock.pool_id
    }

    pub fn replica_id(&self) -> [u8; 16] {
        self.superblock.replica_id
    }

    pub fn disk_id(&self) -> &str {
        &self.superblock.disk_id
    }

    pub fn btree_window(&self) -> (u64, u64) {
        (
            self.layout.btree_region.offset,
            self.layout.btree_region.len,
        )
    }

    pub fn ring_wal(&self, lane: RingLane) -> &Arc<RingWal> {
        &self.lanes[lane as usize]
    }

    pub fn slab_region(&self) -> &Arc<BlockSlabRegion> {
        &self.slab_region
    }

    pub(crate) fn file(&self) -> &Arc<IoFile> {
        &self.file
    }
}

/// The superblock of a container that still has its formatted capacity. Only reads.
pub(crate) fn read_superblock_for(
    file: &IoFile,
    observed_capacity: u64,
) -> Result<BlockSuperblock> {
    let superblock = read_best_superblock(file)?;
    if observed_capacity < superblock.capacity {
        return Err(Error::Corruption(
            "block container device shrank below formatted capacity".into(),
        ));
    }
    superblock.layout()?;
    Ok(superblock)
}

/// A store identity that no other format or volatile store will receive.
pub fn mint_store_id() -> Result<StoreId> {
    let mut id = [0u8; 16];
    getrandom::fill(&mut id).map_err(Error::backend)?;
    let id = StoreId(id);
    id.validate()?;
    Ok(id)
}

fn read_best_superblock(file: &IoFile) -> Result<BlockSuperblock> {
    let mut s0 = [0u8; PAGE_BYTES];
    let mut s1 = [0u8; PAGE_BYTES];
    file.read_exact_at(&mut s0, 0)?;
    file.read_exact_at(&mut s1, PAGE_BYTES as u64)?;
    [BlockSuperblock::decode(&s0), BlockSuperblock::decode(&s1)]
        .into_iter()
        .flatten()
        .max_by_key(|sb| sb.generation)
        .ok_or_else(|| Error::Corruption("no valid block container superblock found".into()))
}
