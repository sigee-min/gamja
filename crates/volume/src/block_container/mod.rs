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
        let superblock = read_best_superblock(&file)?;
        if observed_capacity < superblock.capacity {
            return Err(Error::Corruption(
                "block container device shrank below formatted capacity".into(),
            ));
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_container_format_open_and_probe_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("container.img");
        let params = BlockContainerFormat {
            pool_id: [0xAA; 16],
            replica_id: [0xBB; 16],
            disk_id: "disk-00".into(),
            slab_slot_bytes: None,
        };
        let container = BlockContainer::format_file(&path, 32 << 20, params)?;
        let (btree_off, btree_len) = container.btree_window();
        assert!(btree_off >= REGION1_BYTES && btree_len >= 4 << 20);
        let seq = container
            .ring_wal(RingLane::OverlayWal)
            .append_frame(b"overlay-entry")?;
        assert_eq!(seq, 1);
        let off = container
            .slab_region()
            .append_stripe(1, 0, b"seg", b"str", b"payload")?;
        drop(container);

        let probed = BlockContainer::probe_superblock(&path)?.expect("superblock present");
        assert_eq!(probed.disk_id, "disk-00");
        assert_eq!(probed.pool_id, [0xAA; 16]);

        let reopened = BlockContainer::open(&path)?;
        assert_eq!(
            reopened.ring_wal(RingLane::OverlayWal).replay()?,
            vec![(1, b"overlay-entry".to_vec())]
        );
        assert_eq!(reopened.slab_region().read_range(1, 0, off, 7)?, b"payload");
        Ok(())
    }

    #[test]
    fn io_file_window_translates_and_enforces_bounds_fail_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("windowed.img");
        let raw = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)?;
        raw.set_len(64 * 1024)?;
        let base = Arc::new(IoFile::new(raw));
        let windowed = base.with_window(8192, 16384)?;
        windowed.write_all_at(b"inside", 4096)?;
        let mut buf = [0u8; 6];
        windowed.read_exact_at(&mut buf, 4096)?;
        assert_eq!(&buf, b"inside");

        // Physical verification at base_offset + 4096 = 12288.
        let mut phys = [0u8; 6];
        base.read_exact_at(&mut phys, 8192 + 4096)?;
        assert_eq!(&phys, b"inside");

        // Fail-closed outside window bounds.
        assert!(windowed.write_all_at(b"overflow", 16380).is_err());
        let mut oob = [0u8; 8];
        assert!(windowed.read_exact_at(&mut oob, 16380).is_err());
        Ok(())
    }

    #[test]
    fn self_contained_store_and_embedded_wal_recover_without_sidecars() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("self-contained.img");
        let group = crate::device::Group::create_self_contained_image(&img, 16 << 20)?;
        assert_eq!(group.block_container().superblock().capacity, 16 << 20);
        let store = crate::transaction::Store::new(group, crate::budget::Limits::default())?;
        store.put_kv(b"k1", b"v1")?;
        drop(store);

        // Verify zero sidecar `.overlay.wal` files were created.
        for entry in std::fs::read_dir(dir.path())? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(!name.ends_with(".wal"), "unexpected sidecar file {name}");
        }

        let reopened = crate::device::Group::open(&[img])?;
        assert_eq!(reopened.block_container().superblock().capacity, 16 << 20);
        let reopened_store =
            crate::transaction::Store::new(reopened, crate::budget::Limits::default())?;
        assert_eq!(
            reopened_store.get(b"k1")?.as_deref(),
            Some(b"v1".as_slice())
        );
        Ok(())
    }

    #[test]
    fn embedded_journal_pair_commits_and_reopens() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join("journal-container.img");
        let group = crate::device::Group::create_self_contained_image(&img, 16 << 20)?;
        let container = Arc::clone(group.block_container());
        let store = Arc::new(crate::transaction::Store::new(
            group,
            crate::budget::Limits::default(),
        )?);
        let backings = store
            .stable_backing_ids()?
            .expect("image store has stable backing id");
        store.approve_backings(&backings)?;
        let [s0, s1] = crate::journal::Shard::create_embedded_pair_with_binding(
            &container,
            Arc::clone(&store),
            [0, 1],
            |tx, _| {
                tx.put(b"bound", b"ok")?;
                Ok(())
            },
        )?;
        assert_eq!(store.get(b"bound")?.as_deref(), Some(b"ok".as_slice()));
        drop((s0, s1, store, container));

        let reopened = crate::device::Group::open(&[img])?;
        let reopened_container = Arc::clone(reopened.block_container());
        let reopened_store = Arc::new(crate::transaction::Store::new(
            reopened,
            crate::budget::Limits::default(),
        )?);
        let reopened_backings = reopened_store
            .stable_backing_ids()?
            .expect("reopened image store has stable backing id");
        reopened_store.approve_backings(&reopened_backings)?;
        let r0 = crate::journal::Shard::open_embedded(
            &reopened_container,
            Arc::clone(&reopened_store),
            0,
            false,
        )?;
        let r1 =
            crate::journal::Shard::open_embedded(&reopened_container, reopened_store, 1, false)?;
        r0.healthy()?;
        r1.healthy()?;
        Ok(())
    }
}
