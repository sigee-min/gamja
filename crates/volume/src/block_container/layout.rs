//! Self-contained 4-region block container layout and dual-slot superblock codec.
#![forbid(unsafe_code)]

use crate::{Error, PAGE_BYTES, Result, SEGMENT_BYTES};
use model::binary::{
    BLAKE3_TRAILER_LEN, BinaryReader, BinaryWriter, Magic, checked_u16_len, read_u32_be,
    seal_blake3_frame, verify_blake3_frame,
};

pub const MIN_CONTAINER_CAPACITY: u64 = 16 * 1024 * 1024;
pub const REGION1_BYTES: u64 = SLAB_INDEX_OFFSET + SLAB_INDEX_REGION_BYTES;
pub const SUPERBLOCK_SLOT_BYTES: u64 = PAGE_BYTES as u64;
pub const SLAB_INDEX_OFFSET: u64 = 2 * SUPERBLOCK_SLOT_BYTES;
pub const SLAB_INDEX_SLOT_BYTES: u64 = 52 * 1024;
pub const SLAB_INDEX_REGION_BYTES: u64 = 2 * SLAB_INDEX_SLOT_BYTES;
pub const MAX_DISK_ID_BYTES: usize = 128;

const SUPERBLOCK_VERSION: u32 = 1;
const MIN_SLAB_SLOT_BYTES: u64 = 64 * 1024;
const SMALL_SLAB_SLOT_BYTES: u64 = 1024 * 1024;
const MEDIUM_SLAB_SLOT_BYTES: u64 = 4 * 1024 * 1024;
const MEDIUM_DEVICE_BYTES: u64 = 64 * 1024 * 1024;
const LARGE_DEVICE_BYTES: u64 = 256 * 1024 * 1024;
const GIB_BYTES: u64 = 1024 * 1024 * 1024;
const MIN_BTREE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BTREE_BYTES: u64 = 8 * 1024 * 1024 * 1024 * 1024;
const SMALL_RING_BYTES: u64 = 512 * 1024;
const SMALL_APPROVAL_LANE_BYTES: u64 = 1280 * 1024;
const MEDIUM_WAL_LANE_BYTES: u64 = 8 * 1024 * 1024;
const LARGE_WAL_LANE_BYTES: u64 = 16 * 1024 * 1024;

/// Byte range `[offset, offset + len)` within a block container (always 4 KiB-aligned).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionBounds {
    pub offset: u64,
    pub len: u64,
}

impl RegionBounds {
    pub const fn end(self) -> u64 {
        self.offset.saturating_add(self.len)
    }

    pub const fn is_page_aligned(self) -> bool {
        self.len > 0
            && self.offset.is_multiple_of(PAGE_BYTES as u64)
            && self.len.is_multiple_of(PAGE_BYTES as u64)
    }

    pub fn checked_end(self) -> Result<u64> {
        self.offset
            .checked_add(self.len)
            .ok_or_else(|| Error::Corruption("region bounds overflow".into()))
    }
}

/// Fixed Region 2 circular WAL lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(usize)]
pub enum RingLane {
    OverlayWal = 0,
    ApprovalLane0 = 1,
    ApprovalLane1 = 2,
    MetaWal = 3,
}

impl RingLane {
    pub const ALL: [Self; 4] = [
        Self::OverlayWal,
        Self::ApprovalLane0,
        Self::ApprovalLane1,
        Self::MetaWal,
    ];
}

/// Input parameters for [`compute_layout`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockLayoutConfig {
    pub capacity: u64,
    pub slab_slot_bytes: Option<u64>,
}

impl BlockLayoutConfig {
    pub fn compute(self) -> Result<BlockLayout> {
        compute_layout(self.capacity, self.slab_slot_bytes)
    }
}

/// Exact 4-region geometry derived from device capacity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockLayout {
    pub capacity: u64,
    pub slab_slot_bytes: u64,
    pub superblock_slots: [RegionBounds; 2],
    pub slab_index_region: RegionBounds,
    pub wal_region: RegionBounds,
    pub wal_lanes: [RegionBounds; 4],
    pub btree_region: RegionBounds,
    pub slab_region: RegionBounds,
    pub slab_slot_count: u64,
}

impl BlockLayout {
    pub const fn lane_bounds(&self, lane: RingLane) -> RegionBounds {
        self.wal_lanes[lane as usize]
    }
}

/// Compute the self-contained 4-region layout for a raw device or sparse image of `capacity` bytes.
pub fn compute_layout(capacity: u64, slab_slot_bytes: Option<u64>) -> Result<BlockLayout> {
    if capacity < MIN_CONTAINER_CAPACITY || !capacity.is_multiple_of(PAGE_BYTES as u64) {
        return Err(Error::InvalidArgument(
            "block container requires 4 KiB-aligned capacity of at least 16 MiB".into(),
        ));
    }

    let slot_bytes = match slab_slot_bytes {
        Some(explicit) => {
            if explicit < MIN_SLAB_SLOT_BYTES
                || !explicit.is_multiple_of(PAGE_BYTES as u64)
                || explicit > capacity
            {
                return Err(Error::InvalidArgument(
                    "slab_slot_bytes must be 4 KiB-aligned, >= 64 KiB, and <= capacity".into(),
                ));
            }
            explicit
        }
        None if capacity >= LARGE_DEVICE_BYTES => SEGMENT_BYTES,
        None if capacity >= 32 * 1024 * 1024 => MEDIUM_SLAB_SLOT_BYTES,
        None => SMALL_SLAB_SLOT_BYTES,
    };

    let superblock_slots = [
        RegionBounds {
            offset: 0,
            len: SUPERBLOCK_SLOT_BYTES,
        },
        RegionBounds {
            offset: SUPERBLOCK_SLOT_BYTES,
            len: SUPERBLOCK_SLOT_BYTES,
        },
    ];
    let slab_index_region = RegionBounds {
        offset: SLAB_INDEX_OFFSET,
        len: SLAB_INDEX_REGION_BYTES,
    };
    debug_assert_eq!(slab_index_region.end(), REGION1_BYTES);

    let lane_sizes = if capacity >= GIB_BYTES {
        [LARGE_WAL_LANE_BYTES; 4]
    } else if capacity >= LARGE_DEVICE_BYTES {
        [MEDIUM_WAL_LANE_BYTES; 4]
    } else if capacity >= MEDIUM_DEVICE_BYTES {
        [
            8 * SMALL_RING_BYTES,
            8 * SMALL_RING_BYTES,
            8 * SMALL_RING_BYTES,
            SMALL_RING_BYTES,
        ]
    } else if capacity >= 32 * 1024 * 1024 {
        [
            4 * SMALL_RING_BYTES,
            SMALL_APPROVAL_LANE_BYTES,
            SMALL_APPROVAL_LANE_BYTES,
            SMALL_RING_BYTES,
        ]
    } else {
        [
            SMALL_RING_BYTES,
            SMALL_APPROVAL_LANE_BYTES,
            SMALL_APPROVAL_LANE_BYTES,
            SMALL_RING_BYTES,
        ]
    };

    let mut cursor = REGION1_BYTES;
    let mut wal_lanes = [RegionBounds { offset: 0, len: 0 }; 4];
    for (idx, len) in lane_sizes.into_iter().enumerate() {
        wal_lanes[idx] = RegionBounds {
            offset: cursor,
            len,
        };
        cursor += len;
    }
    let wal_region = RegionBounds {
        offset: REGION1_BYTES,
        len: cursor - REGION1_BYTES,
    };

    let btree_offset = wal_region.end();
    let target_btree = if capacity >= GIB_BYTES {
        (capacity / 8).clamp(MIN_BTREE_BYTES, MAX_BTREE_BYTES)
    } else if capacity > LARGE_DEVICE_BYTES {
        (capacity / 2).clamp(MIN_BTREE_BYTES, MAX_BTREE_BYTES)
    } else if capacity >= LARGE_DEVICE_BYTES {
        (capacity / 8).clamp(MIN_BTREE_BYTES, MAX_BTREE_BYTES)
    } else if capacity >= 128 * 1024 * 1024 {
        (capacity - btree_offset - 16 * 1024 * 1024).clamp(MIN_BTREE_BYTES, MAX_BTREE_BYTES)
    } else if capacity >= 32 * 1024 * 1024 {
        (capacity / 2).clamp(MIN_BTREE_BYTES, MAX_BTREE_BYTES)
    } else {
        (capacity / 4).clamp(MIN_BTREE_BYTES, MAX_BTREE_BYTES)
    };
    let r4_offset = if capacity >= LARGE_DEVICE_BYTES {
        let min_end = btree_offset + MIN_BTREE_BYTES;
        let min_r4 = min_end.next_multiple_of(SEGMENT_BYTES);
        let max_r4 = capacity
            .checked_sub(slot_bytes)
            .ok_or_else(|| Error::InvalidArgument("capacity too small for slab region".into()))?
            / SEGMENT_BYTES
            * SEGMENT_BYTES;
        if min_r4 > max_r4 {
            return Err(Error::InvalidArgument(
                "capacity too small for 64 MiB-aligned slab region".into(),
            ));
        }
        let raw_end = btree_offset.saturating_add(target_btree);
        let rounded = ((raw_end.saturating_add(SEGMENT_BYTES / 2)) / SEGMENT_BYTES) * SEGMENT_BYTES;
        rounded.clamp(min_r4, max_r4)
    } else {
        let btree_len = (target_btree / PAGE_BYTES as u64) * PAGE_BYTES as u64;
        btree_offset + btree_len
    };

    if r4_offset <= btree_offset || r4_offset >= capacity {
        return Err(Error::InvalidArgument(
            "insufficient capacity for B+Tree and slab regions".into(),
        ));
    }
    let raw_btree_len = r4_offset - btree_offset;
    let btree_len = if raw_btree_len >= crate::format::DATA_START + 4 * SEGMENT_BYTES {
        let full_segments = (raw_btree_len - crate::format::DATA_START) / SEGMENT_BYTES;
        crate::format::DATA_START + full_segments * SEGMENT_BYTES
    } else {
        raw_btree_len
    };
    let btree_region = RegionBounds {
        offset: btree_offset,
        len: btree_len,
    };
    let slab_region = RegionBounds {
        offset: r4_offset,
        len: capacity - r4_offset,
    };
    let slab_slot_count = slab_region.len / slot_bytes;
    if slab_slot_count == 0 {
        return Err(Error::InvalidArgument(
            "block container capacity leaves zero slab slots".into(),
        ));
    }

    Ok(BlockLayout {
        capacity,
        slab_slot_bytes: slot_bytes,
        superblock_slots,
        slab_index_region,
        wal_region,
        wal_lanes,
        btree_region,
        slab_region,
        slab_slot_count,
    })
}

/// Dual-slot BLAKE3-sealed Region 1 superblock (`Magic::VolumeBlockSuperblock`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockSuperblock {
    pub generation: u64,
    /// Minted when this store was formatted; see [`contracts::slab::StoreId`].
    pub store_id: [u8; 16],
    pub pool_id: [u8; 16],
    pub replica_id: [u8; 16],
    pub disk_id: String,
    pub capacity: u64,
    pub slab_slot_bytes: u64,
    pub wal_region: RegionBounds,
    pub btree_region: RegionBounds,
    pub slab_region: RegionBounds,
    pub slab_index_region: RegionBounds,
}

impl BlockSuperblock {
    pub fn validate(&self) -> Result<()> {
        if self.generation == 0
            || self.store_id == [0; 16]
            || self.pool_id == [0; 16]
            || self.replica_id == [0; 16]
        {
            return Err(Error::Corruption(
                "invalid block superblock identity or generation".into(),
            ));
        }
        if self.disk_id.is_empty() || self.disk_id.len() > MAX_DISK_ID_BYTES {
            return Err(Error::Corruption("invalid block superblock disk_id".into()));
        }
        if self.capacity < MIN_CONTAINER_CAPACITY
            || !self.capacity.is_multiple_of(PAGE_BYTES as u64)
        {
            return Err(Error::Corruption(
                "invalid block superblock capacity".into(),
            ));
        }
        if self.slab_slot_bytes < MIN_SLAB_SLOT_BYTES
            || !self.slab_slot_bytes.is_multiple_of(PAGE_BYTES as u64)
            || self.slab_region.len < self.slab_slot_bytes
        {
            return Err(Error::Corruption(
                "invalid block superblock slab slot size".into(),
            ));
        }
        for r in [
            self.slab_index_region,
            self.wal_region,
            self.btree_region,
            self.slab_region,
        ] {
            if !r.is_page_aligned() || r.checked_end()? > self.capacity {
                return Err(Error::Corruption(
                    "invalid block superblock region bounds".into(),
                ));
            }
        }
        if self.slab_index_region.offset < SLAB_INDEX_OFFSET
            || self.slab_index_region.end() > self.wal_region.offset
            || self.wal_region.end() > self.btree_region.offset
            || self.btree_region.end() > self.slab_region.offset
        {
            return Err(Error::Corruption(
                "overlapping or out-of-order block container regions".into(),
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate().map_err(|e| match e {
            Error::Corruption(msg) => Error::InvalidArgument(msg),
            other => other,
        })?;
        let mut w = BinaryWriter::with_capacity(PAGE_BYTES - BLAKE3_TRAILER_LEN);
        w.write_u32_be(SUPERBLOCK_VERSION);
        w.write_u64_be(self.generation);
        w.write_bytes(&self.store_id);
        w.write_bytes(&self.pool_id);
        w.write_bytes(&self.replica_id);
        let disk_bytes = self.disk_id.as_bytes();
        w.write_u16_be(checked_u16_len(disk_bytes.len(), "block_disk_id")?);
        w.write_bytes(disk_bytes);
        w.write_u64_be(self.capacity);
        w.write_u64_be(self.slab_slot_bytes);
        for r in [
            self.wal_region,
            self.btree_region,
            self.slab_region,
            self.slab_index_region,
        ] {
            w.write_u64_be(r.offset);
            w.write_u64_be(r.len);
        }
        let body_cap = PAGE_BYTES - Magic::VolumeBlockSuperblock.len() - BLAKE3_TRAILER_LEN;
        if w.len() > body_cap {
            return Err(Error::InvalidArgument(
                "block superblock exceeds 4 KiB slot".into(),
            ));
        }
        w.as_mut_vec().resize(body_cap, 0);
        Ok(seal_blake3_frame(
            Magic::VolumeBlockSuperblock.as_bytes(),
            w.as_bytes(),
        ))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PAGE_BYTES {
            return Err(Error::Corruption(
                "block superblock must be exactly 4 KiB".into(),
            ));
        }
        let body = verify_blake3_frame(bytes, Magic::VolumeBlockSuperblock.as_bytes(), 120)?;
        let mut r = BinaryReader::new(body, "block superblock");
        if read_u32_be(r.read_slice(4)?)? != SUPERBLOCK_VERSION {
            return Err(Error::Corruption(
                "unsupported block superblock version".into(),
            ));
        }
        let generation = r.read_u64_be()?;
        let store_id: [u8; 16] = r.read_bytes()?;
        let pool_id: [u8; 16] = r.read_bytes()?;
        let replica_id: [u8; 16] = r.read_bytes()?;
        let disk_len = r.read_u16_be()? as usize;
        if disk_len == 0 || disk_len > MAX_DISK_ID_BYTES {
            return Err(Error::Corruption(
                "invalid block superblock disk_id length".into(),
            ));
        }
        let disk_raw = r.read_slice(disk_len)?;
        let disk_id = std::str::from_utf8(disk_raw)
            .map_err(|_| Error::Corruption("non-UTF8 block superblock disk_id".into()))?
            .to_owned();
        let capacity = r.read_u64_be()?;
        let slab_slot_bytes = r.read_u64_be()?;
        let mut read_region = || -> Result<RegionBounds> {
            Ok(RegionBounds {
                offset: r.read_u64_be()?,
                len: r.read_u64_be()?,
            })
        };
        let wal_region = read_region()?;
        let btree_region = read_region()?;
        let slab_region = read_region()?;
        let slab_index_region = read_region()?;
        if r.remaining().iter().any(|&b| b != 0) {
            return Err(Error::Corruption(
                "nonzero reserved padding in block superblock".into(),
            ));
        }
        let sb = Self {
            generation,
            store_id,
            pool_id,
            replica_id,
            disk_id,
            capacity,
            slab_slot_bytes,
            wal_region,
            btree_region,
            slab_region,
            slab_index_region,
        };
        sb.validate()?;
        Ok(sb)
    }

    pub fn layout(&self) -> Result<BlockLayout> {
        let mut layout = compute_layout(self.capacity, Some(self.slab_slot_bytes))?;
        layout.wal_region = self.wal_region;
        layout.btree_region = self.btree_region;
        layout.slab_region = self.slab_region;
        layout.slab_index_region = self.slab_index_region;
        layout.slab_slot_count = self.slab_region.len / self.slab_slot_bytes;
        Ok(layout)
    }
}
