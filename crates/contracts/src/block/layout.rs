use super::{MAX_BLOCK_IO_BYTES, MAX_STRIPE_LANES, SECTOR_BYTES, VolumeId, checked_end};
use crate::routing::ShardId;
use model::{Error, Result};

/// A fixed, volume-qualified layout. Physical owners belong to the active routing map.
pub struct VolumeLayout {
    volume: VolumeId,
    size: u64,
    stripe_bytes: u64,
    stripe_shift: u32,
    lane_shift: u32,
    shards: Box<[ShardId]>,
}

/// Compact bytes owned by one lane of a striped volume, including the final partial stripe.
pub fn stripe_lane_bytes(size: u64, stripe_bytes: u64, lanes: usize, lane: usize) -> Option<u64> {
    if stripe_bytes == 0 || lane >= lanes {
        return None;
    }
    let stripes = size / stripe_bytes;
    let lanes = lanes as u64;
    let complete = stripes / lanes * stripe_bytes;
    let extra = match (lane as u64).cmp(&(stripes % lanes)) {
        std::cmp::Ordering::Less => stripe_bytes,
        std::cmp::Ordering::Equal => size % stripe_bytes,
        std::cmp::Ordering::Greater => 0,
    };
    Some(complete + extra)
}

impl VolumeLayout {
    pub fn new(
        volume: VolumeId,
        size: u64,
        stripe_bytes: u64,
        shards: Vec<ShardId>,
    ) -> Result<Self> {
        volume.validate()?;
        if !stripe_bytes.is_power_of_two()
            || stripe_bytes < SECTOR_BYTES as u64
            || !size.is_multiple_of(SECTOR_BYTES as u64)
            || size / stripe_bytes < 2
        {
            return Err(Error::InvalidArgument(
                "invalid striped block geometry".into(),
            ));
        }
        if !(2..=MAX_STRIPE_LANES).contains(&shards.len()) || !shards.len().is_power_of_two() {
            return Err(Error::InvalidArgument(
                "invalid block stripe lane count".into(),
            ));
        }
        for (lane, shard) in shards.iter().enumerate() {
            if shards[..lane].contains(shard) {
                return Err(Error::InvalidArgument(
                    "block stripe lanes must use distinct shards".into(),
                ));
            }
        }
        Ok(Self {
            volume,
            size,
            stripe_bytes,
            stripe_shift: stripe_bytes.trailing_zeros(),
            lane_shift: shards.len().trailing_zeros(),
            shards: shards.into_boxed_slice(),
        })
    }

    pub fn volume(&self) -> VolumeId {
        self.volume
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn stripe_bytes(&self) -> u64 {
        self.stripe_bytes
    }

    pub fn shards(&self) -> &[ShardId] {
        &self.shards
    }

    pub fn active_shards(&self) -> &[ShardId] {
        let used = self
            .size
            .div_ceil(self.stripe_bytes)
            .min(self.shards.len() as u64);
        &self.shards[..used as usize]
    }

    /// The reservation to provision at this shard. Zero means an inactive lane.
    pub fn shard_bytes(&self, shard: ShardId) -> Option<u64> {
        let lane = self
            .shards
            .iter()
            .position(|candidate| *candidate == shard)?;
        stripe_lane_bytes(self.size, self.stripe_bytes, self.shards.len(), lane)
    }

    /// Split at stripe and I/O bounds without allocating a segment list.
    pub fn segments(&self, offset: u64, bytes: usize) -> Result<Segments<'_>> {
        self.segments_with_limit(offset, bytes, MAX_BLOCK_IO_BYTES)
    }

    pub fn segments_with_limit(
        &self,
        offset: u64,
        bytes: usize,
        max_io_bytes: usize,
    ) -> Result<Segments<'_>> {
        let end = checked_end(self.size, offset, bytes)?;
        if max_io_bytes == 0
            || max_io_bytes > MAX_BLOCK_IO_BYTES
            || !max_io_bytes.is_multiple_of(SECTOR_BYTES)
        {
            return Err(Error::InvalidArgument(
                "invalid block transfer limit".into(),
            ));
        }
        Ok(Segments {
            layout: self,
            next: offset,
            end,
            buffer_offset: 0,
            max_io_bytes: max_io_bytes as u64,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockSpan {
    pub shard: ShardId,
    pub offset: u64,
    pub len: usize,
    pub buffer_offset: usize,
}

pub struct Segments<'a> {
    layout: &'a VolumeLayout,
    next: u64,
    end: u64,
    buffer_offset: usize,
    max_io_bytes: u64,
}

impl Iterator for Segments<'_> {
    type Item = BlockSpan;

    fn next(&mut self) -> Option<BlockSpan> {
        if self.next == self.end {
            return None;
        }
        let layout = self.layout;
        let stripe = self.next >> layout.stripe_shift;
        let within_stripe = self.next & (layout.stripe_bytes - 1);
        let lane = (stripe & (layout.shards.len() - 1) as u64) as usize;
        let len = (self.end - self.next)
            .min(layout.stripe_bytes - within_stripe)
            .min(self.max_io_bytes) as usize;
        let span = BlockSpan {
            shard: layout.shards[lane],
            offset: ((stripe >> layout.lane_shift) << layout.stripe_shift) | within_stripe,
            len,
            buffer_offset: self.buffer_offset,
        };
        self.next += len as u64;
        self.buffer_offset += len;
        Some(span)
    }
}

