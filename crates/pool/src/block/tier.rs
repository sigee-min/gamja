//! Immutable aligned cold frames stored in `SlabFabric` via [`contracts::slab::SlabPort`].
//! A sector's own key is the only authoritative selector: raw bytes, a frame reference, or a hole.

#[path = "tier_heat.rs"]
mod heat;
#[path = "tier_sweep.rs"]
mod sweep;

use sweep::Sweep;
pub use sweep::{ColdConfig, ColdStats};

use super::{SECTOR_BYTES, Scope};
use arc_swap::ArcSwap;
use bytes::Bytes;
use contracts::slab::{ExtentPtr, SlabPort};
use model::{CachePadded, Error, Result};
use std::sync::Arc;
use volume::Snapshot;
#[cfg(test)]
use volume::Store;

#[cfg(test)]
pub(crate) fn test_slab_port_for_store(store: &Store) -> Arc<dyn SlabPort> {
    Arc::new(
        replication::slab::SlabFabric::open_embedded_container(store.block_container(), None)
            .expect("embedded test SlabFabric must open"),
    )
}

pub(super) struct Runtime {
    heat: heat::Heat,
    stats: CachePadded<ArcSwap<ColdStats>>,
    sweep: CachePadded<parking_lot::Mutex<Sweep>>,
}

impl Runtime {
    pub(super) fn new(owner: &super::NativeBlockShard, config: ColdConfig) -> Result<Self> {
        let sweep = Sweep::new(owner, config)?;
        let initial_stats = sweep.stats;
        Ok(Self {
            heat: heat::Heat::new(&owner.store, config.idle_seconds(), config.is_adaptive())?,
            stats: CachePadded::new(ArcSwap::from_pointee(initial_stats)),
            sweep: CachePadded::new(parking_lot::Mutex::new(sweep)),
        })
    }

    pub(super) fn access(&self, volume: contracts::block::VolumeId, offset: u64, bytes: usize) {
        self.heat.access(volume, offset, bytes);
    }

    pub(super) fn read_access(
        &self,
        volume: contracts::block::VolumeId,
        offset: u64,
        bytes: usize,
    ) {
        self.heat.access(volume, offset, bytes);
        self.heat.read(volume, offset, bytes);
    }

    pub(super) fn step(&self, owner: &super::NativeBlockShard) -> Result<()> {
        let mut sweep = self
            .sweep
            .try_lock()
            .ok_or_else(|| Error::ResourceExhausted("Cold Block sweep is busy".into()))?;
        let before = sweep.stats;
        let result = sweep.step(owner, &self.heat);
        if sweep.stats != before {
            self.stats.store(Arc::new(sweep.stats));
        }
        result
    }

    pub(super) fn stats(&self) -> Option<ColdStats> {
        Some(**self.stats.load())
    }
}

pub const SCAN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

pub(super) const FRAME_FLAG: u64 = 1 << 63;

/// Decode a cold block frame [`ExtentPtr`] from a `(key, value)` entry under `block::approval::ROOT_PREFIX`,
/// returning `Ok(None)` for hot inline sectors or non-frame keys.
pub(crate) fn decode_cold_frame_ptr(key: &[u8], value: &[u8]) -> Result<Option<ExtentPtr>> {
    if key.len() != super::SECTOR_KEY_BYTES || !key.starts_with(super::approval::ROOT_PREFIX) {
        return Ok(None);
    }
    let idx = model::binary::read_u64_be(&key[super::SCOPE_BYTES..])?;
    if idx & FRAME_FLAG == 0 {
        return Ok(None);
    }
    ExtentPtr::decode(value).map(Some)
}

pub(super) fn supported_size(bytes: usize) -> bool {
    matches!(bytes, 4096 | 16384 | 65536)
}

/// Request context for reading a cold frame sector without exceeding clippy argument limits.
pub(super) struct SectorRead<'a> {
    pub(super) slab: &'a dyn SlabPort,
    pub(super) scope: &'a Scope,
    pub(super) index: u64,
    pub(super) limit: u64,
}

/// One cached decoded frame per read or migration stream. Hot reads never allocate
/// Zstd scratch buffers and sequential reads inside a cold frame reuse the cached `Bytes`.
#[derive(Default)]
pub(super) struct ReadFrames {
    cached: Option<CachedFrame>,
}

struct CachedFrame {
    start: u64,
    bytes: Bytes,
}

impl ReadFrames {
    pub(super) fn sector(
        &mut self,
        view: &Snapshot,
        req: SectorRead<'_>,
        value: &[u8],
        output: &mut [u8],
    ) -> Result<()> {
        self.sector_with(view, req, value, output, |key| {
            Ok(view.get(key)?.map(|v| v.as_ref().to_vec()))
        })
    }

    pub(super) fn sector_with(
        &mut self,
        view: &Snapshot,
        req: SectorRead<'_>,
        value: &[u8],
        output: &mut [u8],
        lookup_frame: impl FnOnce(&[u8]) -> Result<Option<Vec<u8>>>,
    ) -> Result<()> {
        if value.len() == SECTOR_BYTES {
            output.copy_from_slice(value);
            return Ok(());
        }
        if let Some(reference) = super::approval::ApprovedSector::decode(value)? {
            return reference.read(view, output);
        }
        let start = u64::from_be_bytes(value.try_into().map_err(|_| corrupt())?);
        if start >= req.limit || start > req.index {
            return Err(corrupt());
        }
        let cached = if self
            .cached
            .as_ref()
            .is_some_and(|frame| frame.start == start)
        {
            self.cached.as_ref()
        } else {
            let frame_key = req.scope.sector(FRAME_FLAG | start);
            let frame = lookup_frame(&frame_key)?.ok_or_else(corrupt)?;
            let ptr = ExtentPtr::decode(&frame).map_err(|_| corrupt())?;
            let frame_bytes = ptr.raw_len as usize;
            if !supported_size(frame_bytes) {
                return Err(corrupt());
            }
            let sectors = (frame_bytes / SECTOR_BYTES) as u64;
            if !start.is_multiple_of(sectors) || sectors > req.limit - start {
                return Err(corrupt());
            }
            let bytes = req.slab.get(&ptr)?;
            if bytes.len() != frame_bytes {
                return Err(corrupt());
            }
            self.cached = Some(CachedFrame { start, bytes });
            self.cached.as_ref()
        };
        let cached = cached.ok_or_else(corrupt)?;
        let off = usize::try_from(req.index - start)
            .ok()
            .filter(|idx| *idx < cached.bytes.len() / SECTOR_BYTES)
            .ok_or_else(corrupt)?
            * SECTOR_BYTES;
        output.copy_from_slice(&cached.bytes[off..off + SECTOR_BYTES]);
        Ok(())
    }
}

pub(super) fn is_reference(value: Option<&volume::Value>, start: u64) -> bool {
    value.is_some_and(|value| value.as_ref() == start.to_be_bytes())
}

pub(super) fn corrupt() -> Error {
    Error::Corruption("invalid Cold Block frame or sector reference".into())
}
