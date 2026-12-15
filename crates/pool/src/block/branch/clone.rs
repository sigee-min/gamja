#![forbid(unsafe_code)]
//! Zero-copy COW block branch clone, open, overlay read/write/discard, diff, merge, and delete.

use crate::{
    block::{
        NativeBlockShard,
        format::{Scope, Status, load},
        max_io_bytes_for, tier,
    },
    branch::{BranchOverlayView, BranchStore},
};
use contracts::{
    block::{SECTOR_BYTES, VolumeId, checked_end},
    branch::{AsOfPoint, BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
    routing::ShardId,
    table::decision::{BranchPhase, BranchReservation, BranchWriterPort},
};
use model::{Error, Result};
use std::sync::Arc;

/// Isolated zero-copy COW branch view over a block [`VolumeId`] on a [`NativeBlockShard`].
#[derive(Clone)]
pub struct BlockBranchVolume {
    branch_store: BranchStore,
    slab: Arc<dyn contracts::slab::SlabPort>,
    shard: ShardId,
    volume: VolumeId,
    branch_id: BranchId,
    bytes: u64,
    base_generation: u64,
    overlay: BranchOverlayView,
    reservation: Option<(Arc<dyn BranchWriterPort>, BranchReservation)>,
}

/// Create an O(1) zero-copy COW branch clone of `source_volume` without copying sectors,
/// committing branch metadata through `branch_store`'s [`contracts::storage::KvDurabilityPort`].
pub fn clone_volume_cow_branch(
    branch_store: BranchStore,
    shard: ShardId,
    source_volume: VolumeId,
    branch_id: BranchId,
    as_of: Option<AsOfPoint>,
    slab: Arc<dyn contracts::slab::SlabPort>,
) -> Result<BlockBranchVolume> {
    let writer = branch_store.frame_format_source().mounted_writer()?;
    BlockBranchVolume::clone_routed(
        branch_store,
        shard,
        source_volume,
        branch_id,
        as_of,
        slab,
        writer,
    )
}

impl BlockBranchVolume {
    pub fn clone_routed(
        branch_store: BranchStore,
        shard: ShardId,
        source_volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
        slab: Arc<dyn contracts::slab::SlabPort>,
        writer: Option<Arc<dyn BranchWriterPort>>,
    ) -> Result<Self> {
        let req = CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Volume(model::hex::encode(&source_volume.0)),
            as_of,
            owner: None,
        };
        let hold = writer
            .as_ref()
            .map(|port| {
                port.reserve_install(&req, branch_store.store().id(), &shard.0.to_be_bytes())
            })
            .transpose()?
            .flatten();
        branch_store.bridge().before_write(0)?;
        let store = branch_store.store();
        let volume_locks = crate::block::volume_locks_for_store(store.id());
        let _volume_guard = volume_locks.write(source_volume);
        let scope = Scope::new(shard, source_volume)?;
        let snap = store.snapshot()?;
        let state = load(snap.get(scope.key())?)?;
        if !matches!(state.status, Status::Detached | Status::Attached) {
            return Err(Error::Conflict(
                "cannot clone staging, retired, or relocating block volume".into(),
            ));
        }
        drop(snap);

        let branch_ref = branch_store.create_routed_branch(&req, None, hold.as_ref(), || Ok(()))?;
        drop(_volume_guard);
        let reservation = writer.zip(hold);
        if let Some((port, install)) = &reservation {
            install
                .successor(BranchPhase::Live)?
                .publish(port.as_ref(), Some(install))?;
        }
        let overlay = branch_store.open_view(&branch_id, as_of)?;
        Ok(BlockBranchVolume {
            branch_store,
            slab,
            shard,
            volume: source_volume,
            branch_id,
            bytes: state.bytes,
            base_generation: branch_ref.base_generation,
            overlay,
            reservation,
        })
    }
}
/// Open an existing COW block branch volume after creation or reopen, wiring overlay and
/// lifecycle mutations through `branch_store`'s [`contracts::storage::KvDurabilityPort`].
pub fn open_volume_cow_branch(
    branch_store: BranchStore,
    shard: ShardId,
    volume: VolumeId,
    branch_id: BranchId,
    as_of: Option<AsOfPoint>,
    slab: Arc<dyn contracts::slab::SlabPort>,
) -> Result<BlockBranchVolume> {
    let writer = branch_store.frame_format_source().mounted_writer()?;
    BlockBranchVolume::open_routed(branch_store, shard, volume, branch_id, as_of, slab, writer)
}

impl BlockBranchVolume {
    pub fn open_routed(
        branch_store: BranchStore,
        shard: ShardId,
        volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
        slab: Arc<dyn contracts::slab::SlabPort>,
        writer: Option<Arc<dyn BranchWriterPort>>,
    ) -> Result<Self> {
        let scope = Scope::new(shard, volume)?;
        let snap = branch_store.store().snapshot()?;
        let state = load(snap.get(scope.key())?)?;
        let branch_ref = branch::view::get_branch_from_snapshot(&snap, &branch_id)?;
        if branch_ref.scope != BranchScope::Volume(model::hex::encode(&volume.0)) {
            return Err(Error::conflict("block origin changed"));
        }
        let stamp = snap.get_with(
            &BranchReservation::stamp_key(&branch_id),
            BranchReservation::decode,
        )?;
        drop(snap);
        let overlay = branch_store.open_view(&branch_id, as_of)?;
        if let Some(install) = &stamp
            && (install.phase != BranchPhase::Creating
                || install.branch != branch_id.as_str()
                || branch_store.stamped_branch(&branch_id)?.1 != *install)
        {
            return Err(Error::conflict("block branch changed"));
        }
        Ok(Self {
            branch_store,
            slab,
            shard,
            volume,
            branch_id,
            bytes: state.bytes,
            base_generation: branch_ref.base_generation,
            overlay,
            reservation: writer.zip(stamp),
        })
    }
}

impl NativeBlockShard {
    /// Clone `source_volume` as an O(1) zero-copy COW branch on this shard.
    pub fn clone_volume_cow_branch(
        &self,
        source_volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<BlockBranchVolume> {
        clone_volume_cow_branch(
            BranchStore::new(Arc::clone(&self.store), self.frame_format.clone()),
            self.shard,
            source_volume,
            branch_id,
            as_of,
            Arc::clone(&self.slab),
        )
    }

    /// Open an existing COW branch for `volume` on this shard.
    pub fn open_volume_cow_branch(
        &self,
        volume: VolumeId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<BlockBranchVolume> {
        open_volume_cow_branch(
            BranchStore::new(Arc::clone(&self.store), self.frame_format.clone()),
            self.shard,
            volume,
            branch_id,
            as_of,
            Arc::clone(&self.slab),
        )
    }
}

impl BlockBranchVolume {
    pub fn with_slab_port(mut self, slab: Arc<dyn contracts::slab::SlabPort>) -> Self {
        self.slab = slab;
        self
    }
    pub fn branch_id(&self) -> &BranchId {
        &self.branch_id
    }

    pub const fn volume(&self) -> VolumeId {
        self.volume
    }

    pub const fn shard(&self) -> ShardId {
        self.shard
    }

    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    pub const fn base_generation(&self) -> u64 {
        self.base_generation
    }

    /// Read sectors from the branch overlay, falling back to the base block volume.
    pub fn read(&self, offset: u64, output: &mut [u8]) -> Result<()> {
        checked_end(self.bytes, offset, output.len())?;
        let scope = Scope::new(self.shard, self.volume)?;
        let overlay = self.overlay.snapshot()?;
        let view = overlay.store_snapshot();
        let mut cold = tier::ReadFrames::default();
        let first = offset / SECTOR_BYTES as u64;
        let limit = self.bytes / SECTOR_BYTES as u64;
        for (index, sector) in output
            .as_chunks_mut::<SECTOR_BYTES>()
            .0
            .iter_mut()
            .enumerate()
        {
            let sector_idx = first + index as u64;
            let key = scope.sector(sector_idx);
            match overlay.get_bytes(&key)? {
                Some(data) => cold.sector_with(
                    view,
                    tier::SectorRead {
                        slab: self.slab.as_ref(),
                        scope: &scope,
                        index: sector_idx,
                        limit,
                    },
                    &data,
                    sector,
                    |frame_key| Ok(overlay.get_bytes(frame_key)?.map(|bytes| bytes.to_vec())),
                )?,
                None => sector.fill(0),
            }
        }
        Ok(())
    }

    /// Write sectors exclusively into this branch's COW overlay without modifying `main`.
    pub fn write(&self, offset: u64, input: &[u8]) -> Result<()> {
        self.check_mutation_range(offset, input.len())?;
        let scope = Scope::new(self.shard, self.volume)?;
        let first = offset / SECTOR_BYTES as u64;
        let sectors = input.as_chunks::<SECTOR_BYTES>().0;
        let ops = sectors.iter().enumerate().map(|(index, sector)| {
            let value = (!sector.iter().all(|&byte| byte == 0)).then_some(sector.as_slice());
            (scope.sector(first + index as u64), value)
        });
        self.overlay.write_distinct_batch(ops)
    }

    /// Discard (zero-tombstone) sectors inside this branch's COW overlay.
    pub fn discard(&self, offset: u64, bytes: usize) -> Result<()> {
        self.check_mutation_range(offset, bytes)?;
        let scope = Scope::new(self.shard, self.volume)?;
        let first = offset / SECTOR_BYTES as u64;
        let count = bytes / SECTOR_BYTES;
        self.overlay.write_distinct_batch(
            (0..count).map(|index| (scope.sector(first + index as u64), None)),
        )
    }

    fn check_mutation_range(&self, offset: u64, bytes: usize) -> Result<()> {
        checked_end(self.bytes, offset, bytes)?;
        if bytes > max_io_bytes_for(self.branch_store.store().limits()) {
            return Err(Error::InvalidArgument(
                "block transfer exceeds owner limit".into(),
            ));
        }
        Ok(())
    }

    /// Count modified sector overlay entries in this COW block branch (`O(|modified_sectors|)`).
    pub fn modified_sector_count(&self) -> Result<usize> {
        let scope = Scope::new(self.shard, self.volume)?;
        let snap = self.branch_store.store().snapshot()?;
        let mut prefix = branch::keys::branch_overlay_prefix(&self.branch_id);
        prefix.extend_from_slice(scope.key());
        let mut count = 0usize;
        crate::scan_prefix_paged(&snap, &prefix).visit(|_, _| {
            count = count.saturating_add(1);
            Ok(())
        })?;
        Ok(count)
    }

    /// Delete this COW block branch and release its GC pins and modified sector overlays.
    pub fn delete(&self) -> Result<()> {
        let req = DeleteBranchReq {
            branch_id: self.branch_id.clone(),
        };
        let Some((port, install)) = &self.reservation else {
            return self.branch_store.delete_branch(&req);
        };
        let release = port.reserve_release(install, self.branch_store.store().id())?;
        self.branch_store
            .delete_routed_branch(&req, Some(&release))?;
        release
            .successor(BranchPhase::Vacant)?
            .publish(port.as_ref(), Some(&release))?;
        Ok(())
    }
}
