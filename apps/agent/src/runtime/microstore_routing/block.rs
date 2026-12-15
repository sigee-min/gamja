//! Multi-disk, multi-stripe [`BlockOwner`] router plus per-stripe [`BlockAdmin`] / [`BlockImport`]
//! views keyed by `(VolumeId, ShardId)`.
//!
//! Every [`MicroStoreShard`] (`0..K-1`) serves block I/O uniformly through its own
//! `pool::approval::Owner` (`pool::approval::Block`) with zero Shard-0 special-casing. A
//! `(VolumeId, ShardId)` pair routes deterministically to the [`MicroStoreShard`] owning
//! `VolumeId`, and to that shard's replicated block owner for stripe `ShardId`. Background
//! cold-frame tiering and reclamation run round-robin across every active stripe of every
//! healthy [`MicroStoreShard`].
#![forbid(unsafe_code)]

use contracts::{
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, BlockVolumeInfo,
        MAX_BLOCK_IO_BYTES, Relocation, RelocationAction, RelocationChange, RelocationImport,
        RelocationRequest, RelocationRow, RelocationState, RelocationTicket, VolumeId,
    },
    branch::{AsOfPoint, BranchId},
    routing::{OwnerEpoch, ShardId},
};
use model::Result;
use parking_lot::Mutex;
use pool::{MicroStoreRouter, MicroStoreShard, approval::Block as ApprovedBlock};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

/// Static node-wide settings applied uniformly to every `(MicroStoreShard, ShardId)` block owner.
#[derive(Clone)]
pub struct MicroStoreBlockRouterConfig {
    pub pool_id: [u8; 16],
    pub cold: Option<pool::block::ColdConfig>,
    pub standalone_attachment_recovery: bool,
}

/// Routes `:7000` [`BlockOwner`] calls by `(VolumeId, ShardId)` across healthy
/// [`MicroStoreShard`]s through each shard's [`pool::approval::Owner`].
pub struct MicroStoreBlockRouter {
    router: Arc<MicroStoreRouter>,
    config: MicroStoreBlockRouterConfig,
    owners: Mutex<HashMap<(u32, ShardId), Arc<ApprovedBlock>>>,
    checkpoint_cursor: AtomicUsize,
}

impl MicroStoreBlockRouter {
    pub fn new(router: Arc<MicroStoreRouter>, config: MicroStoreBlockRouterConfig) -> Self {
        Self {
            router,
            config,
            owners: Mutex::new(HashMap::new()),
            checkpoint_cursor: AtomicUsize::new(0),
        }
    }

    /// Open a [`BlockAdmin`] + [`BlockImport`] view scoped to block stripe `shard`.
    pub fn stripe_admin(self: &Arc<Self>, shard: ShardId) -> Arc<MicroStoreBlockStripeAdmin> {
        Arc::new(MicroStoreBlockStripeAdmin {
            router: Arc::clone(self),
            shard,
        })
    }

    fn shard_owner(
        &self,
        shard: &MicroStoreShard,
        block_shard: ShardId,
    ) -> Result<Arc<ApprovedBlock>> {
        let mut guard = self.owners.lock();
        if let Some(existing) = guard.get(&(shard.shard_id, block_shard)) {
            return Ok(Arc::clone(existing));
        }
        let mut owner = shard.block_owner(block_shard);
        if let Some(cold) = self.config.cold {
            owner = owner.with_cold_storage(cold)?;
        }
        if self.config.standalone_attachment_recovery {
            owner = owner.with_standalone_attachment_recovery();
        }
        let owner = Arc::new(owner);
        guard.insert((shard.shard_id, block_shard), Arc::clone(&owner));
        Ok(owner)
    }

    /// Resolve the replicated owner for `(volume, block_shard)` on `volume`'s [`MicroStoreShard`].
    pub fn owner_for(&self, volume: VolumeId, block_shard: ShardId) -> Result<Arc<ApprovedBlock>> {
        let shard = self.router.shard_for_key_healthy(&volume.0)?;
        self.shard_owner(&shard, block_shard)
    }

    /// Resolve and durably pin the replicated owner for `(volume, block_shard)` on write/create paths.
    pub fn owner_for_write(
        &self,
        volume: VolumeId,
        block_shard: ShardId,
    ) -> Result<Arc<ApprovedBlock>> {
        let shard = self.router.pin_key_healthy(&volume.0)?;
        self.shard_owner(&shard, block_shard)
    }

    /// Resolve the backing [`MicroStoreShard`] for `volume`.
    pub fn shard_for_volume(&self, volume: VolumeId) -> Result<Arc<MicroStoreShard>> {
        self.router.shard_for_key_healthy(&volume.0)
    }

    /// Every `(MicroStoreShard, ShardId)` owner with persisted block stripes on healthy shards.
    fn active_owners(&self) -> Result<Vec<Arc<ApprovedBlock>>> {
        let mut out = Vec::new();
        for ms in self.router.healthy_shards() {
            for block_shard in ms.active_block_shards()? {
                out.push(self.shard_owner(&ms, block_shard)?);
            }
        }
        Ok(out)
    }

    /// Aggregate cold-tier statistics across every mounted `(MicroStoreShard, ShardId)` owner.
    pub fn cold_stats(&self) -> Option<pool::block::ColdStats> {
        self.config.cold?;
        let owners: Vec<_> = self.owners.lock().values().cloned().collect();
        let mut total = pool::block::ColdStats::default();
        for stats in owners.iter().filter_map(|owner| owner.cold_stats()) {
            total.frames_published = total
                .frames_published
                .saturating_add(stats.frames_published);
            total.frames_reclaimed = total
                .frames_reclaimed
                .saturating_add(stats.frames_reclaimed);
        }
        Some(total)
    }

    /// Create a zero-copy COW branch clone of `(volume, shard)` on its owning [`MicroStoreShard`].
    pub fn clone_volume_cow_branch(
        &self,
        writer: Arc<dyn contracts::table::decision::BranchWriterPort>,
        volume: VolumeId,
        shard: ShardId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<pool::block::BlockBranchVolume> {
        let ms = self.shard_for_volume(volume)?;
        let owner = self.shard_owner(&ms, shard)?;
        pool::block::BlockBranchVolume::clone_routed(
            ms.branch_store(),
            shard,
            volume,
            branch_id,
            as_of,
            Arc::clone(owner.slab_port()),
            Some(writer),
        )
    }

    /// Open an existing zero-copy COW branch clone of `(volume, shard)`.
    pub fn open_volume_cow_branch(
        &self,
        writer: Arc<dyn contracts::table::decision::BranchWriterPort>,
        volume: VolumeId,
        shard: ShardId,
        branch_id: BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<pool::block::BlockBranchVolume> {
        let ms = self.shard_for_volume(volume)?;
        let owner = self.shard_owner(&ms, shard)?;
        pool::block::BlockBranchVolume::open_routed(
            ms.branch_store(),
            shard,
            volume,
            branch_id,
            as_of,
            Arc::clone(owner.slab_port()),
            Some(writer),
        )
    }

    /// Fan out block volume enumeration across all healthy [`MicroStoreShard`]s.
    pub fn list_volumes(
        &self,
        shard: Option<ShardId>,
        limit: usize,
    ) -> Result<Vec<BlockVolumeInfo>> {
        let cap = limit.clamp(1, pool::block::branch::MAX_LIST_BLOCK_VOLUMES);
        let mut out = Vec::new();
        for ms in self.router.healthy_shards() {
            out.extend(ms.list_block_volumes(shard, cap)?);
        }
        out.sort_unstable_by(|a, b| {
            a.volume_id
                .cmp(&b.volume_id)
                .then_with(|| a.shard.0.cmp(&b.shard.0))
        });
        out.truncate(cap);
        Ok(out)
    }

    /// Look up a single block volume directly on its owning [`MicroStoreShard`].
    pub fn get_volume(
        &self,
        shard: Option<ShardId>,
        volume: VolumeId,
    ) -> Result<Option<BlockVolumeInfo>> {
        volume.validate()?;
        let ms = self.router.shard_for_key_healthy(&volume.0)?;
        ms.get_block_volume(shard, volume)
    }
}

impl BlockOwner for MicroStoreBlockRouter {
    /// The tightest transfer bound across every healthy shard's `volume::Limits`.
    fn max_io_bytes(&self) -> usize {
        self.router
            .healthy_shards()
            .iter()
            .map(|ms| pool::block::max_io_bytes_for(ms.store_limits()))
            .min()
            .unwrap_or(MAX_BLOCK_IO_BYTES)
    }

    fn has_background_checkpoint(&self) -> bool {
        self.config.cold.is_some()
    }

    fn background_checkpoint_interval(&self) -> Option<Duration> {
        self.config.cold.map(|_| pool::block::COLD_SCAN_INTERVAL)
    }

    /// One bounded cold-tier step on every active stripe owner, rotating the starting owner so a
    /// failing stripe never starves the others; the first failure is reported after all ran.
    fn checkpoint_background(&self) -> Result<()> {
        if self.config.cold.is_none() {
            return Ok(());
        }
        let owners = self.active_owners()?;
        if owners.is_empty() {
            return Ok(());
        }
        let start = self.checkpoint_cursor.fetch_add(1, Ordering::Relaxed) % owners.len();
        let mut first_error = None;
        for owner in owners.iter().cycle().skip(start).take(owners.len()) {
            if let Err(error) = owner.checkpoint_background() {
                first_error.get_or_insert(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        self.owner_for(access.volume, access.shard)?
            .read(access, offset, output)
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.owner_for_write(access.volume, access.shard)?
            .write(access, offset, input)
    }

    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.owner_for_write(access.volume, access.shard)?
            .write_and_flush(access, offset, input)
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        self.owner_for(access.volume, access.shard)?
            .discard(access, offset, bytes)
    }

    fn flush(&self, access: Access) -> Result<()> {
        self.owner_for(access.volume, access.shard)?.flush(access)
    }
}

/// [`BlockAdmin`] + [`BlockImport`] authority for one block stripe [`ShardId`], routing each
/// `(VolumeId, ShardId)` to its owning [`MicroStoreShard`]'s replicated block owner.
pub struct MicroStoreBlockStripeAdmin {
    router: Arc<MicroStoreBlockRouter>,
    shard: ShardId,
}

impl MicroStoreBlockStripeAdmin {
    fn owner(&self, volume: VolumeId) -> Result<Arc<ApprovedBlock>> {
        self.router.owner_for(volume, self.shard)
    }
}

impl BlockAdmin for MicroStoreBlockStripeAdmin {
    fn shard(&self) -> ShardId {
        self.shard
    }

    fn pool_id(&self) -> [u8; 16] {
        self.router.config.pool_id
    }

    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.router
            .owner_for_write(volume, self.shard)?
            .create(volume, epoch, bytes)
    }

    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.owner(volume)?.grant(volume, epoch, attachment)
    }

    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.owner(volume)?.revoke(volume, epoch, attachment)
    }

    fn supports_attachment_capacity_recovery(&self) -> bool {
        self.router.config.standalone_attachment_recovery
    }

    fn recover_attachment_capacity(&self) -> Result<()> {
        for ms in self.router.router.healthy_shards() {
            self.router
                .shard_owner(&ms, self.shard)?
                .recover_attachment_capacity()?;
        }
        Ok(())
    }

    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        let shard = self.router.router.shard_for_key_healthy(&volume.0)?;
        self.router
            .shard_owner(&shard, self.shard)?
            .delete(volume, epoch)?;
        if !shard.has_live_block_volume(volume)? {
            self.router.router.unpin_key(&volume.0)?;
        }
        Ok(())
    }

    fn import(&self) -> Option<&dyn BlockImport> {
        Some(self)
    }

    fn relocate(
        &self,
        request: RelocationRequest,
        action: RelocationAction,
    ) -> Result<RelocationState> {
        self.router
            .owner_for(request.source.volume, request.source.shard)?
            .relocate(request, action)
    }

    fn verify_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
    ) -> Result<()> {
        self.owner(volume)?.verify_relocation(volume, epoch, proof)
    }

    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.owner(volume)?
            .activate_relocation(volume, epoch, proof, attachment)
    }
}

impl BlockImport for MicroStoreBlockStripeAdmin {
    fn begin_import(&self, import: RelocationImport, resume: bool) -> Result<RelocationTicket> {
        self.router
            .owner_for_write(import.volume, self.shard)?
            .begin_import(import, resume)
    }

    fn import_rows(
        &self,
        import: RelocationImport,
        revision: u64,
        after: Option<u64>,
    ) -> Result<Vec<RelocationRow>> {
        self.owner(import.volume)?
            .import_rows(import, revision, after)
    }

    fn import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.router
            .owner_for_write(import.volume, self.shard)?
            .import_batch(import, revision, sequence, changes)
    }

    fn import_reserved_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        self.router
            .owner_for_write(import.volume, self.shard)?
            .import_reserved_batch(import, revision, sequence, changes)
    }

    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.owner(import.volume)?
            .check_import(import, revision, sequence)
    }

    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.router
            .owner_for_write(import.volume, self.shard)?
            .publish_import(import, revision, sequence)
    }
}
