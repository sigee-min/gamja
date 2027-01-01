//! CSI provisioning uses the same durable attachment fence as the offline owner.
use super::*;
use contracts::block::BlockAdmin;

impl NativeBlockShard {
    fn delete_volume(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        let scope = Scope::new(self.shard, volume)?;
        let _guard = self.volume_locks.write(volume);
        if self.store.get(scope.key())?.is_none() {
            return Ok(());
        }
        self.retire_locked(&scope, epoch, true)?;
        // Cold frames stay retained only while a COW branch scoped to this exact volume can
        // still read them; unrelated dataset branches on the shard never block their release.
        let retained = self.volume_has_branches(&self.store.snapshot()?, volume)?;
        // Reserve 1 op in each write transaction for the atomic durable release intent record.
        let batch = self
            .store
            .limits()
            .max_write_operations
            .saturating_sub(1)
            .clamp(1, 32);
        let mut cursor_buf = [0u8; SECTOR_KEY_BYTES];
        let mut cursor_len = scope.key().len();
        cursor_buf[..cursor_len].copy_from_slice(scope.key());
        loop {
            let scan = self.store.scan(Some(&cursor_buf[..cursor_len]), batch)?;
            let mut keys = scan
                .entries
                .iter()
                .take_while(|(key, _)| {
                    key.starts_with(scope.key())
                        && key.as_slice() < scope.sector(u64::MAX - 1).as_slice()
                })
                .peekable();
            if keys.peek().is_none() {
                return Ok(());
            }
            let mut released_ptrs = Vec::new();
            let mut first_key: Option<Vec<u8>> = None;
            self.store.transaction_wait(WRITE_WAIT, |tx| {
                released_ptrs.clear();
                first_key = None;
                for (key, value) in keys {
                    if first_key.is_none() {
                        first_key = Some(key.clone());
                    }
                    if !retained
                        && let Ok(key_arr) = <[u8; SECTOR_KEY_BYTES]>::try_from(key.as_slice())
                        && let Ok(idx) = model::binary::read_u64_be(&key_arr[SCOPE_BYTES..])
                        && idx & tier::FRAME_FLAG != 0
                        && let Ok(ptr) = contracts::slab::ExtentPtr::decode(value)
                    {
                        released_ptrs.push(ptr);
                    }
                    tx.delete(key)?;
                    if key.len() > cursor_buf.len() {
                        return Err(Error::Corruption(
                            "invalid persisted block sector key".into(),
                        ));
                    }
                    cursor_buf[..key.len()].copy_from_slice(key);
                    cursor_len = key.len();
                }
                if !released_ptrs.is_empty()
                    && let Some(source_key) = first_key.as_deref()
                    && let Some((intent_key, intent_val)) =
                        contracts::slab::release_intent::build_release_intent_entry(
                            b"pool-block-delete",
                            source_key,
                            &released_ptrs,
                        )?
                {
                    tx.put(&intent_key, &intent_val)?;
                }
                Ok(())
            })?;
        }
    }
}

impl BlockAdmin for NativeBlockShard {
    fn shard(&self) -> ShardId {
        self.shard
    }
    fn pool_id(&self) -> [u8; 16] {
        self.store.id()
    }
    fn import(&self) -> Option<&dyn contracts::block::BlockImport> {
        Some(self)
    }
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.create_volume(volume, epoch, bytes)
    }
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.attach(volume, epoch, attachment)
    }
    fn supports_attachment_capacity_recovery(&self) -> bool {
        self.standalone_attachment_recovery.load(Ordering::Acquire)
    }
    fn recover_attachment_capacity(&self) -> Result<()> {
        if self.standalone_attachment_recovery.load(Ordering::Acquire) {
            let started = std::time::Instant::now();
            if let Some(stats) = crate::gc::try_sweep_indexed(&self.store, WRITE_WAIT)? {
                model::log::info(
                    "block_attachment_capacity_sweep",
                    "completed",
                    &[
                        model::log::Field::u64("shard", u64::from(self.shard.0)),
                        model::log::Field::u64("generation", stats.generation),
                        model::log::Field::u64("reusable_segments", stats.free_segments),
                        model::log::Field::u128("elapsed_us", started.elapsed().as_micros()),
                    ],
                );
            }
        }
        Ok(())
    }
    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        attachment.validate()?;
        // An attach may have stopped before recording a grant on this shard.
        let scope = Scope::new(self.shard, volume)?;
        let _guard = self.volume_locks.write(volume);
        let state = self.load_state(self.store.get(scope.key())?)?;
        state.check_owner(epoch)?;
        if state.status == Status::Detached && state.attachment.generation < attachment.generation {
            // Persist the fence even if the grant was never observed. A delayed grant
            // arriving after this revoke must not make the generation usable.
            return self.change_state_locked(
                volume,
                epoch,
                WriterTransition::Revoke,
                |state, scope, tx| {
                    if state.status != Status::Detached
                        || state.attachment.generation >= attachment.generation
                    {
                        return Err(Error::Conflict(
                            "Block attachment advanced during revoke".into(),
                        ));
                    }
                    state.attachment = attachment;
                    super::migration::revoke_live_activation(tx, scope)?;
                    Ok(true)
                },
            );
        }
        self.detach_locked(volume, epoch, attachment)
    }
    fn verify_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: contracts::block::Relocation,
    ) -> Result<()> {
        self.check_relocation(volume, epoch, proof)
    }

    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: contracts::block::Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        self.activate_moved_writer(volume, epoch, proof, attachment)
    }

    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.delete_volume(volume, epoch)
    }
}
