//! Abort guards, incremental catch-up, barriered source fencing, and atomic publish cutover.

use super::super::*;
use super::{CowRelocation, check_source};

impl CowRelocation<'_> {
    /// Once the source is fenced, the prepared copy can only be resumed or completed.
    pub fn check_abort(&self) -> Result<()> {
        if let Some(runtime) = &self.runtime {
            runtime.require_healthy()?;
        }
        let view = self.source.store.snapshot()?;
        let state = self.source.load_state(view.get(self.scope.key())?)?;
        if !matches!(state.status, Status::Attached | Status::Detached) {
            return Err(Error::conflict(
                "Block relocation must finish after fencing the source",
            ));
        }
        Ok(())
    }

    /// A failed pass consumes the handle. A new preparation reconciles committed staging data.
    pub fn catch_up(mut self) -> Result<Self> {
        if let Some(runtime) = &self.runtime {
            runtime.require_healthy()?;
            let shard = self.access.shard;
            let volume = self.access.volume;
            runtime.settle_pending_bounded(
                || {
                    crate::block::approval::has_pending_volume(
                        &runtime.bound.shared.projection,
                        shard,
                        volume,
                    )
                },
                2 * volume::journal::SLOTS as usize,
            )?;
        }
        let view = self.source.store.snapshot()?;
        let source = self.source.load_state(view.get(self.scope.key())?)?;
        let outgoing = view.get(&self.scope.sector(OUTGOING))?;
        check_source(
            source,
            self.access,
            outgoing.as_deref(),
            &self.target.pool_id(),
        )?;
        self.apply_delta(&view)?;
        self.baseline = view;
        Ok(self)
    }

    /// The caller drains the moving lane and its FLUSH obligations before calling finish.
    pub fn finish(self) -> Result<OwnerEpoch> {
        self.finish_at(|| Ok(()))
    }

    pub(in crate::block::migration) fn finish_at(
        mut self,
        mut boundary: impl FnMut() -> Result<()>,
    ) -> Result<OwnerEpoch> {
        self.check_import()?;
        let key = self.scope.sector(OUTGOING);
        let dest = self.target.pool_id();
        let final_view = {
            let _barrier = match &self.runtime {
                Some(runtime) => {
                    runtime.require_healthy()?;
                    let guard = runtime.enter_barrier(
                        crate::block::approval::volume_barrier(
                            self.access.shard,
                            self.access.volume,
                        ),
                        volume::journal::approval::Charge::CONTROL,
                    )?;
                    runtime.settle_pending(|| {
                        crate::block::approval::has_pending_volume(
                            &runtime.bound.shared.projection,
                            self.access.shard,
                            self.access.volume,
                        )
                    })?;
                    Some(guard)
                }
                None => None,
            };
            let _volume_guard = self.source.volume_locks.write(self.access.volume);
            self.source.store.transaction_wait(WRITE_WAIT, |tx| {
                let mut state = self.source.load_state(tx.get(self.scope.key())?)?;
                let outgoing = tx.get(&key)?;
                check_source(state, self.access, outgoing.as_deref(), &dest)?;
                if outgoing.is_none() {
                    state.status = Status::MovingOut;
                    tx.put(&key, &dest)?;
                    tx.put(self.scope.key(), &state.encode())?;
                }
                Ok(())
            })?;
            self.source.store.snapshot()?
        };
        boundary()?;
        self.apply_delta(&final_view)?;
        {
            let _volume_guard = self.source.volume_locks.write(self.access.volume);
            self.source
                .retire_donor_locked(&self.scope, self.access.owner_epoch, dest)?;
        }
        boundary()?;
        if let Err(error) =
            self.target
                .publish_import(self.import, self.ticket.revision, self.sequence)
        {
            self.target
                .verify_relocation(
                    self.import.volume,
                    self.import.epoch,
                    contracts::block::Relocation {
                        source_pool: self.import.source_pool,
                        bytes: self.import.bytes,
                        writer_generation: self.import.attachment.generation,
                    },
                )
                .map_err(|_| error)?;
        }
        Ok(self.import.epoch)
    }
}
