//! Recovery for LIRE publications spanning multiple replicated transactions.
//! Before the directory switch, the live keys own the old generation. After
//! the switch, the remaining staged keys are a redo log. Moving a value and
//! deleting its log entry always share a commit, including on recovery.

use super::{
    TableEngine, WriteContext, WriteOpKind, codec::decode_slab_row_ptrs,
    vector_migration::stage_retirement, write_tx::TableWriteTx,
};
use crate::keys::{self, LireKeys};
use contracts::table::TableId;
use model::{Error, Result};

impl TableWriteTx {
    pub(crate) fn mark_lire(&mut self, table: TableId, index: u32, committed: bool) -> Result<()> {
        let mut value = [0; 5];
        value[0] = if committed { b'C' } else { b'P' };
        value[1..].copy_from_slice(&index.to_be_bytes());
        self.put(&keys::lire_commit_key(table)?, &value)
    }
}

fn publication(raw: &[u8]) -> Result<(u32, bool)> {
    match raw {
        [phase @ (b'P' | b'C'), index @ ..] => {
            Ok((model::binary::read_u32_be(index)?, *phase == b'C'))
        }
        _ => Err(Error::corruption("invalid LIRE publication phase")),
    }
}

#[cfg(test)]
thread_local! {
    static VISITED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static INTERRUPT_AFTER: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

impl TableEngine {
    /// Bound both publication and replay before Pool assigns a journal position.
    /// History may become active between staging and commit, so reserve its
    /// worst-case expansion even when the current snapshot has no branch.
    pub(crate) fn lire_op_limit(&self, requested: usize) -> usize {
        use volume::{
            PAGE_BYTES,
            budget::MAX_WRITE_BYTES,
            journal::approval::ProjectionOrigin,
            tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES, max_appended_pages},
        };
        if !self.bridge.configured() {
            return requested;
        }
        let pages = MAX_WRITE_BYTES / PAGE_BYTES - ProjectionOrigin::max_pages();
        let per_edit = max_appended_pages([(MAX_KEY_BYTES, Some(MAX_VALUE_BYTES))]);
        // Leave room for a publication marker, manifest reconciliation or
        // a retirement intent in addition to the staged edits.
        requested.min(Self::history_key_limit(pages / per_edit, true).saturating_sub(2))
    }

    #[cfg(test)]
    pub(crate) fn take_lire_visits() -> usize {
        VISITED.replace(0)
    }

    #[cfg(test)]
    pub(crate) fn interrupt_lire_after(commits: usize) {
        INTERRUPT_AFTER.set(Some(commits));
    }

    fn lire_publication(&self, table: TableId) -> Result<Option<(u32, bool)>> {
        self.store
            .snapshot()?
            .get_with(&keys::lire_commit_key(table)?, publication)
    }

    /// Embedded owners can reopen without a separate activation call. Never
    /// expose a partially installed committed directory to a search snapshot.
    pub(crate) fn read_posting_generation(
        &self,
        table: TableId,
    ) -> Result<parking_lot::RwLockReadGuard<'_, ()>> {
        loop {
            let guard = self.posting_generation(table).read();
            if !matches!(self.lire_publication(table)?, Some((_, true))) {
                return Ok(guard);
            }
            drop(guard);
            self.recover_lire_owner(table)?;
        }
    }

    pub(super) fn recover_lire_owner(&self, table: TableId) -> Result<()> {
        if self.lire_publication(table)?.is_none() {
            return Ok(());
        }
        let ctx = WriteContext {
            table_id: table,
            kind: WriteOpKind::VectorCompact,
        };
        self.bridge.before_write(&ctx)?;
        {
            let _maint = self.vector_maint_lock.lock();
            self.recover_lire(&ctx)?;
        }
        self.bridge.after_commit(&ctx, self.store.generation()?)
    }

    /// Caller holds vector_maint_lock and has passed write admission.
    pub(crate) fn recover_lire(&self, ctx: &WriteContext) -> Result<()> {
        if self.lire_publication(ctx.table_id)?.is_some() {
            let _guard = self.posting_generation(ctx.table_id).write();
            self.drain_lire(ctx)?;
        }
        Ok(())
    }

    /// Caller holds exclusive posting publication access.
    pub(crate) fn drain_lire(&self, ctx: &WriteContext) -> Result<()> {
        let table = ctx.table_id;
        let Some((index, committed)) = self.lire_publication(table)? else {
            return Ok(());
        };
        let keys = LireKeys::new(table, index)?;
        let releases = keys::spfresh_dir_release_prefix(table, index)?;
        let limits = self.store.limits();
        // Keep the scan page across commits even when the journal budget
        // allows only a fraction of the page in one transaction.
        let scan_limit = (limits.write_limit().operations / 4).clamp(1, volume::tree::MAX_SCAN);
        // Each replay entry installs a live value and deletes its redo key.
        let replay_limit = (self.lire_op_limit(limits.write_limit().operations / 2) / 2).max(1);
        let bytes = limits.max_transfer_bytes.min(limits.write_limit().bytes) / 2;
        self.invalidate_spfresh_index(table, index);
        // Exclusive posting access keeps the log immutable except for our
        // own committed prefix. Retain the unread suffix across release barriers.
        let mut page: Option<volume::Scan> = None;
        let mut offset = 0;
        loop {
            let _shard = self.lock_write_shard(table);
            self.drain_vector_directory_release_locked(
                super::ddl::lifecycle::Retirement::Maintenance(ctx),
                &releases,
            )?;
            let current = if let Some(current) = &page {
                current
            } else {
                let next = self
                    .store
                    .snapshot()?
                    .scan_prefix(&keys.prefix, None, scan_limit)?;
                #[cfg(test)]
                VISITED.set(VISITED.get() + next.entries.len());
                offset = 0;
                page.insert(next)
            };
            let entries = &current.entries;
            let done = entries.is_empty();
            let (_, pending) = self.run_write_tx_locked_deferred(table, ctx, |tx| {
                if done {
                    return tx.delete(&keys::lire_commit_key(table)?);
                }
                let mut retired = Vec::new();
                for (key, value) in entries[offset..].iter().take(replay_limit) {
                    if !tx.is_empty()
                        && tx.estimated_tkv1_bytes() + key.len() * 2 + value.len() + 64 >= bytes
                    {
                        break;
                    }
                    let (live, extent) = keys.destination(key)?;
                    if committed {
                        if extent && let Some(old) = tx.get(&live)? {
                            let prefix = keys::meta_key(
                                table,
                                contracts::slab::release_intent::MANIFEST_RELEASE_TAG,
                            )?;
                            for ptr in decode_slab_row_ptrs(&old)? {
                                if !tx.retire_pin(table, &live, ptr, &prefix)? {
                                    retired.push(ptr);
                                }
                            }
                        }
                        if value.is_empty() {
                            tx.delete_owned(live)?;
                        } else {
                            tx.put_owned(live, value.clone())?;
                        }
                    } else if extent {
                        retired.extend(decode_slab_row_ptrs(value)?);
                    }
                    tx.delete(key)?;
                    offset += 1;
                    if !retired.is_empty() {
                        break;
                    }
                }
                stage_retirement(tx, &releases, &keys.prefix, &retired)
            })?;
            pending.flush();
            #[cfg(test)]
            if let Some(count) = INTERRUPT_AFTER.get() {
                INTERRUPT_AFTER.set(count.checked_sub(1).filter(|&n| n > 0));
                if count == 1 {
                    return Err(Error::backend_message("interrupted LIRE drain"));
                }
            }
            if offset == entries.len() {
                page = None;
            }
            if done {
                return Ok(());
            }
        }
    }
}
