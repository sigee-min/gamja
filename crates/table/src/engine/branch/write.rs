//! Branch-isolated `TableEngine` write operations and pre-image COW capture.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        branch_view::{
            BranchTransition, TableBranchViewExt, apply_branch_transition, is_main_latest_context,
            require_writable_branch, selector_from_context,
        },
        codec::row_is_expired,
        pipeline::{PreparedDelete, PreparedPut, PreparedUpdate, check_condition},
        projection::{GsiOwner, enforce_split_range_snapshot},
        write_tx::{StagedValue, TableWriteTx},
    },
    expr::{CompiledCondition, compute_put_delete_return},
    keys,
};
use branch::{
    ChangePage, ChangeScanStats, DEFAULT_PRUNE_BATCH, PruneOwner, View, is_main_latest_selector,
    keys::{
        HIST_GEN_MARKER, HIST_GEN_MARKER_VALUE, HistoryChangeKind, OVERLAY_TOMBSTONE, PIN, TS,
        branch_hist_pair_keys, branch_ts_key, encode_live_value, lock_overlay,
    },
};
use contracts::{
    branch::{BranchId, BranchSelector},
    table::{
        ConditionCheck, DeleteItemReq, DeleteItemResp, Item, PutItemReq, PutItemResp,
        TableBranchContext, TableConflict, TableId, TableKey, TableSchema, UpdateItemReq,
        UpdateItemResp,
    },
};
use model::{Error, Result};
use std::collections::BTreeMap;
use volume::{PAGE_BYTES, Snapshot, tree::BulkEstimate};

// Each captured table key adds a preimage and a generation-index entry.
const HISTORY_OPS_PER_KEY: usize = 2;
const WRITE_BYTE_LIMIT_ERROR: &str = "table write exceeds the raw byte limit";

type HistorySizes = BTreeMap<Vec<u8>, [(usize, usize); 2]>;

fn history_sizes(key: &[u8], length: Option<usize>, put: bool) -> Result<[(usize, usize); 2]> {
    let (preimage, change_key) = branch_hist_pair_keys(key, 0)?;
    let preimage_len = match length {
        Some(len) => {
            contracts::branch_cow::live_overlay_value_len(len, volume::tree::MAX_VALUE_BYTES)?
        }
        None => [OVERLAY_TOMBSTONE].len(),
    };
    let change = if put {
        HistoryChangeKind::Put
    } else {
        HistoryChangeKind::Delete
    };
    Ok([
        (preimage.len(), preimage_len),
        (change_key.len(), change.encode().len()),
    ])
}

fn main_history_active(snap: &Snapshot) -> Result<bool> {
    // A Bloom false positive would emit a timestamp and keep history active
    // on subsequent writes. Confirm a live key in the same snapshot first.
    for prefix in [PIN, TS] {
        if snap.may_contain_prefix(prefix) && !snap.scan_prefix(prefix, None, 1)?.entries.is_empty()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Global `TableId(0)` metadata suffixes that represent ephemeral transaction
/// bookkeeping rather than branch-visible table catalog state.
fn is_ephemeral_tx_meta_key(suffix: &[u8]) -> bool {
    let Some(meta) = suffix.strip_prefix(contracts::table::TABLE_META_TAG) else {
        return false;
    };
    meta.starts_with(b"tx_token/")
        || meta.starts_with(b"tx_token_before/")
        || meta.starts_with(b"2pc/")
        || meta.starts_with(b"2pc_lock/")
        || meta.starts_with(b"2pc_done/")
        || meta.starts_with(b"2pc_gc/")
}

struct BranchItemWrite<'a> {
    schema: &'a TableSchema,
    branch_id: &'a BranchId,
    key: &'a TableKey,
    sel: &'a BranchSelector,
    cond: Option<&'a CompiledCondition<'a>>,
    cond_check: ConditionCheck,
    kind: WriteOpKind,
}

impl TableEngine {
    /// Record an explicit `as_of` millisecond timestamp pointing to the current `store.generation()`.
    pub fn record_branch_timestamp(&self, timestamp_ms: u64) -> Result<u64> {
        let ctx = WriteContext {
            table_id: TableId(0),
            kind: WriteOpKind::BranchTimestamp,
        };
        self.bridge.before_write(&ctx)?;
        let gen_num = self.execute_write_tx(TableId(0), &ctx, |tx| {
            let snap = tx
                .snapshot_ref()
                .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
            let gen_num = branch::view::effective_latest_gen(snap)?;
            let stamp_marker = branch::should_stamp_ready_marker(snap)?;
            tx.put_branch_kv(
                &branch_ts_key(timestamp_ms, gen_num),
                &gen_num.to_be_bytes(),
            )?;
            if stamp_marker {
                tx.put_branch_kv(HIST_GEN_MARKER, &HIST_GEN_MARKER_VALUE)?;
            }
            Ok(gen_num)
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(gen_num)
    }

    /// Enumerate main-trunk keys modified strictly after `base_generation` via `\x82branch_hgen/`.
    ///
    /// Fails closed with retryable [`branch::BranchHistoryIndexPending`] until the history index
    /// format marker is committed.
    pub fn changed_since(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<ChangePage> {
        let snap = self.store.snapshot()?;
        branch::changed_since(&snap, key_prefix, base_generation, cursor, limit)
    }

    /// Identical to [`Self::changed_since`], also returning seek and index-key read counters.
    pub fn changed_since_counted(
        &self,
        key_prefix: Option<&[u8]>,
        base_generation: u64,
        cursor: Option<&[u8]>,
        limit: usize,
    ) -> Result<(ChangePage, ChangeScanStats)> {
        let snap = self.store.snapshot()?;
        branch::changed_since_counted(&snap, key_prefix, base_generation, cursor, limit)
    }

    /// Atomically prune Table-owned (`\x82tbl/*`) `\x82branch_hi2/` and `\x82branch_hgen/` entries
    /// with `write_gen <= max_gen_inclusive` (or all retained Table history when `None`).
    pub fn prune_branch_history_through(&self, max_gen_inclusive: Option<u64>) -> Result<usize> {
        branch::prune_history_through_with(
            &self.store,
            PruneOwner::Table,
            max_gen_inclusive,
            DEFAULT_PRUNE_BATCH.min((self.store.limits().write_limit().operations / 4).max(1)),
            |keys| self.commit_branch_prune_ops(keys),
        )
    }

    /// Atomically prune unretained Table-owned (`\x82tbl/*`) `\x82branch_hi2/` and
    /// `\x82branch_hgen/` entries, preserving history required by both active branch pins
    /// (`\x82branch_pin/`) and retained timestamps (`\x82branch_ts/`).
    pub fn prune_unpinned_branch_history(&self) -> Result<usize> {
        branch::prune_unretained_history_with(
            &self.store,
            PruneOwner::Table,
            DEFAULT_PRUNE_BATCH.min((self.store.limits().write_limit().operations / 4).max(1)),
            |keys| self.commit_branch_prune_ops(keys),
        )
    }

    fn commit_branch_prune_ops(&self, ops: &[volume::KvOp<'_>]) -> Result<()> {
        if ops.is_empty() {
            return Ok(());
        }
        let ctx = WriteContext {
            table_id: TableId(0),
            kind: WriteOpKind::BranchHistoryIndex,
        };
        self.bridge.before_write(&ctx)?;
        self.execute_write_tx(TableId(0), &ctx, |tx| {
            for op in ops {
                match op {
                    volume::KvOp::Put(k, v) => tx.put_branch_kv(k, v)?,
                    volume::KvOp::Delete(k) => tx.delete_branch_kv(k)?,
                }
            }
            Ok(())
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)
    }

    /// Timestamp and MAIN_LAST_GEN are shared by all keys in a history commit.
    pub(in crate::engine) const fn history_key_limit(raw_limit: usize, stamp_ready: bool) -> usize {
        const HISTORY_OPS_PER_COMMIT: usize = 2;
        let overhead = HISTORY_OPS_PER_COMMIT + stamp_ready as usize;
        raw_limit.saturating_sub(overhead) / (1 + HISTORY_OPS_PER_KEY)
    }

    /// Single eligibility rule for table CoW history: a table requires history
    /// whenever its authoritative schema is branchable or cannot be resolved
    /// (fail closed).
    fn table_requires_cow_history(&self, snap: &Snapshot, table_id: TableId) -> bool {
        self.get_table_schema_from_snap(snap, table_id)
            .map_or(true, |schema| schema.is_branchable())
    }

    /// Returns `true` when any target table requires CoW history (or the target set is empty).
    pub(crate) fn tables_require_cow_history(
        &self,
        snap: &Snapshot,
        table_ids: &[TableId],
    ) -> bool {
        if table_ids.is_empty() {
            return true;
        }
        let mut last_checked: Option<(TableId, bool)> = None;
        for &id in table_ids {
            let needs_history = if let Some((prev_id, cached)) = last_checked
                && prev_id == id
            {
                cached
            } else {
                let val = self.table_requires_cow_history(snap, id);
                last_checked = Some((id, val));
                val
            };
            if needs_history {
                return true;
            }
        }
        false
    }

    /// Single staged-write eligibility rule shared across history admission,
    /// sizing, and preimage staging.
    ///
    /// Returns `false` only when `wtx` either has no staged `\x82tbl/` mutations
    /// at all, or every mutated table resolves to a `NonBranchable` schema and any
    /// accompanying `TableId(0)` keys are ephemeral transaction bookkeeping.
    /// Mixed, unknown, unresolved, malformed, or catalog metadata writes fail closed (`true`).
    pub(crate) fn write_targets_require_cow_history(
        &self,
        snap: &Snapshot,
        wtx: &TableWriteTx,
    ) -> bool {
        let mut saw_any_table_op = false;
        let mut saw_non_zero_table = false;
        let mut last_checked: Option<(TableId, bool)> = None;
        for (key, _) in wtx.staged_table_ops() {
            saw_any_table_op = true;
            let Some(rest) = key.strip_prefix(contracts::table::TABLE_KEY_PREFIX) else {
                return true;
            };
            let Some((raw_id, suffix)) = rest.split_first_chunk::<8>() else {
                return true;
            };
            let id = TableId(u64::from_be_bytes(*raw_id));
            if id.0 == 0 {
                if !is_ephemeral_tx_meta_key(suffix) {
                    return true;
                }
                continue;
            }
            saw_non_zero_table = true;
            let needs_history = if let Some((prev_id, cached)) = last_checked
                && prev_id == id
            {
                cached
            } else {
                let val = self.table_requires_cow_history(snap, id);
                last_checked = Some((id, val));
                val
            };
            if needs_history {
                return true;
            }
        }
        if !saw_any_table_op {
            return false;
        }
        !saw_non_zero_table
    }

    /// Reserve history operations before admitting table mutations into the write overlay.
    pub(crate) fn limit_table_write_ops(
        &self,
        tx: &mut TableWriteTx,
        table_ids: &[TableId],
    ) -> Result<()> {
        let snap = tx
            .snapshot_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        let raw_limit = self.store.limits().write_limit().operations;
        let table_limit =
            if main_history_active(snap)? && self.tables_require_cow_history(snap, table_ids) {
                Self::history_key_limit(raw_limit, branch::should_stamp_ready_marker(snap)?)
            } else {
                raw_limit
            };
        tx.set_table_op_limit(table_limit);
        Ok(())
    }

    pub(crate) const HISTORY_WRITE_PAGE_LIMIT_ERROR: &str =
        "item too large for a history-bearing write on this table";

    pub(crate) fn is_write_byte_limit_error(error: &Error) -> bool {
        matches!(error, Error::InvalidArgument(message) if message.as_ref() == WRITE_BYTE_LIMIT_ERROR)
    }

    pub(in crate::engine) fn prepare_history_sizes(
        &self,
        tx: &TableWriteTx,
        table_ids: &[TableId],
    ) -> Result<HistorySizes> {
        let mut sizes = HistorySizes::new();
        let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
        if main_history_active(snap)? && self.tables_require_cow_history(snap, table_ids) {
            for (key, value) in &tx.staged {
                if let StagedValue::Put { bytes, .. } = value {
                    sizes.insert(key.clone(), history_sizes(key, Some(bytes.len()), false)?);
                }
            }
        }
        Ok(sizes)
    }

    /// Check the raw byte charge of the current batch overlay, including history added at commit.
    /// Preimage costs are reusable across savepoints and probes on the same snapshot.
    pub(crate) fn validate_batch_write_bytes(
        &self,
        tx: &TableWriteTx,
        preimage_sizes: &mut HistorySizes,
        can_split: bool,
    ) -> Result<()> {
        let snap = tx
            .snapshot_ref()
            .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
        let limit = self.store.limits().write_limit().bytes;
        let mut table_ops = tx.staged_table_ops().peekable();
        let capture_history = main_history_active(snap)?
            && table_ops.peek().is_some()
            && self.write_targets_require_cow_history(snap, tx);
        // Use the bulk estimate as an additional cut for history-bearing CoW chunks.
        // The CoW writer enforces the physical page limit for every commit.
        let mut pages = (capture_history && can_split).then(BulkEstimate::default);
        let mut bytes = 0usize;
        let mut charge = |key_len, value_len| -> Result<()> {
            bytes += key_len + value_len;
            if let Some(estimate) = &mut pages {
                estimate.add(key_len, value_len)?;
            }
            Ok(())
        };
        for (key, value) in &tx.staged {
            let value_len = match value {
                StagedValue::Put { bytes, .. } => bytes.len(),
                StagedValue::Delete => 0,
            };
            charge(key.len(), value_len)?;
        }
        tx.charge_releases(&mut charge)?;
        if capture_history {
            // Both the timestamp and generation have fixed-width encodings.
            charge(branch::keys::MAIN_LAST_GEN.len(), size_of::<u64>())?;
            charge(branch_ts_key(0, 0).len(), size_of::<u64>())?;
            if branch::should_stamp_ready_marker(snap)? {
                charge(HIST_GEN_MARKER.len(), HIST_GEN_MARKER_VALUE.len())?;
            }
            for (key, change_is_put) in table_ops {
                let sizes = if let Some(&sizes) = preimage_sizes.get(key) {
                    sizes
                } else {
                    let sizes = history_sizes(key, snap.value_len(key)?, change_is_put)?;
                    preimage_sizes.insert(key.to_vec(), sizes);
                    sizes
                };
                for (key_len, value_len) in sizes {
                    charge(key_len, value_len)?;
                }
            }
        }
        let exceeds_page_budget = match pages {
            Some(estimate) => estimate.pages_upper_bound()? > (limit / PAGE_BYTES) as u64,
            None => false,
        };
        if bytes > limit || exceeds_page_budget {
            return Err(Error::InvalidArgument(WRITE_BYTE_LIMIT_ERROR.into()));
        }
        Ok(())
    }

    /// Stage COW pre-images and generation-ordered change index entries into `wtx` for mutated
    /// `main` keys when active branches or timestamps exist and the write targets require history.
    pub(crate) fn stage_main_preimages_if_branched(&self, wtx: &mut TableWriteTx) -> Result<()> {
        let snap = wtx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
        if !main_history_active(snap)? || !self.write_targets_require_cow_history(snap, wtx) {
            return Ok(());
        }
        let stamp_marker = branch::should_stamp_ready_marker(snap)?;
        let mut keys_to_capture: Vec<(Vec<u8>, Option<Vec<u8>>, HistoryChangeKind)> = Vec::new();
        for (key, is_put) in wtx.staged_table_ops() {
            let encoded = wtx.with_snapshot_value(key, encode_live_value)?;
            let change = if is_put {
                HistoryChangeKind::Put
            } else {
                HistoryChangeKind::Delete
            };
            keys_to_capture.push((key.to_vec(), encoded, change));
        }
        if keys_to_capture.is_empty() {
            return Ok(());
        }
        let now_ms = (self.now_ms)();
        let write_gen = contracts::branch_cow::next_history_generation(
            branch::view::effective_latest_gen(snap)?,
            0,
        )?;
        wtx.put_branch_kv(branch::keys::MAIN_LAST_GEN, &write_gen.to_be_bytes())?;
        for (k, encoded_opt, change) in &keys_to_capture {
            let (hk, hgk) = branch_hist_pair_keys(k, write_gen)?;
            let val = encoded_opt.as_deref().unwrap_or(&[OVERLAY_TOMBSTONE]);
            let history = wtx.history_value(k, val)?;
            wtx.put_branch_kv(&hk, &history)?;
            wtx.put_branch_kv(&hgk, &change.encode())?;
        }
        if stamp_marker {
            wtx.put_branch_kv(HIST_GEN_MARKER, &HIST_GEN_MARKER_VALUE)?;
        }
        wtx.put_branch_kv(&branch_ts_key(now_ms, write_gen), &write_gen.to_be_bytes())?;
        branch::pin_cache::history_staged(write_gen);
        Ok(())
    }

    fn execute_branch_item_write<T>(
        &self,
        write: BranchItemWrite<'_>,
        apply: impl FnOnce(
            &mut TableWriteTx,
            BranchTransition<'_>,
            Option<&Item>,
            Option<&Item>,
        ) -> Result<T>,
    ) -> Result<T> {
        write.schema.require_branchable()?;
        let ctx = WriteContext {
            table_id: write.schema.id,
            kind: write.kind,
        };
        self.bridge.before_write(&ctx)?;

        let route = self.gsi_route(write.schema, GsiOwner::Base(write.key))?;
        let (returned, pending) = {
            let _branch_guard = lock_overlay(write.branch_id);
            let _write_guard = self.lock_write_shard(write.schema.id);
            self.run_write_tx_locked_deferred(write.schema.id, &ctx, |tx| {
                let snap = tx
                    .snapshot_ref()
                    .ok_or_else(|| Error::from(TableConflict::SnapshotReleased))?;
                let meta = branch::get_branch_from_snapshot(snap, write.branch_id)?;
                if meta.status != contracts::branch::BranchStatus::Active {
                    return Err(contracts::table::branch_not_active(write.branch_id));
                }
                if let contracts::branch::BranchScope::Table(name) = &meta.scope
                    && (name != write.schema.name.as_str()
                        || crate::engine::schema_cache::bound_table_id(snap, name)?
                            != write.schema.id)
                {
                    return Err(Error::InvalidArgument(
                        "write target differs from branch table".into(),
                    ));
                }
                let view = View::open(snap, write.sel)?;
                enforce_split_range_snapshot(snap, write.schema.id, &write.key.pk)?;
                let r_key = keys::row_key(write.schema.id, write.key)?;
                let raw = view.get_key(snap, &r_key)?;
                let old_item = raw
                    .as_ref()
                    .map(|raw| view.decode_row(snap, tx.slab_port(), raw))
                    .transpose()?;
                let logical_old = old_item
                    .as_ref()
                    .filter(|_| raw.as_ref().is_some_and(|raw| !row_is_expired(raw)));
                check_condition(write.cond, logical_old, write.cond_check)?;
                self.validate_plan(snap, write.schema)?;
                let result = apply(
                    tx,
                    BranchTransition {
                        branch_id: write.branch_id,
                    },
                    old_item.as_ref(),
                    logical_old,
                )?;
                route.revalidate()?;
                Ok(result)
            })?
        };
        pending.flush();
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(write.schema.id);
        Ok(returned)
    }

    pub fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<PutItemResp> {
        if is_main_latest_context(ctx) {
            return self.put_item_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.put_item_selector(req, Some(&sel))
    }

    pub fn put_item_selector(
        &self,
        req: &PutItemReq,
        selector: Option<&BranchSelector>,
    ) -> Result<PutItemResp> {
        if is_main_latest_selector(selector) {
            return self.put_item_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedPut { schema, key, cond } = self.prepare_put_item(req)?;

        let returned = self.execute_branch_item_write(
            BranchItemWrite {
                schema: &schema,
                branch_id: &branch_id,
                key: &key,
                sel,
                cond: cond.as_ref(),
                cond_check: ConditionCheck::Put,
                kind: WriteOpKind::PutItem,
            },
            |tx, transition, old_item, logical_old| {
                apply_branch_transition(tx, transition, &schema, &key, old_item, Some(&req.item))?;
                compute_put_delete_return(req.return_values, logical_old, Some(&req.item))
            },
        )?;
        Ok(PutItemResp {
            attributes: returned,
        })
    }

    pub fn update_item_branch(
        &self,
        req: &UpdateItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<UpdateItemResp> {
        if is_main_latest_context(ctx) {
            return self.update_item_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.update_item_selector(req, Some(&sel))
    }

    pub fn update_item_selector(
        &self,
        req: &UpdateItemReq,
        selector: Option<&BranchSelector>,
    ) -> Result<UpdateItemResp> {
        if is_main_latest_selector(selector) {
            return self.update_item_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedUpdate {
            schema,
            compiled_update,
            cond,
        } = self.prepare_update_item(req)?;

        let returned = self.execute_branch_item_write(
            BranchItemWrite {
                schema: &schema,
                branch_id: &branch_id,
                key: &req.key,
                sel,
                cond: cond.as_ref(),
                cond_check: ConditionCheck::Update,
                kind: WriteOpKind::UpdateItem,
            },
            |tx, transition, old_item, logical_old| {
                let (new_item, returned) = compiled_update.apply(
                    logical_old,
                    &req.key,
                    &schema.key_schema,
                    req.return_values,
                )?;
                apply_branch_transition(
                    tx,
                    transition,
                    &schema,
                    &req.key,
                    old_item,
                    Some(&new_item),
                )?;
                Ok(returned)
            },
        )?;
        Ok(UpdateItemResp {
            attributes: returned,
        })
    }

    pub fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<DeleteItemResp> {
        if is_main_latest_context(ctx) {
            return self.delete_item_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.delete_item_selector(req, Some(&sel))
    }

    pub fn delete_item_selector(
        &self,
        req: &DeleteItemReq,
        selector: Option<&BranchSelector>,
    ) -> Result<DeleteItemResp> {
        if is_main_latest_selector(selector) {
            return self.delete_item_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let branch_id = require_writable_branch(sel)?;
        let PreparedDelete { schema, cond } = self.prepare_delete_item(req)?;

        let returned = self.execute_branch_item_write(
            BranchItemWrite {
                schema: &schema,
                branch_id: &branch_id,
                key: &req.key,
                sel,
                cond: cond.as_ref(),
                cond_check: ConditionCheck::Delete,
                kind: WriteOpKind::DeleteItem,
            },
            |tx, transition, old_item, logical_old| {
                if old_item.is_some() {
                    apply_branch_transition(tx, transition, &schema, &req.key, old_item, None)?;
                }
                compute_put_delete_return(req.return_values, logical_old, None)
            },
        )?;
        Ok(DeleteItemResp {
            attributes: returned,
        })
    }
}
