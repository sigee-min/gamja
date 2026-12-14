//! Two-phase commit (`Prepare` / `Commit` / `Abort`), bounded TTL GC reaper, and single-node `TransactWriteItems`.

mod actions;
mod gc;
mod recovery;

pub(super) type GcCursor = (u64, Vec<u8>);
#[cfg(test)]
mod recovery_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
use crate::engine::codec::{decode_lock_holder, encode_lock_holder};

pub use self::gc::{TX_DONE_TTL_MS, TX_TOKEN_TTL_MS};

use self::actions::{PlannedAction, extract_action_key, plan_action};
use self::gc::{
    abort_prepared_record_tx, decode_done_marker, decode_token_record, encode_token_record,
    gc_prepare_key, gc_token_key, sweep_expired_2pc_state_impl, tx_done_key, tx_token_key,
    write_done_marker_tx,
};
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        codec::{PreparedTxRecord, hash_opt_item, tx_cdc::RowLock},
        projection::{enforce_split_range_tx, load_row_preimage_tx},
        write_tx::TableWriteTx,
    },
    keys,
};
use contracts::table::{
    AbortTransactReq, CommitTransactReq, MAX_PLATFORM_ITEM_BYTES, PartitionId, PrepareTransactReq,
    PrepareTransactResp, TableConflict, TableId, TransactId, TransactWriteReq, TransactWriteResp,
    hash_transact_write_req_with_limit,
};
use model::{Error, Result};
use std::collections::BTreeSet;

/// Default 2PC prepared-item lock lease TTL (30 seconds).
pub const DEFAULT_2PC_LOCK_TTL_MS: u64 = 30_000;

/// Maximum configurable 2PC prepared-item lock lease TTL (5 minutes).
pub const MAX_2PC_LOCK_TTL_MS: u64 = 300_000;

/// A point helper can race another writer while consulting the authority.
/// Recheck the exact lock inside the apply transaction before reading Slab.
#[derive(Clone, Copy)]
struct LockWitness<'a> {
    key: &'a [u8],
    holder: RowLock,
}

impl LockWitness<'_> {
    fn check(self, tx: &TableWriteTx) -> Result<()> {
        if tx.with_value(self.key, RowLock::decode)? != Some(self.holder) {
            return Err(TableConflict::PreparedItemChanged.into());
        }
        Ok(())
    }
}

enum CommitOutcome {
    AlreadyCommitted,
    Committed(TableId),
}

fn stage_commit_decision(
    tx: &mut TableWriteTx,
    rec: &PreparedTxRecord,
    rec_key: &[u8],
    now_ms: u64,
) -> Result<()> {
    tx.delete(&rec.lock_key)?;
    PreparedTxRecord::delete_tx(tx, rec_key)?;
    tx.delete(&gc_prepare_key(
        rec.expires_at_ms,
        rec.tx_id,
        rec.partition_id,
    )?)?;
    write_done_marker_tx(
        tx,
        rec.decision_id,
        rec.tx_id,
        rec.partition_id,
        rec.table_id,
        true,
        now_ms,
    )
}

/// A conflicting writer never decides another transaction under a shard lock.
/// The recovery worker releases the fence after consulting the authority.
pub(crate) fn enforce_no_active_2pc_lock(
    tx: &mut TableWriteTx,
    r_key: &[u8],
    current_holder: Option<(TransactId, PartitionId)>,
) -> Result<()> {
    let lock_key = PreparedTxRecord::global_lock_key(r_key)?;
    if let Some(holder) = tx.with_value(&lock_key, RowLock::decode)?
        && current_holder != Some((holder.participant.action, holder.participant.partition))
    {
        return Err(TableConflict::ItemLocked.into());
    }
    Ok(())
}

impl TableEngine {
    /// Caller holds the table write shard. The durable row locks double as the
    /// DDL fence, including after restart, until commit or abort removes them.
    pub(super) fn ensure_no_prepared_rows(&self, id: TableId) -> Result<()> {
        Self::ensure_settled_prefix(&self.store.snapshot()?, &keys::row_prefix(id)?)
    }

    pub(super) fn ensure_settled_prefix(snapshot: &volume::Snapshot, rows: &[u8]) -> Result<()> {
        let prefix = PreparedTxRecord::global_lock_key(rows)?;
        if !snapshot.scan_prefix(&prefix, None, 1)?.entries.is_empty() {
            return Err(TableConflict::ItemLocked.into());
        }
        Ok(())
    }

    /// Sweeps up to `batch_limit` expired 2PC records (`2pc/` prepare locks, `2pc_done/`
    /// decision tombstones, and 10-minute `tx_token/` idempotency entries) in `O(expired)` via
    /// the time-ordered `2pc_gc/<expires_at_ms>/` index.
    pub fn sweep_expired_2pc_state_once(&self, batch_limit: usize) -> Result<usize> {
        sweep_expired_2pc_state_impl(self, batch_limit)
    }

    pub(crate) fn transact_write_impl(
        &self,
        req: &TransactWriteReq,
        before: Option<u64>,
    ) -> Result<TransactWriteResp> {
        // Bound the envelope before opening storage. Each action is checked
        // against its own schema in the write transaction (including mixed batches).
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let binding = before
            .map(|before_ms| {
                contracts::table::decision::guarded_identity_with_limit(
                    req,
                    before_ms,
                    MAX_PLATFORM_ITEM_BYTES,
                )
                .map(|(id, digest)| {
                    (
                        model::KvCommitDeadline {
                            operation: model::OperationId(u128::from_be_bytes(id.0)),
                            before_ms,
                        },
                        digest,
                    )
                })
            })
            .transpose()?;
        for action in &req.items {
            self.bridge.before_write(&WriteContext {
                table_id: action.table_id(),
                kind: WriteOpKind::TransactWrite,
            })?;
        }

        let token_entry = req
            .client_request_token
            .as_deref()
            .map(|token| -> Result<(&str, Vec<u8>, [u8; 32])> {
                if let Some((deadline, digest)) = binding {
                    // Match the storage receipt's lifetime. A delayed replay
                    // must not regenerate timestamps or re-evaluate conditions.
                    let key = keys::global_meta_key(
                        &[
                            b"tx_token_before/".as_slice(),
                            &deadline.operation.0.to_be_bytes(),
                        ]
                        .concat(),
                    )?;
                    return Ok((token, key, digest));
                }
                Ok((
                    token,
                    tx_token_key(token)?,
                    hash_transact_write_req_with_limit(req, MAX_PLATFORM_ITEM_BYTES)?,
                ))
            })
            .transpose()?;
        let primary_tid = req.items[0].table_id();
        let primary_ctx = WriteContext {
            table_id: primary_tid,
            kind: WriteOpKind::TransactWrite,
        };

        let table_ids: Vec<TableId> = req.items.iter().map(|action| action.table_id()).collect();
        let result = self
            .execute_write_tx_multi(&table_ids, primary_tid, &primary_ctx, |tx| {
                self.limit_table_write_ops(tx)?;
                let now_ms = (self.now_ms)();
                if let Some((token, tk, req_digest)) = &token_entry
                    && let Some((stored_digest, ts)) = tx.with_value(tk, decode_token_record)?
                {
                    let expires_at_ms = ts.saturating_add(TX_TOKEN_TTL_MS);
                    if binding.is_some() || now_ms < expires_at_ms {
                        TransactWriteReq::check_token_digest(&stored_digest, req_digest)?;
                        return Ok(ts);
                    }
                    // Token window (10 minutes) elapsed: retire stale GC key and allow clean reuse.
                    tx.delete(&gc_token_key(expires_at_ms, token)?)?;
                }

                let mut seen_row_keys: BTreeSet<Vec<u8>> = BTreeSet::new();
                for action in &req.items {
                    let table_id = action.table_id();
                    let schema = self.get_table_schema_for_write(tx, table_id)?;
                    let key = extract_action_key(action, &schema)?;
                    let r_key = keys::row_key(table_id, &key)?;
                    if seen_row_keys.contains(&r_key) {
                        return Err(Error::InvalidArgument(
                            "TransactWriteItems cannot target the same item key twice".into(),
                        ));
                    }
                    enforce_split_range_tx(tx, table_id, &key.pk)?;
                    enforce_no_active_2pc_lock(tx, &r_key, None)?;
                    let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
                    if let Some((deadline, _)) = binding {
                        tx.guard_before(deadline, &r_key)?;
                    }
                    seen_row_keys.insert(r_key);
                    let image = plan_action(action, &schema, &key, old.logical_item())?;
                    PlannedAction {
                        action,
                        update_image: image.as_ref(),
                        key: &key,
                        old: &old,
                    }
                    .project(tx, &schema, self.default_partition_id, now_ms)?;
                }

                if let Some((token, tk, req_digest)) = &token_entry {
                    let val = encode_token_record(req_digest, now_ms);
                    tx.put(tk, &val)?;
                    if let Some((deadline, _)) = binding {
                        tx.guard_before(deadline, tk)?;
                        return Ok(now_ms);
                    }
                    let expires_at_ms = now_ms.saturating_add(TX_TOKEN_TTL_MS);
                    tx.put(
                        &gc_token_key(expires_at_ms, token)?,
                        &primary_tid.get().to_be_bytes(),
                    )?;
                }
                Ok(now_ms)
            })
            .map_err(|error| {
                if volume::AppendedPageBudgetExceeded::from_error(&error).is_some() {
                    Error::InvalidArgument(Self::HISTORY_WRITE_PAGE_LIMIT_ERROR.into())
                } else {
                    error
                }
            });
        let committed_at_ms = match result {
            Err(error @ Error::OutcomeUnknown(_)) if binding.is_some() => {
                // A guarded write can outlive its response. Only the matching
                // token behind a fresh read fence proves that it committed.
                let Some((_, key, digest)) = &token_entry else {
                    return Err(error);
                };
                let lookup = || -> Result<_> {
                    self.bridge.read_fence(primary_tid, None)?;
                    self.store.snapshot()?.get_with(key, decode_token_record)
                };
                match lookup() {
                    Ok(Some((saved, ts))) if saved == *digest => ts,
                    _ => return Err(error),
                }
            }
            other => other?,
        };

        let commit_gen = self.store.generation()?;
        for action in &req.items {
            let tid = action.table_id();
            self.record_write(tid);
            self.bridge.after_commit(
                &WriteContext {
                    table_id: tid,
                    kind: WriteOpKind::TransactWrite,
                },
                commit_gen,
            )?;
        }
        Ok(TransactWriteResp { committed_at_ms })
    }

    pub(crate) fn prepare_transact_item_impl(
        &self,
        req: &PrepareTransactReq,
    ) -> Result<PrepareTransactResp> {
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        let table_id = req.action.table_id();
        if let Some(resp) = self.resolve_prepare(req)? {
            return Ok(resp);
        }
        let ctx = WriteContext {
            table_id,
            kind: WriteOpKind::PrepareTransact,
        };
        self.bridge.before_write(&ctx)?;

        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;

        let outcome = self.execute_write_tx(table_id, &ctx, |tx| {
            let now_ms = (self.now_ms)();
            if let Some((committed, _)) = tx.with_value(&done_key, decode_done_marker)? {
                return if committed {
                    Ok(PrepareTransactResp { prepared: true })
                } else {
                    Err(TableConflict::TransactionAborted.into())
                };
            }
            if let Some(existing) = PreparedTxRecord::load_tx(tx, &rec_key)? {
                if existing.decision_id == req.decision_id && existing.action == req.action {
                    return Ok(PrepareTransactResp { prepared: true });
                }
                return Err(TableConflict::TxIdPreparedWithDifferentAction.into());
            }

            // GC and phase two serialize on this shard. Once we see an
            // undecided action here, no delivery can acknowledge it until
            // this write publishes. A reclaimed marker alone proves nothing.
            if let Some(resp) = self.check_admission(req)? {
                return Ok(resp);
            }

            let schema = self.get_table_schema_for_write(tx, table_id)?;
            let key = extract_action_key(&req.action, &schema)?;
            enforce_split_range_tx(tx, table_id, &key.pk)?;
            let r_key = keys::row_key(table_id, &key)?;
            enforce_no_active_2pc_lock(tx, &r_key, Some((req.tx_id, req.partition_id)))?;
            let lock_key = PreparedTxRecord::global_lock_key(&r_key)?;

            let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
            let update_image = plan_action(&req.action, &schema, &key, old.logical_item())?;
            let expires_at_ms = now_ms.saturating_add(self.tx_lock_ttl_ms);
            let record = PreparedTxRecord {
                decision_id: req.decision_id,
                tx_id: req.tx_id,
                partition_id: req.partition_id,
                table_id,
                row_key: r_key,
                lock_key: lock_key.clone(),
                action: req.action.clone(),
                schema_version: schema.schema_version,
                incarnation: schema.incarnation_fingerprint(),
                max_item_bytes: schema.max_item_bytes(),
                update_image,
                expected_old_hash: hash_opt_item(old.item.as_ref(), schema.max_item_bytes())?,
                expires_at_ms,
            };
            // Exercise the full projection path without publishing KV, CDC or Slab effects.
            let plan = PlannedAction {
                action: &record.action,
                update_image: record.update_image.as_ref(),
                key: &key,
                old: &old,
            };
            tx.put(&lock_key, &record.row_lock().encode()?)?;
            record.store_tx(tx, &rec_key)?;
            tx.put(
                &gc_prepare_key(expires_at_ms, req.tx_id, req.partition_id)?,
                &table_id.get().to_be_bytes(),
            )?;
            // At commit the lock, record and GC entry are live, even though
            // the prepare snapshot still sees absence for all three keys.
            let mut sizes = self.prepare_history_sizes(tx)?;
            tx.probe_empty_overlay(|probe| {
                self.limit_table_write_ops(probe)?;
                plan.project(probe, &schema, req.partition_id, now_ms)?;
                stage_commit_decision(probe, &record, &rec_key, now_ms)?;
                self.validate_batch_write_bytes(probe, &mut sizes, false)
            })?;

            Ok(PrepareTransactResp { prepared: true })
        })?;
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        Ok(outcome)
    }

    pub(crate) fn commit_transact_impl(&self, req: &CommitTransactReq) -> Result<()> {
        req.validate()?;
        self.resolve_delivery(
            req.decision_id,
            req.table_id,
            req.tx_id,
            req.partition_id,
            true,
        )
    }

    fn apply_commit(
        &self,
        req: &CommitTransactReq,
        witness: Option<LockWitness<'_>>,
    ) -> Result<()> {
        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;

        let snap = self.store.snapshot()?;
        if let Some((committed, _)) = snap.get_with(&done_key, decode_done_marker)? {
            return if committed {
                Ok(())
            } else {
                Err(TableConflict::TransactionAborted.into())
            };
        }
        // Read the prepared image once under the write transaction. The snapshot
        // fast path only needs the decision marker for idempotent retries.
        drop(snap);

        let write_ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::CommitTransact,
        };
        self.bridge.before_write(&write_ctx)?;

        let outcome = self.execute_write_tx(req.table_id, &write_ctx, |tx| {
            let now_ms = (self.now_ms)();
            if let Some((committed, _)) = tx.with_value(&done_key, decode_done_marker)? {
                return if committed {
                    Ok(CommitOutcome::AlreadyCommitted)
                } else {
                    Err(TableConflict::TransactionAborted.into())
                };
            }
            if let Some(witness) = witness {
                witness.check(tx)?;
            }
            let rec = PreparedTxRecord::load_tx(tx, &rec_key)?.ok_or(Error::NotFound)?;
            if rec.tx_id != req.tx_id
                || rec.partition_id != req.partition_id
                || rec.decision_id != req.decision_id
                || rec.table_id != req.table_id
            {
                return Err(Error::InvalidArgument(
                    "commit_transact table_id mismatches prepared record".into(),
                ));
            }

            let schema = self.get_table_schema_for_write(tx, rec.table_id)?;
            if schema.schema_version != rec.schema_version
                || schema.max_item_bytes() != rec.max_item_bytes
                || schema.incarnation_fingerprint() != rec.incarnation
                || !tx.value_equals(&rec.lock_key, &rec.row_lock().encode()?)?
            {
                return Err(TableConflict::PreparedItemChanged.into());
            }
            let key = extract_action_key(&rec.action, &schema)?;
            enforce_split_range_tx(tx, rec.table_id, &key.pk)?;
            let old = load_row_preimage_tx(tx, &rec.row_key, schema.max_item_bytes())?;
            if hash_opt_item(old.item.as_ref(), schema.max_item_bytes())? != rec.expected_old_hash {
                return Err(TableConflict::PreparedItemChanged.into());
            }
            PlannedAction {
                action: &rec.action,
                update_image: rec.update_image.as_ref(),
                key: &key,
                old: &old,
            }
            .project(tx, &schema, req.partition_id, now_ms)?;
            stage_commit_decision(tx, &rec, &rec_key, now_ms)?;
            Ok(CommitOutcome::Committed(rec.table_id))
        })?;

        match outcome {
            CommitOutcome::AlreadyCommitted => Ok(()),
            CommitOutcome::Committed(tid) => {
                self.record_write(tid);
                self.bridge.after_commit(
                    &WriteContext {
                        table_id: tid,
                        kind: WriteOpKind::CommitTransact,
                    },
                    self.store.generation()?,
                )?;
                Ok(())
            }
        }
    }

    pub(crate) fn abort_transact_impl(&self, req: &AbortTransactReq) -> Result<()> {
        req.validate()?;
        self.resolve_delivery(
            req.decision_id,
            req.table_id,
            req.tx_id,
            req.partition_id,
            false,
        )
    }

    fn apply_abort(&self, req: &AbortTransactReq, witness: Option<LockWitness<'_>>) -> Result<()> {
        let rec_key = PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
        let done_key = tx_done_key(req.tx_id, req.partition_id)?;

        let snap = self.store.snapshot()?;
        if let Some((committed, _)) = snap.get_with(&done_key, decode_done_marker)? {
            return if committed {
                Err(TableConflict::TransactionCommitted.into())
            } else {
                Ok(())
            };
        }
        drop(snap);

        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::AbortTransact,
        };
        self.bridge.before_write(&ctx)?;

        let aborted = self.execute_write_tx(req.table_id, &ctx, |tx| {
            let now_ms = (self.now_ms)();
            if let Some((committed, _)) = tx.with_value(&done_key, decode_done_marker)? {
                return if committed {
                    Err(TableConflict::TransactionCommitted.into())
                } else {
                    Ok(false)
                };
            }
            if let Some(witness) = witness {
                witness.check(tx)?;
            }
            if let Some(rec) = PreparedTxRecord::load_tx(tx, &rec_key)? {
                if rec.tx_id != req.tx_id
                    || rec.partition_id != req.partition_id
                    || rec.decision_id != req.decision_id
                    || rec.table_id != req.table_id
                {
                    return Err(Error::corruption("abort identity mismatch"));
                }
                abort_prepared_record_tx(tx, &rec, &rec_key, now_ms)?;
            } else {
                write_done_marker_tx(
                    tx,
                    req.decision_id,
                    req.tx_id,
                    req.partition_id,
                    req.table_id,
                    false,
                    now_ms,
                )?;
            }
            Ok(true)
        })?;
        if aborted {
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
        }
        Ok(())
    }
}
