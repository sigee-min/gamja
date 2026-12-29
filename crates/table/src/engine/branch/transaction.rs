//! One conditional KV command owns one overlay generation, including derived rows.
use crate::engine::{
    TableEngine, WriteContext, WriteOpKind,
    codec::{decode_row_with_limit, encode_row_for_write_tx, row_is_expired},
    pipeline::check_condition,
    projection::{enforce_split_range_snapshot, validate_key_against_schema},
};
use crate::{expr::CompiledCondition, keys};
use branch::{
    keys as br,
    view::{OverlayWrite, View},
};
use contracts::{
    branch::{BranchRef, BranchScope, BranchStatus},
    table::{
        ConditionCheck, TableConflict, TableId, TableKey, TransactWriteAction as Action,
        TransactWriteReq, platform_specs::KVSTORE_DATA_TABLE,
    },
};
use model::{Error, Result};

impl TableEngine {
    pub fn transact_kv_branch(
        &self,
        id: TableId,
        stack: &str,
        expected: &BranchRef,
        req: &TransactWriteReq,
        verify_live: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        req.validate()?;
        let schema = self.get_table_schema(id)?;
        if req.client_request_token.is_some()
            || !super::super::kv_retirement::owns(&schema)
            || !matches!(&expected.scope,BranchScope::Table(name) if name==KVSTORE_DATA_TABLE)
            || expected.status != BranchStatus::Active
        {
            return Err(Error::Unauthorized);
        }
        let bid = &expected.branch_id;
        let ctx = WriteContext {
            table_id: id,
            kind: WriteOpKind::TransactWrite,
        };
        self.bridge.before_write(&ctx)?;
        let (_, pending) = {
            let _overlay = br::lock_overlay(bid);
            let _writer = self.lock_write_shard(id);
            self.run_write_tx_locked_deferred(id, &ctx, |tx| {
                // Recheck both durable lifecycle fences and the generation at publication,
                // including when another leader has advanced a stripe.
                for key in [
                    br::branch_anchor_key(stack),
                    br::member_key(expected),
                    br::branch_meta_key(bid),
                    br::branch_state_key(bid),
                ] {
                    tx.guard_key(&key, None)?;
                }

                let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
                // A1 releases the creation anchor before Ready and reinstalls it
                // to fence teardown before retiring any member.
                verify_live()?;
                let current = branch::get_branch_from_snapshot(snap, bid)?;
                br::verify_member(snap, stack, expected)?;
                if current.status != BranchStatus::Active
                    || current.created_at_ms != expected.created_at_ms
                    || crate::engine::schema_cache::bound_table_id(snap, KVSTORE_DATA_TABLE)? != id
                {
                    return Err(Error::Unauthorized);
                }
                self.validate_plan(snap, &schema)?;
                let view = View::open_branch(snap, bid, None)?;
                let mut seen = std::collections::HashSet::new();
                let mut changes = Vec::new();
                for action in &req.items {
                    if action.table_id() != id {
                        return Err(Error::Unauthorized);
                    }
                    let (key, cond, change) = match action.as_ref() {
                        Action::Put {
                            item, condition, ..
                        } => (
                            TableKey::from_item(item, &schema.key_schema)?,
                            condition.as_ref(),
                            Some(Some(item)),
                        ),
                        Action::Delete { key, condition, .. } => {
                            (key.clone(), condition.as_ref(), Some(None))
                        }
                        Action::ConditionCheck { key, condition, .. } => {
                            (key.clone(), Some(condition), None)
                        }
                        Action::Update { .. } => return Err(Error::Unauthorized),
                    };
                    validate_key_against_schema(&key, &schema.key_schema)?;
                    enforce_split_range_snapshot(snap, id, &key.pk)?;
                    let row = keys::row_key(id, &key)?;
                    if !seen.insert(row.clone()) {
                        return Err(Error::InvalidArgument(
                            "duplicate KV transaction key".into(),
                        ));
                    }
                    if let Some(expr) = cond {
                        let condition = CompiledCondition::compile(expr)?;
                        let old = view
                            .get_key(snap, &row)?
                            .filter(|raw| !row_is_expired(raw))
                            .map(|raw| {
                                decode_row_with_limit(
                                    tx.slab_port(),
                                    &raw,
                                    contracts::table::MAX_ITEM_BYTES,
                                )
                            })
                            .transpose()?;
                        check_condition(
                            Some(&condition),
                            old.as_ref(),
                            ConditionCheck::TxConditionCheck,
                        )?;
                    }
                    if let Some(value) = change {
                        changes.push((row, value));
                    }
                }
                // DEL of absent keys contains only checks against the pinned view.
                if changes.is_empty() {
                    return Ok(());
                }
                let encoded = changes
                    .into_iter()
                    .map(|(key, value)| {
                        Ok((
                            key,
                            value
                                .map(|item| encode_row_for_write_tx(tx, item, None))
                                .transpose()?,
                        ))
                    })
                    .collect::<Result<Vec<_>>>()?;
                let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
                let mut overlay =
                    OverlayWrite::open(snap, bid, || contracts::table::branch_not_active(bid))?;
                for (key, value) in encoded {
                    overlay.stage(key, value.as_deref())?;
                }
                for (key, value) in overlay.finish()? {
                    tx.put_branch_kv(&key, &value)?;
                }
                Ok(())
            })?
        };
        pending.flush();
        self.bridge.after_commit(&ctx, self.store.generation()?)?;
        self.record_write(id);
        Ok(())
    }
}
