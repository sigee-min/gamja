//! Unit-of-work mutation pipeline for single-item CRUD and bounded batch operations.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        codec::{decode_row_from_snapshot_with_limit, row_is_expired},
        projection::{
            ItemTransition, apply_item_transition, enforce_split_range_snapshot,
            enforce_split_range_tx, load_row_preimage_tx, validate_key_against_schema,
            validate_platform_key_not_reserved,
        },
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::{TableWriteTx, combiner::CombinableOpResult},
    },
    expr::{CompiledCondition, CompiledProjection, CompiledUpdate, compute_put_delete_return},
    keys,
};
use contracts::table::{
    ConditionCheck, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, Item, PutItemReq,
    PutItemResp, TableConflict, TableId, TableKey, TableSchema, UpdateItemReq, UpdateItemResp,
};
use model::{Error, Result};
use std::sync::Arc;
use volume::Snapshot;

pub(crate) struct PreparedPut<'a> {
    pub schema: Arc<TableSchema>,
    pub key: TableKey,
    pub cond: Option<CompiledCondition<'a>>,
}

pub(crate) struct PreparedUpdate<'a> {
    pub schema: Arc<TableSchema>,
    pub compiled_update: CompiledUpdate<'a>,
    pub cond: Option<CompiledCondition<'a>>,
}

pub(crate) struct PreparedDelete<'a> {
    pub schema: Arc<TableSchema>,
    pub cond: Option<CompiledCondition<'a>>,
}

pub(crate) fn check_condition(
    cond: Option<&CompiledCondition<'_>>,
    old_item: Option<&Item>,
    check: ConditionCheck,
) -> Result<()> {
    let Some(c) = cond else { return Ok(()) };
    if !c.eval_opt(old_item)? {
        return Err(TableConflict::Condition(check).into());
    }
    Ok(())
}

pub(super) fn decode_and_project_row(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    raw: &[u8],
    proj: Option<&CompiledProjection>,
    max_item_bytes: usize,
) -> Result<Option<Item>> {
    if row_is_expired(raw) {
        return Ok(None);
    }
    let doc = decode_row_from_snapshot_with_limit(snap, slab, raw, max_item_bytes)?;
    match proj {
        Some(p) => Ok(Some(p.apply_owned(doc))),
        None => Ok(Some(doc)),
    }
}

fn load_projected_row(
    snap: &Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    table_id: TableId,
    key: &TableKey,
    proj: Option<&CompiledProjection>,
    max_item_bytes: usize,
) -> Result<Option<Item>> {
    let r_key = keys::row_key(table_id, key)?;
    snap.get_with(&r_key, |raw| {
        decode_and_project_row(snap, slab, raw, proj, max_item_bytes)
    })
    .map(Option::flatten)
}

impl TableEngine {
    pub(crate) fn prepare_get_item(
        &self,
        req: &GetItemReq,
    ) -> Result<(Snapshot, TableSchema, Option<CompiledProjection>)> {
        req.validate()?;
        if req.consistent_read {
            let pk_ord = req.key.pk.encode_order_key()?;
            self.bridge.read_fence(req.table_id, Some(&pk_ord))?;
        }
        // A consistency barrier can admit a same-ID replacement. Pin the schema
        // and the row to the same post-barrier generation.
        let snap = self.store.snapshot()?;
        let schema = self.point_read_schema(&snap, req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let proj = req
            .projection_expr
            .as_deref()
            .map(|p| CompiledProjection::compile(p, &req.expr_attr_names))
            .transpose()?;
        Ok((snap, schema, proj))
    }

    pub(crate) fn prepare_put_item<'a>(&self, req: &'a PutItemReq) -> Result<PreparedPut<'a>> {
        req.table_id.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let condition = req.validate_for_compile(schema.max_item_bytes())?;
        let key = TableKey::from_item(&req.item, &schema.key_schema)?;
        validate_key_against_schema(&key, &schema.key_schema)?;
        validate_platform_key_not_reserved(&schema, &key)?;
        let cond = condition
            .map(CompiledCondition::compile_validated)
            .transpose()?;
        Ok(PreparedPut { schema, key, cond })
    }

    pub(crate) fn prepare_update_item<'a>(
        &self,
        req: &'a UpdateItemReq,
    ) -> Result<PreparedUpdate<'a>> {
        req.table_id.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let expressions = req.validate_for_compile(schema.max_item_bytes())?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        validate_platform_key_not_reserved(&schema, &req.key)?;
        let compiled_update = CompiledUpdate::compile_validated(expressions.update)?;
        let cond = expressions
            .condition
            .map(CompiledCondition::compile_validated)
            .transpose()?;
        Ok(PreparedUpdate {
            schema,
            compiled_update,
            cond,
        })
    }

    pub(crate) fn prepare_delete_item<'a>(
        &self,
        req: &'a DeleteItemReq,
    ) -> Result<PreparedDelete<'a>> {
        // Delete requests use the standard expression limit, which every table supports.
        let condition = req.validate_for_compile()?;
        let schema = self.get_table_schema(req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let cond = condition
            .map(CompiledCondition::compile_validated)
            .transpose()?;
        Ok(PreparedDelete { schema, cond })
    }

    pub(crate) fn put_item_impl(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let PreparedPut { schema, key, cond } = self.prepare_put_item(req)?;
        let max_item_bytes = schema.max_item_bytes();
        self.with_table_io_class(&schema, || {
            let ctx = WriteContext {
                table_id: req.table_id,
                kind: WriteOpKind::PutItem,
            };
            self.bridge.before_write(&ctx)?;

            let returned = self.execute_write_tx_combinable(
                req.table_id,
                &ctx,
                |tx| self.apply_put_item_tx(tx, &schema, req, &key, cond.as_ref()),
                || {
                    let owned_req = req.clone();
                    let prepared_schema = schema.clone();
                    let owned_key = key.clone();
                    Box::new(move |eng, tx| {
                        let owned_cond = owned_req
                            .condition
                            .as_ref()
                            .map(|c| CompiledCondition::compile_with_limit(c, max_item_bytes))
                            .transpose()?;
                        eng.apply_put_item_tx(
                            tx,
                            &prepared_schema,
                            &owned_req,
                            &owned_key,
                            owned_cond.as_ref(),
                        )
                        .map(CombinableOpResult::Attributes)
                    })
                },
                CombinableOpResult::into_attributes,
            )?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            self.record_write(req.table_id);
            Ok(PutItemResp {
                attributes: returned,
            })
        })
    }

    /// The decision cannot share a combined batch with unrelated writes.
    pub(crate) fn put_decision_before_impl(
        &self,
        req: &PutItemReq,
        deadline: model::KvCommitDeadline,
    ) -> Result<()> {
        let PreparedPut { schema, key, cond } = self.prepare_put_item(req)?;
        if schema.name != contracts::table::platform_specs::TX_DECISIONS_TABLE || cond.is_none() {
            return Err(Error::Unauthorized);
        }
        let ctx = WriteContext {
            table_id: req.table_id,
            kind: WriteOpKind::PutItem,
        };
        self.with_table_io_class(&schema, || {
            self.bridge.before_write(&ctx)?;
            self.execute_write_tx(req.table_id, &ctx, |tx| {
                tx.guard_before(deadline, &keys::row_key(req.table_id, &key)?)?;
                self.apply_put_item_tx(tx, &schema, req, &key, cond.as_ref())
                    .map(drop)
            })?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            self.record_write(req.table_id);
            Ok(())
        })
    }

    fn apply_put_item_tx(
        &self,
        tx: &mut TableWriteTx,
        prepared: &TableSchema,
        req: &PutItemReq,
        key: &TableKey,
        cond: Option<&CompiledCondition<'_>>,
    ) -> Result<Option<Item>> {
        let now_ms = (self.now_ms)();
        let schema = self.prepared_write_schema(tx, prepared)?;
        enforce_split_range_tx(tx, req.table_id, &key.pk)?;
        let r_key = keys::row_key(req.table_id, key)?;
        enforce_no_active_2pc_lock(tx, &r_key)?;
        let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
        check_condition(cond, old.logical_item(), ConditionCheck::Put)?;
        apply_item_transition(
            tx,
            ItemTransition {
                schema: &schema,
                partition_id: self.default_partition_id,
                key,
                old: &old,
                new_item: Some(&req.item),
                preencoded_raw: None,
                timestamp_ms: now_ms,
                cdc: CdcEmission::DemandGated,
            },
        )?;
        compute_put_delete_return(req.return_values, old.logical_item(), Some(&req.item))
    }

    pub(crate) fn get_item_impl(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.read_point(req, false)
    }

    /// Owner-only point read for resources participating in guarded publication.
    /// Checking the lock on another snapshot could report false absence after
    /// the decision but before delivery, including on a promoted replica.
    pub fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        if !req.consistent_read {
            return Err(Error::invalid_input(
                "consistent_read",
                "required for settled reads",
            ));
        }
        self.read_point(req, true)
    }

    fn read_point(&self, req: &GetItemReq, settled: bool) -> Result<GetItemResp> {
        let (snap, schema, proj) = self.prepare_get_item(req)?;
        if settled {
            let row = keys::row_key(req.table_id, &req.key)?;
            let lock = super::codec::PreparedTxRecord::global_lock_key(&row)?;
            if snap
                .get_with(&lock, super::codec::tx_cdc::RowLock::decode)?
                .is_some()
            {
                return Err(TableConflict::ItemLocked.into());
            }
        }
        self.with_table_io_class(&schema, || {
            enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
            let item = load_projected_row(
                &snap,
                self.slab_port().as_ref(),
                req.table_id,
                &req.key,
                proj.as_ref(),
                schema.max_item_bytes(),
            )?;
            self.record_read(req.table_id);
            Ok(GetItemResp { item })
        })
    }

    pub(crate) fn update_item_impl(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let PreparedUpdate {
            schema,
            compiled_update,
            cond,
        } = self.prepare_update_item(req)?;
        let max_item_bytes = schema.max_item_bytes();
        self.with_table_io_class(&schema, || {
            let ctx = WriteContext {
                table_id: req.table_id,
                kind: WriteOpKind::UpdateItem,
            };
            self.bridge.before_write(&ctx)?;

            let returned = self.execute_write_tx_combinable(
                req.table_id,
                &ctx,
                |tx| self.apply_update_item_tx(tx, &schema, req, &compiled_update, cond.as_ref()),
                || {
                    let owned_req = req.clone();
                    let prepared_schema = schema.clone();
                    Box::new(move |eng, tx| {
                        let owned_update =
                            CompiledUpdate::compile_with_limit(&owned_req.update, max_item_bytes)?;
                        let owned_cond = owned_req
                            .condition
                            .as_ref()
                            .map(|c| CompiledCondition::compile_with_limit(c, max_item_bytes))
                            .transpose()?;
                        eng.apply_update_item_tx(
                            tx,
                            &prepared_schema,
                            &owned_req,
                            &owned_update,
                            owned_cond.as_ref(),
                        )
                        .map(CombinableOpResult::Attributes)
                    })
                },
                CombinableOpResult::into_attributes,
            )?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            self.record_write(req.table_id);
            Ok(UpdateItemResp {
                attributes: returned,
            })
        })
    }

    fn apply_update_item_tx(
        &self,
        tx: &mut TableWriteTx,
        prepared: &TableSchema,
        req: &UpdateItemReq,
        compiled_update: &CompiledUpdate<'_>,
        cond: Option<&CompiledCondition<'_>>,
    ) -> Result<Option<Item>> {
        let now_ms = (self.now_ms)();
        let schema = self.prepared_write_schema(tx, prepared)?;
        let max_item_bytes = schema.max_item_bytes();
        enforce_split_range_tx(tx, req.table_id, &req.key.pk)?;
        let r_key = keys::row_key(req.table_id, &req.key)?;
        enforce_no_active_2pc_lock(tx, &r_key)?;
        let old = load_row_preimage_tx(tx, &r_key, max_item_bytes)?;
        check_condition(cond, old.logical_item(), ConditionCheck::Update)?;
        let (new_item, returned) = compiled_update.apply_with_limit(
            old.logical_item(),
            &req.key,
            &schema.key_schema,
            req.return_values,
            max_item_bytes,
        )?;
        apply_item_transition(
            tx,
            ItemTransition {
                schema: &schema,
                partition_id: self.default_partition_id,
                key: &req.key,
                old: &old,
                new_item: Some(&new_item),
                preencoded_raw: None,
                timestamp_ms: now_ms,
                cdc: CdcEmission::DemandGated,
            },
        )?;
        Ok(returned)
    }

    pub(crate) fn delete_item_impl(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let PreparedDelete { schema, cond } = self.prepare_delete_item(req)?;
        let max_item_bytes = schema.max_item_bytes();
        self.with_table_io_class(&schema, || {
            let ctx = WriteContext {
                table_id: req.table_id,
                kind: WriteOpKind::DeleteItem,
            };
            self.bridge.before_write(&ctx)?;

            let returned = self.execute_write_tx_combinable(
                req.table_id,
                &ctx,
                |tx| self.apply_delete_item_tx(tx, &schema, req, cond.as_ref()),
                || {
                    let owned_req = req.clone();
                    let prepared_schema = schema.clone();
                    Box::new(move |eng, tx| {
                        let owned_cond = owned_req
                            .condition
                            .as_ref()
                            .map(|c| CompiledCondition::compile_with_limit(c, max_item_bytes))
                            .transpose()?;
                        eng.apply_delete_item_tx(
                            tx,
                            &prepared_schema,
                            &owned_req,
                            owned_cond.as_ref(),
                        )
                        .map(CombinableOpResult::Attributes)
                    })
                },
                CombinableOpResult::into_attributes,
            )?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            self.record_write(req.table_id);
            Ok(DeleteItemResp {
                attributes: returned,
            })
        })
    }

    fn apply_delete_item_tx(
        &self,
        tx: &mut TableWriteTx,
        prepared: &TableSchema,
        req: &DeleteItemReq,
        cond: Option<&CompiledCondition<'_>>,
    ) -> Result<Option<Item>> {
        let now_ms = (self.now_ms)();
        let schema = self.prepared_write_schema(tx, prepared)?;
        enforce_split_range_tx(tx, req.table_id, &req.key.pk)?;
        let r_key = keys::row_key(req.table_id, &req.key)?;
        enforce_no_active_2pc_lock(tx, &r_key)?;
        let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
        check_condition(cond, old.logical_item(), ConditionCheck::Delete)?;
        if old.item.is_some() {
            apply_item_transition(
                tx,
                ItemTransition {
                    schema: &schema,
                    partition_id: self.default_partition_id,
                    key: &req.key,
                    old: &old,
                    new_item: None,
                    preencoded_raw: None,
                    timestamp_ms: now_ms,
                    cdc: CdcEmission::DemandGated,
                },
            )?;
        }
        compute_put_delete_return(req.return_values, old.logical_item(), None)
    }
}

impl contracts::branch::TableMergePort for TableEngine {
    fn apply_merge_item(
        &self,
        table_id: TableId,
        key: &TableKey,
        item: Option<Item>,
        base_etag: Option<&str>,
        merge: &contracts::branch::MergeCtx,
    ) -> Result<contracts::branch::ApplyOutcome> {
        use branch::{
            codec::{decode_merge_progress, encode_merge_progress},
            keys as br,
        };
        use contracts::branch::{ApplyOutcome, ApplyReport, BranchStatus, MergeStrategy};
        let row_key = keys::row_key(table_id, key)?;
        if row_key != merge.cursor {
            return Err(Error::InvalidArgument(
                "table merge cursor does not identify row".into(),
            ));
        }
        let schema = self.get_table_schema(table_id)?;
        validate_key_against_schema(key, &schema.key_schema)?;
        validate_platform_key_not_reserved(&schema, key)?;
        let put = item.map(|item| PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        });
        let delete = DeleteItemReq {
            table_id,
            key: key.clone(),
            condition: None,
            return_values: contracts::table::ReturnValues::None,
        };
        let (prepared_schema, prepared_put_key) = if let Some(req) = &put {
            let prepared = self.prepare_put_item(req)?;
            if keys::row_key(table_id, &prepared.key)? != row_key {
                return Err(Error::InvalidArgument(
                    "table merge item has different primary key".into(),
                ));
            }
            (prepared.schema, Some(prepared.key))
        } else {
            (self.prepare_delete_item(&delete)?.schema, None)
        };
        if prepared_schema != schema {
            return Err(Error::Conflict(
                "table schema changed during merge preparation".into(),
            ));
        }
        let ctx = WriteContext {
            table_id,
            kind: if put.is_some() {
                WriteOpKind::PutItem
            } else {
                WriteOpKind::DeleteItem
            },
        };
        self.with_table_io_class(&schema, || {
            self.bridge.before_write(&ctx)?;
            let outcome = self.execute_write_tx(table_id, &ctx, |tx| {
                let progress_key = br::branch_merge_key(&merge.merge_id)?;
                let mut progress = tx
                    .get(&progress_key)?
                    .map(|raw| decode_merge_progress(&raw))
                    .transpose()?
                    .ok_or_else(|| Error::Conflict("missing durable merge checkpoint".into()))?;
                let binding = tx.get(&br::branch_merge_binding_key(&merge.source_branch))?;
                let source = tx
                    .get(&br::branch_meta_key(&merge.source_branch))?
                    .map(|raw| branch::decode_ref(&raw))
                    .transpose()?;
                if binding.as_deref() != Some(merge.merge_id.as_bytes())
                    || source.is_none_or(|source| source.status != BranchStatus::Merging)
                {
                    return Err(Error::Conflict(
                        "source branch merge fence is not held".into(),
                    ));
                }
                tx.retain_merge_preimage(row_key.clone())?;
                let current = tx.with_value(&row_key, |raw| Ok(branch::codec::row_etag(raw)))?;
                let conflict = current.as_deref() != base_etag;
                let report = if conflict && merge.strategy == MergeStrategy::FailOnConflict {
                    return Ok(ApplyOutcome::Conflict {
                        main_etag: current,
                        main_version: None,
                    });
                } else if conflict && merge.strategy == MergeStrategy::PreferMain {
                    ApplyReport::Skipped
                } else {
                    match (&put, &prepared_put_key) {
                        (Some(req), Some(put_key)) => {
                            self.apply_put_item_tx(tx, &prepared_schema, req, put_key, None)?;
                        }
                        _ => {
                            self.apply_delete_item_tx(tx, &prepared_schema, &delete, None)?;
                        }
                    }
                    ApplyReport::Applied
                };
                progress.advance(merge, report)?;
                tx.put_branch_kv(&progress_key, &encode_merge_progress(&progress)?)?;
                Ok(ApplyOutcome::Advanced(report))
            })?;
            if let ApplyOutcome::Advanced(report) = outcome {
                self.bridge.after_commit(&ctx, self.store.generation()?)?;
                if report == ApplyReport::Applied {
                    self.record_write(table_id);
                }
            }
            Ok(outcome)
        })
    }
}

