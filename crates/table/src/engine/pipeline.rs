//! Unit-of-work mutation pipeline for single-item CRUD and bounded batch operations.

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        branch_view::{ReadView, non_main_selector},
        cdc_gate::CdcEmission,
        codec::{decode_row_from_snapshot_with_limit, row_is_expired},
        projection::{
            ItemTransition, RowPreimage, apply_item_transition, apply_item_transition_with_row_key,
            enforce_split_range_snapshot, enforce_split_range_tx, load_row_preimage_tx,
            validate_key_against_schema, validate_platform_key_not_reserved,
        },
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::{TableWriteTx, combiner::QueuedWriteTask},
    },
    expr::{CompiledCondition, CompiledProjection, CompiledUpdate, compute_put_delete_return},
    keys,
};
use contracts::{
    branch::BranchSelector,
    table::{
        ConditionCheck, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, Item, PutItemReq,
        PutItemResp, TableBranchContext, TableConflict, TableId, TableKey, TableSchema,
        UpdateItemReq, UpdateItemResp,
    },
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
    view: &ReadView,
    slab: &dyn contracts::slab::SlabPort,
    table_id: TableId,
    key: &TableKey,
    row_key: Option<Vec<u8>>,
    proj: Option<&CompiledProjection>,
    max_item_bytes: usize,
) -> Result<Option<Item>> {
    let r_key = match row_key {
        Some(k) => k,
        None => {
            #[cfg(test)]
            super::projection::ROW_KEY_ENCODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            keys::row_key(table_id, key)?
        }
    };
    view.with_live_row(snap, &r_key, |raw| {
        let doc = decode_row_from_snapshot_with_limit(snap, slab, raw, max_item_bytes)?;
        Ok(match proj {
            Some(p) => p.apply_owned(doc),
            None => doc,
        })
    })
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

    fn execute_item_write_combinable(
        &self,
        schema: &TableSchema,
        kind: WriteOpKind,
        inline: impl FnOnce(&mut TableWriteTx) -> Result<Option<Item>>,
        into_queued: impl FnOnce() -> QueuedWriteTask,
    ) -> Result<Option<Item>> {
        let table_id = schema.id;
        self.with_table_io_class(schema, || {
            let ctx = WriteContext { table_id, kind };
            self.bridge.before_write(&ctx)?;
            let returned = self.execute_write_tx_combinable(table_id, &ctx, inline, into_queued)?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            self.record_write(table_id);
            Ok(returned)
        })
    }

    fn prepare_item_write_tx(
        &self,
        tx: &mut TableWriteTx,
        prepared: &TableSchema,
        key: &TableKey,
        row_key: Option<Vec<u8>>,
        cond: Option<&CompiledCondition<'_>>,
        check: ConditionCheck,
    ) -> Result<(Arc<TableSchema>, Vec<u8>, RowPreimage)> {
        let schema = self.prepared_write_schema(tx, prepared)?;
        enforce_split_range_tx(tx, schema.id, &key.pk)?;
        let r_key = match row_key {
            Some(k) => k,
            None => {
                #[cfg(test)]
                super::projection::ROW_KEY_ENCODES
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                keys::row_key(schema.id, key)?
            }
        };
        enforce_no_active_2pc_lock(tx, &r_key)?;
        let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
        check_condition(cond, old.logical_item(), check)?;
        Ok((schema, r_key, old))
    }

    pub(crate) fn put_item_impl(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let PreparedPut { schema, key, cond } = self.prepare_put_item(req)?;
        let max_item_bytes = schema.max_item_bytes();
        let attributes = self.execute_item_write_combinable(
            &schema,
            WriteOpKind::PutItem,
            |tx| self.apply_put_item_tx(tx, &schema, req, &key, cond.as_ref(), None),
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
                        None,
                    )
                })
            },
        )?;
        Ok(PutItemResp { attributes })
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
                #[cfg(test)]
                super::projection::ROW_KEY_ENCODES
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let r_key = keys::row_key(req.table_id, &key)?;
                tx.guard_before(deadline, &r_key)?;
                self.apply_put_item_tx(tx, &schema, req, &key, cond.as_ref(), Some(r_key))
                    .map(drop)
            })?;
            self.bridge.after_commit(&ctx, self.store.generation()?)?;
            self.record_write(req.table_id);
            Ok(())
        })
    }

    pub(crate) fn stage_demand_gated_transition(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        key: &TableKey,
        old: &RowPreimage,
        new_item: Option<&Item>,
        timestamp_ms: u64,
    ) -> Result<()> {
        apply_item_transition(
            tx,
            ItemTransition {
                schema,
                partition_id: self.default_partition_id,
                key,
                old,
                new_item,
                preencoded_raw: None,
                timestamp_ms,
                cdc: CdcEmission::DemandGated,
            },
        )
    }

    fn stage_demand_gated_transition_with_key(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        key: &TableKey,
        old: &RowPreimage,
        new_item: Option<&Item>,
        timestamp_ms: u64,
        row_key: Vec<u8>,
    ) -> Result<()> {
        apply_item_transition_with_row_key(
            tx,
            ItemTransition {
                schema,
                partition_id: self.default_partition_id,
                key,
                old,
                new_item,
                preencoded_raw: None,
                timestamp_ms,
                cdc: CdcEmission::DemandGated,
            },
            row_key,
        )
    }

    fn apply_put_item_tx(
        &self,
        tx: &mut TableWriteTx,
        prepared: &TableSchema,
        req: &PutItemReq,
        key: &TableKey,
        cond: Option<&CompiledCondition<'_>>,
        row_key: Option<Vec<u8>>,
    ) -> Result<Option<Item>> {
        let now_ms = (self.now_ms)();
        let (schema, r_key, old) =
            self.prepare_item_write_tx(tx, prepared, key, row_key, cond, ConditionCheck::Put)?;
        self.stage_demand_gated_transition_with_key(
            tx,
            &schema,
            key,
            &old,
            Some(&req.item),
            now_ms,
            r_key,
        )?;
        compute_put_delete_return(req.return_values, old.logical_item(), Some(&req.item))
    }

    pub(crate) fn get_item_impl(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.read_point(req, false, None)
    }

    pub fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<GetItemResp> {
        self.read_point(req, false, non_main_selector(ctx).as_ref())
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
        self.read_point(req, true, None)
    }

    fn read_point(
        &self,
        req: &GetItemReq,
        settled: bool,
        selector: Option<&BranchSelector>,
    ) -> Result<GetItemResp> {
        let (snap, schema, proj) = self.prepare_get_item(req)?;
        if selector.is_some() {
            schema.require_branchable()?;
        }
        let settled_row_key = if settled {
            #[cfg(test)]
            super::projection::ROW_KEY_ENCODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let row = keys::row_key(req.table_id, &req.key)?;
            let lock = super::codec::PreparedTxRecord::global_lock_key(&row)?;
            if snap
                .get_with(&lock, super::codec::tx_cdc::RowLock::decode)?
                .is_some()
            {
                return Err(TableConflict::ItemLocked.into());
            }
            Some(row)
        } else {
            None
        };
        self.with_table_io_class(&schema, || {
            let view = ReadView::open(&snap, selector)?;
            enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
            let item = load_projected_row(
                &snap,
                &view,
                self.slab_port().as_ref(),
                req.table_id,
                &req.key,
                settled_row_key,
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
        let attributes = self.execute_item_write_combinable(
            &schema,
            WriteOpKind::UpdateItem,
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
                })
            },
        )?;
        Ok(UpdateItemResp { attributes })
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
        let (schema, r_key, old) =
            self.prepare_item_write_tx(tx, prepared, &req.key, None, cond, ConditionCheck::Update)?;
        let (new_item, returned) = compiled_update.apply_with_limit(
            old.logical_item(),
            &req.key,
            &schema.key_schema,
            req.return_values,
            schema.max_item_bytes(),
        )?;
        self.stage_demand_gated_transition_with_key(
            tx,
            &schema,
            &req.key,
            &old,
            Some(&new_item),
            now_ms,
            r_key,
        )?;
        Ok(returned)
    }

    pub(crate) fn delete_item_impl(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let PreparedDelete { schema, cond } = self.prepare_delete_item(req)?;
        let max_item_bytes = schema.max_item_bytes();
        let attributes = self.execute_item_write_combinable(
            &schema,
            WriteOpKind::DeleteItem,
            |tx| self.apply_delete_item_tx(tx, &schema, req, cond.as_ref(), None),
            || {
                let (owned_req, prepared_schema) = (req.clone(), schema.clone());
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
                        None,
                    )
                })
            },
        )?;
        Ok(DeleteItemResp { attributes })
    }

    fn apply_delete_item_tx(
        &self,
        tx: &mut TableWriteTx,
        prepared: &TableSchema,
        req: &DeleteItemReq,
        cond: Option<&CompiledCondition<'_>>,
        row_key: Option<Vec<u8>>,
    ) -> Result<Option<Item>> {
        let now_ms = (self.now_ms)();
        let (schema, r_key, old) = self.prepare_item_write_tx(
            tx,
            prepared,
            &req.key,
            row_key,
            cond,
            ConditionCheck::Delete,
        )?;
        if old.item.is_some() {
            self.stage_demand_gated_transition_with_key(
                tx, &schema, &req.key, &old, None, now_ms, r_key,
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
        #[cfg(test)]
        super::projection::ROW_KEY_ENCODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
                            self.apply_put_item_tx(
                                tx,
                                &prepared_schema,
                                req,
                                put_key,
                                None,
                                Some(row_key),
                            )?;
                        }
                        _ => {
                            self.apply_delete_item_tx(
                                tx,
                                &prepared_schema,
                                &delete,
                                None,
                                Some(row_key),
                            )?;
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

#[cfg(test)]
mod w22_table_tests {
    use super::*;
    use crate::engine::projection::ROW_KEY_ENCODES;
    use contracts::table::{
        AttributeType, AttributeValue, ConditionExpr, KeyAttribute, KeyScalar, KeySchema,
        ProvisionedThroughput, ReturnValues, TableOwnership, TablePort, UpdateExpr,
    };
    use std::collections::BTreeMap;
    use std::sync::atomic::Ordering;
    use volume::{Store, device::Group};

    fn make_engine() -> (tempfile::TempDir, TableEngine, TableId) {
        let dir = tempfile::tempdir().unwrap();
        let group = Group::create_image(dir.path().join("t.img"), 64 * 1024 * 1024).unwrap();
        let store = Arc::new(Store::new(group, Default::default()).unwrap());
        let slab = Arc::new(
            replication::slab::SlabFabric::open_embedded_container(
                store.block_container(),
                Some(Arc::clone(&store)),
            )
            .unwrap(),
        );
        let engine = TableEngine::new(store, slab);
        let tid = TableId(42);
        engine
            .create_table(&TableSchema {
                id: tid,
                name: "w22".into(),
                ownership: TableOwnership::user("root"),
                key_schema: KeySchema {
                    partition_key: KeyAttribute {
                        name: "pk".into(),
                        kind: AttributeType::String,
                    },
                    sort_key: Some(KeyAttribute {
                        name: "sk".into(),
                        kind: AttributeType::String,
                    }),
                },
                lsis: vec![],
                gsis: vec![],
                vector_indexes: vec![],
                sparse_indexes: vec![],
                payload_indexes: vec![],
                multi_vector_indexes: vec![],
                ttl: None,
                throughput: ProvisionedThroughput::default(),
                created_at_ms: 1_700_000_000_000,
                incarnation: 0,
                stream_specification: None,
                schema_version: 0,
            })
            .unwrap();
        (dir, engine, tid)
    }

    fn count_encodes<R>(f: impl FnOnce() -> R) -> (R, usize) {
        ROW_KEY_ENCODES.store(0, Ordering::SeqCst);
        let r = f();
        (r, ROW_KEY_ENCODES.load(Ordering::SeqCst))
    }

    #[test]
    fn single_row_key_encode_and_write_guards() {
        let (_dir, engine, tid) = make_engine();
        let key = TableKey {
            pk: KeyScalar::String("p1".into()),
            sk: Some(KeyScalar::String("s1".into())),
        };
        let put_req = PutItemReq {
            table_id: tid,
            item: BTreeMap::from([
                ("pk".into(), AttributeValue::S("p1".into())),
                ("sk".into(), AttributeValue::S("s1".into())),
                ("v".into(), AttributeValue::S("hello".into())),
                ("n".into(), AttributeValue::N("1".into())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        };
        let (r, enc) = count_encodes(|| engine.put_item(&put_req));
        assert!(r.is_ok(), "{r:?}");
        assert_eq!(enc, 1, "put_item must encode row_key once");

        let get_req = GetItemReq {
            table_id: tid,
            key: key.clone(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        };
        let (r, enc) = count_encodes(|| engine.get_item(&get_req));
        assert_eq!(
            r.unwrap().item.unwrap().get("v"),
            Some(&AttributeValue::S("hello".into()))
        );
        assert_eq!(enc, 1, "get_item must encode row_key once");

        let settled_req = GetItemReq {
            consistent_read: true,
            ..get_req
        };
        let (r, enc) = count_encodes(|| engine.get_settled_item(&settled_req));
        assert!(r.unwrap().item.is_some());
        assert_eq!(enc, 1, "get_settled_item must encode row_key once");

        let upd_req = UpdateItemReq {
            table_id: tid,
            key: key.clone(),
            update: UpdateExpr {
                expression: "SET v = :nv".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":nv".into(),
                    AttributeValue::S("world".into()),
                )]),
            },
            condition: Some(ConditionExpr {
                expression: "n = :expected".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":expected".into(),
                    AttributeValue::N("1".into()),
                )]),
            }),
            return_values: ReturnValues::AllNew,
        };
        let (r, enc) = count_encodes(|| engine.update_item(&upd_req));
        assert_eq!(
            r.unwrap().attributes.unwrap().get("v"),
            Some(&AttributeValue::S("world".into()))
        );
        assert_eq!(enc, 1, "update_item must encode row_key once");

        let bad_key_upd = UpdateItemReq {
            table_id: tid,
            key: key.clone(),
            update: UpdateExpr {
                expression: "SET pk = :other".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":other".into(),
                    AttributeValue::S("p2".into()),
                )]),
            },
            condition: None,
            return_values: ReturnValues::None,
        };
        let (r, enc) = count_encodes(|| engine.update_item(&bad_key_upd));
        assert!(r.is_err(), "update changing primary key must fail");
        assert_eq!(enc, 1);

        let fail_cond = DeleteItemReq {
            table_id: tid,
            key: key.clone(),
            condition: Some(ConditionExpr {
                expression: "n = :expected".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":expected".into(),
                    AttributeValue::N("99".into()),
                )]),
            }),
            return_values: ReturnValues::None,
        };
        let (r, enc) = count_encodes(|| engine.delete_item(&fail_cond));
        assert!(matches!(r, Err(Error::Conflict(_))));
        assert_eq!(enc, 1);

        let del_req = DeleteItemReq {
            table_id: tid,
            key,
            condition: None,
            return_values: ReturnValues::AllOld,
        };
        let (r, enc) = count_encodes(|| engine.delete_item(&del_req));
        assert!(r.unwrap().attributes.is_some());
        assert_eq!(enc, 1, "delete_item must encode row_key once");
    }
}
