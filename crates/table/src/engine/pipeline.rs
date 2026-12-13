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
        enforce_no_active_2pc_lock(tx, &r_key, None)?;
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
        enforce_no_active_2pc_lock(tx, &r_key, None)?;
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
        enforce_no_active_2pc_lock(tx, &r_key, None)?;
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
        item: Option<&Item>,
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
            item: item.clone(),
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
                    ApplyReport {
                        applied: 0,
                        skipped: 1,
                    }
                } else {
                    match (&put, &prepared_put_key) {
                        (Some(req), Some(put_key)) => {
                            self.apply_put_item_tx(tx, &prepared_schema, req, put_key, None)?;
                        }
                        _ => {
                            self.apply_delete_item_tx(tx, &prepared_schema, &delete, None)?;
                        }
                    }
                    ApplyReport {
                        applied: 1,
                        skipped: 0,
                    }
                };
                progress.advance(merge, report)?;
                tx.put_branch_kv(&progress_key, &encode_merge_progress(&progress)?)?;
                Ok(ApplyOutcome::Advanced(report))
            })?;
            if let ApplyOutcome::Advanced(report) = outcome {
                self.bridge.after_commit(&ctx, self.store.generation()?)?;
                if report.applied != 0 {
                    self.record_write(table_id);
                }
            }
            Ok(outcome)
        })
    }
}

#[cfg(test)]
mod incarnation_fence_tests {
    use super::*;
    use contracts::table::{
        AttributeType, AttributeValue, KeyAttribute, KeyScalar, KeySchema, ProvisionedThroughput,
        ReturnValues, TableOwnership, TablePort, TableSchema,
    };
    use model::Error;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn schema(id: u64, pk_name: &str, created_at_ms: u64) -> TableSchema {
        TableSchema {
            id: TableId(id),
            name: "orders".to_owned(),
            ownership: TableOwnership::User,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: pk_name.to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        }
    }

    #[test]
    fn same_id_delete_recreate_rejects_fenced_write_before_mutating_recreated_table() {
        let (_dir, store) = crate::test_support::temp_store("fence.img", 16 << 20).unwrap();
        let engine = TableEngine::new_for_test(Arc::clone(&store));

        let v1 = schema(42, "tenant_id", 1_000);
        engine.create_table(&v1).unwrap();
        let fenced_v1 = engine.with_schema_fences(&[(v1.id, v1.incarnation_fingerprint())]);

        // Delete and recreate with the SAME TableId(42) and a different partition key.
        engine.delete_table(v1.id).unwrap();
        let v2 = schema(42, "other_pk", 2_000);
        engine.create_table(&v2).unwrap();

        let mut item = Item::new();
        item.insert("tenant_id".into(), AttributeValue::S("alice".into()));
        item.insert("other_pk".into(), AttributeValue::S("victim".into()));

        let err = fenced_v1
            .put_item(&PutItemReq {
                table_id: v1.id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect_err("fenced write from old incarnation must fail closed on recreated table");
        assert!(matches!(err, Error::Conflict(_)), "unexpected err: {err:?}");

        // Verify zero items were written under "victim" on the recreated table.
        let got = engine
            .get_item(&GetItemReq {
                table_id: v2.id,
                key: TableKey {
                    pk: KeyScalar::String("victim".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap();
        assert!(got.item.is_none());
    }

    #[test]
    fn same_id_same_schema_same_timestamp_delete_recreate_persists_distinct_incarnations() {
        let (_dir, store) = crate::test_support::temp_store("incarnation.img", 16 << 20).unwrap();
        let engine = TableEngine::new_for_test(Arc::clone(&store));

        // Both incarnations share the exact same TableId, name, KeySchema, and created_at_ms.
        let template = schema(77, "tenant_id", 1_700_000_000_000);
        engine.create_table(&template).unwrap();
        let persisted_v1 = engine.get_table_schema(template.id).unwrap();
        assert_ne!(persisted_v1.incarnation, 0);

        let fenced_v1 =
            engine.with_schema_fences(&[(persisted_v1.id, persisted_v1.incarnation_fingerprint())]);

        // Authorized write against v1 succeeds through the fenced port.
        let mut item = Item::new();
        item.insert("tenant_id".into(), AttributeValue::S("alice".into()));
        fenced_v1
            .put_item(&PutItemReq {
                table_id: persisted_v1.id,
                item: item.clone(),
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();

        // Delete and recreate with identical ID, name, key schema, and timestamp.
        engine.delete_table(template.id).unwrap();
        engine.create_table(&template).unwrap();
        let persisted_v2 = engine.get_table_schema(template.id).unwrap();
        assert_ne!(persisted_v2.incarnation, 0);
        assert_ne!(persisted_v1.incarnation, persisted_v2.incarnation);
        assert_ne!(
            persisted_v1.incarnation_fingerprint(),
            persisted_v2.incarnation_fingerprint()
        );

        // Stale v1 fence MUST reject writes against the same-ID, same-timestamp replacement.
        let err = fenced_v1
            .put_item(&PutItemReq {
                table_id: persisted_v2.id,
                item: item.clone(),
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect_err("same-ID same-timestamp replacement must reject stale incarnation fence");
        assert!(matches!(err, Error::Conflict(_)), "unexpected err: {err:?}");

        // Fenced port must also fail closed when targeting a TableId not present in its fence set.
        let mut other = schema(88, "tenant_id", 1_700_000_000_000);
        other.name = "other_orders".to_owned();
        engine.create_table(&other).unwrap();
        let unfenced_err = fenced_v1
            .put_item(&PutItemReq {
                table_id: other.id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect_err("fenced engine must reject operations on unfenced TableId");
        assert!(
            matches!(unfenced_err, Error::Conflict(_)),
            "unexpected err: {unfenced_err:?}"
        );
    }

    #[test]
    fn reopen_store_with_pre_upgrade_v1_schema_and_fence_mixed_version_recreation() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("pre_upgrade_v1.img");

        let template = schema(42, "tenant_id", 1_700_000_000_000);
        let mut alice = Item::new();
        alice.insert("tenant_id".into(), AttributeValue::S("alice".into()));

        // Phase 1: Create table + item, then overwrite both persisted schema keys with exact
        // pre-upgrade v1 binary bytes (FrameKind::TableSchema = 2, without trailing incarnation u64).
        {
            let store = crate::test_support::open_store(&img);
            let engine = TableEngine::new_for_test(Arc::clone(&store));
            engine.create_table(&template).unwrap();
            engine
                .put_item(&PutItemReq {
                    table_id: template.id,
                    item: alice.clone(),
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .unwrap();

            let global_id_key =
                crate::engine::schema_cache::global_table_id_key(template.id).unwrap();
            let local_schema_key = crate::keys::meta_key(template.id, b"schema").unwrap();
            let snap = store.snapshot().unwrap();
            let v3_val = snap
                .get(&global_id_key)
                .unwrap()
                .expect("v3 schema present");
            let v3_bytes = v3_val.as_ref();
            assert_eq!(v3_bytes[6], 11, "new writes must persist TableSchemaV3");
            assert!(v3_bytes.len() > 24);
            // Verify golden pre-upgrade v2 bytes (tag 10, without v3 schema_version + stream_spec
            // suffix) still decode cleanly with default stream/version fields.
            let mut v2_bytes = v3_bytes[..v3_bytes.len() - 9].to_vec();
            v2_bytes[6] = 10; // legacy FrameKind::TableSchemaV2 (v2)
            let decoded_v2 = contracts::table::decode_table_schema(&v2_bytes).unwrap();
            assert_ne!(decoded_v2.incarnation, 0);
            assert_eq!(decoded_v2.schema_version, 0);
            assert_eq!(decoded_v2.stream_specification, None);

            // Strip v3 suffix (8-byte schema_version + 1-byte None stream_specification) and
            // v2 incarnation (8 bytes) to synthesize exact pre-upgrade v1 bytes.
            let mut v1_bytes = v3_bytes[..v3_bytes.len() - 17].to_vec();
            v1_bytes[6] = 2; // legacy FrameKind::TableSchema (v1)
            let decoded_v1 = contracts::table::decode_table_schema(&v1_bytes).unwrap();
            assert_eq!(decoded_v1.incarnation, 0);
            assert_eq!(decoded_v1.schema_version, 0);
            assert_eq!(decoded_v1.stream_specification, None);

            store
                .commit_kv_ops(
                    &[
                        volume::KvOp::Put(&global_id_key, &v1_bytes),
                        volume::KvOp::Put(&local_schema_key, &v1_bytes),
                    ],
                    std::time::Duration::from_secs(5),
                )
                .unwrap();
        }

        // Phase 2: Reopen the persisted store from disk with a fresh TableEngine.
        let store = crate::test_support::open_store(&img);
        let engine = TableEngine::new_for_test(Arc::clone(&store));

        let reopened = engine.get_table_schema(template.id).unwrap();
        assert_eq!(reopened.incarnation, 0);
        assert_eq!(reopened.schema_version, 0);
        assert_eq!(reopened.stream_specification, None);
        let table_name = contracts::table::TableName::parse(&template.name).unwrap();
        assert_eq!(
            engine.get_table_schema_by_name(&table_name).unwrap(),
            reopened
        );
        let listed = engine.list_tables().unwrap();
        assert_eq!(listed, vec![(*reopened).clone()]);

        let v1_fp = reopened.incarnation_fingerprint();
        assert_ne!(v1_fp, 0);

        // Both unfenced (pre-upgrade client) and fenced (upgraded gateway) reads/writes succeed.
        let got_unfenced = engine
            .get_item(&GetItemReq {
                table_id: template.id,
                key: TableKey {
                    pk: KeyScalar::String("alice".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap();
        assert_eq!(got_unfenced.item, Some(alice.clone()));

        let fenced_v1 = engine.with_schema_fences(&[(template.id, v1_fp)]);
        let mut bob = Item::new();
        bob.insert("tenant_id".into(), AttributeValue::S("bob".into()));
        fenced_v1
            .put_item(&PutItemReq {
                table_id: template.id,
                item: bob,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();

        // Zero fence fingerprint always fails closed.
        let zero_fenced = engine.with_schema_fences(&[(template.id, 0)]);
        let zero_err = zero_fenced
            .get_item(&GetItemReq {
                table_id: template.id,
                key: TableKey {
                    pk: KeyScalar::String("alice".into()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .expect_err("zero incarnation fence must fail closed");
        assert!(matches!(zero_err, Error::Conflict(_)));

        // Creating a new table in the reopened store allocates a non-zero v2 incarnation.
        let mut new_table = schema(43, "tenant_id", 1_700_000_000_000);
        new_table.name = "events".to_owned();
        engine.create_table(&new_table).unwrap();
        let persisted_new = engine.get_table_schema(new_table.id).unwrap();
        assert_ne!(persisted_new.incarnation, 0);

        // Deleting and recreating the pre-upgrade table with identical ID, name, key schema,
        // and timestamp upgrades it to a non-zero v2 incarnation and fences out stale v1 callers.
        engine.delete_table(template.id).unwrap();
        engine.create_table(&template).unwrap();
        let recreated = engine.get_table_schema(template.id).unwrap();
        assert_ne!(recreated.incarnation, 0);
        assert_ne!(recreated.incarnation_fingerprint(), v1_fp);

        let stale_err = fenced_v1
            .put_item(&PutItemReq {
                table_id: template.id,
                item: alice.clone(),
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect_err("stale pre-upgrade v1 fence must fail closed after recreation");
        assert!(matches!(stale_err, Error::Conflict(_)));

        let fenced_v2 =
            engine.with_schema_fences(&[(template.id, recreated.incarnation_fingerprint())]);
        fenced_v2
            .put_item(&PutItemReq {
                table_id: template.id,
                item: alice,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
    }
}

#[cfg(test)]
mod point_read_tests;
