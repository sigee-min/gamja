//! Unit-of-work mutation pipeline for single-item CRUD and bounded batch operations.

mod merge;
mod read;

pub(super) use read::decode_and_project_row;

use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        cdc_gate::CdcEmission,
        projection::{
            ItemTransition, RowPreimage, apply_item_transition, apply_item_transition_with_row_key,
            enforce_split_range_tx, load_row_preimage_tx, validate_key_against_schema,
            validate_platform_key_not_reserved,
        },
        tx_2pc::enforce_no_active_2pc_lock,
        write_tx::{TableWriteTx, combiner::QueuedWriteTask},
    },
    expr::{CompiledCondition, CompiledUpdate, compute_put_delete_return},
    keys,
};
use contracts::table::{
    ConditionCheck, DeleteItemReq, DeleteItemResp, Item, PutItemReq, PutItemResp, ReturnValues,
    TableConflict, TableId, TableKey, TableSchema, UpdateItemReq, UpdateItemResp,
};
use model::{Error, Result};
use std::sync::Arc;

pub(super) struct PutDeleteOp<'a, 'b> {
    pub(super) key: &'a TableKey,
    pub(super) new_item: Option<&'a Item>,
    pub(super) return_values: ReturnValues,
    pub(super) cond: Option<&'a CompiledCondition<'b>>,
    pub(super) row_key: Option<Vec<u8>>,
}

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

pub(super) fn encode_row_key(table_id: TableId, key: &TableKey) -> Result<Vec<u8>> {
    #[cfg(test)]
    super::projection::ROW_KEY_ENCODES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    keys::row_key(table_id, key)
}

impl TableEngine {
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
            None => encode_row_key(schema.id, key)?,
        };
        enforce_no_active_2pc_lock(tx, &r_key)?;
        let old = load_row_preimage_tx(tx, &r_key, schema.max_item_bytes())?;
        check_condition(cond, old.logical_item(), check)?;
        Ok((schema, r_key, old))
    }

    fn exec_put_delete(
        &self,
        schema: &Arc<TableSchema>,
        key: &TableKey,
        item: Option<&Item>,
        cond: Option<&CompiledCondition<'_>>,
        raw_cond: Option<&contracts::table::ConditionExpr>,
        rv: ReturnValues,
    ) -> Result<Option<Item>> {
        let kind = if item.is_some() {
            WriteOpKind::PutItem
        } else {
            WriteOpKind::DeleteItem
        };
        let max = schema.max_item_bytes();
        self.execute_item_write_combinable(
            schema,
            kind,
            |tx| {
                self.apply_put_delete_tx(
                    tx,
                    schema,
                    PutDeleteOp {
                        key,
                        new_item: item,
                        return_values: rv,
                        cond,
                        row_key: None,
                    },
                )
            },
            || {
                let (s, k, it, rc) = (
                    Arc::clone(schema),
                    key.clone(),
                    item.cloned(),
                    raw_cond.cloned(),
                );
                Box::new(move |eng, tx| {
                    let c = rc
                        .as_ref()
                        .map(|c| CompiledCondition::compile_with_limit(c, max))
                        .transpose()?;
                    eng.apply_put_delete_tx(
                        tx,
                        &s,
                        PutDeleteOp {
                            key: &k,
                            new_item: it.as_ref(),
                            return_values: rv,
                            cond: c.as_ref(),
                            row_key: None,
                        },
                    )
                })
            },
        )
    }

    pub(crate) fn put_item_impl(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let PreparedPut { schema, key, cond } = self.prepare_put_item(req)?;
        let attributes = self.exec_put_delete(
            &schema,
            &key,
            Some(&req.item),
            cond.as_ref(),
            req.condition.as_ref(),
            req.return_values,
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
                let r_key = encode_row_key(req.table_id, &key)?;
                tx.guard_before(deadline, &r_key)?;
                self.apply_put_delete_tx(
                    tx,
                    &schema,
                    PutDeleteOp {
                        key: &key,
                        new_item: Some(&req.item),
                        return_values: req.return_values,
                        cond: cond.as_ref(),
                        row_key: Some(r_key),
                    },
                )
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
            self.demand_gated_transition(schema, key, old, new_item, timestamp_ms),
        )
    }

    fn demand_gated_transition<'a>(
        &self,
        schema: &'a TableSchema,
        key: &'a TableKey,
        old: &'a RowPreimage,
        new_item: Option<&'a Item>,
        timestamp_ms: u64,
    ) -> ItemTransition<'a> {
        ItemTransition {
            schema,
            partition_id: self.default_partition_id,
            key,
            old,
            new_item,
            preencoded_raw: None,
            timestamp_ms,
            cdc: CdcEmission::DemandGated,
        }
    }

    pub(super) fn apply_put_delete_tx(
        &self,
        tx: &mut TableWriteTx,
        prepared: &TableSchema,
        op: PutDeleteOp<'_, '_>,
    ) -> Result<Option<Item>> {
        let check = if op.new_item.is_some() {
            ConditionCheck::Put
        } else {
            ConditionCheck::Delete
        };
        let now_ms = (self.now_ms)();
        let (schema, r_key, old) =
            self.prepare_item_write_tx(tx, prepared, op.key, op.row_key, op.cond, check)?;
        if op.new_item.is_some() || old.item.is_some() {
            let transition =
                self.demand_gated_transition(&schema, op.key, &old, op.new_item, now_ms);
            apply_item_transition_with_row_key(tx, transition, r_key)?;
        }
        compute_put_delete_return(op.return_values, old.logical_item(), op.new_item)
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
        let transition =
            self.demand_gated_transition(&schema, &req.key, &old, Some(&new_item), now_ms);
        apply_item_transition_with_row_key(tx, transition, r_key)?;
        Ok(returned)
    }

    pub(crate) fn delete_item_impl(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let PreparedDelete { schema, cond } = self.prepare_delete_item(req)?;
        let attributes = self.exec_put_delete(
            &schema,
            &req.key,
            None,
            cond.as_ref(),
            req.condition.as_ref(),
            req.return_values,
        )?;
        Ok(DeleteItemResp { attributes })
    }
}

#[cfg(test)]
mod w22_table_tests {
    use super::*;
    use crate::engine::projection::ROW_KEY_ENCODES;
    use contracts::table::{
        AttributeType, AttributeValue, ConditionExpr, GetItemReq, KeyAttribute, KeyScalar,
        KeySchema, ProvisionedThroughput, ReturnValues, TableOwnership, TablePort, UpdateExpr,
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
                lsis: vec![contracts::table::LocalSecondaryIndex {
                    name: "by_value".into(),
                    sort_key: KeyAttribute {
                        name: "v".into(),
                        kind: AttributeType::String,
                    },
                    projection: contracts::table::Projection::KeysOnly,
                }],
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
        let mut put_req = PutItemReq {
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

        use contracts::table::{FilterExpr, KeyCondition, QueryReq};
        let s = |v: &str| AttributeValue::S(v.into());
        for (sk, v) in [("s1", "v1"), ("s2", "v2")] {
            put_req.item = BTreeMap::from([
                ("pk".into(), s("p1")),
                ("sk".into(), s(sk)),
                ("v".into(), s(v)),
                ("doc".into(), s(include_str!("../../../../README.md"))),
            ]);
            engine.put_item(&put_req).unwrap();
        }
        let key = |sk: &str| TableKey {
            pk: KeyScalar::String("p1".into()),
            sk: Some(KeyScalar::String(sk.into())),
        };
        let query = |limit, after: Option<&str>, excl: Option<&str>| QueryReq {
            table_id: tid,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :p".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":p".into(), s("p1"))]),
            },
            filter: excl.map(|v| FilterExpr {
                expression: "v <> :x".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":x".into(), s(v))]),
            }),
            selection: contracts::table::QuerySelection::Specific("sk".into()),
            expr_attr_names: BTreeMap::new(),
            scan_index_forward: true,
            consistent_read: false,
            limit,
            exclusive_start_key: after.map(key),
        };
        for (limit, after, excl, want, cursor) in [
            (2, None, None, &["s1", "s2"][..], None),
            (1, None, None, &["s1"][..], Some("s1")),
            (1, Some("s1"), None, &["s2"][..], None),
            (1, None, Some("v1"), &[][..], Some("s1")),
            (2, None, Some("v1"), &["s2"][..], None),
            (1, Some("s1"), Some("v2"), &[][..], None),
        ] {
            let resp = engine.query(&query(limit, after, excl)).unwrap();
            let items: Vec<_> = want
                .iter()
                .map(|sk| BTreeMap::from([("sk".into(), s(sk))]))
                .collect();
            assert_eq!(resp.items, items);
            assert_eq!(resp.last_evaluated_key, cursor.map(key));
            assert_eq!(resp.scanned_count, limit);
        }
        // An empty slab cannot serve the document. Covered reads still succeed.
        let (_empty_dir, empty, _) = make_engine();
        let covered = TableEngine::new(engine.store().clone(), empty.slab_port().clone());
        let mut req = query(1, None, None);
        req.index_name = Some("by_value".into());
        assert_eq!(covered.query(&req).unwrap().items[0]["sk"], s("s1"));
        req.selection = contracts::table::QuerySelection::All;
        assert!(covered.query(&req).is_err());
        // Leave the index entry behind to exercise the live-row guard.
        let mut tx = engine.store().begin_write().unwrap();
        tx.delete(&crate::keys::row_key(tid, &key("s1")).unwrap())
            .unwrap();
        tx.commit().unwrap();
        let page = engine.query(&req).unwrap();
        assert_eq!(page.items[0]["sk"], s("s2"));
        assert_eq!(page.scanned_count, 1);
        assert!(page.last_evaluated_key.is_none());
    }
}
