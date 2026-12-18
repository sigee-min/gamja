use super::*;
use contracts::{
    branch::{BranchDiffKind, BranchStatus},
    table::DeleteItemReq,
};
use model::Error;

fn config(dir: &tempfile::TempDir) -> gamja_agent::AgentConfig {
    k4_agent_cfg(
        "merge-keys",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    )
}

fn spec(composite: bool) -> TableSpec {
    let mut spec: TableSpec = j(r#"{
        "name":"composite_keys",
        "ownership":{"User":{"namespace":"root"}},
        "key_schema":{"partition_key":{"name":"pk","kind":"String"},
                      "sort_key":{"name":"sk","kind":"Number"}}
    }"#);
    if !composite {
        spec.name = "simple_keys".into();
        spec.key_schema.sort_key = None;
    }
    spec
}

fn diff_req(id: &BranchId) -> DiffBranchReq {
    DiffBranchReq {
        source_branch: id.clone(),
        target_branch: BranchId::main(),
        cursor: None,
        limit: None,
    }
}

#[test]
fn malformed_table_tombstones_reject_before_fence_and_progress() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let node = AgentNode::start(config(&dir))?;
    assert_eq!(node.microstore_router().shards().len(), 4);
    let router = node.table_router().expect("table router");
    let simple = router.create_table(&spec(false))?;
    let composite = router.create_table(&spec(true))?;
    let string = KeyScalar::String("bad".into());
    let number = KeyScalar::Number("1".into());
    for (case, schema, pk, sk) in [
        ("missing", &composite, string.clone(), None),
        ("extra", &simple, string.clone(), Some(number.clone())),
        ("wrong-pk", &composite, number.clone(), Some(number)),
        ("wrong-sk", &composite, string.clone(), Some(string)),
    ] {
        let rt = router.engine_for_table(schema.id)?;
        let store = rt.branch_store();
        // Give the tombstone a real base so it cannot disappear as a no-op.
        let seed = test_put(schema.id, case, "base");
        rt.put_item(&seed)?;
        let seed_key = TableKey::from_item(&seed.item, &schema.key_schema)?;
        let bytes = store
            .store()
            .get(&table::keys::row_key(schema.id, &seed_key)?)?
            .unwrap();
        let raw = table::keys::row_key(schema.id, &TableKey { pk, sk })?;
        store.put_main(&raw, &bytes)?;
        let id = BranchId::parse(case)?;
        create_table_branch(&rt, &id, &schema.name, None)?;
        store.open_view(&id, None)?.delete(&raw)?;
        let before = rt.branch_store().get_branch(&id)?;
        assert_eq!(before.status, BranchStatus::Active);
        assert!(!store.has_merge_id(case)?);
        let generation = store.store().generation()?;
        assert!(
            matches!(
                rt.branch_store().diff_branches(&diff_req(&id)),
                Err(Error::InvalidArgument(_))
            ),
            "{case}"
        );
        assert!(
            matches!(
                rt.branch_store().merge_branch(&test_merge_req(&id, case)),
                Err(Error::InvalidArgument(_))
            ),
            "{case}"
        );
        assert_eq!(rt.branch_store().get_branch(&id)?, before, "{case}");
        assert!(!store.has_merge_id(case)?, "{case}");
        assert_eq!(store.store().generation()?, generation, "{case}");
    }
    drop(router);
    node.shutdown()
}

#[test]
fn simple_and_composite_puts_and_tombstones_survive_diff_and_merge_restart() -> Result<()> {
    for composite in [false, true] {
        let dir = tempfile::tempdir()?;
        let cfg = config(&dir);
        let node = AgentNode::start(cfg.clone())?;
        assert_eq!(node.microstore_router().shards().len(), 4);
        let router = node.table_router().expect("table router");
        let schema = router.create_table(&spec(composite))?;
        let rt = router.engine_for_table(schema.id)?;
        let id = BranchId::parse("valid-keys")?;
        let ctx = branch_context(&id);
        let key_item = |pk: &str| {
            let mut item = Item::from([("pk".into(), AttributeValue::S(pk.into()))]);
            if composite {
                item.insert("sk".into(), AttributeValue::N("1".into()));
            }
            item
        };
        let put = |pk| PutItemReq {
            table_id: schema.id,
            item: key_item(pk),
            condition: None,
            return_values: ReturnValues::None,
        };
        rt.put_item(&put("old"))?;
        create_table_branch(&rt, &id, &schema.name, None)?;
        rt.engine().put_item_branch(&put("new"), Some(&ctx))?;
        let old = TableKey::from_item(&key_item("old"), &schema.key_schema)?;
        rt.engine().delete_item_branch(
            &DeleteItemReq {
                table_id: schema.id,
                key: old.clone(),
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&ctx),
        )?;
        let diff = rt.branch_store().diff_branches(&diff_req(&id))?;
        assert_eq!(diff.entries.len(), 2);
        for (pk, change) in [
            ("new", BranchDiffKind::Added),
            ("old", BranchDiffKind::Deleted),
        ] {
            let key = DiffKey::Table {
                table: schema.name.to_string(),
                pk: key_item(pk),
            };
            assert!(
                diff.entries
                    .iter()
                    .any(|e| e.key == key && e.change == change)
            );
        }
        drop((rt, router));
        node.shutdown()?;

        let node = AgentNode::start(cfg.clone())?;
        let router = node.table_router().expect("table router");
        let rt = router.engine_for_table(schema.id)?;
        assert_eq!(rt.branch_store().diff_branches(&diff_req(&id))?, diff);
        let req = test_merge_req(&id, "valid-merge");
        let report = rt.branch_store().merge_branch(&req)?;
        assert_eq!(report.applied, 2);
        assert!(report.committed_generation.is_some());
        drop((rt, router));
        node.shutdown()?;

        let node = AgentNode::start(cfg)?;
        let router = node.table_router().expect("table router");
        let rt = router.engine_for_table(schema.id)?;
        assert_eq!(rt.branch_store().merge_branch(&req)?, report);
        let get = |key| {
            rt.get_item(&GetItemReq {
                table_id: schema.id,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
        };
        assert_eq!(get(old.clone())?.item, None);
        assert!(
            rt.branch_store()
                .store()
                .get(&table::keys::row_key(schema.id, &old)?)?
                .is_none()
        );
        let new = TableKey::from_item(&key_item("new"), &schema.key_schema)?;
        assert_eq!(get(new)?.item, Some(key_item("new")));
        drop((rt, router));
        node.shutdown()?;
    }
    Ok(())
}
