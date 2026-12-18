use super::*;
use contracts::branch::BranchStatus;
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
