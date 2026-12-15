use super::*;
use crate::test_support::{K4TableCluster, assert_zero_residual_storage};
use contracts::table::{
    EnsurePlatformTablesRequest, PlatformTableEnsurePort, platform_specs::function_aliases_spec,
};
use std::sync::Barrier;

#[test]
fn concurrent_platform_ensure_creates_once() -> Result<()> {
    let (_dir, _store, engine) = temp_engine("ensure")?;
    let req = EnsurePlatformTablesRequest {
        tables: vec![function_aliases_spec()],
    };
    let start = Barrier::new(2);
    let ensure = || {
        start.wait();
        engine.ensure_platform_tables(&req)
    };
    let (a, b) = std::thread::scope(|scope| {
        let peer = scope.spawn(ensure);
        (ensure(), peer.join().unwrap())
    });
    let (a, b) = (a?, b?);
    assert_ne!(a.tables[0].created, b.tables[0].created);
    assert_eq!(a.tables[0].table_id, b.tables[0].table_id);
    assert_eq!(engine.list_tables()?.len(), 1);
    Ok(())
}

fn table_bytes(store: &volume::Store, id: TableId) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut out = BTreeMap::new();
    crate::engine::store_io::scan_snapshot_prefix(
        &store.snapshot()?,
        &keys::table_prefix(id)?,
        None,
        true,
        |key, value| {
            out.insert(key.to_vec(), value.to_vec());
            Ok(true)
        },
    )?;
    Ok(out)
}

#[test]
fn platform_schema_drift_preserves_rows_across_restart_and_failover() -> Result<()> {
    let mut cluster = K4TableCluster::new("platform-drift")?;
    let current = EnsurePlatformTablesRequest {
        tables: vec![function_aliases_spec()],
    };
    let mut stored = current.clone();
    stored.tables[0].lsis.clear();
    let item = BTreeMap::from([
        ("function_key".into(), AttributeValue::S("fn".into())),
        ("alias_name".into(), AttributeValue::S("live".into())),
        (
            "record".into(),
            AttributeValue::S(r#"{"target":"12"}"#.into()),
        ),
    ]);
    let key = TableKey {
        pk: KeyScalar::String("fn".into()),
        sk: Some(KeyScalar::String("live".into())),
    };
    let mut before = Vec::new();
    for (engine, store) in cluster.primary_engines.iter().zip(&cluster.primary_stores) {
        let reply = engine.ensure_platform_tables(&stored)?;
        assert!(reply.tables[0].created);
        let id = reply.tables[0].table_id;
        put(engine, id, item.clone())?;
        let bytes = table_bytes(store, id)?;
        let schema = engine.get_table_schema(id)?;
        let err = engine.ensure_platform_tables(&current).unwrap_err();
        assert!(
            matches!(err, Error::Conflict(ref msg) if msg.contains(&current.tables[0].name) && msg.contains("schema"))
        );
        assert_eq!(table_bytes(store, id)?, bytes);
        before.push((schema, bytes));
    }
    cluster.promote();
    for (shard, (schema, bytes)) in before.iter().enumerate() {
        let engine = &cluster.primary_engines[shard];
        let id = schema.id;
        assert_eq!(engine.get_table_schema(id)?, *schema);
        assert_eq!(get(engine, id, key.clone(), true)?.as_ref(), Some(&item));
        assert!(matches!(
            engine.ensure_platform_tables(&current),
            Err(Error::Conflict(_))
        ));
        let reply = engine.ensure_platform_tables(&stored)?;
        assert!(!reply.tables[0].created);
        assert_eq!(reply.tables[0].table_id, id);
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_eq!(table_bytes(&stores[shard], id)?, *bytes);
        }
        engine.delete_table(id)?;
    }
    let ids: Vec<_> = before.iter().map(|(schema, _)| schema.id).collect();
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &ids, &cluster.slab)?;
    }
    Ok(())
}
