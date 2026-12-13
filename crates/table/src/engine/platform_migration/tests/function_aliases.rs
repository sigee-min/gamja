//! `_gamja.function.aliases` v0.2.0 -> `by_target` LSI migration: indexed reads must agree
//! with a full partition scan after a clean run, after a crash in every phase, and a repeated
//! ensure on the migrated table must be a no-op.

use super::*;
use contracts::table::platform_specs::{
    FUNCTION_ALIAS_BY_TARGET_INDEX, FUNCTION_ALIAS_TARGET_KEY_ATTR, FUNCTION_ALIASES_TABLE,
    function_alias_target_range, function_aliases_spec,
};

const ALIASES_ID: TableId = TableId(30);
const FUNCTION_KEYS: [&str; 2] = ["acme/orders", "acme/billing"];
/// `"99"` has no alias; `"7"` is only referenced by the last alias name of each function.
const TARGETS: [&str; 4] = ["$LATEST", "3", "7", "99"];

fn aliases_request() -> EnsurePlatformTablesRequest {
    EnsurePlatformTablesRequest {
        tables: vec![function_aliases_spec()],
    }
}

/// The released v0.2.0 alias table: same key schema, no secondary index.
fn legacy_aliases_schema() -> TableSchema {
    let mut spec = function_aliases_spec();
    spec.lsis.clear();
    spec.to_table_schema(ALIASES_ID, 1_700_000_000_002).unwrap()
}

/// Seeds v0.2.0-shaped rows (payload + revision + etag only, no `target_key`).
fn seed_legacy_aliases(engine: &TableEngine) {
    engine.create_table(&legacy_aliases_schema()).unwrap();
    for function_key in FUNCTION_KEYS {
        let (namespace, function_name) = function_key.split_once('/').unwrap();
        for i in 0..24usize {
            let (name, target) = match i {
                23 => ("zz-late".to_owned(), "7"),
                i if i % 3 == 0 => (format!("a{i:02}"), "3"),
                i => (format!("a{i:02}"), "$LATEST"),
            };
            // Every fourth alias spills to the slab so drains run in Switching and Cleanup.
            let description = if i % 4 == 0 {
                "d".repeat(6144)
            } else {
                String::new()
            };
            let payload = serde_json::json!({
                "namespace": namespace,
                "function_name": function_name,
                "name": name,
                "target": target,
                "description": description,
                "revision_id": format!("rev-{i}"),
            });
            let item: Item = BTreeMap::from([
                (
                    "function_key".into(),
                    AttributeValue::S(function_key.into()),
                ),
                ("alias_name".into(), AttributeValue::S(name)),
                ("record".into(), AttributeValue::S(payload.to_string())),
                ("revision_id".into(), AttributeValue::S(format!("rev-{i}"))),
                ("row_etag".into(), AttributeValue::S(format!("{i:032x}"))),
            ]);
            engine
                .put_item(&PutItemReq {
                    table_id: ALIASES_ID,
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                })
                .unwrap();
        }
    }
}

fn query_all(engine: &TableEngine, mut req: QueryReq) -> Vec<Item> {
    let mut items = Vec::new();
    loop {
        let page = engine.query(&req).unwrap();
        items.extend(page.items);
        match page.last_evaluated_key {
            Some(cursor) => req.exclusive_start_key = Some(cursor),
            None => return items,
        }
    }
}

fn string_attr(item: &Item, name: &str) -> String {
    match item.get(name) {
        Some(AttributeValue::S(s)) => s.clone(),
        other => panic!("missing string attribute {name}: {other:?}"),
    }
}

/// Alias names of `function_key` pointing at `target`, read by scanning the whole partition.
fn scan_names(engine: &TableEngine, function_key: &str, target: &str) -> Vec<String> {
    let rows = query_all(
        engine,
        QueryReq {
            table_id: ALIASES_ID,
            index_name: None,
            key_condition: KeyCondition {
                expression: "function_key = :pk".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":pk".into(),
                    AttributeValue::S(function_key.into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: 5,
            exclusive_start_key: None,
        },
    );
    assert_eq!(rows.len(), 24);
    rows.iter()
        .filter(|row| {
            let payload: serde_json::Value =
                serde_json::from_str(&string_attr(row, "record")).unwrap();
            payload["target"] == target
        })
        .map(|row| string_attr(row, "alias_name"))
        .collect()
}

/// Consistent `by_target` range query, exactly as the Function store issues it.
fn index_query(function_key: &str, target: &str, start: &str, limit: usize) -> QueryReq {
    let (low, high) = function_alias_target_range(target, start);
    QueryReq {
        table_id: ALIASES_ID,
        index_name: Some(FUNCTION_ALIAS_BY_TARGET_INDEX.into()),
        key_condition: KeyCondition {
            expression: "function_key = :pk AND #t BETWEEN :low AND :high".into(),
            expr_attr_names: BTreeMap::from([(
                "#t".into(),
                FUNCTION_ALIAS_TARGET_KEY_ATTR.to_owned(),
            )]),
            expr_attr_values: BTreeMap::from([
                (":pk".into(), AttributeValue::S(function_key.into())),
                (":low".into(), AttributeValue::S(low)),
                (":high".into(), AttributeValue::S(high)),
            ]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit,
        exclusive_start_key: None,
    }
}

fn assert_index_agrees_with_scan(engine: &TableEngine) {
    for function_key in FUNCTION_KEYS {
        for target in TARGETS {
            let expected = scan_names(engine, function_key, target);
            // Listing reads only the target range, in alias-name order, across pages.
            let listed = query_all(engine, index_query(function_key, target, "", 2));
            let names: Vec<String> = listed
                .iter()
                .map(|item| string_attr(item, "alias_name"))
                .collect();
            assert_eq!(names, expected, "{function_key} target {target}");

            // The version-delete guard reads at most one index entry.
            let guard = engine
                .query(&index_query(function_key, target, "", 1))
                .unwrap();
            assert_eq!(guard.items.is_empty(), expected.is_empty());
            assert!(guard.items.len() <= 1);

            // Marker pagination resumes from an inclusive bound at the marker name.
            if let Some(marker) = expected.get(1) {
                let resumed = query_all(engine, index_query(function_key, target, marker, 3));
                let resumed: Vec<String> = resumed
                    .iter()
                    .map(|item| string_attr(item, "alias_name"))
                    .collect();
                assert_eq!(resumed, expected[1..].to_vec());
            }
        }
    }
}

fn count_prefix(snap: &volume::Snapshot, prefix: &[u8]) -> usize {
    let mut n = 0usize;
    store_io::scan_snapshot_prefix(snap, prefix, None, true, |_, _| {
        n += 1;
        Ok(true)
    })
    .unwrap();
    n
}

fn assert_migrated(engine: &TableEngine, slab: &TrackingSlab) {
    let schema = engine
        .get_table_schema_by_name(&TableName::parse(FUNCTION_ALIASES_TABLE).unwrap())
        .unwrap();
    assert_eq!(schema.id, ALIASES_ID);
    assert!(function_aliases_spec().matches_existing(&schema));
    assert_index_agrees_with_scan(engine);

    let snap = engine.store.snapshot().unwrap();
    assert_eq!(
        count_prefix(&snap, &keys::mig_prefix(ALIASES_ID).unwrap()),
        0
    );
    assert_eq!(
        count_prefix(&snap, &keys::mig_release_prefix(ALIASES_ID).unwrap()),
        0
    );
    for suffix in [MIGRATION_META_SUFFIX, MIGRATION_REL_SEQ_SUFFIX] {
        let key = keys::meta_key(ALIASES_ID, suffix).unwrap();
        assert!(snap.get(&key).unwrap().is_none());
    }
    // 2 functions x 6 slab-spilled aliases, each pinned exactly once.
    assert_eq!(slab.live_blob_count(), 12);
    assert_eq!(slab.total_refcount(), 12);
}

/// A second ensure on the migrated table neither commits nor changes the schema.
fn assert_ensure_is_noop(engine: &TableEngine, slab: &TrackingSlab) {
    let before = engine.store.generation().unwrap();
    let reply = engine.ensure_platform_tables(&aliases_request()).unwrap();
    assert_eq!(reply.tables[0].table_id, ALIASES_ID);
    assert!(!reply.tables[0].created);
    assert_eq!(engine.store.generation().unwrap(), before);
    assert_migrated(engine, slab);
}

#[test]
fn function_aliases_migration_indexes_v020_rows() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(TrackingSlab::default());
    let engine = open_disk_engine(&dir, Arc::clone(&slab));
    seed_legacy_aliases(&engine);

    let legacy = engine.get_table_schema(ALIASES_ID).unwrap();
    assert_eq!(
        specs::detect_migration(&legacy, &function_aliases_spec()),
        Some(MigrationKind::FunctionAliasesV1ToV2)
    );
    let reply = engine.ensure_platform_tables(&aliases_request()).unwrap();
    assert_eq!(reply.tables[0].table_id, ALIASES_ID);
    assert!(!reply.tables[0].created);
    assert_migrated(&engine, &slab);
    assert_ensure_is_noop(&engine, &slab);
}

#[test]
fn function_aliases_migration_recovers_from_crash_in_every_phase() {
    let crashes = [
        MigrationControl {
            stop_after_phase: Some(MigrationPhase::Staging),
            ..MigrationControl::default()
        },
        MigrationControl {
            stop_before_drain: Some(MigrationPhase::Switching),
            page_row_limit: Some(4),
            ..MigrationControl::default()
        },
        MigrationControl {
            stop_after_phase: Some(MigrationPhase::Switching),
            ..MigrationControl::default()
        },
        MigrationControl {
            stop_after_phase: Some(MigrationPhase::Applying),
            page_row_limit: Some(4),
            ..MigrationControl::default()
        },
        MigrationControl {
            stop_before_drain: Some(MigrationPhase::Cleanup),
            ..MigrationControl::default()
        },
        MigrationControl {
            stop_after_release_before_delete: true,
            ..MigrationControl::default()
        },
    ];
    for control in crashes {
        let dir = tempfile::tempdir().unwrap();
        let slab = Arc::new(TrackingSlab::default());
        {
            let engine = open_disk_engine(&dir, Arc::clone(&slab));
            seed_legacy_aliases(&engine);
            let existing = engine.get_table_schema(ALIASES_ID).unwrap();
            engine
                .ensure_platform_table_migrated_with_control(
                    &existing,
                    &function_aliases_spec(),
                    control,
                )
                .unwrap();
            let snap = engine.store.snapshot().unwrap();
            let meta = keys::meta_key(ALIASES_ID, MIGRATION_META_SUFFIX).unwrap();
            assert!(
                snap.get(&meta).unwrap().is_some(),
                "{control:?} must leave an in-flight migration"
            );
        }

        // Restart: ensure resumes the persisted phase before any request is served.
        let reopened = open_disk_engine(&dir, Arc::clone(&slab));
        let reply = reopened.ensure_platform_tables(&aliases_request()).unwrap();
        assert_eq!(reply.tables[0].table_id, ALIASES_ID);
        assert_migrated(&reopened, &slab);
        assert_ensure_is_noop(&reopened, &slab);
    }
}

#[test]
fn function_aliases_migration_fails_closed_on_invalid_target() {
    let dir = tempfile::tempdir().unwrap();
    let slab = Arc::new(TrackingSlab::default());
    let engine = open_disk_engine(&dir, Arc::clone(&slab));
    engine.create_table(&legacy_aliases_schema()).unwrap();
    let item: Item = BTreeMap::from([
        ("function_key".into(), AttributeValue::S("acme/f".into())),
        ("alias_name".into(), AttributeValue::S("bad".into())),
        (
            "record".into(),
            AttributeValue::S(r#"{"target":"1/x"}"#.into()),
        ),
    ]);
    engine
        .put_item(&PutItemReq {
            table_id: ALIASES_ID,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    assert!(matches!(
        engine.ensure_platform_tables(&aliases_request()),
        Err(Error::Corruption(_))
    ));
    // The legacy schema stays live; nothing was switched.
    let schema = engine.get_table_schema(ALIASES_ID).unwrap();
    assert!(schema.lsis.is_empty());
}

#[test]
fn migration_fences_staged_writes_and_prepared_pages_across_takeover() -> Result<()> {
    use crate::{
        engine::{WriteContext, WriteOpKind},
        test_support::{K4TableCluster, assert_zero_residual_storage},
    };
    use contracts::table::ScanReq;
    let mut cluster = K4TableCluster::new("migration-admission")?;
    let scan = ScanReq {
        table_id: ALIASES_ID,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        segment: 0,
        total_segments: 1,
        limit: 1,
        exclusive_start_key: None,
    };
    let mut query = index_query(FUNCTION_KEYS[0], "3", "", 1);
    query.index_name = None;
    query.key_condition = KeyCondition {
        expression: "function_key = :pk".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(
            ":pk".into(),
            AttributeValue::S(FUNCTION_KEYS[0].into()),
        )]),
    };
    let probe = keys::meta_key(ALIASES_ID, b"migration_test_probe")?;
    let ctx = WriteContext {
        table_id: ALIASES_ID,
        kind: WriteOpKind::PutItem,
    };
    for (i, driver) in cluster.primary_engines.iter().enumerate() {
        seed_legacy_aliases(driver);
        let peer = TableEngine::new(
            driver.store.clone(),
            driver.slab_port().clone(),
            driver.branch_frame_format.clone(),
        );
        let plan = peer.prepare_query(&query)?;
        let scan_plan = peer.prepare_scan(&scan)?;
        let stage = || -> Result<_> {
            let mut tx =
                write_tx::TableWriteTx::new(peer.store.snapshot()?, peer.slab_port().clone());
            peer.get_table_schema_for_write(&tx, ALIASES_ID)?;
            tx.put(&probe, b"stale")?;
            Ok(tx)
        };
        let delayed = stage()?;
        let after = stage()?;
        driver.ensure_platform_table_migrated_with_control(
            &plan.schema,
            &function_aliases_spec(),
            MigrationControl {
                stop_after_phase: Some(if i % 2 == 0 {
                    MigrationPhase::Staging
                } else {
                    MigrationPhase::Switching
                }),
                ..MigrationControl::default()
            },
        )?;
        for schema in [&plan.schema, &scan_plan.schema] {
            assert!(matches!(
                peer.validate_plan(&peer.store.snapshot()?, schema),
                Err(Error::Conflict(_))
            ));
        }
        assert!(matches!(peer.query(&query), Err(Error::Conflict(_))));
        assert!(matches!(peer.scan_impl(&scan), Err(Error::Conflict(_))));
        assert!(matches!(stage(), Err(Error::Conflict(_))));
        assert!(matches!(
            peer.commit_write_tx_locked_deferred(ALIASES_ID, &ctx, delayed),
            Err(Error::Conflict(_))
        ));
        if i < 2 {
            driver.ensure_platform_tables(&aliases_request())?;
            let snap = peer.store.snapshot()?;
            assert!(matches!(
                peer.validate_plan(&snap, &plan.schema),
                Err(Error::Conflict(_))
            ));
            let queued = stage()?;
            assert!(matches!(
                peer.prepared_write_schema(&queued, &plan.schema),
                Err(Error::Conflict(_))
            ));
            assert!(matches!(
                peer.commit_write_tx_locked_deferred(ALIASES_ID, &ctx, after),
                Err(Error::Conflict(_))
            ));
            assert_index_agrees_with_scan(&peer);
        }
    }
    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
    for (i, driver) in cluster.primary_engines.iter().enumerate() {
        if i >= 2 {
            assert!(matches!(driver.scan_impl(&scan), Err(Error::Conflict(_))));
        }
        let reply = driver.ensure_platform_tables(&aliases_request())?;
        assert_eq!(reply.tables[0].table_id, ALIASES_ID);
        for replica in [driver, &cluster.follower_engines[i]] {
            assert_index_agrees_with_scan(replica);
            let snap = replica.store.snapshot()?;
            assert!(snap.get(&probe)?.is_none());
            assert!(
                snap.get(&keys::meta_key(ALIASES_ID, MIGRATION_META_SUFFIX)?)?
                    .is_none()
            );
            assert_eq!(count_prefix(&snap, &keys::mig_prefix(ALIASES_ID)?), 0);
            assert_eq!(
                count_prefix(&snap, &keys::mig_release_prefix(ALIASES_ID)?),
                0
            );
        }
        driver.delete_table(ALIASES_ID)?;
    }
    cluster.restart();
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[ALIASES_ID], &cluster.slab)?;
    }
    Ok(())
}
