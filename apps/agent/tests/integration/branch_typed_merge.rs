//! Phase A2 (#1482) deterministic regression tests covering all 6 acceptance criteria:
//! 1. Table branch merge (100 rows) updates every GSI, emits 100 CDC `Insert` records, and makes
//!    merged embeddings immediately visible to `vector_query` on `main` with no rebuild.
//! 2. Bucket branch merge on a K=4 multi-shard `AgentNode` creates new object versions on `main`
//!    through the ordinary ObjectService publication path.
//! 3. Three-way conflict detection (`main_etag != base_etag`): `FailOnConflict` writes nothing;
//!    `PreferBranch` and `PreferMain` resolve deterministically.
//! 4. Killing merge after page 1 and resuming with the same `merge_id` applies each key once
//!    (also covered in `crates/pool/src/branch/tests.rs`).
//! 5. Diff & merge API JSON contains typed keys (decoded attribute maps & object keys) with zero
//!    hex keys (`key_hex` absent).
//! 6. Diff and merge data-read cost scales with `|delta|`, independent of total table size.

use super::{j, test_pki, wave16a_multishard::k4_agent_cfg};
use contracts::{
    ObjectService,
    branch::{
        BranchId, BranchScope, BranchSelector, CreateBranchReq, DiffBranchReq, DiffKey,
        MemberService, MergeBranchReq, MergeStrategy,
    },
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind as ContainerKind},
    replication::ReplicaGroupId,
    table::{
        AttributeValue, CdcEventKind, GetItemReq, Item, KeyCondition, KeyScalar, PartitionId,
        PollCdcReq, PutItemReq, QueryReq, ReturnValues, StreamConsumerPort, StreamSpecification,
        StreamViewType, TableBranchContext, TableId, TableKey, TablePort, TableSchema, TableSpec,
        VectorQueryReq, VectorSearchPort,
    },
};
use gamja_agent::{
    AgentNode,
    table_runtime::{TableRuntime, TableRuntimeConfig},
};
use model::{DatasetId, ObjectCondition, Result};
use pool::approval::Owner;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use volume::Limits;

fn table_schema_with_gsi_and_vec(id: u64, name: &str) -> TableSchema {
    j(&format!(
        r#"{{
            "id": {id},
            "name": "{name}",
            "key_schema": {{
                "partition_key": {{"name": "pk", "kind": "String"}},
                "sort_key": {{"name": "sk", "kind": "Number"}}
            }},
            "lsis": [
                {{"name": "lsi_score", "sort_key": {{"name": "score", "kind": "Number"}}, "projection": "All"}}
            ],
            "gsis": [
                {{"name": "gsi_tag", "key_schema": {{"partition_key": {{"name": "tag", "kind": "String"}}, "sort_key": {{"name": "sk", "kind": "Number"}}}}, "projection": "All"}},
                {{"name": "gsi_cat", "key_schema": {{"partition_key": {{"name": "cat", "kind": "String"}}, "sort_key": {{"name": "sk", "kind": "Number"}}}}, "projection": "All"}}
            ],
            "vector_indexes": [
                {{"name": "vec_idx", "vector_attr": "emb", "dimension": 4, "metric": "Cosine", "quantization": "Float32", "nlist": 2}}
            ],
            "ttl": null,
            "throughput": {{"read_capacity_units": 0, "write_capacity_units": 0}},
            "created_at_ms": 1700000000000
        }}"#
    ))
}

fn table_spec_with_stream(name: &str) -> TableSpec {
    let mut spec = TableSpec::from(table_schema_with_gsi_and_vec(1, name));
    spec.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    spec
}

fn make_row(pk: &str, sk: i64, tag: &str, cat: &str, emb: [f32; 4]) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("score".into(), AttributeValue::N((sk * 10).to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("cat".into(), AttributeValue::S(cat.into())),
        ("emb".into(), AttributeValue::V(emb.to_vec())),
    ])
}

fn open_test_table_runtime(path: &std::path::Path) -> Result<(Arc<Owner>, Arc<TableRuntime>)> {
    open_table_runtime_with_size(path, 64 << 20)
}

fn open_table_runtime_with_size(
    path: &std::path::Path,
    bytes: u64,
) -> Result<(Arc<Owner>, Arc<TableRuntime>)> {
    drop(pool::Pool::create_image(path, bytes, Limits::default())?);
    let owner = Arc::new(Owner::open_for_serving(
        &[path.to_path_buf()],
        Limits::default(),
    )?);
    let cfg = TableRuntimeConfig {
        partition_id: PartitionId(1),
        group_id: ReplicaGroupId([7; 16]),
        gsi_batch_limit: 32,
        auto_rag_poll_interval: Duration::ZERO,
        ..TableRuntimeConfig::default()
    };
    let rt = TableRuntime::open(owner.raw_store(), owner.runtime().clone(), cfg)?;
    Ok((owner, rt))
}

#[test]
fn ac1_table_branch_merge_updates_every_gsi_emits_100_cdc_inserts_and_vector_query_finds_merged_embeddings()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_owner, rt) = open_test_table_runtime(&dir.path().join("ac1.img"))?;
    let tid = TableId(501);
    let schema = table_schema_with_gsi_and_vec(tid.0, "docs_ac1");
    rt.create_table(&schema)?;

    let br_id = BranchId::parse("feat/insert-100")?;
    rt.create_branch(&CreateBranchReq {
        branch_id: br_id.clone(),
        parent_branch: None,
        scope: BranchScope::Table("docs_ac1".into()),
        as_of: None,
    })?;
    let br_ctx = TableBranchContext {
        branch_name: Some(br_id.as_str().to_owned()),
        as_of_ms: None,
    };

    for i in 0..100i64 {
        let emb = if i == 42 {
            [1.0, 0.0, 0.0, 0.0]
        } else {
            [0.0, 1.0, (i as f32) * 0.001, 0.0]
        };
        let item = make_row(&format!("doc-{i:03}"), i, "batch-a", "cat-x", emb);
        rt.put_item_branch(
            &PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            },
            Some(&br_ctx),
        )?;
    }

    // Before merge: main CDC has 0 records.
    let cdc_before = rt.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 200,
    })?;
    assert_eq!(cdc_before.records.len(), 0);

    // AC #5: typed diff has 100 decoded Table keys and ZERO hex keys in JSON.
    let diff = rt.diff_branches(&DiffBranchReq {
        source_branch: br_id.clone(),
        target_branch: BranchId::main(),
        cursor: None,
        limit: Some(200),
    })?;
    assert_eq!(diff.entries.len(), 100);
    assert!(diff.next_cursor.is_none());
    let diff_json = serde_json::to_string(&diff).unwrap();
    assert!(!diff_json.contains("key_hex"));
    assert!(matches!(
        &diff.entries[0].key,
        DiffKey::Table { table, pk }
            if table == "docs_ac1" && pk.contains_key("pk") && pk.contains_key("sk")
    ));

    // Merge through TableMergeApplier -> TablePort::put_item.
    let report = rt.merge_branch(&MergeBranchReq {
        source_branch: br_id,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("ac1-merge-100".into()),
    })?;
    assert_eq!(report.applied, 100);
    assert!(report.conflicts.is_empty());
    assert!(report.committed_generation.is_some());

    // Verify CDC emitted 100 Insert records.
    let cdc_after = rt.poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 200,
    })?;
    assert_eq!(cdc_after.records.len(), 100);
    assert!(
        cdc_after
            .records
            .iter()
            .all(|r| r.kind == CdcEventKind::Insert)
    );

    // Drain GSI applier and verify EVERY GSI returns all 100 rows.
    let mut drained = 0usize;
    loop {
        let n = rt.gsi_apply_step()?;
        drained += n;
        if n == 0 {
            break;
        }
    }
    assert_eq!(drained, 100);

    for (idx_name, attr_name, key_val) in
        [("gsi_tag", "tag", "batch-a"), ("gsi_cat", "cat", "cat-x")]
    {
        let q = rt.query(&QueryReq {
            table_id: tid,
            index_name: Some(idx_name.into()),
            key_condition: KeyCondition {
                expression: format!("{attr_name} = :v"),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":v".into(),
                    AttributeValue::S(key_val.into()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: 200,
            exclusive_start_key: None,
        })?;
        assert_eq!(
            q.items.len(),
            100,
            "GSI {idx_name} must contain all 100 merged rows"
        );
    }

    // Verify vector query on `main` finds merged embedding (doc-042) with NO rebuild.
    let vq = rt.vector_query(&VectorQueryReq {
        table_id: tid,
        index_name: "vec_idx".into(),
        partition_key: None,
        vector: vec![1.0, 0.0, 0.0, 0.0],
        top_k: 3,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    })?;
    assert!(!vq.hits.is_empty());
    assert_eq!(vq.hits[0].key.pk, KeyScalar::String("doc-042".into()));
    Ok(())
}

#[test]
fn ac3_table_three_way_conflict_fail_prefer_main_and_prefer_branch() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (_owner, rt) = open_test_table_runtime(&dir.path().join("ac3.img"))?;
    let tid = TableId(503);
    let schema = table_schema_with_gsi_and_vec(tid.0, "orders_ac3");
    rt.create_table(&schema)?;

    // Base state on main: row k1 and row k2.
    for (pk, tag) in [("k1", "base-1"), ("k2", "base-2")] {
        rt.put_item(&PutItemReq {
            table_id: tid,
            item: make_row(pk, 1, tag, "c", [0.0, 1.0, 0.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }

    let b1 = BranchId::parse("feat/conflict-a")?;
    let b2 = BranchId::parse("feat/conflict-b")?;
    for b in [&b1, &b2] {
        rt.create_branch(&CreateBranchReq {
            branch_id: b.clone(),
            parent_branch: None,
            scope: BranchScope::Table("orders_ac3".into()),
            as_of: None,
        })?;
    }

    // Concurrent write on main to k1.
    rt.put_item(&PutItemReq {
        table_id: tid,
        item: make_row("k1", 1, "main-v2", "c", [0.0, 1.0, 0.0, 0.0]),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    // Branch b1 modifies k1 (conflict) and inserts k3 (clean).
    let ctx1 = TableBranchContext {
        branch_name: Some(b1.as_str().to_owned()),
        as_of_ms: None,
    };
    rt.put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: make_row("k1", 1, "branch-a", "c", [0.0, 1.0, 0.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&ctx1),
    )?;
    rt.put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: make_row("k3", 1, "clean-a", "c", [0.0, 1.0, 0.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&ctx1),
    )?;

    // FailOnConflict: reports conflict on k1 and writes NOTHING (k3 must NOT exist on main).
    let fail = rt.merge_branch(&MergeBranchReq {
        source_branch: b1.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("ac3-fail".into()),
    })?;
    assert_eq!(fail.conflicts.len(), 1);
    assert_eq!(fail.applied, 0);
    assert!(fail.committed_generation.is_none());
    let get_tag = |pk: &str| -> Result<Option<String>> {
        let r = rt.get_item(&GetItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String(pk.into()),
                sk: Some(KeyScalar::Number("1".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        Ok(r.item.and_then(|m| match m.get("tag") {
            Some(AttributeValue::S(s)) => Some(s.clone()),
            _ => None,
        }))
    };
    assert_eq!(get_tag("k1")?.as_deref(), Some("main-v2"));
    assert_eq!(get_tag("k3")?, None);

    // PreferMain: skips k1 conflict (keeps main-v2) and applies k3 (clean-a).
    let pref_main = rt.merge_branch(&MergeBranchReq {
        source_branch: b1,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::PreferMain,
        merge_id: Some("ac3-prefer-main".into()),
    })?;
    assert_eq!((pref_main.applied, pref_main.skipped), (1, 1));
    assert_eq!(get_tag("k1")?.as_deref(), Some("main-v2"));
    assert_eq!(get_tag("k3")?.as_deref(), Some("clean-a"));

    // PreferBranch on b2: overwrites k1 with branch-b.
    let ctx2 = TableBranchContext {
        branch_name: Some(b2.as_str().to_owned()),
        as_of_ms: None,
    };
    rt.put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: make_row("k1", 1, "branch-b", "c", [0.0, 1.0, 0.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&ctx2),
    )?;
    let pref_branch = rt.merge_branch(&MergeBranchReq {
        source_branch: b2,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::PreferBranch,
        merge_id: Some("ac3-prefer-branch".into()),
    })?;
    assert_eq!((pref_branch.applied, pref_branch.skipped), (1, 0));
    assert_eq!(get_tag("k1")?.as_deref(), Some("branch-b"));
    Ok(())
}

#[test]
fn ac2_k4_bucket_branch_merge_creates_new_versions() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "ac2-s3-merge",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    let node = AgentNode::start(cfg)?;
    let pki = test_pki();
    let cat = pki.catalog(node.rpc_addr())?;
    let objs = pki.objects(node.rpc_addr(), 1, "user")?;
    let br_client = pki
        .console_peer_pool()
        .branch_client(node.rpc_addr(), Duration::from_secs(5))?;

    let bucket_name = "ac2-notify-bucket";
    let created = cat.create(Create {
        kind: ContainerKind::Bucket,
        name: bucket_name.into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(created.dataset);

    // Seed initial object `existing.txt` on `main`.
    let base_info = objs
        .put_object_bytes(ds, "existing.txt", b"v1-main", ObjectCondition::Any, b"")?
        .into_info();

    objs.put_object_bytes(ds, "metadata.txt", b"same", ObjectCondition::Any, b"")?;
    let metadata = contracts::object_meta::encode_upload_metadata("text/plain")?;

    let br_id = BranchId::parse("feat/ac2-s3")?;
    br_client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
        branch_id: br_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket(bucket_name.into()),
        as_of: None,
    }))?;
    let sel = BranchSelector {
        branch_name: Some(br_id.as_str().to_owned()),
        as_of_ms: None,
    };
    for (k, body) in [
        ("existing.txt", b"v2-branch".as_slice()),
        ("new-a.txt", b"payload-a".as_slice()),
        ("new-b.txt", b"payload-b".as_slice()),
    ] {
        let env_key = sel.encode_envelope(k)?;
        objs.put_object_bytes(ds, &env_key, body, ObjectCondition::Any, b"")?;
    }

    let metadata_key = sel.encode_envelope("metadata.txt")?;
    objs.put_object_bytes(ds, &metadata_key, b"same", ObjectCondition::Any, &metadata)?;

    // Typed S3 diff includes metadata-only changes, even when both content ETags match.
    let diff = match br_client.call(&BranchRpcReq::DiffBranches(DiffBranchReq {
        source_branch: br_id.clone(),
        target_branch: BranchId::main(),
        cursor: None,
        limit: Some(100),
    }))? {
        BranchRpcResp::Diff(page) => page,
        other => panic!("unexpected DiffBranches resp: {other:?}"),
    };
    assert_eq!(diff.entries.len(), 4);
    assert!(diff.entries.iter().all(|e| e.service == MemberService::S3));
    let metadata_diff = diff
        .entries
        .iter()
        .find(|entry| matches!(&entry.key, DiffKey::S3 { key, .. } if key == "metadata.txt"))
        .expect("metadata-only diff entry");
    assert_eq!(
        metadata_diff.change,
        contracts::branch::BranchDiffKind::Modified
    );
    assert_eq!(metadata_diff.branch_etag, metadata_diff.main_etag);
    assert!(!serde_json::to_string(&diff).unwrap().contains("key_hex"));

    // Merge through live AgentBranchRpc -> S3MergeApplier -> ObjectService.
    let report = match br_client.call(&BranchRpcReq::MergeBranch(MergeBranchReq {
        source_branch: br_id,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("ac2-live-s3".into()),
    }))? {
        BranchRpcResp::Merge(r) => r,
        other => panic!("unexpected MergeBranch resp: {other:?}"),
    };
    assert_eq!(report.applied, 4);
    assert!(report.conflicts.is_empty());

    // Verify new version on `main` and exact payloads.
    let updated = objs.head_object(ds, "existing.txt")?;
    assert_ne!(
        updated.version, base_info.version,
        "merged object must create a newer version on main"
    );
    let mut got = Vec::new();
    objs.get_range(&updated, 0, updated.size, &mut got)?;
    assert_eq!(got, b"v2-branch");
    assert_eq!(objs.head_object(ds, "new-a.txt")?.size, 9);
    assert_eq!(objs.head_object(ds, "new-b.txt")?.size, 9);
    assert_eq!(
        objs.head_object(ds, "metadata.txt")?.application_metadata,
        metadata
    );

    let shard = node.microstore_router().shard_for_dataset_healthy(ds)?;
    let objs = Arc::new(objs);
    let applier = Arc::new(pool::branch::S3MergeApplier::with_single_blob(
        Arc::clone(&objs) as Arc<dyn ObjectService>,
        shard.pool().blob(),
    ));
    let store = shard.branch_store().with_merge_registry(Arc::new(
        pool::branch::MergeApplierRegistry::new()
            .with_s3_objects(Arc::clone(&objs) as Arc<dyn ObjectService>)
            .with_applier(applier.clone()),
    ));

    for convergent in [true, false] {
        let key = if convergent {
            "convergent.txt"
        } else {
            "late-write.txt"
        };
        objs.put_object_bytes(ds, key, b"base", ObjectCondition::Any, b"")?;
        let source = BranchId::parse(if convergent {
            "convergent-s3"
        } else {
            "late-s3"
        })?;
        br_client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: source.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket(bucket_name.into()),
            as_of: None,
        }))?;
        let envelope = BranchSelector {
            branch_name: Some(source.as_str().to_owned()),
            as_of_ms: None,
        }
        .encode_envelope(key)?;
        let branch_bytes = if convergent {
            b"same".as_slice()
        } else {
            b"branch".as_slice()
        };
        objs.put_object_bytes(ds, &envelope, branch_bytes, ObjectCondition::Any, b"")?;
        let req = test_merge_req(&source, source.as_str());
        let stopped = if convergent {
            let main = objs
                .put_object_bytes(ds, key, b"same", ObjectCondition::Any, b"")?
                .into_info();
            let display = store.diff_branches(&DiffBranchReq {
                source_branch: source,
                target_branch: BranchId::main(),
                cursor: None,
                limit: None,
            })?;
            assert!(display.entries.is_empty());
            let report = store.merge_branch(&req)?;
            assert_eq!(objs.head_object(ds, key)?.version, main.version);
            report
        } else {
            let main = Arc::clone(&objs);
            let hook = Arc::new(move || {
                main.put_object_bytes(ds, key, b"concurrent", ObjectCondition::Any, b"")?;
                Ok(())
            });
            let registry = store
                .merge_registry()
                .as_ref()
                .clone()
                .with_applier(Arc::new(InterruptMerge {
                    inner: applier.clone(),
                    calls: std::sync::atomic::AtomicUsize::new(0),
                    fail_after: usize::MAX,
                    before: Some((1, hook)),
                }));
            let injected = shard.branch_store().with_merge_registry(Arc::new(registry));
            injected.merge_branch(&req)?
        };
        assert_eq!((stopped.applied, stopped.conflicts.len()), (0, 1));
        assert!(stopped.committed_generation.is_none());
        assert_eq!(stopped.conflicts[0].service, MemberService::S3);
        assert_ne!(
            stopped.conflicts[0].base_etag,
            stopped.conflicts[0].main_etag
        );
        let main = objs.head_object(ds, key)?;
        let mut body = Vec::new();
        objs.get_range(&main, 0, main.size, &mut body)?;
        assert_eq!(
            body,
            if convergent {
                b"same".as_slice()
            } else {
                b"concurrent".as_slice()
            }
        );
        let resumed = store.merge_branch(&req)?;
        assert_eq!(resumed.applied, 0);
        assert_eq!(resumed.conflicts, stopped.conflicts);
        assert_eq!(objs.head_object(ds, key)?.version, main.version);
    }
    Ok(())
}

#[test]
fn ac6_diff_and_merge_read_cost_scales_with_delta_independent_of_table_size() -> Result<()> {
    fn measure_for_table_size(total_rows: i64, changed_rows: i64) -> Result<(u64, u64)> {
        let dir = tempfile::tempdir()?;
        let stores = pool::MicroStoreRouter::open_with_image_capacity(
            pool::MicroStoreConfig {
                nvme_shards_per_disk: 4,
                ..Default::default()
            },
            vec![pool::DiskSpec {
                disk_id: "scale".into(),
                control_path: dir.path().join("scale"),
                devices: vec![],
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(4),
            }],
            4 << 30,
        )?;
        assert_eq!(stores.shards().len(), 4);
        let tid = TableId(506);
        let shard = stores.shard_for_key_healthy(&tid.0.to_be_bytes())?;
        let store = shard.raw_store();
        let rt = TableRuntime::open(
            Arc::clone(&store),
            shard.runtime().clone(),
            TableRuntimeConfig {
                partition_id: PartitionId(1),
                group_id: ReplicaGroupId([7; 16]),
                auto_rag_poll_interval: Duration::ZERO,
                ..Default::default()
            },
        )?;
        let schema: TableSchema = j(&format!(
            r#"{{
                "id": {},
                "name": "scale_tbl",
                "key_schema": {{
                    "partition_key": {{"name": "pk", "kind": "String"}},
                    "sort_key": null
                }},
                "lsis": [],
                "gsis": [],
                "vector_indexes": [],
                "ttl": null,
                "throughput": {{"read_capacity_units": 0, "write_capacity_units": 0}},
                "created_at_ms": 1700000000000
            }}"#,
            tid.0
        ));
        rt.create_table(&schema)?;

        // Populate the real row keyspace with the canonical codec in bounded batches.
        // Fixture preparation is deliberately outside the measured production diff/merge path.
        for start in (0..total_rows).step_by(256) {
            let mut tx = table::engine::write_tx::TableWriteTx::new(
                store.snapshot()?,
                Arc::clone(rt.engine().slab_port()),
            );
            for i in start..(start + 256).min(total_rows) {
                let pk = format!("row-{i:06}");
                let item = BTreeMap::from([
                    ("pk".into(), AttributeValue::S(pk.clone())),
                    ("v".into(), AttributeValue::S("base".into())),
                ]);
                let key = table::keys::row_key(
                    tid,
                    &TableKey {
                        pk: KeyScalar::String(pk),
                        sk: None,
                    },
                )?;
                let raw = table::engine::codec::encode_row_for_write_tx(&mut tx, &item, None)?;
                tx.put(&key, &raw)?;
            }
            tx.apply_to_store(&store, Duration::from_secs(5))?;
        }
        store.flush_delta_overlay()?;

        let br = BranchId::parse("feat/scale-10")?;
        rt.create_branch(&CreateBranchReq {
            branch_id: br.clone(),
            parent_branch: None,
            scope: BranchScope::Table("scale_tbl".into()),
            as_of: None,
        })?;
        let ctx = TableBranchContext {
            branch_name: Some(br.as_str().to_owned()),
            as_of_ms: None,
        };
        for i in 0..changed_rows {
            let item = BTreeMap::from([
                ("pk".into(), AttributeValue::S(format!("row-{i:06}"))),
                ("v".into(), AttributeValue::S("changed".into())),
            ]);
            rt.put_item_branch(
                &PutItemReq {
                    table_id: tid,
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                },
                Some(&ctx),
            )?;
        }

        let bs = rt.branch_store();
        let (page, diff_stats) = bs.diff_branches_with_stats(&DiffBranchReq {
            source_branch: br.clone(),
            target_branch: BranchId::main(),
            cursor: None,
            limit: Some(100),
        })?;
        assert_eq!(page.entries.len(), changed_rows as usize);

        let (report, merge_stats) = bs.merge_branch_with_page_size(
            &MergeBranchReq {
                source_branch: br,
                target_branch: BranchId::main(),
                strategy: MergeStrategy::FailOnConflict,
                merge_id: Some("ac6-merge".into()),
            },
            100,
        )?;
        assert_eq!(report.applied, changed_rows as u64);
        Ok((
            diff_stats.total_data_reads(),
            merge_stats.total_data_reads(),
        ))
    }

    let (diff_small, merge_small) = measure_for_table_size(50, 10)?;
    let (diff_large, merge_large) = measure_for_table_size(1_000_000, 10)?;

    // Exact invariance: one million rows must perform the same actual KV work as 50 rows.
    assert_eq!(diff_small, diff_large);
    assert_eq!(merge_small, merge_large);
    assert!(
        diff_large <= 64,
        "expected O(10) diff reads, got {diff_large}"
    );
    assert!(
        merge_large <= 512,
        "expected O(10) merge reads, got {merge_large}"
    );
    Ok(())
}

// Faults are injected around the actual TableMergeApplier, not a fake row store.
type BeforeMerge = Arc<dyn Fn() -> Result<()> + Send + Sync>;

struct InterruptMerge {
    inner: Arc<dyn contracts::branch::BranchMergeApplier>,
    calls: std::sync::atomic::AtomicUsize,
    fail_after: usize,
    before: Option<(usize, BeforeMerge)>,
}
impl contracts::branch::BranchMergeApplier for InterruptMerge {
    fn service(&self) -> MemberService {
        self.inner.service()
    }
    fn apply(
        &self,
        batch: &[contracts::branch::TypedChange],
        ctx: &contracts::branch::MergeCtx,
    ) -> Result<contracts::branch::ApplyOutcome> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if let Some((at, before)) = &self.before
            && call == *at
        {
            before()?;
        }
        let report = self.inner.apply(batch, ctx)?;
        if call == self.fail_after {
            return Err(model::Error::OutcomeUnknown(
                "injected loss after committed service effect".into(),
            ));
        }
        Ok(report)
    }
}

fn interrupted_store(
    rt: &TableRuntime,
    fail_after: usize,
    before: Option<(usize, BeforeMerge)>,
) -> pool::branch::BranchStore {
    let store = rt.branch_store();
    let registry = store.merge_registry().as_ref().clone();
    let inner = Arc::clone(
        registry
            .applier(MemberService::Table)
            .expect("real table applier"),
    );
    store.with_merge_registry(Arc::new(registry.with_applier(Arc::new(InterruptMerge {
        inner,
        calls: std::sync::atomic::AtomicUsize::new(0),
        fail_after,
        before,
    }))))
}
fn branch_context(id: &BranchId) -> TableBranchContext {
    TableBranchContext {
        branch_name: Some(id.as_str().to_owned()),
        as_of_ms: None,
    }
}
fn test_put(tid: TableId, pk: &str, value: &str) -> PutItemReq {
    PutItemReq {
        table_id: tid,
        item: make_row(pk, 1, value, "c", [1.0, 0.0, 0.0, 0.0]),
        condition: None,
        return_values: ReturnValues::None,
    }
}
fn test_merge_req(id: &BranchId, merge_id: &str) -> MergeBranchReq {
    MergeBranchReq {
        source_branch: id.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some(merge_id.into()),
    }
}
fn create_table_branch(
    rt: &TableRuntime,
    id: &BranchId,
    name: &str,
    parent: Option<BranchId>,
) -> Result<()> {
    rt.create_branch(&CreateBranchReq {
        branch_id: id.clone(),
        parent_branch: parent,
        scope: BranchScope::Table(name.into()),
        as_of: None,
    })?;
    Ok(())
}
fn cdc_count(rt: &TableRuntime, tid: TableId) -> Result<usize> {
    Ok(rt
        .poll_cdc(&PollCdcReq {
            table_id: tid,
            partition_id: PartitionId(1),
            after_sequence: 0,
            limit: 100,
        })?
        .records
        .len())
}

#[test]
fn table_merge_restart_after_mid_page_and_last_effect_keeps_exact_cdc_and_source_fence()
-> Result<()> {
    use contracts::branch::{BranchStatus, DeleteBranchReq};
    use model::Error;
    for fail_after in [1, 2] {
        let dir = tempfile::tempdir()?;
        let cfg = k4_agent_cfg(
            "merge-restart",
            "rack-a",
            &dir.path().join("data"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        );
        let node = AgentNode::start(cfg.clone())?;
        assert_eq!(node.microstore_router().shards().len(), 4);
        let table_router = node.table_router().expect("table router");
        let schema = table_router.create_table(&table_spec_with_stream("merge_restart"))?;
        let rt = table_router.engine_for_table(schema.id)?;
        let id = BranchId::parse("merge-restart-source")?;
        create_table_branch(&rt, &id, &schema.name, None)?;
        let branch = branch_context(&id);
        for pk in ["a", "b"] {
            rt.put_item_branch(&test_put(schema.id, pk, "branch"), Some(&branch))?;
        }
        let req = test_merge_req(&id, "merge-restart-id");
        let injected = interrupted_store(&rt, fail_after, None);
        assert!(matches!(
            injected.merge_branch_with_page_size(&req, 2),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(cdc_count(&rt, schema.id)?, fail_after);
        assert_eq!(rt.get_branch(&id)?.status, BranchStatus::Merging);
        assert!(
            rt.put_item_branch(
                &test_put(schema.id, "0-behind-cursor", "late"),
                Some(&branch)
            )
            .is_err()
        );
        assert!(
            rt.delete_branch(&DeleteBranchReq {
                branch_id: id.clone()
            })
            .is_err()
        );
        drop((injected, rt, table_router));
        node.shutdown()?;

        let restarted = AgentNode::start(cfg)?;
        let router = restarted.table_router().expect("table router");
        let rt = router.engine_for_table(schema.id)?;
        assert_eq!(rt.get_branch(&id)?.status, BranchStatus::Merging);
        assert!(
            rt.put_item_branch(
                &test_put(schema.id, "0-behind-cursor", "late"),
                Some(&branch)
            )
            .is_err()
        );

        // Same merge ID concurrent invocations serialize; both report the same committed result.
        let (left, right) = std::thread::scope(|scope| {
            let left = scope.spawn(|| rt.merge_branch(&req));
            let right = scope.spawn(|| rt.merge_branch(&req));
            (left.join().unwrap(), right.join().unwrap())
        });
        let (left, right) = (left?, right?);
        assert_eq!((left.applied, right.applied), (2, 2));
        assert_eq!(left.committed_generation, right.committed_generation);
        assert!(left.committed_generation.is_some());
        assert_eq!(cdc_count(&rt, schema.id)?, 2);
        rt.delete_branch(&DeleteBranchReq {
            branch_id: id.clone(),
        })?;
        {
            let snap = rt.branch_store().store().snapshot()?;
            assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
            assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
        }
        create_table_branch(&rt, &id, &schema.name, None)?;
        assert!(matches!(rt.merge_branch(&req), Err(Error::Conflict(_))));
        assert_eq!(rt.get_branch(&id)?.overlay_key_count, 0);
        assert_eq!(cdc_count(&rt, schema.id)?, 2);
        drop((rt, router));
        restarted.shutdown()?;
    }
    Ok(())
}

#[test]
fn table_merge_conflict_at_service_boundary_can_resume_without_replaying_cdc() -> Result<()> {
    use contracts::branch::{BranchStatus, DeleteBranchReq};

    for committed_prefix in [0, 1] {
        let dir = tempfile::tempdir()?;
        let cfg = k4_agent_cfg(
            "merge-conflict",
            "rack-a",
            &dir.path().join("data"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        );
        let node = AgentNode::start(cfg.clone())?;
        assert_eq!(node.microstore_router().shards().len(), 4);
        let router = node.table_router().expect("table router");
        let schema = router.create_table(&table_spec_with_stream("merge_conflicts"))?;
        let tid = schema.id;
        let rt = router.engine_for_table(tid)?;
        let source = BranchId::parse("late-conflict")?;
        create_table_branch(&rt, &source, &schema.name, None)?;
        for pk in ["a", "b", "c"] {
            rt.put_item_branch(&test_put(tid, pk, "branch"), Some(&branch_context(&source)))?;
        }

        let conflict_pk = ["a", "b"][committed_prefix];
        let main = Arc::clone(&rt);
        let injected = interrupted_store(
            &rt,
            usize::MAX,
            Some((
                committed_prefix + 1,
                Arc::new(move || {
                    main.put_item(&test_put(tid, conflict_pk, "concurrent"))?;
                    Ok(())
                }),
            )),
        );
        let req = test_merge_req(&source, "race-before-service");
        let stopped = injected.merge_branch_with_page_size(&req, 3)?.0;
        assert_eq!(
            (stopped.applied, stopped.skipped),
            (committed_prefix as u64, 0)
        );
        assert_eq!(stopped.conflicts.len(), 1);
        let conflict = &stopped.conflicts[0];
        assert!(matches!(&conflict.key, DiffKey::Table { table, pk }
            if *table == schema.name && pk.get("pk") == Some(&AttributeValue::S(conflict_pk.into()))));
        assert_ne!(conflict.main_etag, conflict.base_etag);
        assert!(stopped.committed_generation.is_none());
        assert_eq!(cdc_count(&rt, tid)?, committed_prefix + 1);
        drop((injected, rt, router));
        node.shutdown()?;

        let node = AgentNode::start(cfg)?;
        let router = node.table_router().expect("table router");
        let rt = router.engine_for_table(tid)?;
        let retry = rt.merge_branch(&req)?;
        assert_eq!(retry.conflicts, stopped.conflicts);
        assert_eq!(retry.applied, stopped.applied);
        assert_eq!(rt.get_branch(&source)?.status, BranchStatus::Merging);

        let recovery = MergeBranchReq {
            strategy: MergeStrategy::PreferMain,
            merge_id: req.merge_id.filter(|_| committed_prefix != 0),
            ..req
        };
        let recovered = rt.merge_branch(&recovery)?;
        assert_eq!(recovered.merge_id, stopped.merge_id);
        assert_eq!((recovered.applied, recovered.skipped), (2, 1));
        assert!(recovered.conflicts.is_empty());
        assert!(recovered.committed_generation.is_some());
        assert_eq!(rt.merge_branch(&recovery)?, recovered);
        assert_eq!(rt.get_branch(&source)?.status, BranchStatus::Merged);
        assert_eq!(cdc_count(&rt, tid)?, 3);
        let item = rt
            .get_item(&GetItemReq {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String(conflict_pk.into()),
                    sk: Some(KeyScalar::Number("1".into())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .expect("concurrent row");
        assert_eq!(
            item.get("tag"),
            Some(&AttributeValue::S("concurrent".into()))
        );

        rt.delete_branch(&DeleteBranchReq { branch_id: source })?;
        let snap = rt.branch_store().store().snapshot()?;
        assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
        assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
        drop((snap, rt, router));
        node.shutdown()?;
    }
    Ok(())
}

#[test]
fn table_diff_historical_bases_ancestry_and_convergent_conflict() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "merge-history",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    let node = AgentNode::start(cfg)?;
    assert_eq!(node.microstore_router().shards().len(), 4);
    let router = node.table_router().expect("table router");
    let schema = router.create_table(&table_schema_with_gsi_and_vec(1, "merge_history").into())?;
    let rt = router.engine_for_table(schema.id)?;
    let tid = schema.id;
    let stores = node.microstore_router();
    let shard = stores.shard_for_key(&tid.0.to_be_bytes()).shard_id;
    let mut unrelated = None;
    for i in 0..16 {
        let candidate = router.create_table(
            &table_schema_with_gsi_and_vec(1, &format!("merge_history_other_{i}")).into(),
        )?;
        if stores.shard_for_key(&candidate.id.0.to_be_bytes()).shard_id == shard {
            unrelated = Some(candidate.id);
            break;
        }
    }
    let unrelated = unrelated.expect("second table on the same shard");
    rt.put_item(&test_put(unrelated, "a", "other-before"))?;
    let before = BranchId::parse("before-unrelated-write")?;
    create_table_branch(&rt, &before, &schema.name, None)?;
    rt.put_item(&test_put(unrelated, "a", "other-after"))?;
    let after = BranchId::parse("after-unrelated-write")?;
    create_table_branch(&rt, &after, &schema.name, None)?;
    for (source, target) in [(&before, &after), (&after, &before)] {
        let page = rt.diff_branches(&DiffBranchReq {
            source_branch: source.clone(),
            target_branch: target.clone(),
            cursor: None,
            limit: Some(1),
        })?;
        assert!(page.entries.is_empty());
        assert!(page.next_cursor.is_none());
    }

    rt.put_item(&test_put(tid, "a", "base"))?;
    let old = BranchId::parse("older")?;
    create_table_branch(&rt, &old, &schema.name, None)?;
    rt.put_item(&test_put(tid, "a", "newer"))?;
    let new = BranchId::parse("newer")?;
    create_table_branch(&rt, &new, &schema.name, None)?;
    // Neither branch overlays a; the effective pinned bases differ.
    let diff = |source: &BranchId, target: &BranchId| {
        rt.diff_branches(&DiffBranchReq {
            source_branch: source.clone(),
            target_branch: target.clone(),
            cursor: None,
            limit: Some(100),
        })
    };
    let page = diff(&old, &new)?;
    assert_eq!(page.entries.len(), 1);
    assert_ne!(page.entries[0].branch_etag, page.entries[0].main_etag);
    rt.put_item_branch(&test_put(tid, "a", "newer"), Some(&branch_context(&old)))?;
    assert!(diff(&old, &BranchId::main())?.entries.is_empty());
    let report = rt.merge_branch(&test_merge_req(&old, "convergent"))?;
    assert_eq!((report.applied, report.conflicts.len()), (0, 1));
    assert!(report.committed_generation.is_none());

    rt.put_item_branch(
        &test_put(tid, "b", "parent-before"),
        Some(&branch_context(&new)),
    )?;
    let child = BranchId::parse("child-pinned")?;
    create_table_branch(&rt, &child, &schema.name, Some(new.clone()))?;
    rt.put_item_branch(
        &test_put(tid, "b", "parent-after"),
        Some(&branch_context(&new)),
    )?;
    let nested = diff(&child, &new)?;
    assert_eq!(nested.entries.len(), 1);
    assert_ne!(nested.entries[0].branch_etag, nested.entries[0].main_etag);
    let mut invalid = test_merge_req(&child, "non-main-target");
    invalid.target_branch = new;
    assert!(matches!(
        rt.merge_branch(&invalid),
        Err(model::Error::InvalidArgument(_))
    ));
    drop((rt, router));
    node.shutdown()
}

#[test]
fn table_merge_checkpoint_and_cdc_survive_primary_loss_and_follower_restart() -> Result<()> {
    use super::{
        bind_ephemeral_listeners,
        wave16a_multishard::{ReplSpec, attach_repl},
    };
    use contracts::branch::BranchStatus;
    let dir = tempfile::tempdir()?;
    let mut listeners = bind_ephemeral_listeners(2).into_iter();
    let p_listener = listeners.next().unwrap();
    let f_listener = listeners.next().unwrap();
    let (p_addr, f_addr) = (p_listener.addr(), f_listener.addr());
    let p_root = dir.path().join("primary");
    let f_root = dir.path().join("follower");
    let mut p_cfg = k4_agent_cfg(
        "merge-primary",
        "rack-a",
        &p_root.join("data"),
        p_addr,
        false,
        32,
    );
    let mut f_cfg = k4_agent_cfg(
        "merge-follower",
        "rack-b",
        &f_root.join("data"),
        f_addr,
        false,
        32,
    );
    attach_repl(
        &mut p_cfg,
        ReplSpec {
            role: "primary",
            replica_id: 1,
            group_id: 27,
            peer_id: 2,
            peer_node: "merge-follower",
            peer_rack: "rack-b",
            peer_addr: f_addr,
            root: &p_root,
        },
    );
    attach_repl(
        &mut f_cfg,
        ReplSpec {
            role: "follower",
            replica_id: 2,
            group_id: 27,
            peer_id: 1,
            peer_node: "merge-primary",
            peer_rack: "rack-a",
            peer_addr: p_addr,
            root: &f_root,
        },
    );
    let primary = AgentNode::start_with_listener(p_cfg, p_listener)?;
    let follower = AgentNode::start_with_listener(f_cfg.clone(), f_listener)?;
    let (p_router, f_router) = (primary.microstore_router(), follower.microstore_router());
    assert_eq!((p_router.shards().len(), f_router.shards().len()), (4, 4));
    let tables = primary.table_router().expect("primary table router");
    let schema = tables.create_table(&table_spec_with_stream("replicated_merge"))?;
    let tid = schema.id;
    let rt = tables.engine_for_table(tid)?;
    let id = BranchId::parse("replicated-merge")?;
    create_table_branch(&rt, &id, &schema.name, None)?;
    for pk in ["a", "b"] {
        rt.put_item_branch(&test_put(tid, pk, "branch"), Some(&branch_context(&id)))?;
    }
    let req = test_merge_req(&id, "replicated-merge-id");
    let injected = interrupted_store(&rt, 1, None);
    assert!(matches!(
        injected.merge_branch(&req),
        Err(model::Error::OutcomeUnknown(_))
    ));
    assert_eq!(cdc_count(&rt, tid)?, 1);
    let shard_id = p_router
        .shard_for_key_healthy(&tid.0.to_be_bytes())?
        .shard_id;
    p_router
        .shard_by_id(shard_id)
        .unwrap()
        .runtime()
        .read_fence()?;
    let follower_shard = f_router.shard_by_id(shard_id).unwrap();
    assert_eq!(
        follower_shard.branch_store().get_branch(&id)?.status,
        BranchStatus::Merging
    );
    assert!(
        follower_shard
            .branch_store()
            .has_merge_id("replicated-merge-id")?
    );
    drop((follower_shard, injected, rt, tables, p_router, f_router));
    primary.shutdown()?;
    follower.shutdown()?;
    f_cfg.network.rpc_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let restarted = AgentNode::start(f_cfg)?;
    let stores = restarted.microstore_router();
    let shard = stores.shard_by_id(shard_id).unwrap();
    let bs = shard.branch_store();
    assert_eq!(bs.get_branch(&id)?.status, BranchStatus::Merging);
    assert!(bs.has_merge_id("replicated-merge-id")?);
    let tables = restarted
        .table_router()
        .expect("reopened follower table router");
    let rt = tables.engine_for_table(tid)?;
    assert_eq!(cdc_count(&rt, tid)?, 1);
    assert!(
        rt.merge_branch(&req).is_err(),
        "follower may not execute a pending merge"
    );
    drop((rt, tables, bs, shard, stores));
    restarted.shutdown()
}

#[test]
fn routed_merge_id_cannot_attach_to_recreated_branch_on_another_shard() -> Result<()> {
    use contracts::branch::DeleteBranchReq;
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "merge-identity",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    let node = AgentNode::start(cfg)?;
    let stores = node.microstore_router();
    assert_eq!(stores.shards().len(), 4);
    let tables = node.table_router().expect("table router");
    let first = tables.create_table(&table_schema_with_gsi_and_vec(1, "identity_first").into())?;
    let first_shard = stores
        .shard_for_key_healthy(&first.id.0.to_be_bytes())?
        .shard_id;
    let mut second = None;
    for i in 0..16 {
        let schema = tables.create_table(
            &table_schema_with_gsi_and_vec(1, &format!("identity_other_{i}")).into(),
        )?;
        if stores
            .shard_for_key_healthy(&schema.id.0.to_be_bytes())?
            .shard_id
            != first_shard
        {
            second = Some(schema);
            break;
        }
    }
    let second = second.expect("table on a different shard");
    let br = test_pki()
        .console_peer_pool()
        .branch_client(node.rpc_addr(), Duration::from_secs(5))?;
    let id = BranchId::parse("reused-branch-name")?;
    let create = |name: &str| {
        BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: None,
            scope: BranchScope::Table(name.into()),
            as_of: None,
        })
    };
    br.call(&create(&first.name))?;
    let req = test_merge_req(&id, "retained-cross-shard-id");
    let result = br.call(&BranchRpcReq::MergeBranch(req.clone()))?;
    assert!(
        matches!(result, BranchRpcResp::Merge(report) if report.committed_generation.is_some())
    );
    br.call(&BranchRpcReq::DeleteBranch(DeleteBranchReq {
        branch_id: id.clone(),
    }))?;
    br.call(&create(&second.name))?;
    assert!(matches!(
        br.call(&BranchRpcReq::MergeBranch(req)),
        Err(model::Error::Conflict(_))
    ));
    drop((br, tables, stores));
    node.shutdown()
}
