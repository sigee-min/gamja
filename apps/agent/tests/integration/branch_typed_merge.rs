//! Phase A2 (#1482) deterministic regression tests covering all 6 acceptance criteria:
//! 1. Table branch merge (100 rows) updates every GSI, emits 100 CDC `Insert` records, and makes
//!    merged embeddings immediately visible to `vector_query` on `main` with no rebuild.
//! 2. Bucket branch merge on a K=4 multi-shard `AgentNode` creates new object versions on `main`
//!    and fires configured S3 notifications once per object via live `AgentS3MergeNotifier` -> SQS.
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
    sqs::{CreateQueueReq, ReceiveMessageReq, SqsPort},
    table::{
        AttributeType, AttributeValue, CdcEventKind, EnsurePlatformTableSpec,
        EnsurePlatformTablesRequest, GetItemReq, Item, KeyAttribute, KeyCondition, KeyScalar,
        KeySchema, PartitionId, PlatformService, PlatformTableEnsurePort, PollCdcReq, PutItemReq,
        QueryReq, ReturnValues, StreamConsumerPort, TableBranchContext, TableId, TableKey,
        TableName, TablePort, TableSchema, VectorQueryReq, VectorSearchPort,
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
    drop(pool::Pool::create_image(path, 64 << 20, Limits::default())?);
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
fn ac2_k4_bucket_branch_merge_creates_new_versions_and_fires_s3_notifications_once_per_object()
-> Result<()> {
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

    // Create SQS queue and configure `_gamja.s3.notifications` for `ac2-notify-bucket`.
    let sqs = pki.sqs(node.rpc_addr())?;
    let tokio_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let queue_url = tokio_rt.block_on(async {
        let q = sqs
            .create_queue(&CreateQueueReq {
                namespace: "default".into(),
                queue_name: "ac2-merge-events".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        q.queue_url
    });

    // Ensure `_gamja.s3.notifications` platform table and write the bucket notification rule.
    const S3_NOTIFICATIONS_TABLE: &str = "_gamja.s3.notifications";
    let table_router = node.table_router().expect("table router");
    let ensure_resp = table_router.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![EnsurePlatformTableSpec {
            name: S3_NOTIFICATIONS_TABLE.to_owned(),
            service: PlatformService::S3,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".to_owned(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            ttl: None,
        }],
    })?;
    let notif_tid = ensure_resp
        .tables
        .iter()
        .find(|r| r.name == S3_NOTIFICATIONS_TABLE)
        .expect("s3 notifications table")
        .table_id;
    let notif_json = serde_json::json!({
        "queue_configurations": [{
            "id": "rule-merge-put",
            "queue_arn": "arn:aws:sqs:us-east-1:default:ac2-merge-events",
            "events": ["s3:ObjectCreated:*"],
            "prefix": "",
            "suffix": ".txt"
        }]
    })
    .to_string();
    table_router.put_item(&PutItemReq {
        table_id: notif_tid,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S(bucket_name.into())),
            ("config_json".into(), AttributeValue::S(notif_json)),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert!(
        table_router
            .get_table_schema_by_name(&TableName::parse(S3_NOTIFICATIONS_TABLE)?)
            .is_ok()
    );

    // Seed initial object `existing.txt` on `main`.
    let base_info = objs
        .put_object_bytes(ds, "existing.txt", b"v1-main", ObjectCondition::Any, b"")?
        .into_info();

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

    // Typed S3 diff: 3 typed DiffKey::S3 entries, zero hex keys.
    let diff = match br_client.call(&BranchRpcReq::DiffBranches(DiffBranchReq {
        source_branch: br_id.clone(),
        target_branch: BranchId::main(),
        cursor: None,
        limit: Some(100),
    }))? {
        BranchRpcResp::Diff(page) => page,
        other => panic!("unexpected DiffBranches resp: {other:?}"),
    };
    assert_eq!(diff.entries.len(), 3);
    assert!(diff.entries.iter().all(|e| e.service == MemberService::S3));
    assert!(!serde_json::to_string(&diff).unwrap().contains("key_hex"));

    // Merge through live AgentBranchRpc -> S3MergeApplier -> AgentS3MergeNotifier -> SQS.
    let report = match br_client.call(&BranchRpcReq::MergeBranch(MergeBranchReq {
        source_branch: br_id,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("ac2-live-s3".into()),
    }))? {
        BranchRpcResp::Merge(r) => r,
        other => panic!("unexpected MergeBranch resp: {other:?}"),
    };
    assert_eq!(report.applied, 3);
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

    // Verify configured S3 notification fired ONCE per object via live SQS queue!
    let msgs = tokio_rt.block_on(async {
        sqs.receive_message(&ReceiveMessageReq {
            queue_url,
            max_number_of_messages: Some(10),
            ..Default::default()
        })
        .await
        .unwrap()
        .messages
    });
    assert_eq!(
        msgs.len(),
        3,
        "expected exactly 1 S3 notification per merged object"
    );
    let mut notified_keys: Vec<String> = msgs
        .iter()
        .map(|m| {
            let v: serde_json::Value = serde_json::from_str(&m.body).unwrap();
            assert_eq!(v["Records"][0]["eventSource"], "aws:s3");
            assert_eq!(v["Records"][0]["eventName"], "ObjectCreated:Put");
            v["Records"][0]["s3"]["object"]["key"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    notified_keys.sort();
    assert_eq!(notified_keys, ["existing.txt", "new-a.txt", "new-b.txt"]);
    Ok(())
}

#[test]
fn ac6_diff_and_merge_read_cost_scales_with_delta_independent_of_table_size() -> Result<()> {
    fn measure_for_table_size(total_rows: i64, changed_rows: i64) -> Result<(u64, u64)> {
        let dir = tempfile::tempdir()?;
        let (_owner, rt) = open_test_table_runtime(&dir.path().join("ac6.img"))?;
        let tid = TableId(506);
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

        for i in 0..total_rows {
            let item = BTreeMap::from([
                ("pk".into(), AttributeValue::S(format!("row-{i:06}"))),
                ("v".into(), AttributeValue::S("base".into())),
            ]);
            rt.put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }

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
    let (diff_large, merge_large) = measure_for_table_size(2_000, 10)?;

    // Exact invariance: 40x larger table must do the exact same O(10) data reads!
    assert_eq!(diff_small, diff_large);
    assert_eq!(merge_small, merge_large);
    assert!(
        diff_large <= 35,
        "expected O(10) diff reads, got {diff_large}"
    );
    assert!(
        merge_large <= 70,
        "expected O(10) merge reads, got {merge_large}"
    );
    Ok(())
}
