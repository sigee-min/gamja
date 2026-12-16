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

#[path = "branch_merge_keys.rs"]
mod branch_merge_keys;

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
            "ownership": "User",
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
            "sparse_indexes": [],
            "payload_indexes": [],
            "multi_vector_indexes": [],
            "ttl": null,
            "throughput": {{"read_capacity_units": 0, "write_capacity_units": 0}},
            "created_at_ms": 1700000000000,
            "incarnation": 0,
            "stream_specification": null,
            "schema_version": 0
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
        owner: None,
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
            owner: None,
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
fn projected_main_put_settles_before_merge_conflict() -> Result<()> {
    use contracts::{admission::Credits, branch_cow::branch_obj_key};
    use model::io::Class;
    let dir = tempfile::tempdir()?;
    let open = || {
        pool::MicroStoreRouter::open_with_image_capacity(
            pool::MicroStoreConfig {
                nvme_shards_per_disk: 4,
                ..Default::default()
            },
            vec![pool::DiskSpec {
                disk_id: "project".into(),
                control_path: dir.path().join("project"),
                devices: vec![],
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(4),
            }],
            1 << 30,
        )
    };
    let ds = DatasetId(88);
    let credits = Credits::new(2, 1024 * 1024, 32 * 1024, [false, true, false])?;
    let mut cases = Vec::new();
    {
        let stores = open()?;
        assert_eq!(stores.shards().len(), 4);
        let shard = stores.shard_for_dataset_healthy(ds)?;
        let rt = shard.runtime();
        let objs = shard.user_objects();
        let store = replay_store(&shard);
        for strategy in [MergeStrategy::FailOnConflict, MergeStrategy::PreferMain] {
            for (body, meta) in [(b"B", b"".as_slice()), (b"A", b""), (b"A", b"new")] {
                let key = format!("pending-{}", cases.len());
                // Drive only dispatch. No checkpoint worker can close the projection window.
                let project = |body: &'static [u8], meta: &[u8]| -> Result<_> {
                    let _completion = rt
                        .admit_put(
                            ds,
                            key.clone(),
                            ObjectCondition::Any,
                            meta.to_vec(),
                            credits.acquire(Class::S3, 1, body.len())?,
                        )?
                        .submit(&bytes::Bytes::from_static(body), || Ok(1))?;
                    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
                    objs.head_object(ds, &key)
                };
                let a = project(b"A", b"")?;
                let id = BranchId::parse(&key)?;
                let source = store.create_branch_for_dataset(
                    &CreateBranchReq {
                        branch_id: id.clone(),
                        parent_branch: None,
                        scope: BranchScope::Bucket("photos".into()),
                        as_of: None,
                        owner: None,
                    },
                    ds,
                )?;
                let raw = branch_obj_key(ds, &key)?;
                store.open_view(&id, None)?.delete(&raw)?;
                let b = project(body, meta)?;
                assert_ne!(b.version, a.version);
                assert_eq!(b.application_metadata, meta);
                assert!(
                    store
                        .changed_since(Some(&raw), source.base_generation, None, 1)?
                        .keys
                        .is_empty()
                );
                let req = MergeBranchReq {
                    strategy,
                    ..test_merge_req(&id, &key)
                };
                let report = store.merge_branch(&req)?;
                assert_eq!(report.applied, 0);
                if strategy == MergeStrategy::PreferMain {
                    assert_eq!(report.skipped, 1);
                    assert!(report.committed_generation.is_some());
                } else {
                    assert_eq!(report.conflicts.len(), 1);
                    assert!(matches!(&report.conflicts[0].key,DiffKey::S3{key:k,..} if k==&key));
                }
                assert_eq!(
                    store
                        .changed_since(Some(&raw), source.base_generation, None, 1)?
                        .keys
                        .len(),
                    1
                );
                cases.push((req, b, report));
            }
        }
    }
    let stores = open()?;
    let shard = stores.shard_for_dataset_healthy(ds)?;
    let objs = shard.user_objects();
    let store = replay_store(&shard);
    for (req, b, report) in cases {
        let replay = store.merge_branch(&req)?;
        if req.strategy == MergeStrategy::PreferMain {
            assert_eq!(replay, report);
        } else {
            assert_eq!(replay.conflicts, report.conflicts);
            assert_eq!(
                (replay.applied, replay.skipped, replay.committed_generation),
                (0, 0, None)
            );
        }
        let current = objs.head_object(ds, &b.key)?;
        assert_eq!(current.version, b.version);
        assert_eq!(current.application_metadata, b.application_metadata);
        store.delete_branch(&contracts::branch::DeleteBranchReq {
            branch_id: req.source_branch,
        })?;
    }
    let snap = store.store().snapshot()?;
    assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
    assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
    Ok(())
}

#[test]
fn settled_merge_preserves_main_across_promotion() -> Result<()> {
    use super::replicated_pair::K4ReplicatedAgentPair;
    let mut pair = K4ReplicatedAgentPair::start("main-history", 97)?;
    let ds = DatasetId(98);
    let mut cases = Vec::new();
    {
        let shard = pair.primary().microstore_router().pin_dataset_healthy(ds)?;
        let objs = shard.user_objects();
        let store = replay_store(&shard);
        for (key, strategy) in [
            ("same", MergeStrategy::FailOnConflict),
            ("meta", MergeStrategy::PreferMain),
        ] {
            let a = objs
                .put_object_bytes(ds, key, b"A", ObjectCondition::Any, b"")?
                .into_info();
            let id = BranchId::parse(key)?;
            store.create_branch_for_dataset(
                &CreateBranchReq {
                    branch_id: id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Bucket("photos".into()),
                    as_of: None,
                    owner: None,
                },
                ds,
            )?;
            store
                .open_view(&id, None)?
                .delete(&contracts::branch_cow::branch_obj_key(ds, key)?)?;
            let b = objs
                .put_object_bytes(
                    ds,
                    key,
                    b"A",
                    ObjectCondition::Any,
                    if key == "same" { b"" } else { b"new" },
                )?
                .into_info();
            assert_ne!(a.version, b.version);
            let req = MergeBranchReq {
                strategy,
                ..test_merge_req(&id, key)
            };
            let report = store.merge_branch(&req)?;
            assert_eq!(report.applied, 0);
            assert_eq!(
                report.skipped,
                u64::from(strategy == MergeStrategy::PreferMain)
            );
            assert_eq!(
                report.conflicts.len(),
                usize::from(strategy == MergeStrategy::FailOnConflict)
            );
            cases.push((req, b, report));
        }
        shard.runtime().read_fence()?;
    }
    pair.restart(true)?;
    {
        let shard = pair.primary().microstore_router().pin_dataset_healthy(ds)?;
        let objs = shard.user_objects();
        let store = replay_store(&shard);
        for (req, b, report) in cases {
            let replay = store.merge_branch(&req)?;
            assert_eq!(replay.conflicts, report.conflicts);
            if req.strategy == MergeStrategy::PreferMain {
                assert_eq!(replay, report);
            }
            let current = objs.head_object(ds, &b.key)?;
            assert_eq!(current.version, b.version);
            assert_eq!(current.application_metadata, b.application_metadata);
            store.delete_branch(&contracts::branch::DeleteBranchReq {
                branch_id: req.source_branch,
            })?;
        }
        let snap = store.store().snapshot()?;
        assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
        assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
    }
    pair.shutdown()
}

struct ObserveHead {
    before: Box<dyn Fn(usize) -> Result<()> + Send + Sync>,
    objects: Arc<dyn ObjectService>,
    calls: std::sync::atomic::AtomicUsize,
}
impl ObjectService for ObserveHead {
    fn head_object(&self, ds: DatasetId, key: &str) -> Result<model::ObjectInfo> {
        (self.before)(self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst))?;
        self.objects.head_object(ds, key)
    }
    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn std::io::Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<model::PutOutcome> {
        unreachable!()
    }
    fn get_range(
        &self,
        _: &model::ObjectInfo,
        _: u64,
        _: u64,
        _: &mut dyn std::io::Write,
    ) -> Result<()> {
        unreachable!()
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        unreachable!()
    }
    fn list_objects(
        &self,
        _: DatasetId,
        _: &str,
        _: Option<&str>,
        _: usize,
    ) -> Result<model::ObjectPage> {
        unreachable!()
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        unreachable!()
    }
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
    let node = AgentNode::start(cfg.clone())?;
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
        owner: None,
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

    // A hard cap must reject both ordinary and merged writes before publication.
    node.quota_runtime()
        .sync_from_quotas(&[contracts::ops::TenantQuota {
            tenant_id: bucket_name.into(),
            limits: contracts::ops::QuotaRule {
                soft_bytes: 1,
                hard_bytes: 2,
                max_iops: 0,
                max_bandwidth_bps: 0,
                warn_at_pct: 80,
            },
        }])?;
    assert!(matches!(
        objs.put_object_bytes(ds, "quota-probe", b"probe", ObjectCondition::Missing, b""),
        Err(model::Error::ResourceExhausted(_))
    ));
    let rejected = node.quota_runtime().hard_rejections_total();
    let denied = br_client.call(&BranchRpcReq::MergeBranch(test_merge_req(
        &br_id,
        "ac2-live-s3",
    )));
    assert!(!matches!(denied, Ok(BranchRpcResp::Merge(_))));
    assert_eq!(node.quota_runtime().hard_rejections_total(), rejected + 1);
    assert_eq!(
        objs.head_object(ds, "existing.txt")?.version,
        base_info.version
    );
    node.quota_runtime().sync_from_quotas(&[])?;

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
    let applier = Arc::new(pool::branch::S3MergeApplier::new(shard.user_objects()));
    let store = shard.branch_store().with_merge_registry(Arc::new(
        pool::branch::MergeApplierRegistry::new()
            .with_s3_objects(Arc::clone(&objs) as Arc<dyn ObjectService>)
            .with_applier(applier.clone()),
    ));

    use contracts::branch::{BranchStatus, DeleteBranchReq};

    let pin = |name: &str| -> Result<BranchId> {
        let id = BranchId::parse(name)?;
        br_client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket(bucket_name.into()),
            as_of: None,
            owner: None,
        }))?;
        Ok(id)
    };
    {
        // Main is unchanged since the fork. Only HEAD can distinguish the
        // existing object from an already absent key when interpreting deletes.
        let live = objs
            .put_object_bytes(ds, "registry-live", b"keep", ObjectCondition::Any, b"")?
            .into_info();
        let source = pin("registry")?;
        let req = test_merge_req(&source, "registry-retry");
        let reader_only = pool::branch::MergeApplierRegistry::new().with_s3_objects(objs.clone());
        let applier_only = pool::branch::MergeApplierRegistry::new().with_applier(applier.clone());
        for populated in [false, true] {
            if populated {
                let view = store.open_view(&source, None)?;
                for key in ["registry-live", "registry-absent"] {
                    view.delete(&contracts::branch_cow::branch_obj_key(ds, key)?)?;
                }
            }
            for (registry, missing) in [(&reader_only, "applier"), (&applier_only, "reader")] {
                let broken = shard
                    .branch_store()
                    .with_merge_registry(Arc::new(registry.clone()));
                if populated {
                    let diff = broken.diff_branches(&DiffBranchReq {
                        source_branch: source.clone(),
                        target_branch: BranchId::main(),
                        cursor: None,
                        limit: None,
                    });
                    if missing == "reader" {
                        assert!(matches!(diff, Err(model::Error::InvalidArgument(_))));
                    } else {
                        assert_eq!(diff?.entries.len(), 1);
                    }
                }
                let err = broken.merge_branch(&req).unwrap_err();
                assert!(
                    matches!(err, model::Error::InvalidArgument(ref reason) if reason.contains(missing)),
                    "{err:?}"
                );
                assert_eq!(store.get_branch(&source)?.status, BranchStatus::Active);
                assert!(matches!(
                    store.merge_progress("registry-retry"),
                    Err(model::Error::NotFound)
                ));
                assert_eq!(objs.head_object(ds, "registry-live")?.version, live.version);
            }
        }
        let report = store.merge_branch(&req)?;
        assert_eq!((report.applied, report.skipped), (1, 0));
        assert!(report.conflicts.is_empty());
        assert_eq!(store.merge_branch(&req)?, report);
        for key in ["registry-live", "registry-absent"] {
            assert!(matches!(
                objs.head_object(ds, key),
                Err(model::Error::NotFound)
            ));
        }
        store.delete_branch(&DeleteBranchReq { branch_id: source })?;
        assert!(matches!(
            store.get_branch(&req.source_branch),
            Err(model::Error::NotFound)
        ));
    }
    let before = pin("before-update")?;
    let before_info = objs.head_object(ds, "existing.txt")?;
    let after_info = objs
        .put_object_bytes(ds, "existing.txt", b"after", ObjectCondition::Any, b"")?
        .into_info();
    let after = pin("after-update")?;
    let diff_req = DiffBranchReq {
        source_branch: before.clone(),
        target_branch: after.clone(),
        limit: None,
        cursor: None,
    };
    let hash = |info: &model::ObjectInfo| info.content_hash.map(|h| model::hex::encode(&h.0));
    let page = store.diff_branches(&diff_req)?;
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].branch_etag, hash(&before_info));
    assert_eq!(page.entries[0].main_etag, hash(&after_info));
    let overlay = BranchSelector {
        branch_name: Some(after.to_string()),
        as_of_ms: None,
    };
    let edited = objs
        .put_object_bytes(
            ds,
            &overlay.encode_envelope("existing.txt")?,
            b"edit",
            ObjectCondition::Any,
            b"",
        )?
        .into_info();
    let page = store.diff_branches(&diff_req)?;
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].branch_etag, hash(&before_info));
    assert_eq!(page.entries[0].main_etag, hash(&edited));
    for branch_id in [before, after] {
        store.delete_branch(&DeleteBranchReq { branch_id })?;
    }

    for (key, strategy) in [
        ("apply-fail", MergeStrategy::FailOnConflict),
        ("apply-skip", MergeStrategy::PreferMain),
    ] {
        let base = objs
            .put_object_bytes(ds, key, b"A", ObjectCondition::Any, b"")?
            .into_info();
        let source = pin(key)?;
        let selector = BranchSelector {
            branch_name: Some(source.to_string()),
            as_of_ms: None,
        };
        objs.put_object_bytes(
            ds,
            &selector.encode_envelope(key)?,
            b"branch",
            ObjectCondition::Any,
            b"",
        )?;
        let writer = objs.clone();
        let injected = Arc::new(ObserveHead {
            before: Box::new(move |call| {
                if call == 1 {
                    writer.put_object_bytes(ds, key, b"B", ObjectCondition::Any, b"")?;
                }
                Ok(())
            }),
            objects: objs.clone(),
            calls: 0.into(),
        });
        let registry = store
            .merge_registry()
            .as_ref()
            .clone()
            .with_s3_objects(injected.clone());
        let result = shard
            .branch_store()
            .with_merge_registry(Arc::new(registry))
            .merge_branch(&MergeBranchReq {
                strategy,
                ..test_merge_req(&source, key)
            })?;
        assert_eq!(injected.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(result.applied, 0);
        let current = objs.head_object(ds, key)?;
        let mut bytes = Vec::new();
        objs.get_range(&current, 0, current.size, &mut bytes)?;
        assert_eq!(bytes, b"B");
        if strategy == MergeStrategy::FailOnConflict {
            assert_eq!(result.conflicts.len(), 1);
            let conflict = &result.conflicts[0];
            assert!(matches!(&conflict.key,DiffKey::S3{key:k,..} if k==key));
            assert_eq!(conflict.base_etag, hash(&base));
            assert_eq!(conflict.main_etag, hash(&current));
            assert_eq!(store.get_branch(&source)?.status, BranchStatus::Active);
        } else {
            assert_eq!(result.skipped, 1);
            assert!(result.conflicts.is_empty());
        }
        store.delete_branch(&DeleteBranchReq { branch_id: source })?;
    }

    let prefix = pin("late-prefix")?;
    let overlay = BranchSelector {
        branch_name: Some(prefix.to_string()),
        as_of_ms: None,
    };
    for key in ["prefix-a", "prefix-b", "prefix-c"] {
        objs.put_object_bytes(
            ds,
            &overlay.encode_envelope(key)?,
            b"branch",
            ObjectCondition::Any,
            b"",
        )?;
    }
    let main = Arc::clone(&objs);
    let registry = store
        .merge_registry()
        .as_ref()
        .clone()
        .with_applier(Arc::new(InterruptMerge {
            inner: applier.clone(),
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail_after: usize::MAX,
            before: Some((
                2,
                Arc::new(move || {
                    main.put_object_bytes(
                        ds,
                        "prefix-b",
                        b"concurrent",
                        ObjectCondition::Any,
                        b"",
                    )?;
                    Ok(())
                }),
            )),
        }));
    let req = test_merge_req(&prefix, "late-prefix-id");
    let stopped = shard
        .branch_store()
        .with_merge_registry(Arc::new(registry))
        .merge_branch(&req)?;
    assert_eq!((stopped.applied, stopped.conflicts.len()), (1, 1));
    let first = objs.head_object(ds, "prefix-a")?.version;
    let concurrent = objs.head_object(ds, "prefix-b")?.version;
    let resume = MergeBranchReq {
        strategy: MergeStrategy::PreferMain,
        ..req
    };
    let recovered = store.merge_branch(&resume)?;
    assert_eq!((recovered.applied, recovered.skipped), (2, 1));
    assert_eq!(store.merge_branch(&resume)?, recovered);
    assert_eq!(objs.head_object(ds, "prefix-a")?.version, first);
    assert_eq!(objs.head_object(ds, "prefix-b")?.version, concurrent);
    store.delete_branch(&DeleteBranchReq { branch_id: prefix })?;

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
            owner: None,
        }))?;
        let selector = BranchSelector {
            branch_name: Some(source.as_str().to_owned()),
            as_of_ms: None,
        };
        let envelope = selector.encode_envelope(key)?;
        let branch_bytes = if convergent {
            b"same".as_slice()
        } else {
            b"branch".as_slice()
        };
        objs.put_object_bytes(ds, &envelope, branch_bytes, ObjectCondition::Any, b"")?;
        let extra_key = "late-z-other.txt";
        if !convergent {
            let extra_env = selector.encode_envelope(extra_key)?;
            objs.put_object_bytes(ds, &extra_env, b"other-branch", ObjectCondition::Any, b"")?;
        }
        let req = test_merge_req(&source, source.as_str());
        let stopped = if convergent {
            let main = objs
                .put_object_bytes(ds, key, b"same", ObjectCondition::Any, b"")?
                .into_info();
            let display = store.diff_branches(&DiffBranchReq {
                source_branch: source.clone(),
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
        assert_eq!(store.get_branch(&source)?.status, BranchStatus::Active);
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
        assert_eq!(store.get_branch(&source)?.status, BranchStatus::Active);

        if !convergent {
            // Zero-effect late conflict unfences the source, allowing strategy recovery while
            // preserving the concurrent main write and applying non-conflicting objects.
            assert!(matches!(
                objs.head_object(ds, extra_key),
                Err(model::Error::NotFound)
            ));
            let recovery = MergeBranchReq {
                strategy: MergeStrategy::PreferMain,
                ..req
            };
            let recovered = store.merge_branch(&recovery)?;
            assert_eq!((recovered.applied, recovered.skipped), (1, 1));
            assert!(recovered.conflicts.is_empty());
            assert!(recovered.committed_generation.is_some());
            assert_eq!(store.merge_branch(&recovery)?, recovered);
            assert_eq!(store.get_branch(&source)?.status, BranchStatus::Merged);
            let after_main = objs.head_object(ds, key)?;
            assert_eq!(after_main.version, main.version);
            let mut preserved = Vec::new();
            objs.get_range(&after_main, 0, after_main.size, &mut preserved)?;
            assert_eq!(preserved, b"concurrent");
            let other_info = objs.head_object(ds, extra_key)?;
            let mut other_body = Vec::new();
            objs.get_range(&other_info, 0, other_info.size, &mut other_body)?;
            assert_eq!(other_body, b"other-branch");
        }
        store.delete_branch(&DeleteBranchReq { branch_id: source })?;
    }

    // Zero-effect late S3 conflict can also be abandoned directly by deleting the unfenced source.
    let abort_key = "abort-late.txt";
    let abort_extra = "abort-z-unapplied.txt";
    objs.put_object_bytes(ds, abort_key, b"base", ObjectCondition::Any, b"")?;
    let abort_source = BranchId::parse("late-s3-abort")?;
    br_client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
        branch_id: abort_source.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket(bucket_name.into()),
        as_of: None,
        owner: None,
    }))?;
    let abort_sel = BranchSelector {
        branch_name: Some(abort_source.as_str().to_owned()),
        as_of_ms: None,
    };
    objs.put_object_bytes(
        ds,
        &abort_sel.encode_envelope(abort_key)?,
        b"branch-abort",
        ObjectCondition::Any,
        b"",
    )?;
    objs.put_object_bytes(
        ds,
        &abort_sel.encode_envelope(abort_extra)?,
        b"never-published",
        ObjectCondition::Any,
        b"",
    )?;
    let main_abort = Arc::clone(&objs);
    let abort_hook = Arc::new(move || {
        main_abort.put_object_bytes(
            ds,
            abort_key,
            b"concurrent-abort",
            ObjectCondition::Any,
            b"",
        )?;
        Ok(())
    });
    let abort_registry = store
        .merge_registry()
        .as_ref()
        .clone()
        .with_applier(Arc::new(InterruptMerge {
            inner: applier.clone(),
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail_after: usize::MAX,
            before: Some((1, abort_hook)),
        }));
    let abort_injected = shard
        .branch_store()
        .with_merge_registry(Arc::new(abort_registry));
    let abort_stopped =
        abort_injected.merge_branch(&test_merge_req(&abort_source, "late-abort"))?;
    assert_eq!(
        (abort_stopped.applied, abort_stopped.conflicts.len()),
        (0, 1)
    );
    assert!(abort_stopped.committed_generation.is_none());
    assert_eq!(
        store.get_branch(&abort_source)?.status,
        BranchStatus::Active
    );
    let concurrent_info = objs.head_object(ds, abort_key)?;
    store.delete_branch(&DeleteBranchReq {
        branch_id: abort_source.clone(),
    })?;
    assert!(matches!(
        store.get_branch(&abort_source),
        Err(model::Error::NotFound)
    ));
    let preserved_info = objs.head_object(ds, abort_key)?;
    assert_eq!(preserved_info.version, concurrent_info.version);
    let mut preserved_body = Vec::new();
    objs.get_range(&preserved_info, 0, preserved_info.size, &mut preserved_body)?;
    assert_eq!(preserved_body, b"concurrent-abort");
    assert!(matches!(
        objs.head_object(ds, abort_extra),
        Err(model::Error::NotFound)
    ));

    // Simulate interruption right after fencing (`BranchStatus::Merging`, zero committed effects):
    // both `FailOnConflict` retry (unfences source for deletion) and direct `PreferMain` switch
    // (preserves concurrent main write and applies remaining objects) must recover safely.
    for direct_prefer_main in [false, true] {
        let suffix = if direct_prefer_main { "pm" } else { "unfence" };
        let ckey = format!("fenced-{suffix}.txt");
        let okey = format!("fenced-z-{suffix}.txt");
        objs.put_object_bytes(ds, &ckey, b"base", ObjectCondition::Any, b"")?;
        let fenced_source = BranchId::parse(format!("late-s3-fenced-{suffix}"))?;
        br_client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: fenced_source.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket(bucket_name.into()),
            as_of: None,
            owner: None,
        }))?;
        let fsel = BranchSelector {
            branch_name: Some(fenced_source.as_str().to_owned()),
            as_of_ms: None,
        };
        objs.put_object_bytes(
            ds,
            &fsel.encode_envelope(&ckey)?,
            b"branch-fenced",
            ObjectCondition::Any,
            b"",
        )?;
        objs.put_object_bytes(
            ds,
            &fsel.encode_envelope(&okey)?,
            b"other-fenced",
            ObjectCondition::Any,
            b"",
        )?;
        let main_fenced = Arc::clone(&objs);
        let ckey_hook = ckey.clone();
        let crash_hook = Arc::new(move || {
            main_fenced.put_object_bytes(
                ds,
                &ckey_hook,
                b"concurrent-fenced",
                ObjectCondition::Any,
                b"",
            )?;
            Err(model::Error::OutcomeUnknown(
                "injected crash after fence before first S3 apply".into(),
            ))
        });
        let crash_registry = store
            .merge_registry()
            .as_ref()
            .clone()
            .with_applier(Arc::new(InterruptMerge {
                inner: applier.clone(),
                calls: std::sync::atomic::AtomicUsize::new(0),
                fail_after: usize::MAX,
                before: Some((1, crash_hook)),
            }));
        let crash_injected = shard
            .branch_store()
            .with_merge_registry(Arc::new(crash_registry));
        let req = test_merge_req(&fenced_source, &format!("fenced-zero-{suffix}"));
        assert!(matches!(
            crash_injected.merge_branch(&req),
            Err(model::Error::OutcomeUnknown(_))
        ));
        assert_eq!(
            store.get_branch(&fenced_source)?.status,
            BranchStatus::Merging
        );
        assert!(matches!(
            store.delete_branch(&DeleteBranchReq {
                branch_id: fenced_source.clone(),
            }),
            Err(model::Error::Conflict(_))
        ));
        let main_info = objs.head_object(ds, &ckey)?;
        if direct_prefer_main {
            let recovered = store.merge_branch(&MergeBranchReq {
                strategy: MergeStrategy::PreferMain,
                merge_id: None,
                ..req
            })?;
            assert_eq!(recovered.merge_id, format!("fenced-zero-{suffix}"));
            assert_eq!((recovered.applied, recovered.skipped), (1, 1));
            assert!(recovered.conflicts.is_empty());
            assert!(recovered.committed_generation.is_some());
            assert_eq!(
                store.get_branch(&fenced_source)?.status,
                BranchStatus::Merged
            );
            assert_eq!(objs.head_object(ds, &ckey)?.version, main_info.version);
            let other = objs.head_object(ds, &okey)?;
            let mut obody = Vec::new();
            objs.get_range(&other, 0, other.size, &mut obody)?;
            assert_eq!(obody, b"other-fenced");
        } else {
            let unfenced = store.merge_branch(&req)?;
            assert_eq!((unfenced.applied, unfenced.conflicts.len()), (0, 1));
            assert!(unfenced.committed_generation.is_none());
            assert_eq!(
                store.get_branch(&fenced_source)?.status,
                BranchStatus::Active
            );
            assert_eq!(objs.head_object(ds, &ckey)?.version, main_info.version);
            assert!(matches!(
                objs.head_object(ds, &okey),
                Err(model::Error::NotFound)
            ));
        }
        store.delete_branch(&DeleteBranchReq {
            branch_id: fenced_source,
        })?;
        let preserved = objs.head_object(ds, &ckey)?;
        assert_eq!(preserved.version, main_info.version);
        let mut pbody = Vec::new();
        objs.get_range(&preserved, 0, preserved.size, &mut pbody)?;
        assert_eq!(pbody, b"concurrent-fenced");
    }

    store.delete_branch(&DeleteBranchReq {
        branch_id: BranchId::parse("feat/ac2-s3")?,
    })?;
    let snap = store.store().snapshot()?;
    assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
    assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
    drop(snap);
    {
        // Admission must not hold the catalog lock while calling HEAD. Replace
        // the source mid-scan and verify the stale snapshot cannot fence it.
        let stale = pin("stale-admission")?;
        store
            .open_view(&stale, None)?
            .delete(&contracts::branch_cow::branch_obj_key(ds, "existing.txt")?)?;
        let concurrent = store.clone();
        let original = stale.clone();
        let observed = Arc::new(ObserveHead {
            objects: objs.clone(),
            calls: 0.into(),
            before: Box::new(move |_| {
                concurrent.create_branch_for_dataset(
                    &CreateBranchReq {
                        branch_id: BranchId::parse("unrelated")?,
                        parent_branch: None,
                        scope: BranchScope::Bucket(bucket_name.into()),
                        as_of: None,
                        owner: None,
                    },
                    ds,
                )?;
                concurrent.delete_branch(&DeleteBranchReq {
                    branch_id: original.clone(),
                })?;
                concurrent.create_branch_for_dataset(
                    &CreateBranchReq {
                        branch_id: original.clone(),
                        parent_branch: None,
                        scope: BranchScope::Bucket(bucket_name.into()),
                        as_of: None,
                        owner: None,
                    },
                    ds,
                )?;
                Ok(())
            }),
        });
        let racing = store.clone().with_merge_registry(Arc::new(
            store
                .merge_registry()
                .as_ref()
                .clone()
                .with_s3_objects(observed),
        ));
        assert!(matches!(
            racing.merge_branch(&test_merge_req(&stale, "stale-id")),
            Err(model::Error::Conflict(_))
        ));
        assert!(!store.has_merge_id("stale-id")?);
        for branch_id in [stale, BranchId::parse("unrelated")?] {
            store.delete_branch(&DeleteBranchReq { branch_id })?;
        }

        // Interrupt after every durable effect. One immutable scan and at most
        // one lookahead per resumed key keep HEAD visits linear.
        let id = pin("interrupted-admission")?;
        let selector = BranchSelector {
            branch_name: Some(id.to_string()),
            as_of_ms: None,
        };
        const N: usize = 12;
        for i in 0..N {
            objs.put_object_bytes(
                ds,
                &selector.encode_envelope(&format!("effect-{i:02}"))?,
                b"item",
                ObjectCondition::Any,
                b"",
            )?;
        }
        let counter = Arc::new(ObserveHead {
            objects: objs.clone(),
            calls: 0.into(),
            before: Box::new(|_| Ok(())),
        });
        let req = test_merge_req(&id, "admit-once");
        for i in 1..=N {
            let interrupted = store.clone().with_merge_registry(Arc::new(
                store
                    .merge_registry()
                    .as_ref()
                    .clone()
                    .with_s3_objects(counter.clone())
                    .with_applier(Arc::new(InterruptMerge {
                        inner: applier.clone(),
                        calls: 0.into(),
                        fail_after: 1,
                        before: None,
                    })),
            ));
            assert!(matches!(
                interrupted.merge_branch(&req),
                Err(model::Error::OutcomeUnknown(_))
            ));
            assert_eq!(store.merge_progress("admit-once")?.applied, i as u64);
        }
        assert!(counter.calls.load(std::sync::atomic::Ordering::SeqCst) <= 4 * N);
        assert_eq!(store.merge_branch(&req)?.applied, N as u64);
        store.delete_branch(&DeleteBranchReq { branch_id: id })?;
    }
    // Deterministic admission failures must not fence a branch or publish a prefix.
    let oversized = pin("oversized-branch")?;
    let selector = BranchSelector {
        branch_name: Some(oversized.to_string()),
        as_of_ms: None,
    };
    objs.put_object_bytes(
        ds,
        &selector.encode_envelope("first-small")?,
        b"x",
        ObjectCondition::Any,
        b"",
    )?;
    objs.put_object_bytes(
        ds,
        &selector.encode_envelope("oversized")?,
        &vec![42; contracts::MAX_BUFFERED_PUT_BYTES + 1],
        ObjectCondition::Any,
        b"",
    )?;
    assert!(matches!(
        store.merge_branch(&test_merge_req(&oversized, "oversized-merge")),
        Err(model::Error::ResourceExhausted(_))
    ));
    assert_eq!(store.get_branch(&oversized)?.status, BranchStatus::Active);
    assert!(!store.has_merge_id("oversized-merge")?);
    assert!(matches!(
        objs.head_object(ds, "first-small"),
        Err(model::Error::NotFound)
    ));
    assert!(matches!(
        objs.head_object(ds, "oversized"),
        Err(model::Error::NotFound)
    ));
    store.delete_branch(&DeleteBranchReq {
        branch_id: oversized,
    })?;
    let crash_id = pin("restart-bucket")?;
    let selector = BranchSelector {
        branch_name: Some(crash_id.to_string()),
        as_of_ms: None,
    };
    objs.put_object_bytes(
        ds,
        &selector.encode_envelope("restart-a")?,
        b"first",
        ObjectCondition::Any,
        b"",
    )?;
    objs.delete_object(
        ds,
        &selector.encode_envelope("existing.txt")?,
        ObjectCondition::Any,
    )?;
    let req = test_merge_req(&crash_id, "restart-bucket-merge");
    let crash = store.clone().with_merge_registry(Arc::new(
        store
            .merge_registry()
            .as_ref()
            .clone()
            .with_applier(Arc::new(InterruptMerge {
                inner: applier.clone(),
                calls: std::sync::atomic::AtomicUsize::new(0),
                fail_after: 2,
                before: None,
            })),
    ));
    assert!(matches!(
        crash.merge_branch(&req),
        Err(model::Error::OutcomeUnknown(_))
    ));
    let published = objs.head_object(ds, "restart-a")?.version;
    assert!(matches!(
        objs.head_object(ds, "existing.txt"),
        Err(model::Error::NotFound)
    ));
    drop((
        crash,
        store,
        shard,
        objs,
        applier,
        abort_injected,
        cat,
        br_client,
    ));
    node.shutdown()?;
    let restarted = AgentNode::start(cfg)?;
    let objs = pki.objects(restarted.rpc_addr(), 1, "user")?;
    let client = pki
        .console_peer_pool()
        .branch_client(restarted.rpc_addr(), Duration::from_secs(5))?;
    for _ in 0..2 {
        let BranchRpcResp::Merge(report) = client.call(&BranchRpcReq::MergeBranch(req.clone()))?
        else {
            panic!("expected merge report")
        };
        assert_eq!((report.applied, report.skipped), (2, 0));
        assert!(report.conflicts.is_empty());
        assert!(report.committed_generation.is_some());
        assert_eq!(objs.head_object(ds, "restart-a")?.version, published);
        assert!(matches!(
            objs.head_object(ds, "existing.txt"),
            Err(model::Error::NotFound)
        ));
    }
    restarted.shutdown()?;
    Ok(())
}

mod scale {
    use super::*;
    #[test]
    fn ac6_delta_reads() -> Result<()> {
        delta_reads(1000)
    }
    #[test]
    #[ignore = "heavy: million-row branch"]
    fn ac6_diff_and_merge_read_cost_scales_with_delta_independent_of_table_size() -> Result<()> {
        delta_reads(1_000_000)
    }
}
#[cfg(test)]
fn delta_reads(rows: i64) -> Result<()> {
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
                "ownership": "User",
                "key_schema": {{
                    "partition_key": {{"name": "pk", "kind": "String"}},
                    "sort_key": null
                }},
                "lsis": [],
                "gsis": [],
                "vector_indexes": [],
                "sparse_indexes": [],
                "payload_indexes": [],
                "multi_vector_indexes": [],
                "ttl": null,
                "throughput": {{"read_capacity_units": 0, "write_capacity_units": 0}},
                "created_at_ms": 1700000000000,
                "incarnation": 0,
                "stream_specification": null,
                "schema_version": 0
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
            owner: None,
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

        // Visibility checks probe the absent DDL drop marker and (since #2036)
        // migration checkpoint on positive Bloom hints. Measure those optional
        // point reads separately from the one required schema read.
        let before = store.logical_key_reads();
        rt.engine().get_table_schema(tid)?;
        let schema_reads = store.logical_key_reads() - before;
        assert!((1..=3).contains(&schema_reads));
        let marker_reads = (schema_reads - 1) * changed_rows as u64;

        let bs = rt.branch_store();
        let (page, diff_stats) = bs.diff_branches_with_stats(&DiffBranchReq {
            source_branch: br.clone(),
            target_branch: BranchId::main(),
            cursor: None,
            limit: Some(100),
        })?;
        assert_eq!(page.entries.len(), changed_rows as usize);

        let request = MergeBranchReq {
            source_branch: br,
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
            merge_id: Some("ac6-merge".into()),
        };
        // Check stops just before lifecycle locks. Apply reaches its first
        // lease check just after revalidation, before writing the source fence.
        // Measure that interval independently of the row and index work below.
        use contracts::branch::MergePass;
        let (_, check) = bs.merge_branch_checked(
            &request,
            100,
            MergePass::Check(&mut |_| panic!("unexpected conflict")),
            |_| Ok(()),
            || Ok(()),
        )?;
        let before = store.logical_key_reads();
        let admitted = std::cell::OnceCell::new();
        let (report, merge_stats) = bs.merge_branch_checked(
            &request,
            100,
            MergePass::Apply,
            |_| Ok(()),
            || {
                admitted.get_or_init(|| store.logical_key_reads() - before);
                Ok(())
            },
        )?;
        // Unlocked preflight can race source replacement (live ref), overlay
        // writes (live and snapshot state), rebinding (live binding) or a
        // changed cursor (live and snapshot progress bytes). These six point
        // reads occur once per admission, independent of table and delta size.
        let admission_reads = admitted.into_inner().unwrap() - check.total_data_reads();
        assert_eq!(admission_reads, 1 + 2 + 1 + 2);
        assert_eq!(report.applied, changed_rows as u64);
        // Each diff row checks visibility once. Merge checks it seven times:
        // preflight, key and payload decoding, merge validation, put preparation,
        // transactional schema lookup and the final lifecycle fence.
        let diff = diff_stats.total_data_reads();
        let merge = merge_stats.total_data_reads();
        assert_eq!(diff, 4 + 4 * changed_rows as u64 + marker_reads);
        // Since #1910, main_history_active confirms the Bloom hint before
        // staging preimages. The source branch stays pinned throughout merge,
        // so each row transaction reads exactly one PIN (scan limit 1) and
        // returns before probing TS, regardless of the base table size.
        // Release tracking must reuse the row preimage and append fresh history
        // without looking up either key again, even with the durability bridge.
        let pin_reads = report.applied;
        assert_eq!(
            merge,
            12 + admission_reads + 26 * changed_rows as u64 + 7 * marker_reads + pin_reads
        );
        Ok((diff, merge))
    }

    measure_for_table_size(50, 3)?;
    measure_for_table_size(50, 10)?;
    let (diff_large, merge_large) = measure_for_table_size(rows, 10)?;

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

#[test]
fn historical_diff_read_cost_scales_with_delta_independent_of_pre_base_history() -> Result<()> {
    use contracts::branch::DeleteBranchReq;
    use contracts::table::{BatchWriteOp, BatchWriteReq, BatchWriteTableOps, DeleteItemReq};

    fn write_batch_rows(
        rt: &TableRuntime,
        tid: TableId,
        prefix: &str,
        value: &str,
        count: i64,
    ) -> Result<()> {
        for start in (0..count).step_by(25) {
            let ops = (start..(start + 25).min(count))
                .map(|i| {
                    BatchWriteOp::Put(BTreeMap::from([
                        ("pk".into(), AttributeValue::S(format!("{prefix}-{i:06}"))),
                        ("v".into(), AttributeValue::S(value.into())),
                    ]))
                })
                .collect();
            let resp = rt.batch_write(&BatchWriteReq {
                tables: vec![BatchWriteTableOps { table_id: tid, ops }],
            })?;
            assert!(resp.unprocessed.is_empty());
        }
        Ok(())
    }

    fn measure_for_pre_base_history(
        pre_base_rows: i64,
        delta_rows: i64,
        widen: bool,
    ) -> Result<(u64, u64, u64, u64)> {
        let dir = tempfile::tempdir()?;
        let tid = TableId(507);
        let open = || -> Result<_> {
            let stores = pool::MicroStoreRouter::open_with_image_capacity(
                pool::MicroStoreConfig {
                    nvme_shards_per_disk: 4,
                    ..Default::default()
                },
                vec![pool::DiskSpec {
                    disk_id: "hist-scale".into(),
                    control_path: dir.path().join("hist-scale"),
                    devices: vec![],
                    media_class: placement::MediaClass::Nvme,
                    shards_override: Some(4),
                }],
                4 << 30,
            )?;
            assert_eq!(stores.shards().len(), 4);

            let shard = stores.shard_for_key_healthy(&tid.0.to_be_bytes())?;
            let store = shard.raw_store();
            let rt = TableRuntime::open(
                Arc::clone(&store),
                shard.runtime().clone(),
                TableRuntimeConfig {
                    partition_id: PartitionId(1),
                    group_id: ReplicaGroupId([8; 16]),
                    auto_rag_poll_interval: Duration::ZERO,
                    ..Default::default()
                },
            )?;
            Ok((stores, shard, store, rt))
        };
        let (stores, shard, store, rt) = open()?;
        let schema: TableSchema = j(&format!(
            r#"{{
                "id": {},
                "name": "hist_scale_tbl",
                "ownership": "User",
                "key_schema": {{
                    "partition_key": {{"name": "pk", "kind": "String"}},
                    "sort_key": null
                }},
                "lsis": [],
                "gsis": [],
                "vector_indexes": [],
                "sparse_indexes": [],
                "payload_indexes": [],
                "multi_vector_indexes": [],
                "ttl": null,
                "throughput": {{"read_capacity_units": 0, "write_capacity_units": 0}},
                "created_at_ms": 1700000000000,
                "incarnation": 0,
                "stream_specification": null,
                "schema_version": 0
            }}"#,
            tid.0
        ));
        rt.create_table(&schema)?;

        // Pin an early anchor branch so pre-base history stays retained in `_hist` and `hist_gen`.
        let anchor = BranchId::parse("hist/pin-anchor")?;
        rt.create_branch(&CreateBranchReq {
            branch_id: anchor.clone(),
            parent_branch: None,
            scope: BranchScope::Table("hist_scale_tbl".into()),
            as_of: None,
            owner: None,
        })?;

        // Populate pre-base rows through the real table write path so every row records
        // retained pre-base `_hist` + `hist_gen` entries.
        write_batch_rows(&rt, tid, "row", "pre-base", pre_base_rows)?;
        store.flush_delta_overlay()?;

        let older = BranchId::parse("hist/older")?;
        let older_ref = rt.create_branch(&CreateBranchReq {
            branch_id: older.clone(),
            parent_branch: None,
            scope: BranchScope::Table("hist_scale_tbl".into()),
            as_of: None,
            owner: None,
        })?;

        // Apply a small real production delta between `older` and `newer` (updates + delete + add).
        assert!(delta_rows >= 3);
        // Deliberately invert generation and key order and change one key twice.
        for (sequence, i) in (0..(delta_rows - 2))
            .rev()
            .chain(std::iter::once(0))
            .enumerate()
        {
            let item = BTreeMap::from([
                ("pk".into(), AttributeValue::S(format!("row-{i:06}"))),
                (
                    "v".into(),
                    AttributeValue::S(format!("post-older-{sequence}")),
                ),
            ]);
            rt.put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        rt.delete_item(&DeleteItemReq {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String(format!("row-{:06}", delta_rows - 2)),
                sk: None,
            },
            condition: None,
            return_values: ReturnValues::None,
        })?;
        rt.put_item(&PutItemReq {
            table_id: tid,
            item: BTreeMap::from([
                ("pk".into(), AttributeValue::S("row-added-delta".into())),
                ("v".into(), AttributeValue::S("brand-new".into())),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        store.flush_delta_overlay()?;

        if widen {
            // Advance the physical generation without adding any history rows.
            for i in 0..70u8 {
                store.transaction(|tx| tx.put(b"independent", &[i]))?;
            }
        }
        let newer = BranchId::parse("hist/newer")?;
        let newer_ref = rt.create_branch(&CreateBranchReq {
            branch_id: newer.clone(),
            parent_branch: None,
            scope: BranchScope::Table("hist_scale_tbl".into()),
            as_of: None,
            owner: None,
        })?;
        assert!(older_ref.base_generation < newer_ref.base_generation);
        if widen {
            assert!(newer_ref.base_generation - older_ref.base_generation > 64);
        }
        if widen || delta_rows > 64 {
            let mut req = DiffBranchReq {
                source_branch: older.clone(),
                target_branch: newer.clone(),
                cursor: None,
                limit: Some(1),
            };
            let (page, stats) = rt.branch_store().diff_branches_with_stats(&req)?;
            let first_reads = stats.total_data_reads();
            let mut total_reads = first_reads;
            let mut cold = stats.history_index_visits;
            assert!(stats.peak_history_keys <= 1);
            let mut ordered = page.entries;
            req.cursor = page.next_cursor;
            drop((rt, store, shard, stores));
            let (_stores, _shard, store, rt) = open()?;
            while req.cursor.is_some() {
                let unrelated = format!("unrelated-{}", ordered.len());
                write_batch_rows(&rt, tid, &unrelated, "outside", 1)?;
                let (page, stats) = rt.branch_store().diff_branches_with_stats(&req)?;
                assert!(stats.peak_history_keys <= 1);
                assert_eq!(page.entries.len(), 1);
                cold += stats.history_index_visits;
                total_reads += stats.total_data_reads();
                ordered.extend(page.entries);
                assert!(ordered.len() <= delta_rows as usize);
                req.cursor = page.next_cursor;
            }
            assert_eq!(ordered.len(), delta_rows as usize);
            let expected = (0..delta_rows - 1)
                .map(|i| format!("row-{i:06}"))
                .chain(std::iter::once("row-added-delta".into()));
            for (entry, key) in ordered.iter().zip(expected) {
                assert!(
                    matches!(&entry.key,DiffKey::Table{pk,..} if pk.get("pk")==Some(&AttributeValue::S(key)))
                );
            }
            for branch_id in [anchor, older, newer] {
                rt.delete_branch(&DeleteBranchReq { branch_id })?;
            }
            let snap = store.snapshot()?;
            assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
            assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
            return Ok((first_reads, total_reads - first_reads, cold, total_reads));
        }

        let bs = rt.branch_store();
        let (page, diff_stats) = bs.diff_branches_with_stats(&DiffBranchReq {
            source_branch: older.clone(),
            target_branch: newer.clone(),
            cursor: None,
            limit: Some(100),
        })?;
        assert_eq!(page.entries.len(), delta_rows as usize);
        assert!(page.next_cursor.is_none());

        let expected: Vec<_> = (0..delta_rows - 1)
            .map(|i| format!("row-{i:06}"))
            .chain(std::iter::once("row-added-delta".to_owned()))
            .collect();
        let mut paged = Vec::new();
        let mut cursor = None;
        let mut visits = 0;
        let mut reads = 0;
        let mut resume = None;
        for key in expected {
            let (p, stats) = bs.diff_branches_with_stats(&DiffBranchReq {
                source_branch: older.clone(),
                target_branch: newer.clone(),
                cursor: cursor.take(),
                limit: Some(1),
            })?;
            visits += stats.history_index_visits;
            reads += stats.total_data_reads();
            assert_eq!(p.entries.len(), 1);
            assert!(
                matches!(&p.entries[0].key, DiffKey::Table {pk,..} if pk.get("pk")==Some(&AttributeValue::S(key)))
            );
            paged.extend(p.entries);
            cursor = p.next_cursor;
            if paged.len() == 1 {
                resume = cursor.clone();
                assert!(resume.is_some());
            }
        }
        assert!(cursor.is_none());
        assert_eq!(paged, page.entries);
        assert_eq!(visits, diff_stats.history_index_visits);
        assert!(visits >= delta_rows as u64);
        assert!(matches!(
            bs.diff_branches(&DiffBranchReq {
                source_branch: newer.clone(),
                target_branch: older.clone(),
                cursor: resume.clone(),
                limit: Some(1)
            }),
            Err(model::Error::InvalidArgument(_))
        ));

        // Reopen all four shards with a fresh registry and resume a cold cursor.
        drop((bs, rt, store, shard, stores));
        let (_stores, _shard, store, rt) = open()?;
        let bs = rt.branch_store();
        let mut remaining = Vec::new();
        while resume.is_some() {
            let next = bs.diff_branches(&DiffBranchReq {
                source_branch: older.clone(),
                target_branch: newer.clone(),
                cursor: resume.take(),
                limit: Some(1),
            })?;
            remaining.extend(next.entries);
            resume = next.next_cursor;
        }
        assert_eq!(remaining, page.entries[1..]);

        // Verify reverse direction finds the exact same delta cardinality.
        let rev = bs.diff_branches(&DiffBranchReq {
            source_branch: newer.clone(),
            target_branch: older.clone(),
            cursor: None,
            limit: Some(100),
        })?;
        assert_eq!(rev.entries.len(), delta_rows as usize);

        // Write post-`newer` history to prove the generation upper bound avoids unbounded tail scans.
        write_batch_rows(&rt, tid, "post", "after-newer", 500)?;
        store.flush_delta_overlay()?;

        let (page_after_post, post_stats) = bs.diff_branches_with_stats(&DiffBranchReq {
            source_branch: older.clone(),
            target_branch: newer.clone(),
            cursor: None,
            limit: Some(100),
        })?;
        assert_eq!(page_after_post.entries, page.entries);

        for br in [anchor, older, newer] {
            rt.delete_branch(&DeleteBranchReq { branch_id: br })?;
        }
        let snap = bs.store().snapshot()?;
        assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
        assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
        Ok((
            diff_stats.total_data_reads(),
            post_stats.total_data_reads(),
            visits,
            reads,
        ))
    }

    // After row-000003 the ordered scan must skip the entire retained
    // pre-base tail to reach row-added-delta, including on a cold registry.
    let narrow = measure_for_pre_base_history(25, 5, true)?;
    let retained = measure_for_pre_base_history(2_000, 5, true)?;
    assert_eq!(retained, narrow);
    assert!(retained.2 <= 6 * 5, "wide cold visits {retained:?}");
    let (_, _, cold, _) = measure_for_pre_base_history(80, 80, false)?;
    let (_, _, double, _) = measure_for_pre_base_history(160, 160, false)?;
    eprintln!("cold history visits {cold} -> {double}");
    assert!(
        double <= 2 * cold + 4 && double <= 6 * 160,
        "cold history visits {cold} -> {double}"
    );
    let (diff_small, _, _, _) = measure_for_pre_base_history(25, 5, false)?;
    let (diff_large, diff_after_post, _, _) = measure_for_pre_base_history(2_000, 5, false)?;

    let (_, _, visits, reads) = measure_for_pre_base_history(64, 16, false)?;
    let (_, _, twice_visits, twice_reads) = measure_for_pre_base_history(64, 32, false)?;
    assert!(twice_visits <= 2 * visits);
    assert!(
        twice_reads <= 2 * reads + 8,
        "limit-one reads {reads} -> {twice_reads}"
    );
    // Exact invariance: 2,000 retained pre-base history rows must perform the same KV reads as 25.
    assert_eq!(diff_small, diff_large);
    assert!(
        diff_large <= 64,
        "expected O(5) historical diff reads, got {diff_large}"
    );
    assert!(
        diff_after_post <= diff_large + 128,
        "post-window history must not trigger an unbounded scan, got {diff_after_post}"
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
        entry: &contracts::branch::BranchDiffEntry,
        payload: contracts::branch::TypedChangePayload,
        ctx: &contracts::branch::MergeCtx,
    ) -> Result<contracts::branch::ApplyOutcome> {
        let call = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        if let Some((at, before)) = &self.before
            && call == *at
        {
            before()?;
        }
        let report = self.inner.apply(entry, payload, ctx)?;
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
        owner: None,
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
    for (fail_after, page_size) in [(1, 1), (1, 1000), (2, 2)] {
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
            injected.merge_branch_with_page_size(&req, page_size),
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

    for (committed_prefix, page_size) in [(0, 3), (1, 1), (1, 1000)] {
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
        let stopped = injected.merge_branch_with_page_size(&req, page_size)?.0;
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

fn merge_replay_body() -> Vec<u8> {
    let mut body = vec![0; 512 * 1024];
    blake3::Hasher::new()
        .update(b"journal replay")
        .finalize_xof()
        .fill(&mut body[..256 * 1024]);
    body
}

fn replicate_bucket_prefix(
    primary: &AgentNode,
) -> Result<(DatasetId, model::ObjectInfo, model::ObjectInfo)> {
    let pki = test_pki();
    let catalog = pki.catalog(primary.rpc_addr())?;
    let objects = pki.objects(primary.rpc_addr(), 1, "user")?;
    let client = pki
        .console_peer_pool()
        .branch_client(primary.rpc_addr(), Duration::from_secs(5))?;
    let name = "repl-merge-bucket";
    let dataset = DatasetId(
        catalog
            .create(Create {
                kind: ContainerKind::Bucket,
                name: name.into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            })?
            .dataset,
    );
    let shard = primary.microstore_router().pin_dataset_healthy(dataset)?;
    let stage = |name_id: &str, body: &[u8]| -> Result<BranchId> {
        let id = BranchId::parse(name_id)?;
        client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket(name.into()),
            as_of: None,
            owner: None,
        }))?;
        let key = BranchSelector {
            branch_name: Some(id.to_string()),
            as_of_ms: None,
        }
        .encode_envelope("key")?;
        objects.put_object_bytes(dataset, &key, body, ObjectCondition::Any, b"")?;
        Ok(id)
    };
    let first = stage("replicated-base", b"before")?;
    let BranchRpcResp::Merge(report) = client.call(&BranchRpcReq::MergeBranch(test_merge_req(
        &first,
        "bucket-base",
    )))?
    else {
        panic!("expected bucket merge")
    };
    assert_eq!(report.applied, 1);
    let previous = shard.user_objects().head_object(dataset, "key")?;
    let id = stage("replicated-change", &merge_replay_body())?;
    let objects = shard.user_objects();
    let registry = pool::branch::MergeApplierRegistry::new()
        .with_s3_objects(objects.clone())
        .with_applier(Arc::new(InterruptMerge {
            inner: Arc::new(pool::branch::S3MergeApplier::new(objects.clone())),
            calls: std::sync::atomic::AtomicUsize::new(0),
            fail_after: 1,
            before: None,
        }));
    let store = shard.branch_store().with_merge_registry(Arc::new(registry));
    assert!(matches!(
        store.merge_branch(&test_merge_req(&id, "bucket-prefix")),
        Err(model::Error::OutcomeUnknown(_))
    ));
    shard.runtime().read_fence()?;
    Ok((dataset, objects.head_object(dataset, "key")?, previous))
}

fn verify_bucket_prefix(
    router: &pool::MicroStoreRouter,
    dataset: DatasetId,
    expected: &model::ObjectInfo,
    previous: &model::ObjectInfo,
) -> Result<()> {
    use contracts::{
        BlobPort,
        branch_cow::{branch_hist_pair_keys, branch_obj_key},
    };
    let shard = router.shard_for_dataset_healthy(dataset)?;
    let store = shard.branch_store();
    let key = branch_obj_key(dataset, "key")?;
    let progress = store.merge_progress("bucket-prefix")?;
    assert_eq!(progress.next_cursor.as_ref(), Some(&key));
    assert_eq!(
        (progress.applied, progress.skipped, progress.completed),
        (1, 0, false)
    );
    let objects = shard.user_objects();
    let current = objects.head_object(dataset, "key")?;
    assert_eq!(current.version, expected.version);
    assert_eq!(current.reference, expected.reference);
    let mut bytes = vec![];
    objects.get_range(&current, 0, current.size, &mut bytes)?;
    assert_eq!(bytes, merge_replay_body());
    assert_eq!(
        current.content_hash,
        Some(model::ChunkId::from_bytes(&bytes))
    );
    let changes = store.changed_since(Some(&key), 0, None, 4)?;
    assert_eq!(changes.keys.len(), 2);
    let (history, index) = branch_hist_pair_keys(&key, changes.keys[1].generation)?;
    let snap = store.store().snapshot()?;
    assert!(snap.get(&index)?.is_some());
    let raw = snap.get(&history)?.expect("retained preimage");
    assert_eq!(raw[0], contracts::branch_cow::OVERLAY_LIVE);
    let objects::BranchObjectEntry::LiveReceipt { receipt, .. } =
        objects::decode_branch_entry(&raw[1..])?
    else {
        panic!("missing retained object")
    };
    assert_eq!(
        model::ObjectReference::Blob(receipt.clone()),
        previous.reference
    );
    bytes.clear();
    shard
        .pool()
        .blob()
        .read_range(&receipt, 0, receipt.logical_bytes, &mut bytes)?;
    assert_eq!(bytes, b"before");
    Ok(())
}

#[test]
fn table_merge_checkpoint_and_cdc_and_bucket_receipts_survive_primary_loss_and_follower_restart()
-> Result<()> {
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
    let (dataset, expected, previous) = replicate_bucket_prefix(&primary)?;
    verify_bucket_prefix(&f_router, dataset, &expected, &previous)?;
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
    verify_bucket_prefix(&stores, dataset, &expected, &previous)?;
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
            owner: None,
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

#[test]
fn table_merge_bounds_wide_slab_decodes() -> Result<()> {
    use contracts::branch::{
        ApplyOutcome, BranchDiffEntry, BranchMergeApplier, MergeCtx, TypedChangePayload,
    };
    use contracts::table::{MAX_ITEM_BYTES, validated_item_bytes};
    const ROWS: usize = 12;
    use pool::branch::{DecodedTableRow, TableBranchDecoder};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountBodies {
        inner: Arc<dyn TableBranchDecoder>,
        applier: Arc<dyn BranchMergeApplier>,
        bodies: AtomicUsize,
        retained: AtomicUsize,
        peak: AtomicUsize,
    }
    impl BranchMergeApplier for CountBodies {
        fn service(&self) -> MemberService {
            MemberService::Table
        }
        fn apply(
            &self,
            entry: &BranchDiffEntry,
            payload: TypedChangePayload,
            ctx: &MergeCtx,
        ) -> Result<ApplyOutcome> {
            let TypedChangePayload::TableItem {
                item: Some(item), ..
            } = &payload
            else {
                panic!("expected put")
            };
            let bytes = validated_item_bytes(item, MAX_ITEM_BYTES)?;
            let outcome = self.applier.apply(entry, payload, ctx)?;
            self.retained.fetch_sub(bytes, Ordering::SeqCst);
            Ok(outcome)
        }
    }
    impl TableBranchDecoder for CountBodies {
        fn row_prefix(&self, snap: &volume::Snapshot, table: &str) -> Result<Vec<u8>> {
            self.inner.row_prefix(snap, table)
        }

        fn decode_row(
            &self,
            snap: &volume::Snapshot,
            key: &[u8],
            raw: Option<&[u8]>,
        ) -> Result<Option<DecodedTableRow>> {
            if let Some(bytes) = raw {
                assert!(bytes.len() < 1024, "expected a slab reference");
                self.bodies.fetch_add(1, Ordering::SeqCst);
            }
            let row = self.inner.decode_row(snap, key, raw)?;
            if let Some(item) = row.as_ref().and_then(|r| r.item.as_ref()) {
                let bytes = validated_item_bytes(item, MAX_ITEM_BYTES)?;
                let live = self.retained.fetch_add(bytes, Ordering::SeqCst) + bytes;
                assert!(live <= 4 * 1024 * 1024);
                self.peak.fetch_max(live, Ordering::SeqCst);
            }
            Ok(row)
        }
    }

    for page_size in [1, 1000] {
        let dir = tempfile::tempdir()?;
        let cfg = k4_agent_cfg(
            "wide-merge",
            "rack-a",
            &dir.path().join("data"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            128,
        );
        let node = AgentNode::start(cfg.clone())?;
        let tables = node.table_router().unwrap();
        let mut spec = table_spec_with_stream("wide_merge");
        spec.lsis.clear();
        spec.gsis.clear();
        spec.vector_indexes.clear();
        let schema = tables.create_table(&spec)?;
        let rt = tables.engine_for_table(schema.id)?;
        let id = BranchId::parse("wide-source")?;
        create_table_branch(&rt, &id, &schema.name, None)?;
        for i in 0..ROWS {
            let mut put = test_put(schema.id, &format!("row-{i:04}"), "branch");
            put.item
                .insert("data".into(), AttributeValue::S("x".repeat(399 * 1024)));
            rt.put_item_branch(&put, Some(&branch_context(&id)))?;
        }
        let store = rt.branch_store();
        let registry = store.merge_registry().as_ref().clone();
        let counts = Arc::new(CountBodies {
            inner: registry.table_decoder().unwrap().clone(),
            applier: registry.applier(MemberService::Table).unwrap().clone(),
            bodies: AtomicUsize::new(0),
            retained: AtomicUsize::new(0),
            peak: AtomicUsize::new(0),
        });
        let registry = registry
            .with_table_decoder(counts.clone())
            .with_applier(counts.clone());
        let store = store.with_merge_registry(Arc::new(registry));
        let last = format!("row-{:04}", ROWS - 1);
        rt.put_item(&test_put(schema.id, &last, "main"))?;
        let mut req = test_merge_req(&id, "wide-merge-id");
        let conflict = store.merge_branch_with_page_size(&req, page_size)?.0;
        assert_eq!(conflict.applied, 0);
        assert_eq!(conflict.conflicts.len(), 1);
        assert!(
            matches!(&conflict.conflicts[0].key, DiffKey::Table { pk, .. }
            if pk.get("pk") == Some(&AttributeValue::S(last)))
        );
        assert_eq!(counts.bodies.load(Ordering::SeqCst), 0);
        req.strategy = MergeStrategy::PreferMain;
        let report = store.merge_branch_with_page_size(&req, page_size)?.0;
        assert_eq!((report.applied, report.skipped), (ROWS as u64 - 1, 1));
        assert!(report.conflicts.is_empty());
        assert!(report.committed_generation.is_some());
        assert_eq!(store.merge_branch(&req)?, report);
        // Preflight and lookahead never load a slab. Each put reaches the live conflict check once.
        assert_eq!(counts.bodies.load(Ordering::SeqCst), ROWS);
        assert_eq!(counts.retained.load(Ordering::SeqCst), 0);
        let peak = counts.peak.load(Ordering::SeqCst);
        assert!(
            (399 * 1024 * page_size.min(10)..=MAX_ITEM_BYTES * page_size.min(10)).contains(&peak)
        );
        drop((store, counts, rt, tables));
        node.shutdown()?;
        let node = AgentNode::start(cfg)?;
        let tables = node.table_router().unwrap();
        let rt = tables.engine_for_table(schema.id)?;
        assert_eq!(rt.merge_branch(&req)?, report);
        // CDC pages can hit their byte bound well before the record limit.
        let mut after_sequence = 0;
        let mut seen = 0;
        loop {
            let page = rt.poll_cdc(&PollCdcReq {
                table_id: schema.id,
                partition_id: PartitionId(1),
                after_sequence,
                limit: 100,
            })?;
            if page.records.is_empty() {
                break;
            }
            for record in page.records {
                assert!(record.sequence > after_sequence);
                after_sequence = record.sequence;
                assert_eq!(record.kind, CdcEventKind::Insert);
                let index = (seen + ROWS - 1) % ROWS;
                assert_eq!(record.key.pk, KeyScalar::String(format!("row-{index:04}")));
                seen += 1;
            }
        }
        assert_eq!(seen, ROWS);
        drop((rt, tables));
        node.shutdown()?;
    }
    Ok(())
}

#[test]
fn table_merge_scope_fences_direct_writes_and_preserves_namespace_after_promotion() -> Result<()> {
    use super::replicated_pair::K4ReplicatedAgentPair;
    use contracts::branch::DeleteBranchReq;

    let mut pair = K4ReplicatedAgentPair::start("table-scope", 98)?;
    let scoped = BranchId::parse("scoped-source")?;
    let namespace = BranchId::parse("namespace-source")?;
    let (bound, other) = {
        let tables = pair.primary().table_router().unwrap();
        let stores = pair.primary().microstore_router();
        assert_eq!(stores.shards().len(), 4);
        let bound = tables.create_table(&table_spec_with_stream("scope_bound"))?;
        let shard = stores.shard_for_key(&bound.id.0.to_be_bytes()).shard_id;
        let mut other = None;
        for i in 0..16 {
            let candidate =
                tables.create_table(&table_spec_with_stream(&format!("scope_other_{i}")))?;
            if stores.shard_for_key(&candidate.id.0.to_be_bytes()).shard_id == shard {
                other = Some(candidate);
                break;
            }
        }
        let other = other.expect("another table on the same shard");
        let rt = tables.engine_for_table(bound.id)?;
        create_table_branch(&rt, &scoped, &bound.name, None)?;
        let engine = rt.engine();
        let before = rt.get_branch(&scoped)?;
        let generation = engine.store().generation()?;
        let ctx = branch_context(&scoped);
        let key = TableKey {
            pk: KeyScalar::String("wrong".into()),
            sk: Some(KeyScalar::Number("1".into())),
        };
        let update = contracts::table::UpdateItemReq {
            table_id: other.id,
            key: key.clone(),
            update: contracts::table::UpdateExpr {
                expression: "SET tag = :v".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S("new".into()))]),
            },
            condition: None,
            return_values: ReturnValues::None,
        };
        let delete = contracts::table::DeleteItemReq {
            table_id: other.id,
            key,
            condition: None,
            return_values: ReturnValues::None,
        };
        for result in [
            engine
                .put_item_branch(&test_put(other.id, "wrong", "rejected"), Some(&ctx))
                .map(drop),
            engine.update_item_branch(&update, Some(&ctx)).map(drop),
            engine.delete_item_branch(&delete, Some(&ctx)).map(drop),
        ] {
            assert!(matches!(result, Err(model::Error::InvalidArgument(message))
                if message == "write target differs from branch table"));
        }
        assert_eq!(engine.store().generation()?, generation);
        assert_eq!(rt.get_branch(&scoped)?, before);
        assert_eq!(
            pool::branch::overlay_entry_count(&engine.store().snapshot()?)?,
            0
        );
        assert!(
            engine
                .changed_since(None, before.base_generation, None, 1)?
                .keys
                .is_empty()
        );

        assert!(
            rt.diff_branches(&DiffBranchReq {
                source_branch: scoped.clone(),
                target_branch: BranchId::main(),
                cursor: None,
                limit: Some(1),
            })?
            .entries
            .is_empty()
        );

        rt.create_branch(&CreateBranchReq {
            branch_id: namespace.clone(),
            parent_branch: None,
            scope: BranchScope::Namespace("scope".into()),
            as_of: None,
            owner: None,
        })?;
        for (id, tid) in [(&scoped, bound.id), (&namespace, other.id)] {
            engine.put_item_branch(&test_put(tid, "valid", "branch"), Some(&branch_context(id)))?;
        }
        stores.shard_by_id(shard).unwrap().runtime().read_fence()?;
        (bound, other)
    };

    pair.restart(true)?;
    {
        let tables = pair.primary().table_router().unwrap();
        let rt = tables.engine_for_table(bound.id)?;
        for (id, schema) in [(&scoped, &bound), (&namespace, &other)] {
            let diff = rt.diff_branches(&DiffBranchReq {
                source_branch: id.clone(),
                target_branch: BranchId::main(),
                cursor: None,
                limit: Some(2),
            })?;
            assert_eq!(diff.entries.len(), 1);
            assert!(matches!(&diff.entries[0].key, DiffKey::Table{table,pk}
                if table == schema.name.as_str() && pk.get("pk")==Some(&AttributeValue::S("valid".into()))));
            let req = test_merge_req(id, id.as_str());
            let report = rt.merge_branch(&req)?;
            assert_eq!(report.applied, 1);
            assert!(report.conflicts.is_empty());
            assert_eq!(rt.merge_branch(&req)?, report);
            assert_eq!(cdc_count(&rt, schema.id)?, 1);
            rt.delete_branch(&DeleteBranchReq {
                branch_id: id.clone(),
            })?;
        }
        let snap = rt.engine().store().snapshot()?;
        assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
        assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
    }
    pair.shutdown()
}
fn replay_store(shard: &pool::MicroStoreShard) -> pool::branch::BranchStore {
    let objects = shard.user_objects();
    shard.branch_store().with_merge_registry(Arc::new(
        pool::branch::MergeApplierRegistry::new()
            .with_s3_objects(objects.clone())
            .with_applier(Arc::new(pool::branch::S3MergeApplier::new(objects))),
    ))
}

#[test]
fn lagging_merge_preserves_main_across_promotion() -> Result<()> {
    replay_fork(true)
}

#[test]
fn lagging_merge_preserves_main_across_restart() -> Result<()> {
    replay_fork(false)
}

fn replay_fork(promote: bool) -> Result<()> {
    use super::replicated_pair::K4ReplicatedAgentPair;
    let mut pair = K4ReplicatedAgentPair::start("main-history", 97)?;
    let ds = DatasetId(98);
    let mut cases = Vec::new();
    {
        let shard = pair.primary().microstore_router().pin_dataset_healthy(ds)?;
        let objs = shard.user_objects();
        let store = replay_store(&shard);
        let follower = pair
            .follower()
            .microstore_router()
            .shard_for_dataset_healthy(ds)?;
        let verify = |b: &model::ObjectInfo| -> Result<()> {
            let current = objs.head_object(ds, &b.key)?;
            assert_eq!(current.version, b.version);
            assert_eq!(current.application_metadata, b.application_metadata);
            let mut bytes = Vec::new();
            objs.get_range(&current, 0, current.size, &mut bytes)?;
            assert_eq!(bytes, b"A");
            Ok(())
        };
        for (key, strategy) in [
            ("same", MergeStrategy::FailOnConflict),
            ("meta", MergeStrategy::PreferMain),
            ("unchanged", MergeStrategy::FailOnConflict),
            ("unpinned", MergeStrategy::FailOnConflict),
        ] {
            let gate = follower.runtime().pause_background_checkpoint();
            let a = objs
                .put_object_bytes(ds, key, b"A", ObjectCondition::Any, b"")?
                .into_info();
            let id = BranchId::parse(key)?;
            let fork = store.create_branch_for_dataset(
                &CreateBranchReq {
                    branch_id: id.clone(),
                    parent_branch: None,
                    scope: BranchScope::Bucket("photos".into()),
                    as_of: None,
                    owner: None,
                },
                ds,
            )?;
            shard.runtime().read_fence()?;
            assert!(
                pool::branch::active_pin_count(&follower.branch_store().store().snapshot()?)? > 0
            );
            drop(gate);
            store
                .open_view(&id, None)?
                .delete(&contracts::branch_cow::branch_obj_key(ds, key)?)?;
            if key == "unpinned" {
                store.unpin_history(
                    ds,
                    fork.base_generation,
                    contracts::branch_cow::pins::HistoryPinKind::Branch,
                    &id,
                )?;
                assert!(matches!(
                    store.merge_branch(&test_merge_req(&id, key)),
                    Err(model::Error::Conflict(_))
                ));
                verify(&a)?;
                store.delete_branch(&contracts::branch::DeleteBranchReq { branch_id: id })?;
                continue;
            }
            if key == "unchanged" {
                let req = test_merge_req(&id, key);
                let report = store.merge_branch(&req)?;
                assert_eq!(report.applied, 1);
                assert!(matches!(
                    objs.head_object(ds, key),
                    Err(model::Error::NotFound)
                ));
                cases.push((req, a, report));
                continue;
            }
            let b = objs
                .put_object_bytes(
                    ds,
                    key,
                    b"A",
                    ObjectCondition::Any,
                    if key == "same" { b"" } else { b"new" },
                )?
                .into_info();
            shard.runtime().settle_all_pending_objects()?;
            assert_ne!(a.version, b.version);
            let raw = contracts::branch_cow::branch_obj_key(ds, key)?;
            assert_eq!(
                store
                    .changed_since(Some(&raw), fork.base_generation, None, 2)?
                    .keys
                    .len(),
                1
            );
            let req = MergeBranchReq {
                strategy,
                ..test_merge_req(&id, key)
            };
            let report = store.merge_branch(&req)?;
            assert_eq!(report.applied, 0);
            assert_eq!(
                report.skipped,
                u64::from(strategy == MergeStrategy::PreferMain)
            );
            assert_eq!(
                report.conflicts.len(),
                usize::from(strategy == MergeStrategy::FailOnConflict)
            );
            verify(&b)?;
            cases.push((req, b, report));
        }
        shard.runtime().read_fence()?;
    }
    pair.restart(promote)?;
    {
        let shard = pair.primary().microstore_router().pin_dataset_healthy(ds)?;
        let objs = shard.user_objects();
        let store = replay_store(&shard);
        for (req, b, report) in cases {
            shard.runtime().settle_all_pending_objects()?;
            if report.applied == 0 {
                let cut = store.get_branch(&req.source_branch)?.base_generation;
                let raw = contracts::branch_cow::branch_obj_key(ds, &b.key)?;
                assert_eq!(store.changed_since(Some(&raw), cut, None, 2)?.keys.len(), 1);
            }
            for _ in 0..2 {
                let replay = store.merge_branch(&req)?;
                assert_eq!(replay.applied, report.applied);
                assert_eq!(replay.skipped, report.skipped);
                assert_eq!(replay.conflicts, report.conflicts);
                if report.applied == 1 {
                    assert!(matches!(
                        objs.head_object(ds, &b.key),
                        Err(model::Error::NotFound)
                    ));
                    continue;
                }
                if req.strategy == MergeStrategy::PreferMain {
                    assert_eq!(replay, report);
                }
                let current = objs.head_object(ds, &b.key)?;
                assert_eq!(current.version, b.version);
                assert_eq!(current.application_metadata, b.application_metadata);
                let mut bytes = Vec::new();
                objs.get_range(&current, 0, current.size, &mut bytes)?;
                assert_eq!(bytes, b"A");
            }
            store.delete_branch(&contracts::branch::DeleteBranchReq {
                branch_id: req.source_branch,
            })?;
        }
        let snap = store.store().snapshot()?;
        assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
        assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
    }
    pair.shutdown()
}
