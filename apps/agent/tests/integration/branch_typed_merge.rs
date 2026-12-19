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
            "ownership": {{ "User": {{ "namespace": "root" }} }},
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
    rt.branch_store().create_branch(&CreateBranchReq {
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
        rt.engine().put_item_branch(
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
    let cdc_before = rt.engine().poll_cdc(&PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 200,
    })?;
    assert_eq!(cdc_before.records.len(), 0);

    // AC #5: typed diff has 100 decoded Table keys and ZERO hex keys in JSON.
    let diff = rt.branch_store().diff_branches(&DiffBranchReq {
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
    let report = rt.branch_store().merge_branch(&MergeBranchReq {
        source_branch: br_id,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("ac1-merge-100".into()),
    })?;
    assert_eq!(report.applied, 100);
    assert!(report.conflicts.is_empty());
    assert!(report.committed_generation.is_some());

    // Verify CDC emitted 100 Insert records.
    let cdc_after = rt.engine().poll_cdc(&PollCdcReq {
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
    assert_branch_gsi_merge_contracts(&rt, tid, &schema.name)
}

fn assert_branch_gsi_merge_contracts(rt: &TableRuntime, tid: TableId, name: &str) -> Result<()> {
    use contracts::table::{
        BranchGsiData, BranchGsiOp, BranchGsiPin, BranchGsiReply, BranchGsiRequest,
        PartitionDirectorySnapshot,
    };
    use model::Error;
    use table::engine::projection::{GsiCandidate, GsiOwner, GsiPage, GsiResolver};

    type RawDelta = (ReplicaGroupId, Vec<(Vec<u8>, bool)>, bool);
    struct MultiOwner {
        dir: PartitionDirectorySnapshot,
        deltas: BTreeMap<ReplicaGroupId, Vec<(Vec<u8>, bool)>>,
        rows: BTreeMap<Vec<u8>, Item>,
        pin: BranchGsiPin,
        raw_override: Option<RawDelta>,
    }
    struct MultiPage<'a>(&'a MultiOwner);
    impl GsiResolver for MultiOwner {
        fn begin(&self, _: TableId, _: GsiOwner<'_>) -> Result<Box<dyn GsiPage + '_>> {
            Ok(Box::new(MultiPage(self)))
        }
    }
    impl GsiPage for MultiPage<'_> {
        fn epoch(&self) -> u64 {
            self.0.dir.epoch
        }
        fn branch_directory(
            &self,
            _: &table::engine::TableEngine,
            _: TableId,
        ) -> Result<PartitionDirectorySnapshot> {
            Ok(self.0.dir.clone())
        }
        fn branch_call(
            &self,
            req: &BranchGsiRequest,
            _: &dyn Fn() -> Result<BranchGsiReply>,
        ) -> Result<BranchGsiReply> {
            let data = match &req.op {
                BranchGsiOp::Pin => BranchGsiData::Pin,
                BranchGsiOp::Delta { query, limit } => {
                    if let Some((g, entries, exhausted)) = &self.0.raw_override
                        && *g == req.group
                    {
                        return Ok(BranchGsiReply {
                            group: req.group,
                            pin: self.0.pin,
                            data: BranchGsiData::Delta {
                                entries: entries.clone(),
                                exhausted: *exhausted,
                            },
                        });
                    }
                    let after = query
                        .exclusive_start_key
                        .as_ref()
                        .and_then(|k| match &k.sk {
                            Some(KeyScalar::Binary(b)) => Some(b.as_slice()),
                            _ => None,
                        });
                    let empty = Vec::new();
                    let all = self.0.deltas.get(&req.group).unwrap_or(&empty);
                    let mut entries = Vec::new();
                    let mut exhausted = true;
                    let pick: Box<dyn Iterator<Item = &(Vec<u8>, bool)>> =
                        if query.scan_index_forward {
                            Box::new(all.iter())
                        } else {
                            Box::new(all.iter().rev())
                        };
                    for (k, live) in pick {
                        if after.is_some_and(|a| {
                            if query.scan_index_forward {
                                k.as_slice() <= a
                            } else {
                                k.as_slice() >= a
                            }
                        }) {
                            continue;
                        }
                        if entries.len() == *limit {
                            exhausted = false;
                            break;
                        }
                        entries.push((k.clone(), *live));
                    }
                    BranchGsiData::Delta { entries, exhausted }
                }
                BranchGsiOp::Rows(keys) => BranchGsiData::Rows(
                    keys.iter()
                        .map(|k| Ok(self.0.rows.get(&k.encode_composite_key()?).cloned()))
                        .collect::<Result<Vec<_>>>()?,
                ),
            };
            Ok(BranchGsiReply {
                group: req.group,
                pin: self.0.pin,
                data,
            })
        }
        fn resolve(
            &self,
            _: &TableSchema,
            _: &[GsiCandidate],
            _: &dyn Fn(&TableKey) -> Result<Option<Item>>,
        ) -> Result<Vec<Option<Item>>> {
            unreachable!()
        }
        fn revalidate(&self) -> Result<()> {
            Ok(())
        }
    }

    let br = BranchId::parse("feat/gsi-merge")?;
    rt.branch_store().create_branch(&CreateBranchReq {
        branch_id: br.clone(),
        parent_branch: None,
        scope: BranchScope::Table(name.into()),
        as_of: None,
        owner: None,
    })?;
    let ctx = TableBranchContext {
        branch_name: Some(br.as_str().into()),
        as_of_ms: None,
    };
    let meta = rt.branch_store().get_branch(&br)?;
    let pin = BranchGsiPin {
        fork_ms: meta.base_timestamp_ms,
        created_ms: meta.created_at_ms,
        base: rt.branch_store().store().snapshot()?.generation(),
        overlay: 0,
    };
    let g1 = ReplicaGroupId([1; 16]);
    let g2 = ReplicaGroupId([2; 16]);
    let split = KeyScalar::String("m-".into()).encode_order_key()?;
    let dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            contracts::table::PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split.clone()),
                group_id: g1,
                epoch: 1,
            },
            contracts::table::PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split,
                end_key: None,
                group_id: g2,
                epoch: 1,
            },
        ],
    };
    let idx_group = GsiOwner::Index("gsi_tag", &KeyScalar::String("batch-a".into()))
        .locate(&dir)?
        .group_id;
    let other_group = if idx_group == g1 { g2 } else { g1 };
    let (idx_pfx, other_pfx) = if idx_group == g1 {
        ("a-", "z-")
    } else {
        ("z-", "a-")
    };
    let idx_id = table::keys::deterministic_index_id("gsi_tag");
    let entry = |pk: &str, sk: i64| -> Result<(Vec<u8>, Item, Vec<u8>)> {
        let base = TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::Number(sk.to_string())),
        };
        let raw = table::keys::gsi_key(
            tid,
            idx_id,
            &KeyScalar::String("batch-a".into()),
            Some(&KeyScalar::Number(sk.to_string())),
            &base,
        )?;
        let item = make_row(pk, sk, "batch-a", "cat-x", [0.0, 1.0, 0.0, 0.0]);
        Ok((raw, item, base.encode_composite_key()?))
    };
    // Rows 1,2 live on idx_group; 3,4 masked by tombstones from other_group; 5,6 tombstone-only window;
    // 7 live on other_group; 8 live on idx_group; 9,10 trailing tombstones.
    let mut deltas: BTreeMap<ReplicaGroupId, Vec<(Vec<u8>, bool)>> = BTreeMap::new();
    let mut rows = BTreeMap::new();
    for (sk, pk, owner, inherited_live, owner_live) in [
        (1, format!("{idx_pfx}1"), idx_group, true, true),
        (2, format!("{other_pfx}2"), other_group, true, true),
        (3, format!("{other_pfx}3"), other_group, true, false),
        (4, format!("{other_pfx}4"), other_group, true, false),
        (5, format!("{other_pfx}5"), other_group, false, false),
        (6, format!("{other_pfx}6"), other_group, false, false),
        (7, format!("{other_pfx}7"), other_group, false, true),
        (8, format!("{idx_pfx}8"), idx_group, true, true),
        (9, format!("{other_pfx}9"), other_group, false, false),
        (10, format!("{other_pfx}10"), other_group, false, false),
    ] {
        let (raw, item, comp) = entry(&pk, sk)?;
        if owner == idx_group {
            deltas.entry(idx_group).or_default().push((raw, owner_live));
        } else {
            if inherited_live {
                deltas
                    .entry(idx_group)
                    .or_default()
                    .push((raw.clone(), true));
            }
            deltas
                .entry(other_group)
                .or_default()
                .push((raw, owner_live));
        }
        if owner_live {
            rows.insert(comp, item);
        }
    }
    for v in deltas.values_mut() {
        v.sort_by(|a, b| a.0.cmp(&b.0));
    }
    let query_req = |limit: usize, forward: bool, cursor: Option<TableKey>| QueryReq {
        table_id: tid,
        index_name: Some("gsi_tag".into()),
        key_condition: KeyCondition {
            expression: "tag = :v".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S("batch-a".into()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: forward,
        limit,
        exclusive_start_key: cursor,
    };

    let base_eng = rt.engine().clone().with_gsi_resolver(Arc::new(MultiOwner {
        dir: dir.clone(),
        deltas: deltas.clone(),
        rows: rows.clone(),
        pin,
        raw_override: None,
    }));
    // Complete page sequence, cursor monotonicity, tombstone advancement, and owner masking in both directions.
    for (forward, expected) in [
        (true, vec!["1", "2", "7", "8"]),
        (false, vec!["8", "7", "2", "1"]),
    ] {
        let mut cursor: Option<TableKey> = None;
        let mut prev_pos: Option<Vec<u8>> = None;
        let mut got = Vec::new();
        let mut first_cursor = None;
        loop {
            let resp = base_eng.query_branch(&query_req(2, forward, cursor), Some(&ctx))?;
            for item in &resp.items {
                if let Some(AttributeValue::N(n)) = item.get("sk") {
                    got.push(n.clone());
                }
            }
            if let Some(lek) = &resp.last_evaluated_key {
                let Some(KeyScalar::Binary(bytes)) = &lek.sk else {
                    panic!("branch cursor must be binary");
                };
                assert!(
                    bytes.len() > 32,
                    "cursor must carry 32-byte revision prefix"
                );
                if let Some(prev) = &prev_pos {
                    assert_eq!(
                        &prev[..32],
                        &bytes[..32],
                        "revision prefix must remain pinned"
                    );
                    if forward {
                        assert!(bytes[32..] > prev[32..]);
                    } else {
                        assert!(bytes[32..] < prev[32..]);
                    }
                }
                prev_pos = Some(bytes.clone());
                if first_cursor.is_none() {
                    first_cursor = Some(lek.clone());
                }
            }
            if resp.last_evaluated_key.is_none() {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        assert_eq!(got, expected, "forward={forward}");

        // Stale revision prefix and non-binary cursor must be rejected.
        let mut stale_cursor = first_cursor.expect("must have at least one continuation cursor");
        if let Some(KeyScalar::Binary(bytes)) = &mut stale_cursor.sk {
            bytes[0] ^= 0xff;
        }
        assert!(matches!(
            base_eng.query_branch(&query_req(2, forward, Some(stale_cursor)), Some(&ctx)),
            Err(Error::Conflict(_))
        ));
        let bad_cursor = TableKey {
            pk: KeyScalar::String("batch-a".into()),
            sk: Some(KeyScalar::Number("1".into())),
        };
        assert!(matches!(
            base_eng.query_branch(&query_req(2, forward, Some(bad_cursor)), Some(&ctx)),
            Err(Error::InvalidArgument(_))
        ));
    }

    // Invalid ordering, wrong owner, and malformed key in discarded lookahead (beyond limit=1) must fail.
    let (k_a, _, _) = entry(&format!("{other_pfx}20"), 20)?;
    let (k_b, _, _) = entry(&format!("{other_pfx}21"), 21)?;
    let (k_wrong_owner, _, _) = entry(&format!("{idx_pfx}22"), 22)?;
    for (label, entries, fwd, is_conflict) in [
        (
            "fwd-dup",
            vec![(k_a.clone(), true), (k_a.clone(), true)],
            true,
            false,
        ),
        (
            "fwd-desc",
            vec![(k_b.clone(), true), (k_a.clone(), true)],
            true,
            false,
        ),
        (
            "bwd-asc",
            vec![(k_a.clone(), true), (k_b.clone(), true)],
            false,
            false,
        ),
        (
            "wrong-owner",
            vec![(k_a.clone(), true), (k_wrong_owner, true)],
            true,
            true,
        ),
        (
            "malformed",
            vec![(k_a, true), (b"bad-gsi-key".to_vec(), true)],
            true,
            false,
        ),
    ] {
        let bad_eng = rt.engine().clone().with_gsi_resolver(Arc::new(MultiOwner {
            dir: dir.clone(),
            deltas: deltas.clone(),
            rows: rows.clone(),
            pin,
            raw_override: Some((other_group, entries, false)),
        }));
        let err = bad_eng
            .query_branch(&query_req(1, fwd, None), Some(&ctx))
            .expect_err(label);
        if is_conflict {
            assert!(matches!(err, Error::Conflict(_)), "{label}: {err:?}");
        } else {
            assert!(matches!(err, Error::Corruption(_)), "{label}: {err:?}");
        }
    }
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
        rt.branch_store().create_branch(&CreateBranchReq {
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
    rt.engine().put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: make_row("k1", 1, "branch-a", "c", [0.0, 1.0, 0.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&ctx1),
    )?;
    rt.engine().put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: make_row("k3", 1, "clean-a", "c", [0.0, 1.0, 0.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&ctx1),
    )?;

    // FailOnConflict: reports conflict on k1 and writes NOTHING (k3 must NOT exist on main).
    let fail = rt.branch_store().merge_branch(&MergeBranchReq {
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
    let pref_main = rt.branch_store().merge_branch(&MergeBranchReq {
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
    rt.engine().put_item_branch(
        &PutItemReq {
            table_id: tid,
            item: make_row("k1", 1, "branch-b", "c", [0.0, 1.0, 0.0, 0.0]),
            condition: None,
            return_values: ReturnValues::None,
        },
        Some(&ctx2),
    )?;
    let pref_branch = rt.branch_store().merge_branch(&MergeBranchReq {
        source_branch: b2,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::PreferBranch,
        merge_id: Some("ac3-prefer-branch".into()),
    })?;
    assert_eq!((pref_branch.applied, pref_branch.skipped), (1, 0));
    assert_eq!(get_tag("k1")?.as_deref(), Some("branch-b"));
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
                "ownership": {{ "User": {{ "namespace": "root" }} }},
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
        rt.branch_store().create_branch(&CreateBranchReq {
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
            rt.engine().put_item_branch(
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
    rt.branch_store().create_branch(&CreateBranchReq {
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
        .engine()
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
            rt.engine()
                .put_item_branch(&test_put(schema.id, pk, "branch"), Some(&branch))?;
        }
        let req = test_merge_req(&id, "merge-restart-id");
        let injected = interrupted_store(&rt, fail_after, None);
        assert!(matches!(
            injected.merge_branch_with_page_size(&req, page_size),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(cdc_count(&rt, schema.id)?, fail_after);
        assert_eq!(
            rt.branch_store().get_branch(&id)?.status,
            BranchStatus::Merging
        );
        assert!(
            rt.engine()
                .put_item_branch(
                    &test_put(schema.id, "0-behind-cursor", "late"),
                    Some(&branch)
                )
                .is_err()
        );
        assert!(
            rt.branch_store()
                .delete_branch(&DeleteBranchReq {
                    branch_id: id.clone()
                })
                .is_err()
        );
        drop((injected, rt, table_router));
        node.shutdown()?;

        let restarted = AgentNode::start(cfg)?;
        let router = restarted.table_router().expect("table router");
        let rt = router.engine_for_table(schema.id)?;
        assert_eq!(
            rt.branch_store().get_branch(&id)?.status,
            BranchStatus::Merging
        );
        assert!(
            rt.engine()
                .put_item_branch(
                    &test_put(schema.id, "0-behind-cursor", "late"),
                    Some(&branch)
                )
                .is_err()
        );

        // Same merge ID concurrent invocations serialize; both report the same committed result.
        let (left, right) = std::thread::scope(|scope| {
            let left = scope.spawn(|| rt.branch_store().merge_branch(&req));
            let right = scope.spawn(|| rt.branch_store().merge_branch(&req));
            (left.join().unwrap(), right.join().unwrap())
        });
        let (left, right) = (left?, right?);
        assert_eq!((left.applied, right.applied), (2, 2));
        assert_eq!(left.committed_generation, right.committed_generation);
        assert!(left.committed_generation.is_some());
        assert_eq!(cdc_count(&rt, schema.id)?, 2);
        rt.branch_store().delete_branch(&DeleteBranchReq {
            branch_id: id.clone(),
        })?;
        {
            let snap = rt.branch_store().store().snapshot()?;
            assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
            assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
        }
        create_table_branch(&rt, &id, &schema.name, None)?;
        assert!(matches!(
            rt.branch_store().merge_branch(&req),
            Err(Error::Conflict(_))
        ));
        assert_eq!(rt.branch_store().get_branch(&id)?.overlay_key_count, 0);
        assert_eq!(cdc_count(&rt, schema.id)?, 2);
        drop((rt, router));
        restarted.shutdown()?;
    }
    Ok(())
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
    let filesystem::objects::BranchObjectEntry::LiveReceipt { receipt, .. } =
        filesystem::objects::decode_branch_entry(&raw[1..])?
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
        rt.engine()
            .put_item_branch(&test_put(tid, pk, "branch"), Some(&branch_context(&id)))?;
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
        rt.branch_store().merge_branch(&req).is_err(),
        "follower may not execute a pending merge"
    );
    drop((rt, tables, bs, shard, stores));
    restarted.shutdown()
}
