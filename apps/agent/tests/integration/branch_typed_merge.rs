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

// Re-exported for the sibling `branch_merge_keys` test module.
use self::fixtures::{create_table_branch, test_merge_req, test_put};
use crate::{j, wave16a_multishard::k4_agent_cfg};
use contracts::{
    branch::{BranchId, DiffBranchReq, MergeStrategy},
    table::{CdcEventKind, KeyScalar, TableId, TableKey, TablePort, TableSpec},
};
use gamja_agent::AgentNode;
use model::Result;
use std::net::{Ipv4Addr, SocketAddr};

mod fixtures {
    use crate::j;
    use contracts::{
        branch::{
            BranchId, BranchScope, CreateBranchReq, DiffBranchReq, MergeBranchReq, MergeStrategy,
        },
        table::{
            AttributeValue, Item, PartitionId, PutItemReq, ReturnValues, StreamSpecification,
            StreamViewType, TableBranchContext, TableId, TableSchema, TableSpec,
        },
    };
    use gamja_agent::table_runtime::{TableRuntime, TableRuntimeConfig};
    use model::Result;
    use pool::approval::Owner;
    use std::{collections::BTreeMap, sync::Arc, time::Duration};
    use volume::Limits;

    pub(super) fn base_table_schema(id: u64, name: &str, sort_key: bool) -> TableSchema {
        let sk = if sort_key {
            r#"{"name": "sk", "kind": "Number"}"#
        } else {
            "null"
        };
        j::<TableSpec>(&format!(
            r#"{{"name":"{name}","ownership":{{"User":{{"namespace":"root"}}}},"key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":{sk}}},"created_at_ms":1700000000000}}"#
        ))
        .into_schema(TableId(id))
    }

    pub(super) fn table_schema_with_gsi_and_vec(id: u64, name: &str) -> TableSchema {
        let mut schema = base_table_schema(id, name, true);
        schema.lsis = j(
            r#"[{"name": "lsi_score", "sort_key": {"name": "score", "kind": "Number"}, "projection": "All"}]"#,
        );
        schema.gsis = j(r#"[
                {"name": "gsi_tag", "key_schema": {"partition_key": {"name": "tag", "kind": "String"}, "sort_key": {"name": "sk", "kind": "Number"}}, "projection": "All"},
                {"name": "gsi_cat", "key_schema": {"partition_key": {"name": "cat", "kind": "String"}, "sort_key": {"name": "sk", "kind": "Number"}}, "projection": "All"}
            ]"#);
        schema.vector_indexes = j(
            r#"[{"name": "vec_idx", "vector_attr": "emb", "dimension": 4, "metric": "Cosine", "quantization": "Float32", "nlist": 2}]"#,
        );
        schema
    }

    pub(super) fn table_spec_with_stream(name: &str) -> TableSpec {
        let mut spec = TableSpec::from(table_schema_with_gsi_and_vec(1, name));
        spec.stream_specification = Some(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewAndOldImages),
            label_ms: 1,
        });
        spec
    }

    pub(super) fn make_row(pk: &str, sk: i64, tag: &str, cat: &str, emb: [f32; 4]) -> Item {
        BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N(sk.to_string())),
            ("score".into(), AttributeValue::N((sk * 10).to_string())),
            ("tag".into(), AttributeValue::S(tag.into())),
            ("cat".into(), AttributeValue::S(cat.into())),
            ("emb".into(), AttributeValue::V(emb.to_vec())),
        ])
    }

    pub(super) fn table_runtime_cfg(gsi_batch_limit: Option<usize>) -> TableRuntimeConfig {
        let mut cfg = TableRuntimeConfig {
            partition_id: PartitionId(1),
            group_id: contracts::replication::ReplicaGroupId([7; 16]),
            auto_rag_poll_interval: Duration::ZERO,
            ..TableRuntimeConfig::default()
        };
        if let Some(limit) = gsi_batch_limit {
            cfg.gsi_batch_limit = limit;
        }
        cfg
    }

    pub(super) fn open_gsi_table(
        img: &str,
        id: u64,
        name: &str,
    ) -> Result<(
        tempfile::TempDir,
        Arc<Owner>,
        Arc<TableRuntime>,
        TableSchema,
    )> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(img);
        let limits = Limits::default();
        drop(pool::Pool::create_image(&path, 64 << 20, limits.clone())?);
        let owner = Arc::new(Owner::open_for_serving(&[path], limits)?);
        let rt = TableRuntime::open(
            owner.raw_store(),
            owner.runtime().clone(),
            table_runtime_cfg(Some(32)),
        )?;
        let schema = table_schema_with_gsi_and_vec(id, name);
        rt.create_table(&schema)?;
        Ok((dir, owner, rt, schema))
    }

    pub(super) fn branch_context(id: &BranchId) -> TableBranchContext {
        TableBranchContext {
            branch_name: Some(id.as_str().to_owned()),
            as_of_ms: None,
        }
    }

    pub(super) fn put_req(table_id: TableId, item: Item) -> PutItemReq {
        PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        }
    }

    pub(super) fn test_put(tid: TableId, pk: &str, value: &str) -> PutItemReq {
        put_req(tid, make_row(pk, 1, value, "c", [1.0, 0.0, 0.0, 0.0]))
    }

    pub(super) fn diff_req(source: &BranchId, limit: usize) -> DiffBranchReq {
        DiffBranchReq {
            source_branch: source.clone(),
            target_branch: BranchId::main(),
            cursor: None,
            limit: Some(limit),
        }
    }

    pub(super) fn merge_req(
        id: &BranchId,
        strategy: MergeStrategy,
        merge_id: &str,
    ) -> MergeBranchReq {
        MergeBranchReq {
            source_branch: id.clone(),
            target_branch: BranchId::main(),
            strategy,
            merge_id: Some(merge_id.into()),
        }
    }

    pub(super) fn test_merge_req(id: &BranchId, merge_id: &str) -> MergeBranchReq {
        merge_req(id, MergeStrategy::FailOnConflict, merge_id)
    }

    pub(super) fn branch_req(
        id: &BranchId,
        parent: Option<BranchId>,
        scope: BranchScope,
    ) -> CreateBranchReq {
        CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: parent,
            scope,
            as_of: None,
            owner: None,
        }
    }

    pub(super) fn create_table_branch(
        rt: &TableRuntime,
        id: &BranchId,
        name: &str,
        parent: Option<BranchId>,
    ) -> Result<()> {
        rt.branch_store().create_branch(&branch_req(
            id,
            parent,
            BranchScope::Table(name.into()),
        ))?;
        Ok(())
    }

    pub(super) fn merge_replay_body() -> Vec<u8> {
        let mut body = vec![0; 512 * 1024];
        blake3::Hasher::new()
            .update(b"journal replay")
            .finalize_xof()
            .fill(&mut body[..256 * 1024]);
        body
    }
}

mod observations {
    use super::fixtures::{branch_context, create_table_branch, make_row};
    use contracts::{
        branch::BranchId,
        replication::ReplicaGroupId,
        table::{
            AttributeValue, BranchGsiData, BranchGsiOp, BranchGsiPin, BranchGsiReply,
            BranchGsiRequest, GetItemReq, Item, KeyCondition, KeyScalar,
            PartitionDirectorySnapshot, PartitionId, PartitionRange, PollCdcReq, QueryReq,
            StreamConsumerPort, TableBranchContext, TableId, TableKey, TablePort, TableSchema,
            TableStreamRecord, VectorQueryReq, VectorSearchPort,
        },
    };
    use gamja_agent::table_runtime::TableRuntime;
    use model::{Error, Result};
    use std::{collections::BTreeMap, sync::Arc};
    use table::engine::{
        TableEngine,
        projection::{GsiCandidate, GsiOwner, GsiPage, GsiResolver},
    };

    pub(super) fn cdc_records(
        rt: &TableRuntime,
        tid: TableId,
        limit: usize,
    ) -> Result<Vec<TableStreamRecord>> {
        Ok(rt
            .engine()
            .poll_cdc(&PollCdcReq {
                table_id: tid,
                partition_id: PartitionId(1),
                after_sequence: 0,
                limit,
            })?
            .records)
    }

    pub(super) fn cdc_count(rt: &TableRuntime, tid: TableId) -> Result<usize> {
        Ok(cdc_records(rt, tid, 100)?.len())
    }

    pub(super) fn get_row_tag(rt: &TableRuntime, tid: TableId, pk: &str) -> Result<Option<String>> {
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
    }

    fn index_eq_query(
        tid: TableId,
        index_name: &str,
        attr_name: &str,
        key_val: &str,
        limit: usize,
        scan_index_forward: bool,
        exclusive_start_key: Option<TableKey>,
    ) -> QueryReq {
        QueryReq {
            table_id: tid,
            index_name: Some(index_name.into()),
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
            scan_index_forward,
            limit,
            exclusive_start_key,
        }
    }

    pub(super) fn assert_gsi_counts(
        rt: &TableRuntime,
        tid: TableId,
        checks: &[(&str, &str, &str)],
        expected: usize,
    ) -> Result<()> {
        for &(idx_name, attr_name, key_val) in checks {
            let q = rt.query(&index_eq_query(
                tid, idx_name, attr_name, key_val, 200, true, None,
            ))?;
            assert_eq!(
                q.items.len(),
                expected,
                "GSI {idx_name} must contain all {expected} merged rows"
            );
        }
        Ok(())
    }

    pub(super) fn assert_vector_top_hit(
        rt: &TableRuntime,
        tid: TableId,
        index_name: &str,
        vector: Vec<f32>,
        expected_pk: &str,
    ) -> Result<()> {
        let vq = rt.vector_query(&VectorQueryReq {
            table_id: tid,
            index_name: index_name.into(),
            partition_key: None,
            vector,
            top_k: 3,
            nprobe: None,
            oversample: None,
            filter: None,
            consistent_read: false,
            include_vector: false,
            include_item: true,
        })?;
        assert!(!vq.hits.is_empty());
        assert_eq!(vq.hits[0].key.pk, KeyScalar::String(expected_pk.into()));
        Ok(())
    }

    type RawDelta = (ReplicaGroupId, Vec<(Vec<u8>, bool)>, bool);

    #[derive(Clone)]
    struct MultiOwner {
        dir: PartitionDirectorySnapshot,
        deltas: BTreeMap<ReplicaGroupId, Vec<(Vec<u8>, bool)>>,
        rows: BTreeMap<Vec<u8>, Item>,
        pin: BranchGsiPin,
        raw_override: Option<RawDelta>,
    }

    impl MultiOwner {
        fn delta_page(
            &self,
            group: ReplicaGroupId,
            query: &QueryReq,
            limit: usize,
        ) -> BranchGsiData {
            if let Some((g, entries, exhausted)) = &self.raw_override
                && *g == group
            {
                return BranchGsiData::Delta {
                    entries: entries.clone(),
                    exhausted: *exhausted,
                };
            }
            let after = query
                .exclusive_start_key
                .as_ref()
                .and_then(|k| match &k.sk {
                    Some(KeyScalar::Binary(b)) => Some(b.as_slice()),
                    _ => None,
                });
            let all = self.deltas.get(&group).map(Vec::as_slice).unwrap_or(&[]);
            let fwd = query.scan_index_forward;
            let pick: Box<dyn Iterator<Item = &(Vec<u8>, bool)>> = if fwd {
                Box::new(all.iter())
            } else {
                Box::new(all.iter().rev())
            };
            let mut entries: Vec<_> = pick
                .filter(|(k, _)| {
                    after.is_none_or(|a| (fwd && k.as_slice() > a) || (!fwd && k.as_slice() < a))
                })
                .take(limit + 1)
                .cloned()
                .collect();
            let exhausted = entries.len() <= limit;
            entries.truncate(limit);
            BranchGsiData::Delta { entries, exhausted }
        }

        fn with_override(&self, raw_override: Option<RawDelta>) -> Arc<Self> {
            Arc::new(Self {
                raw_override,
                ..self.clone()
            })
        }
    }

    impl GsiResolver for MultiOwner {
        fn begin(&self, _: TableId, _: GsiOwner<'_>) -> Result<Box<dyn GsiPage + '_>> {
            Ok(Box::new(self))
        }
    }

    impl GsiPage for &MultiOwner {
        fn epoch(&self) -> u64 {
            self.dir.epoch
        }
        fn branch_directory(
            &self,
            _: &TableEngine,
            _: TableId,
        ) -> Result<PartitionDirectorySnapshot> {
            Ok(self.dir.clone())
        }
        fn branch_call(
            &self,
            req: &BranchGsiRequest,
            _: &dyn Fn() -> Result<BranchGsiReply>,
        ) -> Result<BranchGsiReply> {
            let data = match &req.op {
                BranchGsiOp::Pin => BranchGsiData::Pin,
                BranchGsiOp::Delta { query, limit } => self.delta_page(req.group, query, *limit),
                BranchGsiOp::Rows(keys) => BranchGsiData::Rows(
                    keys.iter()
                        .map(|k| Ok(self.rows.get(&k.encode_composite_key()?).cloned()))
                        .collect::<Result<Vec<_>>>()?,
                ),
            };
            Ok(BranchGsiReply {
                group: req.group,
                pin: self.pin,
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

    type GsiFixture = (
        TableBranchContext,
        MultiOwner,
        &'static str,
        &'static str,
        ReplicaGroupId,
    );

    fn gsi_entry(tid: TableId, idx_id: u32, pk: &str, sk: i64) -> Result<(Vec<u8>, Item, Vec<u8>)> {
        let sk_s = KeyScalar::Number(sk.to_string());
        let base = TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(sk_s.clone()),
        };
        let raw = table::keys::gsi_key(
            tid,
            idx_id,
            &KeyScalar::String("batch-a".into()),
            Some(&sk_s),
            &base,
        )?;
        let item = make_row(pk, sk, "batch-a", "cat-x", [0.0, 1.0, 0.0, 0.0]);
        Ok((raw, item, base.encode_composite_key()?))
    }

    fn build_gsi_merge_fixture(rt: &TableRuntime, tid: TableId, name: &str) -> Result<GsiFixture> {
        let br = BranchId::parse("feat/gsi-merge")?;
        create_table_branch(rt, &br, name, None)?;
        let ctx = branch_context(&br);
        let bs = rt.branch_store();
        let meta = bs.get_branch(&br)?;
        let pin = BranchGsiPin {
            fork_ms: meta.base_timestamp_ms,
            created_ms: meta.created_at_ms,
            base: bs.store().snapshot()?.generation(),
            overlay: 0,
        };
        let (g1, g2) = (ReplicaGroupId([1; 16]), ReplicaGroupId([2; 16]));
        let split = KeyScalar::String("m-".into()).encode_order_key()?;
        let range = |id, start_key, end_key, group_id| PartitionRange {
            id: PartitionId(id),
            table_id: tid,
            start_key,
            end_key,
            group_id,
            epoch: 1,
        };
        let dir = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![
                range(1, vec![], Some(split.clone()), g1),
                range(2, split, None, g2),
            ],
        };
        let idx_group = GsiOwner::Index("gsi_tag", &KeyScalar::String("batch-a".into()))
            .locate(&dir)?
            .group_id;
        let (other_group, idx_pfx, other_pfx) = if idx_group == g1 {
            (g2, "a-", "z-")
        } else {
            (g1, "z-", "a-")
        };
        let idx_id = table::keys::deterministic_index_id("gsi_tag");
        // Rows 1,2 live on idx_group; 3,4 masked by tombstones from other_group;
        // 5,6 tombstone-only window; 7 live on other_group; 8 live on idx_group; 9,10 trailing tombstones.
        let mut deltas: BTreeMap<ReplicaGroupId, Vec<(Vec<u8>, bool)>> = BTreeMap::new();
        let mut rows = BTreeMap::new();
        for (sk, on_idx, inherited_live, owner_live) in [
            (1, true, true, true),
            (2, false, true, true),
            (3, false, true, false),
            (4, false, true, false),
            (5, false, false, false),
            (6, false, false, false),
            (7, false, false, true),
            (8, true, true, true),
            (9, false, false, false),
            (10, false, false, false),
        ] {
            let pk = format!("{}{sk}", if on_idx { idx_pfx } else { other_pfx });
            let (raw, item, comp) = gsi_entry(tid, idx_id, &pk, sk)?;
            if !on_idx && inherited_live {
                deltas
                    .entry(idx_group)
                    .or_default()
                    .push((raw.clone(), true));
            }
            let owner = if on_idx { idx_group } else { other_group };
            deltas.entry(owner).or_default().push((raw, owner_live));
            if owner_live {
                rows.insert(comp, item);
            }
        }
        for v in deltas.values_mut() {
            v.sort_by(|a, b| a.0.cmp(&b.0));
        }
        Ok((
            ctx,
            MultiOwner {
                dir,
                deltas,
                rows,
                pin,
                raw_override: None,
            },
            idx_pfx,
            other_pfx,
            other_group,
        ))
    }

    fn assert_gsi_pagination_and_cursors(
        base_eng: &TableEngine,
        tid: TableId,
        ctx: &TableBranchContext,
    ) -> Result<()> {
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
                let req = index_eq_query(tid, "gsi_tag", "tag", "batch-a", 2, forward, cursor);
                let resp = base_eng.query_branch(&req, Some(ctx))?;
                got.extend(resp.items.iter().filter_map(|item| match item.get("sk") {
                    Some(AttributeValue::N(n)) => Some(n.clone()),
                    _ => None,
                }));
                let Some(lek) = resp.last_evaluated_key else {
                    break;
                };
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
                    assert!(if forward {
                        bytes[32..] > prev[32..]
                    } else {
                        bytes[32..] < prev[32..]
                    });
                }
                prev_pos = Some(bytes.clone());
                first_cursor.get_or_insert_with(|| lek.clone());
                cursor = Some(lek);
            }
            assert_eq!(got, expected, "forward={forward}");

            // Stale revision prefix and non-binary cursor must be rejected.
            let mut stale_cursor =
                first_cursor.expect("must have at least one continuation cursor");
            if let Some(KeyScalar::Binary(bytes)) = &mut stale_cursor.sk {
                bytes[0] ^= 0xff;
            }
            let bad_cursor = TableKey {
                pk: KeyScalar::String("batch-a".into()),
                sk: Some(KeyScalar::Number("1".into())),
            };
            for (cursor, is_conflict) in [(stale_cursor, true), (bad_cursor, false)] {
                let req =
                    index_eq_query(tid, "gsi_tag", "tag", "batch-a", 2, forward, Some(cursor));
                let err = base_eng
                    .query_branch(&req, Some(ctx))
                    .expect_err("invalid cursor must fail");
                assert!(if is_conflict {
                    matches!(err, Error::Conflict(_))
                } else {
                    matches!(err, Error::InvalidArgument(_))
                });
            }
        }
        Ok(())
    }

    fn assert_gsi_lookahead_rejections(
        rt: &TableRuntime,
        tid: TableId,
        fx: &GsiFixture,
    ) -> Result<()> {
        let (ctx, owner, idx_pfx, other_pfx, other_group) = fx;
        // Invalid ordering, wrong owner, and malformed key in discarded lookahead (beyond limit=1) must fail.
        let idx_id = table::keys::deterministic_index_id("gsi_tag");
        let k = |pfx: &str, sk: i64| -> Result<(Vec<u8>, bool)> {
            Ok((gsi_entry(tid, idx_id, &format!("{pfx}{sk}"), sk)?.0, true))
        };
        let (a, b, w) = (k(other_pfx, 20)?, k(other_pfx, 21)?, k(idx_pfx, 22)?);
        let bad = (b"bad-gsi-key".to_vec(), true);
        for (label, entries, fwd, is_conflict) in [
            ("fwd-dup", [a.clone(), a.clone()], true, false),
            ("fwd-desc", [b.clone(), a.clone()], true, false),
            ("bwd-asc", [a.clone(), b], false, false),
            ("wrong-owner", [a.clone(), w], true, true),
            ("malformed", [a, bad], true, false),
        ] {
            let bad_eng = rt
                .engine()
                .clone()
                .with_gsi_resolver(owner.with_override(Some((
                    *other_group,
                    entries.to_vec(),
                    false,
                ))));
            let req = index_eq_query(tid, "gsi_tag", "tag", "batch-a", 1, fwd, None);
            let err = bad_eng.query_branch(&req, Some(ctx)).expect_err(label);
            assert!(
                if is_conflict {
                    matches!(err, Error::Conflict(_))
                } else {
                    matches!(err, Error::Corruption(_))
                },
                "{label}: {err:?}"
            );
        }
        Ok(())
    }

    pub(super) fn assert_branch_gsi_merge_contracts(
        rt: &TableRuntime,
        tid: TableId,
        name: &str,
    ) -> Result<()> {
        let fx = build_gsi_merge_fixture(rt, tid, name)?;
        let base_eng = rt
            .engine()
            .clone()
            .with_gsi_resolver(fx.1.with_override(None));
        assert_gsi_pagination_and_cursors(&base_eng, tid, &fx.0)?;
        let (bs, main) = (rt.branch_store(), BranchId::main());
        let br = BranchId::parse(fx.0.branch_name.as_deref().unwrap())?;
        let req = |t: &BranchId, c: Option<&str>| contracts::branch::DiffBranchReq {
            source_branch: br.clone(),
            target_branch: t.clone(),
            cursor: c.map(str::to_owned),
            limit: None,
        };
        for (bad, want) in [
            ("A", "invalid diff cursor length"),
            ("!!", "invalid diff cursor encoding"),
        ] {
            for t in [&main, &br] {
                let r = req(t, Some(bad));
                for res in [
                    bs.diff_branches(&r),
                    bs.diff_branches_with_stats(&r).map(|x| x.0),
                ] {
                    assert!(matches!(&res, Err(Error::InvalidArgument(m)) if m == want));
                }
            }
        }
        for cursor in [None, Some("AQ"), Some("AB")] {
            let r = req(&br, cursor);
            let (page, (spage, stats)) = (bs.diff_branches(&r)?, bs.diff_branches_with_stats(&r)?);
            assert!(page.entries.is_empty() && page.next_cursor.is_none() && spage == page);
            assert!(stats.history_index_visits == 0 && stats.peak_history_keys == 0);
        }
        assert_gsi_lookahead_rejections(rt, tid, &fx)
    }
}

mod recovery {
    use super::fixtures::{
        branch_context, branch_req, create_table_branch, merge_replay_body, table_spec_with_stream,
        test_merge_req, test_put,
    };
    use super::observations::cdc_count;
    use crate::{
        bind_ephemeral_listeners, test_pki,
        wave16a_multishard::{ReplSpec, attach_repl, k4_agent_cfg},
    };
    use contracts::{
        BlobPort, ObjectService,
        branch::{
            ApplyOutcome, BranchDiffEntry, BranchId, BranchMergeApplier, BranchScope,
            BranchSelector, BranchStatus, DeleteBranchReq, MemberService, MergeBranchReq, MergeCtx,
            TypedChangePayload,
        },
        branch_cow::{OVERLAY_LIVE, branch_hist_pair_keys, branch_obj_key},
        branch_rpc::{BranchRpcReq, BranchRpcResp},
        containers::{Create, Directory, Kind as ContainerKind},
        table::{TableBranchContext, TableId, TableSchema},
    };
    use gamja_agent::{AgentConfig, AgentNode, table_runtime::TableRuntime};
    use model::{ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectReference, Result};
    use std::{
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    struct InterruptMerge {
        inner: Arc<dyn BranchMergeApplier>,
        calls: AtomicUsize,
        fail_after: usize,
    }

    impl InterruptMerge {
        fn new(inner: Arc<dyn BranchMergeApplier>, fail_after: usize) -> Arc<Self> {
            Arc::new(Self {
                inner,
                calls: AtomicUsize::new(0),
                fail_after,
            })
        }
    }

    impl BranchMergeApplier for InterruptMerge {
        fn service(&self) -> MemberService {
            self.inner.service()
        }
        fn apply(
            &self,
            entry: &BranchDiffEntry,
            payload: TypedChangePayload,
            ctx: &MergeCtx,
        ) -> Result<ApplyOutcome> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let report = self.inner.apply(entry, payload, ctx)?;
            if call == self.fail_after {
                return Err(Error::OutcomeUnknown(
                    "injected loss after committed service effect".into(),
                ));
            }
            Ok(report)
        }
    }

    pub(super) fn interrupted_store(
        rt: &TableRuntime,
        fail_after: usize,
    ) -> pool::branch::BranchStore {
        let store = rt.branch_store();
        let registry = store.merge_registry().as_ref().clone();
        let inner = Arc::clone(
            registry
                .applier(MemberService::Table)
                .expect("real table applier"),
        );
        store.with_merge_registry(Arc::new(
            registry.with_applier(InterruptMerge::new(inner, fail_after)),
        ))
    }

    fn assert_source_fenced(
        rt: &TableRuntime,
        id: &BranchId,
        branch: &TableBranchContext,
        tid: TableId,
    ) -> Result<()> {
        assert_eq!(
            rt.branch_store().get_branch(id)?.status,
            BranchStatus::Merging
        );
        assert!(
            rt.engine()
                .put_item_branch(&test_put(tid, "0-behind-cursor", "late"), Some(branch))
                .is_err()
        );
        Ok(())
    }

    type StagedTable = (TableSchema, BranchId, TableBranchContext, MergeBranchReq);

    fn stage_interrupted_table(
        node: &AgentNode,
        table_name: &str,
        branch_name: &str,
        merge_id: &str,
        fail_after: usize,
        page_size: Option<usize>,
    ) -> Result<(StagedTable, Arc<TableRuntime>)> {
        let router = node.table_router().expect("table router");
        let schema = router.create_table(&table_spec_with_stream(table_name))?;
        let rt = router.engine_for_table(schema.id)?;
        let id = BranchId::parse(branch_name)?;
        create_table_branch(&rt, &id, &schema.name, None)?;
        let branch = branch_context(&id);
        for pk in ["a", "b"] {
            rt.engine()
                .put_item_branch(&test_put(schema.id, pk, "branch"), Some(&branch))?;
        }
        let req = test_merge_req(&id, merge_id);
        let injected = interrupted_store(&rt, fail_after);
        let outcome = match page_size {
            Some(sz) => injected.merge_branch_with_page_size(&req, sz).map(|_| ()),
            None => injected.merge_branch(&req).map(|_| ()),
        };
        assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))));
        assert_eq!(cdc_count(&rt, schema.id)?, fail_after);
        Ok(((schema, id, branch, req), rt))
    }

    pub(super) fn run_interrupted_table_merge(
        cfg: AgentConfig,
        fail_after: usize,
        page_size: usize,
    ) -> Result<StagedTable> {
        let node = AgentNode::start(cfg)?;
        assert_eq!(node.microstore_router().shards().len(), 4);
        let ((schema, id, branch, req), rt) = stage_interrupted_table(
            &node,
            "merge_restart",
            "merge-restart-source",
            "merge-restart-id",
            fail_after,
            Some(page_size),
        )?;
        assert_source_fenced(&rt, &id, &branch, schema.id)?;
        let del = DeleteBranchReq {
            branch_id: id.clone(),
        };
        assert!(rt.branch_store().delete_branch(&del).is_err());
        drop(rt);
        node.shutdown()?;
        Ok((schema, id, branch, req))
    }

    pub(super) fn verify_restarted_table_merge(
        cfg: AgentConfig,
        (schema, id, branch, req): &StagedTable,
    ) -> Result<()> {
        let restarted = AgentNode::start(cfg)?;
        let router = restarted.table_router().expect("table router");
        let rt = router.engine_for_table(schema.id)?;
        let bs = rt.branch_store();
        assert_source_fenced(&rt, id, branch, schema.id)?;

        // Same merge ID concurrent invocations serialize; both report the same committed result.
        let (left, right) = std::thread::scope(|scope| {
            let left = scope.spawn(|| bs.merge_branch(req));
            let right = scope.spawn(|| bs.merge_branch(req));
            (left.join().unwrap(), right.join().unwrap())
        });
        let (left, right) = (left?, right?);
        assert_eq!((left.applied, right.applied), (2, 2));
        assert_eq!(left.committed_generation, right.committed_generation);
        assert!(left.committed_generation.is_some());
        assert_eq!(cdc_count(&rt, schema.id)?, 2);
        bs.delete_branch(&DeleteBranchReq {
            branch_id: id.clone(),
        })?;
        {
            let snap = bs.store().snapshot()?;
            assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
            assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
        }
        create_table_branch(&rt, id, &schema.name, None)?;
        assert!(matches!(bs.merge_branch(req), Err(Error::Conflict(_))));
        assert_eq!(bs.get_branch(id)?.overlay_key_count, 0);
        assert_eq!(cdc_count(&rt, schema.id)?, 2);
        drop((bs, rt, router));
        restarted.shutdown()
    }

    pub(super) fn start_replicated_pair(
        dir: &tempfile::TempDir,
    ) -> Result<(AgentNode, AgentNode, AgentConfig)> {
        let mut listeners = bind_ephemeral_listeners(2).into_iter();
        let (p_listener, f_listener) = (listeners.next().unwrap(), listeners.next().unwrap());
        let roles = [
            ("primary", 1, "rack-a", p_listener.addr()),
            ("follower", 2, "rack-b", f_listener.addr()),
        ];
        let mut cfgs = (0..2).map(|i| {
            let (role, replica_id, rack, addr) = roles[i];
            let (peer_role, peer_id, peer_rack, peer_addr) = roles[1 - i];
            let root = dir.path().join(role);
            let mut cfg = k4_agent_cfg(
                &format!("merge-{role}"),
                rack,
                &root.join("data"),
                addr,
                false,
                32,
            );
            let peer_node = format!("merge-{peer_role}");
            attach_repl(
                &mut cfg,
                ReplSpec {
                    role,
                    replica_id,
                    group_id: 27,
                    peer_id,
                    peer_node: &peer_node,
                    peer_rack,
                    peer_addr,
                    root: &root,
                },
            );
            cfg
        });
        let (p_cfg, f_cfg) = (cfgs.next().unwrap(), cfgs.next().unwrap());
        let primary = AgentNode::start_with_listener(p_cfg, p_listener)?;
        let follower = AgentNode::start_with_listener(f_cfg.clone(), f_listener)?;
        for node in [&primary, &follower] {
            assert_eq!(node.microstore_router().shards().len(), 4);
        }
        Ok((primary, follower, f_cfg))
    }

    pub(super) fn replicate_bucket_prefix(
        primary: &AgentNode,
    ) -> Result<(DatasetId, ObjectInfo, ObjectInfo)> {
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
            let req = branch_req(&id, None, BranchScope::Bucket(name.into()));
            client.call(&BranchRpcReq::CreateBranch(req))?;
            let key = BranchSelector {
                branch_name: Some(id.to_string()),
                as_of_ms: None,
            }
            .encode_envelope("key")?;
            objects.put_object_bytes(dataset, &key, body, ObjectCondition::Any, b"")?;
            Ok(id)
        };
        let first = stage("replicated-base", b"before")?;
        let BranchRpcResp::Merge(report) = client.call(&BranchRpcReq::MergeBranch(
            test_merge_req(&first, "bucket-base"),
        ))?
        else {
            panic!("expected bucket merge")
        };
        assert_eq!(report.applied, 1);
        let previous = shard.user_objects().head_object(dataset, "key")?;
        let id = stage("replicated-change", &merge_replay_body())?;
        let objects = shard.user_objects();
        let registry = pool::branch::MergeApplierRegistry::new()
            .with_s3_objects(objects.clone())
            .with_applier(InterruptMerge::new(
                Arc::new(pool::branch::S3MergeApplier::new(objects.clone())),
                1,
            ));
        let store = shard.branch_store().with_merge_registry(Arc::new(registry));
        assert!(matches!(
            store.merge_branch(&test_merge_req(&id, "bucket-prefix")),
            Err(Error::OutcomeUnknown(_))
        ));
        shard.runtime().read_fence()?;
        Ok((dataset, objects.head_object(dataset, "key")?, previous))
    }

    pub(super) fn verify_bucket_prefix(
        router: &pool::MicroStoreRouter,
        dataset: DatasetId,
        expected: &ObjectInfo,
        previous: &ObjectInfo,
    ) -> Result<()> {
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
        assert_eq!(current.content_hash, Some(ChunkId::from_bytes(&bytes)));
        let changes = store.changed_since(Some(&key), 0, None, 4)?;
        assert_eq!(changes.keys.len(), 2);
        let (history, index) = branch_hist_pair_keys(&key, changes.keys[1].generation)?;
        let snap = store.store().snapshot()?;
        assert!(snap.get(&index)?.is_some());
        let raw = snap.get(&history)?.expect("retained preimage");
        assert_eq!(raw[0], OVERLAY_LIVE);
        let filesystem::objects::BranchObjectEntry::LiveReceipt { receipt, .. } =
            filesystem::objects::decode_branch_entry(&raw[1..])?
        else {
            panic!("missing retained object")
        };
        assert_eq!(ObjectReference::Blob(receipt.clone()), previous.reference);
        bytes.clear();
        shard
            .pool()
            .blob()
            .read_range(&receipt, 0, receipt.logical_bytes, &mut bytes)?;
        assert_eq!(bytes, b"before");
        Ok(())
    }

    pub(super) fn stage_replicated_table_merge(
        primary: &AgentNode,
    ) -> Result<(TableId, BranchId, MergeBranchReq, u32)> {
        let ((schema, id, _, req), rt) = stage_interrupted_table(
            primary,
            "replicated_merge",
            "replicated-merge",
            "replicated-merge-id",
            1,
            None,
        )?;
        let tid = schema.id;
        drop(rt);
        let p_router = primary.microstore_router();
        let shard_id = p_router
            .shard_for_key_healthy(&tid.0.to_be_bytes())?
            .shard_id;
        p_router
            .shard_by_id(shard_id)
            .unwrap()
            .runtime()
            .read_fence()?;
        Ok((tid, id, req, shard_id))
    }

    pub(super) fn assert_replicated_merge_pending(
        router: &pool::MicroStoreRouter,
        shard_id: u32,
        id: &BranchId,
        merge_id: &str,
    ) -> Result<()> {
        let shard = router.shard_by_id(shard_id).unwrap();
        let bs = shard.branch_store();
        assert_eq!(bs.get_branch(id)?.status, BranchStatus::Merging);
        assert!(bs.has_merge_id(merge_id)?);
        Ok(())
    }
}

#[test]
fn ac1_table_branch_merge_updates_every_gsi_emits_100_cdc_inserts_and_vector_query_finds_merged_embeddings()
-> Result<()> {
    let tid = TableId(501);
    let (_dir, _owner, rt, schema) = fixtures::open_gsi_table("ac1.img", tid.0, "docs_ac1")?;

    let br_id = BranchId::parse("feat/insert-100")?;
    create_table_branch(&rt, &br_id, "docs_ac1", None)?;
    let br_ctx = fixtures::branch_context(&br_id);

    for i in 0..100i64 {
        let emb = if i == 42 {
            [1.0, 0.0, 0.0, 0.0]
        } else {
            [0.0, 1.0, (i as f32) * 0.001, 0.0]
        };
        let item = fixtures::make_row(&format!("doc-{i:03}"), i, "batch-a", "cat-x", emb);
        rt.engine()
            .put_item_branch(&fixtures::put_req(tid, item), Some(&br_ctx))?;
    }

    // Before merge: main CDC has 0 records.
    assert_eq!(observations::cdc_records(&rt, tid, 200)?.len(), 0);
    let bs = rt.branch_store();

    // AC #5: typed diff has 100 decoded Table keys and ZERO hex keys in JSON.
    let diff = bs.diff_branches(&fixtures::diff_req(&br_id, 200))?;
    assert_eq!(diff.entries.len(), 100);
    assert!(diff.next_cursor.is_none());
    let diff_json = serde_json::to_string(&diff).unwrap();
    assert!(!diff_json.contains("key_hex"));
    assert!(matches!(
        &diff.entries[0].key,
        contracts::branch::DiffKey::Table { table, pk }
            if table == "docs_ac1" && pk.contains_key("pk") && pk.contains_key("sk")
    ));

    // Merge through TableMergeApplier -> TablePort::put_item.
    let report = bs.merge_branch(&test_merge_req(&br_id, "ac1-merge-100"))?;
    assert_eq!(report.applied, 100);
    assert!(report.conflicts.is_empty());
    assert!(report.committed_generation.is_some());

    // Verify CDC emitted 100 Insert records.
    let cdc_after = observations::cdc_records(&rt, tid, 200)?;
    assert_eq!(cdc_after.len(), 100);
    assert!(cdc_after.iter().all(|r| r.kind == CdcEventKind::Insert));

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
    observations::assert_gsi_counts(
        &rt,
        tid,
        &[("gsi_tag", "tag", "batch-a"), ("gsi_cat", "cat", "cat-x")],
        100,
    )?;

    // Verify vector query on `main` finds merged embedding (doc-042) with NO rebuild.
    observations::assert_vector_top_hit(&rt, tid, "vec_idx", vec![1.0, 0.0, 0.0, 0.0], "doc-042")?;
    observations::assert_branch_gsi_merge_contracts(&rt, tid, &schema.name)
}

#[test]
fn ac3_table_three_way_conflict_fail_prefer_main_and_prefer_branch() -> Result<()> {
    let tid = TableId(503);
    let (_dir, _owner, rt, _schema) = fixtures::open_gsi_table("ac3.img", tid.0, "orders_ac3")?;
    let bs = rt.branch_store();
    let tag = |pk| observations::get_row_tag(&rt, tid, pk);

    let put = |pk, tag| {
        fixtures::put_req(
            tid,
            fixtures::make_row(pk, 1, tag, "c", [0.0, 1.0, 0.0, 0.0]),
        )
    };

    // Base state on main: row k1 and row k2.
    for (pk, tag) in [("k1", "base-1"), ("k2", "base-2")] {
        rt.put_item(&put(pk, tag))?;
    }

    let b1 = BranchId::parse("feat/conflict-a")?;
    let b2 = BranchId::parse("feat/conflict-b")?;
    for b in [&b1, &b2] {
        create_table_branch(&rt, b, "orders_ac3", None)?;
    }

    // Concurrent write on main to k1.
    rt.put_item(&put("k1", "main-v2"))?;

    // Branch b1 modifies k1 (conflict) and inserts k3 (clean).
    let ctx1 = fixtures::branch_context(&b1);
    for (pk, tag) in [("k1", "branch-a"), ("k3", "clean-a")] {
        rt.engine().put_item_branch(&put(pk, tag), Some(&ctx1))?;
    }

    let merge = |b, s, id| bs.merge_branch(&fixtures::merge_req(b, s, id));
    // FailOnConflict: reports conflict on k1 and writes NOTHING (k3 must NOT exist on main).
    let fail = merge(&b1, MergeStrategy::FailOnConflict, "ac3-fail")?;
    assert_eq!(fail.conflicts.len(), 1);
    assert_eq!(fail.applied, 0);
    assert!(fail.committed_generation.is_none());
    assert_eq!(tag("k1")?.as_deref(), Some("main-v2"));
    assert_eq!(tag("k3")?, None);

    // PreferMain: skips k1 conflict (keeps main-v2) and applies k3 (clean-a).
    let pref_main = merge(&b1, MergeStrategy::PreferMain, "ac3-prefer-main")?;
    assert_eq!((pref_main.applied, pref_main.skipped), (1, 1));
    assert_eq!(tag("k1")?.as_deref(), Some("main-v2"));
    assert_eq!(tag("k3")?.as_deref(), Some("clean-a"));

    // PreferBranch on b2: overwrites k1 with branch-b.
    let ctx2 = fixtures::branch_context(&b2);
    rt.engine()
        .put_item_branch(&put("k1", "branch-b"), Some(&ctx2))?;
    let pref_branch = merge(&b2, MergeStrategy::PreferBranch, "ac3-prefer-branch")?;
    assert_eq!((pref_branch.applied, pref_branch.skipped), (1, 0));
    assert_eq!(tag("k1")?.as_deref(), Some("branch-b"));
    Ok(())
}

mod scale {
    use super::fixtures::{
        base_table_schema, branch_context, create_table_branch, diff_req, put_req,
        table_runtime_cfg, test_merge_req,
    };
    use contracts::{
        branch::{BranchId, MergePass},
        table::{AttributeValue, KeyScalar, TableId, TableKey},
    };
    use gamja_agent::table_runtime::TableRuntime;
    use model::Result;
    use std::{collections::BTreeMap, sync::Arc, time::Duration};

    #[test]
    fn ac6_delta_reads() -> Result<()> {
        delta_reads(1000)
    }

    #[test]
    #[ignore = "heavy: million-row branch"]
    fn ac6_diff_and_merge_read_cost_scales_with_delta_independent_of_table_size() -> Result<()> {
        delta_reads(1_000_000)
    }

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
            table_runtime_cfg(None),
        )?;
        let schema = base_table_schema(tid.0, "scale_tbl", false);
        rt.create_table(&schema)?;

        // Populate the real row keyspace with the canonical codec in bounded batches.
        // Fixture preparation is deliberately outside the measured production diff/merge path.
        let row = |i: i64, v: &str| {
            let pk = format!("row-{i:06}");
            let item = BTreeMap::from([
                ("pk".into(), AttributeValue::S(pk.clone())),
                ("v".into(), AttributeValue::S(v.into())),
            ]);
            (pk, item)
        };
        for start in (0..total_rows).step_by(256) {
            let mut tx = table::engine::write_tx::TableWriteTx::new(
                store.snapshot()?,
                Arc::clone(rt.engine().slab_port()),
            );
            for i in start..(start + 256).min(total_rows) {
                let (pk, item) = row(i, "base");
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
        create_table_branch(&rt, &br, "scale_tbl", None)?;
        let ctx = branch_context(&br);
        for i in 0..changed_rows {
            rt.engine()
                .put_item_branch(&put_req(tid, row(i, "changed").1), Some(&ctx))?;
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
        let (page, diff_stats) = bs.diff_branches_with_stats(&diff_req(&br, 100))?;
        assert_eq!(page.entries.len(), changed_rows as usize);

        let request = test_merge_req(&br, "ac6-merge");
        // Check stops just before lifecycle locks. Apply reaches its first
        // lease check just after revalidation, before writing the source fence.
        // Measure that interval independently of the row and index work below.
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

    fn delta_reads(rows: i64) -> Result<()> {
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
}

#[test]
fn table_merge_restart_after_mid_page_and_last_effect_keeps_exact_cdc_and_source_fence()
-> Result<()> {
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
        let staged = recovery::run_interrupted_table_merge(cfg.clone(), fail_after, page_size)?;
        recovery::verify_restarted_table_merge(cfg, &staged)?;
    }
    Ok(())
}

#[test]
fn table_merge_checkpoint_and_cdc_and_bucket_receipts_survive_primary_loss_and_follower_restart()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (primary, follower, mut f_cfg) = recovery::start_replicated_pair(&dir)?;
    let (dataset, expected, previous) = recovery::replicate_bucket_prefix(&primary)?;
    recovery::verify_bucket_prefix(&follower.microstore_router(), dataset, &expected, &previous)?;
    let (tid, id, req, shard_id) = recovery::stage_replicated_table_merge(&primary)?;
    recovery::assert_replicated_merge_pending(
        &follower.microstore_router(),
        shard_id,
        &id,
        "replicated-merge-id",
    )?;
    primary.shutdown()?;
    follower.shutdown()?;
    f_cfg.network.rpc_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let restarted = AgentNode::start(f_cfg)?;
    let stores = restarted.microstore_router();
    recovery::verify_bucket_prefix(&stores, dataset, &expected, &previous)?;
    recovery::assert_replicated_merge_pending(&stores, shard_id, &id, "replicated-merge-id")?;
    let tables = restarted
        .table_router()
        .expect("reopened follower table router");
    let rt = tables.engine_for_table(tid)?;
    assert_eq!(observations::cdc_count(&rt, tid)?, 1);
    assert!(
        rt.branch_store().merge_branch(&req).is_err(),
        "follower may not execute a pending merge"
    );
    drop((rt, tables, stores));
    restarted.shutdown()
}
