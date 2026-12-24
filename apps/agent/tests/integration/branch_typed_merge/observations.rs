use super::fixtures::{branch_context, create_table_branch, make_row};
use contracts::{
    branch::BranchId,
    replication::ReplicaGroupId,
    table::{
        AttributeValue, BranchGsiData, BranchGsiOp, BranchGsiPin, BranchGsiReply, BranchGsiRequest,
        GetItemReq, Item, KeyCondition, KeyScalar, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, PollCdcReq, QueryReq, StreamConsumerPort, TableBranchContext, TableId,
        TableKey, TablePort, TableSchema, TableStreamRecord, VectorQueryReq, VectorSearchPort,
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
            expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S(key_val.into()))]),
        },
        filter: None,
        selection: Default::default(),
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
    fn delta_page(&self, group: ReplicaGroupId, query: &QueryReq, limit: usize) -> BranchGsiData {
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
    fn branch_directory(&self, _: &TableEngine, _: TableId) -> Result<PartitionDirectorySnapshot> {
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
        let mut stale_cursor = first_cursor.expect("must have at least one continuation cursor");
        if let Some(KeyScalar::Binary(bytes)) = &mut stale_cursor.sk {
            bytes[0] ^= 0xff;
        }
        let bad_cursor = TableKey {
            pk: KeyScalar::String("batch-a".into()),
            sk: Some(KeyScalar::Number("1".into())),
        };
        for (cursor, is_conflict) in [(stale_cursor, true), (bad_cursor, false)] {
            let req = index_eq_query(tid, "gsi_tag", "tag", "batch-a", 2, forward, Some(cursor));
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

fn assert_gsi_lookahead_rejections(rt: &TableRuntime, tid: TableId, fx: &GsiFixture) -> Result<()> {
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
            .with_gsi_resolver(owner.with_override(Some((*other_group, entries.to_vec(), false))));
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
