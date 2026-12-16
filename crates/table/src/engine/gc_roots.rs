//! `contracts::slab::ExtentRootVisitor` implementation for `crates/table` (Tables, Vector/Sparse
//! cold tiering manifests, Auto-RAG metadata, and COW branch table overlays/history).

use crate::engine::{
    codec::{
        ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, cold_manifest::visit_nested, decode_slab_row_ptrs,
        row_is_expired,
    },
    store_io::scan_snapshot_prefix,
};
use crate::keys::{ColdManifestKind, is_stored_row};
use branch::keys as bkeys;
use contracts::{
    auto_rag::{AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX},
    slab::{
        ExtentPtr, ExtentRootDomain, ExtentRootSink, ExtentRootVisitor, SlabPort, TracedExtentRoot,
    },
    table::TABLE_KEY_PREFIX,
};
use model::Result;
use std::sync::Arc;
use volume::{Snapshot, Store};

/// Unified [`ExtentRootVisitor`] tracing 100% of live `SlabPort` [`ExtentPtr`]s owned by
/// `TableEngine` (base rows, Auto-RAG records, cold vector/sparse manifests, and branch overlays).
pub struct TableExtentRootVisitor {
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
}

impl TableExtentRootVisitor {
    pub fn new(store: Arc<Store>, slab: Arc<dyn SlabPort>) -> Self {
        Self { store, slab }
    }
}

impl ExtentRootVisitor for TableExtentRootVisitor {
    fn domain(&self) -> ExtentRootDomain {
        ExtentRootDomain::Table
    }

    fn visit_extent_roots(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> Result<()> {
        if store_id.is_some_and(|wanted| self.store.id() != wanted) {
            return Ok(());
        }
        let snap = self.store.snapshot()?;
        visit_table_snapshot_extents(&snap, self.slab.as_ref(), sink)
    }
}

/// Trace all live `TableEngine` & `Auto-RAG` `SlabPort` [`ExtentPtr`]s directly from `snap`.
pub fn visit_table_snapshot_extents(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    branch::require_ordered_history(snap)?;
    // 1. Live `\x82tbl/` entries (spilled rows, vector/sparse blobs, and cold manifests).
    scan_snapshot_prefix(snap, TABLE_KEY_PREFIX, None, true, |key, val| {
        emit_table_value_extents(key, val, slab, sink)?;
        Ok(true)
    })?;

    // 2. Live Auto-RAG slab-spilled index and DLQ entries.
    for prefix in [AUTO_RAG_IDX_PREFIX, AUTO_RAG_DLQ_PREFIX] {
        scan_snapshot_prefix(snap, prefix, None, true, |_, val| {
            emit_tagged_slab_ptrs(val, sink)?;
            Ok(true)
        })?;
    }

    // 3. Branch overlays (`\x82br/`), base history (`\x82branch_hi2/`), and overlay history (`\x82branch_oh2/`).
    scan_snapshot_prefix(snap, bkeys::OVERLAY, None, true, |key, val| {
        let (_, uk) = bkeys::decode_branch_overlay_key(key)?;
        if is_table_or_rag_key(uk)
            && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
        {
            emit_table_value_extents(uk, raw, slab, sink)?;
        }
        Ok(true)
    })?;

    for sub in [TABLE_KEY_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_DLQ_PREFIX] {
        let pfx = bkeys::history_namespace(sub);
        scan_snapshot_prefix(snap, &pfx, None, true, |key, val| {
            let (uk, _) = bkeys::decode_branch_hist_key(key)?;
            if is_table_or_rag_key(&uk)
                && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
            {
                emit_table_value_extents(&uk, raw, slab, sink)?;
            }
            Ok(true)
        })?;
    }

    scan_snapshot_prefix(snap, bkeys::OHIST, None, true, |key, val| {
        let (_, uk, _) = bkeys::decode_branch_ohist_key(key)?;
        if is_table_or_rag_key(&uk)
            && let bkeys::OverlayHistoryEntry::Live(raw) = bkeys::decode_overlay_history_value(val)?
        {
            emit_table_value_extents(&uk, raw, slab, sink)?;
        }
        Ok(true)
    })?;

    Ok(())
}

fn is_table_or_rag_key(key: &[u8]) -> bool {
    key.starts_with(TABLE_KEY_PREFIX)
        || key.starts_with(AUTO_RAG_IDX_PREFIX)
        || key.starts_with(AUTO_RAG_DLQ_PREFIX)
}

fn emit_tagged_slab_ptrs(raw: &[u8], sink: &mut dyn ExtentRootSink) -> Result<()> {
    if matches!(
        raw.first().copied(),
        Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI)
    ) && let Ok(ptrs) = decode_slab_row_ptrs(raw)
    {
        for ptr in ptrs {
            emit_table_ptr(sink, ptr)?;
        }
    }
    Ok(())
}

fn emit_table_value_extents(
    user_key: &[u8],
    raw: &[u8],
    slab: &dyn SlabPort,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    if is_stored_row(user_key)
        && (contracts::slab::acquisition::row::owned(raw) || row_is_expired(raw))
    {
        for ptr in decode_slab_row_ptrs(raw)? {
            emit_table_ptr(sink, ptr)?;
        }
        return Ok(());
    }
    let Some(kind) = ColdManifestKind::from_key(user_key) else {
        return emit_tagged_slab_ptrs(raw, sink);
    };
    let source = decode_slab_row_ptrs(raw)?;
    for &ptr in &source {
        emit_table_ptr(sink, ptr)?;
    }
    visit_nested(kind, raw, &source, slab, |ptr| emit_table_ptr(sink, ptr))
}

fn emit_table_ptr(sink: &mut dyn ExtentRootSink, ptr: ExtentPtr) -> Result<()> {
    sink.visit_extent(TracedExtentRoot {
        domain: ExtentRootDomain::Table,
        ptr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{
        TableEngine, codec::SLAB_SPILL_THRESHOLD_BYTES, hybrid::codec::ColdSparseManifest,
        vector_tiering::ColdVectorManifest,
    };
    use crate::{
        keys,
        test_support::{
            K4TableCluster, ReplicatedTableKvBridge, assert_zero_residual_storage, tkey,
        },
    };
    use contracts::test_support::MemSlab;
    use contracts::{
        branch::BranchId,
        slab::StagedExtents,
        storage::{KvBatchOp, KvDurabilityPort, encode_tkv1_ops},
        table::{
            AttributeType, AttributeValue, KeyAttribute, KeySchema, ProvisionedThroughput,
            PutItemReq, ReturnValues, TableId, TableOwnership, TablePort, TableSchema,
        },
    };
    use std::collections::{BTreeMap, BTreeSet};
    use volume::{Limits, device::Group};

    fn spill(ptrs: &[ExtentPtr]) -> Result<Vec<u8>> {
        let mut raw = if ptrs.len() == 1 {
            vec![ROW_TAG_SLAB]
        } else {
            let mut raw = vec![ROW_TAG_SLAB_MULTI];
            raw.extend_from_slice(&(ptrs.len() as u16).to_be_bytes());
            raw
        };
        for ptr in ptrs {
            ptr.encode_into(&mut raw)?;
        }
        Ok(raw)
    }

    #[test]
    fn only_manifest_keys_read_spills_and_manifest_failures_abort_tracing() -> Result<()> {
        let slab = MemSlab::tracing_reads();
        let child = slab.put(b"bucket")?;
        let manifest = ColdSparseManifest {
            manifest_epoch: 1,
            buckets: BTreeMap::from([(1, vec![child])]),
        }
        .encode()?;
        let (a, b) = manifest.split_at(manifest.len() / 2);
        let outer = [slab.put(a)?, slab.put(b)?];
        let raw = spill(&outer)?;
        let tid = TableId(1);
        let key = keys::sparse_cold_meta_key(tid, 1)?;
        let mut near = key.clone();
        near.push(b'0');
        let trace = |key: &[u8], value: &[u8]| -> Result<Vec<ExtentPtr>> {
            let mut roots = Vec::new();
            emit_table_value_extents(key, value, &slab, &mut |root: TracedExtentRoot| {
                roots.push(root.ptr);
                Ok(())
            })?;
            Ok(roots)
        };
        for ordinary in [
            keys::row_key(tid, &tkey("row", None))?,
            keys::cdc_key(tid, 1)?,
            near,
        ] {
            assert_eq!(trace(&ordinary, &raw)?, outer);
            assert!(trace(&ordinary, &manifest)?.is_empty());
        }
        assert!(slab.read_trace().lock().is_empty());
        assert_eq!(trace(&key, &manifest)?, [child]);
        assert_eq!(trace(&key, &raw)?, [outer[0], outer[1], child]);
        assert_eq!(*slab.read_trace().lock(), outer);
        assert!(trace(&keys::spfresh_cold_meta_key(tid, 1)?, &manifest).is_err());
        assert!(trace(&key, &[ROW_TAG_SLAB_MULTI]).is_err());
        slab.release(&outer[0])?;
        assert!(matches!(trace(&key, &raw), Err(model::Error::NotFound)));
        slab.release(&outer[1])?;
        slab.release(&child)?;
        assert_eq!(slab.live_refcounts(), 0);
        Ok(())
    }

    #[test]
    fn unreadable_manifest_preserves_owner_until_promoted_retry() -> Result<()> {
        let mut cluster = K4TableCluster::new("missing-manifest")?;
        let tid = TableId(84);
        let key = keys::sparse_cold_meta_key(tid, 1)?;
        let mut fixtures = Vec::new();
        for (s, engine) in cluster.primary_engines.iter().enumerate() {
            engine.create_table(&crate::test_support::simple_schema(
                tid, "manifest", "id", false,
            ))?;
            let children = vec![
                cluster.slab.put(&[s as u8, 1])?,
                cluster.slab.put(&[s as u8, 2])?,
            ];
            let manifest = ColdSparseManifest {
                manifest_epoch: 1,
                buckets: BTreeMap::from([(1, vec![children[0]]), (2, vec![children[1]])]),
            }
            .encode()?;
            let outer = cluster.slab.put(&manifest)?;
            let raw = spill(&[outer])?;
            let bridge = ReplicatedTableKvBridge::primary(
                cluster.primary_stores[s].clone(),
                cluster.follower_stores[s].clone(),
            );
            bridge.before_write(tid.0)?;
            assert!(bridge.commit_kv_ops(
                tid.0,
                &encode_tkv1_ops([KvBatchOp::Put(&key, &raw)].into_iter(), 0)?
            )?);
            fixtures.push(RootFixture {
                entries: vec![(key.clone(), raw)],
                roots: std::iter::once(outer).chain(children).collect(),
            });
        }
        for promote in [false, true] {
            if promote {
                cluster.promote();
            }
            for (s, fixture) in fixtures.iter().enumerate() {
                let p = &cluster.primary_stores[s];
                let f = &cluster.follower_stores[s];
                let missing = Arc::new(MemSlab::tracing_reads());
                let bad = TableEngine::with_bridge(
                    p.clone(),
                    ReplicatedTableKvBridge::primary(p.clone(), f.clone()),
                    missing.clone(),
                );
                assert!(matches!(
                    visit_table_snapshot_extents(
                        &p.snapshot()?,
                        missing.as_ref(),
                        &mut |_: TracedExtentRoot| Ok(())
                    ),
                    Err(model::Error::NotFound)
                ));
                missing.read_trace().lock().clear();
                assert!(matches!(bad.delete_table(tid), Err(model::Error::NotFound)));
                assert!(missing.read_trace().lock().contains(&fixture.roots[0]));
                for store in [p, f] {
                    fixture.check(store, cluster.slab.as_ref())?;
                }
                if promote {
                    cluster.primary_engines[s].delete_table(tid)?;
                }
            }
        }
        cluster.restart();
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
        }
        Ok(())
    }

    struct RootFixture {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
        roots: Vec<ExtentPtr>,
    }

    impl RootFixture {
        fn write(cluster: &K4TableCluster, shard: usize, tid: TableId) -> Result<Self> {
            use crate::engine::vector_tiering::ColdListExtent;
            let mut staged = StagedExtents::new(cluster.slab.clone());
            let row = spill(&[staged.put(b"first")?, staged.put(b"second")?])?;
            let cdc = spill(&[staged.put(b"change")?])?;
            let dense = ColdVectorManifest {
                manifest_epoch: 1,
                lists: BTreeMap::from([(
                    1,
                    ColdListExtent {
                        posting_ptr: staged.put(b"posting")?,
                        raw_chunk_vecs: 1,
                        raw_ptrs: vec![staged.put(b"vector")?],
                    },
                )]),
            }
            .encode()?;
            let sparse = ColdSparseManifest {
                manifest_epoch: 1,
                buckets: BTreeMap::from([(1, vec![staged.put(b"bucket")?])]),
            }
            .encode()?;
            let branch = BranchId::parse("feature")?;
            let entries = vec![
                (keys::row_key(tid, &tkey("row", None))?, row),
                (
                    bkeys::HIST_GEN_MARKER.to_vec(),
                    bkeys::HIST_GEN_MARKER_VALUE.to_vec(),
                ),
                (
                    bkeys::branch_hist_gen_key(2, &keys::cdc_key(tid, 1)?)?,
                    bkeys::HistoryChangeKind::Delete.encode().to_vec(),
                ),
                (
                    bkeys::branch_hist_key(&keys::cdc_key(tid, 1)?, 2)?,
                    bkeys::encode_live_value(&cdc)?,
                ),
                (
                    bkeys::branch_overlay_key(&branch, &keys::spfresh_cold_meta_key(tid, 1)?)?,
                    bkeys::encode_live_value(&dense)?,
                ),
                (
                    bkeys::branch_ohist_key(&branch, &keys::sparse_cold_meta_key(tid, 1)?, 2)?,
                    bkeys::encode_live_value(&spill(&[staged.put(&sparse)?])?)?,
                ),
            ];
            let ops = encode_tkv1_ops(entries.iter().map(|(k, v)| KvBatchOp::Put(k, v)), 0)?;
            let primary = cluster.primary_stores[shard].clone();
            let follower = cluster.follower_stores[shard].clone();
            let fenced = ReplicatedTableKvBridge::follower(primary.clone(), follower.clone());
            assert!(matches!(
                fenced.before_write(tid.0),
                Err(model::Error::Conflict(_))
            ));
            let bridge = ReplicatedTableKvBridge::primary(primary, follower);
            bridge.before_write(tid.0)?;
            assert!(bridge.commit_kv_ops(tid.0, &ops)?);
            Ok(Self {
                entries,
                roots: staged.disarm_after_kv_commit(),
            })
        }

        fn check(&self, store: &Store, slab: &dyn SlabPort) -> Result<()> {
            let snap = store.snapshot()?;
            for (key, value) in &self.entries {
                assert_eq!(snap.get(key)?.unwrap().as_ref(), value.as_slice());
            }
            let mut expected = self.roots.clone();
            visit_table_snapshot_extents(&snap, slab, &mut |root: TracedExtentRoot| {
                let index = expected
                    .iter()
                    .position(|p| *p == root.ptr)
                    .expect("unexpected root");
                expected.swap_remove(index);
                Ok(())
            })?;
            assert!(expected.is_empty());
            Ok(())
        }

        fn remove(self, cluster: &K4TableCluster, shard: usize, tid: TableId) -> Result<()> {
            let primary = cluster.primary_stores[shard].clone();
            let follower = cluster.follower_stores[shard].clone();
            let bridge = ReplicatedTableKvBridge::primary(follower.clone(), primary.clone());
            let ops = encode_tkv1_ops(self.entries.iter().map(|(k, _)| KvBatchOp::Delete(k)), 0)?;
            bridge.before_write(tid.0)?;
            assert!(bridge.commit_kv_ops(tid.0, &ops)?);
            for (key, _) in self.entries {
                assert!(primary.get(&key)?.is_none() && follower.get(&key)?.is_none());
            }
            for ptr in self.roots {
                cluster.slab.release(&ptr)?;
            }
            Ok(())
        }
    }

    #[test]
    fn direct_and_branch_roots_survive_k4_restart_and_follower_takeover() -> Result<()> {
        let mut cluster = K4TableCluster::new("gc-roots")?;
        let tid = TableId(1);
        let fixtures = (0..cluster.shard_count())
            .map(|s| RootFixture::write(&cluster, s, tid))
            .collect::<Result<Vec<_>>>()?;
        for (fixture, store) in fixtures.iter().zip(&cluster.primary_stores) {
            fixture.check(store, cluster.slab.as_ref())?;
        }
        cluster.restart();
        for (s, fixture) in fixtures.into_iter().enumerate() {
            fixture.check(&cluster.primary_stores[s], cluster.slab.as_ref())?;
            fixture.check(&cluster.follower_stores[s], cluster.slab.as_ref())?;
            fixture.remove(&cluster, s, tid)?;
        }
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[tid], &cluster.slab)?;
        }
        Ok(())
    }

    #[test]
    fn table_extent_root_visitor_traces_spilled_rows_and_staged_extents_rollback_leaks_zero() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("tbl-gc.img");
        let store = Arc::new(
            Store::new(
                Group::create_image(&img, 32 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap(),
        );
        let slab = Arc::new(MemSlab::tracing_reads());
        let engine = TableEngine::new(Arc::clone(&store), Arc::clone(&slab) as Arc<dyn SlabPort>);

        let schema = TableSchema {
            id: TableId(1),
            name: "docs".into(),
            ownership: TableOwnership::default(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            vector_indexes: Vec::new(),
            sparse_indexes: Vec::new(),
            payload_indexes: Vec::new(),
            multi_vector_indexes: Vec::new(),
            ttl: None,
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        };
        engine.create_table(&schema).unwrap();

        // 1. Put a spilled row (> SLAB_SPILL_THRESHOLD_BYTES) and verify `TableExtentRootVisitor` traces it.
        let mut item = BTreeMap::new();
        item.insert("pk".into(), AttributeValue::S("big-1".into()));
        item.insert(
            "blob".into(),
            AttributeValue::S("A".repeat(SLAB_SPILL_THRESHOLD_BYTES + 4096)),
        );
        engine
            .put_item(&PutItemReq {
                table_id: TableId(1),
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .unwrap();
        assert!(slab.live_refcounts() >= 1);

        let visitor =
            TableExtentRootVisitor::new(Arc::clone(&store), Arc::clone(&slab) as Arc<dyn SlabPort>);
        assert_eq!(visitor.domain(), ExtentRootDomain::Table);
        slab.read_trace().lock().clear();
        let mut traced = BTreeSet::new();
        visitor
            .visit_extent_roots(Some(store.id()), &mut |root: TracedExtentRoot| {
                assert_eq!(root.domain, ExtentRootDomain::Table);
                traced.insert(root.ptr.byte_offset);
                Ok(())
            })
            .unwrap();
        assert_eq!(traced, slab.live_offsets());
        assert!(slab.read_trace().lock().is_empty());

        // 2. Dropping an armed `StagedExtents` without `disarm_after_kv_commit` leaks 0 extents.
        let before = slab.live_refcounts();
        {
            let mut staged = StagedExtents::new(Arc::clone(&slab) as Arc<dyn SlabPort>);
            let ptr = slab.put(b"staged-uncommitted-payload").unwrap();
            staged.track(ptr);
            assert_eq!(slab.live_refcounts(), before + 1);
        }
        assert_eq!(slab.live_refcounts(), before);
    }

    fn insert_index_roots(store: &Store, slab: &MemSlab, range: std::ops::Range<usize>) {
        let rows: Vec<_> = range
            .map(|i| {
                let key = [AUTO_RAG_IDX_PREFIX, &i.to_be_bytes()].concat();
                let ptr = slab.put(&i.to_be_bytes()).unwrap();
                let mut value = vec![ROW_TAG_SLAB];
                ptr.encode_into(&mut value).unwrap();
                (key, value)
            })
            .collect();
        let ops: Vec<_> = rows.iter().map(|(k, v)| volume::KvOp::Put(k, v)).collect();
        store
            .commit_kv_ops(&ops, std::time::Duration::from_secs(5))
            .unwrap();
    }

    #[test]
    fn snapshot_roots_visit_exact_and_partial_pages_once_and_stop_on_sink_error() {
        use volume::tree::MAX_SCAN;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(
            Group::create_image(dir.path().join("pages.img"), 32 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap();
        let slab = MemSlab::tracing_reads();
        let mut start = 0;
        for end in [0, MAX_SCAN, 2 * MAX_SCAN, 2 * MAX_SCAN + 1] {
            if start < end {
                insert_index_roots(&store, &slab, start..end);
            }
            let mut offsets = Vec::new();
            visit_table_snapshot_extents(
                &store.snapshot().unwrap(),
                &slab,
                &mut |root: TracedExtentRoot| {
                    offsets.push(root.ptr.byte_offset);
                    Ok(())
                },
            )
            .unwrap();
            assert_eq!(offsets, slab.live_offsets().into_iter().collect::<Vec<_>>());
            start = end;
        }

        let mut visits = 0;
        let result = visit_table_snapshot_extents(
            &store.snapshot().unwrap(),
            &slab,
            &mut |_: TracedExtentRoot| {
                visits += 1;
                if visits == MAX_SCAN + 1 {
                    return Err(model::Error::corruption("sink stopped"));
                }
                Ok(())
            },
        );
        assert!(matches!(result, Err(model::Error::Corruption(msg)) if msg == "sink stopped"));
        assert_eq!(visits, MAX_SCAN + 1);
    }

    #[test]
    fn snapshot_roots_propagate_scan_budget_failure_before_emission() {
        let dir = tempfile::tempdir().unwrap();
        let limits = Limits {
            max_result_bytes: 1024,
            ..Limits::default()
        };
        let store = Store::new(
            Group::create_image(dir.path().join("budget.img"), 32 << 20).unwrap(),
            limits,
        )
        .unwrap();
        let slab = MemSlab::tracing_reads();
        insert_index_roots(&store, &slab, 0..volume::tree::MAX_SCAN);
        let result = visit_table_snapshot_extents(
            &store.snapshot().unwrap(),
            &slab,
            &mut |_: TracedExtentRoot| panic!("failed scan emitted a root"),
        );
        assert!(matches!(result, Err(model::Error::ResourceExhausted(_))));
    }

    #[test]
    fn branch_gc_scans_abort_on_malformed_keys_and_preserve_valid_and_unrelated_entries()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(Store::new(
            Group::create_image(dir.path().join("branch-gc-corrupt.img"), 32 << 20)?,
            Limits::default(),
        )?);
        let slab = Arc::new(MemSlab::tracing_reads());
        let tid = TableId(17);
        let branch = BranchId::parse("feature")?;

        let ptr_id = |p: ExtentPtr| (p.slab_id.0, p.byte_offset, p.content_id.0);
        let p_overlay = slab.put(b"tbl-overlay-row")?;
        let p_hist_tbl = slab.put(b"tbl-hist-row")?;
        let p_hist_idx = slab.put(b"rag-hist-idx")?;
        let p_hist_dlq = slab.put(b"rag-hist-dlq")?;
        let p_ohist = slab.put(b"tbl-ohist-row")?;
        let unreferenced = slab.put(b"unreferenced-candidate-for-sweep")?;
        let expected_ptrs = [p_overlay, p_hist_tbl, p_hist_idx, p_hist_dlq, p_ohist];
        let expected_live: BTreeSet<_> = expected_ptrs.into_iter().map(ptr_id).collect();

        let row_val = |ptr| spill(&[ptr]);
        let entries = vec![
            (
                bkeys::HIST_GEN_MARKER.to_vec(),
                bkeys::HIST_GEN_MARKER_VALUE.to_vec(),
            ),
            (
                bkeys::branch_overlay_key(&branch, &keys::row_key(tid, &tkey("ov", None))?)?,
                bkeys::encode_live_value(&row_val(p_overlay)?)?,
            ),
            (
                bkeys::branch_hist_key(&keys::row_key(tid, &tkey("hi", None))?, 2)?,
                bkeys::encode_live_value(&row_val(p_hist_tbl)?)?,
            ),
            (
                bkeys::branch_hist_key(&[AUTO_RAG_IDX_PREFIX, b"doc1"].concat(), 2)?,
                bkeys::encode_live_value(&row_val(p_hist_idx)?)?,
            ),
            (
                bkeys::branch_hist_key(&[AUTO_RAG_DLQ_PREFIX, b"dlq1"].concat(), 2)?,
                bkeys::encode_live_value(&row_val(p_hist_dlq)?)?,
            ),
            (
                bkeys::branch_ohist_key(&branch, &keys::row_key(tid, &tkey("oh", None))?, 2)?,
                bkeys::encode_live_value(&row_val(p_ohist)?)?,
            ),
            // Valid unrelated keys under every branch prefix must decode cleanly and be ignored.
            (
                bkeys::branch_overlay_key(&branch, b"unrelated/overlay")?,
                bkeys::encode_live_value(b"not-a-table-row")?,
            ),
            (
                bkeys::branch_hist_key(b"unrelated/hist", 2)?,
                bkeys::encode_live_value(b"not-a-table-row")?,
            ),
            (
                bkeys::branch_ohist_key(&branch, b"unrelated/ohist", 2)?,
                bkeys::encode_live_value(b"not-a-table-row")?,
            ),
        ];
        let ops: Vec<_> = entries
            .iter()
            .map(|(k, v)| volume::KvOp::Put(k, v))
            .collect();
        store.commit_kv_ops(&ops, std::time::Duration::from_secs(5))?;

        let visitor =
            TableExtentRootVisitor::new(Arc::clone(&store), Arc::clone(&slab) as Arc<dyn SlabPort>);
        let trace_all = || -> Result<BTreeSet<(u64, u32, [u8; 32])>> {
            let mut traced = BTreeSet::new();
            visitor.visit_extent_roots(Some(store.id()), &mut |root: TracedExtentRoot| {
                assert_eq!(root.domain, ExtentRootDomain::Table);
                traced.insert(ptr_id(root.ptr));
                Ok(())
            })?;
            Ok(traced)
        };
        assert_eq!(trace_all()?, expected_live);

        let malformed_cases: [(&str, Vec<u8>, Vec<u8>); 6] = [
            (
                "overlay missing delimiter",
                [bkeys::OVERLAY, b"no-nul-delim"].concat(),
                bkeys::encode_live_value(b"x")?,
            ),
            (
                "table history invalid escape",
                [
                    bkeys::history_namespace(TABLE_KEY_PREFIX),
                    b"bad\0\x01".to_vec(),
                ]
                .concat(),
                bkeys::encode_live_value(&row_val(p_hist_tbl)?)?,
            ),
            (
                "auto-rag idx history missing terminator",
                [
                    bkeys::history_namespace(AUTO_RAG_IDX_PREFIX),
                    b"short".to_vec(),
                ]
                .concat(),
                bkeys::encode_live_value(&row_val(p_hist_idx)?)?,
            ),
            (
                "auto-rag dlq history missing terminator",
                [
                    bkeys::history_namespace(AUTO_RAG_DLQ_PREFIX),
                    b"short".to_vec(),
                ]
                .concat(),
                bkeys::encode_tombstone().to_vec(),
            ),
            (
                "overlay history missing branch delimiter",
                [bkeys::OHIST, b"no-branch-delim"].concat(),
                bkeys::encode_live_value(b"x")?,
            ),
            (
                "overlay history invalid suffix with absent marker",
                [bkeys::OHIST, b"feature\0truncated"].concat(),
                bkeys::encode_absent().to_vec(),
            ),
        ];

        let live_before = slab.live_refcounts();
        for (label, bad_key, bad_val) in malformed_cases {
            store.commit_kv_ops(
                &[volume::KvOp::Put(&bad_key, &bad_val)],
                std::time::Duration::from_secs(5),
            )?;

            // Both direct scan and visitor must abort with Corruption, preventing any sweep.
            assert!(
                matches!(
                    visit_table_snapshot_extents(
                        &store.snapshot()?,
                        slab.as_ref(),
                        &mut |_| Ok(())
                    ),
                    Err(model::Error::Corruption(_))
                ),
                "{label}: visit_table_snapshot_extents must abort with Corruption"
            );
            let mut swept = false;
            match trace_all() {
                Ok(live) => {
                    if !live.contains(&ptr_id(unreferenced)) {
                        slab.release(&unreferenced)?;
                        swept = true;
                    }
                }
                Err(model::Error::Corruption(_)) => {}
                Err(other) => panic!("{label}: expected Corruption, got {other:?}"),
            }
            assert!(!swept, "{label}: sweep must not run on incomplete trace");
            assert_eq!(slab.live_refcounts(), live_before);

            store.commit_kv_ops(
                &[volume::KvOp::Delete(&bad_key)],
                std::time::Duration::from_secs(5),
            )?;
        }

        // After removing malformed keys, valid roots and unrelated keys behave identically.
        let traced = trace_all()?;
        assert_eq!(traced, expected_live);
        assert!(!traced.contains(&ptr_id(unreferenced)));
        slab.release(&unreferenced)?;
        for ptr in expected_ptrs {
            slab.release(&ptr)?;
        }
        assert_eq!(slab.live_refcounts(), 0);
        Ok(())
    }
}
