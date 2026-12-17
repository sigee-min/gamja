use crate::engine::TableEngine;
use branch::{
    codec::encode_branch_ref,
    keys::{HIST_GEN_MARKER, HIST_GEN_MARKER_VALUE, branch_meta_key},
};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus},
    table::{
        AttributeType, AttributeValue, DeleteItemReq, DistanceMetric, FusionStrategy, GetItemReq,
        HybridQueryReq, Item, KeyAttribute, KeyScalar, KeySchema, LocalSecondaryIndex,
        MultiVectorIndexSpec, PayloadFieldType, PayloadIndexSpec, Projection,
        ProvisionedThroughput, PutItemReq, QuantizationKind, ReturnValues, ScanReq,
        SparseIndexSpec, SparseMetric, SparseTokenizerMode, TableBranchContext, TableId, TableKey,
        TablePort, TableSchema, TtlSpec, VectorIndexSpec, VectorQueryReq,
    },
};
use model::Result;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

mod k4;
pub use k4::*;

impl K4TableCluster {
    pub fn primary_paths(&self) -> &[std::path::PathBuf] {
        &self.handles.config().primary_paths
    }

    pub fn into_directory(mut self) -> Result<tempfile::TempDir> {
        self.handles.stop()?;
        Ok(self._owned_dir.unwrap())
    }
    /// Rebind stores and engines to the current roles within this process.
    /// Process recovery uses `open_at` after the previous slab has released its disk locks.
    pub fn restart(&mut self) {
        self.handles.restart(|_| {}).unwrap();
    }
}

pub fn temp_store(name: &str, size_bytes: u64) -> Result<(tempfile::TempDir, Arc<Store>)> {
    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join(name), size_bytes)?;
    Ok((dir, Arc::new(Store::new(group, Limits::default())?)))
}

pub fn temp_engine(name: &str) -> Result<(tempfile::TempDir, Arc<Store>, TableEngine)> {
    let (dir, store) = temp_store(name, 32 << 20)?;
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    Ok((dir, store, engine))
}

pub fn simple_schema(id: TableId, name: &str, pk_name: &str, with_sk: bool) -> TableSchema {
    TableSchema {
        id,
        name: name.to_owned(),
        ownership: contracts::table::TableOwnership::User,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: pk_name.to_owned(),
                kind: AttributeType::String,
            },
            sort_key: with_sk.then(|| KeyAttribute {
                name: "sk".to_owned(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

pub fn full_schema(
    id: TableId,
    name: &str,
    quant: QuantizationKind,
    dim: u16,
    nlist: u16,
) -> TableSchema {
    let mut s = simple_schema(id, name, "pk", true);
    // A full schema fixture can be installed on multiple replicas of the same table.
    s.incarnation = contracts::table::allocate_table_incarnation();
    s.lsis = vec![
        LocalSecondaryIndex {
            name: "by-ts".into(),
            sort_key: KeyAttribute {
                name: "ts".into(),
                kind: AttributeType::Number,
            },
            projection: Projection::All,
        },
        LocalSecondaryIndex {
            name: "by-tag".into(),
            sort_key: KeyAttribute {
                name: "tag".into(),
                kind: AttributeType::String,
            },
            projection: Projection::Include(vec!["title".into()]),
        },
    ];
    s.vector_indexes = vec![VectorIndexSpec {
        name: "vec-idx".into(),
        vector_attr: "emb".into(),
        dimension: dim,
        metric: DistanceMetric::Cosine,
        quantization: quant,
        nlist,
    }];
    s.ttl = Some(TtlSpec {
        attr_name: "expires_at".into(),
        enabled: true,
    });
    s
}

pub fn hybrid_schema(id: TableId, name: &str) -> TableSchema {
    let mut s = simple_schema(id, name, "pk", true);
    s.vector_indexes = vec![VectorIndexSpec {
        name: "dense_idx".into(),
        vector_attr: "emb".into(),
        dimension: 4,
        metric: DistanceMetric::Cosine,
        quantization: QuantizationKind::RaBitQ4,
        nlist: 4,
    }];
    s.sparse_indexes = vec![
        SparseIndexSpec {
            name: "bm25_idx".into(),
            attribute: "body".into(),
            metric: SparseMetric::Bm25 {
                k1_millis: 1200,
                b_millis: 750,
            },
            tokenizer: SparseTokenizerMode::UnicodeWordCjk2Gram,
        },
        SparseIndexSpec {
            name: "splade_idx".into(),
            attribute: "sv".into(),
            metric: SparseMetric::DotProduct,
            tokenizer: SparseTokenizerMode::PreTokenizedSparse,
        },
    ];
    s.payload_indexes = vec![
        PayloadIndexSpec {
            name: "p_cat".into(),
            attribute: "category".into(),
            field_type: PayloadFieldType::Keyword,
        },
        PayloadIndexSpec {
            name: "p_price".into(),
            attribute: "price".into(),
            field_type: PayloadFieldType::Numeric,
        },
        PayloadIndexSpec {
            name: "p_active".into(),
            attribute: "active".into(),
            field_type: PayloadFieldType::Bool,
        },
        PayloadIndexSpec {
            name: "p_tags".into(),
            attribute: "tags".into(),
            field_type: PayloadFieldType::TagSet,
        },
    ];
    s.multi_vector_indexes = vec![
        MultiVectorIndexSpec {
            name: "mv_f32".into(),
            attribute: "mv_exact".into(),
            dimensions: 4,
            metric: DistanceMetric::Dot,
            compression: QuantizationKind::Float32,
        },
        MultiVectorIndexSpec {
            name: "mv_rq4".into(),
            attribute: "mv_quant".into(),
            dimensions: 8,
            metric: DistanceMetric::Dot,
            compression: QuantizationKind::RaBitQ4,
        },
    ];
    s
}

pub fn tkey(pk: &str, sk: Option<i64>) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: sk.map(|n| KeyScalar::Number(n.to_string())),
    }
}

pub fn make_item(
    pk: &str,
    sk: i64,
    ts: i64,
    tag: &str,
    title: &str,
    expires_at: Option<u64>,
    vec: Option<Vec<f32>>,
) -> Item {
    let mut item = BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("ts".into(), AttributeValue::N(ts.to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("title".into(), AttributeValue::S(title.into())),
    ]);
    if let Some(ttl) = expires_at {
        item.insert("expires_at".into(), AttributeValue::N(ttl.to_string()));
    }
    if let Some(v) = vec {
        item.insert("emb".into(), AttributeValue::V(v));
    }
    item
}

#[allow(clippy::too_many_arguments)]
pub fn make_hybrid_item(
    pk: &str,
    sk: i64,
    emb: [f32; 4],
    body: &str,
    sv: Vec<(u32, f32)>,
    category: &str,
    price: i64,
    active: bool,
    tags: &[&str],
) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("emb".into(), AttributeValue::V(emb.to_vec())),
        ("body".into(), AttributeValue::S(body.into())),
        ("sv".into(), AttributeValue::SparseVector(sv)),
        ("category".into(), AttributeValue::S(category.into())),
        ("price".into(), AttributeValue::N(price.to_string())),
        ("active".into(), AttributeValue::Bool(active)),
        (
            "tags".into(),
            AttributeValue::Ss(tags.iter().map(|s| (*s).to_owned()).collect()),
        ),
        (
            "mv_exact".into(),
            AttributeValue::MultiVector(vec![emb.to_vec(), vec![0.0, 1.0, 0.0, 0.0]]),
        ),
        (
            "mv_quant".into(),
            AttributeValue::MultiVector(vec![
                vec![emb[0], emb[1], emb[2], emb[3], 0.0, 0.0, 0.0, 0.0],
                vec![0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0],
            ]),
        ),
    ])
}

pub(crate) fn split_hybrid_item(pk: &str, sk: i64, value: u8) -> Item {
    let mut item = make_hybrid_item(
        pk,
        sk,
        [1., (sk - 1) as f32 * 0.1, 0., 0.],
        "gamja hybrid split document rust storage",
        vec![(1, 1.)],
        "docs",
        42,
        true,
        &["split", pk],
    );
    item.extend(make_item(
        pk,
        sk,
        42,
        "tag",
        "title",
        Some(9_999_999_999),
        None,
    ));
    item.insert("blob".into(), AttributeValue::B(vec![value; 24 * 1024]));
    item
}

pub fn unit_vec(seed: u64, dim: usize) -> Vec<f32> {
    let mut s = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut v: Vec<f32> = (0..dim)
        .map(|_| {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (((s >> 32) as u32) as f32 / u32::MAX as f32) * 2.0 - 1.0
        })
        .collect();
    let inv = 1.0 / v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    v.iter_mut().for_each(|x| *x *= inv);
    v
}

pub fn mixed_unit_vec(a: &[f32], b: &[f32], wa: f32, wb: f32) -> Vec<f32> {
    let mut v: Vec<f32> = a.iter().zip(b).map(|(&x, &y)| x * wa + y * wb).collect();
    let inv = 1.0 / v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    v.iter_mut().for_each(|x| *x *= inv);
    v
}

pub fn put(engine: &TableEngine, table_id: TableId, item: Item) -> Result<()> {
    engine.put_item(&PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

pub fn get(
    engine: &TableEngine,
    table_id: TableId,
    key: TableKey,
    consistent_read: bool,
) -> Result<Option<Item>> {
    Ok(engine
        .get_item(&GetItemReq {
            table_id,
            key,
            consistent_read,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item)
}

pub fn del(engine: &TableEngine, table_id: TableId, key: TableKey) -> Result<()> {
    engine.delete_item(&DeleteItemReq {
        table_id,
        key,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

pub fn scan_req(table_id: TableId, limit: usize) -> ScanReq {
    ScanReq {
        table_id,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit,
        exclusive_start_key: None,
    }
}

pub fn vec_req(
    table_id: TableId,
    index_name: &str,
    vector: Vec<f32>,
    top_k: usize,
) -> VectorQueryReq {
    VectorQueryReq {
        table_id,
        index_name: index_name.into(),
        partition_key: None,
        vector,
        top_k,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    }
}

pub fn hybrid_req(table_id: TableId, top_k: usize) -> HybridQueryReq {
    HybridQueryReq {
        table_id,
        dense_index: None,
        dense_vector: None,
        sparse_index: None,
        sparse_vector: None,
        text_query: None,
        fusion: FusionStrategy::Rrf { k: 60 },
        payload_filter: None,
        top_k,
        nprobe: None,
        ef_search: None,
        consistent_read: false,
        include_item: true,
        explain: true,
    }
}

pub fn branch_ctx(branch: &str, as_of_ms: Option<u64>) -> TableBranchContext {
    TableBranchContext {
        branch_name: Some(branch.to_owned()),
        as_of_ms,
    }
}

pub fn create_branch_meta(
    store: &Store,
    name: &str,
    parent: Option<&str>,
    table_name: &str,
    base_gen: Option<u64>,
    now_ms: u64,
) -> BranchId {
    let bid = BranchId::parse(name).expect("valid branch id");
    let parent_branch = parent.map(|p| BranchId::parse(p).expect("valid parent id"));
    let snap = store.snapshot().expect("branch fixture snapshot");
    let stamp_marker = branch::should_stamp_ready_marker(&snap).expect("history readiness");
    let initialize_children = branch::view::initialize_child_index(&snap).expect("child readiness");
    drop(snap);
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            let base_generation = base_gen.unwrap_or_else(|| tx.generation());
            let meta = BranchRef {
                branch_id: bid.clone(),
                parent_branch: parent_branch.clone(),
                scope: BranchScope::Table(table_name.to_owned()),
                base_generation,
                base_timestamp_ms: now_ms,
                created_at_ms: now_ms,
                overlay_key_count: 0,
                status: BranchStatus::Active,
                owner: None,
            };
            tx.put(&branch_meta_key(&bid), &encode_branch_ref(&meta)?)?;
            tx.put(
                &contracts::branch_cow::pins::key(
                    base_generation,
                    contracts::branch_cow::pins::HistoryPinScope::Global,
                    contracts::branch_cow::pins::HistoryPinKind::Branch,
                    &bid,
                ),
                &[],
            )?;
            tx.put(
                &contracts::branch_cow::pins::owner_key(
                    base_generation,
                    contracts::branch_cow::pins::HistoryPinKind::Branch,
                    &bid,
                ),
                &contracts::branch_cow::pins::encode_scopes(true, &[]),
            )?;
            if initialize_children {
                tx.put(branch::view::CHILD_READY, &[])?;
            }
            if let Some(edge) = branch::view::child_edge(&meta)
                && let Some(parent) = &meta.parent_branch
            {
                let parent_state = tx
                    .get(&branch::keys::branch_state_key(parent))?
                    .as_deref()
                    .map(branch::State::decode)
                    .transpose()?
                    .unwrap_or_default();
                let state = branch::State {
                    base_target_overlay_gen: parent_state.last_overlay_gen,
                    ..Default::default()
                };
                tx.put(&branch::keys::branch_state_key(&bid), &state.encode())?;
                tx.put(&edge, &[])?;
            }
            if stamp_marker {
                tx.put(HIST_GEN_MARKER, &HIST_GEN_MARKER_VALUE)?;
            }
            Ok(())
        })
        .expect("create branch meta");
    bid
}

/// Exact Zero-Residual storage assertion (`Law 4`):
/// proves `0` orphaned table/index/CDC/2PC/TTL/branch KV keys across all `K = 4` `Store` shards
/// AND `0` leaked live bytes/extents in `SlabFabric::cas_index()`.
pub fn assert_zero_residual_storage(
    stores: &[Arc<Store>],
    table_ids: &[TableId],
    slab: &replication::slab::SlabFabric,
) -> Result<()> {
    assert!(
        stores.len() >= DEFAULT_TEST_SHARD_COUNT,
        "Law 4 requires shard_count >= {DEFAULT_TEST_SHARD_COUNT}, got {}",
        stores.len()
    );
    for (shard_idx, store) in stores.iter().enumerate() {
        let snap = store.snapshot()?;
        for &tid in table_ids {
            let pfx = crate::keys::table_prefix(tid)?;
            let mut remaining = 0usize;
            crate::engine::store_io::scan_snapshot_prefix(&snap, &pfx, None, true, |_, _| {
                remaining += 1;
                Ok(true)
            })?;
            assert_eq!(
                remaining, 0,
                "shard {shard_idx} leaked {remaining} KV keys under table_prefix({tid:?})"
            );
        }
        let mut br_remaining = 0usize;
        crate::engine::store_io::scan_snapshot_prefix(&snap, b"\x82br/", None, true, |_, _| {
            br_remaining += 1;
            Ok(true)
        })?;
        assert_eq!(
            br_remaining, 0,
            "shard {shard_idx} leaked {br_remaining} branch KV keys"
        );
    }
    let live_bytes = slab.cas_index().live_bytes();
    let live_extents = slab_live_extent_count(slab);
    assert_eq!(
        live_bytes, 0,
        "SlabFabric CasIndex leaked {live_bytes} live bytes"
    );
    assert_eq!(
        live_extents, 0,
        "SlabFabric CasIndex leaked {live_extents} live extents"
    );
    Ok(())
}

/// Primary -> Follower failover parity assertion (`Law 4`):
/// verifies Follower write-fencing (`Error::Conflict`) on all `K = 4` shards, exact read parity
/// between Primary and Follower, and survival after Primary shutdown + Follower restart.
pub fn assert_primary_to_follower_failover_parity(
    cluster: &mut K4TableCluster,
    tid: TableId,
    expected_keys_per_shard: &[Vec<TableKey>],
) -> Result<()> {
    assert_eq!(cluster.shard_count(), DEFAULT_TEST_SHARD_COUNT);
    assert_eq!(expected_keys_per_shard.len(), DEFAULT_TEST_SHARD_COUNT);

    // 1. Follower write-fencing MUST reject writes on EVERY shard 0..4.
    for s in 0..DEFAULT_TEST_SHARD_COUNT {
        let fenced = put(
            &cluster.follower_engines[s],
            tid,
            make_item("fenced-pk", 1, 1, "t", "blocked", None, None),
        );
        assert!(
            matches!(fenced, Err(model::Error::Conflict(_))),
            "follower shard {s} must reject direct writes with Conflict, got {fenced:?}"
        );
    }

    // 2. Capture Primary items and assert exact pre-restart parity on Follower.
    let mut expected_items: Vec<Vec<(TableKey, Item)>> =
        Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
    for (s, keys) in expected_keys_per_shard.iter().enumerate() {
        let mut shard_expected = Vec::with_capacity(keys.len());
        for k in keys {
            let p_item = get(&cluster.primary_engines[s], tid, k.clone(), true)?
                .unwrap_or_else(|| panic!("primary shard {s} missing key {k:?}"));
            let f_item = get(&cluster.follower_engines[s], tid, k.clone(), true)?
                .unwrap_or_else(|| panic!("follower shard {s} missing replicated key {k:?}"));
            assert_eq!(
                f_item, p_item,
                "follower shard {s} diverged from primary on key {k:?}"
            );
            shard_expected.push((k.clone(), p_item));
        }
        expected_items.push(shard_expected);
    }

    // 3. Simulate Primary loss + Follower process restart from disk and verify read parity.
    cluster.restart();
    for (s, shard_expected) in expected_items.iter().enumerate() {
        for (k, expected) in shard_expected {
            let f_after = get(&cluster.follower_engines[s], tid, k.clone(), true)?
                .unwrap_or_else(|| panic!("restarted follower shard {s} lost key {k:?}"));
            assert_eq!(
                &f_after, expected,
                "restarted follower shard {s} value mismatch on key {k:?}"
            );
        }
    }
    Ok(())
}

/// Record only successful applications. Local writes accept ordinary mutations
/// only. Conditional commits must go through the replicated fixture.
pub enum CommitTarget {
    Local(Arc<Store>),
    Replica(Arc<ReplicatedTableKvBridge>),
}

pub struct RecordingBridge {
    target: CommitTarget,
    pub calls: contracts::test_support::LocalDurability,
    pub commits: parking_lot::Mutex<Vec<(TableId, Vec<u8>)>>,
}

impl RecordingBridge {
    pub fn new(target: CommitTarget) -> Arc<Self> {
        Arc::new(Self {
            target,
            calls: Default::default(),
            commits: Default::default(),
        })
    }
    pub fn reset(&self) {
        self.calls.reset();
        self.commits.lock().clear();
    }
    pub fn fence(&self) {
        self.calls
            .before
            .arm(|| Err(model::Error::OutcomeUnknown("bridge fenced".into())));
        self.calls
            .commit
            .arm(|| Err(model::Error::OutcomeUnknown("quorum unavailable".into())));
    }
    pub fn counts(&self) -> (usize, usize, usize) {
        (
            self.calls.writes.count(),
            self.commits.lock().len(),
            self.calls.approvals.count(),
        )
    }
}

impl contracts::storage::KvDurabilityPort for RecordingBridge {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.calls.before_write(scope)
    }

    fn commit_kv_ops(&self, scope: u64, buf: &[u8]) -> Result<bool> {
        use contracts::storage::{KvBatchOp, Tkv1Limits, decode_tkv1_ops};
        self.calls.commit.check()?;
        match &self.target {
            CommitTarget::Local(store) => {
                assert_eq!(&buf[..4], b"TKV1");
                let ops = decode_tkv1_ops(buf, &Tkv1Limits::default(), |_| true)?;
                store.transaction_wait(Duration::from_secs(5), |tx| {
                    for op in &ops {
                        match op {
                            KvBatchOp::Put(k, v) => tx.put(k, v)?,
                            KvBatchOp::Delete(k) => tx.delete(k)?,
                            _ => panic!("unexpected conditional operation in local batch"),
                        }
                    }
                    Ok(())
                })?;
            }
            CommitTarget::Replica(replica) => assert!(replica.commit_kv_ops(scope, buf)?),
        }
        self.commits.lock().push((TableId(scope), buf.to_vec()));
        Ok(true)
    }
    fn commit_conditional_kv_ops(
        &self,
        scope: u64,
        buf: &[u8],
    ) -> Result<contracts::storage::KvCommitStatus> {
        use contracts::storage::KvCommitStatus;
        match self.target {
            CommitTarget::Local(_) => Ok(KvCommitStatus::Unbridged),
            CommitTarget::Replica(_) => {
                self.commit_kv_ops(scope, buf)?;
                Ok(KvCommitStatus::Committed)
            }
        }
    }
    fn after_commit(&self, scope: u64, generation: u64) -> Result<()> {
        self.calls.after_commit(scope, generation)
    }
}
