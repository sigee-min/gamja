use crate::engine::TableEngine;
use branch::{
    codec::encode_branch_ref,
    keys::{HIST_GEN_MARKER, HIST_GEN_MARKER_VALUE, branch_meta_key, branch_pin_key},
};
use contracts::{
    branch::{
        BranchFrameFormat, BranchFrameFormatSource, BranchId, BranchRef, BranchScope, BranchStatus,
    },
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
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

pub fn open_store(path: &Path) -> Arc<Store> {
    let group = if path.exists() {
        Group::open(&[path.to_path_buf()]).expect("reopen image")
    } else {
        Group::create_image(path, 32 << 20).expect("create image")
    };
    Arc::new(Store::new(group, Limits::default()).expect("open store"))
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
    let stamp_marker = store
        .snapshot()
        .ok()
        .and_then(|snap| branch::should_stamp_ready_marker(&snap).ok())
        .unwrap_or(false);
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
            tx.put(
                &branch_meta_key(&bid),
                &encode_branch_ref(&meta, BranchFrameFormat::Gjbr02)?,
            )?;
            tx.put(
                &branch_pin_key(base_generation, &bid),
                &base_generation.to_be_bytes(),
            )?;
            if stamp_marker {
                tx.put(HIST_GEN_MARKER, &HIST_GEN_MARKER_VALUE)?;
            }
            Ok(())
        })
        .expect("create branch meta");
    bid
}

// ---------------------------------------------------------------------------
// Wave 18C — Reusable K=4 Multi-Shard + Failover + Zero-Residual Test Harness
// ---------------------------------------------------------------------------

/// Constitutional default multi-shard count (`Law 4`: `K >= 4`).
pub const DEFAULT_TEST_SHARD_COUNT: usize = 4;

/// Open a real embedded `BlockTransport` + `SlabFabric` (zero sidecars) with inspectable `CasIndex`.
pub fn open_test_slab_fabric(root: &Path, tag: &str) -> Result<Arc<replication::slab::SlabFabric>> {
    let tx = Arc::new(replication::slab::BlockTransport::new());
    for i in 1..=3u8 {
        tx.open_or_format_disk(
            contracts::replication::ReplicaId([i; 16]),
            root.join(format!("{tag}-disk-{i}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            format!("{tag}-disk-{i}"),
        )?;
    }
    let make_target = |id: u8| placement::replication::ReplicaTarget {
        replica: contracts::replication::ReplicaId([id; 16]),
        pool: format!("{id:032x}"),
        node: format!("node-{id}"),
        zone: Some(format!("z-{id}")),
        rack: Some(format!("r-{id}")),
        backing_devices: vec![format!("nvme-{id}")],
        capacity_bytes: 10 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: placement::MediaClass::Nvme,
        tier_role: placement::TierRole::Hot,
        labels: Default::default(),
        primary_affinity: 1,
        draining: false,
        unhealthy: false,
    };
    let meta_container = volume::block_container::BlockContainer::format_file(
        root.join(format!("{tag}-meta.img")),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        volume::block_container::BlockContainerFormat {
            pool_id: [1; 16],
            replica_id: [1; 16],
            disk_id: format!("{tag}-meta"),
            slab_slot_bytes: None,
        },
    )?;
    let mut cfg =
        replication::slab::SlabConfig::new(vec![make_target(1), make_target(2), make_target(3)]);
    cfg.meta_ring = Some(Arc::clone(
        meta_container.ring_wal(volume::block_container::RingLane::MetaWal),
    ));
    cfg.cache_budget_bytes = 0;
    Ok(Arc::new(replication::slab::SlabFabric::new(
        cfg,
        tx as Arc<dyn replication::slab::ShardTransport>,
    )?))
}

/// Shard-scoped Primary/Follower `KvDurabilityPort` for multi-shard failover parity tests.
pub struct ReplicatedTableKvBridge {
    is_primary: std::sync::atomic::AtomicBool,
    primary_store: Arc<Store>,
    follower_store: Arc<Store>,
}

impl ReplicatedTableKvBridge {
    pub fn primary(primary_store: Arc<Store>, follower_store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            is_primary: std::sync::atomic::AtomicBool::new(true),
            primary_store,
            follower_store,
        })
    }

    pub fn follower(primary_store: Arc<Store>, follower_store: Arc<Store>) -> Arc<Self> {
        Arc::new(Self {
            is_primary: std::sync::atomic::AtomicBool::new(false),
            primary_store,
            follower_store,
        })
    }

    fn apply_encoded(store: &Store, encoded_ops: &[u8]) -> Result<Option<u64>> {
        let decoded = contracts::storage::decode_tkv1_ops(
            encoded_ops,
            &contracts::storage::Tkv1Limits::default(),
            |_| true,
        )?;
        let mut guards = Vec::new();
        let mut ops = Vec::with_capacity(decoded.len());
        for op in &decoded {
            match op {
                contracts::storage::KvBatchOp::Put(k, v) => ops.push(volume::KvOp::Put(k, v)),
                contracts::storage::KvBatchOp::Delete(k) => ops.push(volume::KvOp::Delete(k)),
                contracts::storage::KvBatchOp::AssertAbsent(k) => {
                    guards.push(volume::KvGuard::Absent(k));
                }
                contracts::storage::KvBatchOp::AssertEq(k, v) => {
                    guards.push(volume::KvGuard::Equal(k, v));
                }
            }
        }
        store.commit_kv_ops_checked_with_generation(&guards, &ops, Duration::from_secs(5))
    }
}

impl crate::engine::KvDurabilityPort for ReplicatedTableKvBridge {
    fn before_write(&self, _scope_id: u64) -> Result<()> {
        if !self.is_primary.load(std::sync::atomic::Ordering::Acquire) {
            return Err(model::Error::Conflict(
                "follower shard is write-fenced".into(),
            ));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        self.commit_kv_ops_with_generation(scope_id, encoded_ops)
            .map(|_| true)
    }

    fn commit_kv_ops_with_generation(
        &self,
        _scope_id: u64,
        encoded_ops: &[u8],
    ) -> Result<Option<u64>> {
        if !self.is_primary.load(std::sync::atomic::Ordering::Acquire) {
            return Err(model::Error::Conflict(
                "follower shard is write-fenced".into(),
            ));
        }
        let generation = Self::apply_encoded(&self.primary_store, encoded_ops)?;
        Self::apply_encoded(&self.follower_store, encoded_ops)?;
        generation
            .map(Some)
            .ok_or_else(|| model::Error::Conflict("failed replicated KV precondition".into()))
    }
}

/// Reusable `K = DEFAULT_TEST_SHARD_COUNT` (`4`) multi-shard `TableEngine` cluster fixture
/// with Primary/Follower replication, process restart, and real `SlabFabric` / `CasIndex`.
pub struct K4TableCluster {
    _dir: tempfile::TempDir,
    pub primary_paths: Vec<std::path::PathBuf>,
    pub follower_paths: Vec<std::path::PathBuf>,
    pub primary_stores: Vec<Arc<Store>>,
    pub follower_stores: Vec<Arc<Store>>,
    pub primary_engines: Vec<TableEngine>,
    pub follower_engines: Vec<TableEngine>,
    pub slab: Arc<replication::slab::SlabFabric>,
}

struct OpenedK4Shards {
    primary_stores: Vec<Arc<Store>>,
    follower_stores: Vec<Arc<Store>>,
    primary_engines: Vec<TableEngine>,
    follower_engines: Vec<TableEngine>,
}

impl K4TableCluster {
    pub fn new(tag: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let slab = open_test_slab_fabric(dir.path(), tag)?;
        let mut primary_paths = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
        let mut follower_paths = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
        for s in 0..DEFAULT_TEST_SHARD_COUNT {
            primary_paths.push(dir.path().join(format!("{tag}-primary-s{s}.img")));
            follower_paths.push(dir.path().join(format!("{tag}-follower-s{s}.img")));
        }
        let opened = Self::open_shards(&primary_paths, &follower_paths, &slab);
        Ok(Self {
            _dir: dir,
            primary_paths,
            follower_paths,
            primary_stores: opened.primary_stores,
            follower_stores: opened.follower_stores,
            primary_engines: opened.primary_engines,
            follower_engines: opened.follower_engines,
            slab,
        })
    }

    fn open_shards(
        primary_paths: &[std::path::PathBuf],
        follower_paths: &[std::path::PathBuf],
        slab: &Arc<replication::slab::SlabFabric>,
    ) -> OpenedK4Shards {
        let mut p_stores = Vec::with_capacity(primary_paths.len());
        let mut f_stores = Vec::with_capacity(follower_paths.len());
        let mut p_engines = Vec::with_capacity(primary_paths.len());
        let mut f_engines = Vec::with_capacity(follower_paths.len());
        for (p_path, f_path) in primary_paths.iter().zip(follower_paths.iter()) {
            let p_store = open_store(p_path);
            let f_store = open_store(f_path);
            let p_bridge =
                ReplicatedTableKvBridge::primary(Arc::clone(&p_store), Arc::clone(&f_store));
            let f_bridge =
                ReplicatedTableKvBridge::follower(Arc::clone(&p_store), Arc::clone(&f_store));
            let slab_port = Arc::clone(slab) as Arc<dyn contracts::slab::SlabPort>;
            let fmt = BranchFrameFormatSource::new_gjbr02();
            p_engines.push(TableEngine::with_bridge(
                Arc::clone(&p_store),
                p_bridge,
                Arc::clone(&slab_port),
                fmt.clone(),
            ));
            f_engines.push(TableEngine::with_bridge(
                Arc::clone(&f_store),
                f_bridge,
                slab_port,
                fmt,
            ));
            p_stores.push(p_store);
            f_stores.push(f_store);
        }
        OpenedK4Shards {
            primary_stores: p_stores,
            follower_stores: f_stores,
            primary_engines: p_engines,
            follower_engines: f_engines,
        }
    }

    pub fn shard_count(&self) -> usize {
        self.primary_engines.len()
    }

    pub fn shard_for_pk(&self, pk: &str) -> usize {
        let h = blake3::hash(pk.as_bytes());
        (h.as_bytes()[0] as usize) % self.shard_count()
    }

    /// Reopen all Primary and Follower `Store`s & `TableEngine`s from persisted disk images.
    pub fn restart(&mut self) {
        self.primary_engines.clear();
        self.follower_engines.clear();
        self.primary_stores.clear();
        self.follower_stores.clear();
        let opened = Self::open_shards(&self.primary_paths, &self.follower_paths, &self.slab);
        self.primary_stores = opened.primary_stores;
        self.follower_stores = opened.follower_stores;
        self.primary_engines = opened.primary_engines;
        self.follower_engines = opened.follower_engines;
    }
}

/// Count live extents across all tracked slabs in `SlabFabric::cas_index()`.
pub fn slab_live_extent_count(slab: &replication::slab::SlabFabric) -> u64 {
    let cas = slab.cas_index();
    slab.directory()
        .list_slab_ids(None, usize::MAX)
        .into_iter()
        .filter_map(|id| cas.slab_live_extents(id))
        .sum()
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
