//! Wave 18C (`K = 4`) multi-shard `gamja-agent` integration harness & E2E tests (`Item 18-9`):
//! - Reusable `K4AgentNode` & `K4ReplicatedAgentPair` defaulting to `DEFAULT_TEST_SHARD_COUNT = 4`
//! - `assert_zero_residual_storage`: verifies `0` orphaned user/table/branch/quota/blob KV keys
//!   across all `K = 4` `MicroStoreShard` `volume::Store` instances AND `0` live `CasIndex`
//!   bytes & extents in `AgentNode::slab_fabric()`
//! - `assert_primary_to_follower_failover_parity`: verifies Primary -> Follower replication,
//!   uniform Follower write-fencing (`Error::Conflict`), Primary shutdown + Follower restart,
//!   and post-failover read parity across all `K = 4` shards.

pub(crate) use super::replicated_pair::{
    DEFAULT_TEST_SHARD_COUNT, K4ReplicatedAgentPair, assert_zero_residual_kv,
    assert_zero_residual_storage,
};
use super::{replicated_pair::k4_agent_cfg, test_pki};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, OnlineGcRequest},
    branch::{BranchId, BranchScope, BranchSelector, CreateBranchReq, DeleteBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind as ContainerKind},
    ops::{QuotaRule, TenantQuota},
    slab::SlabPort,
    storage::{KvBatchOp, encode_tkv1_ops},
    table::{
        AttributeType, AttributeValue, GetItemReq, KeyAttribute, KeyScalar, KeySchema,
        LocalSecondaryIndex, Projection, ProvisionedThroughput, PutItemReq, ReturnValues, TableKey,
        TableOwnership, TablePort, TableSpec, TtlSpec,
    },
};
use gamja_agent::AgentNode;
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

/// Canonical agent KV prefixes expected to reach `0` after object/branch/dataset retirement + GC.
pub(crate) const AGENT_ZERO_RESIDUAL_PREFIXES: &[&[u8]] = &[
    b"\x80pool/blob/v1/m",
    b"\x80pool/blob/v1/n",
    b"\x82br/",
    b"\x82ops/quota/ds_bytes/",
];

/// Reusable single-node `K = 4` `AgentNode` fixture supporting process restart on identical data.
pub(crate) struct K4AgentNode {
    _dir: tempfile::TempDir,
    node_id: String,
    data_dir: PathBuf,
    node: Option<AgentNode>,
}

impl K4AgentNode {
    pub(crate) fn start(tag: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let data_dir = dir.path().join("data");
        let cfg = k4_agent_cfg(
            tag,
            "rack-a",
            &data_dir,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        );
        let node = AgentNode::start(cfg)?;
        assert_eq!(
            node.microstore_router().shards().len(),
            DEFAULT_TEST_SHARD_COUNT
        );
        Ok(Self {
            _dir: dir,
            node_id: tag.to_owned(),
            data_dir,
            node: Some(node),
        })
    }

    pub(crate) fn node(&self) -> &AgentNode {
        self.node.as_ref().expect("K4AgentNode is running")
    }

    /// Cleanly shut down and restart the `K = 4` `AgentNode` on the same persisted storage directory.
    pub(crate) fn restart(&mut self) -> Result<()> {
        if let Some(node) = self.node.take() {
            node.shutdown()?;
        }
        let cfg = k4_agent_cfg(
            &self.node_id,
            "rack-a",
            &self.data_dir,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        );
        let restarted = AgentNode::start(cfg)?;
        assert_eq!(
            restarted.microstore_router().shards().len(),
            DEFAULT_TEST_SHARD_COUNT
        );
        self.node = Some(restarted);
        Ok(())
    }

    /// Deterministically allocate one bucket on every `MicroStoreShard` `0..K`.
    pub(crate) fn bucket_on_every_shard(
        &self,
        prefix: &str,
    ) -> Result<BTreeMap<u32, (String, DatasetId, u64)>> {
        allocate_bucket_on_every_shard(self.node(), prefix)
    }

    pub(crate) fn shutdown(mut self) -> Result<()> {
        if let Some(node) = self.node.take() {
            node.shutdown()?;
        }
        Ok(())
    }
}

#[test]
fn analyze_capacity_rpc_reports_exact_totals_with_multiple_manifest_runs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "capacity-manifest-runs",
        "rack-a",
        dir.path(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    // Provision sparse images with room for the fixture's CoW metadata.
    let limits = volume::Limits::default();
    let profile = volume::StoreRuntimeProfile::from_limits(&limits);
    let disks = cfg.storage.resolve_microstore_disks(&cfg.datasets.devices);
    drop(pool::MicroStoreRouter::open_with_image_capacity(
        cfg.storage.build_microstore_config(limits, profile),
        disks,
        512 << 20,
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?);
    let node = AgentNode::start(cfg)?;
    assert_eq!(
        node.microstore_router().shards().len(),
        DEFAULT_TEST_SHARD_COUNT
    );
    let admin = test_pki().admin(node.rpc_addr())?;
    let shard = node.microstore_router().primary_shard();
    let blob = shard.pool().blob();
    // Feed the owning Blob port with tiny unique payloads. This crosses two
    // aggregation run boundaries without a large physical data fixture.
    const UNIQUE: u64 = 8_193;
    let dataset = DatasetId(7);
    let batch_size = pool::blob::MAX_ATOMIC_BLOBS;
    for start in (1..=UNIQUE).step_by(batch_size) {
        let end = (start + batch_size as u64 - 1).min(UNIQUE);
        let bytes: Vec<_> = (start..=end).map(u64::to_be_bytes).collect();
        let refs: Vec<_> = bytes.iter().map(|bytes| bytes.as_slice()).collect();
        blob.prepare_stats_fixture_batch(dataset, &refs)?;
    }
    let stats = admin.analyze_capacity()?;
    assert_eq!(stats.unique_chunks, UNIQUE);
    assert_eq!(stats.manifest_references, UNIQUE);
    assert_eq!(stats.unique_logical_bytes, UNIQUE * 8);
    assert_eq!(stats.stored_payload_bytes, UNIQUE * 8);
    assert_eq!(stats.referenced_logical_bytes, UNIQUE * 8);
    node.shutdown()
}

fn allocate_bucket_on_every_shard(
    node: &AgentNode,
    prefix: &str,
) -> Result<BTreeMap<u32, (String, DatasetId, u64)>> {
    let router = node.microstore_router();
    let cat = test_pki().catalog(node.rpc_addr())?;
    let mut chosen = BTreeMap::new();
    let mut extras = Vec::new();
    for i in 0..128u32 {
        let name = format!("{prefix}-{i}");
        let created = cat.create(Create {
            kind: ContainerKind::Bucket,
            name: name.clone(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let ds = DatasetId(created.dataset);
        let shard_id = router.shard_for_dataset_healthy(ds)?.shard_id;
        if let std::collections::btree_map::Entry::Vacant(e) = chosen.entry(shard_id) {
            e.insert((name, ds, created.revision));
            if chosen.len() == DEFAULT_TEST_SHARD_COUNT {
                break;
            }
        } else {
            extras.push((name, created.revision));
        }
    }
    // Delete unneeded probe buckets so caller owns an exact 1-per-shard set.
    for (name, rev) in extras {
        cat.delete(ContainerKind::Bucket, &name, rev)?;
    }
    let _ = node.retire_pending_datasets(256)?;
    assert_eq!(
        chosen.len(),
        DEFAULT_TEST_SHARD_COUNT,
        "must allocate one bucket on every shard 0..{DEFAULT_TEST_SHARD_COUNT}"
    );
    Ok(chosen)
}

/// Expected per-shard replicated state verified across Primary -> Follower failover and Follower restart.
pub(crate) struct ExpectedAgentShardState {
    pub(crate) shard_id: u32,
    pub(crate) dataset: DatasetId,
    pub(crate) object_key: String,
    pub(crate) object_bytes: Vec<u8>,
    pub(crate) kv_key: Vec<u8>,
    pub(crate) kv_val: Vec<u8>,
}

/// Primary -> Follower failover parity assertion (`Law 4`):
/// verifies Follower write-fencing on all `K = 4` shards, live replication parity,
/// Primary shutdown + Follower restart survival, and exact post-failover read parity.
pub(crate) fn assert_primary_to_follower_failover_parity(
    pair: &mut K4ReplicatedAgentPair,
    expected: &[ExpectedAgentShardState],
) -> Result<()> {
    assert_eq!(expected.len(), DEFAULT_TEST_SHARD_COUNT);
    let p_router = pair.primary().microstore_router();
    let f_router = pair.follower().microstore_router();

    // 1. Follower write-fencing MUST reject writes on EVERY shard 0..4.
    for s in expected {
        let f_shard = f_router.shard_by_id(s.shard_id).expect("follower shard");
        assert!(
            matches!(
                f_shard.user_objects().put_object_bytes(
                    s.dataset,
                    "fenced-write.bin",
                    b"blocked",
                    ObjectCondition::Missing,
                    b"",
                ),
                Err(Error::Conflict(_))
            ),
            "follower shard {} must fence direct Object writes",
            s.shard_id
        );
        let mut denied_key = b"\x82ops/ilm/cold/".to_vec();
        denied_key.extend_from_slice(format!("fenced-{}", s.shard_id).as_bytes());
        let encoded = encode_tkv1_ops([KvBatchOp::Put(&denied_key, b"blocked")], 64)?;
        assert!(
            matches!(
                f_shard.kv_durability().commit_kv_ops(s.dataset.0, &encoded),
                Err(Error::Conflict(_))
            ),
            "follower shard {} must fence KvDurabilityPort writes",
            s.shard_id
        );
    }

    // 2. Advance leader_commit on every shard via `read_fence` and verify Follower read parity.
    for s in expected {
        let p_shard = p_router.shard_by_id(s.shard_id).expect("primary shard");
        let f_shard = f_router.shard_by_id(s.shard_id).expect("follower shard");
        p_shard.runtime().read_fence()?;

        let f_info = f_shard
            .user_objects()
            .head_object(s.dataset, &s.object_key)?;
        let mut got = Vec::new();
        f_shard
            .user_objects()
            .get_range(&f_info, 0, f_info.size, &mut got)?;
        assert_eq!(
            got, s.object_bytes,
            "follower shard {} object mismatch",
            s.shard_id
        );
        assert_eq!(
            f_shard.snapshot()?.get(&s.kv_key)?.as_deref(),
            Some(s.kv_val.as_slice()),
            "follower shard {} replicated KV missing",
            s.shard_id
        );
    }

    // 3. Shut down Primary and restart Follower on persisted K=4 data; verify full read parity.
    drop((p_router, f_router));
    pair.failover_restart_follower()?;
    let r_router = pair.follower().microstore_router();
    for s in expected {
        let r_shard = r_router
            .shard_by_id(s.shard_id)
            .expect("restarted follower shard");
        let r_info = r_shard
            .user_objects()
            .head_object(s.dataset, &s.object_key)?;
        let mut got = Vec::new();
        r_shard
            .user_objects()
            .get_range(&r_info, 0, r_info.size, &mut got)?;
        assert_eq!(
            got, s.object_bytes,
            "restarted follower shard {} lost object payload",
            s.shard_id
        );
        assert_eq!(
            r_shard.snapshot()?.get(&s.kv_key)?.as_deref(),
            Some(s.kv_val.as_slice()),
            "restarted follower shard {} lost replicated KV entry",
            s.shard_id
        );
    }
    Ok(())
}

fn deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)))
        .collect()
}

#[test]
fn wave18c_k4_agent_object_branch_retire_failover_and_zero_residual() -> Result<()> {
    // Part 1: K=4 Primary -> Follower replication, fencing, Primary loss, and Follower restart parity.
    {
        let mut pair = K4ReplicatedAgentPair::start("w18c-repl", 18)?;
        let buckets = allocate_bucket_on_every_shard(pair.primary(), "w18c-repl-b")?;
        let p_router = pair.primary().microstore_router();
        let mut expected = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);

        for (&shard_id, (_name, ds, _rev)) in &buckets {
            let p_shard = p_router.shard_by_id(shard_id).unwrap();
            let payload = deterministic_payload(4096, 0x30 + shard_id as u8);
            p_shard.user_objects().put_object_bytes(
                *ds,
                "replicated.bin",
                &payload,
                ObjectCondition::Missing,
                b"w18c",
            )?;

            let mut kv_key = b"\x82ops/snap_sched/".to_vec();
            kv_key.extend_from_slice(format!("w18c-s{shard_id}").as_bytes());
            let kv_val = format!("schedule-s{shard_id}").into_bytes();
            let encoded = encode_tkv1_ops([KvBatchOp::Put(&kv_key, &kv_val)], 128)?;
            p_shard.kv_durability().commit_kv_ops(ds.0, &encoded)?;

            expected.push(ExpectedAgentShardState {
                shard_id,
                dataset: *ds,
                object_key: "replicated.bin".into(),
                object_bytes: payload,
                kv_key,
                kv_val,
            });
        }
        drop(p_router);

        assert_primary_to_follower_failover_parity(&mut pair, &expected)?;
        pair.shutdown()?;
    }

    // Part 2: K=4 single node — large slab-backed objects + COW branches + quota + bucket retire + Online GC -> Exact Zero Residual.
    {
        let harness = K4AgentNode::start("w18c-zero-res")?;
        let buckets = harness.bucket_on_every_shard("w18c-zr-b")?;
        let pki = test_pki();
        let objs = pki.objects(harness.node().rpc_addr(), 1, "user")?;
        let cat = pki.catalog(harness.node().rpc_addr())?;
        let admin = pki.admin(harness.node().rpc_addr())?;
        let br_client = pki
            .console_peer_pool()
            .branch_client(harness.node().rpc_addr(), Duration::from_secs(5))?;

        let rules: Vec<TenantQuota> = buckets
            .values()
            .map(|(name, _, _)| TenantQuota {
                tenant_id: format!("bucket:{name}"),
                limits: QuotaRule {
                    soft_bytes: 512 * 1024,
                    hard_bytes: 1024 * 1024,
                    max_iops: 0,
                    max_bandwidth_bps: 0,
                    warn_at_pct: 80,
                },
            })
            .collect();
        harness.node().quota_runtime().sync_from_quotas(&rules)?;

        let mut branch_ids = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
        for (&shard_id, (name, ds, _rev)) in &buckets {
            // 96 KiB object so it allocates real SlabFabric extents.
            let payload = deterministic_payload(96 * 1024, 0x60 + shard_id as u8);
            objs.put_object_bytes(
                *ds,
                "large-obj.bin",
                &payload,
                ObjectCondition::Missing,
                b"",
            )?
            .into_info();

            let bid = BranchId::parse(format!("feat/w18c-zr-s{shard_id}"))?;
            match br_client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
                branch_id: bid.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket(name.clone()),
                as_of: None,
                owner: None,
            }))? {
                BranchRpcResp::CreatedBranch(_) => {}
                other => panic!("unexpected CreateBranch resp: {other:?}"),
            }
            let br_key = BranchSelector {
                branch_name: Some(bid.as_str().to_owned()),
                as_of_ms: None,
            }
            .encode_envelope("delta-obj.bin")?;
            objs.put_object_bytes(
                *ds,
                &br_key,
                &deterministic_payload(32 * 1024, 0x90 + shard_id as u8),
                ObjectCondition::Missing,
                b"",
            )?
            .into_info();
            branch_ids.push(bid);
        }

        assert!(
            harness.node().slab_fabric().cas_index().live_bytes() > 0,
            "expected live SlabFabric bytes before cleanup"
        );

        // Delete branches, delete objects, delete & retire all 4 buckets, run Online GC + Slab compact.
        for bid in branch_ids {
            br_client.call(&BranchRpcReq::DeleteBranch(DeleteBranchReq {
                branch_id: bid,
            }))?;
        }
        for (name, ds, rev) in buckets.values() {
            objs.delete_object(*ds, "large-obj.bin", ObjectCondition::Any)?;
            cat.delete(ContainerKind::Bucket, name, *rev)?;
        }
        let retired_steps = harness.node().retire_pending_datasets(256)?;
        assert!(retired_steps > 0, "expected dataset retirement steps");
        let _ = admin.trigger_online_gc(OnlineGcRequest::default())?;
        let _ = harness.node().slab_fabric().seal_active_slab()?;
        let _ = harness.node().slab_fabric().compact()?;

        assert_zero_residual_storage(harness.node(), AGENT_ZERO_RESIDUAL_PREFIXES)?;
        harness.shutdown()?;
    }

    Ok(())
}

#[test]
fn wave18c_k4_agent_table_restart_drop_and_zero_residual() -> Result<()> {
    let mut harness = K4AgentNode::start("w18c-tbl-agent")?;
    let mut table_ids = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
    let mut covered_shards = std::collections::BTreeSet::new();
    let mut fillers = Vec::new();

    // Allocate 4 user tables covering ALL 4 shards {0, 1, 2, 3}.
    {
        let tbl_router = harness.node().table_router().expect("table router enabled");
        let ms_router = harness.node().microstore_router();
        for idx in 1..=64u64 {
            // The agent's table catalog assigns ids (#889): tables landing on an already covered
            // shard are kept as fillers (so the next id differs) and dropped after the loop.
            let spec = k4_table_spec(format!("w18c_tbl_{idx}"));
            let tid = tbl_router.create_table(&spec)?.id;
            let shard_id = ms_router
                .shard_for_dataset_healthy(DatasetId(tid.get()))?
                .shard_id;
            if !covered_shards.insert(shard_id) {
                fillers.push(tid);
                continue;
            }
            let rt = tbl_router.engine_for_table(tid)?;
            let item = BTreeMap::from([
                ("pk".into(), AttributeValue::S(format!("k-s{shard_id}"))),
                ("sk".into(), AttributeValue::N("1".into())),
                ("ts".into(), AttributeValue::N("42".into())),
                ("expires_at".into(), AttributeValue::N("9999999999".into())),
                (
                    "blob".into(),
                    AttributeValue::B(deterministic_payload(24 * 1024, 0x40 + shard_id as u8)),
                ),
            ]);
            rt.engine().put_item(&PutItemReq {
                table_id: tid,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })?;
            table_ids.push((shard_id, tid));
            if covered_shards.len() == DEFAULT_TEST_SHARD_COUNT {
                break;
            }
        }
    }
    assert_eq!(table_ids.len(), DEFAULT_TEST_SHARD_COUNT);
    {
        let tbl_router = harness.node().table_router().expect("table router enabled");
        for &tid in &fillers {
            tbl_router.delete_table(tid)?;
        }
    }
    assert!(harness.node().slab_fabric().cas_index().live_bytes() > 0);

    // Restart the K=4 AgentNode and verify every table item survived across all 4 shards.
    harness.restart()?;
    {
        let tbl_router = harness.node().table_router().expect("table router enabled");
        for &(shard_id, tid) in &table_ids {
            let rt = tbl_router.engine_for_table(tid)?;
            let got = rt
                .engine()
                .get_item(&GetItemReq {
                    table_id: tid,
                    key: TableKey {
                        pk: KeyScalar::String(format!("k-s{shard_id}")),
                        sk: Some(KeyScalar::Number("1".into())),
                    },
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                })?
                .item
                .unwrap_or_else(|| panic!("shard {shard_id} table {tid:?} lost item on restart"));
            assert_eq!(got.get("ts"), Some(&AttributeValue::N("42".into())));
        }

        // Drop all 4 tables across all 4 shards, seal & compact SlabFabric.
        for &(_, tid) in &table_ids {
            tbl_router.delete_table(tid)?;
        }
    }
    let _ = harness.node().slab_fabric().seal_active_slab()?;
    let _ = harness.node().slab_fabric().compact()?;

    let prefixes: Vec<Vec<u8>> = table_ids
        .iter()
        .map(|&(_, tid)| tid)
        .chain(fillers.iter().copied())
        .map(table::keys::table_prefix)
        .collect::<Result<Vec<_>>>()?;
    let prefix_slices: Vec<&[u8]> = prefixes.iter().map(Vec::as_slice).collect();
    assert_zero_residual_storage(harness.node(), &prefix_slices)?;

    harness.shutdown()
}

fn k4_table_spec(name: String) -> TableSpec {
    TableSpec {
        name,
        ownership: TableOwnership::User,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: vec![LocalSecondaryIndex {
            name: "by_ts".into(),
            sort_key: KeyAttribute {
                name: "ts".into(),
                kind: AttributeType::Number,
            },
            projection: Projection::All,
        }],
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: Some(TtlSpec {
            attr_name: "expires_at".into(),
            enabled: true,
        }),
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
    }
}

#[test]
fn replicated_split_recovers_copy_and_seal_on_promoted_primaries() -> Result<()> {
    use super::{gid, rid};
    use contracts::{
        replication::AuthorityTerm,
        table::{PartitionDirectoryPort, SplitPurgeReq, SplitSealReq},
    };
    use transport::TableSplitPort;

    let mut source = K4ReplicatedAgentPair::start("split-src", 81)?;
    let mut target = K4ReplicatedAgentPair::start_with_members("split-dst", 82, [3, 4])?;
    let client = |node: &AgentNode, group, replica, term| -> Result<transport::TableClient> {
        Ok(test_pki().table(node.rpc_addr())?.with_split_primary(
            gid(group),
            rid(replica),
            AuthorityTerm(term),
        ))
    };
    let src = client(source.primary(), 81, 1, 1)?;
    let dst = client(target.primary(), 82, 3, 1)?;
    let router = source.primary().table_router().unwrap();
    let tid = router.create_table(&k4_table_spec("split_k4".into()))?.id;
    let other = router
        .create_table(&k4_table_spec("unrelated_k4".into()))?
        .id;
    drop(router);
    let put = |table_id, pk: &str, value: &str| PutItemReq {
        table_id,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("ts".into(), AttributeValue::N("1".into())),
            ("value".into(), AttributeValue::S(value.into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    };
    let get = |table_id, pk: &str| GetItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    src.put_item(&put(tid, "a", "lower"))?;
    src.put_item(&put(tid, "z", "warm"))?;
    src.put_item(&put(other, "z", "untouched"))?;
    let key = KeyScalar::String("m".into()).encode_order_key()?;
    // Force an interrupted page sequence using inline records.
    for i in 0..40 {
        src.put_item(&put(tid, &format!("zz-{i:02}"), &"x".repeat(2048)))?;
    }
    let (warm, next) = src.export_range_snapshot_page(tid, &key, None, None, 64 * 1024)?;
    assert!(next.is_some());
    let op = 91;
    let fence = |node: &AgentNode| -> Result<u64> {
        let shard = node.microstore_shard_for_key(&tid.0.to_be_bytes());
        shard.runtime().read_fence()?;
        Ok(shard.runtime().last_order())
    };
    let before = fence(target.primary())?;
    assert!(
        client(target.primary(), 83, 3, 1)?
            .import_range_snapshot(&warm, op)
            .is_err()
    );
    assert!(
        test_pki()
            .table(target.primary().rpc_addr())?
            .import_range_snapshot(&warm, op)
            .is_err()
    );
    assert_eq!(fence(target.primary())?, before);
    assert!((1..41).contains(&dst.import_range_snapshot(&warm, op)?));
    let copied = fence(target.primary())?;
    assert!(copied > before);
    // Interrupt mid-copy, update the source, and resume through a new primary.
    target.restart(true)?;
    src.put_item(&put(tid, "z", "final"))?;
    let acquire = SplitSealReq::conditional(tid, vec![], Some(key.clone()), 0, op).with_op_id(op);
    let written = fence(source.primary())?;
    src.seal_split_range(&acquire)?;
    assert!(fence(source.primary())? > written);
    assert!(src.put_item(&put(tid, "z", "late")).is_err());
    let final_page = src.export_range_snapshot(tid, &key, None)?;
    assert!(
        client(target.follower(), 82, 3, 1)?
            .import_range_snapshot(&final_page, op)
            .is_err()
    );
    assert!(
        client(target.primary(), 82, 4, 1)?
            .import_range_snapshot(&final_page, op)
            .is_err()
    );
    let dst = client(target.primary(), 82, 4, 2)?;
    assert_eq!(dst.import_range_snapshot(&final_page, op)?, 41);
    assert_eq!(dst.import_range_snapshot(&final_page, op)?, 41);
    let caught_up = fence(target.primary())?;
    assert!(caught_up > copied);
    let seal = SplitSealReq::target_seal(tid, key.clone(), None, op);
    dst.seal_split_range(&seal)?;
    assert!(fence(target.primary())? > caught_up);
    // Lose the seal reply before publication. Replay only the seal on takeover.
    target.restart(true)?;
    let dst = client(target.primary(), 82, 3, 3)?;
    assert!(
        client(target.primary(), 82, 3, 1)?
            .seal_split_range(&seal)
            .is_err()
    );
    dst.seal_split_range(&seal)?;
    assert!(dst.import_range_snapshot(&warm, op).is_err());
    assert_eq!(dst.route_key(tid, &key)?.group_id, gid(82));
    assert!(src.route_key(tid, &key).is_err());
    assert_eq!(
        dst.get_item(&get(tid, "z"))?.item,
        Some(put(tid, "z", "final").item)
    );
    assert!(dst.put_item(&put(tid, "a", "invalid")).is_err());
    source.restart(true)?;
    let src = client(source.primary(), 81, 2, 2)?;
    let mut purge = SplitPurgeReq {
        table_id: tid,
        keep_start_pk: vec![],
        keep_end_pk: Some(key.clone()),
        after_row_key: None,
        op_id: op,
    };
    assert!(
        client(source.follower(), 81, 1, 1)?
            .purge_fenced_out_split_range(&purge)
            .is_err()
    );
    let mut purged = 0;
    loop {
        let page = src.purge_fenced_out_split_range(&purge)?;
        purged += page.purged;
        if page.complete {
            break;
        }
        assert!(page.next_cursor.is_some());
        purge.after_row_key = page.next_cursor;
    }
    assert_eq!(purged, 41);
    src.seal_split_range(&SplitSealReq::source_release(
        tid,
        vec![],
        Some(key),
        op,
        op,
    ))?;
    assert_eq!(
        src.get_item(&get(tid, "a"))?.item,
        Some(put(tid, "a", "lower").item)
    );
    assert_eq!(
        src.get_item(&get(other, "z"))?.item,
        Some(put(other, "z", "untouched").item)
    );
    assert!(src.seal_split_range(&acquire).is_err());
    for (pair, has_other) in [(&source, true), (&target, false)] {
        let router = pair.primary().table_router().unwrap();
        router.delete_table(tid)?;
        if has_other {
            router.delete_table(other)?;
        }
        for shard in pair.primary().microstore_router().shards().iter() {
            shard.runtime().read_fence()?;
        }
        for node in [pair.primary(), pair.follower()] {
            assert_zero_residual_storage(
                node,
                &[
                    &table::keys::table_prefix(tid)?,
                    &table::keys::table_prefix(other)?,
                ],
            )?;
        }
    }
    source.shutdown()?;
    target.shutdown()
}
