//! Wave 18C (`K = 4`) multi-shard `gamja-agent` integration harness & E2E tests (`Item 18-9`):
//! - Reusable `K4AgentNode` & `K4ReplicatedAgentPair` defaulting to `DEFAULT_TEST_SHARD_COUNT = 4`
//! - `assert_zero_residual_storage`: verifies `0` orphaned user/table/branch/quota/blob KV keys
//!   across all `K = 4` `MicroStoreShard` `volume::Store` instances AND `0` live `CasIndex`
//!   bytes & extents in `AgentNode::slab_fabric()`
//! - `assert_primary_to_follower_failover_parity`: verifies Primary -> Follower replication,
//!   uniform Follower write-fencing (`Error::Conflict`), Primary shutdown + Follower restart,
//!   and post-failover read parity across all `K = 4` shards.

pub(crate) use super::replicated_pair::{
    DEFAULT_TEST_SHARD_COUNT, K4ReplicatedAgentPair, assert_zero_residual_storage,
};
use super::{
    replicated_pair::{k4_agent_cfg, k4_table_spec},
    test_pki,
};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, OnlineGcRequest},
    branch::{BranchId, BranchScope, BranchSelector, CreateBranchReq, DeleteBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind as ContainerKind},
    ops::{QuotaRule, TenantQuota},
    slab::SlabPort,
    storage::{KvBatchOp, encode_tkv1_ops},
    table::{AttributeValue, GetItemReq, KeyScalar, PutItemReq, ReturnValues, TableKey, TablePort},
};
use gamja_agent::AgentNode;
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use super::replicated_pair::k4_storage::AGENT_ZERO_RESIDUAL_PREFIXES;

/// Reusable single-node `K = 4` `AgentNode` fixture supporting process restart on identical data.
pub(crate) struct K4AgentNode(contracts::test_support::k4::K4<AgentImages>);

struct AgentImages {
    dir: tempfile::TempDir,
    tag: String,
}

impl contracts::test_support::k4::Fixture for AgentImages {
    type Running = AgentNode;
    fn open(&self, _: bool) -> Result<AgentNode> {
        let node = AgentNode::start(k4_agent_cfg(
            &self.tag,
            "rack-a",
            &self.dir.path().join("data"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        ))?;
        assert_eq!(
            node.microstore_router().shards().len(),
            contracts::test_support::k4::SHARDS
        );
        Ok(node)
    }
    fn close(node: AgentNode) -> Result<()> {
        node.shutdown()
    }
}

impl K4AgentNode {
    pub(crate) fn start(tag: &str) -> Result<Self> {
        contracts::test_support::k4::K4::start(
            AgentImages {
                dir: tempfile::tempdir()?,
                tag: tag.to_owned(),
            },
            true,
        )
        .map(Self)
    }
    pub(crate) fn node(&self) -> &AgentNode {
        &self.0
    }
    pub(crate) fn restart(&mut self) -> Result<()> {
        self.0.restart(|_| {})
    }

    /// Deterministically allocate one bucket on every `MicroStoreShard` `0..K`.
    pub(crate) fn bucket_on_every_shard(
        &self,
        prefix: &str,
    ) -> Result<BTreeMap<u32, (String, DatasetId, u64)>> {
        allocate_bucket_on_every_shard(self.node(), prefix)
    }

    pub(crate) fn shutdown(self) -> Result<()> {
        self.0.shutdown()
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
            creation_token: Some(contracts::containers::bucket_creation_token(&name, 1, 1)),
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
fn s3_overwrite_and_delete_match_after_four_shard_promotion() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("s3-journal", 41)?;
    let buckets = allocate_bucket_on_every_shard(pair.primary(), "journal-b")?;
    for (&id, (_, ds, _)) in &buckets {
        let shard = pair.primary().microstore_router().shard_by_id(id).unwrap();
        let objects = shard.user_objects();
        for key in ["kept", "deleted"] {
            objects.put_object_bytes(*ds, key, b"first", ObjectCondition::Missing, &[])?;
        }
        objects.put_object_bytes(*ds, "kept", &[id as u8; 4096], ObjectCondition::Any, &[])?;
        objects.delete_object(*ds, "deleted", ObjectCondition::Any)?;
        shard.runtime().read_fence()?;
    }
    let verify = |pair: &K4ReplicatedAgentPair| -> Result<()> {
        for node in [pair.primary(), pair.follower()] {
            for (&id, (_, ds, _)) in &buckets {
                let shard = node.microstore_router().shard_by_id(id).unwrap();
                let objects = shard.user_objects();
                let info = objects.head_object(*ds, "kept")?;
                let mut bytes = Vec::new();
                objects.get_range(&info, 0, info.size, &mut bytes)?;
                assert_eq!(bytes, [id as u8; 4096]);
                assert!(matches!(
                    objects.head_object(*ds, "deleted"),
                    Err(Error::NotFound)
                ));
            }
        }
        Ok(())
    };
    verify(&pair)?;
    pair.restart(true)?;
    verify(&pair)?;
    pair.shutdown()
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
