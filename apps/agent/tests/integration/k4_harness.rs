//! Wave 18C (`K = 4`) multi-shard `gamja-agent` integration harness & E2E tests (`Item 18-9`):
//! - Reusable `K4AgentNode` & `K4ReplicatedAgentPair` defaulting to `DEFAULT_TEST_SHARD_COUNT = 4`
//! - `assert_zero_residual_storage`: verifies `0` orphaned user/table/branch/quota/blob KV keys
//!   across all `K = 4` `MicroStoreShard` `volume::Store` instances AND `0` live `CasIndex`
//!   bytes & extents in `AgentNode::slab_fabric()`
//! - `assert_primary_to_follower_failover_parity`: verifies Primary -> Follower replication,
//!   uniform Follower write-fencing (`Error::Conflict`), Primary shutdown + Follower restart,
//!   and post-failover read parity across all `K = 4` shards.

use super::{
    bind_ephemeral_listeners, test_pki,
    wave16a_multishard::{ReplSpec, attach_repl, k4_agent_cfg},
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
    table::{
        AttributeType, AttributeValue, GetItemReq, KeyAttribute, KeyScalar, KeySchema,
        LocalSecondaryIndex, Projection, ProvisionedThroughput, PutItemReq, ReturnValues, TableKey,
        TableOwnership, TablePort, TableSpec, TtlSpec,
    },
};
use gamja_agent::{AgentConfig, AgentNode};
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

/// Constitutional default multi-shard count (`Law 4`: `K >= 4`).
pub(crate) const DEFAULT_TEST_SHARD_COUNT: usize = 4;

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

/// Reusable `K = 4` Primary + Follower `AgentNode` cluster pair for failover parity proofs.
pub(crate) struct K4ReplicatedAgentPair {
    _dir: tempfile::TempDir,
    primary_cfg: AgentConfig,
    follower_cfg: AgentConfig,
    pub(crate) primary: Option<AgentNode>,
    pub(crate) follower: Option<AgentNode>,
}

impl K4ReplicatedAgentPair {
    pub(crate) fn start(tag: &str, group_id: u8) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let mut listeners = bind_ephemeral_listeners(2).into_iter();
        let p_listener = listeners.next().unwrap();
        let f_listener = listeners.next().unwrap();
        let (p_addr, f_addr) = (p_listener.addr(), f_listener.addr());

        let p_root = dir.path().join("primary");
        let p_name = format!("{tag}-primary");
        let f_name = format!("{tag}-follower");
        let mut p_cfg = k4_agent_cfg(&p_name, "rack-a", &p_root.join("data"), p_addr, false, 32);
        attach_repl(
            &mut p_cfg,
            ReplSpec {
                role: "primary",
                replica_id: 1,
                group_id,
                peer_id: 2,
                peer_node: &f_name,
                peer_rack: "rack-b",
                peer_addr: f_addr,
                root: &p_root,
            },
        );
        let primary = AgentNode::start_with_listener(p_cfg.clone(), p_listener)?;

        let f_root = dir.path().join("follower");
        let mut f_cfg = k4_agent_cfg(&f_name, "rack-b", &f_root.join("data"), f_addr, false, 32);
        attach_repl(
            &mut f_cfg,
            ReplSpec {
                role: "follower",
                replica_id: 2,
                group_id,
                peer_id: 1,
                peer_node: &p_name,
                peer_rack: "rack-a",
                peer_addr: p_addr,
                root: &f_root,
            },
        );
        let follower = AgentNode::start_with_listener(f_cfg.clone(), f_listener)?;

        assert_eq!(
            primary.microstore_router().shards().len(),
            DEFAULT_TEST_SHARD_COUNT
        );
        assert_eq!(
            follower.microstore_router().shards().len(),
            DEFAULT_TEST_SHARD_COUNT
        );
        assert_eq!(
            primary.replication_cluster().unwrap().lane_count(),
            DEFAULT_TEST_SHARD_COUNT
        );
        assert_eq!(
            follower.replication_cluster().unwrap().lane_count(),
            DEFAULT_TEST_SHARD_COUNT
        );

        Ok(Self {
            _dir: dir,
            primary_cfg: p_cfg,
            follower_cfg: f_cfg,
            primary: Some(primary),
            follower: Some(follower),
        })
    }

    pub(crate) fn primary(&self) -> &AgentNode {
        self.primary.as_ref().expect("primary node running")
    }

    pub(crate) fn follower(&self) -> &AgentNode {
        self.follower.as_ref().expect("follower node running")
    }

    /// Restart both nodes from their persisted data, optionally promoting the follower.
    pub(crate) fn restart(&mut self, swap_roles: bool) -> Result<()> {
        use gamja_agent::config::ReplicationRole;
        self.primary.take().unwrap().shutdown()?;
        self.follower.take().unwrap().shutdown()?;
        if swap_roles {
            std::mem::swap(&mut self.primary_cfg, &mut self.follower_cfg);
        }
        let mut listeners = bind_ephemeral_listeners(2).into_iter();
        let primary = listeners.next().unwrap();
        let follower = listeners.next().unwrap();
        for (cfg, role, addr, peer) in [
            (
                &mut self.primary_cfg,
                ReplicationRole::Primary,
                primary.addr(),
                follower.addr(),
            ),
            (
                &mut self.follower_cfg,
                ReplicationRole::Follower,
                follower.addr(),
                primary.addr(),
            ),
        ] {
            cfg.network.rpc_bind = addr;
            let repl = cfg.replication.as_mut().unwrap();
            repl.role = role;
            repl.term += 1;
            repl.peers[0].address = peer;
        }
        self.primary = Some(AgentNode::start_with_listener(
            self.primary_cfg.clone(),
            primary,
        )?);
        self.follower = Some(AgentNode::start_with_listener(
            self.follower_cfg.clone(),
            follower,
        )?);
        Ok(())
    }

    /// Shut down Primary, shut down Follower, and restart Follower alone on its persisted `K = 4` data.
    pub(crate) fn failover_restart_follower(&mut self) -> Result<()> {
        if let Some(p) = self.primary.take() {
            p.shutdown()?;
        }
        if let Some(f) = self.follower.take() {
            f.shutdown()?;
        }
        let mut restart_cfg = self.follower_cfg.clone();
        restart_cfg.network.rpc_bind = SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
        let restarted = AgentNode::start(restart_cfg)?;
        assert_eq!(
            restarted.microstore_router().shards().len(),
            DEFAULT_TEST_SHARD_COUNT
        );
        self.follower = Some(restarted);
        Ok(())
    }

    pub(crate) fn shutdown(mut self) -> Result<()> {
        if let Some(p) = self.primary.take() {
            p.shutdown()?;
        }
        if let Some(f) = self.follower.take() {
            f.shutdown()?;
        }
        Ok(())
    }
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

/// Count live extents across every slab in `SlabFabric::cas_index()`.
pub(crate) fn slab_live_extent_count(slab: &replication::SlabFabric) -> u64 {
    let cas = slab.cas_index();
    slab.directory()
        .list_slab_ids(None, usize::MAX)
        .into_iter()
        .filter_map(|id| cas.slab_live_extents(id))
        .sum()
}

pub(crate) fn assert_zero_residual_kv(node: &AgentNode, kv_prefixes: &[&[u8]]) -> Result<()> {
    let router = node.microstore_router();
    assert!(
        router.shards().len() >= DEFAULT_TEST_SHARD_COUNT,
        "Law 4 requires shard_count >= {DEFAULT_TEST_SHARD_COUNT}, got {}",
        router.shards().len()
    );
    for shard in router.shards().iter() {
        let snap = shard.snapshot()?;
        for &prefix in kv_prefixes {
            let count = snap
                .scan_prefix_iter(prefix, volume::tree::MAX_SCAN)
                .count();
            assert_eq!(
                count,
                0,
                "shard {} leaked {count} KV keys under prefix {:?}",
                shard.shard_id,
                String::from_utf8_lossy(prefix)
            );
        }
    }
    Ok(())
}

/// Exact Zero-Residual storage assertion (`Law 4`):
/// verifies `0` orphaned KV keys under every given prefix across all `K = 4` `MicroStoreShard`s
/// AND `0` leaked live bytes & extents in `AgentNode::slab_fabric().cas_index()`.
pub(crate) fn assert_zero_residual_storage(node: &AgentNode, kv_prefixes: &[&[u8]]) -> Result<()> {
    assert_zero_residual_kv(node, kv_prefixes)?;
    let slab = node.slab_fabric();
    let live_bytes = slab.cas_index().live_bytes();
    let live_extents = slab_live_extent_count(slab);
    assert_eq!(
        live_bytes, 0,
        "AgentNode SlabFabric CasIndex leaked {live_bytes} live bytes"
    );
    assert_eq!(
        live_extents, 0,
        "AgentNode SlabFabric CasIndex leaked {live_extents} live extents"
    );
    Ok(())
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
            let spec = TableSpec {
                name: format!("w18c_tbl_{idx}"),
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
            };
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
