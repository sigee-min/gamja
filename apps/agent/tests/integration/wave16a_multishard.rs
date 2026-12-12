//! Wave 16A (`K = 4` multi-shard) end-to-end integration tests verifying:
//! 1. Multi-shard Raft consensus (`ReplicationCluster` per-shard lanes `0..3`), Primary->Follower
//!    replication + uniform Follower write-fencing across all 4 shards, and zero zombie `raw_store`
//!    disk capacity double-counting.
//! 2. Single node-wide `1.0x` `Arc<MemoryBudget>` shared across all 4 shards and multi-shard
//!    `:9090/readyz` & `AgentAdmin` degraded/fenced health transitions.
//! 3. `MicroStoreBranchRouter` COW branch `create -> write -> diff -> merge -> delete` on a
//!    non-zero shard (`shard_id > 0`) with exact zero residual branch keys.
//! 4. Restart-persistent `AgentQuotaRuntime` byte ledger enforcement + clean dataset retirement
//!    eviction (`0` orphaned `\x82ops/quota/ds_bytes/` keys).
//! 5. Replicated `KvDurabilityPort` for WORM / snapshot schedule / ILM cold markers across shards
//!    and `AgentProjectionRpc` fail-closed `Error::NotFound` + `O(1)` `projection_id` routing.

use super::{bind_ephemeral_listeners, gid, http_get, rid, test_pki};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, NodeState},
    branch::{
        AsOfPoint, BranchDiffKind, BranchId, BranchScope, BranchSelector, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeStrategy,
    },
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind as ContainerKind},
    object_meta::{self, ObjectMeta, S3_METADATA_VERSION},
    ops::{IlmAction, IlmPolicy, IlmRule, QuotaRule, SnapshotSchedule, TenantQuota},
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    storage::{KvBatchOp, encode_tkv1_ops},
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
        ProjectionMode, ProjectionRbacScope, ProjectionSource,
    },
};
use gamja_agent::{AgentConfig, AgentNode};
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};
use volume::budget::Class as BudgetClass;

pub(super) fn k4_agent_cfg(
    node_id: &str,
    rack: &str,
    data_dir: &Path,
    rpc_bind: SocketAddr,
    metrics: bool,
    memory_mib: usize,
) -> AgentConfig {
    let pki = test_pki();
    let mut cfg: AgentConfig = toml::from_str(&format!(
        "node_id={node_id:?}\nrack={rack:?}\ndevices=[{:?}]\nrpc_bind={:?}\nheartbeat_interval_ms=1000\nmax_blocking_workers=4\ndrain_timeout_seconds=15\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=true\nshares_enabled=true\n[limits]\nmemory_bytes={}\n[storage]\nmedia_class=\"nvme\"\nnvme_shards_per_disk=4\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[ec]\nauto_seal_enabled=false\nauto_seal_interval_secs=0\norphan_scrub_interval_secs=0\n",
        data_dir.to_str().unwrap(),
        rpc_bind.to_string(),
        pki.tls_dir_str(),
        memory_mib * 1024 * 1024,
    ))
    .unwrap();
    cfg.network.metrics_bind = metrics.then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    cfg
}

pub(super) struct ReplSpec<'a> {
    pub(super) role: &'a str,
    pub(super) replica_id: u8,
    pub(super) group_id: u8,
    pub(super) peer_id: u8,
    pub(super) peer_node: &'a str,
    pub(super) peer_rack: &'a str,
    pub(super) peer_addr: SocketAddr,
    pub(super) root: &'a Path,
}

pub(super) fn attach_repl(cfg: &mut AgentConfig, spec: ReplSpec<'_>) {
    cfg.identity.replica_id = Some(rid(spec.replica_id));
    let catchup_dir = spec.root.join("clog");
    let repl_toml = format!(
        "replica_id=\"{}\"\ngroup_id=\"{}\"\nrole={:?}\nterm=1\ncatchup_directory={:?}\nmax_catchup_bytes=16777216\nrpc_timeout_ms=1000\n[reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n[[peers]]\nreplica_id=\"{}\"\nnode={:?}\nrack={:?}\naddress={:?}\nquorum=true\n",
        rid(spec.replica_id).to_hex(),
        gid(spec.group_id).to_hex(),
        spec.role,
        catchup_dir.to_str().unwrap(),
        rid(spec.peer_id).to_hex(),
        spec.peer_node,
        spec.peer_rack,
        spec.peer_addr.to_string(),
    );
    cfg.replication = Some(toml::from_str(&repl_toml).unwrap());
}

#[test]
fn wave16a_k4_multishard_replication_fencing_and_telemetry() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut listeners = bind_ephemeral_listeners(2).into_iter();
    let p_listener = listeners.next().unwrap();
    let f_listener = listeners.next().unwrap();
    let (p_addr, f_addr) = (p_listener.addr(), f_listener.addr());

    let p_root = dir.path().join("primary");
    let mut p_cfg = k4_agent_cfg(
        "w16a-primary",
        "rack-a",
        &p_root.join("data"),
        p_addr,
        false,
        32,
    );
    attach_repl(
        &mut p_cfg,
        ReplSpec {
            role: "primary",
            replica_id: 1,
            group_id: 16,
            peer_id: 2,
            peer_node: "w16a-follower",
            peer_rack: "rack-b",
            peer_addr: f_addr,
            root: &p_root,
        },
    );
    let primary = AgentNode::start_with_listener(p_cfg, p_listener)?;

    let f_root = dir.path().join("follower");
    let mut f_cfg = k4_agent_cfg(
        "w16a-follower",
        "rack-b",
        &f_root.join("data"),
        f_addr,
        false,
        32,
    );
    attach_repl(
        &mut f_cfg,
        ReplSpec {
            role: "follower",
            replica_id: 2,
            group_id: 16,
            peer_id: 1,
            peer_node: "w16a-primary",
            peer_rack: "rack-a",
            peer_addr: p_addr,
            root: &f_root,
        },
    );
    let follower = AgentNode::start_with_listener(f_cfg, f_listener)?;

    let p_router = primary.microstore_router();
    let f_router = follower.microstore_router();
    assert_eq!(p_router.shards().len(), 4);
    assert_eq!(f_router.shards().len(), 4);
    assert_eq!(primary.replication_cluster().unwrap().lane_count(), 4);
    assert_eq!(follower.replication_cluster().unwrap().lane_count(), 4);

    // 1. Follower write-fencing MUST reject writes on EVERY SINGLE SHARD 0..3.
    for s in 0..4u32 {
        let f_shard = f_router.shard_by_id(s).expect("follower shard");
        let ds = DatasetId(500 + u64::from(s));
        assert!(
            matches!(
                f_shard.user_objects().put_object_bytes(
                    ds,
                    "blocked-obj",
                    b"nope",
                    ObjectCondition::Missing,
                    b"",
                ),
                Err(Error::Conflict(_))
            ),
            "follower shard {s} must fence direct object writes"
        );
        let mut key = b"\x82ops/ilm/cold/".to_vec();
        key.extend_from_slice(format!("{s}/blocked").as_bytes());
        let encoded = encode_tkv1_ops([KvBatchOp::Put(&key, b"blocked")], 64)?;
        assert!(
            matches!(
                f_shard.kv_durability().commit_kv_ops(ds.0, &encoded),
                Err(Error::Conflict(_))
            ),
            "follower shard {s} must fence KvDurabilityPort writes"
        );
    }

    // 2. Primary writes on EVERY shard 0..3 (both ObjectService AND replicated KvDurabilityPort
    //    covering WORM/ops namespaces) must replicate to the Follower's matching shard!
    for s in 0..4u32 {
        let p_shard = p_router.shard_by_id(s).expect("primary shard");
        let f_shard = f_router.shard_by_id(s).expect("follower shard");
        let ds = DatasetId(600 + u64::from(s));

        let mut ops_key = b"\x82ops/snap_sched/".to_vec();
        ops_key.extend_from_slice(format!("sched-{s}").as_bytes());
        let ops_val = format!("window-{s}").into_bytes();
        let encoded = encode_tkv1_ops([KvBatchOp::Put(&ops_key, &ops_val)], 64)?;
        p_shard.kv_durability().commit_kv_ops(ds.0, &encoded)?;

        let payload = format!("replicated-shard-{s}-payload").into_bytes();
        p_shard.user_objects().put_object_bytes(
            ds,
            &format!("obj-{s}"),
            &payload,
            ObjectCondition::Missing,
            b"meta",
        )?;

        // Trigger a subsequent read_fence so the follower learns the latest leader_commit index.
        p_shard.runtime().read_fence()?;

        // Verify the object and replicated ops KV landed on the follower's exact matching shard!
        let f_info = f_shard
            .user_objects()
            .head_object(ds, &format!("obj-{s}"))?;
        let mut got = Vec::new();
        f_shard
            .user_objects()
            .get_range(&f_info, 0, f_info.size, &mut got)?;
        assert_eq!(got, payload, "shard {s} object mismatch on follower");
        assert_eq!(
            f_shard.snapshot()?.get(&ops_key)?.as_deref(),
            Some(ops_val.as_slice()),
            "shard {s} replicated ops KV missing on follower"
        );
    }

    // 3. Verify disk capacity telemetry reflects EXACT 4-shard capacity (zero zombie raw_store).
    let expected_cap: u64 = p_router
        .shards()
        .iter()
        .map(|s| {
            s.raw_store()
                .nonblocking_probe_stats()
                .unwrap()
                .devices
                .iter()
                .map(|d| d.capacity)
                .sum::<u64>()
        })
        .sum();
    let admin = test_pki().admin(primary.rpc_addr())?;
    let telem = admin.telemetry()?;
    assert_eq!(telem.status.disk.capacity_bytes, expected_cap);

    primary.shutdown()?;
    follower.shutdown()?;
    Ok(())
}

#[test]
fn wave16a_k4_shared_node_memory_budget_and_multishard_readyz_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "w16a-budget",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        true,
        32,
    );
    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);

    // 1. Single node-wide 1.0x MemoryBudget (32 MiB) shared across ALL 4 shards.
    let node_budget = router.memory_budget();
    assert_eq!(node_budget.limits().memory_bytes, 32 * 1024 * 1024);
    let shared_probe = node_budget.reserve(4096, BudgetClass::General)?;
    for shard in router.shards().iter() {
        assert!(
            shard.raw_store().owns_memory_lease(&shared_probe),
            "shard {} must share the single node-wide MemoryBudget",
            shard.shard_id
        );
    }
    drop(shared_probe);

    // Reserving 20 MiB from shard 0 + 20 MiB from shard 1 MUST fail closed (1.0x 32 MiB ceiling,
    // NOT 4x 128 MiB overcommit!).
    let hold_s0 = router.shards()[0]
        .raw_store()
        .reserve_memory(20 * 1024 * 1024)?;
    assert!(matches!(
        router.shards()[1]
            .raw_store()
            .reserve_memory(20 * 1024 * 1024),
        Err(Error::ResourceExhausted(_))
    ));
    drop(hold_s0);

    // 2. Multi-shard :9090/readyz & AgentAdmin fencing transitions.
    let metrics_addr = node.metrics_addr().expect("metrics enabled");
    let admin = test_pki().admin(node.rpc_addr())?;
    assert_eq!(http_get(metrics_addr, "/readyz")?.0, 200);
    assert_eq!(admin.status()?.node_state, NodeState::Active);

    // Fencing 1 of 4 shards marks the node Degraded while keeping /readyz 200 for healthy shards.
    router.shards()[2].fence("simulated shard-2 EIO");
    assert!(router.any_shard_fenced());
    assert!(!router.all_shards_fenced());
    assert_eq!(admin.status()?.node_state, NodeState::Degraded);
    assert_eq!(http_get(metrics_addr, "/readyz")?.0, 200);

    // Fencing the remaining shards transitions node_state -> Fenced and :9090/readyz -> 503.
    for shard in router.shards().iter() {
        shard.fence("simulated full-node disk loss");
    }
    assert!(router.all_shards_fenced());
    assert_eq!(admin.status()?.node_state, NodeState::Fenced);
    assert_eq!(http_get(metrics_addr, "/readyz")?.0, 503);

    node.shutdown()
}

#[test]
fn wave16a_k4_multishard_cow_branch_create_write_diff_merge_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "w16a-branch",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);

    let pki = test_pki();
    let cat = pki.catalog(node.rpc_addr())?;
    let objs = pki.objects(node.rpc_addr(), 1, "user")?;
    let br_client = pki
        .console_peer_pool()
        .branch_client(node.rpc_addr(), Duration::from_secs(5))?;

    // Create buckets until we deterministically land on a non-zero MicroStoreShard (shard_id > 0).
    let mut chosen = None;
    for i in 0..32u32 {
        let name = format!("br-bucket-{i}");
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
        let shard = router.shard_for_dataset_healthy(ds)?;
        if shard.shard_id > 0 {
            chosen = Some((name, ds, shard));
            break;
        }
    }
    let (bucket_name, ds, owner_shard) = chosen.expect("found bucket on shard_id > 0");
    assert!(owner_shard.shard_id > 0);

    // Seed baseline object on `main`.
    objs.put_object_bytes(ds, "base.txt", b"main-v1", ObjectCondition::Missing, b"")?;

    // #1481 settles approval-journal writes before pinning the snapshot. Establish a settled
    // baseline so the exact generation assertion measures the owner shard's snapshot cut.
    owner_shard.runtime().settle_all_pending_objects()?;
    // Create COW branch scoped to `bucket_name`; must land on `owner_shard` (NOT Shard 0!).
    let pre_branch_gen = owner_shard
        .branch_store()
        .resolve_as_of(AsOfPoint::Latest)?;
    let branch_id = BranchId::parse("feat/k4-cow-e2e")?;
    let created = match br_client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket(bucket_name),
        as_of: None,
        owner: None,
    }))? {
        BranchRpcResp::CreatedBranch(b) => b,
        other => panic!("unexpected CreateBranch resp: {other:?}"),
    };
    assert_eq!(created.base_generation, pre_branch_gen);
    assert!(
        router
            .primary_shard()
            .branch_store()
            .get_branch(&branch_id)
            .is_err(),
        "branch for non-zero shard bucket must NOT be created on Shard 0"
    );
    assert!(owner_shard.branch_store().get_branch(&branch_id).is_ok());

    // Write a new object on the branch via BranchObjectRouter (`\x1ebr\x1e` envelope).
    let sel = BranchSelector {
        branch_name: Some(branch_id.as_str().to_owned()),
        as_of_ms: None,
    };
    let base = objs.head_object(ds, &sel.encode_envelope("base.txt")?)?;
    let mut base_got = Vec::new();
    objs.get_range(&base, 0, base.size, &mut base_got)?;
    assert_eq!(base_got, b"main-v1");
    let br_key = sel.encode_envelope("delta.txt")?;
    objs.put_object_bytes(
        ds,
        &br_key,
        b"branch-delta-payload",
        ObjectCondition::Missing,
        b"",
    )?
    .into_info();

    // Branch reads `delta.txt` with exact payload; main must NOT see `delta.txt` before merge.
    let br_info = objs.head_object(ds, &br_key)?;
    let mut br_got = Vec::new();
    objs.get_range(&br_info, 0, br_info.size, &mut br_got)?;
    assert_eq!(br_got, b"branch-delta-payload");
    assert!(matches!(
        objs.head_object(ds, "delta.txt"),
        Err(Error::NotFound)
    ));

    // GetBranch, ListBranches, DiffBranches, MergeBranch must all route to `owner_shard`.
    match br_client.call(&BranchRpcReq::GetBranch(branch_id.clone()))? {
        BranchRpcResp::Branch(Some(b)) => assert_eq!(b.branch_id, branch_id),
        other => panic!("unexpected GetBranch resp: {other:?}"),
    }
    match br_client.call(&BranchRpcReq::ListBranches { scope: None })? {
        BranchRpcResp::Branches(list) => {
            assert!(list.iter().any(|b| b.branch_id == branch_id));
        }
        other => panic!("unexpected ListBranches resp: {other:?}"),
    }
    let diff = match br_client.call(&BranchRpcReq::DiffBranches(DiffBranchReq {
        source_branch: branch_id.clone(),
        target_branch: BranchId::main(),
        prefix_hex: None,
        limit: Some(64),
    }))? {
        BranchRpcResp::Diff(entries) => entries,
        other => panic!("unexpected DiffBranches resp: {other:?}"),
    };
    assert!(
        !diff.is_empty() && diff.iter().any(|e| e.kind == BranchDiffKind::Added),
        "expected non-empty Added diff on owning shard, got {diff:?}"
    );

    let report = match br_client.call(&BranchRpcReq::MergeBranch(MergeBranchReq {
        source_branch: branch_id.clone(),
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
    }))? {
        BranchRpcResp::Merge(r) => r,
        other => panic!("unexpected MergeBranch resp: {other:?}"),
    };
    assert_eq!(report.merged_keys, 1);

    // After merge, the overlay key is promoted into `owner_shard`'s main keyspace (NOT Shard 0).
    let diff_key_bytes = model::hex::decode_vec(&diff[0].key_hex)?;
    assert!(
        owner_shard
            .branch_store()
            .open_view(&BranchId::main(), None)?
            .get(&diff_key_bytes)?
            .is_some(),
        "merged branch key must be visible on owning shard's main view"
    );
    assert!(
        router
            .primary_shard()
            .snapshot()?
            .get(&diff_key_bytes)?
            .is_none(),
        "merged branch key must NOT leak into Shard 0"
    );

    // DeleteBranch must leave exact zero residual branch keys across ALL 4 shards.
    br_client.call(&BranchRpcReq::DeleteBranch(DeleteBranchReq {
        branch_id: branch_id.clone(),
    }))?;
    for shard in router.shards().iter() {
        assert!(shard.branch_store().list_branches(None)?.is_empty());
        assert!(
            shard
                .raw_store()
                .snapshot()?
                .scan_prefix(b"\x82br/", None, 8)?
                .entries
                .is_empty(),
            "shard {} leaked branch overlay keys",
            shard.shard_id
        );
    }

    node.shutdown()
}

#[test]
fn wave16a_k4_restart_persistent_quota_ledger_and_retirement_eviction() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("quota-data");
    let pki = test_pki();
    let quota_rule = TenantQuota {
        tenant_id: "bucket:billing".into(),
        limits: QuotaRule {
            soft_bytes: 16_000,
            hard_bytes: 20_000,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    };

    let (ds, bucket_rev) = {
        let cfg = k4_agent_cfg(
            "w16a-quota",
            "rack-a",
            &data_dir,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        );
        let node = AgentNode::start(cfg)?;
        let cat = pki.catalog(node.rpc_addr())?;
        let created = cat.create(Create {
            kind: ContainerKind::Bucket,
            name: "billing".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let ds = DatasetId(created.dataset);
        node.quota_runtime()
            .sync_from_quotas(std::slice::from_ref(&quota_rule))?;
        let objs = pki.objects(node.rpc_addr(), 1, "user")?;
        objs.put_object_bytes(
            ds,
            "chunk-1.bin",
            &vec![0x5Au8; 15_000],
            ObjectCondition::Missing,
            b"",
        )?
        .into_info();
        assert_eq!(node.quota_runtime().tracked_dataset_bytes(ds), 15_000);
        node.shutdown()?;
        (ds, created.revision)
    };

    // Simulate full gamja-agent restart on the same K=4 multi-shard storage!
    let cfg2 = k4_agent_cfg(
        "w16a-quota",
        "rack-a",
        &data_dir,
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    let node2 = AgentNode::start(cfg2)?;
    assert_eq!(
        node2.quota_runtime().tracked_dataset_bytes(ds),
        15_000,
        "durable dataset byte ledger must be seeded on startup after restart"
    );
    node2
        .quota_runtime()
        .sync_from_quotas(std::slice::from_ref(&quota_rule))?;

    let objs2 = pki.objects(node2.rpc_addr(), 1, "user")?;
    // 15_000 + 6_000 = 21_000 > 20_000 hard_bytes -> MUST fail closed after restart!
    assert!(
        matches!(
            objs2.put_object_bytes(
                ds,
                "over-limit.bin",
                &vec![0x6Bu8; 6_000],
                ObjectCondition::Missing,
                b"",
            ),
            Err(Error::ResourceExhausted(_))
        ),
        "hard_bytes quota must remain enforced across restart"
    );
    // 15_000 + 4_000 = 19_000 <= 20_000 -> succeeds.
    objs2.put_object_bytes(
        ds,
        "within-limit.bin",
        &vec![0x7Cu8; 4_000],
        ObjectCondition::Missing,
        b"",
    )?;
    assert_eq!(node2.quota_runtime().tracked_dataset_bytes(ds), 19_000);

    // Delete objects and retire the bucket -> durable quota byte row must be evicted cleanly!
    objs2.delete_object(ds, "chunk-1.bin", ObjectCondition::Any)?;
    objs2.delete_object(ds, "within-limit.bin", ObjectCondition::Any)?;
    let cat2 = pki.catalog(node2.rpc_addr())?;
    cat2.delete(ContainerKind::Bucket, "billing", bucket_rev)?;
    let steps = node2.retire_pending_datasets(256)?;
    assert!(steps > 0);
    assert_eq!(node2.quota_runtime().tracked_dataset_bytes(ds), 0);
    for shard in node2.microstore_router().shards().iter() {
        assert!(
            shard
                .raw_store()
                .snapshot()?
                .scan_prefix(b"\x82ops/quota/ds_bytes/", None, 8)?
                .entries
                .is_empty(),
            "shard {} leaked durable quota ledger key after dataset retirement",
            shard.shard_id
        );
    }

    node2.shutdown()
}

#[test]
fn wave16a_k4_projection_fail_closed_and_o1_routing_plus_replicated_ops() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "w16a-proj-ops",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);

    let pki = test_pki();
    let proj_client = pki
        .console_peer_pool()
        .projection_client(node.rpc_addr(), Duration::from_secs(5))?;

    // 1. Missing projection source bucket MUST fail closed with Error::NotFound (zero SYSTEM fallback).
    let missing_req = CreateProjectionReq {
        spec: MountProjectionSpec {
            projection_id: ProjectionId::parse("proj-missing-src")?,
            export_path: "/exports/missing".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "no-such-bucket".into(),
                prefix: String::new(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: ProjectionRbacScope {
                owner_principal: "owner".into(),
                allowed_principals: vec![],
                allow_read_roles: vec!["reader".into()],
                allow_write_roles: vec![],
                read_only_for_non_owners: true,
            },
            entries: vec![],
        },
    };
    assert!(
        matches!(
            proj_client.call(&ProjectionRpcReq::Create(Box::new(missing_req))),
            Err(Error::NotFound)
        ),
        "CreateProjection for missing S3 bucket must fail closed with NotFound"
    );

    // 2. Create real bucket and mount projection -> must land ONLY on deterministic O(1) shard!
    let cat = pki.catalog(node.rpc_addr())?;
    let created_bucket = cat.create(Create {
        kind: ContainerKind::Bucket,
        name: "proj-src".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let ds = DatasetId(created_bucket.dataset);

    let proj_id = ProjectionId::parse("proj-k4-o1")?;
    let expected_shard = router
        .shard_for_key_healthy(&pool::microstore::projection_route_key(proj_id.as_bytes()))?;
    let create_req = CreateProjectionReq {
        spec: MountProjectionSpec {
            projection_id: proj_id.clone(),
            export_path: "/exports/proj-k4-o1".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "proj-src".into(),
                prefix: String::new(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: ProjectionRbacScope {
                owner_principal: "owner".into(),
                allowed_principals: vec![],
                allow_read_roles: vec!["reader".into()],
                allow_write_roles: vec![],
                read_only_for_non_owners: true,
            },
            entries: vec![],
        },
    };
    match proj_client.call(&ProjectionRpcReq::Create(Box::new(create_req)))? {
        ProjectionRpcResp::Create(p) => assert_eq!(p.projection_id, proj_id),
        other => panic!("unexpected CreateProjection resp: {other:?}"),
    }

    for shard in router.shards().iter() {
        let count = shard.projection_store().list_projections()?.len();
        if shard.shard_id == expected_shard.shard_id {
            assert_eq!(count, 1);
        } else {
            assert_eq!(
                count, 0,
                "projection must reside strictly on O(1) shard {}",
                expected_shard.shard_id
            );
        }
    }
    match proj_client.call(&ProjectionRpcReq::Get(proj_id.clone()))? {
        ProjectionRpcResp::Get(Some(p)) => assert_eq!(p.projection_id, proj_id),
        other => panic!("unexpected GetProjection resp: {other:?}"),
    }
    proj_client.call(&ProjectionRpcReq::Delete(DeleteProjectionReq {
        projection_id: proj_id,
    }))?;
    for shard in router.shards().iter() {
        assert!(shard.projection_store().list_projections()?.is_empty());
    }

    // 3. Exercise scheduled snapshot (WORM + \x82ops/snap_sched/) and ILM (\x82ops/ilm/cold/)
    //    through replicated KvDurabilityPort on K=4 shards.
    let objs = pki.objects(node.rpc_addr(), 1, "user")?;
    let obj_meta = object_meta::encode(&ObjectMeta {
        checksums: std::collections::BTreeMap::new(),
        content_encoding: None,
        content_type: "application/octet-stream".into(),
        etag: "etag-old".into(),
        metadata: std::collections::BTreeMap::new(),
        modified: 1_800_000_000,
        sse_kms: None,
        version: S3_METADATA_VERSION,
    })?;
    objs.put_object_bytes(
        ds,
        "logs/old.txt",
        b"archive-me",
        ObjectCondition::Missing,
        &obj_meta,
    )?
    .into_info();
    node.snapshot_runtime().sync_schedules(&[SnapshotSchedule {
        schedule_id: "sched-k4".into(),
        dataset: "proj-src".into(),
        interval_secs: 60,
        keep_last: 2,
        max_age_secs: 0,
        enabled: true,
        last_run_ms: None,
    }])?;
    let snap_rep = node.snapshot_runtime().tick_at(1_800_000_000_000, None)?;
    assert_eq!(snap_rep.snapshots_created, 1);
    assert_eq!(
        node.snapshot_runtime()
            .list_schedule_snapshots("sched-k4")?
            .len(),
        1
    );

    node.ilm_runtime().sync_policies(&[IlmPolicy {
        policy_id: "ilm-k4".into(),
        dataset: "proj-src".into(),
        rules: vec![IlmRule {
            id: "cold-rule".into(),
            prefix: "logs/".into(),
            action: IlmAction::TransitionCold { after_days: 1 },
            enabled: true,
        }],
        updated_at_ms: 1_800_000_000_000,
    }])?;
    let ilm_rep = node
        .ilm_runtime()
        .tick_at(1_800_000_000_000 + 5 * 86_400_000, None)?;
    assert_eq!(ilm_rep.transitioned_objects, 1);
    let head = objs.head_object(ds, "logs/old.txt")?;
    assert!(
        node.ilm_runtime()
            .is_marked_cold(ds, "logs/old.txt", head.version)?
    );

    node.shutdown()
}
