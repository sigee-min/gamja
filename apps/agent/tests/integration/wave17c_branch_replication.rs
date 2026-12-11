//! Wave 17C (`K = 4`) end-to-end proof that COW branched S3 object overlays written through
//! `BranchObjectRouter` -> `PoolObjectBranchStore::for_shard` commit through each shard's
//! replicated `KvDurabilityPort`: they land on the Follower's matching shard, stay
//! write-fenced there, and survive the Primary going away plus a Follower process restart.

use super::{
    bind_ephemeral_listeners, test_pki,
    wave16a_multishard::{ReplSpec, attach_repl, k4_agent_cfg},
};
use contracts::{
    ObjectService,
    branch::{
        BranchDiffKind, BranchId, BranchScope, BranchSelector, CreateBranchReq, DiffBranchReq,
    },
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind as ContainerKind},
};
use gamja_agent::AgentNode;
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::MicroStoreRouter;
use std::{collections::BTreeMap, time::Duration};

fn branch_id(shard: u32) -> Result<BranchId> {
    BranchId::parse(format!("feat-w17c-{shard}"))
}

fn assert_branched_overlay(router: &MicroStoreRouter, shard: u32) -> Result<()> {
    let ms = router.shard_by_id(shard).expect("matching shard");
    let id = branch_id(shard)?;
    assert!(
        ms.branch_store().get_branch(&id).is_ok(),
        "shard {shard} branch catalog missing on follower"
    );
    let diff = ms.branch_store().diff_branches(&DiffBranchReq {
        source_branch: id,
        target_branch: BranchId::main(),
        cursor: None,
        limit: Some(64),
    })?;
    assert!(
        diff.entries
            .iter()
            .any(|e| e.change == BranchDiffKind::Added),
        "shard {shard} branched S3 overlay missing on follower: {diff:?}"
    );
    Ok(())
}

#[test]
fn wave17c_k4_branched_s3_overlays_replicate_via_kv_durability_and_survive_failover() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let mut listeners = bind_ephemeral_listeners(2).into_iter();
    let p_listener = listeners.next().unwrap();
    let f_listener = listeners.next().unwrap();
    let (p_addr, f_addr) = (p_listener.addr(), f_listener.addr());
    let p_root = dir.path().join("primary");
    let mut p_cfg = k4_agent_cfg(
        "w17c-primary",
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
            group_id: 17,
            peer_id: 2,
            peer_node: "w17c-follower",
            peer_rack: "rack-b",
            peer_addr: f_addr,
            root: &p_root,
        },
    );
    let primary = AgentNode::start_with_listener(p_cfg, p_listener)?;
    let f_root = dir.path().join("follower");
    let mut f_cfg = k4_agent_cfg(
        "w17c-follower",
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
            group_id: 17,
            peer_id: 1,
            peer_node: "w17c-primary",
            peer_rack: "rack-a",
            peer_addr: p_addr,
            root: &f_root,
        },
    );
    let follower = AgentNode::start_with_listener(f_cfg.clone(), f_listener)?;
    let (p_router, f_router) = (primary.microstore_router(), follower.microstore_router());
    assert_eq!((p_router.shards().len(), f_router.shards().len()), (4, 4));

    let pki = test_pki();
    let cat = pki.catalog(primary.rpc_addr())?;
    let objs = pki.objects(primary.rpc_addr(), 1, "user")?;
    let branches = pki
        .console_peer_pool()
        .branch_client(primary.rpc_addr(), Duration::from_secs(5))?;

    // One bucket on every MicroStoreShard 0..3.
    let mut buckets: BTreeMap<u32, (String, DatasetId)> = BTreeMap::new();
    for i in 0..128u32 {
        let name = format!("w17c-bucket-{i}");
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
        let shard = p_router.shard_for_dataset_healthy(ds)?.shard_id;
        buckets.entry(shard).or_insert((name, ds));
        if buckets.len() == 4 {
            break;
        }
    }
    assert_eq!(buckets.len(), 4, "a bucket on every shard");

    for (&shard, (name, ds)) in &buckets {
        let id = branch_id(shard)?;
        match branches.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket(name.clone()),
            as_of: None,
            owner: None,
        }))? {
            BranchRpcResp::CreatedBranch(_) => {}
            other => panic!("unexpected CreateBranch resp: {other:?}"),
        }
        let key = BranchSelector {
            branch_name: Some(id.as_str().to_owned()),
            as_of_ms: None,
        }
        .encode_envelope("delta.txt")?;
        let payload = format!("branched-shard-{shard}").into_bytes();
        objs.put_object_bytes(*ds, &key, &payload, ObjectCondition::Missing, b"")?;
        let info = objs.head_object(*ds, &key)?;
        let mut got = Vec::new();
        objs.get_range(&info, 0, info.size, &mut got)?;
        assert_eq!(got, payload);
        assert!(matches!(
            objs.head_object(*ds, "delta.txt"),
            Err(Error::NotFound)
        ));

        p_router
            .shard_by_id(shard)
            .expect("primary shard")
            .runtime()
            .read_fence()?;
        assert_branched_overlay(&f_router, shard)?;
        // The Follower's replicated branch overlay stays write-fenced.
        let fenced = f_router
            .shard_by_id(shard)
            .expect("follower shard")
            .branch_store()
            .open_view(&id, None)?
            .put(b"fenced-key", b"nope");
        assert!(
            matches!(fenced, Err(Error::Conflict(_))),
            "follower shard {shard} must fence branch overlay writes"
        );
    }

    // Primary goes away; the Follower restarts and still serves every branched overlay.
    drop((p_router, f_router));
    primary.shutdown()?;
    follower.shutdown()?;
    f_cfg.network.rpc_bind = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0));
    let restarted = AgentNode::start(f_cfg)?;
    let r_router = restarted.microstore_router();
    for &shard in buckets.keys() {
        assert_branched_overlay(&r_router, shard)?;
    }
    restarted.shutdown()
}
