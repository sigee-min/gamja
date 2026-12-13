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

#[test]
fn fenced_retirement_resumes_after_promotion_without_revisiting_leading_rows() -> Result<()> {
    use super::replicated_pair::{K4ReplicatedAgentPair, assert_zero_residual_storage};
    use contracts::{
        branch_cow::{BRANCH_OHIST_PREFIX, BRANCH_OVERLAY_PREFIX, branch_obj_key, pins},
        containers::RetireKind,
    };
    let mut pair = K4ReplicatedAgentPair::start("retire-history", 83)?;
    let parent = BranchId::parse("retire-parent")?;
    let live = DatasetId(101);
    let retiring = DatasetId(102);
    let kind = RetireKind::Bucket;
    let size = |id: u32| if id.is_multiple_of(2) { 64 } else { 128 };
    let fence = pins::retire_fence_key(retiring, kind);
    let mut cursors = BTreeMap::new();
    for shard in pair.primary().microstore_router().shards_from_id(None)? {
        let store = shard.branch_store();
        for (branch_id, parent_branch) in [
            (parent.clone(), None),
            (BranchId::parse("retire-child")?, Some(parent.clone())),
        ] {
            store.create_branch(&CreateBranchReq {
                branch_id,
                parent_branch,
                scope: BranchScope::Bucket("history".into()),
                as_of: None,
                owner: None,
            })?;
        }
        let view = store.open_view(&parent, None)?;
        for ds in [live, retiring] {
            let keys = (0..size(shard.shard_id))
                .map(|n| branch_obj_key(ds, &format!("key-{n}")))
                .collect::<Result<Vec<_>>>()?;
            for chunk in keys.chunks(32) {
                let ops: Vec<_> = chunk
                    .iter()
                    .map(|key| (key.as_slice(), Some(b"value".as_slice())))
                    .collect();
                view.write_batch(&ops)?;
            }
        }
        store.fence_dataset_history(retiring, kind)?;
        // A whole page of unrelated keys still advances the durable cursor.
        assert!(store.purge_dataset_history_batch(retiring, kind)?);
        // Also commit the first deletion batch, then lose the caller's progress.
        for _ in 0..size(shard.shard_id) / 64 {
            assert!(store.purge_dataset_history_batch(retiring, kind)?);
        }
        shard.runtime().read_fence()?;
        let cursor = shard.snapshot()?.get(&fence)?.unwrap().to_vec();
        assert!(cursor.starts_with(BRANCH_OVERLAY_PREFIX));
        cursors.insert(shard.shard_id, cursor);
    }
    assert_eq!(cursors.len(), 4);
    pair.restart(true)?;
    for shard in pair.primary().microstore_router().shards_from_id(None)? {
        let store = shard.branch_store();
        store.fence_dataset_history(retiring, kind)?;
        assert_eq!(
            shard.snapshot()?.get(&fence)?.unwrap().as_slice(),
            cursors[&shard.shard_id]
        );
        let n = size(shard.shard_id);
        let mut pages = 1 + n / 64;
        while store.purge_dataset_history_batch(retiring, kind)? {
            pages += 1;
            assert!(pages <= 4 * n / 64);
        }
        assert_eq!(pages, 4 * n / 64);
        let view = store.open_view(&parent, None)?;
        for i in 0..n {
            let key = format!("key-{i}");
            assert!(view.get(&branch_obj_key(retiring, &key)?)?.is_none());
            assert_eq!(
                view.get(&branch_obj_key(live, &key)?)?.as_deref(),
                Some(b"value".as_slice())
            );
        }
        store.clear_dataset_history_fence(retiring, kind)?;
        store.fence_dataset_history(live, kind)?;
        while store.purge_dataset_history_batch(live, kind)? {}
        store.clear_dataset_history_fence(live, kind)?;
        shard.runtime().read_fence()?;
    }
    for node in [pair.primary(), pair.follower()] {
        assert_zero_residual_storage(
            node,
            &[
                BRANCH_OVERLAY_PREFIX,
                BRANCH_OHIST_PREFIX,
                pins::RETIRE_FENCE_PREFIX,
            ],
        )?;
    }
    pair.shutdown()
}

#[test]
fn promote_after_initial_publication() -> Result<()> {
    use super::replicated_pair::{K4ReplicatedAgentPair, assert_zero_residual_storage};
    use contracts::{
        branch::AsOfPoint,
        branch_cow::{BRANCH_MAIN_LAST_GEN, BRANCH_PIN_PREFIX},
        storage::TABLE_KEY_PREFIX,
    };

    let mut pair = K4ReplicatedAgentPair::start("stack-frontier", 93)?;
    let id = "published-cut";
    let key = [TABLE_KEY_PREFIX, b"cut-test"].concat();
    let cuts = {
        let primary = pair.primary().microstore_router();
        let follower = pair.follower().microstore_router();
        let stores: Vec<_> = primary
            .shards()
            .iter()
            .map(|shard| shard.branch_store())
            .collect();
        assert_eq!(stores.len(), 4);
        for (i, store) in stores.iter().enumerate() {
            store.put_main(&key, b"before")?;
            // Non-routed scratch writes deliberately advance only this local volume.
            for _ in 0..(8 + i) {
                store.put_main(b"scratch", b"local")?;
            }
            store.reserve_stack_cut(id, 1, &[], true)?;
            assert!(
                store
                    .anchor_snapshot_cut(id, AsOfPoint::Generation(100), Some(42), 1)
                    .is_err()
            );
            assert!(matches!(
                store.resolve_as_of(AsOfPoint::Generation(u64::MAX)),
                Err(Error::NotFound)
            ));
        }
        let first = stores[1].sample_stack_cut(id, 1)?.unwrap();
        let other = primary.shard_by_id(2).unwrap();
        let before = other
            .snapshot()?
            .get(BRANCH_MAIN_LAST_GEN)?
            .unwrap()
            .to_vec();
        assert!(stores[2].commit_stack_cut(&first, 41).is_err());
        assert_eq!(
            other
                .snapshot()?
                .get(BRANCH_MAIN_LAST_GEN)?
                .unwrap()
                .as_ref(),
            before.as_slice()
        );
        let abandoned = stores[1].commit_stack_cut(&first, 41)?;
        let mut absent = abandoned.clone();
        absent.shard_id = 2;
        absent.base_generation = stores[2].resolve_as_of(AsOfPoint::Latest)?;
        assert!(
            stores[2]
                .activate_stack_cut(id, &absent, 2, &[], true)
                .is_err()
        );
        assert!(
            stores[2]
                .activate_stack_cut(id, &abandoned, 2, &[], true)
                .is_err()
        );
        // A takeover before publication must resample all shards under its own epoch.
        for store in &stores {
            store.reserve_stack_cut(id, 2, &[], true)?;
        }
        assert!(stores[1].commit_stack_cut(&first, 42).is_err());
        assert!(
            stores[1]
                .activate_stack_cut(id, &abandoned, 2, &[], true)
                .is_err()
        );
        let stale = stores[3].sample_stack_cut(id, 2)?.unwrap();
        stores[3].record_timestamp(40)?;
        assert!(stores[3].commit_stack_cut(&stale, 42).is_err());
        // Routed secondary approvals can leave pending records on shard zero.
        for store in stores.iter().rev() {
            store.reserve_stack_cut(id, 2, &[], true)?;
        }
        let sample = || {
            stores
                .iter()
                .map(|store| store.sample_stack_cut(id, 2)?.ok_or(Error::NotFound))
                .collect::<Result<Vec<_>>>()
        };
        let stable = sample()?;
        assert_eq!(stable, sample()?);
        let mut cuts = Vec::new();
        for (store, observation) in stores.iter().zip(&stable) {
            let cut = store.commit_stack_cut(observation, 42)?;
            let peer = follower.shard_by_id(cut.shard_id).unwrap();
            assert!(
                peer.branch_store()
                    .commit_stack_cut(observation, 42)
                    .is_err()
            );
            assert!(peer.snapshot()?.generation() < cut.base_generation);
            cuts.push(cut);
        }
        for (store, cut) in stores.iter().zip(&cuts) {
            store.verify_stack_cut_publication(id, cut, 2)?;
        }
        cuts
    };
    // Crash immediately after publishing the vector, before any anchor activation.
    pair.restart(true)?;
    for cut in &cuts {
        let shard = pair
            .primary()
            .microstore_router()
            .shard_by_id(cut.shard_id)
            .unwrap();
        let store = shard.branch_store();
        assert!(store.verify_stack_cut_publication(id, cut, 2).is_err());
        let mut forged = cut.clone();
        forged.proof = None;
        assert!(store.activate_stack_cut(id, &forged, 3, &[], true).is_err());
        forged = cut.clone();
        forged.proof.as_mut().unwrap().approval_order += 1;
        assert!(store.activate_stack_cut(id, &forged, 3, &[], true).is_err());
        forged = cut.clone();
        forged.base_generation = 100;
        assert!(store.activate_stack_cut(id, &forged, 3, &[], true).is_err());
        let anchor = store.activate_stack_cut(id, cut, 3, &[], true)?;
        assert_eq!(anchor.base_generation, cut.base_generation);
        assert_eq!(anchor, store.activate_stack_cut(id, cut, 3, &[], true)?);
        assert!(store.activate_stack_cut(id, cut, 2, &[], true).is_err());
        let first = store.put_main(&key, b"after")?;
        assert!(first > cut.base_generation);
        assert!(store.put_main(&key, b"later")? > first);
    }
    pair.restart(false)?;
    for cut in &cuts {
        let store = pair
            .primary()
            .microstore_router()
            .shard_by_id(cut.shard_id)
            .unwrap()
            .branch_store();
        store.activate_stack_cut(id, cut, 4, &[], true)?;
        let point = AsOfPoint::Generation(cut.base_generation);
        assert_eq!(store.resolve_as_of(point)?, cut.base_generation);
        assert_eq!(
            store
                .open_view(&BranchId::main(), Some(point))?
                .get(&key)?
                .unwrap(),
            b"before"
        );
        assert_eq!(
            store
                .open_view(&BranchId::main(), None)?
                .get(&key)?
                .unwrap(),
            b"later"
        );
        store.release_snapshot_anchor(id, 4)?;
        pair.primary()
            .microstore_router()
            .shard_by_id(cut.shard_id)
            .unwrap()
            .runtime()
            .read_fence()?;
    }
    for node in [pair.primary(), pair.follower()] {
        assert_zero_residual_storage(node, &[BRANCH_PIN_PREFIX])?;
        for shard in node.microstore_router().shards().iter() {
            assert_eq!(
                shard
                    .snapshot()?
                    .scan_prefix(contracts::branch_cow::BRANCH_ANCHOR_PREFIX, None, 2)?
                    .entries
                    .len(),
                1
            );
        }
    }
    assert!(contracts::branch_cow::next_history_generation(1, u64::MAX).is_err());
    pair.shutdown()
}

#[test]
fn promoted_cut_survives_typed_bucket_diff_and_merge() -> Result<()> {
    use super::replicated_pair::K4ReplicatedAgentPair;
    use contracts::branch::{MergeBranchReq, MergeStrategy};
    let mut pair = K4ReplicatedAgentPair::start("cut-merge", 94)?;
    let pki = test_pki();
    let name = "cut-merge-bucket";
    let dataset = DatasetId(
        pki.catalog(pair.primary().rpc_addr())?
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
    let id = "merge-cut";
    let cut = {
        let shard = pair
            .primary()
            .microstore_router()
            .pin_dataset_healthy(dataset)?;
        let store = shard.branch_store();
        for _ in 0..24 {
            store.put_main(b"scratch", b"local")?;
        }
        store.reserve_stack_cut(id, 1, &[dataset], false)?;
        let sample = store.sample_stack_cut(id, 1)?.unwrap();
        store.commit_stack_cut(&sample, 42)?
    };
    pair.restart(true)?;
    {
        let addr = pair.primary().rpc_addr();
        let shard = pair
            .primary()
            .microstore_router()
            .shard_by_id(cut.shard_id)
            .unwrap();
        let store = shard.branch_store();
        store.activate_stack_cut(id, &cut, 2, &[dataset], false)?;
        let client = pki
            .console_peer_pool()
            .branch_client(addr, Duration::from_secs(5))?;
        let source = branch_id(cut.shard_id)?;
        client.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: source.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket(name.into()),
            as_of: None,
            owner: None,
        }))?;
        let key = BranchSelector {
            branch_name: Some(source.to_string()),
            as_of_ms: None,
        }
        .encode_envelope("delta.txt")?;
        let objects = pki.objects(addr, 1, "user")?;
        objects.put_object_bytes(dataset, &key, b"merged", ObjectCondition::Missing, b"")?;
        assert_branched_overlay(&pair.primary().microstore_router(), cut.shard_id)?;
        let BranchRpcResp::Merge(report) =
            client.call(&BranchRpcReq::MergeBranch(MergeBranchReq {
                source_branch: source,
                target_branch: BranchId::main(),
                strategy: MergeStrategy::FailOnConflict,
                merge_id: Some("cut-merge".into()),
            }))?
        else {
            panic!("missing merge report")
        };
        assert_eq!(report.applied, 1);
        assert!(report.committed_generation.unwrap() > cut.base_generation);
        let raw = contracts::branch_cow::branch_obj_key(dataset, "delta.txt")?;
        assert_eq!(
            store
                .changed_since(Some(&raw), cut.base_generation, None, 4)?
                .keys
                .len(),
            1
        );
        store.release_snapshot_anchor(id, 2)?;
    }
    pair.shutdown()
}
