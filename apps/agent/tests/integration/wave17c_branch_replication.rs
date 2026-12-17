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
    // This direct follower read bypasses the agent branch router, which
    // normally attaches the main object service for typed bucket diffs.
    let registry = pool::branch::MergeApplierRegistry::new().with_s3_objects(ms.user_objects());
    let diff = ms
        .branch_store()
        .with_merge_registry(std::sync::Arc::new(registry))
        .diff_branches(&DiffBranchReq {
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
    // Each shard owns a distinct branch pair in the shared decision domain.
    let parent_id = |shard| BranchId::parse(format!("retire-parent-{shard}"));
    let live = DatasetId(101);
    let retiring = DatasetId(102);
    let kind = RetireKind::Bucket;
    let size = |id: u32| if id.is_multiple_of(2) { 64 } else { 128 };
    let fence = pins::retire_fence_key(retiring, kind);
    let mut cursors = BTreeMap::new();
    for shard in pair.primary().microstore_router().shards_from_id(None)? {
        let store = shard.branch_store();
        let parent = parent_id(shard.shard_id)?;
        for (branch_id, parent_branch) in [
            (parent.clone(), None),
            (
                BranchId::parse(format!("retire-child-{}", shard.shard_id))?,
                Some(parent.clone()),
            ),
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
        let parent = parent_id(shard.shard_id)?;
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
        branch_cow::{BRANCH_MAIN_LAST_GEN, pins},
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
        assert_zero_residual_storage(node, &[pins::PREFIX])?;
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

// Run the publisher synchronously on the paused writer's thread. The hook fires
// after logical staging and before taking the shared frontier guard.
fn publish_during_write(
    store: &pool::branch::BranchStore,
    id: &'static str,
    reserve_first: bool,
    write: impl FnOnce() -> Result<()>,
) -> Result<contracts::branch_stack::StackShardCut> {
    use std::sync::{Arc, OnceLock};
    if reserve_first {
        store.reserve_stack_cut(id, 1, &[], true)?;
    }
    let publisher = store.clone();
    let published = Arc::new(OnceLock::new());
    let result = published.clone();
    pool::branch::before_next_history_write(move || {
        if reserve_first {
            // Advance beyond the generation a writer could have staged on
            // entry. Scratch is local, so the peer must use the proven floor.
            let previous = publisher
                .resolve_as_of(contracts::branch::AsOfPoint::Latest)
                .unwrap();
            for _ in 0..4 {
                publisher.put_main(b"scratch", b"local").unwrap();
            }
            assert!(
                publisher
                    .resolve_as_of(contracts::branch::AsOfPoint::Latest)
                    .unwrap()
                    > previous + 1
            );
        } else {
            publisher.reserve_stack_cut(id, 1, &[], true).unwrap();
        }
        let sample = publisher.sample_stack_cut(id, 1).unwrap().unwrap();
        let cut = publisher.commit_stack_cut(&sample, 42).unwrap();
        publisher.verify_stack_cut_publication(id, &cut, 1).unwrap();
        result.set(cut).unwrap();
    });
    write()?;
    Ok(published
        .get()
        .expect("publisher ran before allocation")
        .clone())
}

struct CutWrite {
    id: &'static str,
    key: Vec<u8>,
    old: Vec<u8>,
    new: Vec<u8>,
    cut: contracts::branch_stack::StackShardCut,
}

fn cross_publication(node: &AgentNode, standalone: bool) -> Result<Vec<CutWrite>> {
    use super::replicated_pair::k4_table_spec;
    use contracts::{
        storage::{KvDurabilityPort, NoopKvDurabilityPort},
        table::{
            AttributeValue, KeyScalar, PutItemReq, ReturnValues, TableId, TableKey, TablePort,
        },
    };
    use rdb::storage::{
        branch_io::{LogicalMutation, read_persisted_commit_seq},
        keys::sequence_key,
    };

    let mut expected = Vec::new();
    for (index, id) in ["first-pin", "table-floor", "sql-floor"]
        .into_iter()
        .enumerate()
    {
        let shard = node.microstore_router().shard_by_id(index as u32).unwrap();
        let store = shard.branch_store();
        let durability: std::sync::Arc<dyn KvDurabilityPort> = if standalone {
            assert!(shard.runtime().quorum().is_none() && !shard.runtime().is_follower());
            std::sync::Arc::new(NoopKvDurabilityPort)
        } else {
            shard.kv_durability()
        };
        let (key, old, cut) = if index == 2 {
            let key = sequence_key(17, 42, 0);
            let manager = rdb::mvcc::TxManager::new();
            let put = |n: u64| {
                manager
                    .commit_ddl_mutations(
                        store.store(),
                        durability.as_ref(),
                        None,
                        None,
                        &[LogicalMutation::Put(key.clone(), n.to_be_bytes().to_vec())],
                    )
                    .unwrap();
                Ok(())
            };
            put(1)?;
            let cut = publish_during_write(&store, id, true, || put(2))?;
            let seq = read_persisted_commit_seq(store.store())?;
            assert_eq!(seq, manager.current_commit_seq());
            assert!(seq > cut.base_generation);
            (key, 1u64.to_be_bytes().to_vec(), cut)
        } else {
            let table_id = TableId(2249);
            let table = table::engine::TableEngine::with_bridge(
                store.store().clone(),
                durability,
                node.slab_fabric().clone(),
            );
            table.create_table(&k4_table_spec(id.into()).into_schema(table_id))?;
            let key = table::keys::row_key(
                table_id,
                &TableKey {
                    pk: KeyScalar::String("row".into()),
                    sk: Some(KeyScalar::Number("1".into())),
                },
            )?;
            let put = |value: &str| {
                table.put_item(&PutItemReq {
                    table_id,
                    item: BTreeMap::from([
                        ("pk".into(), AttributeValue::S("row".into())),
                        ("sk".into(), AttributeValue::N("1".into())),
                        ("value".into(), AttributeValue::S(value.into())),
                    ]),
                    condition: None,
                    return_values: ReturnValues::None,
                })?;
                Ok(())
            };
            put("old")?;
            let old = shard.get(&key)?.unwrap().to_vec();
            let cut = publish_during_write(&store, id, index == 1, || put("new"))?;
            (key, old, cut)
        };
        let new = shard.get(&key)?.unwrap().to_vec();
        assert_ne!(new, old);
        shard.runtime().read_fence()?;
        expected.push(CutWrite {
            id,
            key,
            old,
            new,
            cut,
        });
    }
    Ok(expected)
}

fn check_cut_writes(node: &AgentNode, expected: Vec<CutWrite>) -> Result<()> {
    use contracts::branch::AsOfPoint;
    for CutWrite {
        id,
        key,
        old,
        new,
        cut,
    } in expected
    {
        let shard = node.microstore_router().shard_by_id(cut.shard_id).unwrap();
        let store = shard.branch_store();
        store.activate_stack_cut(id, &cut, 2, &[], true)?;
        let point = AsOfPoint::Generation(cut.base_generation);
        assert_eq!(
            store
                .open_view(&BranchId::main(), Some(point))?
                .get(&key)?
                .unwrap(),
            old
        );
        assert_eq!(shard.get(&key)?.unwrap().as_slice(), new);
        let changes = store.changed_since(Some(&key), cut.base_generation, None, 2)?;
        assert_eq!(changes.keys.len(), 1);
        assert_eq!(changes.keys[0].key, key);
        assert!(changes.keys[0].generation > cut.base_generation);
        store.release_snapshot_anchor(id, 2)?;
        shard.runtime().read_fence()?;
    }
    Ok(())
}

#[test]
fn table_and_rdb_writers_crossing_publication_preserve_the_cut() -> Result<()> {
    use super::replicated_pair::{K4ReplicatedAgentPair, assert_zero_residual_storage};
    use contracts::branch_cow::pins;
    let mut pair = K4ReplicatedAgentPair::start("cut-writers", 95)?;
    let expected = cross_publication(pair.primary(), false)?;
    pair.restart(true)?;
    check_cut_writes(pair.primary(), expected)?;
    for node in [pair.primary(), pair.follower()] {
        assert_zero_residual_storage(node, &[pins::PREFIX])?;
    }
    pair.shutdown()
}

#[test]
fn standalone_table_and_rdb_writers_crossing_publication_preserve_the_cut() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "cut-local",
        "rack-a",
        &dir.path().join("data"),
        std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    let node = AgentNode::start(cfg.clone())?;
    let expected = cross_publication(&node, true)?;
    node.shutdown()?;
    let node = AgentNode::start(cfg)?;
    check_cut_writes(&node, expected)?;
    super::replicated_pair::assert_zero_residual_storage(
        &node,
        &[contracts::branch_cow::pins::PREFIX],
    )?;
    node.shutdown()
}

#[test]
fn pinned_block_checkpoint_after_promotion_preserves_the_cut() -> Result<()> {
    use super::replicated_pair::{K4ReplicatedAgentPair, assert_zero_residual_storage};
    use contracts::{
        block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
        branch::AsOfPoint,
        branch_cow::pins,
        routing::{OwnerEpoch, ShardId},
        storage::BLOCK_KEY_PREFIX,
    };
    let mut pair = K4ReplicatedAgentPair::start("cut-block", 96)?;
    let access = Access {
        volume: VolumeId([42; 16]),
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: [3; 16],
        },
    };
    let id = "block-cut";
    let cut = {
        let shard = pair.primary().microstore_router().shard_by_id(1).unwrap();
        let owner = shard.block_owner(access.shard);
        owner.create(access.volume, access.owner_epoch, SECTOR_BYTES as u64)?;
        owner.grant(access.volume, access.owner_epoch, access.attachment)?;
        owner.write_and_flush(access, 0, &[1; SECTOR_BYTES])?;
        let store = shard.branch_store();
        store.settle_stack_cut()?;
        shard.runtime().read_fence()?;
        // Start both nodes with the same materialized sector. Checkpointing
        // is independent of learning the committed approval order.
        pair.follower()
            .microstore_router()
            .shard_by_id(1)
            .unwrap()
            .branch_store()
            .settle_stack_cut()?;
        for _ in 0..24 {
            store.put_main(b"scratch", b"local")?;
        }
        store.reserve_stack_cut(id, 1, &[], true)?;
        let sample = store.sample_stack_cut(id, 1)?.unwrap();
        store.commit_stack_cut(&sample, 42)?
    };
    pair.restart(true)?;
    let old = access;
    let access = Access {
        attachment: Attachment {
            generation: 2,
            writer: [4; 16],
        },
        ..old
    };
    {
        let shard = pair.primary().microstore_router().shard_by_id(1).unwrap();
        let store = shard.branch_store();
        store.activate_stack_cut(id, &cut, 2, &[], true)?;
        assert!(shard.snapshot()?.generation() < cut.base_generation);
        // Block provisioning and attachment grants are owner-local barriers.
        // Only sector data travels in the replicated approval stream.
        let owner = shard.block_owner(access.shard);
        owner.create(access.volume, access.owner_epoch, SECTOR_BYTES as u64)?;
        owner.grant(access.volume, access.owner_epoch, access.attachment)?;
        let mut before = [0; SECTOR_BYTES];
        owner.read(access, 0, &mut before)?;
        assert_eq!(before, [1; SECTOR_BYTES]);
        assert!(owner.write(old, 0, &[3; SECTOR_BYTES]).is_err());
        owner.write_and_flush(access, 0, &[2; SECTOR_BYTES])?;
        store.settle_stack_cut()?;
        let changes = store.changed_since(Some(BLOCK_KEY_PREFIX), cut.base_generation, None, 2)?;
        assert_eq!(changes.keys.len(), 1);
        assert!(changes.keys[0].generation > cut.base_generation);
    }
    pair.restart(false)?;
    {
        let shard = pair.primary().microstore_router().shard_by_id(1).unwrap();
        let owner = shard.block_owner(access.shard);
        let mut bytes = [0; SECTOR_BYTES];
        owner.read(access, 0, &mut bytes)?;
        assert_eq!(bytes, [2; SECTOR_BYTES]);
        let clone = shard.clone_volume_cow_branch(
            access.shard,
            access.volume,
            BranchId::parse("block-snapshot")?,
            Some(AsOfPoint::Generation(cut.base_generation)),
            owner.slab_port().clone(),
        )?;
        clone.read(0, &mut bytes)?;
        assert_eq!(bytes, [1; SECTOR_BYTES]);
        let reopened = shard.open_volume_cow_branch(
            access.shard,
            access.volume,
            clone.branch_id().clone(),
            None,
            owner.slab_port().clone(),
        )?;
        clone.delete()?;
        // A reopened handle remains bound to its old reservation across ID reuse.
        let replacement = shard.clone_volume_cow_branch(
            access.shard,
            access.volume,
            clone.branch_id().clone(),
            None,
            owner.slab_port().clone(),
        )?;
        assert!(matches!(reopened.delete(), Err(Error::Conflict(_))));
        replacement.read(0, &mut bytes)?;
        assert_eq!(bytes, [2; SECTOR_BYTES]);
        replacement.delete()?;
        shard.branch_store().release_snapshot_anchor(id, 2)?;
        shard.runtime().read_fence()?;
    }
    for node in [pair.primary(), pair.follower()] {
        assert_zero_residual_storage(node, &[pins::PREFIX])?;
    }
    pair.shutdown()
}

mod competing_writers {
    use super::super::replicated_pair::{
        K4ReplicatedAgentPair, assert_zero_residual_storage, k4_table_spec,
    };
    use super::*;
    use contracts::{
        branch_cow::{BRANCH_MAIN_LAST_GEN, branch_hist_pair_keys, branch_hist_prefix, pins},
        storage::{KvBatchOp, KvDurabilityPort, NoopKvDurabilityPort},
        table::{
            AttributeValue, KeyScalar, PutItemReq, ReturnValues, TableId, TableKey, TablePort,
        },
    };
    use std::sync::{Arc, mpsc};

    const PIN: &str = "competing-writers";
    // Adjacent IDs select different write combiner shards.
    const A: TableId = TableId(2249);
    const B: TableId = TableId(2250);

    fn run_writers(node: &AgentNode, standalone: bool) -> Result<()> {
        let shard = node.microstore_router().shard_by_id(3).unwrap();
        let store = shard.branch_store();
        let durability: Arc<dyn KvDurabilityPort> = if standalone {
            assert!(shard.runtime().quorum().is_none() && !shard.runtime().is_follower());
            Arc::new(NoopKvDurabilityPort)
        } else {
            assert!(shard.runtime().quorum().is_some());
            shard.kv_durability()
        };
        let table = table::engine::TableEngine::with_bridge(
            store.store().clone(),
            durability,
            node.slab_fabric().clone(),
        );
        for (id, name) in [(A, "writer-a"), (B, "writer-b")] {
            table.create_table(&k4_table_spec(name.into()).into_schema(id))?;
        }
        store.reserve_stack_cut(PIN, 1, &[], true)?;
        shard.kv_durability().commit_replicated_batch(
            0,
            &[KvBatchOp::Put(BRANCH_MAIN_LAST_GEN, &100u64.to_be_bytes())],
            64,
        )?;
        {
            let snap = shard.snapshot()?;
            assert!(snap.generation() < 100);
            assert_eq!(snap.scan_prefix(pins::PREFIX, None, 2)?.entries.len(), 1);
            assert_eq!(
                snap.get(BRANCH_MAIN_LAST_GEN)?.unwrap().as_slice(),
                &100u64.to_be_bytes()
            );
        }
        let put = |table_id, value: &str| -> Result<()> {
            table.put_item(&PutItemReq {
                table_id,
                item: BTreeMap::from([
                    ("pk".into(), AttributeValue::S("row".into())),
                    ("sk".into(), AttributeValue::N("1".into())),
                    ("value".into(), AttributeValue::S(value.into())),
                ]),
                condition: None,
                return_values: ReturnValues::None,
            })?;
            Ok(())
        };

        // A cannot submit 101 until B has attempted to allocate from the
        // same floor. Without serialization B can finish both puts first.
        let (staged, start) = mpsc::channel();
        let (blocked, resume) = mpsc::channel();
        std::thread::scope(|scope| -> Result<()> {
            let put = &put;
            let first = scope.spawn(move || {
                pool::branch::after_next_history_allocation(move |generation| {
                    assert_eq!(generation, 101);
                    staged.send(()).unwrap();
                    resume.recv().expect("B must contend before A submits");
                });
                put(A, "first")
            });
            let second = scope.spawn(move || {
                start.recv().unwrap();
                pool::branch::on_history_contention(move || blocked.send(()).unwrap());
                put(B, "second")?;
                put(B, "third")
            });
            first.join().unwrap()?;
            second.join().unwrap()
        })?;
        shard.runtime().read_fence()?;
        verify(node)
    }

    fn verify(node: &AgentNode) -> Result<()> {
        let shard = node.microstore_router().shard_by_id(3).unwrap();
        let snap = shard.snapshot()?;
        assert_eq!(
            snap.get(BRANCH_MAIN_LAST_GEN)?.unwrap().as_slice(),
            &103u64.to_be_bytes()
        );
        for (id, generations) in [(A, &[101][..]), (B, &[102, 103][..])] {
            let key = table::keys::row_key(
                id,
                &TableKey {
                    pk: KeyScalar::String("row".into()),
                    sk: Some(KeyScalar::Number("1".into())),
                },
            )?;
            assert!(snap.get(&key)?.is_some());
            assert_eq!(
                snap.scan_prefix(&branch_hist_prefix(&key)?, None, 4)?
                    .entries
                    .len(),
                generations.len()
            );
            for &generation in generations {
                let (history, change) = branch_hist_pair_keys(&key, generation)?;
                assert!(snap.get(&history)?.is_some());
                assert!(snap.get(&change)?.is_some());
            }
        }
        Ok(())
    }

    #[test]
    fn ordered_table_history_survives_promotion() -> Result<()> {
        let mut pair = K4ReplicatedAgentPair::start("writers-repl", 97)?;
        run_writers(pair.primary(), false)?;
        pair.restart(true)?;
        verify(pair.primary())?;
        let shard = pair.primary().microstore_router().shard_by_id(3).unwrap();
        shard.branch_store().release_snapshot_anchor(PIN, 1)?;
        shard.runtime().read_fence()?;
        for node in [pair.primary(), pair.follower()] {
            assert_zero_residual_storage(node, &[pins::PREFIX])?;
        }
        pair.shutdown()
    }

    #[test]
    fn ordered_table_history_survives_local_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = k4_agent_cfg(
            "writers-local",
            "rack-a",
            &dir.path().join("data"),
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        );
        let node = AgentNode::start(cfg.clone())?;
        run_writers(&node, true)?;
        node.shutdown()?;
        let node = AgentNode::start(cfg)?;
        verify(&node)?;
        node.microstore_router()
            .shard_by_id(3)
            .unwrap()
            .branch_store()
            .release_snapshot_anchor(PIN, 1)?;
        assert_zero_residual_storage(&node, &[pins::PREFIX])?;
        node.shutdown()
    }
}

mod owned_pins {
    use super::*;
    use contracts::{
        branch::{AsOfPoint, DeleteBranchReq},
        branch_cow::pins::{self, HistoryPinKind as Kind, HistoryPinScope as Scope},
        branch_stack::stack_anchor_branch_id,
        table::decision::BranchPhase,
    };
    use pool::branch::{AnchorPhase, BranchStore};
    use std::{collections::BTreeSet, sync::Arc};
    use volume::{Limits, Store};

    const STACK: &str = "pin-cost";

    fn member(i: usize) -> Result<BranchId> {
        BranchId::parse(format!("stk/{STACK}/s3-{i}"))
    }

    fn create(store: &BranchStore, i: usize) -> Result<()> {
        let req = CreateBranchReq {
            branch_id: member(i)?,
            parent_branch: None,
            scope: BranchScope::Bucket(format!("photos-{i}")),
            as_of: None,
            owner: None,
        };
        let dataset = Some(DatasetId(i as u64 + 1));
        if let Some(port) = store.mounted_writer()? {
            let hold = port.reserve_install(&req, store.store().id(), STACK.as_bytes())?;
            store.install_member(&req, STACK, 1, dataset, Some(&hold), || Ok(()))?;
            hold.successor(BranchPhase::Live)?
                .publish(port.as_ref(), Some(&hold))?;
        } else {
            store.fenced_create_branch_for_dataset(&req, STACK, 1, dataset)?;
        }
        Ok(())
    }

    fn remove(store: &BranchStore, i: usize, phase: AnchorPhase) -> Result<()> {
        let req = DeleteBranchReq {
            branch_id: member(i)?,
        };
        let Some(port) = store.mounted_writer()? else {
            return store.fenced_delete_branch(&req, STACK, 2, phase);
        };
        let stamp = store.member_stamp(STACK, &req.branch_id)?.unwrap();
        let release = match stamp.phase {
            BranchPhase::Creating => port.reserve_release(&stamp, store.store().id())?,
            BranchPhase::Deleting => stamp,
            other => panic!("unexpected member stamp {other:?}"),
        };
        store.release_member(&req, STACK, 2, phase, Some(&release))?;
        release
            .successor(BranchPhase::Vacant)?
            .publish(port.as_ref(), Some(&release))?;
        Ok(())
    }

    fn remaining(store: &BranchStore) -> Result<BTreeSet<Vec<u8>>> {
        let snap = store.store().snapshot()?;
        let mut keys = BTreeSet::new();
        volume::PageCursorIter::snapshot(&snap, pins::PREFIX, 64).visit(|key, _| {
            keys.insert(key.to_vec());
            Ok(())
        })?;
        Ok(keys)
    }

    fn measure(n: usize, unrelated: u64, phase: AnchorPhase) -> Result<[u64; 3]> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pins");
        let raw = Arc::new(Store::new(
            volume::device::Group::create_image(&image, 64 << 20)?,
            Limits::default(),
        )?);

        let store = BranchStore::new(raw.clone());
        let ids: Vec<_> = (1..=n as u64).map(DatasetId).collect();
        let anchor = stack_anchor_branch_id(STACK)?;
        let old = store.resolve_as_of(AsOfPoint::Latest)?;
        let mut expected = BTreeSet::new();
        let seed = |generation: u64, expected: &mut BTreeSet<_>| -> Result<()> {
            raw.transaction(|tx| {
                for i in 0..unrelated {
                    let key = pins::key(
                        generation,
                        Scope::Dataset(DatasetId(1000 + i)),
                        Kind::PitSaga,
                        &BranchId::parse("other")?,
                    );
                    tx.put(&key, &[])?;
                    expected.insert(key);
                }
                Ok(())
            })
        };
        store.reserve_stack_cut(STACK, 1, &ids, false)?;
        seed(old, &mut expected)?;
        store.put_main(b"move", b"new")?;
        let sample = store.sample_stack_cut(STACK, 1)?.unwrap();
        let cut = store.commit_stack_cut(&sample, 42)?;
        let generation = cut.base_generation;
        assert!(generation > old);
        let start = raw.logical_key_reads();
        store.activate_stack_cut(STACK, &cut, 1, &ids, false)?;
        let shift = raw.logical_key_reads() - start;
        assert!(
            raw.snapshot()?
                .get(&pins::owner_key(old, Kind::PitSaga, &anchor))?
                .is_none()
        );
        seed(generation, &mut expected)?;
        let unrelated_keys = expected.clone();
        for (i, &dataset) in ids.iter().enumerate() {
            create(&store, i)?;
            expected.insert(pins::key(
                generation,
                Scope::Dataset(dataset),
                Kind::PitSaga,
                &anchor,
            ));
            expected.insert(pins::key(
                generation,
                Scope::Dataset(dataset),
                Kind::Branch,
                &member(i)?,
            ));
        }
        assert_eq!(remaining(&store)?, expected);
        store.fence_snapshot_anchor(STACK, 2, phase)?;
        let start = raw.logical_key_reads();
        for (i, &dataset) in ids.iter().enumerate().take(n / 2) {
            remove(&store, i, phase)?;
            expected.remove(&pins::key(
                generation,
                Scope::Dataset(dataset),
                Kind::Branch,
                &member(i)?,
            ));
        }
        let first = raw.logical_key_reads() - start;
        drop((store, raw));
        let raw = Arc::new(Store::open(&[image], Limits::default())?);
        let store = BranchStore::new(raw.clone());
        assert_eq!(remaining(&store)?, expected);
        assert!(store.release_snapshot_anchor(STACK, 1).is_err());
        let start = raw.logical_key_reads();
        for i in n / 2..n {
            remove(&store, i, phase)?;
        }
        let members = first + raw.logical_key_reads() - start;
        let start = raw.logical_key_reads();
        store.release_snapshot_anchor(STACK, 2)?;
        let release = raw.logical_key_reads() - start;
        store.release_snapshot_anchor(STACK, 2)?;
        assert_eq!(remaining(&store)?, unrelated_keys);
        let snap = raw.snapshot()?;
        for i in 0..n {
            assert!(
                snap.get(&pins::owner_key(generation, Kind::Branch, &member(i)?))?
                    .is_none()
            );
        }
        assert!(
            snap.get(&pins::owner_key(generation, Kind::PitSaga, &anchor))?
                .is_none()
        );
        Ok([shift, members, release])
    }

    #[test]
    fn release_visits_only_the_owned_cohort() -> Result<()> {
        for n in [1, 8, 64] {
            for phase in [AnchorPhase::Compensating, AnchorPhase::Deleting] {
                let baseline = measure(n, 0, phase)?;
                let populated = measure(n, 160, phase)?;
                let count = n as u64;
                // Reservation shift, member cleanup across reopen, anchor release.
                // Each member also verifies its incarnation and reservation stamp,
                // guards the frame and anchor, and checks the final tombstone.
                assert_eq!(baseline, [10 + 4 * count, 11 * count, count + 2]);
                assert_eq!(baseline, populated);
            }
        }
        Ok(())
    }

    #[test]
    fn empty_fence_skips_discovery_and_missing_owner_fails_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("compat");
        let raw = Arc::new(Store::new(
            volume::device::Group::create_image(&image, 64 << 20)?,
            Limits::default(),
        )?);
        let store = BranchStore::new(raw.clone());
        let anchor = stack_anchor_branch_id(STACK)?;
        let foreign = pins::key(
            0,
            Scope::Dataset(DatasetId(9)),
            Kind::PitSaga,
            &BranchId::parse("other")?,
        );
        raw.transaction(|tx| {
            tx.put(&foreign, b"invalid")?;
            Ok(())
        })?;
        // A shard fenced before acquisition must never decode the unrelated record.
        store.fence_snapshot_anchor(STACK, 1, AnchorPhase::Compensating)?;
        store.release_snapshot_anchor(STACK, 1)?;
        assert_eq!(
            raw.snapshot()?.get(&foreign)?.unwrap().as_slice(),
            b"invalid"
        );
        raw.transaction(|tx| {
            tx.put(&foreign, &[])?;
            Ok(())
        })?;

        let cut = store.anchor_snapshot_cut_for_datasets(
            "legacy",
            AsOfPoint::Latest,
            None,
            1,
            &[DatasetId(7)],
            false,
        )?;
        let old = stack_anchor_branch_id("legacy")?;
        let owner = pins::owner_key(cut.base_generation, Kind::PitSaga, &old);
        let owned_pin = pins::key(
            cut.base_generation,
            Scope::Dataset(DatasetId(7)),
            Kind::PitSaga,
            &old,
        );
        raw.transaction(|tx| {
            tx.put(&owner, b"bad")?;
            Ok(())
        })?;
        assert!(matches!(
            store.release_snapshot_anchor("legacy", 1),
            Err(model::Error::Corruption(_))
        ));
        assert!(remaining(&store)?.contains(&owned_pin));
        // Missing required ownership must stop destructive release before mutation.
        raw.transaction(|tx| {
            tx.delete(&owner)?;
            Ok(())
        })?;
        assert!(matches!(
            store.release_snapshot_anchor("legacy", 1),
            Err(model::Error::Corruption(_))
        ));
        assert_eq!(remaining(&store)?, BTreeSet::from([foreign, owned_pin]));
        assert!(
            raw.snapshot()?
                .get(&pins::owner_key(0, Kind::PitSaga, &anchor))?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn promoted_member_cleanup_preserves_foreign_pins() -> Result<()> {
        use super::super::replicated_pair::K4ReplicatedAgentPair;
        let mut pair = K4ReplicatedAgentPair::start("pin-release", 103)?;
        let foreign = BranchId::parse("other")?;
        let mut expected = Vec::new();
        for shard in pair.primary().microstore_router().shards().iter() {
            let store = shard.branch_store();
            let first = 2 * shard.shard_id as usize;
            let cut = store.anchor_snapshot_cut_for_datasets(
                STACK,
                AsOfPoint::Latest,
                None,
                1,
                &[DatasetId(first as u64 + 1), DatasetId(first as u64 + 2)],
                false,
            )?;
            store.pin_history(DatasetId(9), cut.base_generation, Kind::Branch, &foreign)?;
            expected.push(pins::key(
                cut.base_generation,
                Scope::Dataset(DatasetId(9)),
                Kind::Branch,
                &foreign,
            ));
            create(&store, first)?;
            create(&store, first + 1)?;
            store.fence_snapshot_anchor(STACK, 2, AnchorPhase::Deleting)?;
            remove(&store, first, AnchorPhase::Deleting)?;
        }
        assert_eq!(expected.len(), 4);
        pair.restart(true)?;
        for (shard, key) in pair
            .primary()
            .microstore_router()
            .shards()
            .iter()
            .zip(&expected)
        {
            let store = shard.branch_store();
            let first = 2 * shard.shard_id as usize;
            remove(&store, first, AnchorPhase::Deleting)?;
            remove(&store, first + 1, AnchorPhase::Deleting)?;
            store.release_snapshot_anchor(STACK, 2)?;
            let generation = pins::decode(key, &[])?.generation;
            assert_eq!(remaining(&store)?, BTreeSet::from([key.clone()]));
            store.unpin_history(DatasetId(9), generation, Kind::Branch, &foreign)?;
            shard.runtime().read_fence()?;
        }
        for node in [pair.primary(), pair.follower()] {
            for (shard, key) in node.microstore_router().shards().iter().zip(&expected) {
                let store = shard.branch_store();
                let first = 2 * shard.shard_id as usize;
                assert!(remaining(&store)?.is_empty());
                let generation = pins::decode(key, &[])?.generation;
                let snap = store.store().snapshot()?;
                for (kind, id) in [
                    (Kind::PitSaga, stack_anchor_branch_id(STACK)?),
                    (Kind::Branch, member(first)?),
                    (Kind::Branch, member(first + 1)?),
                ] {
                    assert!(snap.get(&pins::owner_key(generation, kind, &id))?.is_none());
                }
            }
        }
        pair.shutdown()
    }
}
