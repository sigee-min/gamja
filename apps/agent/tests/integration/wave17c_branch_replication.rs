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
