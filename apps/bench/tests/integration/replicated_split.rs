#![allow(clippy::unwrap_used, clippy::expect_used)]
pub use gamja_agent::test_support::replicated_pair;

use contracts::{
    agent::AgentAdmin,
    controller::{AgentRecord, ReplicaGroupRecord},
    table::{
        AttributeType, AttributeValue, GetItemReq, GlobalSecondaryIndex, KeyAttribute, KeyScalar,
        KeySchema, PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionRange, Projection,
        PutItemReq, ReturnValues, SplitSealReq, SplitSealRole, TableId, TableKey, TablePort,
    },
};
use gamja_controller::{
    config::ControllerConfig,
    consensus::ConsensusEngine,
    split_test_support::{self as split, Stop},
    store::{ControllerCommand, ControllerStore, TableSplitPhase},
};
use model::{Error, Result};
use replicated_pair::{
    K4ReplicatedAgentPair as Pair, assert_zero_residual_storage, gid, k4_table_spec, rid, test_pki,
};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use transport::{SplitPartitionRequest, TableSplitPort};

fn open(dir: &Path) -> Result<Arc<ConsensusEngine>> {
    let cfg: ControllerConfig = serde_json::from_value(serde_json::json!({
        "cluster_id":"agent-integration-shared-ca","group_id":gid(90).to_hex(),
        "replica_id":rid(90).to_hex(),"node_id":"ctrl-1","bind":"127.0.0.1:7443",
        "advertise_addr":"https://127.0.0.1:7443","state_dir":dir,"peers":[]
    }))
    .unwrap();
    let store = ControllerStore::open(dir, cfg.group_id, cfg.replica_id)?;
    let (ca, cert, key) = test_pki().ctrl_tls();
    ConsensusEngine::new(
        cfg,
        Arc::new(store),
        ca.to_vec(),
        cert.to_vec(),
        zeroize::Zeroizing::new(key.to_vec()),
    )
}

fn commit(c: &ConsensusEngine, command: ControllerCommand) -> Result<()> {
    c.propose(command)?.into_result()?;
    Ok(())
}

fn register(c: &ConsensusEngine, pair: &Pair) -> Result<ReplicaGroupRecord> {
    for shard in pair.primary().microstore_router().shards().iter() {
        shard.runtime().read_fence()?;
    }
    let p = test_pki().admin(pair.primary().rpc_addr())?.status()?;
    let f = test_pki().admin(pair.follower().rpc_addr())?.status()?;
    let group = ReplicaGroupRecord {
        group_id: p.group_id.unwrap(),
        leader_replica: p.replica_id,
        term: p.last_term,
        members: vec![p.replica_id, f.replica_id],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    commit(
        c,
        ControllerCommand::UpsertReplicaGroup {
            record: Box::new(group.clone()),
        },
    )?;
    for (s, node) in [(p, pair.primary()), (f, pair.follower())] {
        commit(
            c,
            ControllerCommand::UpsertAgent {
                record: Box::new(AgentRecord {
                    replica_id: s.replica_id,
                    pool_id: s.pool_id.clone(),
                    node_id: s.node_id.clone(),
                    rack: s.rack.clone(),
                    rpc_addr: node.rpc_addr().to_string(),
                    metrics_addr: None,
                    role: s.role,
                    node_state: s.node_state,
                    last_heartbeat_ms: model::time::now_ms(),
                    last_status: Some(s),
                    zone: None,
                    media_class: None,
                    tier_role: None,
                    labels: Default::default(),
                    primary_affinity: None,
                    disks: Vec::new(),
                }),
            },
        )?;
    }
    Ok(group)
}

fn put(table_id: TableId, pk: &str, value: &str) -> PutItemReq {
    PutItemReq {
        table_id,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("ts".into(), AttributeValue::N("1".into())),
            ("value".into(), AttributeValue::S(value.into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    }
}

fn get(table_id: TableId, pk: &str) -> GetItemReq {
    GetItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    }
}

fn verify_storage(
    pair: &Pair,
    tid: TableId,
    op: u64,
    role: SplitSealRole,
    rows: usize,
) -> Result<()> {
    for shard in pair.primary().microstore_router().shards().iter() {
        shard.runtime().read_fence()?;
    }
    for node in [pair.primary(), pair.follower()] {
        let state = node
            .table_router()
            .unwrap()
            .engine_for_table(tid)?
            .engine()
            .split_state(tid)?;
        assert_eq!(
            (state.owner_token, state.retired_op_watermark, state.role),
            (0, op, role)
        );
        for prefix in [
            table::keys::row_prefix(tid)?,
            table::keys::lsi_table_prefix(tid)?,
        ] {
            let mut count = 0;
            for shard in node.microstore_router().shards().iter() {
                count += shard
                    .snapshot()?
                    .scan_prefix(&prefix, None, volume::tree::MAX_SCAN)?
                    .entries
                    .len();
            }
            assert_eq!(count, rows, "unexpected entries under {prefix:?}");
        }
        assert_zero_residual_storage(node, &[&table::keys::meta_key(tid, b"split_page/")?])?;
    }
    Ok(())
}

#[test]
fn replicated_split_recovers_copy_and_seal_on_promoted_primaries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut source = Pair::start("split-src", 81)?;
    let mut target = Pair::start_with_members("split-dst", 82, [3, 4])?;
    let router = source.primary().table_router().unwrap();
    let mut spec = k4_table_spec("split_k4".into());
    spec.gsis.push(GlobalSecondaryIndex {
        name: "by_pk".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::KeysOnly,
    });
    let schema = router.create_table(&spec)?;
    let tid = schema.id;
    let other = router
        .create_table(&k4_table_spec("unrelated_k4".into()))?
        .id;
    drop(router);
    let src = test_pki().table(source.primary().rpc_addr())?;
    src.put_item(&put(tid, "a", "lower"))?;
    src.put_item(&put(tid, "z", "warm"))?;
    src.put_item(&put(other, "z", "untouched"))?;
    for i in 0..40 {
        src.put_item(&put(tid, &format!("zz-{i:02}"), &"x".repeat(2048)))?;
    }
    let c = open(dir.path())?;
    let initial = register(&c, &source)?;
    register(&c, &target)?;
    let part = c.store().allocate_partition_id();
    let original = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: part,
            table_id: tid,
            start_key: vec![],
            end_key: None,
            group_id: initial.group_id,
            epoch: 1,
        }],
    };
    commit(
        &c,
        ControllerCommand::CreateTable {
            schema: Box::new(schema),
            directory: Box::new(original.clone()),
            replica_groups: vec![],
            audit: None,
        },
    )?;
    let key = KeyScalar::String("m".into()).encode_order_key()?;
    let start = |c: &ConsensusEngine| {
        let req = SplitPartitionRequest {
            table_id: tid,
            partition_id: part,
            expected_epoch: Some(1),
            split_key: Some(key.clone()),
        };
        let caller = pki::PeerPrincipal {
            fingerprint: [7; 16],
            role: pki::PeerRole::CliAdmin,
            node_id: "split-test".into(),
        };
        let err = split::start(c, &caller, req, Stop::Copy).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown(_)), "{err:?}");
        let op = c.store().get_table_split_op(tid).unwrap();
        assert_eq!(op.phase, TableSplitPhase::Preparing);
        op.op_id
    };
    let first = start(&c);
    let stale_target = c.store().get_table_split_op(tid).unwrap().target_group;
    let old_seal = SplitSealReq::target_seal(tid, key.clone(), None, first);
    let old_abort = SplitSealReq::target_abort(tid, key.clone(), None, first);
    let unbound = test_pki().table(target.primary().rpc_addr())?;
    assert!(unbound.seal_split_range(&old_abort).is_err());
    assert!(
        unbound
            .with_split_primary(gid(83), stale_target.leader_replica, stale_target.term)
            .seal_split_range(&old_abort)
            .is_err()
    );
    drop(c);
    target.restart(true)?;
    src.put_item(&put(tid, "z", "final"))?;
    let c = open(dir.path())?;
    register(&c, &target)?;
    assert!(split::recover(&c, Some(Stop::Sealed)).is_err());
    let op = c.store().get_table_split_op(tid).unwrap();
    assert_eq!((op.op_id, op.phase), (first, TableSplitPhase::Sealing));
    assert!(src.put_item(&put(tid, "z", "late")).is_err());
    for node in [target.primary(), target.follower()] {
        let stale = test_pki().table(node.rpc_addr())?.with_split_primary(
            stale_target.group_id,
            stale_target.leader_replica,
            stale_target.term,
        );
        assert!(stale.seal_split_range(&old_abort).is_err());
    }
    let delayed = split::delayed_flip(&op, &original)?;
    verify_storage(&target, tid, first, SplitSealRole::TargetComplete, 41)?;
    drop(c);

    let replacement = tempfile::tempdir()?;
    target.replace_follower(5, replacement.path())?;
    verify_storage(&target, tid, first, SplitSealRole::TargetComplete, 41)?;
    let c = open(dir.path())?;
    register(&c, &target)?;
    // The replacement group has moved to new endpoints and a higher term.
    // Until registration catches up no target RPC can complete.
    target.restart(false)?;
    assert!(split::recover(&c, None).is_err());
    assert_eq!(
        c.store().get_table_split_op(tid).unwrap().phase,
        TableSplitPhase::Aborting
    );
    src.put_item(&put(tid, "z", "restored"))?;
    verify_storage(&source, tid, first, SplitSealRole::SourceAbort, 42)?;
    verify_storage(&target, tid, first, SplitSealRole::TargetComplete, 41)?;
    let shadow = table::keys::split_gsi_prefix(tid)?;
    for node in [target.primary(), target.follower()] {
        let mut staged = 0;
        for shard in node.microstore_router().shards().iter() {
            staged += shard
                .snapshot()?
                .scan_prefix(&shadow, None, 1)?
                .entries
                .len();
        }
        assert!(staged > 0, "target cleanup must still be pending");
    }
    let replacement = register(&c, &target)?;
    assert!(split::recover(&c, Some(Stop::Restored)).is_err());
    assert_eq!(
        c.store().get_table_split_op(tid).unwrap().phase,
        TableSplitPhase::Aborting
    );
    assert!(commit(&c, delayed.clone()).is_err());
    drop(c);

    let c = open(dir.path())?;
    assert_eq!(split::recover(&c, None)?, 1);
    assert!(commit(&c, delayed).is_err());
    assert_eq!(c.store().get_partition_directory(tid)?, Some(original));
    assert_eq!(
        c.store().find_replica_group(gid(82))?.as_deref(),
        Some(&replacement)
    );
    assert!(c.store().get_table_split_op(tid).is_none());
    let dst = test_pki().table(target.primary().rpc_addr())?;
    let live = test_pki()
        .table(target.primary().rpc_addr())?
        .with_split_primary(
            replacement.group_id,
            replacement.leader_replica,
            replacement.term,
        );
    live.seal_split_range(&old_abort)?;
    assert!(live.seal_split_range(&old_seal).is_err());
    assert!(dst.route_key(tid, &key).is_err());
    assert!(dst.put_item(&put(tid, "z", "invalid")).is_err());
    verify_storage(&source, tid, first, SplitSealRole::SourceAbort, 42)?;
    verify_storage(&target, tid, first, SplitSealRole::TargetAbort, 0)?;
    for pair in [&source, &target] {
        for node in [pair.primary(), pair.follower()] {
            assert_zero_residual_storage(node, &[&shadow])?;
        }
    }
    assert_eq!(
        src.get_item(&get(other, "z"))?.item,
        Some(put(other, "z", "untouched").item)
    );

    let second = start(&c);
    assert!(second > first);
    assert!(live.seal_split_range(&old_abort).is_err());
    drop(c);
    target.restart(true)?;
    src.put_item(&put(tid, "z", "latest"))?;
    let c = open(dir.path())?;
    register(&c, &target)?;
    assert!(split::recover(&c, Some(Stop::Sealed)).is_err());
    assert_eq!(
        c.store().get_table_split_op(tid).unwrap().phase,
        TableSplitPhase::Sealing
    );
    verify_storage(&target, tid, second, SplitSealRole::TargetComplete, 41)?;
    drop(c);
    source.restart(true)?;
    target.restart(true)?;
    let c = open(dir.path())?;
    register(&c, &source)?;
    register(&c, &target)?;
    assert_eq!(split::recover(&c, None)?, 1);
    drop(c);
    let c = open(dir.path())?;
    assert_eq!(split::recover(&c, None)?, 0);
    assert!(c.store().get_table_split_op(tid).is_none());
    let published = c.store().get_partition_directory(tid)?.unwrap();
    assert_eq!(published.epoch, 2);
    assert_eq!(published.locate(&key)?.group_id, gid(82));
    assert_eq!(
        published
            .locate(&KeyScalar::String("a".into()).encode_order_key()?)?
            .group_id,
        gid(81)
    );
    let dst = test_pki().table(target.primary().rpc_addr())?;
    let src = test_pki().table(source.primary().rpc_addr())?;
    assert_eq!(dst.route_key(tid, &key)?.group_id, gid(82));
    assert!(src.route_key(tid, &key).is_err());
    assert_eq!(
        dst.get_item(&get(tid, "z"))?.item,
        Some(put(tid, "z", "latest").item)
    );
    assert_eq!(
        src.get_item(&get(tid, "a"))?.item,
        Some(put(tid, "a", "lower").item)
    );
    assert!(dst.put_item(&put(tid, "a", "invalid")).is_err());
    assert!(src.put_item(&put(tid, "z", "invalid")).is_err());
    verify_storage(&source, tid, second, SplitSealRole::SourceRelease, 1)?;
    verify_storage(&target, tid, second, SplitSealRole::TargetComplete, 41)?;
    for pair in [&source, &target] {
        pair.primary().table_router().unwrap().delete_table(tid)?;
        for shard in pair.primary().microstore_router().shards().iter() {
            shard.runtime().read_fence()?;
        }
        for node in [pair.primary(), pair.follower()] {
            assert_zero_residual_storage(node, &[&table::keys::table_prefix(tid)?])?;
        }
    }
    assert_eq!(
        src.get_item(&get(other, "z"))?.item,
        Some(put(other, "z", "untouched").item)
    );
    source.shutdown()?;
    target.shutdown()
}
