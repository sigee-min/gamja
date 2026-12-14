use super::*;
use contracts::{
    replication::{PeerStatus, ReplicaGroupId, ReplicationStatus},
    table::{PartitionId, TableId},
};

fn group(base: u8) -> ReplicaGroupRecord {
    ReplicaGroupRecord {
        group_id: ReplicaGroupId([base; 16]),
        leader_replica: ReplicaId([base; 16]),
        term: AuthorityTerm(7),
        members: (base..base + 3).map(|i| ReplicaId([i; 16])).collect(),
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    }
}
fn directory(source: &ReplicaGroupRecord) -> PartitionDirectorySnapshot {
    PartitionDirectorySnapshot {
        table_id: TableId(1),
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: TableId(1),
            start_key: vec![],
            end_key: None,
            group_id: source.group_id,
            epoch: 1,
        }],
    }
}
fn agent(g: &ReplicaGroupRecord, id: ReplicaId) -> AgentRecord {
    let role = if g.leader_replica == id {
        ReplicaRole::Primary
    } else {
        ReplicaRole::Follower
    };
    let node_id = id.to_hex();
    let rpc_addr = format!("127.0.0.1:70{:02}", id.0[0]);
    let replication = ReplicationStatus {
        role,
        group: g.group_id,
        replica: id,
        term: g.term,
        committed_order: 10,
        applied_order: 10,
        fenced: false,
        peers: g
            .members
            .iter()
            .filter(|&&r| r != id)
            .map(|r| PeerStatus {
                replica: *r,
                node: r.to_hex(),
                reachable: true,
                durable_order: 10,
            })
            .collect(),
        local_shards: 0,
        local_shard_bytes: 0,
        stripe_manifests: 0,
        last_reconcile: None,
        auto_seal: Default::default(),
        orphan_gc: Default::default(),
    };
    let status = AgentStatus {
        replica_id: id,
        pool_id: "pool".into(),
        node_id: node_id.clone(),
        rack: String::new(),
        node_state: NodeState::Active,
        role,
        group_id: Some(g.group_id),
        last_term: g.term,
        last_order: 10,
        committed_order: 10,
        applied_order: 10,
        generation: 1,
        uptime_secs: 1,
        version: "test".into(),
        disk: Default::default(),
        memory: Default::default(),
        replication: Some(replication),
        activity: Default::default(),
        rpc_addr: rpc_addr.clone(),
        metrics_addr: None,
        in_flight_maintenance: vec![],
    };
    AgentRecord {
        replica_id: id,
        pool_id: "pool".into(),
        node_id,
        rack: String::new(),
        rpc_addr,
        metrics_addr: None,
        role,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1,
        last_status: Some(status),
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }
}
fn healthy(g: &ReplicaGroupRecord) -> Result<()> {
    live(
        g,
        |id| Ok(Arc::new(agent(g, id))),
        |a| Ok(a.last_status.clone().unwrap()),
    )
}

#[test]
fn selects_lowest_live_independent_group() {
    let source = group(1);
    let mut unavailable = group(4);
    unavailable.sub_quorum_fail_closed = true;
    let groups = vec![group(10), source.clone(), unavailable, group(7)]
        .into_iter()
        .map(Arc::new)
        .collect();
    assert_eq!(
        choose(groups, &source, &directory(&source), healthy).unwrap(),
        group(7)
    );
}

#[test]
fn missing_overlap_fabrication_and_lost_quorum_fail_closed() {
    let source = group(1);
    let dir = directory(&source);
    assert!(choose(vec![], &source, &dir, healthy).is_err());
    let target = group(4);
    assert!(
        choose(
            vec![Arc::new(source.clone()), Arc::new(group(3))],
            &source,
            &dir,
            healthy
        )
        .is_err()
    );
    let mut fabricated = target.clone();
    fabricated.group_id = group(10).group_id;
    assert!(
        live(
            &fabricated,
            |id| Ok(Arc::new(agent(&target, id))),
            |a| Ok(a.last_status.clone().unwrap())
        )
        .is_err()
    );
    assert!(
        live(
            &target,
            |id| Ok(Arc::new(agent(&target, id))),
            |a| {
                if a.role == ReplicaRole::Follower {
                    Err(Error::NotFound)
                } else {
                    Ok(a.last_status.clone().unwrap())
                }
            }
        )
        .is_err()
    );
}

#[test]
fn recovery_requires_a_new_term_and_matching_runtime() {
    let old = group(4);
    let mut current = old.clone();
    current.leader_replica = current.members[1];
    assert!(!successor(&old, &current));
    current.term = AuthorityTerm(8);
    assert!(successor(&old, &current));
    assert!(!successor(&current, &old));
    assert!(
        live(
            &current,
            |id| Ok(Arc::new(agent(&current, id))),
            |a| Ok(agent(&old, a.replica_id).last_status.unwrap())
        )
        .is_err()
    );
    healthy(&current).unwrap();
    current.members[2] = ReplicaId([20; 16]);
    assert!(!successor(&old, &current));
}

#[test]
fn standalone_requires_an_unbound_singleton() {
    let mut g = group(1);
    let mut a = agent(&g, g.leader_replica);
    g.members.truncate(1);
    assert!(!standalone(&g, &a));
    a.role = ReplicaRole::Standalone;
    a.last_status = None;
    assert!(standalone(&g, &a));
    assert!(healthy(&g).is_err());
}

fn apply(store: &ControllerStore, cmd: ControllerCommand) -> Result<()> {
    let batch = store.stage_leader_batch(AuthorityTerm(1), &cmd)?;
    store
        .apply_committed_up_to(batch.last_order())?
        .pop()
        .unwrap()
        .1
        .into_result()?;
    Ok(())
}
fn register(store: &ControllerStore, g: &ReplicaGroupRecord) -> Result<()> {
    apply(
        store,
        ControllerCommand::UpsertReplicaGroup {
            record: Box::new(g.clone()),
        },
    )?;
    for &id in &g.members {
        apply(
            store,
            ControllerCommand::UpsertAgent {
                record: Box::new(agent(g, id)),
            },
        )?;
    }
    Ok(())
}

#[test]
fn initial_placement_distinguishes_partial_enrollment_from_single_agent_bootstrap() -> Result<()> {
    use contracts::table::{PlatformTableIdRecord, platform_specs::sqs_queues_spec};

    for configured_followers in [true, false] {
        let root = tempfile::tempdir()?;
        let controller = ReplicaId([99; 16]);
        let store = ControllerStore::open(root.path(), ReplicaGroupId([99; 16]), controller)?;
        store.persist_term_and_vote(1, Some(controller))?;
        let mut first = group(1);
        first.term = AuthorityTerm(1);
        if !configured_followers {
            first.members.truncate(1);
        }
        // Only the primary has heartbeated, regardless of its configured peer set.
        apply(
            &store,
            ControllerCommand::UpsertAgent {
                record: Box::new(agent(&first, first.leader_replica)),
            },
        )?;
        assert_eq!(
            store.find_replica_group(first.group_id)?.unwrap().members,
            [first.leader_replica]
        );
        let expected = if configured_followers {
            assert!(matches!(
                assign_initial_partition_group(&store, 1),
                Err(Error::ResourceExhausted(_))
            ));
            let healthy = group(4);
            register(&store, &healthy)?;
            healthy
        } else {
            first
        };
        assert_eq!(
            assign_initial_partition_group(&store, 1)?,
            (expected.clone(), false)
        );
        let id = TableId(1);
        apply(
            &store,
            ControllerCommand::CreatePlatformTable {
                expected_revision: store.raft_meta().revision,
                record: Box::new(PlatformTableIdRecord::from_spec(&sqs_queues_spec(), id)?),
                audit: None,
            },
        )?;
        assert_eq!(
            store.platform_directory(id)?.directory,
            directory(&expected)
        );
    }
    Ok(())
}

#[test]
fn raft_rejects_stale_copy_and_flip_and_preserves_promoted_group() -> Result<()> {
    use contracts::table::{AttributeType, KeyAttribute, KeySchema, TableSpec};

    let root = tempfile::tempdir()?;
    let open = || ControllerStore::open(root.path(), ReplicaGroupId([99; 16]), ReplicaId([99; 16]));
    let store = open()?;
    let source = group(1);
    let target = group(4);
    let dir = directory(&source);
    let table_id = dir.table_id;
    register(&store, &source)?;
    let schema = TableSpec {
        name: "bound_split".into(),
        ownership: Default::default(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![],
        sparse_indexes: vec![],
        payload_indexes: vec![],
        multi_vector_indexes: vec![],
        ttl: None,
        stream_specification: None,
        throughput: Default::default(),
        created_at_ms: 1,
        incarnation: 1,
    }
    .into_schema(table_id);
    apply(
        &store,
        ControllerCommand::CreateTable {
            schema: Box::new(schema),
            directory: Box::new(dir.clone()),
            replica_groups: vec![],
            audit: None,
        },
    )?;
    let op_id = store.allocate_split_op_id();
    let op = TableSplitOp {
        op_id,
        owner_token: op_id,
        table_id,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: dir.partitions[0].clone(),
        source_group: source.clone(),
        split_key: b"m".to_vec(),
        new_partition_id: store.allocate_partition_id(),
        target_group: target.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1,
    };
    let begin = || ControllerCommand::BeginTableSplit {
        op: Box::new(op.clone()),
    };
    assert!(apply(&store, begin()).is_err());
    assert!(store.get_table_split_op(table_id).is_none());
    register(&store, &target)?;
    apply(&store, begin())?;
    let seal = |g: &ReplicaGroupRecord| ControllerCommand::SealTableSplit {
        table_id,
        op_id,
        groups: Box::new([source.clone(), g.clone()]),
    };
    let mut promoted = target.clone();
    promoted.term = AuthorityTerm(8);
    promoted.leader_replica = promoted.members[1];
    register(&store, &promoted)?;
    assert!(apply(&store, seal(&target)).is_err());
    assert_eq!(store.get_table_split_op(table_id), Some(op.clone()));
    apply(&store, seal(&promoted))?;
    drop(store);
    let store = open()?;
    let resumed = store.get_table_split_op(table_id).unwrap();
    assert_eq!(resumed.phase, TableSplitPhase::Sealing);
    assert_eq!(resumed.target_group, promoted);
    let mut latest = promoted.clone();
    latest.term = AuthorityTerm(9);
    latest.leader_replica = latest.members[2];
    register(&store, &latest)?;
    let expected = build_split_directory(&dir, 0, &op)?.0;
    let flip = |g: &ReplicaGroupRecord| ControllerCommand::FlipPartitionDirectory {
        table_id,
        expected_epoch: 1,
        op_id: std::num::NonZeroU64::new(op_id),
        directory: Box::new(expected.clone()),
        replica_groups: vec![source.clone(), g.clone()].into_boxed_slice(),
        audit: None,
    };
    assert!(apply(&store, flip(&promoted)).is_err());
    assert!(
        apply(
            &store,
            ControllerCommand::AbortTableSplit { table_id, op_id }
        )
        .is_err()
    );
    assert_eq!(store.get_partition_directory(table_id)?, Some(dir));
    apply(&store, flip(&latest))?;
    assert_eq!(store.get_partition_directory(table_id)?, Some(expected));
    assert_eq!(
        store.find_replica_group(latest.group_id)?.as_deref(),
        Some(&latest)
    );
    assert_eq!(
        store.get_table_split_op(table_id).unwrap().phase,
        TableSplitPhase::Purging
    );
    Ok(())
}

#[test]
fn platform_ownership_requires_committed_ranges_and_live_terms() -> Result<()> {
    use contracts::table::PlatformTableIdRecord;
    let root = tempfile::tempdir()?;
    let gid = ReplicaGroupId([99; 16]);
    let open = || ControllerStore::open(root.path(), gid, ReplicaId([99; 16]));
    let store = open()?;
    store.persist_term_and_vote(1, Some(ReplicaId([99; 16])))?;
    let record = |name: &str, id: u64| -> PlatformTableIdRecord {
        serde_json::from_value(serde_json::json!({
            "version":"1","name":name,"table_id":id,"service":"sqs",
            "key_schema":{"partition_key":{"name":"pk","kind":"String"},"sort_key":null}
        }))
        .unwrap()
    };
    let create = |revision| ControllerCommand::CreatePlatformTable {
        expected_revision: revision,
        record: Box::new(record("_gamja.sqs.queues", 1)),
        audit: None,
    };
    let id = TableId(1);
    assert!(apply(&store, create(store.raft_meta().revision)).is_err());
    assert!(store.table_id_holder(id).is_none());
    let source = group(1);
    register(&store, &source)?;
    assert!(apply(&store, create(0)).is_err());
    apply(&store, create(store.raft_meta().revision))?;
    assert!(store.get_table_by_id(id)?.is_none());
    assert!(store.get_table_by_name("_gamja.sqs.queues")?.is_none());
    let initial = store.platform_directory(id)?.directory;
    assert_eq!(initial, directory(&source));
    let legacy = record("_gamja.sqs.messages", 2);
    for _ in 0..2 {
        apply(
            &store,
            ControllerCommand::ReservePlatformTableIds {
                records: vec![legacy.clone()],
                audit: None,
            },
        )?;
        assert!(matches!(
            store.platform_directory(TableId(2)),
            Err(Error::ResourceExhausted(_))
        ));
    }
    let target = group(4);
    let op_id = store.allocate_split_op_id();
    let mut op = TableSplitOp {
        op_id,
        owner_token: op_id,
        table_id: id,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: initial.partitions[0].clone(),
        source_group: source.clone(),
        split_key: b"m".to_vec(),
        new_partition_id: store.allocate_partition_id(),
        target_group: target.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1,
    };
    assert!(
        apply(
            &store,
            ControllerCommand::BeginTableSplit {
                op: Box::new(op.clone())
            }
        )
        .is_err()
    );
    register(&store, &target)?;
    // New provisioning uses the same committed initial group policy even with
    // two live groups. Splitting the first table cannot change that assignment.
    let other = TableId(3);
    apply(
        &store,
        ControllerCommand::CreatePlatformTable {
            expected_revision: store.raft_meta().revision,
            record: Box::new(record("_gamja.sqs.attrs", other.get())),
            audit: None,
        },
    )?;
    let unaffected = store.platform_directory(other)?.directory;
    assert_eq!(unaffected.partitions[0].group_id, source.group_id);
    op.new_partition_id = store.allocate_partition_id();
    let begin = || ControllerCommand::BeginTableSplit {
        op: Box::new(op.clone()),
    };
    let expected = build_split_directory(&initial, 0, &op)?.0;
    let flip = |d, token| ControllerCommand::FlipPartitionDirectory {
        table_id: id,
        expected_epoch: 1,
        op_id: token,
        directory: Box::new(d),
        replica_groups: vec![source.clone(), target.clone()].into_boxed_slice(),
        audit: None,
    };
    let token = std::num::NonZeroU64::new(op_id);
    assert!(apply(&store, flip(expected.clone(), None)).is_err());
    apply(&store, begin())?;
    assert!(apply(&store, flip(expected.clone(), token)).is_err());
    apply(
        &store,
        ControllerCommand::SealTableSplit {
            table_id: id,
            op_id,
            groups: Box::new([source.clone(), target.clone()]),
        },
    )?;
    for key in *b"az" {
        let mut malformed = expected.clone();
        malformed.partitions[1].start_key = vec![key];
        assert!(malformed.validate().is_err());
        assert!(apply(&store, flip(malformed, token)).is_err());
    }
    let mut stale = expected.clone();
    stale.partitions[0].epoch = 1;
    assert!(apply(&store, flip(stale, token)).is_err());
    assert_eq!(store.platform_directory(id)?.directory, initial);
    // The second table's target loses its membership before sealing.
    // Restoring it cannot resurrect an aborted assignment.
    let abort_id = store.allocate_split_op_id();
    let aborted = TableSplitOp {
        op_id: abort_id,
        owner_token: abort_id,
        table_id: other,
        source_partition: unaffected.partitions[0].clone(),
        new_partition_id: store.allocate_partition_id(),
        ..op.clone()
    };
    apply(
        &store,
        ControllerCommand::BeginTableSplit {
            op: Box::new(aborted.clone()),
        },
    )?;
    let mut replaced = target.clone();
    replaced.members[2] = ReplicaId([9; 16]);
    apply(
        &store,
        ControllerCommand::UpsertReplicaGroup {
            record: Box::new(replaced),
        },
    )?;
    apply(
        &store,
        ControllerCommand::AbortTableSplit {
            table_id: other,
            op_id: abort_id,
        },
    )?;
    register(&store, &target)?;
    assert!(
        apply(
            &store,
            ControllerCommand::FlipPartitionDirectory {
                table_id: other,
                expected_epoch: 1,
                op_id: std::num::NonZeroU64::new(abort_id),
                directory: Box::new(build_split_directory(&unaffected, 0, &aborted)?.0),
                replica_groups: vec![source.clone(), target.clone()].into_boxed_slice(),
                audit: None
            }
        )
        .is_err()
    );
    assert_eq!(store.platform_directory(other)?.directory, unaffected);
    apply(&store, flip(expected.clone(), token))?;
    assert!(apply(&store, flip(expected.clone(), token)).is_err());
    let mut promoted = target.clone();
    promoted.term = AuthorityTerm(8);
    promoted.leader_replica = promoted.members[1];
    register(&store, &promoted)?;
    drop(store);
    let store = open()?;
    let replay = tempfile::tempdir()?;
    let follower = ControllerStore::open(replay.path(), gid, ReplicaId([98; 16]))?;
    for mut batch in store.fetch_batches_after(0, 256, 4 * 1024 * 1024)? {
        batch.leader_commit = batch.last_order();
        follower.handle_replicate_batch(&batch)?;
    }
    follower.apply_committed_up_to(store.raft_meta().applied_order)?;
    follower.persist_term_and_vote(2, Some(ReplicaId([98; 16])))?;
    // The replayed follower now proposes in term two. Replicate its first
    // idempotent command back to the previous leader before serving lookups.
    let mut takeover = follower.stage_leader_batch(
        AuthorityTerm(2),
        &ControllerCommand::ReservePlatformTableIds {
            records: vec![record("_gamja.sqs.queues", id.get())],
            audit: None,
        },
    )?;
    takeover.leader_commit = takeover.last_order();
    store.handle_replicate_batch(&takeover)?;
    for node in [&store, &follower] {
        node.apply_committed_up_to(takeover.last_order())?;
        assert_eq!(node.raft_meta().applied_order, takeover.last_order());
        let view = node.platform_directory(id)?;
        assert_eq!(view.directory, expected);
        assert_eq!(view.groups[1], promoted);
        assert_eq!(view.directory.locate(b"l")?.group_id, source.group_id);
        assert_eq!(view.directory.locate(b"m")?.group_id, target.group_id);
        assert_eq!(node.platform_directory(other)?.directory, unaffected);
        assert!(node.get_partition_directory(TableId(2))?.is_none());
        assert_eq!(
            node.get_platform_table_id(legacy.name())
                .unwrap()
                .table_id(),
            TableId(2)
        );
    }
    Ok(())
}
