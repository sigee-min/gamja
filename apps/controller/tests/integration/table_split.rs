use super::common::{SingleNode, TestTableAgent, de, replica_id};
use contracts::{
    controller::{PeerRole, ReplicaGroupRecord, WatchTopologyDeltaRequest},
    replication::{AuthorityTerm, ReplicaId},
    table::*,
};
use gamja_controller::{
    ControllerNode,
    consensus::ProposeError,
    store::{ControllerCommand, TableSplitOp, TableSplitPhase},
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use transport::{
    AdoptPlatformTablesRequest, ControllerClient, CreateTableRequest, DeleteTableRequest,
    DescribeTableRequest, EnsurePlatformTableRequest, ListTablesRequest, ListTablesScope,
    SplitPartitionRequest, TableDirectoryRequest, TableSplitPort,
    control::UpdateTableSchemaRequest,
};

fn reserve_id_floor(c: &SingleNode, next: u64) -> Result<()> {
    let record = serde_json::from_str(&format!(
        r#"{{"version":"1","name":"_gamja.sqs.test_id_floor","table_id":{},"service":"sqs","key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":null}}}}"#,
        USER_TABLE_ID_BASE + next - 1
    ))
    .map_err(|e| Error::InvalidArgument(e.to_string().into()))?;
    c.propose_ok(ControllerCommand::ReservePlatformTableIds {
        records: vec![record],
        audit: None,
    })
}

fn create_tbl(
    c: &SingleNode,
    name: &str,
    initial_partitions: usize,
) -> Result<transport::CreateTableReply> {
    c.admin.create_table(&CreateTableRequest {
        spec: sample_spec(name),
        initial_partitions,
    })
}

fn desc(c: &SingleNode, tid: TableId) -> Result<TableSchema> {
    Ok(c.admin
        .describe_table(&DescribeTableRequest::by_id(tid))?
        .schema)
}

fn sample_spec(name: &str) -> TableSpec {
    de(&format!(
        r#"{{"name":"{name}","ownership":{{"User":{{"namespace":"root"}}}},"key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":{{"name":"sk","kind":"Number"}}}},"lsis":[],"gsis":[],"vector_indexes":[{{"name":"emb_idx","vector_attr":"embedding","dimension":4,"metric":"Cosine","quantization":"Float32","nlist":4}}],"sparse_indexes":[],"payload_indexes":[],"multi_vector_indexes":[],"ttl":null,"throughput":{{"read_capacity_units":0,"write_capacity_units":0}},"created_at_ms":1000}}"#
    ))
}

fn sqs_spec(name: &str, pk: &str) -> EnsurePlatformTableSpec {
    EnsurePlatformTableSpec {
        name: name.into(),
        service: PlatformService::Sqs,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: pk.into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: vec![],
        gsis: vec![],
        ttl: None,
    }
}

fn user_spec(name: &str) -> TableSpec {
    TableSpec {
        name: name.into(),
        ownership: TableOwnership::user("root"),
        ..sqs_spec("_gamja.sqs.template", "pk")
            .to_table_schema(TableId(1), 1_700_000_000_000)
            .expect("template schema")
            .into()
    }
}

fn mk_target_group(node: &ControllerNode, leader_replica: ReplicaId) -> Result<ReplicaGroupRecord> {
    Ok(ReplicaGroupRecord {
        group_id: node.store().allocate_replica_group_id()?,
        leader_replica,
        term: AuthorityTerm(1),
        members: vec![leader_replica],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    })
}

fn set_sweep_source(c: &SingleNode, part: &PartitionRange, replica: ReplicaId) -> Result<()> {
    let mut group = (*c.node().store().find_replica_group(part.group_id)?.unwrap()).clone();
    assert_eq!(group.members.len(), 1);
    (group.members, group.leader_replica) = (vec![replica], replica);
    c.propose_ok(ControllerCommand::UpsertReplicaGroup {
        record: Box::new(group),
    })
}

fn stage_split(
    c: &SingleNode,
    op_id: u64,
    tid: TableId,
    part: &PartitionRange,
    dst_rep: ReplicaId,
    src_seal: Option<&TestTableAgent>,
    commit_flip_to: Option<&TestTableAgent>,
) -> Result<()> {
    let target_group = mk_target_group(c.node(), dst_rep)?;
    let op = TableSplitOp {
        op_id,
        owner_token: op_id,
        table_id: tid,
        expected_epoch: 1,
        expected_schema_version: 0,
        source_partition: part.clone(),
        source_group: (*c.node().store().find_replica_group(part.group_id)?.unwrap()).clone(),
        split_key: b"m".to_vec(),
        new_partition_id: c.node().store().allocate_partition_id(),
        target_group: target_group.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: 1000,
    };
    c.propose_ok(ControllerCommand::BeginTableSplit {
        op: Box::new(op.clone()),
    })?;
    if let Some(src) = src_seal {
        src.seal_split_range(
            &SplitSealReq::conditional(tid, vec![], Some(b"m".to_vec()), 0, op_id)
                .with_op_id(op_id),
        )?;
    }
    if let Some(dst) = commit_flip_to {
        let snapshot = encode_table_schema(&c.node().store().get_table_by_id(tid)?.unwrap())?;
        dst.import_range_snapshot(&snapshot, op_id)?;
        let dir2 = PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 2,
            partitions: vec![
                PartitionRange {
                    id: part.id,
                    table_id: tid,
                    start_key: vec![],
                    end_key: Some(b"m".to_vec()),
                    group_id: part.group_id,
                    epoch: 2,
                },
                PartitionRange {
                    id: op.new_partition_id,
                    table_id: tid,
                    start_key: b"m".to_vec(),
                    end_key: None,
                    group_id: target_group.group_id,
                    epoch: 2,
                },
            ],
        };
        c.propose_ok(ControllerCommand::FlipPartitionDirectory {
            table_id: tid,
            expected_epoch: 1,
            op_id: std::num::NonZeroU64::new(op_id),
            directory: Box::new(dir2),
            replica_groups: vec![target_group].into_boxed_slice(),
            audit: None,
        })?;
    }
    Ok(())
}

fn stream_update(
    tid: TableId,
    expected_schema_version: u64,
    enabled: bool,
    view_type: Option<StreamViewType>,
    label_ms: u64,
) -> UpdateTableSchemaRequest {
    UpdateTableSchemaRequest {
        table_id: tid,
        expected_schema_version,
        update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled,
            view_type,
            label_ms,
        }),
    }
}

fn put_pk(agent: &TestTableAgent, tid: TableId, pk: &str) -> Result<()> {
    agent.put_item(&PutItemReq {
        table_id: tid,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N("1".into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

/// Cluster mode never consults local ids: reading them is a test failure.
struct NoLocalIds;
impl LocalTableIds for NoLocalIds {
    fn table_id_floor(&self) -> Result<(u64, u64)> {
        Err(Error::InvalidArgument(
            "cluster mode must not read local ids".into(),
        ))
    }
}

#[test]
fn table_crud_online_partition_split_rollback_compaction_and_delete() -> Result<()> {
    let c = SingleNode::start("split-test-cluster")?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = c.spawn_table_agent("split-agent-1", r1)?;

    // Single-node split MUST fail closed before flipping directory or purging sole copy (B6).
    reserve_id_floor(&c, 10)?;
    let solo = create_tbl(&c, "solo_tbl", 1)?;
    let solo_id = solo.schema.id;
    assert!(matches!(
        c.admin.split_partition(&SplitPartitionRequest {
            table_id: solo_id,
            partition_id: solo.directory.partitions[0].id,
            split_key: Some(b"m".to_vec()),
            expected_epoch: Some(1),
        }),
        Err(Error::Conflict(_))
    ));
    let solo_dir = c
        .admin
        .table_directory(&TableDirectoryRequest::by_id(solo_id))?;
    assert!(
        solo_dir.epoch == 1
            && solo_dir.partitions.len() == 1
            && m1.0.lock().sealed.is_empty()
            && m1.0.lock().purged.is_empty()
            && c.node().store().get_table_split_op(solo_id).is_none()
    );
    c.admin.delete_table(&DeleteTableRequest::by_id(solo_id))?;

    // Add second agent -> full CRUD, pagination, rollback, split, watch delta, compaction, delete.
    let (m2, srv2) = c.spawn_table_agent("split-agent-2", r2)?;
    let mocks = BTreeMap::from([(r1, m1.clone()), (r2, m2.clone())]);

    let (s1, s2) = (sample_spec("alpha_orders"), sample_spec("beta_tbl"));
    let created = c.admin.create_table(&CreateTableRequest {
        spec: s1.clone(),
        initial_partitions: 1,
    })?;
    let t10 = created.schema.id;
    let c2 = c.admin.create_table(&CreateTableRequest {
        spec: s2,
        initial_partitions: 2,
    })?;
    c2.directory.validate()?;
    let p1 = c.admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 1,
        scope: Default::default(),
    })?;
    let p2 = c.admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: p1.last_evaluated_table_name.clone(),
        limit: 10,
        scope: Default::default(),
    })?;
    let expected_schema = TableSpec {
        incarnation: created.schema.incarnation,
        ..s1.clone()
    }
    .into_schema(t10);
    assert!(
        t10 < c2.schema.id
            && created.schema.incarnation != 0
            && created.schema == expected_schema
            && c2.directory.partitions.len() == 2
            && matches!(
                c.admin.create_table(&CreateTableRequest {
                    spec: s1,
                    initial_partitions: 1,
                }),
                Err(Error::Conflict(_))
            )
            && c.admin
                .describe_table(&DescribeTableRequest::by_name("alpha_orders"))?
                .directory
                == created.directory
            && p1.tables[0].name == "alpha_orders"
            && p1.last_evaluated_table_name.as_deref() == Some("alpha_orders")
            && p2.tables[0].name == "beta_tbl"
            && p2.last_evaluated_table_name.is_none()
    );

    let part = &created.directory.partitions[0];
    let src_rep = c
        .node()
        .store()
        .find_replica_group(part.group_id)?
        .unwrap()
        .leader_replica;
    let (src_m, dst_m) = (
        &mocks[&src_rep],
        &mocks[&if src_rep == r1 { r2 } else { r1 }],
    );
    src_m.0.lock().pks = [b"a", b"b", b"m", b"x", b"z"]
        .iter()
        .map(|k| k.to_vec())
        .collect();

    let sreq = |split_key| SplitPartitionRequest {
        table_id: t10,
        partition_id: part.id,
        split_key,
        expected_epoch: Some(1),
    };
    dst_m.0.lock().fail_seal_tables.insert(t10);
    assert!(matches!(
        c.admin.split_partition(&sreq(None)),
        Err(Error::Conflict(_))
    ));
    assert!(
        c.admin
            .table_directory(&TableDirectoryRequest::by_id(t10))?
            .epoch
            == 1
            && src_m.0.lock().purged.is_empty()
            && src_m.0.lock().sealed == [(t10, vec![], Some(b"m".to_vec())), (t10, vec![], None)]
    );

    dst_m.0.lock().fail_seal_tables.remove(&t10);
    let (rev0, wcli) = (c.node().store().raft_meta().revision, c.admin_client()?);
    let watcher = thread::spawn(move || {
        wcli.watch_topology_delta(&WatchTopologyDeltaRequest {
            since_revision: rev0,
            wait_timeout_ms: 5_000,
            max_delta_entries: None,
            snapshot_cursor: None,
        })
    });
    let split = c.admin.split_partition(&sreq(None))?;
    split.directory.validate()?;
    let sdir = c.node().store().get_partition_directory(t10)?.unwrap();
    assert!(
        split.epoch == 2
            && split.split_key == b"m"
            && split.lower_partition.end_key.as_deref() == Some(b"m".as_slice())
            && split.upper_partition.start_key == b"m"
            && split.lower_partition.group_id != split.upper_partition.group_id
            && watcher.join().unwrap()?.revision > rev0
            && dst_m.0.lock().imported == 8
            && dst_m.0.lock().sealed == [(t10, b"m".to_vec(), None)]
            && src_m.0.lock().purged == [(t10, vec![], Some(b"m".to_vec()))]
            && sdir.epoch == 2
            && sdir.locate(b"a")?.id == split.lower_partition.id
            && sdir.locate(b"m")?.id == split.upper_partition.id
            && matches!(
                c.admin.split_partition(&sreq(Some(b"c".to_vec()))),
                Err(Error::Conflict(_))
            )
    );

    let cmp = c.admin.compact_table_vectors(&CompactVectorsReq {
        table_id: t10,
        index_name: "emb_idx".into(),
        partition_id: None,
    })?;
    let del = c
        .admin
        .delete_table(&DeleteTableRequest::by_name("alpha_orders"))?;
    assert!(
        cmp.compacted_vectors == 24
            && cmp.segment_bytes == 8192
            && src_m.0.lock().compactions.len() == 1
            && dst_m.0.lock().compactions.len() == 1
            && del.deleted
            && del.table_id == t10
            && matches!(
                c.admin
                    .describe_table(&DescribeTableRequest::by_name("alpha_orders")),
                Err(Error::NotFound)
            )
            && [&m1, &m2].iter().any(|m| m.0.lock().synced.contains(&t10))
            && [&m1, &m2].iter().any(|m| m.0.lock().dropped.contains(&t10))
    );
    let _ = (srv1.shutdown(), srv2.shutdown());
    c.shutdown()
}

#[test]
fn split_outcome_unknown_reconcile_fencing_and_superseded_ops() -> Result<()> {
    let c = SingleNode::manual("split-reconcile-fence")?;
    assert!(!c.node().has_background_failover_reconciler());
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = c.spawn_table_agent("agent-1", r1)?;
    let (m2, srv2) = c.spawn_table_agent("agent-2", r2)?;
    let pair_for =
        |part: &PartitionRange| -> Result<(&Arc<TestTableAgent>, &Arc<TestTableAgent>, ReplicaId)> {
            let g = c.node().store().find_replica_group(part.group_id)?.unwrap();
            Ok(if g.leader_replica == r1 {
                (&m1, &m2, r2)
            } else {
                (&m2, &m1, r1)
            })
        };

    // 1. Committed Purging split with 3-page purge: resumes forward, never unfences source.
    reserve_id_floor(&c, 613)?;
    let t_a = create_tbl(&c, "reconcile_committed", 1)?;
    let (tid_a, part_a) = (t_a.schema.id, &t_a.directory.partitions[0]);
    let (src_a, dst_a, dst_rep_a) = pair_for(part_a)?;
    src_a.0.lock().purge_pages_remaining = 2;
    stage_split(&c, 701, tid_a, part_a, dst_rep_a, Some(src_a), Some(dst_a))?;
    assert_eq!(
        c.node().store().get_table_split_op(tid_a).unwrap().phase,
        TableSplitPhase::Purging
    );
    assert_eq!(c.node().reconcile_table_splits().unwrap(), 1);
    assert!(
        c.node().store().get_table_split_op(tid_a).is_none()
            && src_a.0.lock().fence(tid_a) == (0, 701, Some((vec![], Some(b"m".to_vec()))))
            && src_a.0.lock().purged.len() == 3
            && dst_a.0.lock().fence(tid_a) == (0, 701, Some((b"m".to_vec(), None)))
    );

    // 2. Uncommitted Preparing split (sealed): aborts in Raft and restores full source range.
    let t_b = create_tbl(&c, "reconcile_aborted", 1)?;
    let (tid_b, part_b) = (t_b.schema.id, &t_b.directory.partitions[0]);
    let (src_b, _, dst_rep_b) = pair_for(part_b)?;
    stage_split(&c, 702, tid_b, part_b, dst_rep_b, Some(src_b), None)?;
    assert_eq!(c.node().reconcile_table_splits().unwrap(), 1);
    assert!(
        c.node().store().get_table_split_op(tid_b).is_none()
            && src_b.0.lock().fence(tid_b) == (0, 702, Some((vec![], None)))
            && c.node()
                .store()
                .get_partition_directory(tid_b)?
                .unwrap()
                .epoch
                == 1
    );

    // 3. Preparing split where leader stepped down BEFORE first seal: reconcile retires op 710,
    //    and a delayed first source seal for op 710 fails closed without altering full range.
    let t_c = create_tbl(&c, "delayed_first_seal", 1)?;
    let (tid_c, part_c) = (t_c.schema.id, &t_c.directory.partitions[0]);
    let (src_c, _, dst_rep_c) = pair_for(part_c)?;
    stage_split(&c, 710, tid_c, part_c, dst_rep_c, None, None)?;
    assert_eq!(c.node().reconcile_table_splits().unwrap(), 1);
    assert!(
        c.node().store().get_table_split_op(tid_c).is_none()
            && src_c.0.lock().fence(tid_c) == (0, 710, Some((vec![], None)))
    );
    let delayed_seal =
        SplitSealReq::conditional(tid_c, part_c.start_key.clone(), Some(b"m".to_vec()), 0, 710)
            .with_op_id(710);
    assert!(matches!(
        src_c.seal_split_range(&delayed_seal),
        Err(Error::Conflict(_))
    ));
    assert_eq!(src_c.0.lock().fence(tid_c), (0, 710, Some((vec![], None))));

    // 4. Superseded reconciliation (op 801) cannot clobber subsequent splits (op 802/803) on target/source.
    let t_d = create_tbl(&c, "paused_reconcile_superseded", 1)?;
    let (tid_d, part_d) = (t_d.schema.id, &t_d.directory.partitions[0]);
    let (src_d, dst_d, dst_rep_d) = pair_for(part_d)?;
    stage_split(&c, 801, tid_d, part_d, dst_rep_d, Some(src_d), Some(dst_d))?;
    assert_eq!(c.node().reconcile_table_splits().unwrap(), 1);
    assert!(
        c.node().store().get_table_split_op(tid_d).is_none()
            && dst_d.0.lock().fence(tid_d) == (0, 801, Some((b"m".to_vec(), None)))
    );
    dst_d.seal_split_range(
        &SplitSealReq::conditional(tid_d, b"m".to_vec(), Some(b"s".to_vec()), 0, 802)
            .with_op_id(802),
    )?;
    assert!(matches!(
        dst_d.seal_split_range(&SplitSealReq::target_seal(tid_d, b"m".to_vec(), None, 801)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        dst_d.0.lock().fence(tid_d),
        (802, 801, Some((b"m".to_vec(), Some(b"s".to_vec()))))
    );
    let snap_d = encode_table_schema(&c.node().store().get_table_by_id(tid_d)?.unwrap())?;
    assert!(matches!(
        dst_d.import_range_snapshot(&snap_d, 801),
        Err(Error::Conflict(_))
    ));
    src_d.seal_split_range(
        &SplitSealReq::conditional(tid_d, vec![], Some(b"f".to_vec()), 0, 803).with_op_id(803),
    )?;
    assert!(matches!(
        src_d.purge_fenced_out_split_range(&SplitPurgeReq {
            table_id: tid_d,
            keep_start_pk: vec![],
            keep_end_pk: Some(b"m".to_vec()),
            after_row_key: None,
            op_id: 801,
        }),
        Err(Error::Conflict(_))
    ));

    let _ = (srv1.shutdown(), srv2.shutdown());
    c.shutdown()
}

#[test]
fn reconcile_sweep_isolates_failures_across_independent_and_shared_agents() -> Result<()> {
    // Verify default config enables background FailoverReconciler while manual disables it.
    let default_node = SingleNode::start("default-bg-reconciler")?;
    assert!(default_node.node().has_background_failover_reconciler());
    default_node.shutdown()?;

    let c = SingleNode::manual("reconcile-sweep-isolation")?;
    assert!(!c.node().has_background_failover_reconciler());
    let (r1, r2, r3) = (replica_id(1), replica_id(2), replica_id(3));
    let (m1, srv1) = c.spawn_table_agent("agent-1", r1)?;
    let (m2, srv2) = c.spawn_table_agent("agent-2", r2)?;
    let (m3, srv3) = c.spawn_table_agent("agent-3", r3)?;

    // Case 1: Independent agents (m1 fails Table A, m2->m3 completes Table B in same sweep).
    // Case 2: Shared source agent m1 (higher TableId committed first, lower TableId fails on m1,
    //         sweep still visits in ascending TableId order and completes sibling on m1).
    reserve_id_floor(&c, 617)?;
    for (shared_source, op_a_id, op_b_id, name_a, name_b) in [
        (false, 901u64, 902u64, "sweep_indep_a", "sweep_indep_b"),
        (true, 911u64, 912u64, "sweep_shared_a", "sweep_shared_b"),
    ] {
        let t_a = create_tbl(&c, name_a, 1)?;
        let t_b = create_tbl(&c, name_b, 1)?;
        let (tid_a, tid_b) = (t_a.schema.id, t_b.schema.id);
        let (part_a, part_b) = (&t_a.directory.partitions[0], &t_b.directory.partitions[0]);
        assert!(tid_a < tid_b);

        let (src_b_rep, src_b, dst_b_rep, dst_b) = if shared_source {
            (r1, &m1, r2, &m2)
        } else {
            (r2, &m2, r3, &m3)
        };
        set_sweep_source(&c, part_a, r1)?;
        set_sweep_source(&c, part_b, src_b_rep)?;

        // Commit Table B FIRST in Raft to prove sweep order is sorted by ascending TableId.
        stage_split(
            &c,
            op_b_id,
            tid_b,
            part_b,
            dst_b_rep,
            Some(src_b),
            Some(dst_b),
        )?;
        stage_split(&c, op_a_id, tid_a, part_a, dst_b_rep, Some(&m1), None)?;
        m1.0.lock().fail_seal_tables.insert(tid_a);

        let listed: Vec<TableId> = c
            .node()
            .store()
            .list_table_split_ops()
            .into_iter()
            .map(|op| op.table_id)
            .collect();
        assert_eq!(listed, vec![tid_a, tid_b]);

        let ProposeError::Other(err) = c.node().reconcile_table_splits().unwrap_err() else {
            panic!("expected ProposeError::Other");
        };
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("table {tid_a}"))
                && msg.contains("simulated seal failure")
                && msg.contains("reconciled 1"),
            "{msg}"
        );
        assert!(
            c.node().store().get_table_split_op(tid_b).is_none()
                && src_b.0.lock().table_fences.get(&tid_b).cloned()
                    == Some((0, op_b_id, Some((vec![], Some(b"m".to_vec())))))
                && dst_b.0.lock().table_fences.get(&tid_b).cloned()
                    == Some((0, op_b_id, Some((b"m".to_vec(), None))))
                && c.node().store().get_table_split_op(tid_a).unwrap().phase
                    == TableSplitPhase::Aborting
        );

        m1.0.lock().fail_seal_tables.remove(&tid_a);
        assert_eq!(c.node().reconcile_table_splits().unwrap(), 1);
        assert!(
            c.node().store().get_table_split_op(tid_a).is_none()
                && m1.0.lock().table_fences.get(&tid_a).cloned()
                    == Some((0, op_a_id, Some((vec![], None))))
        );
    }

    let _ = (srv1.shutdown(), srv2.shutdown(), srv3.shutdown());
    c.shutdown()
}

#[test]
fn schema_publication_recovers_missed_create_partial_fanout_and_restart() -> Result<()> {
    let mut c = SingleNode::manual("schema-pub-recovery")?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = c.spawn_table_agent("agent-1", r1)?;
    let (m2, srv2) = c.spawn_table_agent("agent-2", r2)?;

    // Part 1: Primary misses initial CreateTable fanout, then enable v1 reaches only m1;
    //         restart + reconcile_once converges both primaries and post-delete rejects stale sync.
    reserve_id_floor(&c, 701)?;
    let tid1 = c.node().store().allocate_user_table_id()?;
    let mut spec1 = sample_spec("missed_initial_fanout");
    spec1.incarnation = allocate_table_incarnation();
    let schema1 = spec1.into_schema(tid1);
    let (g1, g2) = (
        mk_target_group(c.node(), r1)?,
        mk_target_group(c.node(), r2)?,
    );
    let base_pid = c.node().store().allocate_partition_id().get();
    let bounds = [vec![], b"a".to_vec(), b"m".to_vec(), b"z".to_vec()];
    let dir1 = PartitionDirectorySnapshot {
        table_id: tid1,
        epoch: 1,
        partitions: bounds
            .iter()
            .enumerate()
            .map(|(i, start)| PartitionRange {
                id: PartitionId(base_pid + i as u64),
                table_id: tid1,
                start_key: start.clone(),
                end_key: bounds.get(i + 1).cloned(),
                group_id: if i < 2 { g1.group_id } else { g2.group_id },
                epoch: 1,
            })
            .collect(),
    };
    c.propose_ok(ControllerCommand::CreateTable {
        schema: Box::new(schema1.clone()),
        directory: Box::new(dir1.clone()),
        replica_groups: vec![g1, g2],
        audit: None,
    })?;
    m2.0.lock().fail_sync_schema_tables.insert(tid1);
    m1.sync_table_schema(&schema1)?;
    assert!(matches!(m2.sync_table_schema(&schema1), Err(Error::Io(_))));
    assert!(
        c.admin
            .update_table_schema(&stream_update(
                tid1,
                0,
                true,
                Some(StreamViewType::NewImage),
                1_700_000_004_000
            ))
            .is_err()
    );
    let pend1 = c.node().store().get_table_schema_publication(tid1).unwrap();
    assert!(
        pend1.target_schema.schema_version == 1
            && m1.0.lock().schemas.get(&tid1) == Some(&pend1.target_schema)
            && !m2.0.lock().schemas.contains_key(&tid1)
            && desc(&c, tid1)? == schema1
    );
    c.restart()?;
    assert_eq!(
        c.node().store().get_table_schema_publication(tid1),
        Some(pend1.clone())
    );
    m2.0.lock().fail_sync_schema_tables.remove(&tid1);
    gamja_controller::failover::reconcile_once(c.node().consensus())?;
    let enabled1 = c
        .admin
        .describe_table(&DescribeTableRequest::by_id(tid1))?
        .schema;
    assert!(
        c.node()
            .store()
            .get_table_schema_publication(tid1)
            .is_none()
            && enabled1 == pend1.target_schema
            && enabled1.stream_enabled()
            && m1.0.lock().schemas.get(&tid1) == Some(&enabled1)
            && m2.0.lock().schemas.get(&tid1) == Some(&enabled1)
            && m2.0.lock().synced == vec![tid1]
    );
    let dis1 = c
        .admin
        .update_table_schema(&stream_update(tid1, 1, false, None, 0))?
        .schema;
    assert!(dis1.schema_version == 2 && !dis1.stream_enabled());
    assert!(
        c.admin
            .delete_table(&DeleteTableRequest::by_id(tid1))?
            .deleted
    );
    for a in [&m1, &m2] {
        assert!(
            matches!(a.sync_table_schema(&enabled1), Err(Error::NotFound))
                && matches!(a.sync_table_schema(&schema1), Err(Error::NotFound))
                && !a.0.lock().schemas.contains_key(&tid1)
        );
    }

    // Part 2: Multi-partition split table -> partial enable, partial disable (withdraws catalog first,
    //         rejects stale CAS without extra RPC), and restart mid-publication before fanout.
    let created = create_tbl(&c, "multi_part_stream_recovery", 1)?;
    let tid = created.schema.id;
    let split = c.admin.split_partition(&SplitPartitionRequest {
        table_id: tid,
        partition_id: created.directory.partitions[0].id,
        split_key: Some(b"m".to_vec()),
        expected_epoch: Some(1),
    })?;
    assert_ne!(
        split.directory.partitions[0].group_id,
        split.directory.partitions[1].group_id
    );

    m2.0.lock().fail_sync_schema_tables.insert(tid);
    assert!(
        c.admin
            .update_table_schema(&stream_update(
                tid,
                0,
                true,
                Some(StreamViewType::NewAndOldImages),
                1_700_000_001_000
            ))
            .is_err()
    );
    let d0 = c.admin.describe_table(&DescribeTableRequest::by_id(tid))?;
    assert!(d0.schema.schema_version == 0 && !d0.schema.stream_enabled());
    m2.0.lock().fail_sync_schema_tables.remove(&tid);
    gamja_controller::failover::reconcile_once(c.node().consensus())?;
    let d1 = c.admin.describe_table(&DescribeTableRequest::by_id(tid))?;
    assert!(
        c.node().store().get_table_schema_publication(tid).is_none()
            && d1.schema.schema_version == 1
            && d1.schema.stream_enabled()
    );
    put_pk(&m1, tid, "p1-after-partial")?;
    put_pk(&m2, tid, "p2-after-partial")?;
    assert_eq!(
        m1.0.lock().cdc_emitted,
        vec![(tid, "p1-after-partial".into())]
    );
    assert_eq!(
        m2.0.lock().cdc_emitted,
        vec![(tid, "p2-after-partial".into())]
    );

    let first_grp = c
        .node()
        .store()
        .find_replica_group(split.directory.partitions[0].group_id)?
        .unwrap();
    let (first, second) = if first_grp.leader_replica == r1 {
        (&m1, &m2)
    } else {
        (&m2, &m1)
    };
    first.0.lock().cdc_emitted.clear();
    second.0.lock().cdc_emitted.clear();
    put_pk(first, tid, "first-before-disable")?;
    put_pk(second, tid, "second-before-disable")?;
    second.0.lock().fail_sync_schema_tables.insert(tid);
    let dis_req = stream_update(tid, 1, false, None, 0);
    assert!(c.admin.update_table_schema(&dis_req).is_err());
    let d2 = c.admin.describe_table(&DescribeTableRequest::by_id(tid))?;
    assert!(
        d2.schema.schema_version == 2
            && !d2.schema.stream_enabled()
            && first.0.lock().schemas.get(&tid).unwrap().schema_version == 2
            && second.0.lock().schemas.get(&tid).unwrap().schema_version == 1
    );
    let synced_before = first.0.lock().synced.len();
    assert!(matches!(
        c.admin.update_table_schema(&dis_req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(first.0.lock().synced.len(), synced_before);
    put_pk(first, tid, "first-during-disable")?;
    put_pk(second, tid, "second-during-disable")?;
    assert_eq!(
        first.0.lock().cdc_emitted,
        vec![(tid, "first-before-disable".into())]
    );
    assert_eq!(
        second.0.lock().cdc_emitted,
        vec![
            (tid, "second-before-disable".into()),
            (tid, "second-during-disable".into())
        ]
    );
    second.0.lock().fail_sync_schema_tables.remove(&tid);
    gamja_controller::failover::reconcile_once(c.node().consensus())?;
    put_pk(first, tid, "first-after-disable")?;
    put_pk(second, tid, "second-after-disable")?;
    assert!(
        c.node().store().get_table_schema_publication(tid).is_none()
            && second.0.lock().schemas.get(&tid).unwrap().schema_version == 2
            && second.0.lock().cdc_emitted.len() == 2
    );

    // Controller restart after Raft commit of v3 enable before fanout.
    m1.0.lock().cdc_emitted.clear();
    m2.0.lock().cdc_emitted.clear();
    c.propose_ok(ControllerCommand::UpdateTableSchema {
        table_id: tid,
        expected_schema_version: 2,
        update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewImage),
            label_ms: 1_700_000_002_000,
        }),
    })?;
    c.restart()?;
    assert!(
        c.node()
            .store()
            .get_table_schema_publication(tid)
            .unwrap()
            .target_schema
            .schema_version
            == 3
            && desc(&c, tid)?.schema_version == 2
    );
    gamja_controller::failover::reconcile_once(c.node().consensus())?;
    let d3 = c.admin.describe_table(&DescribeTableRequest::by_id(tid))?;
    assert!(
        c.node().store().get_table_schema_publication(tid).is_none()
            && d3.schema.schema_version == 3
            && d3.schema.stream_enabled()
    );
    put_pk(&m1, tid, "p1-after-restart")?;
    put_pk(&m2, tid, "p2-after-restart")?;
    assert_eq!(
        m1.0.lock().cdc_emitted,
        vec![(tid, "p1-after-restart".into())]
    );
    assert_eq!(
        m2.0.lock().cdc_emitted,
        vec![(tid, "p2-after-restart".into())]
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    c.shutdown()
}

#[test]
fn delayed_schema_publication_cannot_recreate_deleted_table() -> Result<()> {
    let c = SingleNode::manual("schema-pub-delete")?;
    let (agent, srv) = c.spawn_table_agent("agent-1", replica_id(1))?;
    reserve_id_floor(&c, 703)?;
    let tid = c
        .admin
        .create_table(&CreateTableRequest {
            spec: sample_spec("publication_delete"),
            initial_partitions: 1,
        })?
        .schema
        .id;
    let deleting_admin = c.admin_client()?;
    let del_res = Arc::new(Mutex::new(None));
    let obs = Arc::clone(&del_res);
    agent.0.lock().on_sync_schema = Some(Box::new(move || {
        *obs.lock() = Some(deleting_admin.delete_table(&DeleteTableRequest::by_id(tid)));
    }));
    let res = c.admin.update_table_schema(&stream_update(
        tid,
        0,
        true,
        Some(StreamViewType::NewImage),
        1_700_000_003_000,
    ));
    assert!(del_res.lock().take().expect("delete hook ran")?.deleted);
    assert!(
        matches!(res, Err(Error::NotFound))
            && c.node().store().get_table_by_id(tid)?.is_none()
            && c.node().store().get_table_schema_publication(tid).is_none()
    );
    gamja_controller::failover::reconcile_once(c.node().consensus())?;
    let st = agent.0.lock();
    assert!(
        st.dropped == vec![tid]
            && !st.schemas.contains_key(&tid)
            && !st.table_fences.contains_key(&tid)
            && st.cdc_emitted.iter().all(|(id, _)| *id != tid)
    );
    drop(st);
    srv.shutdown()?;
    c.shutdown()
}

#[test]
fn overlapping_split_and_stream_enable_fenced_across_pre_begin_and_pre_flip_windows() -> Result<()>
{
    let c = SingleNode::manual("split-schema-fence")?;
    let (r1, r2) = (replica_id(1), replica_id(2));
    let (m1, srv1) = c.spawn_table_agent("agent-1", r1)?;
    let (m2, srv2) = c.spawn_table_agent("agent-2", r2)?;
    reserve_id_floor(&c, 702)?;
    let created = create_tbl(&c, "overlap_split_stream", 1)?;
    let (tid, part) = (created.schema.id, &created.directory.partitions[0]);
    let src_grp = c.node().store().find_replica_group(part.group_id)?.unwrap();
    let (src_agent, dst_agent) = if src_grp.leader_replica == r1 {
        (&m1, &m2)
    } else {
        (&m2, &m1)
    };
    src_agent.0.lock().pks = vec![b"a".to_vec(), b"m".to_vec(), b"z".to_vec()];

    // Window 1 (pre-Begin): schema update commits before BeginTableSplit -> split fails with Conflict.
    let admin1 = c.admin_client()?;
    let res1 = Arc::new(Mutex::new(None));
    let res1_cb = Arc::clone(&res1);
    src_agent.0.lock().on_find_median = Some(Box::new(move || {
        *res1_cb.lock() = Some(admin1.update_table_schema(&stream_update(
            tid,
            0,
            true,
            Some(StreamViewType::NewImage),
            1_700_000_010_000,
        )));
    }));
    assert!(matches!(
        c.admin.split_partition(&SplitPartitionRequest {
            table_id: tid,
            partition_id: part.id,
            split_key: None,
            expected_epoch: Some(1),
        }),
        Err(Error::Conflict(_))
    ));
    let en = res1.lock().take().expect("pre-Begin hook")?;
    assert!(
        en.schema.schema_version == 1
            && en.schema.stream_enabled()
            && c.node().store().get_table_split_op(tid).is_none()
            && !dst_agent.0.lock().schemas.contains_key(&tid)
    );

    // Window 2 (pre-Flip): schema update during warm-copy fails with Conflict; both halves run v1.
    let admin2 = c.admin_client()?;
    let res2 = Arc::new(Mutex::new(None));
    let res2_cb = Arc::clone(&res2);
    src_agent.0.lock().on_export = Some(Box::new(move || {
        *res2_cb.lock() = Some(admin2.update_table_schema(&stream_update(tid, 1, false, None, 0)));
    }));
    let split = c.admin.split_partition(&SplitPartitionRequest {
        table_id: tid,
        partition_id: part.id,
        split_key: Some(b"m".to_vec()),
        expected_epoch: Some(1),
    })?;
    assert!(
        split.epoch == 2
            && split.directory.partitions.len() == 2
            && matches!(
                res2.lock().take().expect("pre-Flip hook"),
                Err(Error::Conflict(_))
            )
    );
    for a in [src_agent, dst_agent] {
        let s = a.0.lock().schemas.get(&tid).cloned().unwrap();
        assert!(s.schema_version == 1 && s.stream_enabled());
    }
    put_pk(src_agent, tid, "a-lower")?;
    put_pk(dst_agent, tid, "z-upper")?;
    assert_eq!(
        src_agent.0.lock().cdc_emitted,
        vec![(tid, "a-lower".into())]
    );
    assert_eq!(
        dst_agent.0.lock().cdc_emitted,
        vec![(tid, "z-upper".into())]
    );

    let _ = (srv1.shutdown(), srv2.shutdown());
    c.shutdown()
}

#[test]
fn platform_table_catalog_isolation_rbac_adoption_and_concurrent_ids() -> Result<()> {
    let c = SingleNode::start("plat-ids-cluster")?;
    let (tracker, srv) = c.spawn_table_agent("plat-data-agent", replica_id(1))?;
    let agents: Vec<ControllerClient> = (0..3)
        .map(|i| Ok(c.enroll(PeerRole::Agent, &format!("plat-agent-{i}"))?.2))
        .collect::<Result<_>>()?;
    let (_, _, console) = c.enroll(PeerRole::Console, "plat-console")?;
    let (_, _, gw_table) = c.enroll(PeerRole::GatewayTable, "plat-gw-table")?;
    let (_, _, id_vault) = c.enroll(PeerRole::IdVault, "plat-id-vault")?;

    let ensure = |cli: &ControllerClient, name: &str, pk: &str| {
        cli.ensure_platform_table(&EnsurePlatformTableRequest {
            spec: sqs_spec(name, pk),
        })
    };
    let adopt =
        |cli: &ControllerClient, pairs: &[(&str, u64)]| -> Result<Vec<EnsuredPlatformTable>> {
            let tables = pairs
                .iter()
                .map(|(n, id)| sqs_spec(n, "pk").to_table_schema(TableId(*id), 1))
                .collect::<Result<Vec<_>>>()?;
            Ok(cli
                .adopt_platform_tables(&AdoptPlatformTablesRequest { tables })?
                .tables)
        };
    let schema = |name: &str, id: u64| {
        sqs_spec(name, "pk")
            .to_table_schema(TableId(id), 1)
            .unwrap()
    };
    let port_id = |port: &dyn TableIdAuthorityPort, name: &str| {
        port.platform_table_id(&sqs_spec(name, "pk"), &NoLocalIds)
    };

    // 1. User CRUD never accepts or exposes `_gamja.*` platform tables.
    let user0 = c.admin.create_table(&CreateTableRequest {
        spec: user_spec("tenant_orders"),
        initial_partitions: 1,
    })?;
    let uid = user0.schema.id;
    let idp_spec = EnsurePlatformTableSpec {
        service: PlatformService::Idp,
        ..sqs_spec("_gamja.idp.users", "pk")
    };
    for peer in [&gw_table, &id_vault, &c.admin] {
        assert!(matches!(
            peer.create_table(&CreateTableRequest {
                spec: idp_spec
                    .to_table_schema(TableId(99), 1_700_000_000_000)?
                    .into(),
                initial_partitions: 1,
            }),
            Err(Error::Unauthorized)
        ));
    }
    assert!(
        matches!(
            c.admin
                .delete_table(&DeleteTableRequest::by_name("_gamja.idp.users")),
            Err(Error::NotFound | Error::Unauthorized)
        ) && tracker
            .0
            .lock()
            .synced
            .iter()
            .all(|tid| *tid != TableId(99))
            && c.admin
                .list_tables(&ListTablesRequest {
                    exclusive_start_table_name: None,
                    limit: 100,
                    scope: ListTablesScope::PlatformOnly,
                })?
                .tables
                .is_empty()
            && c.admin
                .list_tables(&ListTablesRequest::default())?
                .tables
                .len()
                == 1
            && id_vault
                .describe_table(&DescribeTableRequest::by_name("_gamja.idp.users"))
                .is_err()
    );

    // 2. Adoption through both RPC and TableIdAuthorityPort is idempotent and fails closed on conflicts.
    let port0: &dyn TableIdAuthorityPort = &agents[0];
    let port1: &dyn TableIdAuthorityPort = &agents[1];
    let adopted = adopt(
        &agents[0],
        &[("_gamja.sqs.queues", 7), ("_gamja.sqs.messages", 8)],
    )?;
    assert!(
        adopted.iter().all(|t| t.created)
            && adopted.iter().map(|t| t.table_id).collect::<Vec<_>>()
                == vec![TableId(7), TableId(8)]
    );
    port1.adopt_platform_tables(&[
        schema("_gamja.sqs.queues", 7),
        schema("_gamja.sqs.messages", 8),
    ])?;
    assert_eq!(port_id(port1, "_gamja.sqs.queues")?, TableId(7));
    let dlq = ensure(&agents[0], "_gamja.sqs.dlq", "pk")?;
    assert!(dlq.created && dlq.table_id > TableId(8));
    let dlq_again = ensure(&agents[0], "_gamja.sqs.dlq", "pk")?;
    assert!(!dlq_again.created && dlq_again.table_id == dlq.table_id);

    // Conflicts: moved name, stolen ID, user-table ID collision (naming both), atomic mixed batch, schema mismatch.
    for err in [
        port0
            .adopt_platform_tables(&[schema("_gamja.sqs.queues", 11)])
            .unwrap_err(),
        port1
            .adopt_platform_tables(&[schema("_gamja.sqs.outbox", 8)])
            .unwrap_err(),
        adopt(
            &agents[0],
            &[("_gamja.sqs.free", 60), ("_gamja.sqs.clash", uid.get())],
        )
        .unwrap_err(),
    ] {
        assert!(is_table_id_conflict(&err), "{err:?}");
    }
    let user_clash = adopt(&agents[0], &[("_gamja.sqs.leases", uid.get())]).unwrap_err();
    let clash_msg = user_clash.message().unwrap_or_default();
    assert!(
        is_table_id_conflict(&user_clash)
            && clash_msg.contains("_gamja.sqs.leases")
            && clash_msg.contains("tenant_orders"),
        "{clash_msg}"
    );
    let mismatch = port0
        .platform_table_id(&sqs_spec("_gamja.sqs.queues", "namespace"), &NoLocalIds)
        .unwrap_err();
    assert_eq!(
        TableConflict::of(&mismatch),
        Some(TableConflict::TableSchemaMismatch)
    );
    let free = adopt(&agents[0], &[("_gamja.sqs.free", 60)])?;
    assert!(free[0].created && free[0].table_id == TableId(60));
    let leases = ensure(&agents[0], "_gamja.sqs.leases", "pk")?;
    assert!(leases.created && leases.table_id != uid);

    // 3. K=3 agents concurrently ensure platform tables via TableIdAuthorityPort while admin creates user tables.
    const PLATFORM: [&str; 6] = [
        "_gamja.sqs.r0",
        "_gamja.sqs.r1",
        "_gamja.sqs.r2",
        "_gamja.sqs.r3",
        "_gamja.sqs.r4",
        "_gamja.sqs.r5",
    ];
    let (per_agent, raced_users) = thread::scope(|scope| {
        let handles: Vec<_> = agents
            .iter()
            .enumerate()
            .map(|(k, agent)| {
                scope.spawn(move || -> Result<Vec<BTreeMap<String, TableId>>> {
                    (0..2)
                        .map(|_| {
                            (0..PLATFORM.len())
                                .map(|step| {
                                    let name = PLATFORM[(step + k * 2) % PLATFORM.len()];
                                    Ok((name.to_owned(), port_id(agent, name)?))
                                })
                                .collect()
                        })
                        .collect()
                })
            })
            .collect();
        let users = scope.spawn(|| -> Result<BTreeSet<TableId>> {
            (0..6)
                .map(|i| {
                    Ok(c.admin
                        .create_table(&CreateTableRequest {
                            spec: user_spec(&format!("tenant_race_{i}")),
                            initial_partitions: 1,
                        })?
                        .schema
                        .id)
                })
                .collect()
        });
        let per = handles
            .into_iter()
            .map(|h| h.join().expect("agent thread"))
            .collect::<Result<Vec<_>>>();
        (per, users.join().expect("user thread"))
    });
    let (per_agent, mut user_ids) = (per_agent?, raced_users?);
    user_ids.insert(uid);
    let reference = &per_agent[0][0];
    assert_eq!(reference.len(), PLATFORM.len());
    for rounds in &per_agent {
        for ids in rounds {
            assert_eq!(ids, reference);
        }
    }
    let plat_ids: BTreeSet<TableId> = reference.values().copied().collect();
    assert!(
        plat_ids.len() == PLATFORM.len()
            && plat_ids.is_disjoint(&user_ids)
            && plat_ids
                .iter()
                .all(|id| ![TableId(7), TableId(8), TableId(60)].contains(id))
    );
    let bound: Vec<TableSchema> = reference
        .iter()
        .map(|(n, id)| schema(n, id.get()))
        .collect();
    for agent in &agents {
        TableIdAuthorityPort::adopt_platform_tables(agent, &bound)?;
    }
    let listed_ids: BTreeSet<TableId> = c
        .admin
        .list_tables(&ListTablesRequest::default())?
        .tables
        .into_iter()
        .map(|t| t.id)
        .collect();
    assert!(user_ids.is_subset(&listed_ids) && listed_ids.is_disjoint(&plat_ids));

    // 4. Only cluster-internal service roles may bind or query platform directories.
    assert!(matches!(
        agents[0].platform_directory(leases.table_id),
        Err(Error::ResourceExhausted(_))
    ));
    for peer in [&c.admin, &console, &gw_table, &id_vault] {
        assert!(matches!(
            peer.platform_directory(leases.table_id),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            peer.table_directory(&TableDirectoryRequest::by_id(leases.table_id)),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            ensure(peer, "_gamja.sqs.denied", "pk"),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            adopt(peer, &[("_gamja.sqs.denied", 90)]),
            Err(Error::Unauthorized)
        ));
    }

    srv.shutdown()?;
    c.shutdown()
}

#[test]
fn platform_table_id_authority_fails_closed_when_controller_down_and_recovers() -> Result<()> {
    let mut c = SingleNode::start("tid-down-cluster")?;
    let (_, _, agent) = c.enroll(PeerRole::Agent, "tid-down-agent")?;
    let port_id = |name: &str| agent.platform_table_id(&sqs_spec(name, "pk"), &NoLocalIds);
    let a = port_id("_gamja.sqs.queues")?;
    c.node.take().unwrap().shutdown()?;

    assert!(port_id("_gamja.sqs.messages").is_err());
    assert!(
        TableIdAuthorityPort::adopt_platform_tables(
            &agent,
            &[sqs_spec("_gamja.sqs.inbox", "pk").to_table_schema(TableId(900), 1)?]
        )
        .is_err()
    );
    assert!(agent.user_table_id(&NoLocalIds).is_err());

    c.restart()?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let b = loop {
        match port_id("_gamja.sqs.messages") {
            Ok(id) => break id,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(200)),
            Err(err) => return Err(err),
        }
    };
    assert!(b > a && port_id("_gamja.sqs.queues")? == a && port_id("_gamja.sqs.inbox")? > b);
    c.shutdown()
}
