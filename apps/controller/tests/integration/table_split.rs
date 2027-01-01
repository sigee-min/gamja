use super::common::{SingleNode, de, replica_id};
use contracts::{
    controller::{PeerRole, WatchTopologyDeltaRequest},
    table::*,
};
use gamja_controller::store::ControllerCommand;
use model::{Error, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    thread,
};
use transport::{
    AdoptPlatformTablesRequest, ControllerClient, CreateTableRequest, DeleteTableRequest,
    DescribeTableRequest, EnsurePlatformTableRequest, ListTablesRequest, ListTablesScope,
    SplitPartitionRequest, TableDirectoryRequest,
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
            // The abandoned attempt cleaned its target before this one sealed it.
            && dst_m.0.lock().sealed == vec![(t10, b"m".to_vec(), None); 2]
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
