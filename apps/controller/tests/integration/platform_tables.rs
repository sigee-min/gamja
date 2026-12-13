use super::common::{
    build_single_node_cluster, enroll_peer, free_port, mk_admin, replica_id, sample_agent_status,
    sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::PeerRole,
    replication::{ReplicaId, ReplicaRole},
    table::*,
};
use gamja_controller::ControllerNode;
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::{
    AdoptPlatformTablesRequest, ControllerClient, CreateTableRequest, DeleteTableRequest,
    DescribeTableRequest, EnsurePlatformTableRequest, ListTablesRequest, ListTablesScope,
    MultiplexServices, ServerConfig, ServerHandle, TableServices, TableSplitPort,
    start_multiplex_tls,
};

#[derive(Default)]
pub(super) struct SyncTracker(Mutex<Vec<TableId>>);

impl TablePort for SyncTracker {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp { item: None })
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Ok(UpdateItemResp { attributes: None })
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Ok(DeleteItemResp { attributes: None })
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        Ok(QueryResp {
            items: vec![],
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Ok(BatchGetResp { tables: vec![] })
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Ok(BatchWriteResp {
            unprocessed: vec![],
        })
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        Ok(TransactWriteResp { committed_at_ms: 1 })
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Ok(PrepareTransactResp { prepared: true })
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}

impl VectorSearchPort for SyncTracker {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: vec![],
            probed_lists: 0,
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
}

impl TableSplitPort for SyncTracker {
    fn find_median_split_key(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn export_range_snapshot(&self, _: TableId, _: &[u8], _: Option<&[u8]>) -> Result<Vec<u8>> {
        Ok(Vec::new())
    }
    fn export_range_snapshot_page(
        &self,
        _: TableId,
        _: &[u8],
        _: Option<&[u8]>,
        _: Option<&[u8]>,
        _: usize,
    ) -> Result<(Vec<u8>, Option<Vec<u8>>)> {
        Ok((Vec::new(), None))
    }
    fn import_range_snapshot(&self, _: &[u8], _: u64) -> Result<usize> {
        Ok(0)
    }
    fn seal_split_range(&self, _: &SplitSealReq) -> Result<u64> {
        Ok(1)
    }
    fn purge_fenced_out_split_range(&self, _: &SplitPurgeReq) -> Result<SplitPurgePage> {
        Ok(SplitPurgePage {
            purged: 0,
            next_cursor: None,
            complete: true,
        })
    }
    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()> {
        self.0.lock().push(schema.id);
        Ok(())
    }
    fn drop_table_schema(&self, _: TableId) -> Result<()> {
        Ok(())
    }
}

pub(super) fn spawn_agent(
    admin: &ControllerClient,
    seeds: &[String],
    name: &str,
    rep: ReplicaId,
) -> Result<(Arc<SyncTracker>, ServerHandle)> {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, free_port()));
    let (cert, kp, cli) = enroll_peer(admin, seeds, PeerRole::Agent, name)?;
    let mut st = sample_agent_status(rep, name, addr, ReplicaRole::Standalone, NodeState::Active);
    st.group_id = None;
    cli.heartbeat(&sample_heartbeat(st))?;
    let tracker = Arc::new(SyncTracker::default());
    let mut scfg = ServerConfig::mtls(addr);
    (scfg.max_connections, scfg.max_workers) = (64, 4);
    let svcs = MultiplexServices::default().with_table(
        TableServices::new(tracker.clone())
            .with_vector(tracker.clone())
            .with_split(tracker.clone()),
    );
    Ok((
        tracker,
        start_multiplex_tls(
            scfg,
            svcs,
            cert.cert_pem.as_bytes(),
            kp.key_pem.as_bytes(),
            cert.ca_cert_pem.as_bytes(),
        )?,
    ))
}

fn idp_spec(name: &str, sort_key_name: Option<&str>) -> EnsurePlatformTableSpec {
    EnsurePlatformTableSpec {
        name: name.into(),
        service: PlatformService::Idp,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: sort_key_name.map(|sk| KeyAttribute {
                name: sk.into(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        ttl: None,
    }
}

#[test]
fn controller_catalog_never_holds_platform_tables() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "plat-ensure-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (tracker, srv) = spawn_agent(&admin, &seeds, "plat-agent-1", replica_id(1))?;

    let (_, _, id_vault) = enroll_peer(&admin, &seeds, PeerRole::IdVault, "id-vault-1")?;
    let (_, _, gw_table) = enroll_peer(&admin, &seeds, PeerRole::GatewayTable, "gw-table-1")?;

    // Create a user table via controller CRUD.
    let user_schema = TableSpec {
        name: "tenant_orders".into(),
        ownership: TableOwnership::User,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
    };
    admin.create_table(&CreateTableRequest {
        spec: user_schema,
        initial_partitions: 1,
    })?;

    // Platform-managed `_gamja.*` tables are never created or served through the user-table CRUD
    // routes; their ids are bound only through `/v1/ctrl/tables/platform/{ensure,adopt}`.
    let spec = idp_spec("_gamja.idp.users", None);
    for peer in [&gw_table, &id_vault, &admin] {
        assert!(matches!(
            peer.create_table(&CreateTableRequest {
                spec: spec.to_table_schema(TableId(99), 1_700_000_000_000)?.into(),
                initial_partitions: 1,
            }),
            Err(Error::Unauthorized)
        ));
    }
    assert!(matches!(
        admin.delete_table(&DeleteTableRequest::by_name("_gamja.idp.users")),
        Err(Error::NotFound | Error::Unauthorized)
    ));
    assert!(tracker.0.lock().iter().all(|tid| *tid != TableId(99)));

    let plat_list = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 100,
        scope: ListTablesScope::PlatformOnly,
    })?;
    assert!(plat_list.tables.is_empty());
    let user_list = admin.list_tables(&ListTablesRequest::default())?;
    assert_eq!(
        user_list
            .tables
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>(),
        vec!["tenant_orders"]
    );
    assert!(
        id_vault
            .describe_table(&DescribeTableRequest::by_name("_gamja.idp.users"))
            .is_err()
    );

    let _ = BTreeMap::<String, ()>::new();
    srv.shutdown()?;
    node.shutdown()
}

pub(super) fn user_spec(name: &str) -> TableSpec {
    TableSpec {
        name: name.into(),
        ownership: TableOwnership::User,
        ..idp_spec("_gamja.idp.template", None)
            .to_table_schema(TableId(1), 1_700_000_000_000)
            .expect("template schema")
            .into()
    }
}

pub(super) fn sqs_spec(name: &str, pk: &str) -> EnsurePlatformTableSpec {
    let mut spec = idp_spec(name, None);
    spec.service = PlatformService::Sqs;
    spec.key_schema.partition_key.name = pk.into();
    spec
}

fn ensure(client: &ControllerClient, name: &str, pk: &str) -> Result<EnsuredPlatformTable> {
    client.ensure_platform_table(&EnsurePlatformTableRequest {
        spec: sqs_spec(name, pk),
    })
}

fn adopt(client: &ControllerClient, tables: &[(&str, u64)]) -> Result<Vec<EnsuredPlatformTable>> {
    let tables = tables
        .iter()
        .map(|(name, id)| sqs_spec(name, "pk").to_table_schema(TableId(*id), 1))
        .collect::<Result<Vec<_>>>()?;
    Ok(client
        .adopt_platform_tables(&AdoptPlatformTablesRequest { tables })?
        .tables)
}

/// #889 part 1: the controller catalog binds platform-table ids from the single allocator,
/// adopts existing on-disk ids unchanged, fails closed on conflicts, keeps user and platform ids
/// disjoint, and serves only cluster-internal service roles.
#[test]
fn platform_table_id_catalog_allocates_adopts_and_fails_closed() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "plat-ids-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let (_tracker, srv) = spawn_agent(&admin, &seeds, "plat-ids-agent-1", replica_id(1))?;
    let (_, _, agent) = enroll_peer(&admin, &seeds, PeerRole::Agent, "plat-ids-agent-2")?;

    // Existing on-disk platform tables are adopted at their current ids, idempotently.
    let adopted = adopt(
        &agent,
        &[("_gamja.sqs.queues", 7), ("_gamja.sqs.messages", 8)],
    )?;
    assert!(adopted.iter().all(|t| t.created));
    assert_eq!(
        adopted.iter().map(|t| t.table_id).collect::<Vec<_>>(),
        vec![TableId(7), TableId(8)]
    );
    let again = adopt(&agent, &[("_gamja.sqs.queues", 7)])?;
    assert!(!again[0].created && again[0].table_id == TableId(7));

    // Allocation is strictly above every adopted id and idempotent by name.
    let dlq = ensure(&agent, "_gamja.sqs.dlq", "pk")?;
    assert!(dlq.created && dlq.table_id == TableId(9), "{dlq:?}");
    let dlq_again = ensure(&agent, "_gamja.sqs.dlq", "pk")?;
    assert!(!dlq_again.created && dlq_again.table_id == dlq.table_id);
    let queues = ensure(&agent, "_gamja.sqs.queues", "pk")?;
    assert!(!queues.created && queues.table_id == TableId(7));
    assert!(matches!(
        ensure(&agent, "_gamja.sqs.dlq", "other"),
        Err(Error::Conflict(_))
    ));

    // User ids come from the same catalog (#889): never a platform-bound id, never caller-chosen.
    let user = admin.create_table(&CreateTableRequest {
        spec: user_spec("tenant_orders"),
        initial_partitions: 1,
    })?;
    let uid = user.schema.id;
    assert!(uid > dlq.table_id, "{uid:?}");
    let next = ensure(&agent, "_gamja.sqs.outbox", "pk")?;
    assert!(next.table_id > uid, "{next:?}");

    // Adopting an id held by another table fails closed, naming both, and records nothing.
    let err = adopt(&agent, &[("_gamja.sqs.leases", uid.get())]).unwrap_err();
    assert!(is_table_id_conflict(&err), "{err:?}");
    let msg = err.message().unwrap_or_default();
    assert!(
        msg.contains("_gamja.sqs.leases") && msg.contains("tenant_orders"),
        "{msg}"
    );
    // A [free, conflicting] batch is all-or-nothing: the free entry is not committed either.
    let clash = [("_gamja.sqs.free", 60), ("_gamja.sqs.clash", uid.get())];
    let err = adopt(&agent, &clash).unwrap_err();
    assert!(is_table_id_conflict(&err), "{err:?}");
    let free = adopt(&agent, &[("_gamja.sqs.free", 60)])?;
    assert!(
        free[0].created && free[0].table_id == TableId(60),
        "{free:?}"
    );
    let err = adopt(&agent, &[("_gamja.sqs.queues", 11)]).unwrap_err();
    assert!(is_table_id_conflict(&err), "{err:?}");
    let leases = ensure(&agent, "_gamja.sqs.leases", "pk")?;
    assert!(leases.created && leases.table_id != uid);

    // Concurrent platform ensures (distinct and repeated names) racing user creates in the same
    // cluster: one unique id per platform name, and user and platform ids are disjoint.
    let workers = (0..4)
        .map(|w| {
            let agent = agent.clone();
            std::thread::spawn(move || -> Result<Vec<(String, TableId)>> {
                (0..3)
                    .map(|i| {
                        let name = format!("_gamja.sqs.race{}", (w + i) % 5);
                        Ok((name.clone(), ensure(&agent, &name, "pk")?.table_id))
                    })
                    .collect()
            })
        })
        .collect::<Vec<_>>();
    let mut user_ids = std::collections::BTreeSet::from([uid]);
    for i in 0..12 {
        let created = admin.create_table(&CreateTableRequest {
            spec: user_spec(&format!("tenant_race_{i}")),
            initial_partitions: 1,
        })?;
        assert!(user_ids.insert(created.schema.id), "{created:?}");
    }
    let mut by_name = BTreeMap::new();
    for worker in workers {
        for (name, id) in worker.join().expect("ensure worker")? {
            assert_eq!(*by_name.entry(name).or_insert(id), id);
        }
    }
    let ids = by_name
        .values()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), by_name.len());
    assert_eq!(user_ids.len(), 13);
    assert!(
        ids.is_disjoint(&user_ids),
        "platform {ids:?} vs user {user_ids:?}"
    );
    assert!(
        ids.iter()
            .all(|id| ![TableId(7), TableId(8), TableId(60)].contains(id))
    );
    let listed = admin.list_tables(&ListTablesRequest {
        exclusive_start_table_name: None,
        limit: 100,
        scope: Default::default(),
    })?;
    let listed_ids = listed
        .tables
        .iter()
        .map(|t| t.id)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(user_ids.is_subset(&listed_ids) && listed_ids.is_disjoint(&ids));

    // Only cluster-internal service roles may bind platform-table ids.
    let (_, _, console) = enroll_peer(&admin, &seeds, PeerRole::Console, "plat-ids-console")?;
    let (_, _, gw_table) = enroll_peer(&admin, &seeds, PeerRole::GatewayTable, "plat-ids-gw")?;
    let (_, _, id_vault) = enroll_peer(&admin, &seeds, PeerRole::IdVault, "plat-ids-vault")?;
    assert!(matches!(
        agent.platform_directory(leases.table_id),
        Err(Error::ResourceExhausted(_))
    ));
    for peer in [&admin, &console, &gw_table, &id_vault] {
        assert!(matches!(
            peer.platform_directory(leases.table_id),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            peer.table_directory(&transport::TableDirectoryRequest::by_id(leases.table_id)),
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
    node.shutdown()
}
