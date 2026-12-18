//! Consolidated `apps/agent` runtime feature tests:
//! zero-knob tuning, telemetry ring, MicroStore, scrubber, parallel RPO=0 promotion,
//! Object/Table/Block CoW branches, Ransomware Shield, and P2 Auto-RAG.

use super::{base_cfg, bind_ephemeral_listeners, j, test_pki};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, MaintenanceKind},
    auto_rag::{
        CreateAutoRagPolicyReq,
        rpc::{AutoRagRpcReq, AutoRagRpcResp},
    },
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::{BranchId, BranchScope, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    controller::ClusterMapEpoch,
    events::CloudEvent,
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
    routing::{OwnerEpoch, ShardId},
    table::{
        AttributeValue, BranchTableRpcReq, BranchTableRpcResp, KeyScalar, PutItemReq, ReturnValues,
        TableBranchContext, TableId,
    },
};
use gamja_agent::{
    AgentConfig, AgentNode,
    config::{MemoryLimits, MicroStoreDiskSettings, resolve_zero_knob_limits_from},
    lifecycle::{AsyncPromotionReporter, promote_groups_parallel},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use parking_lot::Mutex;
use placement::MediaClass;
use pool::{DiskSpec, Pool, TELEMETRY_RING_CAPACITY_BYTES};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use transport::{ClientConfig, DirectPeerPool, ObjectClient};
use volume::Limits;

pub(super) fn seed_rag_owner(
    node: &AgentNode,
    c: &contracts::containers::Container,
    namespace: &str,
) -> Result<()> {
    let table_router = node.table_router().unwrap();
    use contracts::{
        containers::ownership::{BucketOwnerRecord, BucketOwnerState, bucket_owner_s3_key},
        table::{
            AttributeValue, PutItemReq, ReturnValues, TableId, TablePort,
            platform_specs::auth_resource_policies_spec,
        },
    };
    let table_id = TableId(882);
    let runtime = table_router.engine_for_table(table_id)?;
    runtime.create_table(&auth_resource_policies_spec().to_table_schema(table_id, 1)?)?;
    let owner = BucketOwnerRecord {
        bucket: c.name.clone(),
        owner_namespace: namespace.into(),
        bucket_id: Some(c.bucket_instance_id()),
        generation: c.bucket_instance().owner_generation,
        creation_token: c.creation_token.clone(),
        state: BucketOwnerState::Active,
        publication: None,
        attempt_id: None,
        lease_expires_at_ms: None,
        created_at: 1,
    };
    runtime.put_item(&PutItemReq {
        table_id,
        item: [
            ("pk".into(), AttributeValue::S("other".into())),
            ("sk".into(), AttributeValue::S(bucket_owner_s3_key(&c.name))),
            (
                "val".into(),
                AttributeValue::B(serde_json::to_vec(&owner).unwrap()),
            ),
        ]
        .into_iter()
        .collect(),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let dl = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < dl {
        if f() {
            return true;
        }
        thread::sleep(Duration::from_millis(15));
    }
    f()
}

#[test]
fn agent_zero_knob_telemetry_ring_microstore_and_scrubber() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ops.img");
    let lim = Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_image(&img, 32 << 20, lim.clone())?);

    let mut cfg = base_cfg(&img, false);
    cfg.limits = MemoryLimits {
        memory_bytes: Some(32 << 20),
        ..MemoryLimits::default()
    };
    cfg.datasets.buckets_enabled = true;
    // Exercise the manual pass in isolation: the periodic scrubber can enter
    // maintenance on its jittered schedule during the subsequent status RPC.
    cfg.gc.scrub_interval_secs = 0;
    (cfg.storage.media_class, cfg.storage.nvme_shards_per_disk) = (MediaClass::Nvme, 3);
    cfg.storage.microstore_disks = vec![
        MicroStoreDiskSettings {
            disk_id: "hdd-0".into(),
            control_path: dir.path().join("hdd0.img"),
            devices: vec![],
            media_class: MediaClass::Hdd,
            shards_override: Some(4),
        },
        MicroStoreDiskSettings {
            disk_id: "nvme-0".into(),
            control_path: dir.path().join("nvme0"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            shards_override: None,
        },
    ];
    let res = resolve_zero_knob_limits_from(16 << 30, 8, 4, Some(8 << 30), &cfg, &lim);
    assert!(
        res.hardware.effective_ram_bytes == 8 << 30
            && res.max_connections >= 64
            && (res.scrub_iops_cap, res.background_worker_threads) == (2_000, 8)
    );
    let mut ovc = cfg.clone();
    (
        ovc.storage.max_connections,
        ovc.storage.scrub_iops_cap,
        ovc.storage.background_worker_threads,
    ) = (Some(222), Some(444), Some(6));
    let ov = resolve_zero_knob_limits_from(16 << 30, 8, 4, None, &ovc, &lim);
    assert_eq!(
        (
            ov.max_connections,
            ov.scrub_iops_cap,
            ov.background_worker_threads
        ),
        (222, 444, 6)
    );

    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);
    assert_eq!(
        node.microstore_shard_for_key(b"k").shard_id,
        router.shard_for_key(b"k").shard_id
    );
    let added = node.add_microstore_disk(DiskSpec {
        disk_id: "nvme-1".into(),
        control_path: dir.path().join("nvme1"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: None,
    })?;
    assert_eq!((added.len(), router.shards().len()), (3, 7));

    assert!(
        node.telemetry_ring().unwrap().capacity_bytes() == TELEMETRY_RING_CAPACITY_BYTES
            && node.sample_telemetry_once()?.flushed_1m > 0
    );
    let admin = test_pki().admin(node.rpc_addr())?;
    {
        let _g = node.maintenance_tracker().enter(MaintenanceKind::Scrub);
        assert!(
            admin
                .status()?
                .in_flight_maintenance
                .contains(&MaintenanceKind::Scrub)
        );
    }
    let srep = node.trigger_scrub()?;
    let maintenance = admin.status()?.in_flight_maintenance;
    assert!(
        maintenance.is_empty(),
        "in-flight maintenance: {maintenance:?}"
    );
    assert_eq!(srep.corruptions_detected, 0, "{srep:?}");
    assert!(
        srep.events
            .iter()
            .any(|e| e.event_type == "scrub.pass_completed"),
        "{srep:?}"
    );
    node.shutdown()
}

#[test]
fn agent_parallel_rpo_zero_quorum_promotion_with_stale_primary_fence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (lim, wid) = (
        Limits::for_memory_budget(32 << 20)?,
        test_pki().csi_writer_id(),
    );
    let mk_rep = |i| {
        let mut b = [0u8; 16];
        (b[0], b[15]) = (1, i);
        ReplicaId(b)
    };
    let grp = {
        let mut b = [0u8; 16];
        (b[0], b[15]) = (1, 1);
        ReplicaGroupId(b)
    };
    let acc1 = Access {
        volume: VolumeId([1; 16]),
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: wid,
        },
    };

    let listeners = bind_ephemeral_listeners(3);
    let a: Vec<SocketAddr> = listeners
        .iter()
        .map(transport::PreboundListener::addr)
        .collect();
    let mut ns: Vec<(ReplicaId, SocketAddr, AgentNode)> = (1u8..=3).zip(listeners).map(|(i, listener)| {
        let root = dir.path().join(format!("g1-n{i}"));
        fs::create_dir_all(&root).unwrap();
        let img = root.join("pool.img");
        {
            let blk = Pool::create_image(&img, 32 << 20, lim.clone()).unwrap().offline_block_owner(ShardId(1));
            blk.create(VolumeId([1; 16]), OwnerEpoch(1), (16 * SECTOR_BYTES) as u64).unwrap();
            blk.grant(VolumeId([1; 16]), OwnerEpoch(1), Attachment { generation: 1, writer: wid }).unwrap();
        }
        let peers: String = (1u8..=3).filter(|&p| p != i).map(|p| format!("\n[[replication.peers]]\nreplica_id=\"{}\"\nnode=\"g1-node-{p}\"\nrack=\"rack-{p}\"\naddress=\"{}\"\nquorum=true\n", mk_rep(p).to_hex(), a[(p - 1) as usize])).collect();
        let role = if i == 1 { "primary" } else { "follower" };
        let mut cfg: AgentConfig = toml::from_str(&format!(
            "node_id=\"g1-node-{i}\"\nrack=\"rack-{i}\"\nreplica_id=\"{}\"\ndevices=[{:?}]\nrpc_bind=\"{}\"\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=false\nshares_enabled=false\n[limits]\nmemory_bytes={}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[ec]\nauto_seal_enabled=false\nauto_seal_interval_secs=0\norphan_scrub_interval_secs=0\n[block]\nshard=1\n[replication]\nreplica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"{role}\"\nterm=1\ncatchup_directory={:?}\nmax_catchup_bytes={}\nrpc_timeout_ms=1000\n[replication.reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=false\n{peers}",
            mk_rep(i).to_hex(), img.to_str().unwrap(), a[(i - 1) as usize], test_pki().tls_dir_str(), 32u64 << 20, mk_rep(i).to_hex(), grp.to_hex(), root.join("catchup").to_str().unwrap(), 16u64 << 20
        )).unwrap();
        cfg.network.metrics_bind = None;
        let n = AgentNode::start_with_listener(cfg, listener).unwrap();
        (mk_rep(i), n.rpc_addr(), n)
    }).collect();

    let (cli, p) = (test_pki().block(ns[0].1)?, vec![0xA5; SECTOR_BYTES]);
    cli.write(acc1, 0, &p)?;
    cli.write(acc1, SECTOR_BYTES as u64, &p)?;
    cli.flush(acc1)?;
    assert!(wait_for(3, || ns[1..].iter().all(|(_, _, n)| n
        .agent_admin()
        .status()
        .unwrap()
        .applied_order
        >= 2)));

    let old1 = ns.remove(0).2;
    let (r1, a1) = (old1.replica_id(), old1.rpc_addr());
    let epoch = ClusterMapEpoch {
        epoch: 2,
        revision: 10,
        min_term: 2,
        decision_group: None,
        unavailable_replicas: vec![r1],
        replica_groups: vec![],
        agents: vec![j(&format!(
            r#"{{"replica_id":"{}","pool_id":"{}","node_id":"g1-node-1","rack":"rack-1","rpc_addr":"{a1}","role":"primary","node_state":"fenced","labels":{{}},"last_heartbeat_ms":1000}}"#,
            r1.to_hex(),
            "01".repeat(16)
        ))],
    };
    assert!(
        old1.replication_cluster()
            .unwrap()
            .promote_from_cluster_epoch(&epoch)?
            .is_none()
    );
    assert!(matches!(
        test_pki()
            .block(a1)?
            .write(acc1, (2 * SECTOR_BYTES) as u64, &vec![0x5A; SECTOR_BYTES]),
        Err(Error::Conflict(_))
    ));
    old1.shutdown()?;

    let (ba, bb) = (
        vec![ns[0].2.replication_cluster().unwrap().clone()],
        vec![ns[1].2.replication_cluster().unwrap().clone()],
    );
    let (ra, rb) = thread::scope(|s| {
        (
            s.spawn(|| promote_groups_parallel(&ba, &epoch))
                .join()
                .unwrap(),
            s.spawn(|| promote_groups_parallel(&bb, &epoch))
                .join()
                .unwrap(),
        )
    });
    assert!(ra.failures.is_empty() && rb.failures.is_empty());
    let os: Vec<_> = ra.outcomes.iter().chain(&rb.outcomes).collect();
    assert!(
        os.len() == 2
            && os.iter().filter(|o| o.promoted_locally).count() == 1
            && os
                .iter()
                .all(|o| o.new_term == AuthorityTerm(2) && o.durable_order >= 2)
    );
    let reporter = AsyncPromotionReporter::new();
    reporter.submit_async(ra).join().unwrap();
    assert_eq!(reporter.drain_reports()[0].epoch, 2);

    let np = ns
        .iter()
        .find(|(_, _, n)| n.agent_admin().status().unwrap().role == ReplicaRole::Primary)
        .unwrap()
        .1;
    let ncli = test_pki().block(np)?;
    let mut got = vec![0u8; SECTOR_BYTES];
    ncli.read(acc1, 0, &mut got)?;
    assert_eq!(got, vec![0xA5; SECTOR_BYTES]);
    ncli.write(acc1, (2 * SECTOR_BYTES) as u64, &vec![0x7E; SECTOR_BYTES])?;
    ncli.flush(acc1)?;
    for (_, _, n) in ns {
        n.shutdown()?;
    }
    Ok(())
}

#[test]
fn agent_controller_console_gateway_3way_ssot_mtls_e2e() -> Result<()> {
    use super::sign_leaf;
    use contracts::{
        auto_rag::AutoRagPolicy,
        branch::{
            BranchDiffKind, BranchRef, DiffBranchReq, DiffKey, DiffPage, MergeBranchReq,
            MergeReport, MergeStrategy,
        },
        events::{OUTBOX_INGEST_PATH, OutboxEventRecord, data_plane_events},
        projection::{
            CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
            ProjectionMode, ProjectionRbacScope, ProjectionRef, ProjectionSource,
        },
        table::{
            GetItemReq, PartitionDirectorySnapshot, PartitionId, PartitionRange, TableIdCatalog,
            TableKey, TableName, TablePort, TableSpec, allocate_table_incarnation,
        },
    };
    use pki::{CaAuthority, PeerRole, now_secs};
    use std::net::{IpAddr, Ipv4Addr};
    use table::auto_rag::{chunk_sort_key, default_rag_table_schema, object_partition_key};
    use transport::{
        ControllerClient, ControllerHttpResponse, CreateTableReply, CreateTableRequest,
        DescribeTableReply, DescribeTableRequest, MultiplexServices, ServerConfig, TableSplitPort,
        bootstrap::write_pki_files_atomic, start_controller_tls,
    };

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("ssot-3way.img");
    drop(Pool::create_image(&img, 48 << 20, Limits::default())?);

    // Bootstrap mTLS PKI with separate Controller, Agent, Console, and GatewayNfs certs.
    let now = now_secs();
    let (ca_mat, ca) = CaAuthority::generate("ssot-3way-test", now)?;
    let ca_pem = ca_mat.cert_pem.into_bytes();
    let (ctrl_cert, ctrl_key) = sign_leaf(&ca, now, 10, PeerRole::Controller, "ctrl-1")?;
    let (ag_cert, ag_key) = sign_leaf(&ca, now, 11, PeerRole::Agent, "agent-3way")?;
    let (con_cert, con_key) = sign_leaf(&ca, now, 12, PeerRole::Console, "console-1")?;
    let (nfs_cert, nfs_key) = sign_leaf(&ca, now, 13, PeerRole::GatewayNfs, "gw-nfs-1")?;
    let (s3_cert, s3_key) = sign_leaf(&ca, now, 14, PeerRole::GatewayS3, "gw-s3-1")?;
    let (admin_cert, admin_key) = sign_leaf(&ca, now, 15, PeerRole::CliAdmin, "cli-admin")?;

    let pki_dir = dir.path().join("agent-pki");
    write_pki_files_atomic(&pki_dir, &ca_pem, &ag_cert, &ag_key)?;

    let table_catalog = Arc::new(Mutex::new(Vec::<DescribeTableReply>::new()));
    let controller_catalog = Arc::clone(&table_catalog);
    let ingested = Arc::new(Mutex::new(Vec::new()));
    let ingested_by_handler = Arc::clone(&ingested);
    let ctrl_handler = Arc::new(move |req: transport::ControllerHttpRequest| {
        let catalog = Arc::clone(&controller_catalog);
        let ingested = Arc::clone(&ingested_by_handler);
        Box::pin(async move {
            match req.path.as_str() {
                "/v1/ctrl/heartbeat" => ControllerHttpResponse::binary(
                    200,
                    contracts::controller::binary_codec::encode_heartbeat_batch_reply(
                        &contracts::controller::HeartbeatBatchReply {
                            revision: 1,
                            epoch: 1,
                            server_time_ms: 1_700_000_000_000,
                            domain_revisions:
                                contracts::controller::ControlDomainRevisions::default(),
                            desired_states: vec![],
                            missing_descriptors: vec![],
                        },
                    )
                    .unwrap(),
                ),
                "/v1/ctrl/watch-delta" => ControllerHttpResponse::binary(
                    200,
                    contracts::test_support::watch_delta_snapshot_body(&req.body, 1, &[], &[])
                        .unwrap(),
                ),
                "/v1/ctrl/ops/runtime-limits" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&json!({ "scrub_iops_limits": [] })).unwrap(),
                ),
                "/v1/ctrl/ops/quotas/list" => ControllerHttpResponse::json(200, b"[]".to_vec()),
                "/v1/ctrl/tables/create" => {
                    if req.peer_principal().map(|peer| peer.role) != Some(PeerRole::CliAdmin) {
                        return ControllerHttpResponse::json(
                            403,
                            br#"{"error":"forbidden"}"#.to_vec(),
                        );
                    }
                    let mut create: CreateTableRequest = serde_json::from_slice(&req.body).unwrap();
                    create.validate().unwrap();
                    assert_eq!(create.initial_partitions, 1);
                    let mut catalog = catalog.lock();
                    let max_id = catalog.iter().map(|entry| entry.schema.id.get()).max();
                    let id = TableIdCatalog::next_user_id(0, max_id.unwrap_or_default()).unwrap();
                    create.spec.incarnation = allocate_table_incarnation();
                    let schema = create.spec.into_schema(id);
                    let directory = PartitionDirectorySnapshot {
                        table_id: id,
                        epoch: 1,
                        partitions: vec![PartitionRange {
                            id: PartitionId(id.get()),
                            table_id: id,
                            start_key: Vec::new(),
                            end_key: None,
                            group_id: ReplicaGroupId([1; 16]),
                            epoch: 1,
                        }],
                    };
                    catalog.push(DescribeTableReply {
                        schema: schema.clone(),
                        directory: directory.clone(),
                    });
                    let reply = CreateTableReply { schema, directory };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&reply).unwrap())
                }
                "/v1/ctrl/tables/describe" => {
                    let selector: DescribeTableRequest = serde_json::from_slice(&req.body).unwrap();
                    selector.validate().unwrap();
                    let catalog = catalog.lock();
                    match catalog.iter().find(|entry| {
                        selector.table_id == Some(entry.schema.id)
                            || selector.table_name.as_deref() == Some(&entry.schema.name)
                    }) {
                        Some(reply) => {
                            ControllerHttpResponse::json(200, serde_json::to_vec(reply).unwrap())
                        }
                        None => ControllerHttpResponse::json(
                            404,
                            br#"{"error":"not found","code":"not_found"}"#.to_vec(),
                        ),
                    }
                }
                "/v1/ctrl/ops/shield/status" => ControllerHttpResponse::json(
                    200,
                    serde_json::to_vec(&contracts::security_shield::ShieldStatusReply {
                        policy_revision: 0_u64,
                        policy: Default::default(),
                        active_worm_locks: vec![],
                        quarantined_principals: vec![],
                        suspected_alerts_total: 0,
                    })
                    .unwrap(),
                ),
                OUTBOX_INGEST_PATH => {
                    assert_eq!(
                        req.peer_principal().map(|peer| peer.role),
                        Some(PeerRole::Agent)
                    );
                    let event: CloudEvent = serde_json::from_slice(&req.body).unwrap();
                    event.validate().unwrap();
                    let mut ingested = ingested.lock();
                    ingested.push(event.clone());
                    let record = OutboxEventRecord {
                        seq: ingested.len() as u64,
                        event,
                        created_at_ms: model::time::now_ms(),
                    };
                    ControllerHttpResponse::json(200, serde_json::to_vec(&record).unwrap())
                }
                _ => ControllerHttpResponse::json(404, br#"{"error":"not found"}"#.to_vec()),
            }
        })
            as std::pin::Pin<Box<dyn std::future::Future<Output = ControllerHttpResponse> + Send>>
    });
    let ctrl_srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))),
        MultiplexServices::default().with_controller_api(ctrl_handler),
        &ctrl_cert,
        &ctrl_key,
        &ca_pem,
    )?;

    let mut cfg: AgentConfig = toml::from_str(&format!(
        "node_id=\"agent-3way\"\nrack=\"rack-a\"\ndevices=[{:?}]\nrpc_bind=\"127.0.0.1:0\"\nheartbeat_interval_ms=200\nmax_blocking_workers=2\ndrain_timeout_seconds=10\nbuckets_enabled=true\nshares_enabled=false\n[cluster]\ncontroller_seeds=[\"https://{}\"]\npki_dir={:?}\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n",
        img.to_str().unwrap(),
        ctrl_srv.address(),
        pki_dir.to_str().unwrap(),
    ))
    .unwrap();
    cfg.network.metrics_bind = None;
    cfg.storage.media_class = MediaClass::Nvme;
    cfg.storage.nvme_shards_per_disk = 4;
    let node = AgentNode::start(cfg)?;
    assert!(node.microstore_router().shards().len() >= 4);
    let router = node.table_router().unwrap();

    let ctrl_pool = DirectPeerPool::new_mtls(&ca_pem, &ctrl_cert, &ctrl_key)?;
    let con_pool = DirectPeerPool::new_mtls(&ca_pem, &con_cert, &con_key)?;
    let nfs_pool = DirectPeerPool::new_mtls(&ca_pem, &nfs_cert, &nfs_key)?;
    let s3_pool = DirectPeerPool::new_mtls(&ca_pem, &s3_cert, &s3_key)?;
    let t = Duration::from_secs(5);
    let admin = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_srv.address())],
        &ca_pem,
        &admin_cert,
        &admin_key,
    )?;
    let ctrl_table = ctrl_pool.table_client(node.rpc_addr(), t)?;
    let create_table = |spec: TableSpec| {
        let reply = admin
            .create_table(&CreateTableRequest {
                spec,
                initial_partitions: 1,
            })
            .expect("CliAdmin creates table through controller");
        ctrl_table
            .sync_table_schema(&reply.schema)
            .expect("controller publishes committed table to enrolled agent");
        reply.schema
    };
    let orders = create_table(j::<TableSpec>(
        r#"{"name":"orders","ownership":{"User":{"namespace":"root"}},"key_schema":{"partition_key":{"name":"pk","kind":"String"}}}"#,
    ));

    // 1. Real Branch SSOT across Controller mTLS <-> Console mTLS <-> live BranchStore!
    let enrolled = ctrl_pool.branch_client(node.rpc_addr(), t)?;
    let create_req = CreateBranchReq {
        branch_id: BranchId::parse("exp/ctrl-3way")?,
        parent_branch: None,
        scope: BranchScope::Table("orders".into()),
        as_of: None,
        owner: None,
    };
    let gateway_br = s3_pool.branch_client(node.rpc_addr(), t)?;
    assert!(matches!(
        gateway_br.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            owner: Some(contracts::branch::BranchOwner::parse(
                "v1 https://issuer.test root sub gateway-asserted-owner"
            )?),
            ..create_req.clone()
        })),
        Err(Error::Unauthorized)
    ));
    // The enrolled fixture advertises no groups. It must refuse an install
    // before publishing any branch, even with an authoritative schema.
    assert!(matches!(
        enrolled.call(&BranchRpcReq::CreateBranch(create_req.clone())),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        enrolled.call(&BranchRpcReq::GetBranch(create_req.branch_id.clone()))?,
        BranchRpcResp::Branch(None)
    );

    // Exercise the same mTLS clients against a complete local placement.
    let local_img = dir.path().join("ssot-local.img");
    drop(Pool::create_image(&local_img, 48 << 20, Limits::default())?);
    let mut local_cfg = base_cfg(&local_img, false);
    local_cfg.identity.node_id = "agent-3way".into();
    local_cfg.security.tls_dir = Some(pki_dir.clone());
    local_cfg.storage.media_class = MediaClass::Nvme;
    local_cfg.storage.nvme_shards_per_disk = 4;
    let local = AgentNode::start(local_cfg)?;
    let local_table = ctrl_pool.table_client(local.rpc_addr(), t)?;
    local_table.sync_table_schema(&orders)?;
    let ctrl_br = ctrl_pool.branch_client(local.rpc_addr(), t)?;
    let con_br = con_pool.branch_client(local.rpc_addr(), t)?;
    let created: BranchRef = match ctrl_br
        .call(&BranchRpcReq::CreateBranch(create_req))
        .expect("create branch for controller-created orders table")
    {
        BranchRpcResp::CreatedBranch(b) => b,
        other => panic!("unexpected branch reply: {other:?}"),
    };
    let con_fetched: BranchRef =
        match con_br.call(&BranchRpcReq::GetBranch(BranchId::parse("exp/ctrl-3way")?))? {
            BranchRpcResp::Branch(Some(b)) => b,
            other => panic!("unexpected branch reply: {other:?}"),
        };
    assert_eq!(con_fetched, created);

    let branch_table = con_pool.branch_table_client(local.rpc_addr(), t)?;
    let order_item = contracts::table::Item::from([
        ("pk".into(), AttributeValue::S("order-100".into())),
        ("val".into(), AttributeValue::S("branch-value-100".into())),
    ]);
    let BranchTableRpcResp::PutItem(_) = branch_table.call(&BranchTableRpcReq::PutItem {
        req: PutItemReq {
            table_id: orders.id,
            item: order_item.clone(),
            condition: None,
            return_values: ReturnValues::None,
        },
        ctx: TableBranchContext {
            branch_name: Some(created.branch_id.to_string()),
            as_of_ms: None,
        },
    })?
    else {
        panic!("expected PutItem reply");
    };

    let diff_req = DiffBranchReq {
        source_branch: BranchId::parse("exp/ctrl-3way")?,
        target_branch: BranchId::main(),
        cursor: None,
        limit: Some(64),
    };
    let diff: DiffPage = match ctrl_br.call(&BranchRpcReq::DiffBranches(diff_req))? {
        BranchRpcResp::Diff(d) => d,
        other => panic!("unexpected branch diff reply: {other:?}"),
    };
    assert_eq!(diff.entries.len(), 1);
    assert_eq!(diff.entries[0].change, BranchDiffKind::Added);
    assert!(matches!(
        &diff.entries[0].key,
        DiffKey::Table { table, .. } if table == "orders"
    ));

    let merge_req = MergeBranchReq {
        source_branch: BranchId::parse("exp/ctrl-3way")?,
        target_branch: BranchId::main(),
        strategy: MergeStrategy::FailOnConflict,
        merge_id: Some("ctrl-3way-merge".into()),
    };
    let report: MergeReport = match ctrl_br.call(&BranchRpcReq::MergeBranch(merge_req))? {
        BranchRpcResp::Merge(r) => r,
        other => panic!("unexpected branch merge reply: {other:?}"),
    };
    assert_eq!(report.applied, 1);
    let merged_item = local_table.get_item(&GetItemReq {
        table_id: orders.id,
        key: TableKey {
            pk: KeyScalar::String("order-100".into()),
            sk: None,
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    })?;
    assert_eq!(merged_item.item, Some(order_item));
    ctrl_br.call(&BranchRpcReq::DeleteBranch(
        contracts::branch::DeleteBranchReq {
            branch_id: BranchId::parse("exp/ctrl-3way")?,
        },
    ))?;
    let con_list_after = match con_br.call(&BranchRpcReq::ListBranches { scope: None })? {
        BranchRpcResp::Branches(b) => b,
        other => panic!("unexpected branch list reply: {other:?}"),
    };
    assert!(con_list_after.is_empty());

    // 2. Real Auto-RAG SSOT across Controller mTLS <-> Console mTLS <-> live AutoRagRuntime!
    let ctrl_rag = ctrl_pool.autorag_client(node.rpc_addr(), t)?;
    let con_rag = con_pool.autorag_client(node.rpc_addr(), t)?;
    let s3_objs = ObjectClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        1,
        &ca_pem,
        &s3_cert,
        &s3_key,
    )?
    .with_scope("user")?;

    let kb_cat = transport::CatalogClient::with_tls(
        ClientConfig::mtls(node.rpc_addr()),
        &ca_pem,
        &s3_cert,
        &s3_key,
    )?;
    let kb_container = contracts::containers::Directory::create(
        &kb_cat,
        contracts::containers::Create {
            kind: contracts::containers::Kind::Bucket,
            name: "kbase".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: Some(contracts::containers::bucket_creation_token("kbase", 7, 1)),
        },
    )?;
    seed_rag_owner(&node, &kb_container, "team-a")?;
    let kb_ds = DatasetId(kb_container.dataset);
    let rag_pol = j::<CreateAutoRagPolicyReq>(
        r#"{"policy_id":"ctrl-rag-3way","source_bucket":"kbase","prefix_filter":"docs/","target_table":"rag_3way_tbl","sparse_index_name":"rag_bm25_idx","chunk_tokens":64,"chunk_overlap":12,"sparse_bm25":true,"max_object_bytes":8388608,"enabled":true}"#,
    )
    .into_policy(1_700_000_000_000)?;
    let unallocated_id = TableId(976);
    assert!(matches!(
        ctrl_rag.call(&AutoRagRpcReq::EnsureTableAndUpsertPolicy {
            table_id: unallocated_id,
            policy: rag_pol.clone(),
        }),
        Err(Error::Conflict(msg))
            if msg == "Auto-RAG target must be created with CreateTable on enrolled agents"
    ));
    assert!(matches!(
        router.get_table_schema(unallocated_id),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        ctrl_rag.call(&AutoRagRpcReq::UpsertPolicy(rag_pol.clone())),
        Err(Error::NotFound)
    ));
    let mut new_disabled = rag_pol.clone();
    new_disabled.enabled = false;
    assert!(matches!(
        ctrl_rag.call(&AutoRagRpcReq::UpsertPolicy(new_disabled)),
        Err(Error::NotFound)
    ));
    assert_eq!(
        ctrl_rag.call(&AutoRagRpcReq::ListPolicies)?,
        AutoRagRpcResp::Policies(Vec::new())
    );

    let target_name = TableName::parse(&rag_pol.target_table)?;
    let target = create_table(default_rag_table_schema(unallocated_id, &rag_pol, "root")?.into());
    ctrl_rag
        .call(&AutoRagRpcReq::UpsertPolicy(rag_pol.clone()))
        .expect("persist policy for controller-created target");
    let con_pols: Vec<AutoRagPolicy> = match con_rag.call(&AutoRagRpcReq::ListPolicies)? {
        AutoRagRpcResp::Policies(p) => p,
        other => panic!("unexpected autorag reply: {other:?}"),
    };
    assert_eq!(con_pols.len(), 1);
    assert_eq!(con_pols[0].policy_id, "ctrl-rag-3way");
    let denied = AutoRagRpcReq::Mutate {
        policy_id: con_pols[0].policy_id.clone(),
        change: contracts::auto_rag::rpc::PolicyMutation::Delete {
            expected: con_pols[0].binding.clone().unwrap(),
        },
    };
    assert!(matches!(ctrl_rag.call(&denied), Err(Error::Unauthorized)));

    node.s3_event_dispatcher().unwrap().registry().refresh()?;
    s3_objs.put_object_bytes(
        kb_ds,
        "docs/hello.md",
        b"gamja controller console agent unified auto-rag indexing",
        ObjectCondition::Any,
        &[],
    )?;
    assert!(wait_for(5, || {
        ingested.lock().iter().any(|event| {
            event.event_type == data_plane_events::OBJECT_CREATED
                && event.subject == "kbase/docs/hello.md"
                && event.data["dataset_id"].as_u64() == Some(kb_ds.0)
        })
    }));
    assert!(wait_for(5, || {
        con_rag
            .call(&AutoRagRpcReq::GetStatus {
                policy_id: "ctrl-rag-3way".into(),
            })
            .ok()
            .and_then(|r| match r {
                AutoRagRpcResp::Status(s) => s,
                _ => None,
            })
            .is_some_and(|st| st.stats.indexed_objects == 1)
    }));
    let ctrl_status = match ctrl_rag.call(&AutoRagRpcReq::GetStatus {
        policy_id: "ctrl-rag-3way".into(),
    })? {
        AutoRagRpcResp::Status(Some(s)) => s,
        other => panic!("unexpected autorag status: {other:?}"),
    };
    assert_eq!(ctrl_status.stats.indexed_objects, 1);
    let resolved = router.get_table_schema_by_name(&target_name)?;
    assert_eq!(resolved, target);
    let chunk = router
        .get_item(&GetItemReq {
            table_id: resolved.id,
            key: TableKey {
                pk: KeyScalar::String(object_partition_key("kbase", "docs/hello.md")),
                sk: Some(KeyScalar::String(chunk_sort_key(0))),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item
        .expect("indexed document chunk");
    assert_eq!(
        chunk.get("body"),
        Some(&AttributeValue::S(
            "gamja controller console agent unified auto-rag indexing".into()
        ))
    );

    // Model a newer catalog incarnation that has not reached this agent.
    let new_incarnation = allocate_table_incarnation();
    assert_ne!(new_incarnation, target.incarnation);
    table_catalog
        .lock()
        .iter_mut()
        .find(|entry| entry.schema.id == target.id)
        .unwrap()
        .schema
        .incarnation = new_incarnation;
    assert_eq!(
        router.get_table_schema(target.id)?.incarnation,
        target.incarnation
    );
    assert!(matches!(
        router.get_table_schema_by_name(&target_name),
        Err(Error::NotFound)
    ));
    let mut stale_enabled_update = rag_pol.clone();
    stale_enabled_update.chunk_overlap = 16;
    assert!(matches!(
        ctrl_rag.call(&AutoRagRpcReq::UpsertPolicy(stale_enabled_update)),
        Err(Error::NotFound)
    ));
    assert_eq!(
        ctrl_rag.call(&AutoRagRpcReq::ListPolicies)?,
        AutoRagRpcResp::Policies(con_pols)
    );

    let mut disable_update = rag_pol;
    disable_update.enabled = false;
    ctrl_rag
        .call(&AutoRagRpcReq::UpsertPolicy(disable_update))
        .expect("disabling existing policy must succeed even when target is unavailable");
    let listed_after_disable = match ctrl_rag.call(&AutoRagRpcReq::ListPolicies)? {
        AutoRagRpcResp::Policies(p) => p,
        other => panic!("unexpected autorag reply: {other:?}"),
    };
    assert_eq!(listed_after_disable.len(), 1);
    assert!(!listed_after_disable[0].enabled);

    let queue_before = match ctrl_rag.call(&AutoRagRpcReq::QueueStats)? {
        AutoRagRpcResp::QueueStats(s) => s,
        other => panic!("unexpected autorag queue stats: {other:?}"),
    };
    s3_objs.put_object_bytes(
        kb_ds,
        "docs/after-disable.md",
        b"should not be indexed while policy is disabled",
        ObjectCondition::Any,
        &[],
    )?;
    assert!(wait_for(5, || {
        ingested.lock().iter().any(|event| {
            event.event_type == data_plane_events::OBJECT_CREATED
                && event.subject == "kbase/docs/after-disable.md"
                && event.data["dataset_id"].as_u64() == Some(kb_ds.0)
        })
    }));
    let drained = match ctrl_rag.call(&AutoRagRpcReq::DrainNow)? {
        AutoRagRpcResp::Drained(n) => n,
        other => panic!("unexpected autorag drain reply: {other:?}"),
    };
    assert_eq!(drained, 0);
    let queue_after = match ctrl_rag.call(&AutoRagRpcReq::QueueStats)? {
        AutoRagRpcResp::QueueStats(s) => s,
        other => panic!("unexpected autorag queue stats: {other:?}"),
    };
    assert_eq!(queue_after.enqueued_total, queue_before.enqueued_total);
    let status_after_disable = match ctrl_rag.call(&AutoRagRpcReq::GetStatus {
        policy_id: "ctrl-rag-3way".into(),
    })? {
        AutoRagRpcResp::Status(Some(s)) => s,
        other => panic!("unexpected autorag status: {other:?}"),
    };
    assert_eq!(status_after_disable.stats.indexed_objects, 1);
    assert_eq!(
        router
            .get_item(&GetItemReq {
                table_id: resolved.id,
                key: TableKey {
                    pk: KeyScalar::String(object_partition_key("kbase", "docs/after-disable.md")),
                    sk: Some(KeyScalar::String(chunk_sort_key(0))),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item,
        None
    );

    // 3. Real Projection SSOT across Controller mTLS <-> Console mTLS <-> GatewayNfs mTLS!
    let ctrl_proj = ctrl_pool.projection_client(local.rpc_addr(), t)?;
    let con_proj = con_pool.projection_client(local.rpc_addr(), t)?;
    let nfs_proj = nfs_pool.projection_client(local.rpc_addr(), t)?;
    let proj_req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse("proj-3way")?,
        export_path: "/app-3way".into(),
        source: ProjectionSource::OciRepositoryTag {
            repository: "app".into(),
            reference: "v1".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    });
    ctrl_proj.call(&ProjectionRpcReq::Create(Box::new(proj_req)))?;
    let con_projs: Vec<ProjectionRef> = match con_proj.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(l) => l,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    let nfs_projs: Vec<ProjectionRef> = match nfs_proj.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(l) => l,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    assert_eq!(con_projs.len(), 1);
    assert_eq!(con_projs, nfs_projs);
    assert!(matches!(
        nfs_proj.call(&ProjectionRpcReq::Delete(DeleteProjectionReq {
            projection_id: ProjectionId::parse("proj-3way")?,
        })),
        Err(Error::Unauthorized)
    ));
    let id = ProjectionId::parse("proj-3way")?;
    let ProjectionRpcResp::Inspect(Some(mount)) =
        con_proj.call(&ProjectionRpcReq::Inspect(id.clone()))?
    else {
        panic!("missing mount")
    };
    con_proj.call(&ProjectionRpcReq::DeleteBound(
        DeleteProjectionReq { projection_id: id },
        mount.incarnation,
    ))?;
    let nfs_after = match nfs_proj.call(&ProjectionRpcReq::List)? {
        ProjectionRpcResp::List(l) => l,
        other => panic!("unexpected projection reply: {other:?}"),
    };
    assert!(nfs_after.is_empty());

    local.shutdown()?;
    node.shutdown()?;
    ctrl_srv.shutdown()
}

#[test]
fn self_contained_multidisk_7000_routing_and_per_disk_fencing_isolation() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("primary.img");
    let lim = Limits::for_memory_budget(32 << 20)?;
    drop(Pool::create_self_contained_image(&img, 32 << 20, lim)?);

    let mut cfg = base_cfg(&img, false);
    cfg.datasets.buckets_enabled = true;
    cfg.storage.microstore_disks = vec![
        MicroStoreDiskSettings {
            disk_id: "disk-0".into(),
            control_path: dir.path().join("disk-0.img"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        },
        MicroStoreDiskSettings {
            disk_id: "disk-1".into(),
            control_path: dir.path().join("disk-1.img"),
            devices: vec![],
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        },
    ];

    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 2);

    // Zero sidecars (.slab / .overlay.wal / .store-approval) anywhere in dir.
    for entry in fs::read_dir(dir.path())? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".slab")
                && !name.ends_with(".overlay.wal")
                && !name.ends_with(".store-approval"),
            "unexpected legacy sidecar {name}"
        );
    }

    // Both MicroStoreShards share the node-wide SlabFabric and have mandatory BlockContainers.
    for shard in router.shards().iter() {
        assert!(shard.block_container().superblock().capacity > 0);
        assert!(node.local_backend().owns_replica(shard.replica_id));
    }

    // :7000 ObjectClient routes writes & reads across mounted shards.
    let cat = test_pki().catalog(node.rpc_addr())?;
    let mut bucket_ids = Vec::with_capacity(8);
    for i in 1u64..=8 {
        let c = contracts::containers::Directory::create(
            &cat,
            contracts::containers::Create {
                kind: contracts::containers::Kind::Bucket,
                name: format!("bkt-{i}"),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            },
        )?;
        bucket_ids.push(DatasetId(c.dataset));
    }
    let obj_client = test_pki().objects(node.rpc_addr(), 1, "user")?;
    for &ds in &bucket_ids {
        let payload = format!("self-contained-payload-{}", ds.0);
        obj_client.put_object_bytes(ds, "k1", payload.as_bytes(), ObjectCondition::Missing, &[])?;
        let info = obj_client.head_object(ds, "k1")?;
        let mut out = Vec::new();
        obj_client.get_range(&info, 0, info.size, &mut out)?;
        assert_eq!(out, payload.as_bytes());
    }

    // Live add_microstore_disk registers disk-2 into both MicroStoreRouter & BlockTransport.
    let added = node.add_microstore_disk(DiskSpec {
        disk_id: "disk-2".into(),
        control_path: dir.path().join("disk-2.img"),
        devices: vec![],
        media_class: MediaClass::Nvme,
        shards_override: Some(1),
    })?;
    assert_eq!(added.len(), 1);
    let r2 = router.shards()[2].replica_id;
    assert!(node.local_backend().owns_replica(r2));

    // Per-disk fencing isolates disk-0 while disk-1/disk-2 stay healthy and serve :7000.
    let r0 = router.shards()[0].replica_id;
    let r1 = router.shards()[1].replica_id;
    let fenced = node.fence_microstore_disk("disk-0", "simulated EIO")?;
    assert_eq!(fenced, vec![r0]);
    assert!(node.local_backend().is_disk_fenced(r0));
    assert!(!node.local_backend().is_disk_fenced(r1));
    assert!(!node.local_backend().is_disk_fenced(r2));
    assert_eq!(router.healthy_shards().len(), 2);
    node.s3_event_dispatcher()
        .unwrap()
        .registry()
        .refresh_periodic(&router.primary_shard())?;

    obj_client.put_object_bytes(
        bucket_ids[0],
        "after-fence",
        b"healthy-disks-serving",
        ObjectCondition::Missing,
        &[],
    )?;
    let info = obj_client.head_object(bucket_ids[0], "after-fence")?;
    let mut after = Vec::new();
    obj_client.get_range(&info, 0, info.size, &mut after)?;
    assert_eq!(after, b"healthy-disks-serving");

    // First write to a brand-new UNPINNED bucket created after fencing disk-0 must succeed
    // on a healthy sibling shard (per-disk failure isolation without Shard-0 SPOF).
    let unpinned_bucket = contracts::containers::Directory::create(
        &cat,
        contracts::containers::Create {
            kind: contracts::containers::Kind::Bucket,
            name: "bkt-unpinned-after-fence".into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        },
    )?;
    let unpinned_ds = DatasetId(unpinned_bucket.dataset);
    obj_client.put_object_bytes(
        unpinned_ds,
        "fresh-key",
        b"unpinned-route-healthy",
        ObjectCondition::Missing,
        &[],
    )?;
    let unpinned_info = obj_client.head_object(unpinned_ds, "fresh-key")?;
    let mut unpinned_out = Vec::new();
    obj_client.get_range(&unpinned_info, 0, unpinned_info.size, &mut unpinned_out)?;
    assert_eq!(unpinned_out, b"unpinned-route-healthy");

    // Existing buckets pinned to fenced disk-0 must fail closed instead of redirecting.
    if let Some(&fenced_ds) = bucket_ids
        .iter()
        .find(|&&ds| router.shard_for_dataset(ds).shard_id == 0)
    {
        assert!(
            obj_client
                .put_object_bytes(
                    fenced_ds,
                    "must-not-redirect",
                    b"blocked",
                    ObjectCondition::Missing,
                    &[],
                )
                .is_err(),
            "existing dataset pinned to fenced shard 0 must not redirect"
        );
    }

    node.shutdown()
}
