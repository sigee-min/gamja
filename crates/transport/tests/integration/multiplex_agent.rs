use super::common::{TestCerts, http_req, id16, mtls_addr};
use contracts::{
    ObjectService,
    admission::Credits,
    agent::*,
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    branch_rpc::*,
    events::{LiveEventsRpcReq, LiveEventsRpcResp},
    files::*,
    replication::*,
    replication::{Ballot, BallotReply},
    routing::{OwnerEpoch, ShardId},
    slab::{SlabRef, SlabShardIo},
    table::{
        AttributeValue, BranchTableRpcReq, BranchTableRpcResp, Item, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionRange, PutItemReq, PutItemResp, ReturnValues, TableId,
        TableMetricsSnapshot, TableName, TablePort, TableSchema,
        platform_specs::{S3_NOTIFICATIONS_TABLE, s3_notifications_spec},
    },
};
use contracts_test_support::test_slab;
use model::{DatasetId, Error, ErrorKind, ObjectCondition, Result, io::Class};
use nfs::remote::RemoteExports;
use pki::{PeerRole, peer_principal, peer_writer_identity};
use pool::Pool;
use std::{
    io::Cursor,
    num::NonZeroU64,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{Receiver, Sender, channel},
    },
    time::Duration,
};
use transport::{
    AgentClient, AgentEndpoint, AgentPool, AgentPoolConfig, BlockAdminPeer, BlockServices,
    BranchRpcExtension, BranchRpcHandler, ClientConfig, DirectPeerPool, FilesClient, FilesServices,
    LiveEventsRpcExtension, LiveEventsRpcHandler, MetricsSnapshot, MultiplexServices, ObjectClient,
    ObjectServices, ServerConfig, SlabAppendItem, SlabClient, SlabRpcExtension, SlabRpcHandler,
    TableClient, TableServices, start_metrics_server, start_multiplex,
};

const BEARER: &str = "multiplex-5a-test-bearer-token-32bytes";

type Conns = Arc<Mutex<Vec<std::net::TcpStream>>>;
type Relay = (std::net::SocketAddr, Arc<AtomicUsize>, Conns);
type Peer = (&'static str, AtomicUsize, Mutex<Option<Conns>>);
fn drop_all(cs: &Conns) {
    let f = |s: std::net::TcpStream| drop(s.shutdown(std::net::Shutdown::Both));
    cs.lock().unwrap().drain(..).for_each(f);
    std::thread::sleep(std::time::Duration::from_millis(50));
}
/// Byte relay that takes `targets` in turn and closes after `reply` bytes from one.
fn relay(targets: [std::net::SocketAddr; 2], reply: u64) -> Result<Relay> {
    use std::{io::Read, io::copy, net::*, thread::spawn};
    let ln = TcpListener::bind("127.0.0.1:0")?;
    let (acc, conns) = (Arc::new(AtomicUsize::new(0)), Conns::default());
    let (addr, ab, cb) = (ln.local_addr()?, acc.clone(), conns.clone());
    spawn(move || {
        for (i, mut c) in ln.incoming().flatten().enumerate() {
            ab.fetch_add(1, Ordering::SeqCst);
            let mut b = TcpStream::connect(targets[i % 2]).unwrap();
            c.set_nodelay(true).and(b.set_nodelay(true)).unwrap();
            let (mut cw, br) = (c.try_clone().unwrap(), b.try_clone().unwrap());
            cb.lock().unwrap().push(c.try_clone().unwrap());
            spawn(move || copy(&mut c, &mut b).and(b.shutdown(Shutdown::Both)));
            spawn(move || copy(&mut br.take(reply), &mut cw).and(cw.shutdown(Shutdown::Both)));
        }
    });
    Ok((addr, acc, conns))
}
struct MockAdmin(Mutex<NodeState>, AtomicU64, Peer);
impl MockAdmin {
    fn new() -> Self {
        Self::id("agent-1")
    }
    fn id(id: &'static str) -> Self {
        let p = (id, 0.into(), Mutex::new(None));
        Self(Mutex::new(NodeState::Active), 0.into(), p)
    }
    fn sample(&self) -> AgentTelemetry {
        let st = *self.0.lock().unwrap();
        AgentTelemetry {
            io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
            status: AgentStatus {
                replica_id: ReplicaId(id16(1)),
                pool_id: "pool-01".into(),
                node_id: self.2.0.into(),
                rack: "rack-a".into(),
                node_state: st,
                role: ReplicaRole::Primary,
                group_id: Some(ReplicaGroupId(id16(9))),
                last_term: AuthorityTerm(4),
                last_order: 120,
                committed_order: 120,
                applied_order: 120,
                generation: 55,
                uptime_secs: 321,
                version: "0.1.0".into(),
                disk: DiskGcStats {
                    capacity_bytes: 128 << 20,
                    gc_runs_total: self.1.load(Ordering::SeqCst),
                    ..Default::default()
                },
                memory: ElasticMemoryStats {
                    budget_bytes: 64 << 20,
                    s3_fifo_small_entries: 16,
                    ..Default::default()
                },
                replication: Some(ReplicationStatus {
                    role: ReplicaRole::Primary,
                    group: ReplicaGroupId(id16(9)),
                    replica: ReplicaId(id16(1)),
                    term: AuthorityTerm(4),
                    committed_order: 120,
                    applied_order: 120,
                    fenced: st == NodeState::Fenced,
                    peers: vec![],
                    local_shards: 14,
                    local_shard_bytes: 64 << 20,
                    stripe_manifests: 2,
                    last_reconcile: Some(ReconcileReport {
                        stripes_repaired: 1,
                        ..Default::default()
                    }),
                    auto_seal: AutoSealStats {
                        sealed_segments_total: 3,
                        ..Default::default()
                    },
                    left_behind_shards: 2,
                }),
                activity: StoreActivity {
                    transactions: 1,
                    read_views: 2,
                    draining: st == NodeState::Draining,
                    ..Default::default()
                },
                rpc_addr: "127.0.0.1:7000".into(),
                metrics_addr: Some("127.0.0.1:9090".into()),
                in_flight_maintenance: vec![],
            },
            io: IoTelemetryCounters {
                reads: 500,
                writes: 250,
                ..Default::default()
            },
            devices: vec![],
            table: None,
        }
    }
}
impl AgentAdmin for MockAdmin {
    fn status(&self) -> Result<AgentStatus> {
        Ok(self.sample().status)
    }
    fn telemetry(&self) -> Result<AgentTelemetry> {
        Ok(self.sample())
    }
    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        Ok(self.sample().status.replication)
    }
    fn trigger_online_gc(&self, r: OnlineGcRequest) -> Result<OnlineGcReport> {
        r.validate()?;
        let n = self.1.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(OnlineGcReport {
            ran: !r.dry_run,
            generation: 55 + n,
            free_segments: 2,
            retained_segments: 8,
            reclaimed_bytes: 4096,
            detail: "ok".into(),
        })
    }
    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        Ok(ReconcileReport {
            stripes_repaired: 1,
            ..Default::default()
        })
    }
    fn set_node_state(&self, r: NodeStateRequest) -> Result<NodeState> {
        r.validate()?;
        self.2.1.fetch_add(1, Ordering::SeqCst);
        if let Some(cs) = self.2.2.lock().unwrap().take() {
            drop_all(&cs);
        }
        *self.0.lock().unwrap() = r.state;
        Ok(r.state)
    }
    fn planned_step_down(&self, r: StepDownRequest) -> Result<StepDownReply> {
        r.validate()?;
        Ok(StepDownReply {
            fenced_term: r.expected_term,
            final_order: 120,
        })
    }
    fn promote_term(&self, r: PromoteTermRequest) -> Result<PromoteTermReply> {
        r.validate()?;
        Ok(PromoteTermReply {
            term: AuthorityTerm(2),
            leader: ReplicaId(id16(1)),
            durable_order: 120,
        })
    }
    fn seal_segment(&self, r: SealSegmentRequest) -> Result<SealSegmentReport> {
        let totals = AutoSealStats {
            sealed_segments_total: 3,
            sealed_bytes_total: u64::MAX,
            ..Default::default()
        };
        Ok(if r.dry_run {
            SealSegmentReport::dry_run(9_007_199_254_740_993, totals)
        } else {
            SealSegmentReport {
                segments_sealed: 1,
                bytes_sealed: u64::MAX,
                ..Default::default()
            }
        })
    }
    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        Ok(CapacityAnalysisDto {
            generation: 55,
            ..Default::default()
        })
    }
    fn device_op(&self, _: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        Ok(DeviceOpOutcome {
            detail: "ok".into(),
            analysis: None,
            submitted: true,
        })
    }
}

struct MtlsAgentFixture {
    _work: tempfile::TempDir,
    img: std::path::PathBuf,
    pki: TestCerts,
    srv_cert: super::common::CertBundle,
    pool: Arc<Pool>,
    sid: ShardId,
    vid: VolumeId,
    ep: OwnerEpoch,
    bo: Arc<pool::block::NativeBlockShard>,
    admin: Arc<MockAdmin>,
    server: transport::ServerHandle,
}

impl MtlsAgentFixture {
    fn start() -> Result<Self> {
        let pki = TestCerts::new("Gamja-5A-CA")?;
        let srv_cert = pki.issue(PeerRole::Agent, "agent-1")?;
        let work = tempfile::tempdir()?;
        let img = work.path().join("agent.img");
        let pool = Arc::new(Pool::create_image(
            &img,
            128 << 20,
            volume::Limits::default(),
        )?);
        let (sid, vid, ep) = (ShardId(7), VolumeId(id16(5)), OwnerEpoch(3));
        let bo = Arc::new(pool.offline_block_owner(sid));
        bo.create(vid, ep, (SECTOR_BYTES * 8) as u64)?;

        let admin = Arc::new(MockAdmin::new());
        let svcs = MultiplexServices::default()
            .with_block(BlockServices {
                owner: bo.clone(),
                local_writer: None,
            })
            .with_block_admin(BlockAdminPeer::role_authorized(bo.clone(), false))
            .with_objects(
                ObjectServices::scoped()
                    .with_scope("user", pool.offline_user_objects())
                    .with_scope("tenant:s3-parts", pool.tenant_protocol_objects("s3-parts")?)
                    .with_scope("protocol:registry", pool.protocol_objects("registry")?)
                    .with_scope(
                        "tenant:web-multipart-parts",
                        pool.tenant_protocol_objects("web-multipart-parts")?,
                    ),
            )
            .with_files(
                FilesServices::new()
                    .with_dataset(DatasetId(10), pool.files_port(DatasetId(10), true)?)
                    .with_dataset(DatasetId(11), pool.files_port(DatasetId(11), true)?),
            )
            .with_agent_admin(admin.clone());

        let mut cfg = ServerConfig::mtls(mtls_addr());
        cfg.max_workers = 8;
        let server = srv_cert.serve(cfg, svcs)?;
        Ok(Self {
            _work: work,
            img,
            pki,
            srv_cert,
            pool,
            sid,
            vid,
            ep,
            bo,
            admin,
            server,
        })
    }

    fn server(&self) -> &transport::ServerHandle {
        &self.server
    }

    fn addr(&self) -> std::net::SocketAddr {
        self.server.address()
    }

    fn shutdown(self) -> Result<(tempfile::TempDir, std::path::PathBuf)> {
        self.server.shutdown()?;
        drop((self.bo, self.pool));
        Ok((self._work, self.img))
    }
}

#[test]
fn mtls_rejects_client_certificate_without_spiffe_san() -> Result<()> {
    let fx = MtlsAgentFixture::start()?;
    let no_spiffe = fx.pki.issue_no_spiffe("legacy-client")?;
    let status = no_spiffe.agent(fx.addr())?.status();
    assert!(matches!(status, Err(Error::Unauthorized)), "{status:?}");
    assert!(matches!(
        peer_principal(&no_spiffe.cert_pem),
        Err(Error::Unauthorized)
    ));
    fx.shutdown()?;
    Ok(())
}

#[test]
fn mtls_block_and_block_admin_spiffe_rbac() -> Result<()> {
    let fx = MtlsAgentFixture::start()?;
    let csi_node = fx.pki.issue(PeerRole::CsiNode, "node-1")?;
    let csi_ctrl = fx.pki.issue(PeerRole::CsiController, "ctrl-csi-1")?;
    let gw_s3 = fx.pki.issue(PeerRole::GatewayS3, "gw-s3-1")?;

    let att = Attachment {
        generation: 1,
        writer: peer_writer_identity(&csi_node.cert_pem)?,
    };
    fx.bo.grant(fx.vid, fx.ep, att)?;

    let a = fx.addr();
    let access = Access {
        volume: fx.vid,
        shard: fx.sid,
        owner_epoch: fx.ep,
        attachment: att,
    };
    let sec = vec![0x5Au8; SECTOR_BYTES];
    let blk = csi_node.blk(a)?;
    blk.write_and_flush(access, 0, &sec)?;
    let mut got = vec![0u8; SECTOR_BYTES];
    blk.read(access, 0, &mut got)?;
    assert_eq!(got, sec);
    assert!(matches!(gw_s3.blk(a), Err(Error::Unauthorized)));

    let (adm, vol2, cap) = (
        csi_ctrl.blk_admin(a, fx.sid, fx.bo.pool_id())?,
        VolumeId(id16(6)),
        (SECTOR_BYTES * 4) as u64,
    );
    adm.create(vol2, fx.ep, cap)?;
    let att2 = Attachment {
        generation: 2,
        ..att
    };
    adm.grant(vol2, fx.ep, att2)?;
    let a2 = Access {
        volume: vol2,
        attachment: att2,
        ..access
    };
    blk.write(a2, 0, &sec)?;
    blk.flush(a2)?;
    blk.discard(a2, 0, SECTOR_BYTES)?;
    blk.read(a2, 0, &mut got)?;
    assert_eq!(got, vec![0u8; SECTOR_BYTES]);
    let bad_wr = Access {
        attachment: Attachment {
            writer: [9; 16],
            ..att2
        },
        ..a2
    };
    let bad_ep = Access {
        owner_epoch: OwnerEpoch(0),
        ..a2
    };
    assert!(matches!(
        (
            blk.read(bad_ep, 0, &mut got),
            blk.read(a2, 1, &mut got),
            blk.read(a2, 0, &mut [])
        ),
        (
            Err(Error::InvalidArgument(_)),
            Err(Error::InvalidArgument(_)),
            Err(Error::InvalidArgument(_))
        )
    ));
    assert!(matches!(
        blk.write(bad_wr, 0, &sec),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        csi_node
            .blk_admin(a, fx.sid, fx.bo.pool_id())?
            .delete(vol2, fx.ep),
        Err(Error::Unauthorized)
    ));
    let proof = contracts::block::Relocation {
        source_pool: [2; 16],
        bytes: cap,
        writer_generation: 99,
    };
    let wrong_shard = contracts::block::RelocationRequest {
        id: id16(3),
        source: Access {
            shard: ShardId(99),
            ..a2
        },
        target_pool: [2; 16],
    };
    assert!(matches!(
        adm.activate_relocation(vol2, fx.ep, proof, att2),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        adm.relocate(wrong_shard, contracts::block::RelocationAction::Status),
        Err(Error::InvalidArgument(_))
    ));
    adm.revoke(vol2, fx.ep, att2)?;
    adm.delete(vol2, fx.ep)?;
    fx.shutdown()?;
    Ok(())
}

#[test]
fn mtls_objects_cloning_and_scope_spiffe_rbac() -> Result<()> {
    let fx = MtlsAgentFixture::start()?;
    let gw_s3 = fx.pki.issue(PeerRole::GatewayS3, "gw-s3-1")?;
    let gw_reg = fx.pki.issue(PeerRole::GatewayRegistry, "gw-reg-1")?;
    let console = fx.pki.issue(PeerRole::Console, "console-1")?;
    let a = fx.addr();

    let ds10 = DatasetId(10);
    let s3u = gw_s3.obj(a, "user")?;
    let obj = s3u
        .put_object_bytes(
            ds10,
            "src.bin",
            b"hello-clone",
            ObjectCondition::Missing,
            b"m1",
        )?
        .into_info();
    let cl = s3u.cloning().unwrap();
    let cloned = cl.clone_object(
        cl.domain_id(),
        &obj,
        "dst.bin",
        ObjectCondition::Missing,
        b"m2",
    )?;
    let mut co = vec![];
    s3u.get_range(&cloned, 0, cloned.size, &mut co)?;
    assert_eq!(co, b"hello-clone");

    gw_s3.obj(a, "tenant:s3-parts")?.put_object_bytes(
        ds10,
        "p1",
        b"p",
        ObjectCondition::Missing,
        &[],
    )?;
    gw_reg.obj(a, "protocol:registry")?.put_object_bytes(
        pool::SYSTEM_DATASET,
        "b/1",
        b"l",
        ObjectCondition::Any,
        &[],
    )?;
    console
        .obj(a, "tenant:web-multipart-parts")?
        .put_object_bytes(ds10, "u1", b"w", ObjectCondition::Any, &[])?;
    for (bundle, scope) in [
        (&gw_s3, "protocol:registry"),
        (&gw_s3, "tenant:web-multipart-parts"),
        (&gw_reg, "user"),
        (&console, "tenant:s3-parts"),
    ] {
        assert!(matches!(
            bundle.obj(a, scope)?.list_objects(ds10, "", None, 10),
            Err(Error::Unauthorized)
        ));
    }
    fx.shutdown()?;
    Ok(())
}

#[test]
fn mtls_files_streaming_replace_rbac_remote_mount_router_and_durable_reopen() -> Result<()> {
    let fx = MtlsAgentFixture::start()?;
    let gw_dav = fx.pki.issue(PeerRole::GatewayWebdav, "gw-dav-1")?;
    let gw_s3 = fx.pki.issue(PeerRole::GatewayS3, "gw-s3-1")?;
    let gw_nfs = fx.pki.issue(PeerRole::GatewayNfs, "gw-nfs-1")?;
    let a = fx.addr();
    let ds10 = DatasetId(10);

    let fc = gw_dav.files(a, Some(ds10))?;
    let root = fc.export_info().unwrap().root;
    let payload: Vec<u8> = (0..160 * 1024).map(|i| ((i * 31) & 0xff) as u8).collect();
    assert_eq!(
        fc.replace_file(
            root,
            "s.bin",
            EntryCondition::Missing,
            b"meta",
            None,
            &mut Cursor::new(&payload)
        )
        .unwrap()
        .size,
        payload.len() as u64
    );
    assert_eq!(
        gw_s3.files(a, Some(ds10))?.export_info(),
        Err(FilesError::Access)
    );

    let nfs_ap = AgentPool::direct(
        AgentEndpoint::direct(a),
        AgentPoolConfig::mtls(&gw_nfs.ca_pem, &gw_nfs.cert_pem, &gw_nfs.key_pem)?,
    )?;
    let nfs_ap_c = nfs_ap.clone();
    let _routed = RemoteExports::new(
        id16(0x42),
        Arc::new(nfs_ap.catalog_client()?),
        None,
        Arc::new(move |ds| Ok(Arc::new(nfs_ap_c.files_client(Some(ds))?) as Arc<dyn FilesPort>)),
    )?;

    let (_work, img) = fx.shutdown()?;
    let lf = Pool::open(&[img], volume::Limits::default())?.files_port(ds10, false)?;
    let mut dur = vec![];
    lf.read_stream(
        lf.lookup(1, "s.bin").unwrap(),
        None,
        0,
        payload.len() as u64,
        &mut dur,
    )
    .unwrap();
    assert_eq!(dur, payload);
    Ok(())
}

#[test]
fn mtls_live_tls_reload_dual_auth_endpoint_replacement_and_invalid_server_configs() -> Result<()> {
    let fx = MtlsAgentFixture::start()?;
    let pki2 = TestCerts::new("CA-v2")?;
    let (srv2, ctrl2) = (
        pki2.issue(PeerRole::Agent, "agent-2")?,
        pki2.issue(PeerRole::Controller, "ctrl-1")?,
    );
    let ctrl = fx.pki.issue(PeerRole::Controller, "ctrl-1")?;
    let a = fx.addr();

    let ap = AgentPool::direct(
        AgentEndpoint::direct(a),
        AgentPoolConfig::mtls(&ctrl.ca_pem, &ctrl.cert_pem, &ctrl.key_pem)?,
    )?;
    assert!(fx.server().reload_tls(b"bad", b"bad", b"bad").is_err());
    fx.server()
        .reload_tls(&srv2.cert_pem, &srv2.key_pem, &srv2.ca_pem)?;
    assert!(ctrl.agent(a)?.status().is_err());
    ap.reload_tls(&ctrl2.ca_pem, &ctrl2.cert_pem, &ctrl2.key_pem)?;
    assert_eq!(ap.agent_client()?.status()?.node_id, "agent-1");

    let mtls_cfg = ServerConfig::mtls(mtls_addr());
    let bsrv = srv2.serve(
        mtls_cfg,
        MultiplexServices::default().with_agent_admin(fx.admin.clone()),
    )?;
    assert_eq!(ctrl2.agent(bsrv.address())?.status()?.node_id, "agent-1");
    ap.replace_endpoints(
        2,
        vec![AgentEndpoint {
            node_id: "b".into(),
            replica_id: Some(ReplicaId(id16(2))),
            address: a,
            is_primary: true,
            ready: true,
        }],
    )?;
    assert_eq!(ap.agent_client_for("b")?.status()?.node_id, "agent-1");
    bsrv.shutdown()?;

    assert!(matches!(
        fx.srv_cert.serve(
            ServerConfig::loopback(0, BEARER),
            MultiplexServices::default().with_agent_admin(fx.admin.clone())
        ),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        start_multiplex(
            ServerConfig::mtls(mtls_addr()),
            MultiplexServices::default().with_agent_admin(fx.admin.clone())
        ),
        Err(Error::InvalidArgument(_))
    ));
    let remote = ClientConfig::new("203.0.113.1:7000".parse().unwrap(), BEARER);
    assert!(matches!(
        (
            ObjectClient::with_config(remote.clone(), 0),
            ObjectClient::with_tls(remote.clone(), 0, b"bad", b"bad", b"bad"),
        ),
        (Err(Error::InvalidArgument(a)), Err(Error::InvalidArgument(b)))
            if a.contains("epoch") && b.contains("epoch")
    ));
    let non_tls = [
        transport::CatalogClient::with_config(remote.clone()).is_err(),
        FilesClient::with_config(remote.clone(), Some(DatasetId(10))).is_err(),
        ObjectClient::with_config(remote.clone(), 1).is_err(),
        transport::BlockClient::with_config(remote.clone()).is_err(),
    ];
    let bad_tls = [
        transport::CatalogClient::with_tls(remote.clone(), b"x", b"x", b"x").is_err(),
        FilesClient::with_tls(remote.clone(), None, b"x", b"x", b"x").is_err(),
        ObjectClient::with_tls(remote.clone(), 1, b"x", b"x", b"x").is_err(),
        transport::BlockClient::with_tls(remote.clone(), b"x", b"x", b"x").is_err(),
        transport::BlockAdminClient::with_tls(remote, fx.sid, fx.bo.pool_id(), b"x", b"x", b"x")
            .is_err(),
    ];
    assert!(non_tls.into_iter().chain(bad_tls).all(|e| e));
    let ds = DatasetId(10);
    let _ = (
        transport::CatalogClient::with_tls(
            ClientConfig::mtls(a),
            &ctrl2.ca_pem,
            &ctrl2.cert_pem,
            &ctrl2.key_pem,
        )?,
        ap.catalog_client()?,
        ap.pooled_catalog(),
        ap.files_client(Some(ds))?,
        ap.pooled_files(Some(ds)),
        ap.pooled_objects(NonZeroU64::new(1), Some("user"))?,
    );
    assert!(ap.agent_client()?.shares_connection(&ap.pooled_agent()));
    fx.shutdown()?;
    Ok(())
}

#[derive(Default)]
struct LoopbackTable {
    calls: AtomicUsize,
}

impl contracts_test_support::TestTablePort for LoopbackTable {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(PutItemResp { attributes: None })
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}
contracts_test_support::impl_table_port!(LoopbackTable);

impl PartitionDirectoryPort for LoopbackTable {
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        if tid != TableId(1) {
            return Err(Error::NotFound);
        }
        s3_notifications_spec().to_table_schema(tid, 1)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        if name.as_str() != S3_NOTIFICATIONS_TABLE {
            return Err(Error::NotFound);
        }
        self.get_table_schema(TableId(1))
    }
    fn get_directory(&self, _: TableId) -> Result<PartitionDirectorySnapshot> {
        Err(Error::NotFound)
    }
    fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange> {
        Err(Error::NotFound)
    }
}

struct LoopbackServerFixture {
    _work: tempfile::TempDir,
    tbl: Arc<LoopbackTable>,
    admin: Arc<MockAdmin>,
    denials: Arc<AtomicUsize>,
    credits: Arc<Credits>,
    server: transport::ServerHandle,
}

impl LoopbackServerFixture {
    fn start() -> Result<Self> {
        let work = tempfile::tempdir()?;
        let sp = Arc::new(Pool::create_image(
            work.path().join("bp.img"),
            128 << 20,
            volume::Limits::default(),
        )?);
        let (fp, tbl, uo, admin) = (
            sp.files_port(DatasetId(12), true)?,
            Arc::new(LoopbackTable::default()),
            sp.offline_user_objects(),
            Arc::new(MockAdmin::new()),
        );
        let (denials, credits) = (
            Arc::new(AtomicUsize::new(0)),
            Credits::new(16, 16 << 20, 1 << 20, [true, true, true])?,
        );
        let dc = denials.clone();
        let mut cfg = ServerConfig::loopback(0, BEARER);
        cfg.node_credits = Some(credits.clone());
        cfg.memory_reserve = Some(Arc::new(move |b| {
            if b > 512 * 1024 {
                dc.fetch_add(1, Ordering::SeqCst);
                Err(Error::ResourceExhausted("cap".into()))
            } else {
                Ok(Box::new(()))
            }
        }));
        let server = start_multiplex(
            cfg,
            MultiplexServices::default()
                .with_objects(ObjectServices::single(uo, NonZeroU64::new(1).unwrap()))
                .with_table(TableServices::new(tbl.clone()).with_directory(tbl.clone()))
                .with_files(FilesServices::single(fp))
                .with_agent_admin(admin.clone()),
        )?;
        Ok(Self {
            _work: work,
            tbl,
            admin,
            denials,
            credits,
            server,
        })
    }
}

#[test]
fn backpressure_memory_reserve_streaming_bypass_and_qos_credits() -> Result<()> {
    let fx = LoopbackServerFixture::start()?;
    let addr = fx.server.address();
    let (tc, fc, oc) = (
        TableClient::platform_with_config(ClientConfig::new(addr, BEARER))?,
        FilesClient::with_config(ClientConfig::new(addr, BEARER), None)?,
        ObjectClient::with_config(ClientConfig::new(addr, BEARER), 1)?,
    );
    let mut big_item = Item::new();
    big_item.insert("pk".into(), AttributeValue::S("over".into()));
    big_item.insert("v".into(), AttributeValue::B(vec![0x11; 600 * 1024]));
    assert!(
        tc.put_item(&PutItemReq {
            table_id: TableId(1),
            item: big_item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .is_err()
            && fx.denials.load(Ordering::SeqCst) >= 1
            && fx.tbl.calls.load(Ordering::SeqCst) == 0
    );
    let root = fc.export_info().unwrap().root;
    let sdata = vec![0x42u8; 768 * 1024];
    let rep = fc
        .replace_file(
            root,
            "s768k.bin",
            EntryCondition::Missing,
            &[],
            None,
            &mut Cursor::new(&sdata),
        )
        .unwrap();
    let mut sout = vec![];
    assert!(
        fc.read_stream(rep.inode, None, 0, sdata.len() as u64, &mut sout)
            .unwrap()
            == sdata.len() as u64
            && sout == sdata
    );
    let mut small_item = Item::new();
    small_item.insert("pk".into(), AttributeValue::S("ok".into()));
    small_item.insert("v".into(), AttributeValue::B(b"small".to_vec()));
    tc.put_item(&PutItemReq {
        table_id: TableId(1),
        item: small_item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    assert_eq!(fx.tbl.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        AgentClient::with_config(ClientConfig::new(addr, BEARER))?
            .status()?
            .node_id,
        "agent-1"
    );
    oc.put_object_bytes(
        DatasetId(12),
        "obj",
        b"hello",
        ObjectCondition::Missing,
        &[],
    )?
    .into_info();
    let cs = fx.credits.stats();
    let ctrl_acc = cs.classes[Class::Control as usize].accepted;
    let nfs_acc = cs.classes[Class::Nfs as usize].accepted;
    let s3_acc = cs.classes[Class::S3 as usize].accepted;
    assert!(
        ctrl_acc >= 2 && nfs_acc >= 1 && s3_acc >= 1,
        "unexpected qos stats: ctrl={ctrl_acc} nfs={nfs_acc} s3={s3_acc}"
    );
    fx.server.shutdown()
}

#[test]
fn single_request_waits_charge_once_and_leak_nothing() -> Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    let (brief, long) = (Duration::from_millis(20), Duration::from_secs(10));
    // S3 is full by requests, then by bytes; every peer keeps one request and 1024 bytes.
    for (asynchronous, requests) in [(true, 2), (true, 1), (false, 2), (false, 1)] {
        let bytes = if requests == 2 { 0 } else { 2048 };
        let node = Credits::new(4, 4096, 1024, [true; 3])?;
        let later =
            |class, limit| node.acquire_async(class, 1024, tokio::time::Instant::now() + limit);
        let wait = |class, limit| match asynchronous {
            true => rt.block_on(async { later(class, limit).await }),
            false => node.acquire_until(class, 1024, std::time::Instant::now() + limit),
        };
        let s3 = || node.stats().classes[Class::S3 as usize];
        let used = || (s3().accepted, s3().denied, s3().requests, s3().bytes);
        let held = node.acquire(Class::S3, requests, bytes)?;
        for (denied, limit) in [(1, Duration::ZERO), (2, brief)] {
            assert!(wait(Class::S3, limit).is_err());
            assert_eq!(used(), (requests as u64, denied, requests, bytes));
            assert_eq!(s3().admission_wait_ns != 0, !limit.is_zero());
        }
        drop(wait(Class::Nfs, Duration::ZERO)?);
        let lease = if asynchronous {
            let cancelled = async { tokio::time::timeout(brief, later(Class::S3, long)).await };
            assert!(rt.block_on(cancelled).is_err());
            assert_eq!(
                (s3().denied, s3().requests, s3().bytes),
                (2, requests, bytes)
            );
            // The waiter is polled, and so registered, before the release.
            rt.block_on(async { tokio::join!(later(Class::S3, long), async { drop(held) }).0 })?
        } else {
            std::thread::scope(|scope| {
                let waiter = scope.spawn(|| wait(Class::S3, long));
                std::thread::sleep(brief);
                drop(held);
                waiter.join().unwrap()
            })?
        };
        assert_eq!(used(), (requests as u64 + 1, 2, 1, 1024));
        drop(lease);
        assert_eq!((s3().requests, s3().bytes), (0, 0));
        drop(node.acquire(Class::Other, 1, 1024)?);
    }
    Ok(())
}

#[test]
fn loopback_bearer_auth_and_prometheus_metrics_health_endpoints() -> Result<()> {
    let fx = LoopbackServerFixture::start()?;
    let addr = fx.server.address();
    let rpc_m = fx.server.rpc_metrics();
    assert_eq!(
        AgentClient::with_config(ClientConfig::new(addr, BEARER))?
            .status()?
            .node_id,
        "agent-1"
    );
    assert!(matches!(
        AgentClient::with_config(ClientConfig::new(
            addr,
            "wrong-token-of-at-least-thirty-two-bytes"
        ))?
        .status(),
        Err(Error::Unauthorized)
    ));
    let (fenced, ac) = (Arc::new(AtomicBool::new(false)), fx.admin.clone());
    let fc2 = fenced.clone();
    let msrv = start_metrics_server(
        mtls_addr(),
        Arc::new(move || {
            let t = ac.sample();
            MetricsSnapshot {
                ready: true,
                fenced: fc2.load(Ordering::Acquire),
                node_state: t.status.node_state,
                telemetry: Some(t),
                rpc: Some(rpc_m.snapshot()),
                table: None,
            }
        }),
    )?;
    assert_eq!(http_req(msrv.address(), "GET", "/livez")?.2, "alive\n");
    assert_eq!(http_req(msrv.address(), "GET", "/readyz")?.0, 200);
    fenced.store(true, Ordering::Release);
    assert_eq!(http_req(msrv.address(), "GET", "/readyz")?.0, 503);
    fenced.store(false, Ordering::Release);
    msrv.set_ready(false);
    assert_eq!(http_req(msrv.address(), "GET", "/readyz")?.0, 503);
    msrv.set_ready(true);
    assert_eq!(
        (
            http_req(msrv.address(), "POST", "/metrics")?.0,
            http_req(msrv.address(), "GET", "/nope")?.0
        ),
        (405, 404)
    );

    let (st, hdrs, body) = http_req(msrv.address(), "GET", "/metrics")?;
    assert!(st == 200 && hdrs.contains("text/plain; version=0.0.4; charset=utf-8"));
    for req in [
        "gamja_agent_info{",
        "gamja_disk_bytes{kind=\"capacity\"}",
        "gamja_memory_bytes{kind=\"budget\"}",
        "gamja_ec_auto_sealed_segments_total 3",
        "gamja_ec_left_behind_shards 2",
        "gamja_rpc_requests_total{route=\"agent_read\",status=\"ok\"} 1",
        "gamja_rpc_requests_total{route=\"agent_read\",status=\"unauthorized\"} 1",
    ] {
        assert!(body.contains(req), "missing {req}");
    }
    msrv.shutdown()?;
    fx.server.shutdown()
}

#[test]
fn table_telemetry_field_contract_reduction_json_and_prometheus() {
    use contracts::ops::table_telemetry::{TABLE_SCALAR_FIELDS, TableScalarId as Id};
    use transport::{TableRpcMetrics, TableTelemetrySummary as S, render_prometheus};
    let prom_of = |t| {
        render_prometheus(&MetricsSnapshot {
            table: Some(t),
            ..Default::default()
        })
    };
    let (z, zj) = (S::default(), serde_json::to_string(&S::default()).unwrap());
    assert!(!zj.contains("op_latency_buckets") && !zj.contains("\"tables\""));
    assert!(S::aggregate_cluster([]).is_none() && !prom_of(z).contains("partition_items"));
    let rpc = TableRpcMetrics::default();
    rpc.record_read(true, 1_000);
    rpc.record_read(false, 20_000);
    rpc.record_write(false, 50_000);
    rpc.record_vector_query(false, 1_000_000, Some(12), Some(24));
    rpc.record_vector_query(true, 2_000_000, None, None);
    rpc.record_compaction(true, 10_000_000, 77, 4096);
    rpc.record_split(true, true, 1_000_000_000);
    let mut a = rpc.snapshot();
    assert!([a.read_ops_total, a.read_errors_total, a.write_ops_total] == [2, 1, 2]);
    assert!([a.write_errors_total, a.vector_queries_total] == [1, 2]);
    assert!([a.vector_nprobe, a.vector_oversample] == [12, 24]);
    assert!([a.vector_compacted_delta_total, a.vector_segment_bytes] == [77, 4096]);
    assert!(a.partition_splits_total == 1 && a.op_latency_buckets.iter().sum::<u64>() == 7);
    a.overlay_scalar(Id::ReadOpsTotal, 1);
    a.overlay_scalar(Id::WriteOpsTotal, 9);
    a.overlay_scalar(Id::ItemsTotal, 5);
    a.overlay_scalar(Id::VectorCompactedDeltaTotal, 3);
    a.overlay_scalar(Id::ReadErrorsTotal, 99);
    assert!([a.read_ops_total, a.write_ops_total, a.items_total] == [2, 9, 5]);
    assert!([a.vector_compacted_delta_total, a.read_errors_total] == [80, 1]);
    let row = |id, item_count| TableMetricsSnapshot {
        table_id: TableId(id),
        item_count,
        ..Default::default()
    };
    (a.op_latency_buckets, a.vector_recall_ratio) = ([u64::MAX - 2; 64], 1.5);
    a.tables = vec![row(20, 2), row(10, 1)];
    let mut b = S::default();
    (b.read_ops_total, b.read_errors_total) = (u64::MAX, 4);
    (b.vector_oversample, b.vector_nprobe, b.vector_queries_total) = (99, 3, 1);
    (b.vector_recall_ratio, b.vector_cold_cache_misses_total) = (0.5, 42);
    (b.op_latency_buckets, b.tables) = ([10; 64], vec![row(10, 9)]);
    let mut m = a.clone();
    m.merge_shard(b.clone());
    assert!([m.read_ops_total, m.read_errors_total, m.vector_oversample] == [u64::MAX, 1, 24]);
    let ids: Vec<_> = m
        .tables
        .iter()
        .map(|r| (r.table_id.0, r.item_count))
        .collect();
    assert!(m.vector_cold_cache_misses_total == 42 && ids == [(10, 1), (10, 9), (20, 2)]);
    let (mut nan, mut fb) = (S::default(), S::default());
    (nan.vector_recall_ratio, nan.vector_queries_total) = (f64::NAN, 5);
    fb.vector_recall_ratio = 0.42;
    let agg = S::aggregate_cluster([&a, &b, &nan]).unwrap();
    assert!([agg.read_ops_total, agg.read_errors_total] == [u64::MAX, 5]);
    assert!([agg.vector_oversample, agg.vector_nprobe] == [99, 12]);
    assert!(agg.op_latency_buckets[63] == u64::MAX && agg.tables.is_empty());
    assert!((agg.vector_recall_ratio - 0.75).abs() < 1e-12);
    assert!(
        S::aggregate_cluster([&nan, &fb])
            .unwrap()
            .vector_recall_ratio
            == 0.42
    );
    assert!(serde_json::from_str::<S>(&serde_json::to_string(&m).unwrap()).unwrap() == m);
    let prom = prom_of(m);
    let (pi, vq, vr) = (
        prom.find("gamja_table_partition_items{table_id=\"10\"} 1")
            .unwrap(),
        prom.find("gamja_vector_queries_total").unwrap(),
        prom.find("gamja_vector_recall_ratio 1.000000").unwrap(),
    );
    assert!(pi < vq && vq < vr && vr < prom.find("gamja_vector_oversample_factor 24").unwrap());
    assert!(
        TABLE_SCALAR_FIELDS
            .iter()
            .filter_map(|f| f.prom)
            .all(|(_, n, _)| prom.contains(n))
    );
    assert!(prom.contains("gamja_table_op_errors_total{op=\"vector\"} 1"));
}

#[test]
fn call_for_node_pins_session_and_fails_closed() -> Result<()> {
    use std::collections::BTreeSet;
    let pki = TestCerts::new("Pin-CA")?;
    let srv = pki.issue(PeerRole::Agent, "a")?;
    let ctrl = pki.issue(PeerRole::Controller, "c")?;
    let mk = |id| -> Result<_> {
        let a = Arc::new(MockAdmin::id(id));
        let svc = MultiplexServices::default().with_agent_admin(a.clone());
        Ok((a, srv.serve(ServerConfig::mtls(mtls_addr()), svc)?))
    };
    let ((a1, s1), (a2, s2)) = (mk("agent-1")?, mk("agent-2")?);
    let (via, acc, conns) = relay([s1.address(), s2.address()], u64::MAX)?;
    let req = |state| NodeStateRequest {
        state,
        reason: String::new(),
    };
    let cli = ctrl.agent(via)?;
    let seen: BTreeSet<_> = (0..8).map(|_| cli.status().unwrap().node_id).collect();
    assert_eq!(seen.len(), 2);
    assert!(cli.call_for_node("!", |c| c.trigger_reconcile()).is_err());
    let oks = std::thread::scope(|sc| {
        let f = || cli.call_for_node("agent-1", |a| a.set_node_state(req(NodeState::Cordoned)));
        let hs: Vec<_> = (0..8).map(|_| sc.spawn(f)).collect();
        hs.into_iter()
            .filter_map(|h| h.join().unwrap().ok())
            .count()
    });
    let m = |a: &MockAdmin| a.2.1.load(Ordering::SeqCst);
    assert!(oks > 0 && oks < 8 && m(&a1) == oks && m(&a2) == 0);
    for (post, want) in [(false, 0), (true, 1)] {
        let c = ctrl.agent(via)?;
        (0..8).for_each(|_| drop(c.status()));
        let (a0, m0, mut hit) = (acc.load(Ordering::SeqCst), m(&a1), false);
        *a1.2.2.lock().unwrap() = post.then(|| conns.clone());
        for _ in 0..8 {
            let r = c.call_for_node("agent-1", |a| {
                let _ = (!post).then(|| drop_all(&conns));
                hit = true;
                a.set_node_state(req(NodeState::Draining))
            });
            if hit {
                assert!(matches!(r, Err(Error::OutcomeUnknown(_))));
                break;
            }
        }
        assert!(hit && m(&a1) == m0 + want && m(&a2) == 0 && acc.load(Ordering::SeqCst) == a0);
    }
    s1.shutdown()?;
    s2.shutdown()
}

#[test]
fn seal_rpc_carries_only_dry_run_and_never_ignores_a_selector() -> Result<()> {
    let fx = LoopbackServerFixture::start()?;
    let cli = AgentClient::with_config(ClientConfig::new(fx.server.address(), BEARER))?;
    // Counts travel as digits, so that a browser does not round them in the same report.
    for (dry_run, wire) in [
        (
            true,
            r#"{"segments_sealed":"0","bytes_sealed":"0","inventory":{"indexed_slabs":"9007199254740993","sealed_slabs_total":"3","sealed_bytes_total":"18446744073709551615"}}"#,
        ),
        (
            false,
            r#"{"segments_sealed":"1","bytes_sealed":"18446744073709551615","inventory":null}"#,
        ),
    ] {
        let got = cli.seal_segment(SealSegmentRequest { dry_run })?;
        assert_eq!(serde_json::to_string(&got).unwrap(), wire);
    }
    for old in [r#"{"segment":null}"#, r#"{"scheme":null}"#] {
        assert!(serde_json::from_str::<SealSegmentRequest>(old).is_err());
    }
    fx.server.shutdown()
}

/// Holds each call until released; releasing with `true` makes the call panic.
struct Latch(Sender<()>, Mutex<Receiver<bool>>);
impl Latch {
    fn hold<T>(&self) -> Result<T> {
        self.0.send(()).unwrap();
        assert!(!self.1.lock().unwrap().recv().unwrap(), "latched");
        Err(Error::NotFound)
    }
    /// Slab 1 waits at the latch, slab 3 succeeds, slab `n` is uncertain with `n` detail bytes.
    fn slab<T>(&self, slab: SlabRef, done: T) -> Result<T> {
        match slab.slot.0 {
            3 => Ok(done),
            1 => self.hold(),
            n => Err(Error::OutcomeUnknown("u".repeat(n as usize).into())),
        }
    }
}
impl BranchRpcHandler for Latch {
    fn handle_branch(&self, _: BranchRpcReq) -> Result<BranchRpcResp> {
        self.hold()
    }
    fn handle_table_branch(&self, _: BranchTableRpcReq) -> Result<BranchTableRpcResp> {
        self.hold()
    }
    fn handle_stack_branch(&self, _: StackBranchRpcReq) -> Result<StackBranchRpcResp> {
        self.hold()
    }
}
impl LiveEventsRpcHandler for Latch {
    fn handle(&self, _: LiveEventsRpcReq) -> Result<LiveEventsRpcResp> {
        self.hold()
    }
}
impl SlabShardIo for Latch {
    fn append_stripe(
        &self,
        _: ReplicaId,
        s: SlabRef,
        _: u8,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<u64> {
        self.slab(s, 0)
    }
    fn read_range(&self, _: ReplicaId, s: SlabRef, _: u8, at: u64, len: usize) -> Result<Vec<u8>> {
        self.slab(s, vec![7; len + at as usize]) // The offset pads a success past its bound.
    }
    fn repair_range(&self, _: ReplicaId, s: SlabRef, _: u8, _: u64, _: &[u8]) -> Result<()> {
        self.slab(s, ())
    }
}
impl SlabRpcHandler for Latch {
    fn describe_slab(&self, _: ReplicaId, _: SlabRef) -> Result<Vec<u8>> {
        self.hold()
    }
    fn survey_slab(&self, _: ReplicaId, _: SlabRef) -> Result<Vec<u8>> {
        self.hold()
    }
    fn list_slabs(&self, _: ReplicaId, _: SlabRef) -> Result<Vec<SlabRef>> {
        self.hold()
    }
}

impl QuorumReplica for Latch {
    fn owner(&self, replica: ReplicaId) -> Option<&str> {
        (replica == ReplicaId(id16(2))).then_some("a")
    }
    fn replica_id(&self) -> ReplicaId {
        ReplicaId(id16(1))
    }
    fn replicate_batch(&self, _: &ReplicatedBatch) -> Result<ReplicateReply> {
        self.hold()
    }
    fn read_fence(&self, _: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.hold()
    }
    fn ballot(&self, _: Ballot) -> Result<BallotReply> {
        self.hold()
    }
    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        self.hold::<()>()
            .or_else(|error| (request.after_order > 0).then_some(()).ok_or(error))?; // Cursor 0 fails; others get over 256 KiB.
        let payload = bytes::Bytes::from(vec![7; 1 << 20]);
        Ok(FetchLogReply {
            source_store: [1; 16],
            term: request.min_term,
            leader_commit: 1,
            earliest_retained_order: 1,
            batches: vec![ReplicatedBatch {
                group: request.group,
                term: request.min_term,
                leader: ReplicaId(id16(1)),
                prev_order: 0,
                prev_term: AuthorityTerm::ZERO,
                entry_term: request.min_term,
                leader_commit: 1,
                entries: vec![ReplicatedEntry {
                    shard_id: 0,
                    order: 1,
                    epoch: 1,
                    origin_incarnation: id16(1),
                    origin_sequence: 1,
                    mutation: vec![1],
                    payload_hash: model::ChunkId::from_bytes(&payload),
                    payload,
                }],
            }],
            has_more: false,
        })
    }
}

#[test]
fn blocking_route_keeps_its_permit_until_the_job_ends() -> Result<()> {
    let ((entry, entered), (release, gate)) = (channel(), channel());
    let latch = Arc::new(Latch(entry, Mutex::new(gate)));
    let cert = TestCerts::new("Latch-CA")?.issue(PeerRole::Agent, "a")?;
    let credits = Credits::new(16, 16 << 20, 1 << 20, [true; 3])?;
    let (mut cfg, limit) = (ServerConfig::mtls(mtls_addr()), Duration::from_secs(1));
    (cfg.max_workers, cfg.request_timeout) = (1, limit);
    cfg.node_credits = Some(credits.clone());
    let memory = Credits::new(64, 32 << 20, 1, [true; 3])?;
    let pool = memory.clone();
    let reserve = move |bytes| Ok(Box::new(pool.acquire(Class::Other, 0, bytes)?) as _);
    cfg.memory_reserve = Some(Arc::new(reserve));
    let services = MultiplexServices::default()
        .with_quorum(latch.clone())
        .with_extension(&BranchRpcExtension::new(latch.clone()))?
        .with_extension(&LiveEventsRpcExtension::new(latch.clone()))?
        .with_extension(&SlabRpcExtension::new(latch.clone()))?;
    let server = cert.serve(cfg, services)?;
    let (addr, metrics) = (server.address(), server.rpc_metrics());
    let (ca, crt, key) = (&cert.ca_pem, &cert.cert_pem, &cert.key_pem);
    assert!(matches!(
        DirectPeerPool::new_plaintext().replication_client(
            ReplicaId(id16(1)),
            addr,
            Duration::from_secs(1)
        ),
        Err(Error::Unauthorized)
    ));
    let direct = DirectPeerPool::new_mtls(ca, crt, key)?;
    let (short, long) = (Duration::from_millis(300), Duration::from_secs(10));
    let poll = serde_json::from_str(r#"{"account":"a","namespace":"n","limit":1}"#).unwrap();
    let fetch = |addr, wait, after_order| {
        let client = direct.replication_client(ReplicaId(id16(1)), addr, wait)?;
        client.fetch_log(FetchLogRequest {
            requester_store: [1; 16],
            group: ReplicaGroupId(id16(9)),
            requester: ReplicaId(id16(2)),
            min_term: AuthorityTerm(1),
            after_order,
            max_entries: 1,
            max_bytes: 4 << 20,
        })
    };
    let call = |route, addr, wait| match route {
        "fetch" => fetch(addr, wait, 0).map(drop),
        "branch" => direct
            .branch_client(addr, wait)?
            .call(&BranchRpcReq::ListBlockVolumes)
            .map(drop),
        "slab" => direct
            .slab_client(addr, wait)?
            .describe_slab(ReplicaId(id16(1)), test_slab(1))
            .map(drop),
        _ => {
            let mut config = AgentPoolConfig::mtls(ca, crt, key)?;
            config.timeout = wait;
            let pool = AgentPool::direct(AgentEndpoint::direct(addr), config)?;
            let events = pool.live_events_client()?;
            events.poll_all_nodes(&poll, &Default::default()).map(drop)
        }
    };
    let held = || credits.stats().classes.map(|c| c.requests);
    let bytes = || [&credits, &memory].map(|c| c.stats().classes.map(|c| c.bytes));
    let idle = || metrics.snapshot().routes.iter().all(|r| r.inflight == 0);
    let until = |done: &dyn Fn() -> bool| {
        let pause = || std::thread::sleep(Duration::from_millis(10));
        assert!((0..500).any(|_| done() || {
            pause();
            false
        }));
    };
    // The permit stays taken while the job runs, after its waiter has gone.
    let refused = |route| {
        until(&idle);
        assert!(matches!(
            call(route, addr, long),
            Err(Error::ResourceExhausted(_))
        ));
        assert!(held().contains(&1));
    };
    let abandoned = |route, wait| {
        let start = std::time::Instant::now();
        let (got, after) = (call(route, addr, wait), start.elapsed());
        refused(route);
        assert!(matches!(got, Err(Error::OutcomeUnknown(_))));
        // Not before the earlier of both deadlines, and long before the late one.
        assert!((wait.min(limit)..long).contains(&after), "{after:?}");
        got.unwrap_err().to_string()
    };
    let drained = || until(&|| held() == [0; 6] && bytes() == [[0; 6]; 2]);
    let finish = |jobs| {
        (0..jobs).for_each(|_| release.send(false).unwrap());
        entered.recv().unwrap();
        drained();
    };
    // The one deadline of all extension routes; the message tells it from the client's.
    assert!(abandoned("branch", long).contains("RPC extension handler timed out"));
    finish(1);
    let (via, _, conns) = relay([addr; 2], u64::MAX)?;
    let lost = "extension RPC blocking task panicked";
    for (route, lost) in [
        ("branch", lost),
        ("events", lost),
        ("slab", "internal service"),
        ("fetch", "internal service"),
    ] {
        // A closed connection drops the waiter while its job runs.
        std::thread::scope(|scope| {
            scope.spawn(|| assert!(call(route, via, long).is_err()));
            entered.recv().unwrap();
            drop_all(&conns);
        });
        refused(route);
        release.send(false).unwrap();
        drained();
        for panics in [false, true] {
            release.send(panics).unwrap();
            let error = call(route, addr, long).unwrap_err();
            entered.recv().unwrap();
            let done = matches!(error, Error::NotFound);
            assert!(
                done != panics && (done || error.to_string().contains(lost)),
                "{error}"
            );
            until(&|| held() == [0; 6]);
        }
    }
    // A job queued behind the only blocking thread owns its permit too.
    for route in ["branch", "fetch"] {
        let other = latch.clone();
        server
            .runtime_handle()
            .spawn_blocking(move || other.hold::<()>());
        entered.recv().unwrap();
        abandoned(route, short);
        finish(2);
    }
    for (reply, taken, want) in [
        (64 << 10, 0, Err(ErrorKind::OutcomeUnknown)), // Cut in the middle of the reply.
        (u64::MAX, 63 << 19, Err(ErrorKind::ResourceExhausted)),
        (u64::MAX, 0, Ok(1 << 20)),
    ] {
        let other = memory.acquire(Class::Other, 0, taken)?;
        release.send(false).unwrap();
        let got = fetch(relay([addr; 2], reply)?.0, long, 1)
            .map(|reply| reply.batches[0].total_payload_bytes());
        assert_eq!(got.map_err(|error| error.kind()), want);
        entered.recv().unwrap();
        drop(other);
        drained();
    }
    // Shutdown waits for the running job, which then releases once.
    abandoned("branch", short);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(short);
            release.send(false)
        });
        server.shutdown()?;
        assert_eq!(held(), [0; 6]);
        Ok(())
    })
}

#[test]
fn slab_reply_ceiling_follows_the_status() -> Result<()> {
    use std::io::{Read, Write};
    let latch = Arc::new(Latch(channel().0, Mutex::new(channel().1)));
    let services = MultiplexServices::default().with_extension(&SlabRpcExtension::new(latch))?;
    let server = start_multiplex(ServerConfig::loopback(0, BEARER), services)?;
    let client = |addr| SlabClient::with_config(ClientConfig::new(addr, BEARER));
    let (slabs, replica) = (client(server.address())?, ReplicaId(id16(1)));
    let item = |slab_id| SlabAppendItem {
        replica,
        slab_id,
        shard_index: 0,
        segment_header: b"h",
        stripe_header: b"s",
        data: b"d",
    };
    // A short detail and one the server cuts to the largest it encodes.
    for (slab, detail) in [(test_slab(28), 28), (test_slab(4096), 2048)] {
        for got in [
            slabs.read_range(replica, slab, 0, 0, 1).map(drop),
            slabs.append_batch(&[item(slab)]).map(drop),
            slabs.append_batch(&[item(slab), item(slab)]).map(drop),
            slabs.repair_range(replica, slab, 0, 0, b"d"),
        ] {
            let error = got.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::OutcomeUnknown, "{error}");
            assert_eq!(error.message(), Some("u".repeat(detail).as_str()));
        }
    }
    let (ok, over) = (test_slab(3), Some("RPC reply exceeds limit"));
    let error = slabs.read_range(replica, ok, 0, 1, 16).unwrap_err();
    assert_eq!(error.message(), over);
    assert_eq!(slabs.read_range(replica, ok, 0, 0, 16)?, [7; 16]);
    assert_eq!(slabs.append_batch(&[item(ok), item(ok)])?, [0, 0]);
    let cut = client(relay([server.address(); 2], 1024)?.0)?;
    let error = cut.repair_range(replica, test_slab(4096), 0, 0, b"d");
    let error = error.unwrap_err();
    assert_eq!(error.kind(), ErrorKind::OutcomeUnknown, "{error}");
    // Replies the server never writes. An unfinished one is answered only by a bounded reader.
    let ln = std::net::TcpListener::bind("127.0.0.1:0")?;
    let framed = [&model::binary::Magic::RpcResponse.as_8()[..], &[1, 0, 0]].concat();
    let unframed = Some("non-success HTTP status carried a successful RPC result");
    for (status, fin, body, want) in [
        (200u16, 0x10, vec![0; 16], None),
        (200, 0, vec![0; 17], over),
        (503, 0, vec![0; 2065], over),
        (503, 0x10, framed, unframed),
    ] {
        let (peer, mut open) = (client(ln.local_addr()?)?, None);
        let got = std::thread::scope(|scope| {
            scope.spawn(|| {
                let (stream, mut frame) = (open.insert(ln.accept().unwrap().0), [0; 16]);
                stream.read_exact(&mut frame).unwrap();
                let reply = [&[0, 3][..], &status.to_be_bytes(), &[0], &body].concat();
                frame[4] = 0x05 | fin;
                frame[10..14].copy_from_slice(&(reply.len() as u32).to_be_bytes());
                stream.write_all(&[&frame[..], &reply].concat()).unwrap();
            });
            peer.repair_range(replica, test_slab(2), 0, 0, b"d")
        });
        assert_eq!(got.as_ref().err().and_then(Error::message), want);
    }
    server.shutdown()
}

/// Two surveys are served at once and the next is told the node is busy, which
/// holds up no other read and keeps no caller out for good.
#[test]
fn a_busy_slab_survey_answers_at_once_and_every_caller_gets_through() -> Result<()> {
    let ((entry, entered), (release, gate)) = (channel(), channel());
    let latch = Arc::new(Latch(entry, Mutex::new(gate)));
    let services = MultiplexServices::default().with_extension(&SlabRpcExtension::new(latch))?;
    let server = start_multiplex(ServerConfig::loopback(0, BEARER), services)?;
    let slabs = SlabClient::with_config(ClientConfig::new(server.address(), BEARER))?;
    let replica = ReplicaId(id16(1));
    // The latched handler answers a survey it ran with "not found".
    let busy = || match slabs.survey_slab(replica, test_slab(1)) {
        Ok(answer) => {
            assert_eq!(answer, [0]);
            true
        }
        Err(error) => {
            assert_eq!(error.kind(), ErrorKind::NotFound, "{error}");
            false
        }
    };
    let caller = || while busy() {};
    std::thread::scope(|scope| -> Result<()> {
        let held = [scope.spawn(caller), scope.spawn(caller)];
        entered.recv().unwrap();
        entered.recv().unwrap();
        assert!(busy(), "both turns are taken");
        assert_eq!(slabs.read_range(replica, test_slab(3), 0, 0, 16)?, [7; 16]);
        let waiting: Vec<_> = (0..6).map(|_| scope.spawn(caller)).collect();
        for _ in 0..8 {
            release.send(false).unwrap();
        }
        for caller in held.into_iter().chain(waiting) {
            caller.join().unwrap();
        }
        Ok(())
    })?;
    server.shutdown()
}
