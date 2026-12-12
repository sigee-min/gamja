use super::common::{TestCerts, http_req, id16, mtls_addr};
use bytes::Bytes;
use contracts::{
    ObjectService,
    admission::Credits,
    agent::*,
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    containers::{Container, Create, Directory, Kind as ContainerKind, UploadActivity},
    controller::{VoteReply, VoteRequest},
    files::*,
    replication::*,
    routing::{OwnerEpoch, ShardId},
    table::{
        AbortTransactReq, AttributeType, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq,
        BatchWriteResp, CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
        Item, KeyAttribute, KeySchema, PartitionDirectoryPort, PartitionDirectorySnapshot,
        PartitionRange, PlatformService, PrepareTransactReq, PrepareTransactResp,
        ProvisionedThroughput, PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues, TableId,
        TableMetricsSnapshot, TableName, TableOwnership, TablePort, TableSchema, TransactWriteReq,
        TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
};
use model::{ChunkId, DatasetId, Error, ObjectCondition, Result, io::Class};
use nfs::remote::RemoteMountRouter;
use pki::{PeerRole, peer_principal, peer_writer_identity};
use pool::Pool;
use std::{
    io::Cursor,
    num::NonZeroU64,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};
use transport::{
    AgentClient, AgentEndpoint, AgentPool, AgentPoolConfig, BlockAdminPeer, BlockServices,
    CatalogServices, ClientConfig, FilesClient, FilesServices, MetricsSnapshot, MultiplexServices,
    ObjectClient, ObjectServices, ServerConfig, TableClient, TableServices, start_metrics_server,
    start_multiplex,
};

const BEARER: &str = "multiplex-5a-test-bearer-token-32bytes";

struct MockQuorum(ReplicaId, AtomicU64);
impl QuorumReplica for MockQuorum {
    fn replica_id(&self) -> ReplicaId {
        self.0
    }
    fn replicate_batch(&self, b: &ReplicatedBatch) -> Result<ReplicateReply> {
        b.validate()?;
        self.1.store(b.last_order(), Ordering::SeqCst);
        Ok(ReplicateReply::Accepted {
            term: b.term,
            durable_order: b.last_order(),
        })
    }
    fn read_fence(&self, r: ReadFenceRequest) -> Result<ReadFenceReply> {
        r.validate()?;
        Ok(ReadFenceReply::Confirmed {
            term: r.term,
            durable_order: self.1.load(Ordering::SeqCst),
            durable_term: r.term,
        })
    }
    fn request_vote(&self, r: VoteRequest) -> Result<VoteReply> {
        r.validate()?;
        Ok(VoteReply {
            term: r.term,
            granted: true,
        })
    }
    fn fetch_log(&self, r: FetchLogRequest) -> Result<FetchLogReply> {
        r.validate()?;
        Ok(FetchLogReply {
            term: r.min_term,
            leader_commit: self.1.load(Ordering::SeqCst),
            earliest_retained_order: 0,
            batches: vec![],
            has_more: false,
        })
    }
}

struct MockCatalog {
    list: Mutex<Vec<Container>>,
    next_ds: AtomicU64,
    leases: Arc<AtomicUsize>,
    pending: AtomicU64,
}
impl MockCatalog {
    fn new(init: Vec<Container>) -> Self {
        Self {
            list: Mutex::new(init),
            next_ds: AtomicU64::new(100),
            leases: Arc::default(),
            pending: AtomicU64::new(0),
        }
    }
}
struct LeaseGuard(Arc<AtomicUsize>);
impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Directory for MockCatalog {
    fn containers(&self, k: ContainerKind) -> Result<Vec<Container>> {
        Ok(self
            .list
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == k)
            .cloned()
            .collect())
    }
    fn create(&self, r: Create) -> Result<Container> {
        let mut l = self.list.lock().unwrap();
        if l.iter().any(|c| c.kind == r.kind && c.name == r.name) {
            return Err(Error::Conflict("exists".into()));
        }
        let c = Container {
            kind: r.kind,
            name: r.name.clone(),
            id: r.name,
            dataset: self.next_ds.fetch_add(1, Ordering::SeqCst),
            revision: 1,
            slot: 0,
            read_only: r.read_only,
            creation_token: None,
        };
        l.push(c.clone());
        Ok(c)
    }
    fn delete(&self, k: ContainerKind, n: &str, rev: u64) -> Result<()> {
        let mut l = self.list.lock().unwrap();
        let p = l
            .iter()
            .position(|c| c.kind == k && c.name == n)
            .ok_or(Error::NotFound)?;
        if l[p].revision != rev {
            return Err(Error::Conflict("rev".into()));
        }
        l.remove(p);
        Ok(())
    }
    fn enter(&self, ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if !self.list.lock().unwrap().iter().any(|c| c.dataset == ds.0) {
            return Err(Error::NotFound);
        }
        self.leases.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(LeaseGuard(self.leases.clone())))
    }
}
impl UploadActivity for MockCatalog {
    fn has_pending(&self, ds: DatasetId) -> Result<bool> {
        Ok(self.pending.load(Ordering::SeqCst) == ds.0)
    }
}

struct MockAdmin(Mutex<NodeState>, AtomicU64);
impl MockAdmin {
    fn new() -> Self {
        Self(Mutex::new(NodeState::Active), AtomicU64::new(0))
    }
    fn sample(&self) -> AgentTelemetry {
        let st = *self.0.lock().unwrap();
        AgentTelemetry {
            io_counter_epoch: contracts::agent::IoCounterEpoch([1; 16]),
            status: AgentStatus {
                replica_id: ReplicaId(id16(1)),
                pool_id: "pool-01".into(),
                node_id: "agent-1".into(),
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
                    orphan_gc: OrphanShardGcStats {
                        pending_deletes: 2,
                        ..Default::default()
                    },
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
            term: r.new_term,
            leader: ReplicaId(id16(1)),
            durable_order: 120,
        })
    }
    fn seal_segment(&self, r: SealSegmentRequest) -> Result<SealSegmentReport> {
        r.validate()?;
        Ok(SealSegmentReport {
            segments_sealed: 1,
            bytes_sealed: 64 * 1024,
            detail: "ok".into(),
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

fn share(name: &str, ds: u64, slot: u32, ro: bool) -> Container {
    Container {
        kind: ContainerKind::Share,
        name: name.into(),
        id: name.into(),
        dataset: ds,
        revision: 1,
        slot,
        read_only: ro,
        creation_token: None,
    }
}
fn mk_create(kind: ContainerKind, name: &str) -> Create {
    Create {
        kind,
        name: name.into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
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
    cat: Arc<MockCatalog>,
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
        let bo = Arc::new(pool.offline_block_owner(
            sid,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        ));
        bo.create(vid, ep, (SECTOR_BYTES * 8) as u64)?;

        let cat = Arc::new(MockCatalog::new(vec![
            share("shared", 10, 1, false),
            share("roshare", 11, 2, true),
        ]));
        cat.pending.store(10, Ordering::SeqCst);
        let admin = Arc::new(MockAdmin::new());
        let svcs = MultiplexServices::default()
            .with_block(BlockServices {
                owner: bo.clone(),
                local_writer: None,
            })
            .with_block_admin(BlockAdminPeer::role_authorized(bo.clone(), false))
            .with_quorum(Arc::new(MockQuorum(ReplicaId(id16(1)), AtomicU64::new(0))))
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
            .with_catalog(CatalogServices::new(cat.clone()).with_upload_activity(cat.clone()))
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
            cat,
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

    let vol2 = VolumeId(id16(6));
    csi_ctrl.blk_admin(a, fx.sid, fx.bo.pool_id())?.create(
        vol2,
        fx.ep,
        (SECTOR_BYTES * 4) as u64,
    )?;
    assert!(matches!(
        csi_node
            .blk_admin(a, fx.sid, fx.bo.pool_id())?
            .delete(vol2, fx.ep),
        Err(Error::Unauthorized)
    ));
    fx.shutdown()?;
    Ok(())
}

#[test]
fn mtls_replication_quorum_and_shard_store_spiffe_rbac() -> Result<()> {
    let fx = MtlsAgentFixture::start()?;
    let peer_ag = fx.pki.issue(PeerRole::Agent, "agent-2")?;
    let gw_s3 = fx.pki.issue(PeerRole::GatewayS3, "gw-s3-1")?;
    let a = fx.addr();

    let rid = ReplicaId(id16(1));
    let repl = peer_ag.repl(a, rid)?;
    let pl = b"replicated-entry".to_vec();
    let batch = ReplicatedBatch {
        group: ReplicaGroupId(id16(9)),
        term: AuthorityTerm(4),
        leader: ReplicaId(id16(2)),
        prev_order: 0,
        prev_term: AuthorityTerm::ZERO,
        entry_term: AuthorityTerm(4),
        leader_commit: 0,
        entries: vec![ReplicatedEntry {
            shard_id: 0,
            order: 1,
            epoch: 1,
            origin_incarnation: id16(3),
            origin_sequence: 1,
            mutation: b"M1".into(),
            payload_hash: ChunkId::from_bytes(&pl),
            payload: Bytes::from(pl),
        }],
    };
    assert_eq!(
        repl.replicate_batch(&batch)?,
        ReplicateReply::Accepted {
            term: AuthorityTerm(4),
            durable_order: 1
        }
    );
    assert!(matches!(
        gw_s3.repl(a, rid)?.read_fence(ReadFenceRequest {
            group: ReplicaGroupId(id16(2)),
            term: AuthorityTerm(4),
            leader: ReplicaId(id16(1)),
            read_order: 1,
        }),
        Err(Error::Unauthorized)
    ));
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
    let _routed = RemoteMountRouter::into_routed(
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
fn mtls_catalog_spiffe_rbac_and_dataset_leases() -> Result<()> {
    let fx = MtlsAgentFixture::start()?;
    let gw_s3 = fx.pki.issue(PeerRole::GatewayS3, "gw-s3-1")?;
    let gw_nfs = fx.pki.issue(PeerRole::GatewayNfs, "gw-nfs-1")?;
    let a = fx.addr();
    let ds10 = DatasetId(10);

    let (cat_s3, cat_nfs) = (gw_s3.cat(a)?, gw_nfs.cat(a)?);
    let bkt = cat_s3.create(mk_create(ContainerKind::Bucket, "b1"))?;
    assert_eq!(cat_s3.bucket("b1")?, DatasetId(bkt.dataset));
    assert!(matches!(
        cat_s3.create(mk_create(ContainerKind::Share, "no")),
        Err(Error::Unauthorized)
    ));
    cat_s3.delete(ContainerKind::Bucket, "b1", bkt.revision)?;
    assert!(cat_nfs.has_pending(ds10)? && !cat_nfs.has_pending(DatasetId(99))?);
    {
        let _l = cat_nfs.enter(ds10)?;
        assert_eq!(fx.cat.leases.load(Ordering::SeqCst), 1);
    }
    assert_eq!(fx.cat.leases.load(Ordering::SeqCst), 0);
    assert!(matches!(
        cat_nfs.create(mk_create(ContainerKind::Bucket, "no")),
        Err(Error::Unauthorized)
    ));
    fx.shutdown()?;
    Ok(())
}

#[test]
fn mtls_agent_admin_spiffe_rbac() -> Result<()> {
    let fx = MtlsAgentFixture::start()?;
    let console = fx.pki.issue(PeerRole::Console, "console-1")?;
    let ctrl = fx.pki.issue(PeerRole::Controller, "ctrl-1")?;
    let a = fx.addr();

    let (ac, actrl) = (console.agent(a)?, ctrl.agent(a)?);
    assert_eq!(ac.status()?.node_id, "agent-1");
    assert!(matches!(
        ac.trigger_online_gc(OnlineGcRequest::default()),
        Err(Error::Unauthorized)
    ));
    assert!(
        actrl.trigger_online_gc(OnlineGcRequest::default())?.ran
            && actrl.trigger_reconcile()?.stripes_repaired == 1
    );
    assert_eq!(
        actrl.set_node_state(NodeStateRequest {
            state: NodeState::Cordoned,
            reason: "m".into()
        })?,
        NodeState::Cordoned
    );
    assert_eq!(
        actrl
            .planned_step_down(StepDownRequest {
                group: ReplicaGroupId(id16(9)),
                expected_term: AuthorityTerm(4),
                drain_timeout_ms: 5000
            })?
            .final_order,
        120
    );
    assert_eq!(
        actrl
            .seal_segment(SealSegmentRequest::default())?
            .segments_sealed,
        1
    );
    fx.shutdown()?;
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
    fx.shutdown()?;
    Ok(())
}

#[derive(Default)]
struct LoopbackTable {
    calls: AtomicUsize,
}

impl TablePort for LoopbackTable {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Err(Error::InvalidArgument("unused".into()))
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}

impl LoopbackTable {
    fn schema(&self) -> TableSchema {
        TableSchema {
            id: TableId(1),
            name: "_gamja.s3.buckets".into(),
            ownership: TableOwnership::PlatformManaged {
                service: PlatformService::S3,
            },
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
            throughput: ProvisionedThroughput::default(),
            created_at_ms: 1,
            incarnation: 0,
            stream_specification: None,
            schema_version: 0,
        }
    }
}

impl PartitionDirectoryPort for LoopbackTable {
    fn get_table_schema(&self, tid: TableId) -> Result<TableSchema> {
        (tid == TableId(1))
            .then(|| self.schema())
            .ok_or(Error::NotFound)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        (name.as_str() == "_gamja.s3.buckets")
            .then(|| self.schema())
            .ok_or(Error::NotFound)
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
        "gamja_ec_orphan_pending_deletes 2",
        "gamja_rpc_requests_total{route=\"agent_read\",status=\"ok\"} 1",
        "gamja_rpc_requests_total{route=\"agent_read\",status=\"unauthorized\"} 1",
    ] {
        assert!(body.contains(req), "missing {req}");
    }
    msrv.shutdown()?;
    fx.server.shutdown()
}

#[test]
fn mtls_builder_mounts_custom_rpc_service_extension_alongside_builtin_services() -> Result<()> {
    use transport::{
        ExtensionContext, ExtensionRbacPolicy, ExtensionRoute, MultiplexRouter, QosTier,
        RpcServiceExtension,
    };

    struct HealthPlugin;
    impl RpcServiceExtension for HealthPlugin {
        fn name(&self) -> &str {
            "custom-health-plugin"
        }

        fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
            router.register(
                ExtensionRoute::new(
                    "/v1/ext/health",
                    ExtensionRbacPolicy::roles([PeerRole::Console]),
                    Arc::new(|_ctx: ExtensionContext| async move { Ok(Bytes::from_static(b"ok")) }),
                )
                .with_qos(QosTier::P0)
                .with_max_body_bytes(1024),
            )?;
            Ok(())
        }
    }

    let pki = TestCerts::new("Gamja-Ext-Builder-CA")?;
    let srv_cert = pki.issue(PeerRole::Agent, "agent-plugin-1")?;
    let console = pki.issue(PeerRole::Console, "console-plugin-1")?;

    let services = MultiplexServices::builder()
        .with_agent_admin(Arc::new(MockAdmin::new()))
        .with_extension(&HealthPlugin)?
        .build();
    assert_eq!(services.extensions.len(), 1);
    assert_eq!(
        services.extensions.qos_for_path("/v1/ext/health"),
        Some(QosTier::P0)
    );
    assert!(matches!(
        MultiplexServices::builder()
            .with_extension(&HealthPlugin)?
            .with_extension(&HealthPlugin),
        Err(Error::Conflict(_))
    ));

    let server = srv_cert.serve(ServerConfig::mtls(mtls_addr()), services)?;
    assert_eq!(
        console.agent(server.address())?.status()?.node_id,
        "agent-1"
    );
    server.shutdown()
}
