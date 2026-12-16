#![allow(clippy::disallowed_types)]
use super::{
    Controller, DetachAuthority, HeldLane, LaneRelocation, LiveRelocation, PlatformTableCsiStore,
    PublishGrant, ResumedLane, RouteChange, SnapshotRecord, Target,
    control::Control,
    discover_targets,
    rpc::MIN_VOLUME,
    store::{Attachment, Phase, Volume},
};
use crate::{
    config::{self, ControllerConfig, Route, STRIPE_BYTES},
    csi,
};
use contracts::{
    block::{
        Access, Attachment as Grant, BlockAdmin, BlockOwner, MAX_BLOCK_IO_BYTES, RelocationAction,
        RelocationRequest, RelocationState, SECTOR_BYTES, VolumeId, VolumeLayout,
        flush_after_write_error,
    },
    routing::{OwnerEpoch, OwnerMap, ShardId},
    table::{
        AttributeValue, ConditionExpr, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
        KeyScalar, PlatformTableClient, PutItemReq, PutItemResp, QueryReq, QueryResp, ReturnValues,
        TableId, TableKey, TableName, TablePort, TransactWriteAction, TransactWriteReq,
        TransactWriteResp,
    },
};
use csi::controller_server::Controller as _;
use model::Error;
use pool::block::NativeBlockShard;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tonic::Request;
use volume::Limits;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TableRpcCounts {
    get_item: usize,
    witness_get: usize,
    query: usize,
    put_item: usize,
    delete_item: usize,
    transact_write: usize,
}

/// Thin counting and fault-injection adapter over the canonical `TableEngine`.
struct CsiTableFixture {
    _dir: tempfile::TempDir,
    engine: Arc<table::engine::TableEngine>,
    get_item_calls: AtomicUsize,
    witness_get_calls: AtomicUsize,
    query_calls: AtomicUsize,
    put_item_calls: AtomicUsize,
    delete_item_calls: AtomicUsize,
    transact_write_calls: AtomicUsize,
    fail_put_after_commit_countdown: AtomicUsize,
    fail_transact_after_commit: AtomicBool,
    fail_get_after_write_fault: AtomicBool,
    fail_get_item: AtomicBool,
}

impl CsiTableFixture {
    fn new() -> Arc<Self> {
        let dir = tempfile::tempdir().expect("tempdir");
        let group = volume::device::Group::create_image(dir.path().join("csi-table.img"), 64 << 20)
            .expect("create image");
        let store = Arc::new(volume::Store::new(group, Limits::default()).expect("open store"));
        let slab = Arc::new(contracts::test_support::MemSlab::default());
        let engine = Arc::new(table::engine::TableEngine::new(store, slab));
        Arc::new(Self {
            _dir: dir,
            engine,
            get_item_calls: AtomicUsize::new(0),
            witness_get_calls: AtomicUsize::new(0),
            query_calls: AtomicUsize::new(0),
            put_item_calls: AtomicUsize::new(0),
            delete_item_calls: AtomicUsize::new(0),
            transact_write_calls: AtomicUsize::new(0),
            fail_put_after_commit_countdown: AtomicUsize::new(0),
            fail_transact_after_commit: AtomicBool::new(false),
            fail_get_after_write_fault: AtomicBool::new(false),
            fail_get_item: AtomicBool::new(false),
        })
    }

    fn fail_put_after_commit_on(&self, nth: usize, also_fail_reads: bool) {
        self.fail_get_after_write_fault
            .store(also_fail_reads, Ordering::Release);
        self.fail_put_after_commit_countdown
            .store(nth, Ordering::Release);
    }

    fn fail_next_transact_after_commit(&self, also_fail_reads: bool) {
        self.fail_get_after_write_fault
            .store(also_fail_reads, Ordering::Release);
        self.fail_transact_after_commit
            .store(true, Ordering::Release);
    }

    fn set_fail_get_item(&self, fail: bool) {
        self.fail_get_item.store(fail, Ordering::Release);
    }

    fn should_fail_put_after_commit(&self) -> bool {
        let mut current = self.fail_put_after_commit_countdown.load(Ordering::Acquire);
        while current > 0 {
            match self.fail_put_after_commit_countdown.compare_exchange(
                current,
                current - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return current == 1,
                Err(actual) => current = actual,
            }
        }
        false
    }

    fn volume_table_id(&self) -> TableId {
        self.engine
            .get_table_schema_by_name(&TableName::parse("_gamja.csi.volumes").unwrap())
            .expect("csi volumes table exists")
            .id
    }

    fn has_volume(&self, cluster: &[u8; 16], volume_id: &str) -> bool {
        let key = TableKey {
            pk: KeyScalar::String(config::hex(*cluster)),
            sk: Some(KeyScalar::String(format!("volume/{volume_id}"))),
        };
        self.engine
            .get_item(&GetItemReq {
                table_id: self.volume_table_id(),
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .expect("get_item")
            .item
            .is_some()
    }

    fn mutate_volume(&self, cluster: &[u8; 16], volume_id: &str, f: impl FnOnce(&mut Volume)) {
        let table_id = self.volume_table_id();
        let key = TableKey {
            pk: KeyScalar::String(config::hex(*cluster)),
            sk: Some(KeyScalar::String(format!("volume/{volume_id}"))),
        };
        let mut item = self
            .engine
            .get_item(&GetItemReq {
                table_id,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .expect("get_item")
            .item
            .expect("volume record exists");
        let Some(AttributeValue::B(bytes)) = item.get("payload") else {
            panic!("missing volume payload");
        };
        let mut volume: Volume = serde_json::from_slice(bytes).expect("valid volume json");
        f(&mut volume);
        item.insert(
            "payload".to_owned(),
            AttributeValue::B(serde_json::to_vec(&volume).expect("serialize volume")),
        );
        self.engine
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect("put_item");
    }

    fn reset_counts(&self) {
        self.get_item_calls.store(0, Ordering::Release);
        self.witness_get_calls.store(0, Ordering::Release);
        self.query_calls.store(0, Ordering::Release);
        self.put_item_calls.store(0, Ordering::Release);
        self.delete_item_calls.store(0, Ordering::Release);
        self.transact_write_calls.store(0, Ordering::Release);
    }

    fn counts(&self) -> TableRpcCounts {
        TableRpcCounts {
            get_item: self.get_item_calls.load(Ordering::Acquire),
            witness_get: self.witness_get_calls.load(Ordering::Acquire),
            query: self.query_calls.load(Ordering::Acquire),
            put_item: self.put_item_calls.load(Ordering::Acquire),
            delete_item: self.delete_item_calls.load(Ordering::Acquire),
            transact_write: self.transact_write_calls.load(Ordering::Acquire),
        }
    }

    fn overwrite_witness(
        &self,
        cluster: &[u8; 16],
        volume_id: &str,
        lane: usize,
        payload: Vec<u8>,
    ) {
        let table_id = self.volume_table_id();
        let pk = config::hex(*cluster);
        let sk = format!("published-owner/{volume_id}/{lane}");
        let item = BTreeMap::from([
            ("cluster_id".to_owned(), AttributeValue::S(pk)),
            ("record_key".to_owned(), AttributeValue::S(sk)),
            ("payload".to_owned(), AttributeValue::B(payload)),
        ]);
        self.engine
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .expect("put witness");
    }

    fn client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::new(Arc::clone(self) as Arc<dyn TablePort>, self.engine.clone())
    }
}

impl contracts::test_support::TestTablePort for CsiTableFixture {
    fn delegate(&self) -> Option<&dyn TablePort> {
        Some(self.engine.as_ref())
    }

    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        self.put_item_calls.fetch_add(1, Ordering::AcqRel);
        let resp = self.engine.put_item(req)?;
        if self.should_fail_put_after_commit() {
            if self
                .fail_get_after_write_fault
                .swap(false, Ordering::AcqRel)
            {
                self.fail_get_item.store(true, Ordering::Release);
            }
            return Err(Error::OutcomeUnknown("RPC reply was interrupted".into()));
        }
        Ok(resp)
    }

    fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
        self.get_item_calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_get_item.load(Ordering::Acquire) {
            return Err(Error::backend_message("table read unavailable"));
        }
        if matches!(&req.key.sk, Some(KeyScalar::String(sk)) if sk.starts_with("published-owner/"))
        {
            self.witness_get_calls.fetch_add(1, Ordering::AcqRel);
        }
        self.engine.get_item(req)
    }

    fn delete_item(&self, req: &DeleteItemReq) -> model::Result<DeleteItemResp> {
        self.delete_item_calls.fetch_add(1, Ordering::AcqRel);
        self.engine.delete_item(req)
    }

    fn query(&self, req: &QueryReq) -> model::Result<QueryResp> {
        self.query_calls.fetch_add(1, Ordering::AcqRel);
        self.engine.query(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> model::Result<TransactWriteResp> {
        self.transact_write_calls.fetch_add(1, Ordering::AcqRel);
        let resp = self.engine.transact_write(req)?;
        if self
            .fail_transact_after_commit
            .swap(false, Ordering::AcqRel)
        {
            if self
                .fail_get_after_write_fault
                .swap(false, Ordering::AcqRel)
            {
                self.fail_get_item.store(true, Ordering::Release);
            }
            return Err(Error::OutcomeUnknown("RPC reply was interrupted".into()));
        }
        Ok(resp)
    }
}
contracts::impl_table_port!(CsiTableFixture);

struct BlockRoute {
    owner_epoch: OwnerEpoch,
    owner: Arc<dyn BlockOwner>,
}

struct BlockFrontend {
    layout: VolumeLayout,
    routes: Arc<OwnerMap<BlockRoute>>,
    attachment: Grant,
    max_io_bytes: usize,
}

impl BlockFrontend {
    fn new(
        layout: VolumeLayout,
        routes: Arc<OwnerMap<BlockRoute>>,
        attachment: Grant,
    ) -> model::Result<Self> {
        attachment.validate()?;
        let mut max_io_bytes = MAX_BLOCK_IO_BYTES;
        for &shard in layout.active_shards() {
            let route = routes
                .get(shard)
                .ok_or_else(|| Error::Conflict("block volume has no active route".into()))?;
            max_io_bytes = max_io_bytes.min(route.owner.max_io_bytes());
        }
        Ok(Self {
            layout,
            routes,
            attachment,
            max_io_bytes,
        })
    }

    fn target(&self, shard: ShardId) -> model::Result<(Access, &dyn BlockOwner)> {
        let route = self
            .routes
            .get(shard)
            .ok_or_else(|| Error::Conflict("block volume has no active route".into()))?;
        Ok((
            Access {
                volume: self.layout.volume(),
                shard,
                owner_epoch: route.owner_epoch,
                attachment: self.attachment,
            },
            route.owner.as_ref(),
        ))
    }

    fn read(&self, offset: u64, output: &mut [u8]) -> model::Result<()> {
        for span in self
            .layout
            .segments_with_limit(offset, output.len(), self.max_io_bytes)?
        {
            let (access, owner) = self.target(span.shard)?;
            owner.read(
                access,
                span.offset,
                &mut output[span.buffer_offset..][..span.len],
            )?;
        }
        Ok(())
    }

    fn write_and_flush(&self, offset: u64, input: &[u8]) -> model::Result<()> {
        for (accepted, span) in self
            .layout
            .segments_with_limit(offset, input.len(), self.max_io_bytes)?
            .enumerate()
        {
            let (access, owner) = self.target(span.shard)?;
            if let Err(error) = owner.write(
                access,
                span.offset,
                &input[span.buffer_offset..][..span.len],
            ) {
                return if accepted == 0 {
                    Err(error)
                } else {
                    Err(Error::OutcomeUnknown(
                        format!("{accepted} block spans committed before failure: {error}").into(),
                    ))
                };
            }
        }
        self.flush().map_err(flush_after_write_error)
    }

    fn flush(&self) -> model::Result<()> {
        for &shard in self.layout.active_shards() {
            let (access, owner) = self.target(shard)?;
            owner.flush(access)?;
        }
        Ok(())
    }
}

struct Interrupt {
    owner: Arc<NativeBlockShard>,
    fail: AtomicBool,
    fail_revoke: AtomicBool,
    revoke_attempts: AtomicUsize,
    fail_activation_ack: AtomicBool,
}

impl Interrupt {
    fn new(owner: Arc<NativeBlockShard>, fail: bool, fail_act: bool) -> Arc<Self> {
        Arc::new(Self {
            owner,
            fail: AtomicBool::new(fail),
            fail_revoke: AtomicBool::new(false),
            revoke_attempts: AtomicUsize::new(0),
            fail_activation_ack: AtomicBool::new(fail_act),
        })
    }
}

impl BlockAdmin for Interrupt {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }
    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }
    fn create(&self, v: VolumeId, e: OwnerEpoch, b: u64) -> model::Result<()> {
        self.owner.create(v, e, b)
    }
    fn grant(&self, v: VolumeId, e: OwnerEpoch, g: Grant) -> model::Result<()> {
        if self.fail.swap(false, Ordering::AcqRel) {
            return Err(Error::ResourceExhausted("interrupted before grant".into()));
        }
        self.owner.grant(v, e, g)
    }
    fn revoke(&self, v: VolumeId, e: OwnerEpoch, g: Grant) -> model::Result<()> {
        self.revoke_attempts.fetch_add(1, Ordering::AcqRel);
        if self.fail_revoke.swap(false, Ordering::AcqRel) {
            return Err(Error::ResourceExhausted("interrupted before revoke".into()));
        }
        self.owner.revoke(v, e, g)
    }
    fn delete(&self, v: VolumeId, e: OwnerEpoch) -> model::Result<()> {
        self.owner.delete(v, e)
    }
    fn activate_relocation(
        &self,
        v: VolumeId,
        e: OwnerEpoch,
        p: contracts::block::Relocation,
        a: Grant,
    ) -> model::Result<()> {
        self.owner.activate_relocation(v, e, p, a)?;
        if self.fail_activation_ack.swap(false, Ordering::AcqRel) {
            return Err(Error::OutcomeUnknown("activation reply lost".into()));
        }
        Ok(())
    }
}

impl DetachAuthority for AtomicBool {
    fn authorize_revoke(&self, _: &str) -> model::Result<()> {
        if self.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(Error::Conflict("powered on".into()))
        }
    }
}

fn open_owner(
    dir: &tempfile::TempDir,
    name: &str,
    shard: u32,
    size: u64,
) -> model::Result<Arc<NativeBlockShard>> {
    let pool = pool::Pool::create_image(dir.path().join(name), size, Limits::default())?;
    Ok(Arc::new(pool.offline_block_owner(ShardId(shard))))
}

fn mk_route(owner: &NativeBlockShard, epoch: u64, port: u16) -> Route {
    Route {
        shard: owner.shard().0,
        pool: config::hex(owner.pool_id()),
        address: format!("127.0.0.1:{port}").parse().unwrap(),
        epoch,
    }
}

fn mk_targets(
    cap: u64,
    items: impl IntoIterator<Item = (Route, Arc<dyn BlockAdmin>)>,
) -> BTreeMap<String, Target> {
    items
        .into_iter()
        .map(|(route, admin)| {
            (
                route.pool.clone(),
                Target {
                    route,
                    capacity: cap,
                    node: None,
                    weight: 1,
                    admin,
                },
            )
        })
        .collect()
}

fn mk_vol(
    id: &str,
    name: &str,
    bytes: u64,
    routes: [Route; 2],
    generation: u64,
    att: Attachment,
) -> Volume {
    Volume {
        id: id.into(),
        name: name.into(),
        bytes,
        routes,
        phase: Phase::Ready,
        deleted_at_ms: None,
        generation,
        attachment: att,
    }
}

#[tokio::test]
async fn durable_attach_retry_fences_an_interrupted_writer_on_both_pools()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = open_owner(&dir, "pool-1", 1, 16 << 20)?;
    let b = open_owner(&dir, "pool-2", 2, 16 << 20)?;
    let later = Interrupt::new(b.clone(), true, false);
    let targets = || {
        mk_targets(
            MIN_VOLUME / 2,
            [
                (mk_route(&a, 1, 9401), a.clone() as Arc<dyn BlockAdmin>),
                (mk_route(&b, 1, 9402), later.clone() as Arc<dyn BlockAdmin>),
            ],
        )
    };
    let (cluster, mock_tables, power_off) = (
        [4; 16],
        CsiTableFixture::new(),
        Arc::new(AtomicBool::new(false)),
    );
    let now = pki::now_secs();
    let (_, ca) = pki::CaAuthority::generate("csi-test-cluster", now)?;
    let ca_pin = ca.sha256_pin();
    let sk = pki::generate_keypair_and_pop(|_| Vec::new())?;
    let ck = pki::generate_keypair_and_pop(|_| Vec::new())?;
    let s_ip = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    let s_dns = ["localhost".to_owned()];
    let sign = |serial, role, node_id, dns: &[String], ips: &[std::net::IpAddr], pk: &[u8]| {
        ca.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: dns,
            ip_addrs: ips,
            pubkey_sec1: pk,
            ttl_secs: 3600,
            now_unix_secs: now,
        })
    };
    let scert = sign(
        1,
        contracts::controller::PeerRole::Controller,
        "ctrl-test",
        &s_dns,
        &s_ip,
        &sk.pubkey_sec1,
    )?;
    let ccert = sign(
        2,
        contracts::controller::PeerRole::CsiController,
        "csi-test",
        &[],
        &[],
        &ck.pubkey_sec1,
    )?;
    let serve = |port| {
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let h: Arc<transport::ControllerHandler> = Arc::new(move |req| {
            Box::pin(async move {
                if req.path == "/v1/ctrl/cluster/snapshot" {
                    let snap = contracts::controller::ClusterSnapshot {
                        cluster_id: "csi-test-cluster".into(),
                        revision: 1,
                        term: contracts::replication::AuthorityTerm(1),
                        committed_order: 1,
                        applied_order: 1,
                        leader_id: contracts::replication::ReplicaId([1; 16]),
                        leader_addr: format!("https://{addr}"),
                        quorum_size: 1,
                        controllers: vec![],
                        agents: vec![],
                        replica_groups: vec![],
                        ca_sha256_pin: ca_pin,
                        active_join_tokens: 0,
                        issued_certs_count: 2,
                        audit_head_seq: 0,
                        audit_head_hash: [0; 32],
                        captured_at_ms: 0,
                    };
                    transport::ControllerHttpResponse::json(200, serde_json::to_vec(&snap).unwrap())
                } else {
                    transport::ControllerHttpResponse::json(404, b"{}".to_vec())
                }
            })
        });
        transport::start_controller_tls(
            transport::ServerConfig::mtls(addr),
            transport::MultiplexServices::default().with_controller_api(h),
            scert.cert_pem.as_bytes(),
            sk.key_pem.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
    };
    let authority = serve(0)?;
    let port = authority.address().port();
    let seeds = vec![format!("https://127.0.0.1:{port}")];
    let open = || {
        let cli = transport::ControllerClient::connect_mtls(
            seeds.clone(),
            ca.cert_pem().as_bytes(),
            ccert.cert_pem.as_bytes(),
            ck.key_pem.as_bytes(),
        )?;
        let ctrl = Control::new(
            PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
            cluster,
            targets(),
            Some(power_off.clone()),
            Some(cli),
            false,
        )?;
        Ok::<_, model::Error>(Controller::from_control(ctrl, None))
    };

    let cap = csi::VolumeCapability {
        access_type: Some(csi::volume_capability::AccessType::Block(
            csi::volume_capability::BlockVolume {},
        )),
        access_mode: Some(csi::volume_capability::AccessMode {
            mode: csi::volume_capability::access_mode::Mode::SingleNodeWriter as i32,
        }),
    };
    let mk_create = |n: &str| {
        Request::new(csi::CreateVolumeRequest {
            name: n.into(),
            volume_capabilities: vec![cap.clone()],
            ..Default::default()
        })
    };
    let control = open()?;
    let id = control
        .create_volume(mk_create("first"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    let id2 = control
        .create_volume(mk_create("first"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    assert_eq!(id2, id);
    assert_eq!(
        control
            .create_volume(mk_create("second"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::ResourceExhausted
    );

    let old = format!("old@{}", config::hex([5; 16]));
    let next = format!("next@{}", config::hex([6; 16]));
    let mk_pub = |n: &str| {
        Request::new(csi::ControllerPublishVolumeRequest {
            volume_id: id.clone(),
            node_id: n.into(),
            volume_capability: Some(cap.clone()),
            ..Default::default()
        })
    };
    let mk_unpub = |n: &str| {
        Request::new(csi::ControllerUnpublishVolumeRequest {
            volume_id: id.clone(),
            node_id: n.into(),
            ..Default::default()
        })
    };
    let mk_del = || {
        Request::new(csi::DeleteVolumeRequest {
            volume_id: id.clone(),
            ..Default::default()
        })
    };

    assert!(
        control
            .controller_publish_volume(mk_pub(&old))
            .await
            .is_err()
    );
    drop(control);
    let control = open()?;
    assert!(
        control
            .controller_publish_volume(mk_pub(&next))
            .await
            .is_err()
    );
    assert!(
        control
            .controller_unpublish_volume(mk_unpub(&old))
            .await
            .is_err()
    );
    assert_eq!(later.revoke_attempts.load(Ordering::Acquire), 0);
    power_off.store(true, Ordering::Release);
    later.fail_revoke.store(true, Ordering::Release);
    assert!(
        control
            .controller_unpublish_volume(mk_unpub(&old))
            .await
            .is_err()
    );
    assert!(
        control
            .controller_publish_volume(mk_pub(&next))
            .await
            .is_err()
    );
    control.controller_unpublish_volume(mk_unpub(&old)).await?;

    let volume = VolumeId(config::identity(&id)?);
    let stale = Grant {
        generation: 1,
        writer: [5; 16],
    };
    assert!(
        a.grant(volume, OwnerEpoch(1), stale).is_err()
            && b.grant(volume, OwnerEpoch(1), stale).is_err()
    );
    authority.shutdown()?;
    assert_eq!(
        control
            .controller_publish_volume(mk_pub(&next))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );

    let authority = serve(port)?;
    let exp = control
        .controller_publish_volume(mk_pub(&next))
        .await?
        .into_inner();
    assert_eq!(
        control
            .controller_publish_volume(mk_pub(&next))
            .await?
            .into_inner(),
        exp
    );
    let grant: PublishGrant = serde_json::from_str(&exp.publish_context["gamja.grant"])?;
    assert_eq!(grant.generation, 2);
    let owners = OwnerMap::new(
        1,
        [
            (
                ShardId(1),
                BlockRoute {
                    owner_epoch: OwnerEpoch(1),
                    owner: a.clone(),
                },
            ),
            (
                ShardId(2),
                BlockRoute {
                    owner_epoch: OwnerEpoch(1),
                    owner: b.clone(),
                },
            ),
        ],
    )?;
    let layout = VolumeLayout::new(
        volume,
        grant.bytes,
        STRIPE_BYTES,
        grant.routes.iter().map(|r| ShardId(r.shard)).collect(),
    )?;
    let fe = BlockFrontend::new(
        layout,
        Arc::new(owners),
        Grant {
            generation: 2,
            writer: [6; 16],
        },
    )?;
    let (off, p1, mut out) = (
        STRIPE_BYTES - SECTOR_BYTES as u64,
        vec![7; SECTOR_BYTES * 2],
        vec![0; SECTOR_BYTES * 2],
    );
    fe.write_and_flush(off, &p1)?;
    fe.read(off, &mut out)?;
    assert_eq!(out, p1);

    authority.shutdown()?;
    let rev_before = later.revoke_attempts.load(Ordering::Acquire);
    assert_eq!(
        control
            .controller_unpublish_volume(mk_unpub(&next))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    assert_eq!(later.revoke_attempts.load(Ordering::Acquire), rev_before);
    assert_eq!(
        control
            .create_volume(mk_create("second"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    assert!(
        control
            .controller_publish_volume(mk_pub(&old))
            .await
            .is_err()
    );
    let p2 = vec![8; SECTOR_BYTES * 2];
    fe.write_and_flush(off, &p2)?;
    fe.read(off, &mut out)?;
    assert_eq!(out, p2);

    let authority = serve(port)?;
    assert!(control.delete_volume(mk_del()).await.is_err());
    control.controller_unpublish_volume(mk_unpub(&next)).await?;
    assert!(fe.flush().is_err());
    control.delete_volume(mk_del()).await?;
    control.delete_volume(mk_del()).await?;
    assert!(control.create_volume(mk_create("first")).await.is_err());
    let id3 = control
        .create_volume(mk_create("second"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    assert_ne!(id3, id);
    authority.shutdown()?;
    Ok(())
}

#[test]
fn relocated_stripe_keeps_its_data_and_previous_grant_stays_fenced() -> model::Result<()> {
    for live in [false, true] {
        let dir = tempfile::tempdir()?;
        let first = open_owner(&dir, "first", 1, 16 << 20)?;
        let second = open_owner(&dir, "second", 2, 16 << 20)?;
        let succ = open_owner(&dir, "successor", 1, 16 << 20)?;
        let (old_ep, next_ep, vol, cap) = (
            OwnerEpoch(1),
            OwnerEpoch(2),
            VolumeId([4; 16]),
            STRIPE_BYTES,
        );
        let old_g = Grant {
            generation: 1,
            writer: [5; 16],
        };
        let acc = |s, e, g| Access {
            volume: vol,
            shard: ShardId(s),
            owner_epoch: e,
            attachment: g,
        };
        for sh in [&first, &second] {
            sh.create(vol, old_ep, cap)?;
            sh.grant(vol, old_ep, old_g)?;
        }
        let exp = [7; SECTOR_BYTES];
        first.write_and_flush(acc(1, old_ep, old_g), 0, &exp)?;
        second.write_and_flush(acc(2, old_ep, old_g), 0, &exp)?;
        let node = format!("source@{}", config::hex(old_g.writer));
        if !live {
            first.revoke(vol, old_ep, old_g)?;
            second.revoke(vol, old_ep, old_g)?;
        }

        let (src, sib, dst) = (
            mk_route(&first, 1, 9401),
            mk_route(&second, 1, 9402),
            mk_route(&succ, 2, 9403),
        );
        let vid = config::hex(vol.0);
        let change = || RouteChange {
            volume: vid.clone(),
            source: src.clone(),
            destination: dst.clone(),
        };
        let intent = || LiveRelocation {
            change: change(),
            node: node.clone(),
            generation: old_g.generation,
        };
        let (mock_tables, cluster) = (CsiTableFixture::new(), [9; 16]);
        let att = if live {
            Attachment::Active(node.clone())
        } else {
            Attachment::Detached
        };
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?.save(&mk_vol(
            &vid,
            "attached-data",
            cap * 2,
            [src.clone(), sib.clone()],
            1,
            att,
        ))?;
        let targets = || {
            mk_targets(
                cap,
                [
                    (src.clone(), first.clone() as Arc<dyn BlockAdmin>),
                    (sib.clone(), second.clone() as Arc<dyn BlockAdmin>),
                    (dst.clone(), succ.clone() as Arc<dyn BlockAdmin>),
                ],
            )
        };
        let open_ctrl = |t| {
            Control::new(
                PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
                cluster,
                t,
                None,
                None,
                true,
            )
        };
        let ctrl = open_ctrl(targets())?;
        let ctrl = if live {
            ctrl.fence_live(intent())?;
            assert!(
                ctrl.publish(&vid, node.clone()).is_err() && ctrl.unpublish(&vid, &node).is_err()
            );
            assert!(ctrl.finish_live(intent()).is_err());
            drop(ctrl);
            let reopened = open_ctrl(targets())?;
            reopened.fence_live(intent())?;
            assert!(
                first.flush(acc(1, old_ep, old_g)).is_err()
                    && second.flush(acc(2, old_ep, old_g)).is_err()
            );
            reopened
        } else {
            assert!(ctrl.rebind(change()).is_err());
            ctrl
        };
        assert_eq!(first.move_volume_to(&succ, vol, old_ep)?, next_ep);
        let writer = if live {
            let g = ctrl.finish_live(intent())?;
            assert_eq!(g, ctrl.finish_live(intent())?);
            old_g.writer
        } else {
            ctrl.rebind(change())?;
            ctrl.rebind(change())?;
            [6; 16]
        };
        drop(ctrl);

        let mut live_t = targets();
        live_t.remove(&src.pool);
        let ctrl = open_ctrl(live_t)?;
        let pub_node = if live {
            node
        } else {
            format!("next@{}", config::hex(writer))
        };
        let g = ctrl.publish(&vid, pub_node).unwrap();
        assert_eq!((g.routes, g.generation), (vec![dst, sib], 2));
        assert!(
            first.write(acc(1, old_ep, old_g), 0, &exp).is_err()
                && succ.write(acc(1, next_ep, old_g), 0, &exp).is_err()
        );
        let mut data = [0; SECTOR_BYTES];
        succ.read(
            acc(
                1,
                next_ep,
                Grant {
                    generation: 2,
                    writer,
                },
            ),
            0,
            &mut data,
        )?;
        assert_eq!(data, exp);
    }
    Ok(())
}

#[test]
fn lane_publication_replays_both_owner_boundaries_with_the_same_writer() -> model::Result<()> {
    struct Source {
        owner: Arc<NativeBlockShard>,
        target: Arc<NativeBlockShard>,
        copy: Mutex<Option<pool::block::CowRelocation<'static>>>,
        lose_finish: AtomicBool,
    }
    impl BlockAdmin for Source {
        fn shard(&self) -> ShardId {
            self.owner.shard()
        }
        fn pool_id(&self) -> [u8; 16] {
            self.owner.pool_id()
        }
        fn create(&self, _: VolumeId, _: OwnerEpoch, _: u64) -> model::Result<()> {
            unreachable!()
        }
        fn grant(&self, _: VolumeId, _: OwnerEpoch, _: Grant) -> model::Result<()> {
            unreachable!()
        }
        fn revoke(&self, _: VolumeId, _: OwnerEpoch, _: Grant) -> model::Result<()> {
            unreachable!()
        }
        fn delete(&self, _: VolumeId, _: OwnerEpoch) -> model::Result<()> {
            unreachable!()
        }
        fn relocate(
            &self,
            req: RelocationRequest,
            action: RelocationAction,
        ) -> model::Result<RelocationState> {
            let mut copy = self.copy.lock().unwrap();
            match action {
                RelocationAction::Prepare => {
                    *copy = Some(
                        self.owner
                            .prepare_owned_cow_relocation(self.target.clone(), req.source)?,
                    );
                    Ok(RelocationState::Prepared)
                }
                RelocationAction::CatchUp => {
                    *copy = Some(copy.take().unwrap().catch_up()?);
                    Ok(RelocationState::Prepared)
                }
                RelocationAction::Status if copy.is_some() => Ok(RelocationState::Prepared),
                RelocationAction::Status => Ok(self
                    .owner
                    .completed_cow_relocation(&*self.target, req.source)?
                    .map_or(RelocationState::Idle, RelocationState::Published)),
                RelocationAction::Finish => {
                    let ep = copy.take().unwrap().finish()?;
                    if self.lose_finish.swap(false, Ordering::AcqRel) {
                        return Err(Error::OutcomeUnknown("cutover reply lost".into()));
                    }
                    Ok(RelocationState::Published(ep))
                }
                RelocationAction::Abort => unreachable!(),
            }
        }
    }

    let dir = tempfile::tempdir()?;
    let first = open_owner(&dir, "first", 1, 64 << 20)?;
    let second = open_owner(&dir, "second", 2, 64 << 20)?;
    let next = open_owner(&dir, "next", 1, 64 << 20)?;
    let (vol, grant, cap, old_ep) = (
        VolumeId([4; 16]),
        Grant {
            generation: 3,
            writer: [12; 16],
        },
        STRIPE_BYTES,
        OwnerEpoch(1),
    );
    let acc = Access {
        volume: vol,
        shard: ShardId(1),
        owner_epoch: old_ep,
        attachment: grant,
    };
    let (stat, new_acc) = (
        Access {
            shard: ShardId(2),
            ..acc
        },
        Access {
            owner_epoch: OwnerEpoch(2),
            ..acc
        },
    );
    for sh in [&first, &second] {
        sh.create(vol, old_ep, cap)?;
        sh.grant(vol, old_ep, grant)?;
    }
    let (src, sib, dst) = (
        mk_route(&first, 1, 9401),
        mk_route(&second, 1, 9402),
        mk_route(&next, 2, 9403),
    );
    let (vid, node) = (
        config::hex(vol.0),
        format!("worker@{}", config::hex(grant.writer)),
    );
    let request = LaneRelocation {
        id: config::hex([38; 16]),
        intent: LiveRelocation {
            change: RouteChange {
                volume: vid.clone(),
                source: src.clone(),
                destination: dst.clone(),
            },
            node: node.clone(),
            generation: grant.generation,
        },
    };
    let src_port: Arc<dyn BlockAdmin> = Arc::new(Source {
        owner: first.clone(),
        target: next.clone(),
        copy: Mutex::new(None),
        lose_finish: AtomicBool::new(true),
    });
    let dst_port: Arc<dyn BlockAdmin> = Interrupt::new(next.clone(), false, true);
    let (mock_tables, cluster) = (CsiTableFixture::new(), [9; 16]);
    PlatformTableCsiStore::open(mock_tables.client(), &cluster)?.save(&mk_vol(
        &vid,
        "managed-lane",
        2 * cap,
        [src.clone(), sib.clone()],
        grant.generation,
        Attachment::Active(node.clone()),
    ))?;
    let reopen = || {
        Control::new(
            PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
            cluster,
            mk_targets(
                cap,
                [
                    (src.clone(), src_port.clone()),
                    (sib.clone(), second.clone() as Arc<dyn BlockAdmin>),
                    (dst.clone(), dst_port.clone()),
                ],
            ),
            None,
            None,
            true,
        )
    };

    let ctrl = reopen()?;
    let held = HeldLane {
        request: request.clone(),
        lane: 0,
    };
    assert!(ctrl.cut_over_lane(held.clone()).is_err());
    first.write_and_flush(acc, 0, &[11; SECTOR_BYTES])?;
    ctrl.prepare_lane(request.clone(), false)?;
    assert!(ctrl.unpublish(&vid, &node).is_err());
    first.write_and_flush(acc, 0, &[13; SECTOR_BYTES])?;
    ctrl.prepare_lane(request.clone(), true)?;
    assert!(
        ctrl.cut_over_lane(HeldLane {
            request: request.clone(),
            lane: 1
        })
        .is_err()
    );
    assert!(matches!(
        ctrl.cut_over_lane(held.clone()),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(first.flush(acc).is_err() && next.flush(new_acc).is_err());
    second.flush(stat)?;
    drop(ctrl);

    let ctrl = reopen()?;
    assert!(matches!(
        ctrl.cut_over_lane(held.clone()),
        Err(Error::OutcomeUnknown(_))
    ));
    second.flush(stat)?;
    next.flush(new_acc)?;
    drop(ctrl);

    let ctrl = reopen()?;
    let published = ctrl.cut_over_lane(held.clone())?;
    assert_eq!(
        (&published.routes, published.generation),
        (&vec![dst, sib], grant.generation)
    );
    assert_eq!(ctrl.cut_over_lane(held)?, published);
    assert!(ctrl.publish(&vid, node.clone()).is_err());
    let mut out = [0; SECTOR_BYTES];
    next.read(new_acc, 0, &mut out)?;
    assert_eq!(out, [13; SECTOR_BYTES]);
    second.write_and_flush(stat, 0, &[17; SECTOR_BYTES])?;
    let resumed = ResumedLane {
        request,
        grant: published.clone(),
    };
    ctrl.complete_lane(resumed.clone())?;
    ctrl.complete_lane(resumed)?;
    assert_eq!(ctrl.publish(&vid, node).unwrap(), published);
    Ok(())
}

fn block_capability() -> csi::VolumeCapability {
    csi::VolumeCapability {
        access_type: Some(csi::volume_capability::AccessType::Block(
            csi::volume_capability::BlockVolume {},
        )),
        access_mode: Some(csi::volume_capability::AccessMode {
            mode: csi::volume_capability::access_mode::Mode::SingleNodeWriter as i32,
        }),
    }
}

fn create_request(name: &str) -> Request<csi::CreateVolumeRequest> {
    Request::new(csi::CreateVolumeRequest {
        name: name.into(),
        volume_capabilities: vec![block_capability()],
        ..Default::default()
    })
}

struct GatedCreateAdmin {
    owner: Arc<NativeBlockShard>,
    on_create: Arc<dyn Fn(VolumeId) + Send + Sync>,
}

impl BlockAdmin for GatedCreateAdmin {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }
    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }
    fn create(&self, v: VolumeId, e: OwnerEpoch, b: u64) -> model::Result<()> {
        (self.on_create)(v);
        self.owner.create(v, e, b)
    }
    fn grant(&self, v: VolumeId, e: OwnerEpoch, g: Grant) -> model::Result<()> {
        self.owner.grant(v, e, g)
    }
    fn revoke(&self, v: VolumeId, e: OwnerEpoch, g: Grant) -> model::Result<()> {
        self.owner.revoke(v, e, g)
    }
    fn delete(&self, v: VolumeId, e: OwnerEpoch) -> model::Result<()> {
        self.owner.delete(v, e)
    }
}

#[tokio::test]
async fn concurrent_create_volume_overlaps_distinct_volumes_and_rejects_same_volume()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = open_owner(&dir, "pool-a", 1, 16 << 20)?;
    let b = open_owner(&dir, "pool-b", 2, 16 << 20)?;
    let cluster = [11; 16];
    let mock_tables = CsiTableFixture::new();

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));

    // Only shard 1 gates so each CreateVolume hits the barrier once.
    let active_hook = active.clone();
    let peak_hook = peak.clone();
    let barrier_hook = barrier.clone();
    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let gated_a: Arc<dyn BlockAdmin> = Arc::new(GatedCreateAdmin {
        owner: a.clone(),
        on_create: Arc::new(move |_| {
            let now = active_hook.fetch_add(1, Ordering::AcqRel) + 1;
            peak_hook.fetch_max(now, Ordering::AcqRel);
            let is_first = entered_hook.lock().unwrap().take().is_some_and(|tx| {
                let _ = tx.send(());
                true
            });
            barrier_hook.wait();
            if is_first {
                release_hook.lock().unwrap().recv().unwrap();
            }
            active_hook.fetch_sub(1, Ordering::AcqRel);
        }),
    });

    let ctrl = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        mk_targets(
            MIN_VOLUME * 4,
            [
                (mk_route(&a, 1, 9501), gated_a),
                (mk_route(&b, 1, 9502), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    let controller = Arc::new(Controller::from_control(ctrl, None));

    let c1 = controller.clone();
    let task_a = tokio::spawn(async move { c1.create_volume(create_request("vol-a")).await });
    entered_rx.await?;

    // Same volume (both CreateVolume and DeleteVolume) must be rejected while in-flight.
    let dup_create = controller.create_volume(create_request("vol-a")).await;
    assert_eq!(dup_create.unwrap_err().code(), tonic::Code::Aborted);
    let vol_a_id = controller.control.volume_id("vol-a");
    let concurrent_delete = controller
        .delete_volume(Request::new(csi::DeleteVolumeRequest {
            volume_id: vol_a_id.clone(),
            ..Default::default()
        }))
        .await;
    assert_eq!(concurrent_delete.unwrap_err().code(), tonic::Code::Aborted);

    // Unrelated Volume B must enter BlockAdmin::create concurrently and release the 2-party barrier.
    let c2 = controller.clone();
    let task_b = tokio::spawn(async move { c2.create_volume(create_request("vol-b")).await });
    let id_b = task_b.await??.into_inner().volume.unwrap().volume_id;
    release_tx.send(())?;
    let id_a = task_a.await??.into_inner().volume.unwrap().volume_id;

    assert_eq!(id_a, vol_a_id);
    assert_ne!(id_a, id_b);
    assert_eq!(peak.load(Ordering::Acquire), 2);
    Ok(())
}

#[tokio::test]
async fn concurrent_create_volume_enforces_capacity_budget_atomically()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = open_owner(&dir, "cap-a", 1, 16 << 20)?;
    let b = open_owner(&dir, "cap-b", 2, 16 << 20)?;
    let cluster = [12; 16];
    let mock_tables = CsiTableFixture::new();

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));

    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let slow_a: Arc<dyn BlockAdmin> = Arc::new(GatedCreateAdmin {
        owner: a.clone(),
        on_create: Arc::new(move |_| {
            if let Some(tx) = entered_hook.lock().unwrap().take() {
                let _ = tx.send(());
                release_hook.lock().unwrap().recv().unwrap();
            }
        }),
    });

    // Pool capacity fits exactly ONE MIN_VOLUME across the two owners.
    let ctrl = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        mk_targets(
            MIN_VOLUME / 2,
            [
                (mk_route(&a, 1, 9511), slow_a),
                (mk_route(&b, 1, 9512), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    let controller = Arc::new(Controller::from_control(ctrl, None));

    let c1 = controller.clone();
    let task_a = tokio::spawn(async move { c1.create_volume(create_request("cap-a")).await });
    entered_rx.await?;

    // Volume A has reserved capacity atomically before releasing the ledger lock;
    // Volume B runs concurrently on the KeyedGate and must observe ResourceExhausted.
    let second = controller.create_volume(create_request("cap-b")).await;
    assert_eq!(second.unwrap_err().code(), tonic::Code::ResourceExhausted);

    release_tx.send(())?;
    task_a.await??;
    Ok(())
}

#[tokio::test]
async fn cancelled_create_volume_keeps_per_volume_gate_until_blocking_io_completes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = open_owner(&dir, "cancel-a", 1, 16 << 20)?;
    let b = open_owner(&dir, "cancel-b", 2, 16 << 20)?;
    let cluster = [13; 16];
    let mock_tables = CsiTableFixture::new();

    let target_vol_id = {
        let mut body = cluster.to_vec();
        body.extend_from_slice(b"cancel-a");
        let hash = model::ChunkId::from_bytes(&body);
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&hash.0[..16]);
        VolumeId(prefix)
    };

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let finished_tx = Arc::new(Mutex::new(Some(finished_tx)));

    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let finished_hook = finished_tx.clone();
    let gated_a: Arc<dyn BlockAdmin> = Arc::new(GatedCreateAdmin {
        owner: a.clone(),
        on_create: Arc::new(move |vol| {
            if vol == target_vol_id
                && let Some(tx) = entered_hook.lock().unwrap().take()
            {
                let _ = tx.send(());
                release_hook.lock().unwrap().recv().unwrap();
                if let Some(done) = finished_hook.lock().unwrap().take() {
                    let _ = done.send(());
                }
            }
        }),
    });

    let ctrl = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        mk_targets(
            MIN_VOLUME * 4,
            [
                (mk_route(&a, 1, 9521), gated_a),
                (mk_route(&b, 1, 9522), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    let controller = Arc::new(Controller::from_control(ctrl, None));

    let c1 = controller.clone();
    let caller = tokio::spawn(async move { c1.create_volume(create_request("cancel-a")).await });
    entered_rx.await?;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());

    // Cancelled client RPC must still keep cancel-a gated until blocking create finishes.
    let retry_while_busy = controller.create_volume(create_request("cancel-a")).await;
    assert_eq!(retry_while_busy.unwrap_err().code(), tonic::Code::Aborted);

    // Unrelated Volume B succeeds concurrently while cancel-a is still finishing.
    let other_id = controller
        .create_volume(create_request("cancel-b"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    assert_ne!(other_id, config::hex(target_vol_id.0));

    release_tx.send(())?;
    finished_rx.await?;

    // Once the cancelled blocking operation drains, idempotent retry succeeds.
    loop {
        match controller.create_volume(create_request("cancel-a")).await {
            Ok(resp) => {
                assert_eq!(
                    resp.into_inner().volume.unwrap().volume_id,
                    config::hex(target_vol_id.0)
                );
                break;
            }
            Err(status) if status.code() == tonic::Code::Aborted => {
                tokio::task::yield_now().await;
            }
            Err(status) => return Err(status.into()),
        }
    }
    Ok(())
}

#[test]
fn a3_deleted_platform_store_entries_and_witnesses_purge_on_ttl_and_bound()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cluster = [9u8; 16];
    let a = open_owner(&dir, "pool-1", 1, 512 << 20)?;
    let b = open_owner(&dir, "pool-2", 2, 512 << 20)?;
    let r1 = mk_route(&a, 1, 9601);
    let r2 = mk_route(&b, 1, 9602);

    let mut r1_reloc = r1.clone();
    r1_reloc.epoch = 2;

    // 1. Direct PlatformTableCsiStore::purge_deleted test: expired TTL + bounded tombstone cap + witness cleanup.
    let mock_tables = CsiTableFixture::new();
    let store = PlatformTableCsiStore::open(mock_tables.client(), &cluster)?;
    for i in 1..=5u64 {
        let id = format!("{i:032x}");
        let mut vol = mk_vol(
            &id,
            &format!("vol-{i}"),
            MIN_VOLUME,
            [r1_reloc.clone(), r2.clone()],
            1,
            Attachment::Detached,
        );
        vol.phase = Phase::Deleted;
        vol.deleted_at_ms = Some(i * 1_000);
        store.publish_relocation(
            &vol,
            0,
            placement::PublishedOwner {
                source: config::identity(&r2.pool)?,
                destination: config::identity(&r1_reloc.pool)?,
                epoch: r1_reloc.epoch,
            },
        )?;
    }
    // At now=62_500, ttl=60_000: 1,2 are expired (age >= 60_000) and 3,4,5 remain; cap=2 evicts 3.
    let purged = store.purge_deleted(62_500, 60_000, 2)?;
    assert_eq!(purged, 3);
    let mut remaining = Vec::new();
    store.visit(|v| {
        remaining.push(v.name);
        Ok(())
    })?;
    remaining.sort();
    assert_eq!(remaining, vec!["vol-4", "vol-5"]);
    drop(store);

    // 2. End-to-end Control churn > MAX_DELETED_TOMBSTONES keeps store bounded and active count 0.
    let churn_tables = CsiTableFixture::new();
    let store2 = PlatformTableCsiStore::open(churn_tables.client(), &cluster)?;
    let control = Control::new(
        store2,
        cluster,
        mk_targets(
            512 << 20,
            [
                (r1.clone(), a.clone() as Arc<dyn BlockAdmin>),
                (r2.clone(), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    let total_cycles = super::store::MAX_DELETED_TOMBSTONES + 12;
    for i in 0..total_cycles {
        let name = format!("churn-{i}");
        let (vid, _) = control
            .create(name, MIN_VOLUME, MIN_VOLUME)
            .map_err(|e| format!("create {i} failed: {e:?}"))?;
        control
            .delete(&vid)
            .map_err(|e| format!("delete {i} failed: {e:?}"))?;
    }
    drop(control);

    let reopened = PlatformTableCsiStore::open(churn_tables.client(), &cluster)?;
    let mut total_entries = 0usize;
    reopened.visit(|v| {
        assert_eq!(v.phase, Phase::Deleted);
        total_entries += 1;
        Ok(())
    })?;
    assert_eq!(total_entries, super::store::MAX_DELETED_TOMBSTONES);
    Ok(())
}

#[test]
fn platform_csi_store_enforces_cluster_ownership_and_persists_snapshots() -> model::Result<()> {
    let tables = CsiTableFixture::new();
    let cluster_a = [0xAA; 16];
    let cluster_b = [0xBB; 16];

    let store_a = PlatformTableCsiStore::open(tables.client(), &cluster_a)?;
    // Reopening for another cluster must fail closed with Conflict.
    assert!(matches!(
        PlatformTableCsiStore::open(tables.client(), &cluster_b),
        Err(Error::Conflict(_))
    ));

    let snap = SnapshotRecord {
        snapshot_id: "snap-0001".to_owned(),
        source_volume_id: config::hex([0x42; 16]),
        bytes: MIN_VOLUME,
        created_at_ms: 1_700_000_000_000,
        ready: true,
    };
    store_a.put_snapshot(&snap)?;
    let reopened = PlatformTableCsiStore::open(tables.client(), &cluster_a)?;
    assert_eq!(reopened.get_snapshot("snap-0001")?, Some(snap));
    reopened.delete_snapshot("snap-0001")?;
    assert_eq!(reopened.get_snapshot("snap-0001")?, None);
    Ok(())
}

#[test]
fn controller_config_rejects_legacy_local_state_and_static_credentials() -> model::Result<()> {
    let valid_toml = r#"
socket = "/run/csi/csi.sock"
cluster = "11111111111111111111111111111111"
controller_seeds = ["https://gamja-controller.gamja.svc:7443"]
pki_dir = "/run/gamja/pki"
node_id = "gamja-csi-0"
rendezvous = true
"#;
    let cfg: ControllerConfig = toml::from_str(valid_toml).unwrap();
    cfg.validate()?;
    let boot = cfg.build_bootstrap_config()?;
    assert!(matches!(
        boot.mode,
        transport::BootstrapMode::Cluster { .. }
    ));

    // Legacy local state, static credentials, and static owners must be hard-rejected.
    for legacy_field in [
        r#"state = "/var/lib/gamja/csi.img""#,
        "[credentials]\nca = \"/a\"\ncertificate = \"/b\"\nkey = \"/c\"",
        "[[owners]]\nshard = 1\npool = \"22222222222222222222222222222222\"\naddress = \"127.0.0.1:7001\"\nepoch = 1\ncapacity = 1048576",
    ] {
        let bad = format!("{valid_toml}\n{legacy_field}\n");
        assert!(
            toml::from_str::<ControllerConfig>(&bad).is_err(),
            "legacy field should be rejected: {legacy_field}"
        );
    }

    // Non-HTTPS controller seed must be rejected.
    let insecure_toml = r#"
socket = "/run/csi/csi.sock"
cluster = "11111111111111111111111111111111"
controller_seeds = ["http://gamja-controller.gamja.svc:7443"]
"#;
    let insecure: ControllerConfig = toml::from_str(insecure_toml).unwrap();
    assert!(insecure.validate().is_err());
    Ok(())
}

#[test]
fn discover_targets_builds_pooled_block_admin_clients_from_snapshot()
-> Result<(), Box<dyn std::error::Error>> {
    let now = pki::now_secs();
    let (_, ca) = pki::CaAuthority::generate("csi-discover", now)?;
    let ck = pki::generate_keypair_and_pop(|_| Vec::new())?;
    let ccert = ca.sign_leaf(&pki::LeafCertSpec {
        serial: 1,
        role: contracts::controller::PeerRole::CsiController,
        node_id: "csi-test",
        dns_names: &[],
        ip_addrs: &[],
        pubkey_sec1: &ck.pubkey_sec1,
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;
    let pool = transport::AgentPool::direct(
        transport::AgentEndpoint::direct("127.0.0.1:19401".parse()?),
        transport::AgentPoolConfig::mtls(
            ca.cert_pem().as_bytes(),
            ccert.cert_pem.as_bytes(),
            ck.key_pem.as_bytes(),
        )?,
    )?;
    let mk_agent = |id: u8, port: u16, shard: u32| -> contracts::controller::AgentRecord {
        let pool_hex = config::hex([id; 16]);
        let rid = contracts::replication::ReplicaId([id; 16]).to_hex();
        let gid = contracts::replication::ReplicaGroupId([1; 16]).to_hex();
        serde_json::from_str(&format!(
            r#"{{"replica_id":"{rid}","pool_id":"{pool_hex}","node_id":"node-{id}","rack":"rack-{id}","rpc_addr":"127.0.0.1:{port}","role":"primary","node_state":"active","last_heartbeat_ms":1,"labels":{{"block_shard":"{shard}","block_epoch":"3"}},"last_status":{{"replica_id":"{rid}","pool_id":"{pool_hex}","node_id":"node-{id}","rack":"rack-{id}","node_state":"active","role":"primary","group_id":"{gid}","last_term":1,"last_order":1,"committed_order":1,"applied_order":1,"generation":3,"uptime_secs":10,"version":"0.1.0","rpc_addr":"127.0.0.1:{port}","disk":{{"capacity_bytes":67108864,"committed_bytes":0,"reusable_bytes":0,"unallocated_bytes":67108864,"append_only":false,"oldest_pinned_snapshot_age_secs":0,"pending_free_segments":0,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":0}},"memory":{{"budget_bytes":67108864,"used_bytes":0,"peak_bytes":0,"cache_bytes":0,"rss_bytes":0,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":0,"s3_fifo_misses_total":0,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0}},"activity":{{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}}}}}}"#
        ))
        .unwrap()
    };
    let snap = contracts::controller::ClusterSnapshot {
        cluster_id: "csi-discover".into(),
        revision: 1,
        term: contracts::replication::AuthorityTerm(1),
        committed_order: 1,
        applied_order: 1,
        leader_id: contracts::replication::ReplicaId([1; 16]),
        leader_addr: "https://127.0.0.1:7443".into(),
        quorum_size: 1,
        controllers: vec![],
        agents: vec![mk_agent(1, 19401, 10), mk_agent(2, 19402, 20)],
        replica_groups: vec![],
        ca_sha256_pin: ca.sha256_pin(),
        active_join_tokens: 0,
        issued_certs_count: 1,
        audit_head_seq: 0,
        audit_head_hash: [0; 32],
        captured_at_ms: 0,
    };
    let targets = discover_targets(&snap, &pool)?;
    assert_eq!(targets.len(), 2);
    let t1 = &targets[&config::hex([1; 16])];
    assert_eq!(t1.route.shard, 10);
    assert_eq!(t1.route.epoch, 3);
    assert_eq!(t1.admin.shard(), ShardId(10));
    assert_eq!(t1.admin.pool_id(), [1; 16]);
    let t2 = &targets[&config::hex([2; 16])];
    assert_eq!(t2.route.shard, 20);
    assert_eq!(t2.admin.shard(), ShardId(20));
    assert_eq!(t2.admin.pool_id(), [2; 16]);
    Ok(())
}

#[test]
fn create_volume_rpc_count_stays_constant_as_volume_count_grows()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cluster = [21u8; 16];
    let a = open_owner(&dir, "rpc-a", 1, 256 << 20)?;
    let b = open_owner(&dir, "rpc-b", 2, 256 << 20)?;
    let mock_tables = CsiTableFixture::new();
    let control = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        mk_targets(
            256 << 20,
            [
                (mk_route(&a, 1, 9701), a.clone() as Arc<dyn BlockAdmin>),
                (mk_route(&b, 1, 9702), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;

    let mut first_counts = None;
    let mut last_counts = None;
    let mut ids = Vec::new();
    for i in 0..64usize {
        mock_tables.reset_counts();
        let (id, bytes) = control
            .create(format!("vol-{i}"), MIN_VOLUME, MIN_VOLUME)
            .map_err(|e| format!("create {i} failed: {e:?}"))?;
        assert_eq!(bytes, MIN_VOLUME);
        let counts = mock_tables.counts();
        assert_eq!(counts.query, 0, "create #{i} must not issue range queries");
        assert_eq!(
            counts.witness_get, 0,
            "create #{i} must not issue owner-witness GetItem lookups"
        );
        assert_eq!(
            counts.get_item, 2,
            "create #{i} should only point-read self"
        );
        assert_eq!(
            counts.put_item, 2,
            "create #{i} should only write Creating+Ready"
        );
        if i == 0 {
            first_counts = Some(counts);
        }
        last_counts = Some(counts);
        ids.push(id);
    }
    assert_eq!(first_counts, last_counts);

    // Idempotent retry on an existing volume must also stay O(1) with zero queries/witnesses.
    mock_tables.reset_counts();
    let (retry_id, retry_bytes) = control
        .create("vol-0".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .map_err(|e| format!("idempotent create failed: {e:?}"))?;
    assert_eq!(retry_id, ids[0]);
    assert_eq!(retry_bytes, MIN_VOLUME);
    let retry_counts = mock_tables.counts();
    assert_eq!(retry_counts.query, 0);
    assert_eq!(retry_counts.witness_get, 0);
    assert_eq!(retry_counts.get_item, 1);
    assert_eq!(retry_counts.put_item, 0);

    // Deleting a volume must also avoid full range queries and witness scans.
    mock_tables.reset_counts();
    control
        .delete(&ids[0])
        .map_err(|e| format!("delete failed: {e:?}"))?;
    let del_counts = mock_tables.counts();
    assert_eq!(del_counts.query, 0);
    assert_eq!(del_counts.witness_get, 0);
    Ok(())
}

#[tokio::test]
async fn capacity_accounting_stays_exact_across_concurrent_creates_deletes_and_restart()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cluster = [22u8; 16];
    let a = open_owner(&dir, "acct-a", 1, 64 << 20)?;
    let b = open_owner(&dir, "acct-b", 2, 64 << 20)?;
    let mock_tables = CsiTableFixture::new();
    let pool_cap = (MIN_VOLUME / 2) * 4; // Exactly 4 MIN_VOLUME volumes fit.

    let open_controller = |tables: &Arc<CsiTableFixture>| -> model::Result<Arc<Controller>> {
        let ctrl = Control::new(
            PlatformTableCsiStore::open(tables.client(), &cluster)?,
            cluster,
            mk_targets(
                pool_cap,
                [
                    (mk_route(&a, 1, 9711), a.clone() as Arc<dyn BlockAdmin>),
                    (mk_route(&b, 1, 9712), b.clone() as Arc<dyn BlockAdmin>),
                ],
            ),
            None,
            None,
            false,
        )?;
        Ok(Arc::new(Controller::from_control(ctrl, None)))
    };

    let controller = open_controller(&mock_tables)?;

    // 1. 8 concurrent creates competing for 4 slots: exactly 4 succeed, 4 get ResourceExhausted.
    let mut handles = Vec::new();
    for i in 0..8usize {
        let c = controller.clone();
        handles.push(tokio::spawn(async move {
            c.create_volume(create_request(&format!("conc-{i}"))).await
        }));
    }
    let mut created_ids = Vec::new();
    let mut exhausted = 0usize;
    for h in handles {
        match h.await? {
            Ok(resp) => created_ids.push(resp.into_inner().volume.unwrap().volume_id),
            Err(status) if status.code() == tonic::Code::ResourceExhausted => exhausted += 1,
            Err(other) => return Err(other.into()),
        }
    }
    assert_eq!(created_ids.len(), 4);
    assert_eq!(exhausted, 4);

    // 2. Delete 2 volumes concurrently; capacity for exactly 2 more volumes is reclaimed.
    let mut del_handles = Vec::new();
    for vid in created_ids.drain(..2) {
        let c = controller.clone();
        del_handles.push(tokio::spawn(async move {
            c.delete_volume(Request::new(csi::DeleteVolumeRequest {
                volume_id: vid,
                ..Default::default()
            }))
            .await
        }));
    }
    for h in del_handles {
        h.await??;
    }

    let mut refill_handles = Vec::new();
    for i in 0..4usize {
        let c = controller.clone();
        refill_handles.push(tokio::spawn(async move {
            c.create_volume(create_request(&format!("refill-{i}")))
                .await
        }));
    }
    let mut refilled_ids = Vec::new();
    let mut refill_exhausted = 0usize;
    for h in refill_handles {
        match h.await? {
            Ok(resp) => refilled_ids.push(resp.into_inner().volume.unwrap().volume_id),
            Err(status) if status.code() == tonic::Code::ResourceExhausted => refill_exhausted += 1,
            Err(other) => return Err(other.into()),
        }
    }
    assert_eq!(refilled_ids.len(), 2);
    assert_eq!(refill_exhausted, 2);
    created_ids.extend(refilled_ids);
    assert_eq!(created_ids.len(), 4);

    // 3. Restart the CSI controller against the same durable platform table.
    drop(controller);
    let restarted = open_controller(&mock_tables)?;

    // All 4 slots remain accounted for after restart.
    let over_cap = restarted
        .create_volume(create_request("after-restart-full"))
        .await;
    assert_eq!(over_cap.unwrap_err().code(), tonic::Code::ResourceExhausted);

    // Deleting 1 volume frees exactly 1 slot, and the next create uses O(1) RPCs.
    restarted
        .delete_volume(Request::new(csi::DeleteVolumeRequest {
            volume_id: created_ids.pop().unwrap(),
            ..Default::default()
        }))
        .await?;
    mock_tables.reset_counts();
    restarted
        .create_volume(create_request("after-restart-ok"))
        .await?;
    let post_restart_counts = mock_tables.counts();
    assert_eq!(post_restart_counts.query, 0);
    assert_eq!(post_restart_counts.witness_get, 0);

    // Full again after filling the 4th slot.
    let full_again = restarted
        .create_volume(create_request("after-restart-full-2"))
        .await;
    assert_eq!(
        full_again.unwrap_err().code(),
        tonic::Code::ResourceExhausted
    );
    Ok(())
}

#[test]
fn route_witness_validation_triggers_on_targeted_mutation_and_recovery()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cluster = [23u8; 16];
    let a = open_owner(&dir, "wit-a", 1, 64 << 20)?;
    let b = open_owner(&dir, "wit-b", 2, 64 << 20)?;
    let c = open_owner(&dir, "wit-c", 1, 64 << 20)?;
    let mock_tables = CsiTableFixture::new();

    let r_a = mk_route(&a, 1, 9721);
    let r_b = mk_route(&b, 1, 9722);
    let r_c = mk_route(&c, 2, 9723);

    let make_targets = || {
        mk_targets(
            64 << 20,
            [
                (r_a.clone(), a.clone() as Arc<dyn BlockAdmin>),
                (r_b.clone(), b.clone() as Arc<dyn BlockAdmin>),
                (r_c.clone(), c.clone() as Arc<dyn BlockAdmin>),
            ],
        )
    };

    let control = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        make_targets(),
        None,
        None,
        false,
    )?;

    // Create 12 volumes so we verify targeted mutation only checks witnesses for the target volume.
    let (target_id, _) = control
        .create("witness-target".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .map_err(|e| format!("create target failed: {e:?}"))?;
    for i in 0..11usize {
        control
            .create(format!("witness-bg-{i}"), MIN_VOLUME, MIN_VOLUME)
            .map_err(|e| format!("create bg {i} failed: {e:?}"))?;
    }

    // Seed a valid published-owner witness on lane 0, then tamper with it.
    mock_tables.overwrite_witness(&cluster, &target_id, 0, b"corrupted-witness-bytes".to_vec());

    // 1. Targeted mutation path (rebind) must detect the corrupted witness in O(1) RPCs.
    let change = RouteChange {
        volume: target_id.clone(),
        source: r_a.clone(),
        destination: r_c.clone(),
    };
    mock_tables.reset_counts();
    let rebind_err = control.rebind(change).unwrap_err();
    assert!(
        matches!(rebind_err, Error::Corruption(_)),
        "expected Corruption on tampered witness, got {rebind_err:?}"
    );
    let rebind_counts = mock_tables.counts();
    assert_eq!(
        rebind_counts.query, 0,
        "targeted mutation must not range-query"
    );
    assert!(
        rebind_counts.witness_get <= 2,
        "targeted mutation must only read witnesses for the target volume, got {}",
        rebind_counts.witness_get
    );

    // 2. Unrelated volume admission does NOT scan other volumes' witnesses.
    mock_tables.reset_counts();
    control
        .create("witness-unrelated".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .map_err(|e| format!("unrelated create failed: {e:?}"))?;
    let unrelated_counts = mock_tables.counts();
    assert_eq!(unrelated_counts.query, 0);
    assert_eq!(unrelated_counts.witness_get, 0);

    // 3. Recovery path (Control::new) must still detect the corrupted witness across stored volumes.
    drop(control);
    let restart_err = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        make_targets(),
        None,
        None,
        false,
    )
    .err()
    .expect("startup recovery must reject corrupted owner witness");
    assert!(
        matches!(restart_err, Error::Corruption(_)),
        "expected Corruption on startup recovery, got {restart_err:?}"
    );
    Ok(())
}

#[test]
fn ambiguous_creating_write_reconciles_immediately_and_when_deferred()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cluster = [24u8; 16];
    let a = open_owner(&dir, "amb-cr-a", 1, 64 << 20)?;
    let b = open_owner(&dir, "amb-cr-b", 2, 64 << 20)?;
    let mock_tables = CsiTableFixture::new();
    let pool_cap = MIN_VOLUME / 2; // Exactly 1 MIN_VOLUME volume fits.
    let control = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        mk_targets(
            pool_cap,
            [
                (mk_route(&a, 1, 9731), a.clone() as Arc<dyn BlockAdmin>),
                (mk_route(&b, 1, 9732), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;

    // 1. Immediate reconciliation: Creating row commits then returns OutcomeUnknown.
    mock_tables.fail_put_after_commit_on(1, false);
    let err = control
        .create("amb-create-1".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .unwrap_err();
    assert!(matches!(
        err,
        super::control::Rejection::Backend(Error::OutcomeUnknown(_))
    ));
    // A different create must not over-admit into the slot already committed to amb-create-1.
    let over = control
        .create("amb-create-2".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .unwrap_err();
    assert!(matches!(over, super::control::Rejection::Limit(_)));

    // 2. Deferred reconciliation: immediate read also fails, suspending admission until recovery.
    let cluster2 = [25u8; 16];
    let mock_tables2 = CsiTableFixture::new();
    let control2 = Control::new(
        PlatformTableCsiStore::open(mock_tables2.client(), &cluster2)?,
        cluster2,
        mk_targets(
            pool_cap,
            [
                (mk_route(&a, 1, 9731), a.clone() as Arc<dyn BlockAdmin>),
                (mk_route(&b, 1, 9732), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    mock_tables2.fail_put_after_commit_on(1, true);
    let err2 = control2
        .create("amb-def-1".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .unwrap_err();
    assert!(matches!(
        err2,
        super::control::Rejection::Backend(Error::OutcomeUnknown(_))
    ));
    // While store reads fail, admission fails closed rather than trusting stale totals.
    let suspended = control2
        .create("amb-def-2".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .unwrap_err();
    assert!(matches!(
        suspended,
        super::control::Rejection::Backend(Error::Backend(_))
    ));
    // Once store reads recover, reconciliation observes the committed Creating row and rejects.
    mock_tables2.set_fail_get_item(false);
    let after_recovery = control2
        .create("amb-def-2".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .unwrap_err();
    assert!(matches!(
        after_recovery,
        super::control::Rejection::Limit(_)
    ));
    Ok(())
}

#[test]
fn ambiguous_preparing_and_publish_relocation_reconcile_capacity()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cluster = [26u8; 16];
    let s1_x = open_owner(&dir, "amb-mv-a", 1, 64 << 20)?;
    let s1_y = open_owner(&dir, "amb-mv-c", 1, 64 << 20)?;
    let (a, c) = if s1_x.pool_id() < s1_y.pool_id() {
        (s1_x, s1_y)
    } else {
        (s1_y, s1_x)
    };
    let b = open_owner(&dir, "amb-mv-b", 2, 64 << 20)?;
    let mock_tables = CsiTableFixture::new();
    let r_a = mk_route(&a, 1, 9741);
    let r_b = mk_route(&b, 1, 9742);
    let r_c = mk_route(&c, 2, 9743);
    let lane_cap = MIN_VOLUME / 2;

    let mut targets = mk_targets(
        lane_cap,
        [
            (r_a.clone(), a.clone() as Arc<dyn BlockAdmin>),
            (r_b.clone(), b.clone() as Arc<dyn BlockAdmin>),
            (r_c.clone(), c.clone() as Arc<dyn BlockAdmin>),
        ],
    );
    // Give pool B room for 2 lanes so that if pool C's staging reservation were uncounted,
    // a second volume would over-admit onto (C, B).
    targets.get_mut(&r_b.pool).unwrap().capacity = MIN_VOLUME;

    let control = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        targets,
        None,
        None,
        false,
    )?;

    let (v1, _) = control
        .create("mv-v1".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .map_err(|e| format!("create v1 failed: {e:?}"))?;
    let node = format!("node-amb-mv@{}", config::hex([7u8; 16]));
    let grant = control
        .publish(&v1, node.clone())
        .map_err(|e| format!("publish v1 failed: {e:?}"))?;
    let request = LaneRelocation {
        id: config::hex([99u8; 16]),
        intent: LiveRelocation {
            change: RouteChange {
                volume: v1.clone(),
                source: r_a.clone(),
                destination: r_c.clone(),
            },
            node,
            generation: grant.generation,
        },
    };

    // Commit MovingLane::Preparing with lost reply (and failed immediate read so dirty path runs).
    mock_tables.fail_put_after_commit_on(1, true);
    let prep_err = control.prepare_lane(request.clone(), false).unwrap_err();
    assert!(matches!(prep_err, Error::OutcomeUnknown(_)));
    mock_tables.set_fail_get_item(false);

    // A different volume must see pool C's staging reservation and be rejected.
    let over = control
        .create("mv-v2".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .unwrap_err();
    assert!(matches!(over, super::control::Rejection::Limit(_)));

    // Also verify publish_relocation (transact_write) with OutcomeUnknown reconciles source/dest.
    let cluster2 = [27u8; 16];
    let mock_tables2 = CsiTableFixture::new();
    let s1_x2 = open_owner(&dir, "amb-rb-a", 1, 64 << 20)?;
    let s1_y2 = open_owner(&dir, "amb-rb-c", 1, 64 << 20)?;
    let (a2, c2) = if s1_x2.pool_id() < s1_y2.pool_id() {
        (s1_x2, s1_y2)
    } else {
        (s1_y2, s1_x2)
    };
    let b2 = open_owner(&dir, "amb-rb-b", 2, 64 << 20)?;
    let r_a2 = mk_route(&a2, 1, 9744);
    let r_b2 = mk_route(&b2, 1, 9745);
    let r_c2 = mk_route(&c2, 2, 9746);
    let mut targets2 = mk_targets(
        lane_cap,
        [
            (r_a2.clone(), a2.clone() as Arc<dyn BlockAdmin>),
            (r_b2.clone(), b2.clone() as Arc<dyn BlockAdmin>),
            (r_c2.clone(), c2.clone() as Arc<dyn BlockAdmin>),
        ],
    );
    targets2.get_mut(&r_b2.pool).unwrap().capacity = MIN_VOLUME;
    let control2 = Control::new(
        PlatformTableCsiStore::open(mock_tables2.client(), &cluster2)?,
        cluster2,
        targets2,
        None,
        None,
        false,
    )?;
    let (rb_v1, _) = control2
        .create("rb-v1".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .map_err(|e| format!("create rb-v1 failed: {e:?}"))?;
    let vid = VolumeId(config::identity(&rb_v1)?);
    assert_eq!(
        a2.move_volume_to(&c2, vid, OwnerEpoch(r_a2.epoch))?,
        OwnerEpoch(r_c2.epoch)
    );
    mock_tables2.fail_next_transact_after_commit(true);
    let rebind_err = control2
        .rebind(RouteChange {
            volume: rb_v1,
            source: r_a2.clone(),
            destination: r_c2.clone(),
        })
        .unwrap_err();
    assert!(matches!(rebind_err, Error::OutcomeUnknown(_)));
    mock_tables2.set_fail_get_item(false);

    // After reconciling the committed relocation from A -> C, A is free and B has 1 free lane,
    // so a second volume fits on (A, B) while a third is rejected.
    control2
        .create("rb-v2".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .map_err(|e| format!("create rb-v2 failed: {e:?}"))?;
    let over2 = control2
        .create("rb-v3".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .unwrap_err();
    assert!(matches!(over2, super::control::Rejection::Limit(_)));
    Ok(())
}

#[test]
fn ambiguous_deleted_write_reclaims_capacity_and_tracks_tombstone()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cluster = [28u8; 16];
    let a = open_owner(&dir, "amb-del-a", 1, 64 << 20)?;
    let b = open_owner(&dir, "amb-del-b", 2, 64 << 20)?;
    let mock_tables = CsiTableFixture::new();
    let pool_cap = MIN_VOLUME / 2; // Exactly 1 MIN_VOLUME volume fits.
    let control = Control::new(
        PlatformTableCsiStore::open(mock_tables.client(), &cluster)?,
        cluster,
        mk_targets(
            pool_cap,
            [
                (mk_route(&a, 1, 9751), a.clone() as Arc<dyn BlockAdmin>),
                (mk_route(&b, 1, 9752), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;

    let (v1, _) = control
        .create("del-v1".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .map_err(|e| format!("create v1 failed: {e:?}"))?;

    // Delete writes Phase::Deleting (1st put) then Phase::Deleted (2nd put).
    // Fail the 2nd put after commit and block immediate reads so v1 stays dirty.
    mock_tables.fail_put_after_commit_on(2, true);
    let del_err = control.delete(&v1).unwrap_err();
    assert!(matches!(
        del_err,
        super::control::Rejection::Backend(Error::OutcomeUnknown(_))
    ));
    // Age the committed tombstone so purge_tombstones will delete it once tracked.
    mock_tables.mutate_volume(&cluster, &v1, |vol| {
        assert_eq!(vol.phase, Phase::Deleted);
        vol.deleted_at_ms = Some(1);
    });
    mock_tables.set_fail_get_item(false);

    // Retrying delete observes Phase::Deleted (control.rs early return) and reconciles v1.
    control
        .delete(&v1)
        .map_err(|e| format!("delete retry failed: {e:?}"))?;
    assert!(mock_tables.has_volume(&cluster, &v1));

    // A different create succeeds (proving v1's capacity was not leaked) and purges v1's
    // expired tombstone (proving v1's tombstone was tracked in the ledger).
    control
        .create("del-v2".to_owned(), MIN_VOLUME, MIN_VOLUME)
        .map_err(|e| format!("create v2 after delete failed: {e:?}"))?;
    assert!(
        !mock_tables.has_volume(&cluster, &v1),
        "committed Deleted tombstone must be tracked and purged"
    );
    Ok(())
}

#[test]
fn sealed_owner_witness_rejects_truncation_bit_flip_and_trailing_bytes_in_csi_store()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let cluster = [0x42u8; 16];
    let a = open_owner(&dir, "pool-1", 1, 512 << 20)?;
    let b = open_owner(&dir, "pool-2", 2, 512 << 20)?;
    let r1 = mk_route(&a, 1, 9601);
    let r2 = mk_route(&b, 1, 9602);
    let mut r1_reloc = r1.clone();
    r1_reloc.epoch = 2;

    let id = format!("{:032x}", 0x1080u64);
    let vol = mk_vol(
        &id,
        "vol-sealed-witness",
        MIN_VOLUME,
        [r1_reloc.clone(), r2.clone()],
        1,
        Attachment::Detached,
    );
    let owner = placement::PublishedOwner::new(
        config::identity(&r2.pool)?,
        1,
        config::identity(&r1_reloc.pool)?,
    )?;

    let mock_tables = CsiTableFixture::new();
    let store = PlatformTableCsiStore::open(mock_tables.client(), &cluster)?;
    store.publish_relocation(&vol, 0, owner)?;
    let verified = store
        .find_verified(&id)?
        .expect("verified volume must exist");
    assert_eq!(verified.id, id);
    assert_eq!(verified.routes[0].epoch, 2);

    let route_bytes = serde_json::to_vec(&r1_reloc)?;
    let valid_witness = owner.encode(&route_bytes)?;
    assert!(valid_witness.starts_with(model::binary::Magic::PlacementOwnerWitness.as_bytes()));

    // 1. Truncated witness fails closed with Corruption.
    mock_tables.overwrite_witness(
        &cluster,
        &id,
        0,
        valid_witness[..valid_witness.len() - 1].to_vec(),
    );
    assert!(matches!(
        store.find_verified(&id),
        Err(Error::Corruption(_))
    ));

    // 2. Single-bit flip in the sealed witness payload fails closed with Corruption.
    let mut flipped = valid_witness.clone();
    flipped[valid_witness.len() / 2] ^= 0x01;
    mock_tables.overwrite_witness(&cluster, &id, 0, flipped);
    assert!(matches!(
        store.find_verified(&id),
        Err(Error::Corruption(_))
    ));

    // 3. Trailing garbage bytes fail closed with Corruption.
    let mut trailing = valid_witness.clone();
    trailing.push(0xAA);
    mock_tables.overwrite_witness(&cluster, &id, 0, trailing);
    assert!(matches!(
        store.find_verified(&id),
        Err(Error::Corruption(_))
    ));

    // 4. Restoring the intact sealed witness passes verification again.
    mock_tables.overwrite_witness(&cluster, &id, 0, valid_witness);
    let restored = store
        .find_verified(&id)?
        .expect("restored witness must verify");
    assert_eq!(restored.id, vol.id);
    assert_eq!(restored.routes[0].epoch, 2);
    Ok(())
}

#[test]
fn csi_platform_table_rejects_stale_cas_without_mutation_and_commits_matching_cas_atomically()
-> model::Result<()> {
    let tables = CsiTableFixture::new();
    let cluster = [0x55; 16];
    let _store = PlatformTableCsiStore::open(tables.client(), &cluster)?;
    let table_id = tables.volume_table_id();
    let pk = config::hex(cluster);
    let key_for = |sk: &str| TableKey {
        pk: KeyScalar::String(pk.clone()),
        sk: Some(KeyScalar::String(sk.to_owned())),
    };
    let item_for = |sk: &str, ver: &str| {
        BTreeMap::from([
            ("cluster_id".to_owned(), AttributeValue::S(pk.clone())),
            ("record_key".to_owned(), AttributeValue::S(sk.to_owned())),
            ("version".to_owned(), AttributeValue::S(ver.to_owned())),
        ])
    };
    let eq_ver = |expected: &str| ConditionExpr {
        expression: "version = :expected".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(
            ":expected".to_owned(),
            AttributeValue::S(expected.to_owned()),
        )]),
    };

    tables.put_item(&PutItemReq {
        table_id,
        item: item_for("volume/cas-1", "v1"),
        condition: None,
        return_values: ReturnValues::None,
    })?;
    tables.put_item(&PutItemReq {
        table_id,
        item: item_for("published-owner/cas-1/0", "v1"),
        condition: None,
        return_values: ReturnValues::None,
    })?;

    // 1. Stale Put CAS in transact_write must fail closed and leave BOTH rows untouched.
    let stale_put = tables.transact_write(&TransactWriteReq {
        client_request_token: None,
        items: vec![
            TransactWriteAction::Put {
                table_id,
                item: item_for("volume/cas-1", "v2"),
                condition: Some(eq_ver("v1")),
            }
            .into(),
            TransactWriteAction::Put {
                table_id,
                item: item_for("published-owner/cas-1/0", "v2"),
                condition: Some(eq_ver("stale-v0")),
            }
            .into(),
        ],
    });
    assert!(matches!(stale_put, Err(Error::Conflict(_))));
    let vol_after_stale = tables
        .get_item(&GetItemReq {
            table_id,
            key: key_for("volume/cas-1"),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item
        .unwrap();
    assert_eq!(
        vol_after_stale.get("version"),
        Some(&AttributeValue::S("v1".into())),
        "stale transact_write Put CAS must not mutate sibling item"
    );

    // 2. Stale Delete CAS in transact_write must fail closed and leave BOTH rows intact.
    let stale_del = tables.transact_write(&TransactWriteReq {
        client_request_token: None,
        items: vec![
            TransactWriteAction::Put {
                table_id,
                item: item_for("volume/cas-1", "v2"),
                condition: Some(eq_ver("v1")),
            }
            .into(),
            TransactWriteAction::Delete {
                table_id,
                key: key_for("published-owner/cas-1/0"),
                condition: Some(eq_ver("stale-v0")),
            }
            .into(),
        ],
    });
    assert!(matches!(stale_del, Err(Error::Conflict(_))));
    assert!(
        tables
            .get_item(&GetItemReq {
                table_id,
                key: key_for("published-owner/cas-1/0"),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .is_some(),
        "stale transact_write Delete CAS must not delete row"
    );

    // 3. Matching Put + Delete CAS commits both actions atomically.
    tables.transact_write(&TransactWriteReq {
        client_request_token: None,
        items: vec![
            TransactWriteAction::Put {
                table_id,
                item: item_for("volume/cas-1", "v2"),
                condition: Some(eq_ver("v1")),
            }
            .into(),
            TransactWriteAction::Delete {
                table_id,
                key: key_for("published-owner/cas-1/0"),
                condition: Some(eq_ver("v1")),
            }
            .into(),
        ],
    })?;
    let committed = tables
        .get_item(&GetItemReq {
            table_id,
            key: key_for("volume/cas-1"),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?
        .item
        .unwrap();
    assert_eq!(
        committed.get("version"),
        Some(&AttributeValue::S("v2".into()))
    );
    assert!(
        tables
            .get_item(&GetItemReq {
                table_id,
                key: key_for("published-owner/cas-1/0"),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item
            .is_none()
    );
    Ok(())
}
