//! Real multi-node TCP/mTLS end-to-end, SIGKILL catch-up, Tier 1 fault-injection,
//! Tier 2 `RS(2,1)` / `LRC(12,2,2)` repair, auto-seal, and orphan GC durability tests.
#![allow(clippy::disallowed_methods)]

use super::{ProcessGuard, bind_ephemeral_listeners, gid, make_target, rid, sign_leaf};
use contracts::{
    agent::AgentAdmin,
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    replication::{
        AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId,
        ReplicaRole,
    },
    routing::{OwnerEpoch, ShardId},
    slab::{SlabId, SlabPort, SlabShardIo},
};
use gamja_agent::{AgentConfig, AgentNode};
use model::{DatasetId, Error, ObjectCondition, Result};
use pki::{CaAuthority, PeerRole, now_secs};
use placement::PlacementPolicy;
use pool::{
    Pool,
    approval::{Owner, Runtime},
};
use replication::{
    ApprovalApplyPort, BlockTransport, CatchupLog, QuorumConfig, QuorumCoordinator, QuorumPeer,
    ReplState, ReplicaApplier, ReplicatedLog, ShardTransport, SlabConfig, SlabFabric,
    slab::SlabDescribePayload,
};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    AgentClient, BlockClient, ClientConfig, DirectPeerPool, ExtensionRbacPolicy, MultiplexServices,
    ReplicationClient, ServerConfig, ServerHandle, SlabAppendItem, SlabRpcExtension,
    SlabRpcHandler, bootstrap::write_pki_files_atomic, start_replication,
};
use volume::Limits;

const TOK: &str = "gamja-asymmetric-replication-test-token-32b";
const VOL_ID: VolumeId = VolumeId([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

fn pat(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8))
        .collect()
}
fn acc(writer: [u8; 16]) -> Access {
    let attachment = Attachment {
        generation: 1,
        writer,
    };
    Access {
        volume: VOL_ID,
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment,
    }
}
fn rf(group: ReplicaGroupId, term: u64, leader: u8, read_order: u64) -> ReadFenceRequest {
    ReadFenceRequest {
        group,
        term: AuthorityTerm(term),
        leader: rid(leader),
        read_order,
    }
}
fn put_u(rt: &Arc<Runtime>, ds: u64, k: &str, v: &[u8]) -> Result<()> {
    rt.user_objects()
        .put_object_bytes(DatasetId(ds), k, v, ObjectCondition::Missing, &[])?;
    Ok(())
}

pub(crate) fn open_shared_rt(image: &Path) -> Result<Arc<Runtime>> {
    let (dl, p) = (
        Instant::now() + Duration::from_secs(2),
        [image.to_path_buf()],
    );
    loop {
        match Owner::open_for_serving(&p, Limits::default()) {
            Ok(o) => return Ok(o.into_runtime()),
            Err(Error::Conflict(m)) if m.contains("already owned") && Instant::now() < dl => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}

pub(crate) struct QuorumTcpCluster {
    pub(crate) img_p: PathBuf,
    pub(crate) rt_p: Arc<Runtime>,
    pub(crate) rt_f1: Arc<Runtime>,
    pub(crate) rt_f2: Arc<Runtime>,
    pub(crate) st_p: Arc<ReplState>,
    pub(crate) coord: Arc<QuorumCoordinator>,
    pub(crate) srv_f1: Option<ServerHandle>,
    pub(crate) srv_f2: Option<ServerHandle>,
    pub(crate) cli_f1: Arc<ReplicationClient>,
    pub(crate) cli_f2: Arc<ReplicationClient>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}
impl QuorumTcpCluster {
    pub(crate) fn start(
        dir: &Path,
        grp: ReplicaGroupId,
        term: AuthorityTerm,
        tok: &str,
        cap: u64,
        fol: bool,
    ) -> Result<Self> {
        let (img_p, img_f1, img_f2) = (dir.join("p.img"), dir.join("f1.img"), dir.join("f2.img"));
        for p in [&img_p, &img_f1, &img_f2] {
            drop(Pool::create_image(p, cap, Limits::default())?);
        }
        let (rt_p, rt_f1, rt_f2) = (
            open_shared_rt(&img_p)?,
            open_shared_rt(&img_f1)?,
            open_shared_rt(&img_f2)?,
        );
        if fol {
            rt_f1.set_follower_mode();
            rt_f2.set_follower_mode();
        }
        let st_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
        let mk_srv = |id, rt: &Arc<Runtime>, tag| -> Result<ServerHandle> {
            let raw = rt.pool().raw_store();
            let cl = Arc::new(CatchupLog::open(dir.join(tag), raw.clone(), 4 << 20)?);
            let app = Arc::new(ReplicaApplier::new(
                grp,
                rid(id),
                rt.clone(),
                Arc::new(ReplState::new(raw)),
                cl,
            )?);
            start_replication(ServerConfig::loopback(0, tok), Some(app))
        };
        let (srv_f1, srv_f2) = (mk_srv(2, &rt_f1, "cl-f1")?, mk_srv(3, &rt_f2, "cl-f2")?);
        let mk_cli = |id, a| -> Result<Arc<ReplicationClient>> {
            let mut c = ClientConfig::new(a, tok);
            c.timeout = Duration::from_secs(2);
            Ok(Arc::new(ReplicationClient::with_config(rid(id), c)?))
        };
        let (cli_f1, cli_f2) = (mk_cli(2, srv_f1.address())?, mk_cli(3, srv_f2.address())?);
        let mut qcfg = QuorumConfig::new(grp, rid(1), term);
        qcfg.rpc_timeout = Duration::from_secs(2);
        let cl_p = Arc::new(CatchupLog::open(
            dir.join("cl-p"),
            rt_p.pool().raw_store(),
            4 << 20,
        )?);
        let peers = vec![
            QuorumPeer {
                replica: rid(2),
                node: "f1".into(),
                client: cli_f1.clone(),
            },
            QuorumPeer {
                replica: rid(3),
                node: "f2".into(),
                client: cli_f2.clone(),
            },
        ];
        let journal_p: Arc<dyn ApprovalApplyPort> = rt_p.clone();
        let log_p = ReplicatedLog::new(grp, rid(1), &journal_p, cl_p)?;
        let coord = QuorumCoordinator::new(qcfg, peers, st_p.clone(), log_p)?;
        rt_p.attach_quorum(coord.clone())?;
        let r = rt_p.clone();
        let worker = thread::spawn(move || -> Result<()> {
            while !r.is_closed_and_idle()? {
                match r.dispatch_batch(Duration::from_millis(10)) {
                    Ok(_) => {}
                    Err(Error::OutcomeUnknown(_)) => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });
        Ok(Self {
            img_p,
            rt_p,
            rt_f1,
            rt_f2,
            st_p,
            coord,
            srv_f1: Some(srv_f1),
            srv_f2: Some(srv_f2),
            cli_f1,
            cli_f2,
            worker: Some(worker),
        })
    }
    pub(crate) fn shutdown(mut self) -> Result<()> {
        let _ = self.rt_p.close_admission();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
        self.coord.shutdown();
        for s in [self.srv_f1.take(), self.srv_f2.take()]
            .into_iter()
            .flatten()
        {
            s.shutdown()?;
        }
        Ok(())
    }
}

pub(crate) struct CountingSlabHandler {
    inner: gamja_agent::runtime::SlabRpcService,
    reads: AtomicUsize,
}
impl CountingSlabHandler {
    pub(crate) fn new(inner: Arc<BlockTransport>) -> Arc<Self> {
        Arc::new(Self {
            inner: gamja_agent::runtime::SlabRpcService::new(inner),
            reads: AtomicUsize::new(0),
        })
    }
    pub(crate) fn reset(&self) {
        self.reads.store(0, Ordering::Release);
    }
    pub(crate) fn reads(&self) -> usize {
        self.reads.load(Ordering::Acquire)
    }
}
impl SlabShardIo for CountingSlabHandler {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        self.inner.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )
    }
    fn append_batch(&self, items: &[SlabAppendItem<'_>]) -> Result<Vec<u64>> {
        self.inner.append_batch(items)
    }
    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.reads.fetch_add(1, Ordering::AcqRel);
        self.inner
            .read_range(replica, slab_id, shard_index, offset, len)
    }
    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.inner
            .repair_range(replica, slab_id, shard_index, offset, data)
    }
    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.inner.delete_shard(replica, slab_id, shard_index)
    }
}

impl SlabRpcHandler for CountingSlabHandler {
    fn describe_slab(&self, replica: ReplicaId, slab_id: SlabId) -> Result<Vec<u8>> {
        self.inner.describe_slab(replica, slab_id)
    }
}

struct TcpSlabClientTransport {
    pool: Arc<DirectPeerPool>,
    addrs: HashMap<ReplicaId, SocketAddr>,
    timeout: Duration,
}
impl TcpSlabClientTransport {
    fn peer(&self, replica: ReplicaId) -> Result<SocketAddr> {
        self.addrs
            .get(&replica)
            .copied()
            .ok_or_else(|| Error::NotFound)
    }
}
impl SlabShardIo for TcpSlabClientTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let addr = self.peer(replica)?;
        self.pool.slab_client(addr, self.timeout)?.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )
    }
    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let addr = self.peer(replica)?;
        self.pool.slab_client(addr, self.timeout)?.read_range(
            replica,
            slab_id,
            shard_index,
            offset,
            len,
        )
    }
    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let addr = self.peer(replica)?;
        self.pool.slab_client(addr, self.timeout)?.repair_range(
            replica,
            slab_id,
            shard_index,
            offset,
            data,
        )
    }
    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        let addr = self.peer(replica)?;
        self.pool
            .slab_client(addr, self.timeout)?
            .delete_shard(replica, slab_id, shard_index)
    }
}

impl ShardTransport for TcpSlabClientTransport {
    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        let addr = self.peer(replica)?;
        let raw = self
            .pool
            .slab_client(addr, self.timeout)?
            .describe_slab(replica, slab_id)?;
        if raw.is_empty() {
            Ok(None)
        } else {
            Ok(Some(SlabDescribePayload::decode(&raw)?))
        }
    }
}

struct NodeFix {
    image: PathBuf,
    cfg_path: PathBuf,
    config: AgentConfig,
}

#[allow(clippy::too_many_arguments)]
fn prep_node(
    base: &Path,
    idx: usize,
    role: &str,
    bind: SocketAddr,
    writer: [u8; 16],
    peers: &[(usize, SocketAddr)],
    tls: Option<&Path>,
    cap: u64,
) -> NodeFix {
    let root = base.join(format!("node-{idx}"));
    fs::create_dir_all(&root).unwrap();
    let image = root.join("pool.img");
    {
        let blk = Pool::create_image(&image, cap, Limits::default())
            .unwrap()
            .offline_block_owner(ShardId(1));
        blk.create(VOL_ID, OwnerEpoch(1), (32 * SECTOR_BYTES) as u64)
            .unwrap();
        blk.grant(
            VOL_ID,
            OwnerEpoch(1),
            Attachment {
                generation: 1,
                writer,
            },
        )
        .unwrap();
    }
    let peers_toml: String = peers.iter().map(|&(pi, pa)| format!(
        "\n[[replication.peers]]\nreplica_id=\"{}\"\nnode=\"node-{pi}\"\nrack=\"rack-{pi}\"\naddress=\"{pa}\"\nquorum=true\n",
        rid(pi as u8).to_hex()
    )).collect();
    let tls_l = format!(
        "tls_dir={:?}\n",
        tls.unwrap_or_else(|| super::test_pki().tls_dir())
            .to_str()
            .unwrap()
    );
    let txt = format!(
        "node_id=\"node-{idx}\"\nrack=\"rack-{idx}\"\nreplica_id=\"{}\"\ndevices=[{:?}]\nrpc_bind=\"{bind}\"\nheartbeat_interval_ms=5000\nmax_blocking_workers=4\nallow_console_admin=true\nbuckets_enabled=false\nshares_enabled=false\n{tls_l}[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[block]\nshard=1\n[replication]\nreplica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"{role}\"\nterm=1\ncatchup_directory={:?}\nmax_catchup_bytes={}\nrpc_timeout_ms=2500\n[replication.reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=true\n{peers_toml}",
        rid(idx as u8).to_hex(),
        image.to_str().unwrap(),
        rid(idx as u8).to_hex(),
        gid(1).to_hex(),
        root.join("catchup").to_str().unwrap(),
        64u64 << 20
    );
    let mut config: AgentConfig = toml::from_str(&txt).unwrap();
    config.network.metrics_bind = None;
    let cfg_path = root.join("agent.toml");
    fs::write(&cfg_path, &txt).unwrap();
    NodeFix {
        image,
        cfg_path,
        config,
    }
}

pub(crate) fn flip_shard_byte(path: &Path, off: u64) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut b = [0u8; 1];
    f.seek(SeekFrom::Start(off)).unwrap();
    f.read_exact(&mut b).unwrap();
    b[0] ^= 0xa5;
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&b).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn three_node_daemon_mtls_quorum_sigkill_catchup_rs_bitrot_heal_and_auth() {
    let dir = tempfile::tempdir().unwrap();
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("repl-test-ca", now).unwrap();
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let ndirs: Vec<_> = (1..=3usize)
        .map(|i| {
            let (c, k) = sign_leaf(
                &ca,
                now,
                i as u64 + 1,
                PeerRole::Agent,
                &format!("node-{i}"),
            )
            .unwrap();
            let d = dir.path().join(format!("pki-{i}"));
            write_pki_files_atomic(&d, &ca_pem, &c, &k).unwrap();
            d
        })
        .collect();
    let (ag_c, ag_k) = sign_leaf(&ca, now, 10, PeerRole::Agent, "peer-probe").unwrap();
    let (adm_c, adm_k) = sign_leaf(&ca, now, 11, PeerRole::CliAdmin, "cli-adm").unwrap();
    let (csi_c, csi_k) = sign_leaf(&ca, now, 12, PeerRole::CsiNode, "csi-1").unwrap();
    let csi_w = pki::peer_writer_identity(&csi_c).unwrap();
    let (_, bad_ca) = CaAuthority::generate("untrusted", now).unwrap();
    let (rog_c, rog_k) = sign_leaf(&bad_ca, now, 20, PeerRole::Agent, "rogue").unwrap();

    let l1 = bind_ephemeral_listeners(1).pop().unwrap();
    let a0 = l1.addr();
    let ephemeral = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let placeholder_peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let tls_adm = (ca_pem.as_slice(), adm_c.as_slice(), adm_k.as_slice());

    // Start follower daemons on `:0` first and discover their live OS-bound addresses
    // before wiring the primary, eliminating any drop-then-rebind TOCTOU window on
    // startup or SIGKILL restart.
    let n3 = prep_node(
        dir.path(),
        3,
        "follower",
        ephemeral,
        csi_w,
        &[(1, a0), (2, placeholder_peer)],
        Some(&ndirs[2]),
        64 << 20,
    );
    let mut p3 = ProcessGuard::spawn(&n3.cfg_path);
    let a2 = p3.wait_ready_ephemeral(tls_adm);

    let n2 = prep_node(
        dir.path(),
        2,
        "follower",
        ephemeral,
        csi_w,
        &[(1, a0), (3, a2)],
        Some(&ndirs[1]),
        64 << 20,
    );
    let mut p2 = ProcessGuard::spawn(&n2.cfg_path);
    let a1 = p2.wait_ready_ephemeral(tls_adm);

    let n1 = prep_node(
        dir.path(),
        1,
        "primary",
        a0,
        csi_w,
        &[(2, a1), (3, a2)],
        Some(&ndirs[0]),
        64 << 20,
    );
    let ns = [n1, n2, n3];
    let a = [a0, a1, a2];
    let primary = AgentNode::start_with_listener(ns[0].config.clone(), l1).unwrap();

    let mk_adm =
        |addr| AgentClient::with_tls(ClientConfig::mtls(addr), &ca_pem, &adm_c, &adm_k).unwrap();
    let adm1 = mk_adm(a[0]);
    let st1 = adm1.replication_status().unwrap().unwrap();
    assert!(
        st1.role == ReplicaRole::Primary
            && st1.term == AuthorityTerm(1)
            && !st1.fenced
            && st1.peers.len() == 2
    );

    let access = acc(csi_w);
    let cli = BlockClient::with_tls(ClientConfig::mtls(a[0]), &ca_pem, &csi_c, &csi_k).unwrap();
    let (pa, pb) = (pat(8 * SECTOR_BYTES, 0x11), pat(8 * SECTOR_BYTES, 0x42));
    cli.write(access, 0, &pa).unwrap();
    cli.flush(access).unwrap();
    let oa = adm1.replication_status().unwrap().unwrap().committed_order;
    assert!(oa >= 1);

    let slab_payload = pat(60 * 1024, 0x73);
    let slab_ptr = primary.slab_fabric().put(&slab_payload).unwrap();
    let slab_id = primary.slab_fabric().seal_active_slab().unwrap();
    let stripes = primary.slab_fabric().directory().slab_stripes(slab_id);
    assert_eq!(stripes.len(), 1);
    let (s2_pos, s2_idx) = stripes[0]
        .location
        .shards
        .iter()
        .enumerate()
        .find_map(|(i, s)| (ReplicaId(s.replica) == rid(2)).then_some((i, s.index)))
        .unwrap();
    let node2_slot_off = {
        let mut sb_buf = [0u8; volume::PAGE_BYTES];
        let mut f = fs::File::open(&ns[1].image).unwrap();
        f.read_exact(&mut sb_buf).unwrap();
        volume::block_container::BlockSuperblock::decode(&sb_buf)
            .unwrap()
            .slab_region
            .offset
    };
    let _ = s2_idx;
    flip_shard_byte(
        &ns[1].image,
        node2_slot_off + stripes[0].shard_disk_offsets[s2_pos].unwrap() + 17,
    );
    let h = adm1.trigger_reconcile().unwrap();
    assert!(
        (
            h.stripes_scanned,
            h.stripes_repaired,
            h.corrupt_shards_healed
        ) == (1, 1, 1)
            && h.brake_triggered.is_none()
    );
    let ok = adm1.trigger_reconcile().unwrap();
    assert!(
        (ok.stripes_healthy, ok.stripes_degraded, ok.shards_repaired) == (1, 0, 0)
            && mk_adm(a[1]).trigger_reconcile().is_err()
    );
    assert_eq!(
        primary
            .slab_fabric()
            .get_extent_bypass_cache(&slab_ptr)
            .unwrap()
            .as_ref(),
        slab_payload.as_slice()
    );

    assert!(
        ReplicationClient::with_tls(rid(1), ClientConfig::mtls(a[0]), &ca_pem, &rog_c, &rog_k)
            .unwrap()
            .read_fence(rf(gid(1), 1, 1, 1))
            .is_err()
    );
    assert!(matches!(
        ReplicationClient::with_tls(rid(1), ClientConfig::mtls(a[0]), &ca_pem, &ag_c, &ag_k)
            .unwrap()
            .read_fence(rf(gid(1), 1, 1, 1))
            .unwrap(),
        ReadFenceReply::Confirmed {
            term: AuthorityTerm(1),
            ..
        }
    ));

    let oa = adm1.replication_status().unwrap().unwrap().committed_order;
    p3.kill_and_wait();
    cli.write(access, (8 * SECTOR_BYTES) as u64, &pb).unwrap();
    cli.flush(access).unwrap();
    let ob = adm1.replication_status().unwrap().unwrap().committed_order;
    assert!(ob > oa);
    let mut p3 = ProcessGuard::spawn(&ns[2].cfg_path);
    let a2_restarted = p3.wait_ready_ephemeral(tls_adm);
    assert_eq!(
        mk_adm(a2_restarted)
            .replication_status()
            .unwrap()
            .unwrap()
            .applied_order,
        ob
    );

    drop(cli);
    primary.shutdown().unwrap();
    p2.terminate_and_wait();
    p3.terminate_and_wait();

    let exp = [pa, pb].concat();
    for f in &ns {
        let owner = pool::approval::Owner::open_for_serving(
            std::slice::from_ref(&f.image),
            Limits::default(),
        )
        .unwrap();
        let mut got = vec![0u8; exp.len()];
        owner
            .block_owner(ShardId(1))
            .read(access, 0, &mut got)
            .unwrap();
        assert_eq!(got, exp);
        assert!(
            !owner
                .raw_store()
                .block_container()
                .slab_region()
                .list_shards()
                .is_empty()
        );
    }
}

#[test]
fn tier1_quorum_fault_injection_and_tier2_lrc_12_2_2_over_tcp() -> Result<()> {
    // 1. Real TCP 2-down fail-closed + ReadFence higher-term durable step-down.
    {
        let dir = tempfile::tempdir()?;
        let mut c =
            QuorumTcpCluster::start(dir.path(), gid(2), AuthorityTerm(1), TOK, 64 << 20, false)?;
        put_u(&c.rt_p, 21, "k1", b"alpha")?;
        // Success requires a durable quorum at return. Both peer workers still receive the batch.
        assert_eq!(c.rt_p.last_order(), 1);
        let follower_orders = || (c.rt_f1.last_order(), c.rt_f2.last_order());
        let mut orders = follower_orders();
        assert!(
            orders.0 == 1 || orders.1 == 1,
            "write returned without a durable follower: {orders:?}"
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        while orders != (1, 1) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
            orders = follower_orders();
        }
        assert_eq!(orders, (1, 1), "healthy followers did not reach order 1");
        c.srv_f2.take().unwrap().shutdown()?;
        put_u(&c.rt_p, 21, "k2", b"beta")?;
        assert_eq!((c.rt_p.last_order(), c.rt_f1.last_order()), (2, 2));
        c.srv_f1.take().unwrap().shutdown()?;
        let (vis, ord) = (c.rt_p.visible_sequences(), c.rt_p.last_order());
        assert!(matches!(
            put_u(&c.rt_p, 21, "k3", b"gamma"),
            Err(Error::OutcomeUnknown(_))
        ));
        // The failed approval stays a durable, invisible log entry of the fenced journal.
        assert!(
            c.rt_p.visible_sequences() == vis
                && c.rt_p.last_order() == ord + 1
                && c.rt_p.require_healthy().is_err()
        );
        c.shutdown()?;
    }
    {
        let dir = tempfile::tempdir()?;
        let grp = gid(3);
        let c = QuorumTcpCluster::start(dir.path(), grp, AuthorityTerm(2), TOK, 64 << 20, false)?;
        put_u(&c.rt_p, 22, "ok", b"ok")?;
        c.rt_p.read_fence()?;
        for cli in [&c.cli_f1, &c.cli_f2] {
            assert!(matches!(
                cli.read_fence(rf(grp, 3, 4, 1))?,
                ReadFenceReply::Confirmed {
                    term: AuthorityTerm(3),
                    ..
                }
            ));
        }
        assert!(
            matches!(c.rt_p.read_fence(), Err(Error::Conflict(_)))
                && c.coord.is_stepped_down()
                && c.coord.current_term() == AuthorityTerm(3)
        );
        assert!(matches!(
            put_u(&c.rt_p, 22, "no", b"no"),
            Err(Error::Conflict(_))
        ));
        let (img_p, st_p) = (c.img_p.clone(), c.st_p.clone());
        c.shutdown()?;
        assert_eq!(st_p.load_meta()?.unwrap().current_term, AuthorityTerm(3));
        drop(st_p);
        let rt2 = open_shared_rt(&img_p)?;
        let raw = rt2.pool().raw_store();
        let cl2 = Arc::new(CatchupLog::open(
            dir.path().join("cl-p"),
            raw.clone(),
            4 << 20,
        )?);
        let q = QuorumConfig::new(grp, rid(1), AuthorityTerm(2));
        let journal2: Arc<dyn ApprovalApplyPort> = rt2.clone();
        let log2 = ReplicatedLog::new(grp, rid(1), &journal2, cl2)?;
        assert!(matches!(
            QuorumCoordinator::new(q, vec![], Arc::new(ReplState::new(raw)), log2),
            Err(Error::Conflict(_))
        ));
    }
    // 2. Real TCP mTLS Tier 2 LRC(12,2,2) seal + exact k/l=6 local XOR repair + 3-shard degraded read.
    {
        let dir = tempfile::tempdir()?;
        let now = now_secs();
        let (_, lrc_ca) = CaAuthority::generate("lrc-test-ca", now)?;
        let lrc_ca_pem = lrc_ca.cert_pem().as_bytes().to_vec();
        let (lrc_cert, lrc_key) = sign_leaf(&lrc_ca, now, 2, PeerRole::Agent, "lrc-agent")?;
        let (mut blks, mut cs, mut ss, mut ts, mut addrs) =
            (vec![], vec![], vec![], vec![], HashMap::new());
        let open_disk = |b: &BlockTransport, i: u8| {
            b.open_or_format_disk(
                rid(i),
                dir.path().join(format!("s-{i:02}.img")),
                volume::block_container::MIN_CONTAINER_CAPACITY,
                format!("s-{i:02}"),
            )
        };
        for i in 1..=16u8 {
            let l = Arc::new(BlockTransport::new());
            open_disk(&l, i)?;
            let c = CountingSlabHandler::new(Arc::clone(&l));
            blks.push(l);
            let s = transport::start_multiplex_tls(
                ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
                MultiplexServices::builder()
                    .with_extension(
                        &SlabRpcExtension::new(Arc::clone(&c) as Arc<dyn SlabRpcHandler>)
                            .with_rbac(ExtensionRbacPolicy::AnyAuthenticatedPeer),
                    )?
                    .build(),
                &lrc_cert,
                &lrc_key,
                &lrc_ca_pem,
            )?;
            addrs.insert(rid(i), s.address());
            ts.push(make_target(i, 4));
            cs.push(c);
            ss.push(Some(s));
        }
        let pool = Arc::new(DirectPeerPool::new_mtls(&lrc_ca_pem, &lrc_cert, &lrc_key)?);
        let transport = Arc::new(TcpSlabClientTransport {
            pool: Arc::clone(&pool),
            addrs,
            timeout: Duration::from_secs(5),
        });
        let mut cfg = SlabConfig::new(ts);
        cfg.fault_tolerance = 1;
        cfg.cache_budget_bytes = 0;
        cfg.placement_policy.store(Arc::new(PlacementPolicy {
            erasure_policy: contracts::replication::ErasurePolicy::Manual(
                contracts::replication::ErasureScheme::LRC_12_2_2,
            ),
            ..PlacementPolicy::default()
        }));
        let fabric = SlabFabric::new(cfg, transport)?;
        // 12 incompressible 4 KiB chunks pack into 1 LRC(12,2,2) stripe (`shard_bytes == 4096`),
        // so `ptrs[0]` lives wholly in Shard 0 and triggers exact k/l=6 local XOR repair.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let data: Vec<u8> = (0..(12 * 4096))
            .map(|_| {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                (x >> 56) as u8
            })
            .collect();
        let ptrs = fabric.put_aligned(&data, 4096)?;
        let slab_id = fabric.seal_active_slab()?;
        let stripes = fabric.directory().slab_stripes(slab_id);
        assert_eq!(stripes.len(), 1);
        let loc = &stripes[0].location;
        let s0 = (loc.shards[0].replica[15] - 1) as usize;
        ss[s0].take().unwrap().shutdown()?;
        cs.iter().for_each(|c| c.reset());
        let got0 = fabric.get_extent_bypass_cache(&ptrs[0])?;
        assert_eq!(got0.as_ref(), &data[..4096]);
        assert_eq!(cs.iter().map(|c| c.reads()).sum::<usize>(), 6);
        for s in [6, 14] {
            let idx = (loc.shards[s].replica[15] - 1) as usize;
            if let Some(srv) = ss[idx].take() {
                srv.shutdown()?;
            }
        }
        let mut recovered = Vec::with_capacity(data.len());
        for p in &ptrs {
            recovered.extend_from_slice(&fabric.get_extent_bypass_cache(p)?);
        }
        assert_eq!(recovered, data);
        // 3. Canonical SlabAppendItem roundtrip through PeerTransport and SlabRpcService.
        use std::any::TypeId;
        assert_eq!(
            TypeId::of::<replication::ShardAppendItem<'static>>(),
            TypeId::of::<contracts::slab::SlabAppendItem<'static>>()
        );
        assert_eq!(
            TypeId::of::<SlabAppendItem<'static>>(),
            TypeId::of::<contracts::slab::SlabAppendItem<'static>>()
        );
        let mut live = (0..16).filter(|&i| ss[i].is_some());
        let (li, ri) = (live.next().unwrap(), live.next().unwrap());
        let (lr, rr) = (rid(li as u8 + 1), rid(ri as u8 + 1));
        let peer = gamja_agent::runtime::PeerTransport::from_backend(
            Arc::new(gamja_agent::runtime::LocalSlabBackend::from_block(
                Arc::clone(&blks[li]),
            )),
            HashMap::from([(rr, ss[ri].as_ref().unwrap().address())]),
            pool,
            Duration::from_secs(5),
        );
        let (sid, seg, sh) = (SlabId(7), b"seg-hdr", b"str-hdr");
        let it = |r, idx, s, d| SlabAppendItem {
            replica: r,
            slab_id: sid,
            shard_index: idx,
            segment_header: s,
            stripe_header: sh,
            data: d,
        };
        assert!(peer.append_batch(&[])?.is_empty());
        let rem = peer.append_batch(&[it(rr, 0, seg, b"p0"), it(rr, 0, seg, b"p1")])?;
        for (off, want) in rem.iter().zip([b"p0", b"p1"]) {
            assert_eq!(peer.read_range(rr, sid, 0, *off, want.len())?, want);
        }
        let mix = peer.append_batch(&[
            it(lr, 0, seg, b"p0"),
            it(rr, 1, seg, b"p1"),
            it(lr, 1, seg, b"p2"),
        ])?;
        assert_eq!((rem.len(), mix.len()), (2, 3));
        assert!(matches!(
            peer.append_batch(&[it(lr, 2, seg, b"p0"), it(rid(99), 0, seg, b"p1")]),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(matches!(
            peer.append_batch(&[it(rr, 2, &[0u8; 4097], b"p0")]),
            Err(Error::InvalidArgument(_))
        ));
        // Trait-object dispatch: default append_batch ordering + first-error stop,
        // optimized override preservation through SlabRpcService, and describe_slab encoding.
        struct DefaultBatchIo(AtomicUsize);
        impl SlabShardIo for DefaultBatchIo {
            fn append_stripe(
                &self,
                _: ReplicaId,
                _: SlabId,
                idx: u8,
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<u64> {
                self.0.fetch_add(1, Ordering::AcqRel);
                if idx == 1 {
                    return Err(Error::InvalidArgument("stop".into()));
                }
                Ok(u64::from(idx) * 10)
            }
            fn read_range(
                &self,
                _: ReplicaId,
                _: SlabId,
                _: u8,
                _: u64,
                _: usize,
            ) -> Result<Vec<u8>> {
                Ok(vec![])
            }
            fn repair_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: &[u8]) -> Result<()> {
                Ok(())
            }
            fn delete_shard(&self, _: ReplicaId, _: SlabId, _: u8) -> Result<()> {
                Ok(())
            }
        }
        let def = DefaultBatchIo(AtomicUsize::new(0));
        let def_io: &dyn SlabShardIo = &def;
        assert_eq!(
            def_io.append_batch(&[it(lr, 0, seg, b"a"), it(lr, 2, seg, b"b")])?,
            vec![0, 20]
        );
        def.0.store(0, Ordering::Release);
        assert!(matches!(
            def_io.append_batch(&[
                it(lr, 0, seg, b"a"),
                it(lr, 1, seg, b"b"),
                it(lr, 2, seg, b"c"),
            ]),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(def.0.load(Ordering::Acquire), 2);
        struct BatchOverrideIo {
            batches: AtomicUsize,
            stripes: AtomicUsize,
            desc: Option<SlabDescribePayload>,
        }
        impl SlabShardIo for BatchOverrideIo {
            fn append_stripe(
                &self,
                _: ReplicaId,
                _: SlabId,
                _: u8,
                _: &[u8],
                _: &[u8],
                _: &[u8],
            ) -> Result<u64> {
                self.stripes.fetch_add(1, Ordering::AcqRel);
                Ok(0)
            }
            fn append_batch(&self, items: &[SlabAppendItem<'_>]) -> Result<Vec<u64>> {
                self.batches.fetch_add(1, Ordering::AcqRel);
                Ok((0..items.len() as u64).collect())
            }
            fn read_range(
                &self,
                _: ReplicaId,
                _: SlabId,
                _: u8,
                _: u64,
                _: usize,
            ) -> Result<Vec<u8>> {
                Ok(vec![42])
            }
            fn repair_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: &[u8]) -> Result<()> {
                Ok(())
            }
            fn delete_shard(&self, _: ReplicaId, _: SlabId, _: u8) -> Result<()> {
                Ok(())
            }
        }
        impl ShardTransport for BatchOverrideIo {
            fn describe_slab(
                &self,
                _: ReplicaId,
                _: SlabId,
            ) -> Result<Option<SlabDescribePayload>> {
                Ok(self.desc.clone())
            }
        }
        let sample_desc = SlabDescribePayload {
            location: (**loc).clone(),
            stripes: vec![],
        };
        let ov_none = Arc::new(BatchOverrideIo {
            batches: AtomicUsize::new(0),
            stripes: AtomicUsize::new(0),
            desc: None,
        });
        let svc_none = gamja_agent::runtime::SlabRpcService::new(
            Arc::clone(&ov_none) as Arc<dyn ShardTransport>
        );
        let rpc_none: &dyn SlabRpcHandler = &svc_none;
        let rpc_io: &dyn SlabShardIo = rpc_none;
        assert_eq!(
            rpc_io.append_batch(&[it(lr, 0, seg, b"a"), it(lr, 1, seg, b"b")])?,
            vec![0, 1]
        );
        assert_eq!(
            (
                ov_none.batches.load(Ordering::Acquire),
                ov_none.stripes.load(Ordering::Acquire)
            ),
            (1, 0)
        );
        assert!(rpc_none.describe_slab(lr, sid)?.is_empty());
        let ov_some = Arc::new(BatchOverrideIo {
            batches: AtomicUsize::new(0),
            stripes: AtomicUsize::new(0),
            desc: Some(sample_desc.clone()),
        });
        let svc_some =
            gamja_agent::runtime::SlabRpcService::new(ov_some as Arc<dyn ShardTransport>);
        assert_eq!(svc_some.describe_slab(lr, sid)?, sample_desc.encode()?);
        let peer_io: &dyn SlabShardIo = &peer;
        peer_io.repair_range(rr, sid, 0, rem[0], b"q0")?;
        assert_eq!(peer_io.read_range(rr, sid, 0, rem[0], 2)?, b"q0");
        assert!(peer.describe_slab(rr, SlabId(9999))?.is_none());
        peer_io.delete_shard(rr, sid, 1)?;
        assert!(blks[li].fence_disk(lr, "test-fence"));
        assert!(matches!(
            peer.append_batch(&[it(lr, 0, seg, b"p0")]),
            Err(Error::Conflict(_))
        ));
        for s in ss.into_iter().flatten() {
            s.shutdown()?;
        }
        drop((peer, blks, cs));
        let reopened = BlockTransport::new();
        for i in [li as u8 + 1, ri as u8 + 1] {
            open_disk(&reopened, i)?;
        }
        for (r, idx, off, want) in [
            (lr, 0, mix[0], b"p0".as_slice()),
            (lr, 1, mix[2], b"p2"),
            (rr, 0, rem[0], b"q0"),
            (rr, 0, rem[1], b"p1"),
        ] {
            assert_eq!(reopened.read_range(r, sid, idx, off, want.len())?, want);
        }
    }
    Ok(())
}
