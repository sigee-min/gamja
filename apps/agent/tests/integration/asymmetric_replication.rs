//! Real multi-node TCP/mTLS end-to-end, SIGKILL catch-up, Tier 1 fault-injection,
//! Tier 2 `RS(2,1)` / `LRC(12,2,2)` repair, auto-seal, and orphan GC durability tests.
#![allow(clippy::disallowed_methods)]

use super::{
    ProcessGuard, bind_ephemeral_listeners, env_cfg, gid, http_get, make_target, rid, sign_leaf,
};
use contracts::{
    agent::{AgentAdmin, SealSegmentRequest},
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    replication::{
        AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId,
        ReplicaRole,
    },
    routing::{OwnerEpoch, ShardId},
    slab::{SlabId, SlabPort},
};
use gamja_agent::{AgentConfig, AgentNode, config::EcSettings};
use model::{DatasetId, Error, ObjectCondition, Result};
use pki::{CaAuthority, PeerRole, now_secs};
use placement::PlacementPolicy;
use pool::{
    Pool,
    approval::{Owner, Runtime},
};
use replication::{
    ApprovalApplyPort, BlockTransport, CatchupLog, QuorumConfig, QuorumCoordinator, QuorumPeer,
    ReplState, ReplicaApplier, ReplicatedLog, ShardAppendItem, ShardTransport, SlabConfig,
    SlabFabric,
    slab::{ErasureProfile, SlabDescribePayload},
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
const WRITER_ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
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
    pub(crate) img_f1: PathBuf,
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
            img_f1,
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
    inner: Arc<BlockTransport>,
    reads: AtomicUsize,
}
impl CountingSlabHandler {
    pub(crate) fn new(inner: Arc<BlockTransport>) -> Arc<Self> {
        Arc::new(Self {
            inner,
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
impl SlabRpcHandler for CountingSlabHandler {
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
        let local: Vec<ShardAppendItem<'_>> = items
            .iter()
            .map(|i| ShardAppendItem {
                replica: i.replica,
                slab_id: i.slab_id,
                shard_index: i.shard_index,
                segment_header: i.segment_header,
                stripe_header: i.stripe_header,
                data: i.data,
            })
            .collect();
        self.inner.append_batch(&local)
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
    fn describe_slab(&self, replica: ReplicaId, slab_id: SlabId) -> Result<Vec<u8>> {
        match self.inner.describe_slab(replica, slab_id)? {
            Some(payload) => payload.encode(),
            None => Ok(Vec::new()),
        }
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
impl ShardTransport for TcpSlabClientTransport {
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
            .offline_block_owner(
                ShardId(1),
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            );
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
            .block_owner(
                ShardId(1),
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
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
        let (mut cs, mut ss, mut ts, mut addrs) = (vec![], vec![], vec![], HashMap::new());
        for i in 1..=16u8 {
            let l = Arc::new(BlockTransport::new());
            l.open_or_format_disk(
                rid(i),
                dir.path().join(format!("s-{i:02}.img")),
                volume::block_container::MIN_CONTAINER_CAPACITY,
                format!("s-{i:02}"),
            )?;
            let c = CountingSlabHandler::new(l);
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
        let transport = Arc::new(TcpSlabClientTransport {
            pool: Arc::new(DirectPeerPool::new_mtls(&lrc_ca_pem, &lrc_cert, &lrc_key)?),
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
        for s in ss.into_iter().flatten() {
            s.shutdown()?;
        }
    }
    Ok(())
}

#[test]
fn tier2_auto_seal_orphan_gc_real_tcp_and_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let pimg = dir.path().join("env.img");
    drop(Pool::create_image(&pimg, 64 << 20, Limits::default()).unwrap());
    let ps = pimg.to_string_lossy().into_owned();
    let e = env_cfg(&[
        ("GAMJA_NODE_ID", "agent-ec"),
        ("GAMJA_DEVICES", &ps),
        ("GAMJA_TLS_DIR", super::test_pki().tls_dir_str()),
        ("GAMJA_EC_AUTO_SEAL_ENABLED", "true"),
        ("GAMJA_EC_AUTO_SEAL_INTERVAL_SECS", "45"),
        ("GAMJA_EC_ORPHAN_GRACE_SECS", "180"),
        ("GAMJA_EC_ORPHAN_SCRUB_INTERVAL_SECS", "90"),
    ])
    .unwrap()
    .ec;
    assert_eq!(
        (
            e.auto_seal_enabled,
            e.auto_seal_interval_secs,
            e.orphan_grace_secs,
            e.orphan_scrub_interval_secs
        ),
        (true, 45, 180, 90)
    );
    assert!(
        env_cfg(&[
            ("GAMJA_DEVICES", &ps),
            ("GAMJA_TLS_DIR", super::test_pki().tls_dir_str()),
            ("GAMJA_EC_AUTO_SEAL_INTERVAL_SECS", "99999")
        ])
        .is_err()
    );

    let listeners = bind_ephemeral_listeners(4);
    let a: Vec<SocketAddr> = listeners
        .iter()
        .map(transport::PreboundListener::addr)
        .collect();
    let ec_cfg = EcSettings {
        auto_seal_enabled: true,
        auto_seal_interval_secs: 60,
        orphan_grace_secs: 1,
        orphan_scrub_interval_secs: 60,
    };
    let psets: [&[(usize, SocketAddr)]; 4] = [
        &[(2, a[1]), (3, a[2]), (4, a[3])],
        &[(1, a[0]), (3, a[2])],
        &[(1, a[0]), (2, a[1])],
        &[(1, a[0])],
    ];
    let fixes: Vec<_> = (0..4)
        .map(|i| {
            let mut f = prep_node(
                dir.path(),
                i + 1,
                if i == 0 { "primary" } else { "follower" },
                a[i],
                WRITER_ID,
                psets[i],
                None,
                320 << 20,
            );
            f.config.ec = ec_cfg;
            if i == 0 {
                f.config.replication.as_mut().unwrap().peers[2].quorum = false;
                f.config.network.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
                f.config.datasets.buckets_enabled = true;
            }
            f
        })
        .collect();
    let mut listener_iter = listeners.into_iter();
    let l0 = listener_iter.next().unwrap();
    let mut fols: Vec<_> = (1..4)
        .zip(listener_iter)
        .map(|(i, l)| Some(AgentNode::start_with_listener(fixes[i].config.clone(), l).unwrap()))
        .collect();
    let primary = AgentNode::start_with_listener(fixes[0].config.clone(), l0).unwrap();
    let maddr = primary.metrics_addr().unwrap();

    let exp = pat(60 * 1024, 0x6d);
    let ptr = primary.slab_fabric().put(&exp).unwrap();

    let adm = super::test_pki().admin(a[0]).unwrap();
    let sreq = |dry_run| SealSegmentRequest {
        segment: None,
        scheme: None,
        dry_run,
    };
    assert_eq!(adm.seal_segment(sreq(true)).unwrap().segments_sealed, 0);
    let s1 = adm.seal_segment(sreq(false)).unwrap();
    assert_eq!(
        (
            s1.segments_sealed,
            adm.seal_segment(sreq(false)).unwrap().segments_sealed
        ),
        (1, 0)
    );
    assert!(s1.bytes_sealed > 0);

    let slab_id = ptr.slab_id;
    let stripes1 = primary.slab_fabric().directory().slab_stripes(slab_id);
    assert_eq!(stripes1.len(), 1);
    let vp = stripes1[0]
        .location
        .shards
        .iter()
        .find(|p| ReplicaId(p.replica) != rid(1))
        .unwrap()
        .clone();

    // Write an unreferenced orphan slab segment directly onto primary's BlockTransport.
    let orphan_slab = SlabId(0xdead_beef_0000_0001);
    let obytes = pat(64 * 1024, 0xaa);
    let mut oloc = (*stripes1[0].location).clone();
    oloc.slab_id = orphan_slab;
    oloc.primary_replica = rid(1).0;
    oloc.primary_node = "node-1".into();
    oloc.shards.truncate(1);
    oloc.shards[0].replica = rid(1).0;
    oloc.shards[0].node = "node-1".into();
    oloc.shards[0].index = 0;
    let oseg_hdr =
        SlabFabric::encode_segment_header(orphan_slab, 0, ErasureProfile::Single, 1, &oloc)
            .unwrap();
    let oframe = SlabFabric::encode_stripe_frame(&stripes1[0]).unwrap();
    primary
        .local_backend()
        .block_transport()
        .append_stripe(rid(1), orphan_slab, 0, &oseg_hdr, &oframe, &obytes)
        .unwrap();

    let fidx = (vp.replica[15] - 2) as usize;
    let o_bytes = primary
        .microstore_router()
        .primary_shard()
        .raw_store()
        .block_container()
        .slab_region()
        .slot_written_bytes(orphan_slab.0, 0)
        .unwrap();
    let expected_reclaimed = u64::from(stripes1[0].header.shard_bytes) + o_bytes;

    fols[fidx].take().unwrap().shutdown().unwrap();
    assert_eq!(adm.trigger_reconcile().unwrap().shards_repaired, 1);
    let stripes2 = primary.slab_fabric().directory().slab_stripes(slab_id);
    assert!(stripes2[0].location.shards[usize::from(vp.index)].replica != vp.replica);
    fols[fidx] = Some(AgentNode::start(fixes[fidx + 1].config.clone()).unwrap());
    assert!(
        http_get(maddr, "/metrics")
            .unwrap()
            .1
            .contains("gamja_ec_orphan_pending_deletes 1")
    );

    thread::sleep(Duration::from_millis(1_150));
    let tick = primary.trigger_orphan_gc().unwrap();
    assert_eq!(
        (
            tick.pending_sweep.unwrap().deleted,
            tick.reverse_scrub.deleted_orphans
        ),
        (1, 1)
    );
    assert!(
        fols[fidx]
            .as_ref()
            .unwrap()
            .microstore_router()
            .primary_shard()
            .raw_store()
            .block_container()
            .slab_region()
            .slot_written_bytes(slab_id.0, vp.index)
            .is_none()
            && primary
                .microstore_router()
                .primary_shard()
                .raw_store()
                .block_container()
                .slab_region()
                .slot_written_bytes(orphan_slab.0, 0)
                .is_none()
    );
    assert_eq!(
        primary
            .slab_fabric()
            .get_extent_bypass_cache(&ptr)
            .unwrap()
            .as_ref(),
        exp.as_slice()
    );

    let prom = http_get(maddr, "/metrics").unwrap().1;
    for s in [
        "gamja_ec_auto_sealed_segments_total 1".into(),
        format!("gamja_ec_auto_sealed_bytes_total {}", s1.bytes_sealed),
        "gamja_ec_orphan_pending_deletes 0".into(),
        "gamja_ec_orphan_deleted_total 2".into(),
        format!(
            "gamja_ec_orphan_reclaimed_bytes_total {}",
            expected_reclaimed
        ),
    ] {
        assert!(prom.contains(&s), "missing {s}");
    }
    primary.shutdown().unwrap();
    for n in fols.into_iter().flatten() {
        n.shutdown().unwrap();
    }
}

#[test]
fn wave17b_agent_shares_single_node_wide_direct_peer_pool_and_zero_external_slab_files()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir)?;

    let mut cfg = super::base_cfg(&data_dir, false);
    cfg.storage.media_class = placement::MediaClass::Nvme;
    cfg.storage.nvme_shards_per_disk = 4;
    cfg.replication = Some(gamja_agent::config::ReplicationConfig {
        replica_id: rid(1),
        group_id: gid(17),
        role: gamja_agent::config::ReplicationRole::Primary,
        term: 1,
        catchup_directory: dir.path().join("repl-clog"),
        max_catchup_bytes: replication::DEFAULT_MAX_CATCHUP_BYTES,
        rpc_timeout_ms: 2_000,
        backing_devices: Vec::new(),
        peers: Vec::new(),
        reconcile: contracts::replication::ReconcilePolicy::default(),
    });

    let node = AgentNode::start(cfg)?;
    // 1. Single node-wide Arc<DirectPeerPool> SSOT shared across AgentNode, SlabPlane, and ReplicationCluster.
    let node_pool = node.peer_pool();
    let slab_pool = node.slab_peer_pool();
    let repl_pool = node
        .replication_cluster()
        .expect("replication enabled")
        .peer_pool()
        .expect("replication cluster attached to node peer_pool");
    assert!(Arc::ptr_eq(&node_pool, &slab_pool));
    assert!(Arc::ptr_eq(&node_pool, &repl_pool));

    // 2. All K=4 MicroStoreShards are deterministically registered on embedded BlockTransport.
    let router = node.microstore_router();
    let shards = router.shards();
    assert_eq!(shards.len(), 4);
    for shard in shards.iter() {
        assert!(
            node.local_backend().owns_replica(shard.replica_id),
            "expected local embedded BlockTransport to own shard {} replica",
            shard.shard_id
        );
    }

    // 3. Round-trip write/read on SlabFabric leaves 0 external `.slab` or `.wal` files on disk.
    let payload = vec![0x5Au8; 64 * 1024];
    let ptr = node.slab_fabric().put(&payload)?;
    assert_eq!(node.slab_fabric().get(&ptr)?.as_ref(), payload.as_slice());

    fn walk_no_external_slab_files(root: &Path) -> Result<()> {
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                walk_no_external_slab_files(&path)?;
            } else {
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                assert!(
                    !name.ends_with(".slab") && !name.ends_with(".wal"),
                    "unexpected external slab/WAL file on disk: {}",
                    path.display()
                );
            }
        }
        Ok(())
    }
    walk_no_external_slab_files(dir.path())?;
    node.shutdown()?;
    Ok(())
}
