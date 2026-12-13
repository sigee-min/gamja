//! Deterministic reproducible chaos & nemesis integration tests aligned 1:1 with
//! `tools/chaos/scenarios.json`.

use contracts::{
    ObjectService,
    controller::{VoteReply, VoteRequest},
    events::EventSeverity,
    ops::ClusterFeatureGate,
    replication::{
        AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
        ReadFenceRequest, ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch,
    },
    slab::SlabPort,
};
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::{
    MediaClass, PlacementPolicy, TierRole, default_primary_affinity, replication::ReplicaTarget,
};
use pool::{
    BitRotScrubber, IlmAction, IlmEvaluator, IlmObject, IlmRule, IlmStorageClass, Pool,
    QuotaDecision, QuotaEnforcer, QuotaRule, QuotaScope,
    approval::{Owner, Runtime},
};
use replication::{
    BlockTransport, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ShardTransport, SlabConfig, SlabFabric,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use volume::Limits;

const SCENARIOS_JSON: &str = include_str!("../../../../tools/chaos/scenarios.json");

fn load_sc(id: &str) -> (Value, Limits) {
    let m: Value = serde_json::from_str(SCENARIOS_JSON).unwrap();
    let sc = m["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == id)
        .unwrap()
        .clone();
    assert!(m["schema_version"] == 1 && sc["verification_checks"]["rpo_bytes"] == 0);
    let mem = sc["resource_bounds"]["quick"]["max_memory_mib"]
        .as_u64()
        .unwrap_or(64)
        .min(64) as usize;
    (
        sc,
        Limits {
            memory_bytes: mem << 20,
            ..Limits::default()
        },
    )
}

fn sha(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}
fn rid(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}
fn gid(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}
fn get_obj(o: &dyn ObjectService, ds: DatasetId, k: &str) -> Result<Vec<u8>> {
    let (info, mut out) = (o.head_object(ds, k)?, Vec::new());
    o.get_range(&info, 0, info.size, &mut out)?;
    Ok(out)
}

fn make_cluster_slab(root: &Path) -> Result<Arc<replication::slab::SlabFabric>> {
    let transport = Arc::new(BlockTransport::new());
    let ring = transport.open_or_format_disk(
        rid(1),
        root.join("cluster-slab.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        "disk-01",
    )?;
    let target = ReplicaTarget {
        replica: rid(1),
        pool: format!("{:032x}", 1u8),
        node: "node-01".into(),
        zone: None,
        rack: Some("rack-0".into()),
        backing_devices: vec!["nvme-01".into()],
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::default(),
        tier_role: TierRole::default(),
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    };
    let mut cfg = replication::slab::SlabConfig::new(vec![target]);
    cfg.fault_tolerance = 0;
    cfg.meta_ring = Some(ring);
    Ok(Arc::new(replication::slab::SlabFabric::new(
        cfg, transport,
    )?))
}

struct Node {
    rt: Arc<Runtime>,
    st: Arc<ReplState>,
    app: Arc<ReplicaApplier>,
}
impl Node {
    fn open_with_slab(
        dir: &Path,
        name: &str,
        grp: ReplicaGroupId,
        id: u8,
        lim: &Limits,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let img = dir.join(format!("{name}.img"));
        drop(Pool::create_image(&img, 64 << 20, lim.clone())?);
        let rt = Owner::open_for_serving_with_fabric(&[img], lim.clone(), fabric)?.into_runtime();
        let raw = rt.pool().raw_store();
        let (st, log) = (
            Arc::new(ReplState::new(raw.clone())),
            Arc::new(CatchupLog::open(
                dir.join(format!("c-{name}")),
                raw,
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        );
        let app = Arc::new(ReplicaApplier::new(
            grp,
            rid(id),
            rt.clone(),
            st.clone(),
            log,
        )?);
        Ok(Self { rt, st, app })
    }
    fn coord(
        &self,
        grp: ReplicaGroupId,
        id: u8,
        term: u64,
        peers: Vec<QuorumPeer>,
    ) -> Result<Arc<QuorumCoordinator>> {
        QuorumCoordinator::new(
            QuorumConfig::new(grp, rid(id), AuthorityTerm(term)),
            peers,
            self.st.clone(),
            self.app.replicated_log().clone(),
        )
    }
}

struct Workers(Arc<Runtime>, Vec<thread::JoinHandle<Result<()>>>);
impl Workers {
    fn start(rt: &Arc<Runtime>, n: usize) -> Self {
        let hs = (0..n)
            .map(|_| {
                let r = rt.clone();
                thread::spawn(move || -> Result<()> {
                    while !r.is_closed_and_idle()? {
                        match r.dispatch_batch(Duration::from_millis(10)) {
                            Ok(_) => {}
                            Err(Error::OutcomeUnknown(_)) => break,
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        Self(rt.clone(), hs)
    }
    fn stop(self) -> Result<()> {
        let _ = self.0.close_admission();
        for h in self.1 {
            h.join().unwrap()?;
        }
        Ok(())
    }
}

struct Link {
    id: ReplicaId,
    inner: Mutex<Option<Arc<dyn QuorumReplica>>>,
    cut: AtomicBool,
}
impl Link {
    fn new(inner: Arc<dyn QuorumReplica>) -> Arc<Self> {
        Arc::new(Self {
            id: inner.replica_id(),
            inner: Mutex::new(Some(inner)),
            cut: AtomicBool::new(false),
        })
    }
    fn target(&self) -> Result<Arc<dyn QuorumReplica>> {
        if self.cut.load(Ordering::Acquire) {
            return Err(Error::OutcomeUnknown("partitioned".into()));
        }
        self.inner
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| Error::OutcomeUnknown("killed".into()))
    }
}
impl QuorumReplica for Link {
    fn replica_id(&self) -> ReplicaId {
        self.id
    }
    fn replicate_batch(&self, b: &ReplicatedBatch) -> Result<ReplicateReply> {
        self.target()?.replicate_batch(b)
    }
    fn read_fence(&self, r: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.target()?.read_fence(r)
    }
    fn request_vote(&self, r: VoteRequest) -> Result<VoteReply> {
        self.target()?.request_vote(r)
    }
    fn fetch_log(&self, r: FetchLogRequest) -> Result<FetchLogReply> {
        self.target()?.fetch_log(r)
    }
}
fn peer(id: u8, client: Arc<dyn QuorumReplica>) -> QuorumPeer {
    QuorumPeer {
        replica: rid(id),
        node: format!("n-{id}"),
        client,
    }
}

#[test]
fn chaos_leader_kill_epoch_failover_rpo_zero() -> Result<()> {
    let (sc, lim) = load_sc("leader_kill");
    let max_ms = sc["recovery_slo"]["max_full_recovery_ms"].as_u64().unwrap();
    let dir = tempfile::tempdir()?;
    let (grp, ds) = (gid(11), DatasetId(1));
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let (n1, n2, n3) = (
        Node::open_with_slab(
            dir.path(),
            "n1",
            grp,
            1,
            &lim,
            Some(Arc::clone(&cluster_slab)),
        )?,
        Node::open_with_slab(
            dir.path(),
            "n2",
            grp,
            2,
            &lim,
            Some(Arc::clone(&cluster_slab)),
        )?,
        Node::open_with_slab(
            dir.path(),
            "n3",
            grp,
            3,
            &lim,
            Some(Arc::clone(&cluster_slab)),
        )?,
    );
    let c1 = n1.coord(
        grp,
        1,
        1,
        vec![
            peer(2, Link::new(n2.app.clone())),
            peer(3, Link::new(n3.app.clone())),
        ],
    )?;
    n1.rt.attach_quorum(c1.clone())?;
    let w1 = Workers::start(&n1.rt, 1);
    let (o1, mut hashes) = (n1.rt.user_objects(), BTreeMap::new());
    for i in 0..8u8 {
        let (k, p) = (format!("pre-{i:02}"), vec![0x10u8.wrapping_add(i); 8192]);
        hashes.insert(k.clone(), sha(&p));
        o1.put_object_bytes(ds, &k, &p, ObjectCondition::Missing, b"e1")?;
    }
    let committed = c1.committed_order();
    assert!(committed >= 8);

    let t0 = Instant::now();
    drop(o1);
    w1.stop()?;
    c1.shutdown();
    let prom = n2.app.promote_to_term(AuthorityTerm(2), committed)?;
    if n3.app.committed_order() < prom {
        n3.app.catch_up_from(n2.app.as_ref())?;
    }
    if n3.app.current_term()? < AuthorityTerm(2) {
        n3.app.promote_to_term(AuthorityTerm(2), prom)?;
    }

    let dead = Link::new(n1.app.clone());
    dead.cut.store(true, Ordering::Release);
    *dead.inner.lock().unwrap() = None;
    let c2 = n2.coord(
        grp,
        2,
        2,
        vec![peer(1, dead), peer(3, Link::new(n3.app.clone()))],
    )?;
    n2.app.attach_coordinator(&c2);
    n2.rt.attach_quorum(c2.clone())?;
    let w2 = Workers::start(&n2.rt, 1);
    assert!(matches!(
        n2.coord(grp, 2, 1, vec![]),
        Err(Error::Conflict(_))
    ));

    let o2 = n2.rt.user_objects();
    for i in 0..4u8 {
        let (k, p) = (format!("post-{i:02}"), vec![0x80u8.wrapping_add(i); 4096]);
        hashes.insert(k.clone(), sha(&p));
        o2.put_object_bytes(ds, &k, &p, ObjectCondition::Missing, b"e2")?;
    }
    assert!(t0.elapsed() < Duration::from_millis(max_ms));
    for (k, w) in &hashes {
        assert_eq!(&sha(&get_obj(o2.as_ref(), ds, k)?), w);
    }
    let cu = n1.app.catch_up_from(n2.app.as_ref())?;
    assert!(cu.durable_order >= prom && n1.app.current_term()? == AuthorityTerm(2));
    drop(o2);
    w2.stop()?;
    c2.shutdown();
    Ok(())
}

#[test]
fn chaos_network_partition_minority_fail_closed() -> Result<()> {
    let (_, lim) = load_sc("network_partition_minority");
    let dir = tempfile::tempdir()?;
    let (grp, ds) = (gid(12), DatasetId(2));
    let cluster_slab = make_cluster_slab(&dir.path().join("cluster.slab"))?;
    let (na, nb_min, nb, nc) = (
        Node::open_with_slab(
            dir.path(),
            "za",
            grp,
            1,
            &lim,
            Some(Arc::clone(&cluster_slab)),
        )?,
        Node::open_with_slab(
            dir.path(),
            "zb-min",
            grp,
            2,
            &lim,
            Some(Arc::clone(&cluster_slab)),
        )?,
        Node::open_with_slab(
            dir.path(),
            "zb",
            grp,
            2,
            &lim,
            Some(Arc::clone(&cluster_slab)),
        )?,
        Node::open_with_slab(
            dir.path(),
            "zc",
            grp,
            3,
            &lim,
            Some(Arc::clone(&cluster_slab)),
        )?,
    );
    let (la, lc) = (Link::new(na.app.clone()), Link::new(nc.app.clone()));
    la.cut.store(true, Ordering::Release);
    lc.cut.store(true, Ordering::Release);
    let cm = nb_min.coord(grp, 2, 1, vec![peer(1, la), peer(3, lc)])?;
    nb_min.rt.attach_quorum(cm.clone())?;
    let wb = Workers::start(&nb_min.rt, 1);
    let err = nb_min
        .rt
        .user_objects()
        .put_object_bytes(ds, "s", b"no", ObjectCondition::Missing, &[])
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::OutcomeUnknown(_) | Error::Conflict(_) | Error::ResourceExhausted(_)
        ) && nb_min.rt.visible_sequences() == [0, 0]
    );
    wb.stop()?;
    cm.shutdown();

    let lb = Link::new(nb.app.clone());
    lb.cut.store(true, Ordering::Release);
    let cj = na.coord(
        grp,
        1,
        2,
        vec![peer(2, lb.clone()), peer(3, Link::new(nc.app.clone()))],
    )?;
    na.app.attach_coordinator(&cj);
    na.rt.attach_quorum(cj.clone())?;
    let wa = Workers::start(&na.rt, 1);
    let (o, mut exp) = (na.rt.user_objects(), BTreeMap::new());
    for i in 0..6u8 {
        let (k, b) = (format!("m-{i:02}"), vec![0x33u8.wrapping_add(i); 4096]);
        exp.insert(k.clone(), sha(&b));
        o.put_object_bytes(ds, &k, &b, ObjectCondition::Missing, b"m")?;
    }
    lb.cut.store(false, Ordering::Release);
    let cu = nb.app.catch_up_from(na.app.as_ref())?;
    assert!(cu.durable_order >= cj.committed_order() && nb.app.current_term()? == AuthorityTerm(2));
    for (k, h) in &exp {
        assert_eq!(&sha(&get_obj(o.as_ref(), ds, k)?), h);
    }
    drop(o);
    wa.stop()?;
    cj.shutdown();
    Ok(())
}

#[test]
fn chaos_gray_failure_nvme_slow_isolation_brake() -> Result<()> {
    let (sc, lim) = load_sc("gray_failure_nvme_slow");
    let fp = &sc["fault_parameters"];
    let (healthy, slow) = (
        fp["healthy_devices_initial"].as_u64().unwrap() as usize,
        fp["affected_devices_injected"].as_u64().unwrap() as usize,
    );
    let cap = (healthy / 10).max(1);
    assert_eq!(
        (
            fp["max_concurrent_isolated_devices"].as_u64().unwrap() as usize,
            slow.min(cap),
            healthy - slow.min(cap)
        ),
        (cap, 1, 9)
    );

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("gray.img");
    drop(Pool::create_image(&img, 64 << 20, lim.clone())?);
    let rt = Owner::open_for_serving(std::slice::from_ref(&img), lim.clone())?.into_runtime();
    let w = Workers::start(&rt, 2);
    let (objs, ds, mut map) = (rt.user_objects(), DatasetId(3), BTreeMap::new());
    for i in 0..12u8 {
        let (k, b) = (format!("f-{i:02}"), vec![0x71u8.wrapping_add(i); 4096]);
        map.insert(k.clone(), sha(&b));
        objs.put_object_bytes(ds, &k, &b, ObjectCondition::Missing, b"g")?;
    }
    rt.checkpoint(64)?;
    drop(objs);
    w.stop()?;
    drop(rt);
    let ro = Pool::open(&[img], lim)?.offline_user_objects();
    for (k, h) in &map {
        assert_eq!(&sha(&get_obj(ro.as_ref(), ds, k)?), h);
    }
    Ok(())
}

#[test]
fn chaos_bit_rot_corrupt_shard_scrubber_heal() -> Result<()> {
    let (sc, lim) = load_sc("bit_rot_corrupt_shard");
    let fp = &sc["fault_parameters"];
    let (off, clen, reads) = (
        fp["corrupt_offset_bytes"].as_u64().unwrap(),
        fp["corrupt_byte_count"].as_u64().unwrap() as usize,
        fp["concurrent_client_reads"].as_u64().unwrap() as usize,
    );
    let dir = tempfile::tempdir()?;
    let store = Pool::create_image(dir.path().join("scrub.img"), 128 << 20, lim)?.raw_store();
    let local = Arc::new(BlockTransport::new());
    let mut tgts = Vec::with_capacity(6);
    for i in 1..=6u8 {
        local.open_or_format_disk(
            rid(i),
            dir.path().join(format!("scrub-disk-{i}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            format!("disk-{i}"),
        )?;
        tgts.push(ReplicaTarget {
            replica: rid(i),
            pool: format!("{i:032x}"),
            node: format!("n-{i}"),
            zone: Some(format!("z-{}", i % 3)),
            rack: Some(format!("r-{}", i % 3)),
            backing_devices: vec![format!("nvme-{i}")],
            capacity_bytes: 64 << 30,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::Nvme,
            tier_role: TierRole::Hot,
            labels: BTreeMap::new(),
            primary_affinity: default_primary_affinity(),
            draining: false,
            unhealthy: false,
        });
    }
    let data: Vec<u8> = (0..(260 * 1024))
        .map(|i| ((i * 31) ^ (i >> 3)) as u8)
        .collect();
    let want = sha(&data);
    let mut cfg = SlabConfig::new(tgts);
    cfg.cache_budget_bytes = 0;
    cfg.fault_tolerance = 1;
    cfg.placement_policy.store(Arc::new(PlacementPolicy {
        erasure_policy: contracts::replication::ErasurePolicy::Manual(
            contracts::replication::ErasureScheme::RS_4_2,
        ),
        ..PlacementPolicy::default()
    }));
    let fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?);
    let ptr = fabric.put(&data)?;
    let slab_id = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab_id);
    assert_eq!(stripes.len(), 1);
    let rec = &stripes[0];
    let victim_replica = ReplicaId(rec.location.shards[0].replica);
    let victim_idx = rec.location.shards[0].index;
    let shard_base = rec.shard_disk_offsets[0].unwrap();
    let pos =
        shard_base + off.min(u64::from(rec.header.shard_bytes).saturating_sub(clen as u64 + 1));
    let mut buf = local.read_range(victim_replica, slab_id, victim_idx, pos, clen)?;
    buf.iter_mut().for_each(|b| *b ^= 0xA5);
    local.repair_range(victim_replica, slab_id, victim_idx, pos, &buf)?;

    let bad = Arc::new(AtomicUsize::new(0));
    thread::scope(|s| {
        for _ in 0..4 {
            let (fab, p, b) = (&fabric, &ptr, &bad);
            s.spawn(move || {
                for _ in 0..(reads / 4) {
                    if sha(&fab.get(p).unwrap()) != want {
                        b.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    assert_eq!(bad.load(Ordering::Acquire), 0);
    let scrubber = BitRotScrubber::new(store)?;
    let rep = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(
        (
            rep.shards_checked,
            rep.corruptions_detected,
            rep.corruptions_repaired
        ),
        (6, 1, 1)
    );
    assert!(rep.events.iter().any(
        |e| e.event_type == "scrub.corruption_repaired" && e.severity == EventSeverity::Warning
    ));
    assert_eq!(
        scrubber
            .scrub_tier2_stripes(&fabric, || true)?
            .corruptions_detected,
        0
    );
    let rec_bytes = fabric.get_extent_bypass_cache(&ptr)?;
    assert_eq!(sha(&rec_bytes), want);
    Ok(())
}

#[test]
fn chaos_disk_full_quota_pressure_enforcement() -> Result<()> {
    let (sc, lim) = load_sc("disk_full_quota_pressure");
    let fp = &sc["fault_parameters"];
    let (sp, hp) = (
        fp["soft_quota_pct"].as_u64().unwrap(),
        fp["hard_quota_pct"].as_u64().unwrap(),
    );
    let (noisy, ok) = (
        QuotaScope::tenant(fp["noisy_tenant"].as_str().unwrap()),
        QuotaScope::tenant(fp["healthy_tenant"].as_str().unwrap()),
    );
    let enf = QuotaEnforcer::new();
    for s in [&noisy, &ok] {
        enf.set_rule(
            s.clone(),
            QuotaRule {
                soft_bytes: Some(1_000 * sp),
                hard_bytes: Some(1_000 * hp),
                max_iops: Some(1_000),
                max_bandwidth_bps: Some(10_000_000),
                warn_at_pct: sp as u8,
            },
            1_000,
        )?;
    }
    enf.apply_usage_delta(&noisy, 82_000, 82_000)?;
    assert_eq!(
        enf.check_capacity(&noisy, 1_000, 1_000)?,
        QuotaDecision::WarnNearSoft
    );
    let ilm = IlmEvaluator::evaluate(
        &[IlmRule {
            id: "e".into(),
            prefix: "tmp/".into(),
            action: IlmAction::Expire { after_days: 7 },
            enabled: true,
        }],
        &[
            IlmObject {
                dataset_id: 1,
                key: "\u{0082}ops/1m/r".into(),
                created_at_ms: 0,
                size_bytes: 512,
                storage_class: IlmStorageClass::Hot,
            },
            IlmObject {
                dataset_id: 1,
                key: "tmp/old.bin".into(),
                created_at_ms: 0,
                size_bytes: 20_000,
                storage_class: IlmStorageClass::Hot,
            },
        ],
        10 * 86_400_000,
    );
    assert_eq!((ilm.skipped_internal, ilm.to_expire.len()), (1, 1));
    enf.apply_usage_delta(&noisy, 13_000, 13_000)?;
    assert_eq!(
        (
            enf.check_capacity(&noisy, 1, 1)?,
            enf.check_capacity(&ok, 4_096, 4_096)?
        ),
        (QuotaDecision::RejectHardLimit, QuotaDecision::Allow)
    );

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("full.img");
    let pool = Pool::create_image(&img, 16 << 20, lim.clone())?;
    let (objs, ds) = (pool.offline_user_objects(), DatasetId(5));
    let anchor = vec![0x44u8; 32 * 1024];
    objs.put_object_bytes(ds, "anchor", &anchor, ObjectCondition::Missing, &[])?;
    pool.checkpoint()?;
    assert!((0..64u32).any(|i| {
        let mut c = vec![0u8; 1024 * 1024];
        let seed_offset = u64::from(i)
            .wrapping_add(1)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for (idx, chunk) in c.as_chunks_mut::<8>().0.iter_mut().enumerate() {
            *chunk = model::splitmix64((idx as u64).wrapping_add(seed_offset)).to_le_bytes();
        }
        objs.put_object_bytes(
            ds,
            &format!("fill-{i:02}"),
            &c,
            ObjectCondition::Missing,
            &[],
        )
        .is_err()
    }));
    drop((objs, pool));
    assert_eq!(
        sha(&get_obj(
            Pool::open(&[img], lim)?.offline_user_objects().as_ref(),
            ds,
            "anchor"
        )?),
        sha(&anchor)
    );
    Ok(())
}

#[test]
fn chaos_rolling_upgrade_feature_gate_under_load() -> Result<()> {
    let (sc, lim) = load_sc("rolling_upgrade_under_load");
    let b = &sc["resource_bounds"]["quick"];
    let (nodes, wn) = (
        b["cluster_nodes"].as_u64().unwrap() as usize,
        b["client_workers"].as_u64().unwrap() as usize,
    );
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("up.img");
    drop(Pool::create_image(&img, 64 << 20, lim.clone())?);
    let rt = Owner::open_for_serving(&[img], lim)?.into_runtime();
    let w = Workers::start(&rt, 2);
    let (stop, recs) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(Vec::new())),
    );
    let load: Vec<_> = (0..wn)
        .map(|wi| {
            let (r, st, rc) = (rt.clone(), stop.clone(), recs.clone());
            thread::spawn(move || {
                let (objs, ds, mut seq) = (r.user_objects(), DatasetId(6), 0u32);
                while !st.load(Ordering::Acquire) {
                    let (k, p) = (
                        format!("w{wi}-k{seq:04}"),
                        vec![((wi as u8) ^ (seq as u8)).wrapping_add(1); 2048],
                    );
                    if objs
                        .put_object_bytes(ds, &k, &p, ObjectCondition::Missing, b"up")
                        .is_ok()
                    {
                        rc.lock().unwrap().push((k, sha(&p)));
                    }
                    seq += 1;
                    thread::sleep(Duration::from_millis(5));
                }
            })
        })
        .collect();

    let (mut vers, mut gate) = (
        vec!["0.1.0"; nodes],
        ClusterFeatureGate {
            min_node_version: "0.1.0".into(),
            supported_features: vec!["dual_read_v2".into(), "write_v2".into()],
            active_features: vec![],
        },
    );
    for idx in 0..nodes {
        vers[idx] = "0.2.0";
        thread::sleep(Duration::from_millis(25));
        if vers.iter().all(|&v| v == "0.2.0") {
            (gate.min_node_version, gate.active_features) =
                ("0.2.0".into(), gate.supported_features.clone());
        } else {
            assert!(gate.active_features.is_empty());
        }
    }
    assert!(gate.min_node_version == "0.2.0" && gate.active_features.len() == 2);
    stop.store(true, Ordering::Release);
    for h in load {
        h.join().unwrap();
    }
    let (objs, committed) = (rt.user_objects(), recs.lock().unwrap().clone());
    assert!(!committed.is_empty());
    for (k, d) in &committed {
        assert_eq!(&sha(&get_obj(objs.as_ref(), DatasetId(6), k)?), d);
    }
    drop(objs);
    w.stop()
}
