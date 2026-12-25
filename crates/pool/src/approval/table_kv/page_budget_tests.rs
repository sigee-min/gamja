use super::*;
use crate::{
    SealWormSnapshotReq, WormObjectInput,
    approval::{Completion, Footprint, Resource, Runtime, runtime::Action},
    test_support::{create_image, grp_id, rep_id},
};
use contracts::slab::{ContentId, SlabPort};
use contracts::{
    controller::{VoteReply, VoteRequest},
    replication::{
        AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
        ReadFenceRequest, ReplicaId, ReplicateReply, ReplicatedBatch,
    },
    security_shield::WormLockTarget,
};
use model::{DatasetId, ObjectCondition::Any, cdc::chunk_with_super_features};
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
};
use std::{
    cell::Cell,
    path::Path,
    sync::{atomic::AtomicBool, mpsc},
};
use volume::{Limits, journal::approval::Access};

thread_local! {
    pub(super) static FORCE_PROJECTION_BUDGET_TRIP: Cell<bool> = const { Cell::new(false) };
}

const PEER_TIMEOUT: Duration = Duration::from_secs(3);
const LEFT: &[u8] = b"\x82tbl/budget-left";
const RIGHT: &[u8] = b"\x82tbl/budget-right";

use TableKvOp::{AssertAbsent, Delete, Put};

fn encode(ops: &[TableKvOp<'_>]) -> Bytes {
    Bytes::from(contracts::table::encode_tkv1_ops(ops.iter().copied(), 64).unwrap())
}

fn run_jobs(rt: &Runtime, jobs: Vec<Completion>) -> Result<()> {
    assert_eq!(rt.dispatch_batch(Duration::ZERO)?, jobs.len());
    for job in jobs {
        job.blocking_wait()?;
    }
    Ok(())
}

fn submit_op(
    rt: &Runtime,
    table: u64,
    body: Bytes,
    deadline: Option<deadline::DeadlinePhase>,
) -> Result<Completion> {
    let mut batch = ValidatedTableKvBatch::new(&rt.pool().raw_store(), body)?;
    batch.deadline = deadline;
    let pending = rt.admit(
        Footprint::Single([Access {
            resource: Resource::TableKv(table),
            start: 0,
            end: 1,
            write: true,
        }]),
        None,
        batch.payload_len(),
    )?;
    pending.submit(
        Action::TableKvBatch(table, batch, Arc::new(OnceLock::new())),
        0,
    )
}

fn submit(rt: &Runtime, table: u64, body: Bytes) -> Result<Completion> {
    submit_op(rt, table, body, None)
}

struct GatedPeer {
    inner: Arc<ReplicaApplier>,
    first_append: AtomicBool,
    entered: Option<mpsc::Sender<mpsc::Sender<()>>>,
}

impl GatedPeer {
    fn pause(&self, entered: &mpsc::Sender<mpsc::Sender<()>>, target: u64) {
        let (release, blocked) = mpsc::channel();
        entered.send(release).unwrap();
        blocked.recv_timeout(PEER_TIMEOUT).unwrap_or_else(|e| {
            panic!(
                "replica {:?} held {}, waiting for {target}: {e}",
                self.inner.replica_id(),
                self.inner.last_log().order
            )
        });
    }
}

impl QuorumReplica for GatedPeer {
    fn replica_id(&self) -> ReplicaId {
        self.inner.replica_id()
    }
    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        let Some(entered) = &self.entered else {
            self.inner.replicate_batch(batch)?;
            return Err(Error::OutcomeUnknown("lost acknowledgement".into()));
        };
        if self.first_append.swap(false, Ordering::AcqRel) {
            self.pause(entered, batch.entries.last().unwrap().order);
        }
        self.inner.replicate_batch(batch)
    }
    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.inner.read_fence(request)
    }
    fn request_vote(&self, request: VoteRequest) -> Result<VoteReply> {
        self.inner.request_vote(request)
    }
    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        self.inner.fetch_log(request)
    }
}

fn attach_with(
    dir: &Path,
    replicas: &[Arc<Runtime>],
    primary: usize,
    term: AuthorityTerm,
    wrap: impl Fn(Arc<ReplicaApplier>) -> Arc<dyn QuorumReplica>,
) -> Result<(Arc<QuorumCoordinator>, Vec<Arc<ReplicaApplier>>)> {
    let group = grp_id(123);
    let (mut appliers, mut peers) = (Vec::new(), Vec::new());
    for (index, runtime) in replicas.iter().enumerate() {
        if index == primary {
            continue;
        }
        runtime.set_follower_mode();
        let replica = rep_id(index as u8 + 1);
        let store = runtime.pool().raw_store();
        let applier = Arc::new(ReplicaApplier::new(
            group,
            replica,
            runtime.clone(),
            Arc::new(ReplState::new(store.clone())),
            Arc::new(CatchupLog::open(
                dir.join(format!("follower-{index}")),
                store,
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?);
        peers.push(QuorumPeer {
            replica,
            node: format!("replica-{index}"),
            client: wrap(applier.clone()),
        });
        appliers.push(applier);
    }
    let replica = rep_id(primary as u8 + 1);
    let runtime = &replicas[primary];
    let store = runtime.pool().raw_store();
    let log = ReplicatedLog::new(
        group,
        replica,
        &(runtime.clone() as Arc<dyn ApprovalApplyPort>),
        Arc::new(CatchupLog::open(
            dir.join(format!("primary-{primary}")),
            store.clone(),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?),
    )?;
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, replica, term),
        peers,
        Arc::new(ReplState::new(store)),
        log,
    )?;
    runtime.attach_quorum(coord.clone())?;
    Ok((coord, appliers))
}

fn over_budget_frame() -> (Bytes, Vec<Vec<u8>>) {
    let keys: Vec<_> = (0..=REPLICATED_PAGE_LIMIT / (2 * volume::tree::MAX_DEPTH))
        .map(|i| {
            [
                b"\x82tbl/budget-rejected-".as_slice(),
                i.to_string().as_bytes(),
            ]
            .concat()
        })
        .collect();
    let ops: Vec<_> = keys.iter().map(|k| Put(k, b"x")).collect();
    (encode(&ops), keys)
}

fn assert_replica_contents(runtime: &Runtime, rejected_keys: &[Vec<u8>]) -> Result<()> {
    let snap = runtime.pool().raw_store().snapshot()?;
    assert_eq!(
        snap.scan_prefix(b"\x82tbl/budget-", None, 3)?.entries.len(),
        2
    );
    assert!(
        snap.get(LEFT)?.as_deref() == Some(b"ok".as_slice())
            && snap.get(RIGHT)?.as_deref() == Some(b"ok".as_slice())
    );
    assert!(rejected_keys.iter().all(|k| snap.get(k).unwrap().is_none()));
    Ok(())
}

struct RoutedCluster {
    routers: [Arc<crate::MicroStoreRouter>; 3],
    roots: [Arc<Runtime>; 3],
    writers: [Arc<Runtime>; 3],
}

impl RoutedCluster {
    fn open(dir: &Path) -> Result<Self> {
        Self::open_with_limits(dir, Limits::default())
    }

    fn open_with_limits(dir: &Path, limits: Limits) -> Result<Self> {
        let open_replica = |replica| -> Result<_> {
            let path = dir.join(format!("replica-{replica}"));
            std::fs::create_dir_all(&path)?;
            let disks = vec![crate::DiskSpec {
                disk_id: format!("disk-{replica}"),
                control_path: path.join("disk.img"),
                devices: Vec::new(),
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(4),
            }];
            let config = crate::MicroStoreConfig {
                limits: limits.clone(),
                ..crate::MicroStoreConfig::default()
            };
            crate::microstore::create_missing_images(&config, &disks, 64 << 20)?;
            let router = Arc::new(crate::MicroStoreRouter::open(config, disks)?);
            router.install_shard_replication_router();
            Ok(router)
        };
        let routers = [open_replica(0)?, open_replica(1)?, open_replica(2)?];
        let roots = std::array::from_fn(|i| routers[i].primary_shard().runtime().clone());
        let writers = std::array::from_fn(|i| routers[i].shard_by_id(3).unwrap().runtime().clone());
        Ok(Self {
            routers,
            roots,
            writers,
        })
    }

    fn attach(
        &self,
        dir: &Path,
        primary: usize,
        term: AuthorityTerm,
    ) -> Result<(Arc<QuorumCoordinator>, Vec<Arc<ReplicaApplier>>)> {
        self.attach_with(dir, primary, term, |peer| peer)
    }

    fn attach_with(
        &self,
        dir: &Path,
        primary: usize,
        term: AuthorityTerm,
        wrap: impl Fn(Arc<ReplicaApplier>) -> Arc<dyn QuorumReplica>,
    ) -> Result<(Arc<QuorumCoordinator>, Vec<Arc<ReplicaApplier>>)> {
        let (coord, peers) = attach_with(dir, &self.roots, primary, term, wrap)?;
        for (idx, router) in self.routers.iter().enumerate() {
            if idx == primary {
                for shard in router.shards().iter().filter(|s| s.shard_id != 0) {
                    shard.runtime().attach_quorum(coord.clone())?;
                }
            } else {
                router.set_all_follower_mode();
            }
        }
        Ok((coord, peers))
    }

    fn finish_primary(
        &self,
        followers: &[Arc<ReplicaApplier>],
        committed_order: u64,
    ) -> Result<()> {
        self.routers[0]
            .demote_all_to_follower()
            .expect("primary")
            .shutdown();
        for f in followers {
            assert_eq!(
                (f.last_log().order, f.replicated_log().committed_floor()?),
                (committed_order, committed_order)
            );
        }
        Ok(())
    }
}

fn assert_over_budget(job: Completion) {
    let error = job.blocking_wait().unwrap_err();
    let budget = AppendedPageBudgetExceeded::from_error(&error).expect("typed rejection");
    assert_eq!(budget.limit, REPLICATED_PAGE_LIMIT);
    assert!(budget.pages_needed > budget.limit);
}

#[test]
fn over_budget_is_absent_from_three_replica_log_after_promotion_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (rejected_frame, rejected_keys) = over_budget_frame();
    let cluster = RoutedCluster::open(dir.path())?;
    let (entered, blocked) = mpsc::channel();
    let (coord, followers) =
        cluster.attach_with(dir.path(), 0, AuthorityTerm(1), move |inner| {
            if inner.replica_id() == rep_id(2) {
                Arc::new(GatedPeer {
                    inner,
                    first_append: AtomicBool::new(true),
                    entered: Some(entered.clone()),
                })
            } else {
                inner
            }
        })?;
    let start_order = cluster.roots[0].last_order();
    let primary = &cluster.writers[0];
    let left = submit(primary, 1, encode(&[TableKvOp::Put(LEFT, b"ok")]))?;
    let rejected = submit(primary, 2, rejected_frame.clone())?;
    let right = submit(primary, 3, encode(&[TableKvOp::Put(RIGHT, b"ok")]))?;
    assert_eq!(primary.dispatch_batch(Duration::ZERO)?, 3);
    left.blocking_wait()?;
    right.blocking_wait()?;
    assert_over_budget(rejected);

    let committed_order = coord.committed_order();
    assert_eq!(
        (cluster.roots[0].last_order(), committed_order),
        (start_order + 2, start_order + 2)
    );

    // Held-log guard rejects premature commit while the stalled follower lags, then drains on release.
    let release = blocked.recv_timeout(PEER_TIMEOUT).unwrap();
    let held = followers[0].last_log().order;
    assert!(held < committed_order);
    assert!(matches!(
        followers[0]
            .replicated_log()
            .commit_through(committed_order),
        Err(Error::Corruption(_))
    ));
    release.send(()).unwrap();
    cluster.finish_primary(&followers, committed_order)?;

    let assert_log = |root: &Runtime| -> Result<()> {
        assert_eq!(root.projected_order(), committed_order);
        assert_eq!(
            root.read_replicated_log(start_order, None, 8, 32 << 10, true)?
                .entries
                .len(),
            2
        );
        Ok(())
    };
    for (root, writer) in cluster.roots.iter().zip(&cluster.writers) {
        assert_log(root)?;
        assert_replica_contents(writer, &rejected_keys)?;
    }

    followers[0].promote_to_term(AuthorityTerm(2), committed_order)?;
    drop((coord, followers));
    let (coord, followers) = cluster.attach(dir.path(), 1, AuthorityTerm(2))?;
    let promoted_order = cluster.roots[1].last_order();
    let job = submit(&cluster.writers[1], 2, rejected_frame)?;
    assert_eq!(cluster.writers[1].dispatch_batch(Duration::ZERO)?, 1);
    assert_over_budget(job);
    assert_eq!(cluster.roots[1].last_order(), promoted_order);
    cluster.routers[1]
        .demote_all_to_follower()
        .expect("promoted primary")
        .shutdown();

    let before_replay: [u64; 3] = std::array::from_fn(|i| cluster.writers[i].last_order());
    drop((coord, followers, cluster));
    let reopened = RoutedCluster::open(dir.path())?;
    for (i, (root, writer)) in reopened.roots.iter().zip(&reopened.writers).enumerate() {
        let observed = Arc::new(AtomicU64::new(0));
        let calls = observed.clone();
        writer.install_table_kv_project_observer(
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::Relaxed);
            }),
            || {},
        );
        reopened.routers[i].project_secondary_tails()?;
        root.project_through(committed_order)?;
        assert_log(root)?;
        assert_eq!(
            (observed.load(Ordering::Relaxed), writer.last_order()),
            (0, before_replay[i])
        );
        assert_replica_contents(writer, &rejected_keys)?;
    }
    Ok(())
}

#[test]
fn forced_budget_trip_after_append_is_outcome_unknown_and_counted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let c = RoutedCluster::open(dir.path())?;
    let (root, rt) = (&c.roots[0], &c.writers[0]);
    let store = rt.pool().raw_store();
    let value = |n| &[7; 257][..if (4..12).contains(&n) { 32 } else { 257 }];
    // Seed, delete and reinsert the same keys. Flush the delete only after both records stand.
    let key = |n: u64, i: u8| [LEFT, value(n), &[n.max(3) as u8, i]].concat();
    for order in 1..=48 {
        let keys: Vec<_> = (0..120).map(|i| key(order, i)).collect();
        let v = value(order);
        let op = |k| if order == 2 { Delete(k) } else { Put(k, v) };
        let ops: Vec<_> = keys.iter().map(|k| op(k)).collect();
        let batch = ValidatedTableKvBatch::new(&store, encode(&ops))?;
        let write = prepare_batch(&store, 1, batch, Arc::default())?;
        let mutation = &write.encoded.as_slice()[Decision::HEADER_BYTES..];
        let record = |mutation| volume::journal::approval::ReplicatedRecord {
            order,
            epoch: 1,
            term: 1,
            origin_incarnation: [7; 16],
            origin_sequence: order,
            mutation,
            payload: write.payload.record_parts().1,
        };
        let route = contracts::replication::encode_shard_route(3, mutation);
        let appended = root.append_replicated_batch(&[record(&route)]);
        if matches!(appended, Err(Error::ResourceExhausted(_))) {
            assert_eq!(root.last_order(), order - 1);
            break;
        }
        assert_eq!(appended?, rt.append_replicated_batch(&[record(mutation)])?);
        if order == 1 || order == 3 {
            assert_eq!(rt.project_through(order.min(2))?, order.min(2));
            store.flush_delta_overlay()?;
        }
        if order == 3 {
            let mut rest = store.reserve_pages(0)?;
            while rest.grow(1).is_ok() {}
            assert_eq!(rt.project_through(3)?, 3);
        }
    }
    assert!((12..48).contains(&rt.last_order()));
    drop((store, c));
    let c = RoutedCluster::open(dir.path())?;
    let (root, rt) = (&c.roots[0], &c.writers[0]);
    root.require_leadable().and(rt.require_leadable())?;
    let store = rt.pool().raw_store();
    for n in 3..=rt.last_order() {
        assert_eq!(rt.project_through(n)?, n);
        store.flush_delta_overlay()?;
        assert!(ProjectionOrigin::new([7; 16], n, 1)?.persisted(&store)?);
        for i in 0..120 {
            assert_eq!(store.get(&key(n, i))?.unwrap().as_slice(), value(n));
        }
    }
    assert_eq!(root.project_through(rt.last_order())?, rt.last_order());
    let limits = Limits::default();
    let replicas = ["a", "b", "c"].map(|t| {
        let img = create_image(dir.path(), &format!("{t}.img"), 384 << 20, limits.clone()).unwrap();
        Runtime::open(&[img], limits.clone()).unwrap()
    });
    let (coord, followers) = attach_with(dir.path(), &replicas, 0, AuthorityTerm(1), |p| p)?;
    let order = replicas[0].last_order();
    let trips = || -> u64 {
        Runtime::table_kv_projection_openmetrics()
            .lines()
            .find_map(|l| l.strip_prefix("gamja_table_kv_projection_page_budget_trips_total "))
            .unwrap()
            .parse()
            .unwrap()
    };
    let before = trips();
    let job = submit(&replicas[0], 1, encode(&[Put(LEFT, b"ok")]))?;
    FORCE_PROJECTION_BUDGET_TRIP.set(true);
    replicas[0].dispatch_batch(Duration::ZERO)?;
    assert!(matches!(job.blocking_wait(), Err(Error::OutcomeUnknown(_))));
    assert!(replicas[0].last_order() > order && trips() == before + 1);
    assert!(replicas[0].pool().raw_store().get(LEFT)?.is_none());
    coord.shutdown();
    let _ = followers;
    Ok(())
}

#[test]
#[ignore = "heavy: routed TKV1 projection throughput comparison"]
fn routed_tkv1_throughput() -> Result<()> {
    let mut samples = Vec::new();
    for _ in 0..7 {
        let dir = tempfile::tempdir()?;
        let cluster = RoutedCluster::open(dir.path())?;
        let (coord, followers) = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
        let primary = &cluster.writers[0];
        let frame = encode(&[Put(LEFT, b"ok")]);
        let start = std::time::Instant::now();
        for _ in 0..48 {
            run_jobs(primary, vec![submit(primary, 1, frame.clone())?])?;
        }
        // Sample only the 48 approvals; drain followers and verify committed order during shutdown.
        samples.push(start.elapsed().as_micros());
        cluster.finish_primary(&followers, coord.committed_order())?;
    }
    samples.sort_unstable();
    eprintln!("48 routed approvals (us): {samples:?}");
    Ok(())
}

mod exclusive_deadline {
    use super::*;
    use contracts::slab::{CommitGuards, StagedExtents};
    use contracts::storage::{
        KvCommitDeadline, KvCommitStatus, KvDurabilityPort, NoopKvDurabilityPort,
    };
    use deadline::DeadlinePhase::Intent;
    use model::{OperationId, time::ManualClock};

    fn set_time(now: u64) {
        DeadlineReceipt::set_test_clock(ManualClock::arc(now));
    }
    fn bound(id: u128) -> KvCommitDeadline {
        KvCommitDeadline {
            operation: OperationId(id),
            before_ms: 100,
        }
    }

    fn dispatch(
        rt: &Arc<Runtime>,
        id: u128,
        batch: Bytes,
        times: &[u64],
    ) -> Result<KvCommitStatus> {
        let submitter = rt.clone();
        let handle = std::thread::spawn(move || {
            submitter.commit_conditional_before(1, &batch, bound(id), &mut CommitGuards::new())
        });
        for &time in times {
            set_time(time);
            assert_eq!(rt.dispatch_batch(Duration::from_secs(3))?, 1);
        }
        handle.join().unwrap()
    }

    #[test]
    fn lost_wal_ack_and_local_boundary_retry_and_restart() -> Result<()> {
        struct Unsupported;
        impl KvDurabilityPort for Unsupported {}
        let dir = tempfile::tempdir()?;
        let batch = encode(&[AssertAbsent(LEFT), Put(LEFT, b"first")]);
        assert!(
            Unsupported
                .commit_conditional_before(1, &batch, bound(1), &mut CommitGuards::new())
                .is_err()
        );

        // 1. Lost WAL ack returns OutcomeUnknown and replays as Committed across restart.
        let wal_dir = dir.path().join("wal");
        {
            let cluster = RoutedCluster::open(&wal_dir)?;
            let rt = &cluster.writers[0];
            set_time(99);
            rt.pool()
                .raw_store()
                .inject_overlay_wal_sync_failure_after_write()?;
            assert!(matches!(
                rt.commit_conditional_before(1, &batch, bound(8), &mut CommitGuards::new()),
                Err(Error::OutcomeUnknown(_))
            ));
        }
        {
            let cluster = RoutedCluster::open(&wal_dir)?;
            let rt = &cluster.writers[0];
            set_time(101);
            assert_eq!(
                rt.pool().raw_store().get(LEFT)?.as_deref(),
                Some(b"first".as_slice())
            );
            assert_eq!(
                rt.commit_conditional_before(1, &batch, bound(8), &mut CommitGuards::new())?,
                KvCommitStatus::Committed
            );
        }

        // 2. Clock boundaries (100, 101, 0), retry idempotency, and mismatch conflict across restart.
        let local_dir = dir.path().join("local");
        {
            let cluster = RoutedCluster::open(&local_dir)?;
            let rt = &cluster.writers[0];
            let store = rt.pool().raw_store();
            let unbridged = |deadline| -> Result<bool> {
                assert_eq!(
                    NoopKvDurabilityPort.commit_conditional_before(
                        1,
                        &batch,
                        deadline,
                        &mut CommitGuards::new()
                    )?,
                    KvCommitStatus::Unbridged
                );
                let Edits { guards, ops, .. } =
                    decode_edits(tkv1_decoder(&store, &batch)?, 0, is_allowed_tkv1_kv_key)?;
                store.commit_kv_ops_before(1, deadline, &guards, &ops, Duration::from_secs(10))
            };
            for (id, now) in [(1, 100), (2, 101), (3, 0)] {
                set_time(now);
                assert!(!unbridged(bound(id))? && store.get(LEFT)?.is_none());
            }
            set_time(99);
            assert_eq!(
                rt.commit_conditional_before(1, &batch, bound(1), &mut CommitGuards::new())?,
                KvCommitStatus::ConditionFailed
            );
            assert!(
                unbridged(bound(4))? && store.get(LEFT)?.as_deref() == Some(b"first".as_slice())
            );
            rt.commit_kv_ops(1, &encode(&[Put(LEFT, b"later")]), &mut CommitGuards::new())?;
        }
        let cluster = RoutedCluster::open(&local_dir)?;
        let rt = &cluster.writers[0];
        set_time(500);
        assert_eq!(
            rt.commit_conditional_before(1, &batch, bound(4), &mut CommitGuards::new())?,
            KvCommitStatus::Committed
        );
        assert!(matches!(
            rt.commit_conditional_before(
                1,
                &batch,
                KvCommitDeadline {
                    before_ms: 501,
                    ..bound(4)
                },
                &mut CommitGuards::new()
            ),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            rt.commit_conditional_before(
                1,
                &encode(&[Put(LEFT, b"other")]),
                bound(4),
                &mut CommitGuards::new()
            ),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            rt.pool().raw_store().get(LEFT)?.as_deref(),
            Some(b"later".as_slice())
        );
        Ok(())
    }

    #[test]
    fn quorum_intent_and_delayed_decision_survive_promotion_and_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let batch = encode(&[AssertAbsent(LEFT), Put(LEFT, b"original")]);
        // A lost reply to the intent must leave its staged bytes held.
        {
            let dir = tempfile::tempdir()?;
            let cluster = RoutedCluster::open(dir.path())?;
            let rt = &cluster.roots[0];
            let _quorum = cluster.attach_with(dir.path(), 0, AuthorityTerm(1), |inner| {
                Arc::new(GatedPeer {
                    inner,
                    first_append: AtomicBool::new(false),
                    entered: None,
                })
            })?;
            let raw = object(6);
            let fabric = rt.pool().blob.fabric().unwrap();
            let ptr = fabric.put(&raw)?;
            let mut held = CommitGuards::new();
            let slab = rt.pool().blob.slab().clone();
            held.push(Box::new(StagedExtents::from_extents(slab, vec![ptr])));
            let writer = rt.clone();
            let intent = batch.clone();
            set_time(99);
            let answer = std::thread::spawn(move || {
                writer.commit_conditional_before(1, &intent, bound(1), &mut held)
            });
            assert_eq!(rt.dispatch_batch(PEER_TIMEOUT)?, 1);
            assert!(matches!(
                answer.join().unwrap(),
                Err(Error::OutcomeUnknown(_))
            ));
            assert_eq!(
                fabric.cas_index().refcount_of(ContentId::from_bytes(&raw)),
                Some(1)
            );
        }
        // 1. Intent-only commit across restart requires a new decision; fresh deadline commits across promotion & restart.
        {
            let cluster = RoutedCluster::open(dir.path())?;
            let (coord, followers) = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
            let primary = &cluster.writers[0];
            let mut b = ValidatedTableKvBatch::new(&primary.pool().raw_store(), batch.clone())?;
            b.deadline = Some(Intent(bound(12)));
            let rt = primary.clone();
            let handle = std::thread::spawn(move || rt.submit_kv_batch(1, b));
            set_time(99);
            assert_eq!(primary.dispatch_batch(PEER_TIMEOUT)?, 1);
            assert_eq!(handle.join().unwrap()?, None);
            cluster.finish_primary(&followers, coord.committed_order())?;
        }
        {
            let cluster = RoutedCluster::open(dir.path())?;
            for r in &cluster.routers {
                r.project_secondary_tails()?;
            }
            let (coord, followers) = cluster.attach(dir.path(), 0, AuthorityTerm(2))?;
            let primary = &cluster.writers[0];
            let (c, f) = (KvCommitStatus::Committed, KvCommitStatus::ConditionFailed);
            assert_eq!(dispatch(primary, 12, batch.clone(), &[101, 101])?, f);
            assert_eq!(dispatch(primary, 1, batch.clone(), &[99, 100])?, f);
            assert_eq!(dispatch(primary, 3, batch.clone(), &[99, 99])?, c);
            set_time(999);
            let order = coord.committed_order();
            cluster.finish_primary(&followers, order)?;
            let ops = [KvOp::Put(LEFT, b"original")];
            let receipt = DeadlineReceipt::new(1, bound(3), &[KvGuard::Absent(LEFT)], &ops);
            for replica in &cluster.writers {
                let store = replica.pool().raw_store();
                store.flush_delta_overlay()?;
                let bytes = store.get(receipt.key())?.unwrap();
                assert_eq!(receipt.retained(&bytes)?, Some(true));
            }
            followers[0].promote_to_term(AuthorityTerm(3), order)?;
            drop((coord, followers));
            let (_coord, _followers) = cluster.attach(dir.path(), 1, AuthorityTerm(3))?;
            let new_primary = &cluster.writers[1];
            run_jobs(
                new_primary,
                vec![submit(new_primary, 1, encode(&[Put(LEFT, b"later")]))?],
            )?;
            assert_eq!(dispatch(new_primary, 3, batch.clone(), &[])?, c);
            cluster.routers[1]
                .demote_all_to_follower()
                .unwrap()
                .shutdown();
        }
        let cluster = RoutedCluster::open(dir.path())?;
        cluster.routers[1].project_secondary_tails()?;
        let rt = &cluster.writers[1];
        assert_eq!(
            rt.commit_conditional_before(1, &batch, bound(3), &mut CommitGuards::new())?,
            KvCommitStatus::Committed
        );
        assert_eq!(
            rt.pool().raw_store().get(LEFT)?.as_deref(),
            Some(b"later".as_slice())
        );
        Ok(())
    }
}

const A: DatasetId = DatasetId(7);
const B: DatasetId = DatasetId(8);

fn object(seed: u8) -> Bytes {
    let mut out = vec![0; 100 << 10];
    blake3::Hasher::new_keyed(&[seed; 32])
        .finalize_xof()
        .fill(&mut out);
    out.into()
}

fn put(rt: &Runtime, dataset: DatasetId, key: &str, body: &Bytes) -> Result<Completion> {
    let pending = rt.admit_put_internal(dataset, key.into(), Any, Vec::new(), None, 0)?;
    pending.submit(body, || Ok(1))
}

fn acknowledge(rt: &Runtime, dataset: DatasetId, key: &str, body: &Bytes) -> Result<()> {
    let job = put(rt, dataset, key, body)?;
    rt.dispatch_batch(Duration::ZERO)?;
    job.blocking_wait_object().map(drop)
}

fn assert_references(rt: &Runtime, body: &Bytes, expected: u64) {
    let cas = rt.pool().blob.fabric().unwrap().cas_index();
    chunk_with_super_features(&mut &body[..], Default::default(), |chunk, _| {
        let count = cas.refcount_of(ContentId::from_bytes(chunk)).unwrap_or(0);
        assert_eq!(count, expected);
        Ok(())
    })
    .unwrap();
}

fn assert_whole(rt: &Runtime, body: &Bytes) -> Result<()> {
    for (dataset, key) in [(B, "before"), (A, "over"), (A, "repeat"), (B, "after")] {
        let mut served = Vec::new();
        rt.copy_object(dataset, key, &mut served)?;
        assert!(served == body[..], "{key} is not whole");
    }
    Ok(())
}

fn collect(rt: &Arc<Runtime>) -> Result<()> {
    while rt.background_checkpoint(64)? > 0 {}
    let gc = crate::gc::OnlineGcEngine::for_runtime(rt.clone(), Default::default())?;
    gc.run_once(Default::default())?;
    let fabric = rt.pool().blob.fabric().unwrap();
    fabric.seal_active_slab()?;
    fabric.compact()?;
    (10..26).try_for_each(|seed| fabric.put(&object(seed)[..64 << 10]).map(drop))
}

fn seal_lock(rt: &Arc<Runtime>, body: &Bytes) -> Result<()> {
    let worm = rt.pool().worm_lock_store().with_durability(rt.clone());
    let target = WormLockTarget {
        scope: "bucket:b".into(),
        snapshot_id: "s".into(),
        branch_id: None,
        base_generation: worm.capture_baseline_snapshot()?,
        principal_id: "p".into(),
        reason: "r".into(),
    };
    let body = WormObjectInput::inline(9, "sealed", 1, body.to_vec(), Vec::new());
    let request = SealWormSnapshotReq {
        lock_id: "lock".into(),
        target,
        sealed_at_ms: model::time::now_ms(),
        retain_secs: 3600,
        sealed_by: "t".into(),
        objects: vec![body],
        pinned_receipts: Vec::new(),
    };
    worm.seal_worm_snapshot(&request).map(drop)
}

/// Shard 0 hands over at its lane publication, shard 3 at the append to shard 0's journal.
#[test]
fn uncertain_puts_keep_their_references_and_rejected_ones_release() -> Result<()> {
    for (routed, uncertain) in [(0, false), (0, true), (1, false), (1, true)] {
        let (dir, old, new) = (tempfile::tempdir()?, object(1), object(2));
        let open = || -> Result<(RoutedCluster, Arc<Runtime>)> {
            let cluster = RoutedCluster::open(dir.path())?;
            let rt = [&cluster.roots, &cluster.writers][routed][0].clone();
            Ok((cluster, rt))
        };
        let (cluster, rt) = open()?;
        let quorum = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
        acknowledge(&rt, B, "before", &new)?;
        acknowledge(&rt, A, "over", &old)?;
        acknowledge(&rt, A, "repeat", &old)?;
        while rt.background_checkpoint(64)? > 0 {}
        for follower in quorum.1.iter().filter(|_| uncertain) {
            follower.promote_to_term(AuthorityTerm(2), 0)?;
        }
        let jobs = [put(&rt, A, "over", &new)?, put(&rt, A, "repeat", &new)?];
        rt.dispatch_batch(Duration::ZERO)?;
        for answer in jobs.map(Completion::blocking_wait_object) {
            assert!(matches!(
                (uncertain, answer),
                (true, Err(Error::OutcomeUnknown(_))) | (false, Ok(_))
            ));
        }
        drop((quorum, cluster, rt));
        drop(open()?); // The journal is replayed twice.
        let (cluster, rt) = open()?;
        assert_references(&rt, &new, 3);
        assert_references(&rt, &old, 2);
        let quorum = cluster.attach(dir.path(), 0, AuthorityTerm(3))?;
        acknowledge(&rt, B, "after", &new)?; // Commits what the journal still holds.
        acknowledge(&rt, A, "repeat", &new)?;
        assert_whole(&rt, &new)?;
        collect(&rt)?;
        if !uncertain {
            let job = put(&rt, A, "pressure", &object(5))?;
            let mut rest = rt.pool().raw_store().reserve_pages(0)?;
            while rest.grow(1).is_ok() {}
            let order = cluster.roots[0].last_order();
            rt.dispatch_batch(Duration::ZERO)?;
            assert!(matches!(
                job.blocking_wait_object(),
                Err(Error::ResourceExhausted(_))
            ));
            assert_eq!(cluster.roots[0].last_order(), order);
            assert_references(&rt, &object(5), 0);
        }
        cluster.roots[0].append_leadership_barrier(4)?; // The next append is rejected.
        let answer = acknowledge(&rt, A, "rejected", &object(3));
        assert!(matches!(answer, Err(Error::Conflict(_))));
        drop((quorum, cluster, rt));
        let (cluster, rt) = open()?;
        assert_whole(&rt, &new)?;
        assert_references(&rt, &new, 4);
        assert_references(&rt, &old, 0);
        assert_references(&rt, &object(3), 0);
        // A lock seal goes through the bridge, and an uncertain one keeps its extents.
        let term = AuthorityTerm(5);
        let quorum = cluster.attach_with(dir.path(), 0, term, move |peer| match uncertain {
            true => Arc::new(GatedPeer {
                inner: peer,
                first_append: AtomicBool::new(false),
                entered: None,
            }),
            false => peer,
        })?;
        let writer = rt.clone();
        let seal = std::thread::spawn(move || seal_lock(&writer, &object(4)));
        assert_eq!(rt.dispatch_batch(Duration::from_secs(3))?, 1);
        let sealed = seal.join().unwrap();
        assert!(matches!(
            (uncertain, sealed),
            (true, Err(Error::OutcomeUnknown(_))) | (false, Ok(()))
        ));
        drop((quorum, cluster, rt));
        let (_cluster, rt) = open()?;
        collect(&rt)?;
        assert_references(&rt, &object(4), 1);
    }
    let dir = tempfile::tempdir()?;
    let cluster = RoutedCluster::open(dir.path())?;
    let (coord, _peers) = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
    let rt = &cluster.writers[0];
    rt.append_leadership_barrier(2)?;
    let answer = acknowledge(rt, A, "local-proof", &object(1));
    assert_eq!(coord.committed_order(), 1);
    assert!(
        matches!(answer, Err(Error::OutcomeUnknown(_))),
        "{answer:?}"
    );
    Ok(())
}
