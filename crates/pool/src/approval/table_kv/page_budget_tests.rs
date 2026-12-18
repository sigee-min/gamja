use super::*;
use crate::{
    approval::{Completion, Footprint, Resource, Runtime, runtime::Action},
    test_support::{create_image, grp_id, rep_id},
};
use contracts::{
    controller::{VoteReply, VoteRequest},
    replication::{
        AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply,
        ReadFenceRequest, ReplicaId, ReplicateReply, ReplicatedBatch,
    },
};
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
};
use std::{
    cell::Cell,
    path::Path,
    sync::{atomic::AtomicBool, mpsc},
};
use volume::{Limits, block_container::RingLane, journal::approval::Access};

thread_local! {
    pub(super) static FORCE_PROJECTION_BUDGET_TRIP: Cell<bool> = const { Cell::new(false) };
}

const PEER_TIMEOUT: Duration = Duration::from_secs(3);
const LEFT: &[u8] = b"\x82tbl/budget-left";
const RIGHT: &[u8] = b"\x82tbl/budget-right";

use TableKvOp::{AssertAbsent, AssertEq, Delete, Put};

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

enum Gate {
    FirstAppend(AtomicBool),
    ReadFence(Arc<AtomicBool>),
}

struct GatedPeer {
    inner: Arc<ReplicaApplier>,
    gate: Gate,
    entered: mpsc::Sender<mpsc::Sender<()>>,
}

impl GatedPeer {
    fn pause(&self, target: u64) {
        let (release, blocked) = mpsc::channel();
        self.entered.send(release).unwrap();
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
        if matches!(&self.gate, Gate::FirstAppend(armed) if armed.swap(false, Ordering::AcqRel)) {
            self.pause(batch.entries.last().unwrap().order);
        }
        self.inner.replicate_batch(batch)
    }
    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        if matches!(&self.gate, Gate::ReadFence(armed) if armed.load(Ordering::Acquire)) {
            self.pause(request.read_order);
        }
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
            let router = Arc::new(crate::MicroStoreRouter::open_with_image_capacity(
                crate::MicroStoreConfig {
                    limits: limits.clone(),
                    ..crate::MicroStoreConfig::default()
                },
                vec![crate::DiskSpec {
                    disk_id: format!("disk-{replica}"),
                    control_path: path.join("disk.img"),
                    devices: Vec::new(),
                    media_class: placement::MediaClass::Nvme,
                    shards_override: Some(4),
                }],
                32 << 20,
            )?);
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
                    gate: Gate::FirstAppend(AtomicBool::new(true)),
                    entered: entered.clone(),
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
fn approved_projection_uses_replicated_ceiling_in_oversized_wal_path() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let value = vec![19; MAX_VALUE_BYTES];
    let path = dir.path().join("fallback.img");
    let pool = crate::Pool::create_image(&path, 24 << 20, Limits::default())?;
    let wal_limit = pool
        .raw_store()
        .block_container()
        .ring_wal(RingLane::OverlayWal)
        .max_payload_len();
    let count = wal_limit / MAX_VALUE_BYTES + 1;
    let local_limit = count * (MAX_VALUE_BYTES + 64) + 128;
    let limits = Limits {
        max_write_bytes: local_limit,
        max_transfer_bytes: local_limit + PAGE_BYTES,
        ..Limits::default()
    };
    drop(pool);

    let runtime = Runtime::open(&[path], limits)?;
    let store = runtime.pool().raw_store();
    let keys: Vec<_> = (0..count)
        .map(|i| [b"\x82tbl/".as_slice(), format!("fb-{i}").as_bytes()].concat())
        .collect();
    let mut ops: Vec<_> = keys.iter().map(|k| TableKvOp::Put(k, &value)).collect();
    ops.push(TableKvOp::AssertAbsent(&keys[0]));
    let frame = encode(&ops);
    assert!(matches!(
        apply_tkv1_bytes(&store, &frame),
        Err(Error::ResourceExhausted(_))
    ));
    let prev = runtime.last_order();
    run_jobs(&runtime, vec![submit(&runtime, 1, frame)?])?;
    assert_eq!(
        (runtime.last_order(), store.overlay_pending_ops()),
        (prev + 1, 0)
    );
    for key in &keys {
        assert_eq!(store.get(key)?.as_deref(), Some(value.as_slice()));
    }
    Ok(())
}

#[test]
fn forced_budget_trip_after_append_is_outcome_unknown_and_counted() -> Result<()> {
    let dir = tempfile::tempdir()?;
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

#[test]
fn routed_cow_reserves_cursor_before_append_and_replays_at_both_limits() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_write_operations: 8,
        max_write_bytes: 64 << 10,
        ..Limits::default()
    };
    let schema = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/meta/schema";
    let keys: Vec<_> = (0..6)
        .map(|i| [b"\x82tbl/row-".as_slice(), &[i]].concat())
        .collect();
    let fixed = schema.len() + keys.iter().map(|k| k.len() + 1).sum::<usize>();
    let fitting = limits.max_write_bytes - fixed - 56;
    let value = vec![7; fitting + 1];
    let frame = |size, extra| {
        let mut ops = vec![Put(schema, &value[..size])];
        ops.extend(keys.iter().map(|k| Put(k, b"x")));
        if extra {
            ops.push(Put(RIGHT, b"x"));
        }
        encode(&ops)
    };

    drop(RoutedCluster::open(dir.path())?);
    let cluster = RoutedCluster::open_with_limits(dir.path(), limits.clone())?;
    let (coord, followers) =
        attach_with(dir.path(), &cluster.roots[..2], 0, AuthorityTerm(1), |p| p)?;
    for router in &cluster.routers[1..] {
        router.set_all_follower_mode();
    }
    cluster.writers[0].attach_quorum(coord.clone())?;
    let primary = &cluster.writers[0];
    let (root_order, local_order) = (cluster.roots[0].last_order(), primary.last_order());
    for body in [frame(1, true), frame(fitting + 1, false)] {
        let job = submit(primary, 1, body)?;
        assert_eq!(primary.dispatch_batch(Duration::ZERO)?, 1);
        assert!(matches!(
            job.blocking_wait(),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(
            (cluster.roots[0].last_order(), primary.last_order()),
            (root_order, local_order)
        );
    }
    run_jobs(primary, vec![submit(primary, 1, frame(fitting, false))?])?;
    let committed = coord.committed_order();
    followers[0].replicated_log().commit_through(committed)?;
    cluster.routers[0]
        .demote_all_to_follower()
        .expect("primary")
        .shutdown();
    followers[0].promote_to_term(AuthorityTerm(2), committed)?;
    let log = cluster.roots[0].read_replicated_log(root_order, None, 1, 128 << 10, true)?;
    let e = &log.entries[0];
    cluster.roots[2].append_replicated_batch(&[volume::journal::approval::ReplicatedRecord {
        order: e.order,
        epoch: e.epoch,
        term: e.term,
        origin_incarnation: e.origin_incarnation,
        origin_sequence: e.origin_sequence,
        mutation: &e.mutation,
        payload: e.payload.as_deref().unwrap(),
    }])?;
    drop((followers, coord, cluster));

    let reopened = RoutedCluster::open_with_limits(dir.path(), limits)?;
    for (i, writer) in reopened.writers.iter().enumerate() {
        reopened.routers[i].project_secondary_tails()?;
        reopened.roots[i].project_through(committed)?;
        let store = writer.pool().raw_store();
        assert_eq!(store.get(schema)?.as_deref(), Some(&value[..fitting]));
        assert!(store.get(RIGHT)?.is_none());
    }
    Ok(())
}

mod exclusive_deadline {
    use super::*;
    use contracts::storage::{
        KvCommitDeadline, KvCommitStatus, KvDurabilityPort, NoopKvDurabilityPort,
    };
    use deadline::DeadlinePhase::{Decide, Intent};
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
        let handle =
            std::thread::spawn(move || submitter.commit_conditional_before(1, &batch, bound(id)));
        for &time in times {
            set_time(time);
            assert_eq!(rt.dispatch_batch(Duration::from_secs(3))?, 1);
        }
        handle.join().unwrap()
    }

    fn q(
        rt: &Runtime,
        scope: u64,
        frame: &Bytes,
        phase: deadline::DeadlinePhase,
    ) -> Result<Completion> {
        submit_op(rt, scope, frame.clone(), Some(phase))
    }

    #[test]
    fn lost_wal_ack_and_local_boundary_retry_and_restart() -> Result<()> {
        struct Unsupported;
        impl KvDurabilityPort for Unsupported {}
        let dir = tempfile::tempdir()?;
        let batch = encode(&[AssertAbsent(LEFT), Put(LEFT, b"first")]);
        assert!(
            Unsupported
                .commit_conditional_before(1, &batch, bound(1))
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
                rt.commit_conditional_before(1, &batch, bound(8)),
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
                rt.commit_conditional_before(1, &batch, bound(8))?,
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
                    NoopKvDurabilityPort.commit_conditional_before(1, &batch, deadline)?,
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
                rt.commit_conditional_before(1, &batch, bound(1))?,
                KvCommitStatus::ConditionFailed
            );
            assert!(
                unbridged(bound(4))? && store.get(LEFT)?.as_deref() == Some(b"first".as_slice())
            );
            rt.commit_kv_ops(1, &encode(&[Put(LEFT, b"later")]))?;
        }
        let cluster = RoutedCluster::open(&local_dir)?;
        let rt = &cluster.writers[0];
        set_time(500);
        assert_eq!(
            rt.commit_conditional_before(1, &batch, bound(4))?,
            KvCommitStatus::Committed
        );
        assert!(matches!(
            rt.commit_conditional_before(
                1,
                &batch,
                KvCommitDeadline {
                    before_ms: 501,
                    ..bound(4)
                }
            ),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            rt.commit_conditional_before(1, &encode(&[Put(LEFT, b"other")]), bound(4)),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            rt.pool().raw_store().get(LEFT)?.as_deref(),
            Some(b"later".as_slice())
        );
        Ok(())
    }

    #[test]
    fn concurrent_attempts_share_one_decision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cluster = RoutedCluster::open(dir.path())?;
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let [first, second] = [99, 100]
            .map(|now| {
                let (rt, gate) = (cluster.writers[0].clone(), barrier.clone());
                std::thread::spawn(move || {
                    let batch = encode(&[AssertAbsent(LEFT), Put(LEFT, b"one")]);
                    set_time(now);
                    gate.wait();
                    rt.commit_conditional_before(1, &batch, bound(5))
                })
            })
            .map(|t| t.join().unwrap().unwrap());
        assert_eq!(first, second);
        assert_eq!(
            cluster.writers[0].pool().raw_store().get(LEFT)?.is_some(),
            first == KvCommitStatus::Committed
        );
        Ok(())
    }

    #[test]
    fn expired_quorum_entry_preserves_ordinary_neighbor() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cluster = RoutedCluster::open(dir.path())?;
        let armed = Arc::new(AtomicBool::new(false));
        let (entered, fences) = mpsc::channel();
        let (coord, followers) =
            attach_with(dir.path(), &cluster.roots, 0, AuthorityTerm(1), |inner| {
                Arc::new(GatedPeer {
                    inner,
                    gate: Gate::ReadFence(armed.clone()),
                    entered: entered.clone(),
                })
            })?;
        let rt = &cluster.writers[0];
        rt.attach_quorum(coord.clone())?;
        for router in &cluster.routers[1..] {
            router.set_all_follower_mode();
        }
        let frame = encode(&[Put(LEFT, b"expired")]);
        set_time(99);
        run_jobs(rt, vec![q(rt, 1, &frame, Intent(bound(31)))?])?;
        let guarded = q(rt, 1, &frame, Decide(bound(31)))?;
        let ordinary = submit(rt, 2, encode(&[Put(RIGHT, b"ordinary")]))?;

        let clock = ManualClock::arc(99);
        armed.store(true, Ordering::Release);
        let (dispatcher, delayed) = (rt.clone(), clock.clone());
        let handle = std::thread::spawn(move || {
            DeadlineReceipt::set_test_clock(delayed);
            dispatcher.dispatch_batch(Duration::ZERO)
        });
        let releases = [(); 2].map(|_| fences.recv_timeout(PEER_TIMEOUT).unwrap());
        armed.store(false, Ordering::Release);
        clock.set_ms(100);
        for r in releases {
            r.send(()).unwrap();
        }
        assert_eq!(handle.join().unwrap()?, 2);
        guarded.blocking_wait()?;
        ordinary.blocking_wait()?;
        set_time(1);
        assert_eq!(
            rt.commit_conditional_before(1, &frame, bound(31))?,
            KvCommitStatus::ConditionFailed
        );
        cluster.finish_primary(&followers, coord.committed_order())?;
        for replica in &cluster.writers {
            let store = replica.pool().raw_store();
            assert!(
                store.get(LEFT)?.is_none()
                    && store.get(RIGHT)?.as_deref() == Some(b"ordinary".as_slice())
            );
        }
        Ok(())
    }

    #[test]
    fn distinct_scopes_and_ordinary_prefix_edits_converge_across_replay() -> Result<()> {
        // 1. Two scopes racing on AssertAbsent(LEFT) commit exactly one and replay identically.
        let dir = tempfile::tempdir()?;
        let requests = [
            (1, bound(41), b"first".as_slice()),
            (2, bound(42), b"second".as_slice()),
        ]
        .map(|(s, d, v)| (s, d, v, encode(&[AssertAbsent(LEFT), Put(LEFT, v)])));
        let verify = |rt: &Runtime| -> Result<Vec<KvCommitStatus>> {
            let statuses: Vec<_> = requests
                .iter()
                .map(|(s, d, v, frame)| -> Result<_> {
                    let st = rt.commit_conditional_before(*s, frame, *d)?;
                    if st == KvCommitStatus::Committed {
                        assert_eq!(rt.pool().raw_store().get(LEFT)?.as_deref(), Some(*v));
                    }
                    Ok(st)
                })
                .collect::<Result<_>>()?;
            assert_eq!(
                statuses
                    .iter()
                    .filter(|&&s| s == KvCommitStatus::Committed)
                    .count(),
                1
            );
            assert!(statuses.contains(&KvCommitStatus::ConditionFailed));
            Ok(statuses)
        };
        let expected = {
            let race = dir.path().join("race");
            let cluster = RoutedCluster::open(&race)?;
            let (coord, followers) = cluster.attach(&race, 0, AuthorityTerm(1))?;
            let rt = &cluster.writers[0];
            set_time(99);
            for phase in [Intent, Decide] {
                let jobs = requests
                    .iter()
                    .map(|(s, d, _, frame)| q(rt, *s, frame, phase(*d)))
                    .collect::<Result<Vec<_>>>()?;
                run_jobs(rt, jobs)?;
            }
            set_time(101);
            let expected = verify(rt)?;
            cluster.finish_primary(&followers, coord.committed_order())?;
            expected
        };
        let reopened = RoutedCluster::open(&dir.path().join("race"))?;
        for (router, writer) in reopened.routers.iter().zip(&reopened.writers) {
            router.project_secondary_tails()?;
            assert_eq!(verify(writer)?, expected);
        }

        // 2. Decide observes preceding successful ordinary prefix edits and ignores failed ones.
        let prefix = dir.path().join("prefix");
        let cluster = RoutedCluster::open(&prefix)?;
        let (coord, followers) = cluster.attach(&prefix, 0, AuthorityTerm(1))?;
        let rt = &cluster.writers[0];
        let frame = encode(&[
            AssertEq(LEFT, b"visible"),
            AssertAbsent(RIGHT),
            Put(LEFT, b"accepted"),
        ]);
        run_jobs(rt, vec![q(rt, 4, &frame, Intent(bound(43)))?])?;
        // Reuse scope 4 after scheduler rotation so scopes 1..=3 precede Decide in the same batch.
        let jobs = vec![
            q(rt, 4, &frame, Decide(bound(43)))?,
            submit(rt, 1, encode(&[Put(RIGHT, b"temporary")]))?,
            submit(
                rt,
                2,
                encode(&[
                    AssertEq(RIGHT, b"temporary"),
                    Delete(RIGHT),
                    Put(LEFT, b"visible"),
                ]),
            )?,
            submit(rt, 3, encode(&[AssertAbsent(LEFT), Put(LEFT, b"rejected")]))?,
        ];
        set_time(99);
        run_jobs(rt, jobs)?;
        assert_eq!(
            rt.commit_conditional_before(4, &frame, bound(43))?,
            KvCommitStatus::Committed
        );
        cluster.finish_primary(&followers, coord.committed_order())?;
        for replica in &cluster.writers {
            let store = replica.pool().raw_store();
            assert_eq!(store.get(LEFT)?.as_deref(), Some(b"accepted".as_slice()));
            assert!(store.get(RIGHT)?.is_none());
        }
        Ok(())
    }

    #[test]
    fn quorum_intent_and_delayed_decision_survive_promotion_and_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let batch = encode(&[AssertAbsent(LEFT), Put(LEFT, b"original")]);
        // 1. Intent-only commit across restart requires a new decision; fresh deadline commits across promotion & restart.
        {
            let cluster = RoutedCluster::open(dir.path())?;
            let (coord, followers) = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
            let primary = &cluster.writers[0];
            let mut b = ValidatedTableKvBatch::new(&primary.pool().raw_store(), batch.clone())?;
            b.deadline = Some(Intent(bound(12)));
            let rt = primary.clone();
            let handle = std::thread::spawn(move || rt.submit_table_batch(1, b));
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
            rt.commit_conditional_before(1, &batch, bound(3))?,
            KvCommitStatus::Committed
        );
        assert_eq!(
            rt.pool().raw_store().get(LEFT)?.as_deref(),
            Some(b"later".as_slice())
        );
        Ok(())
    }
}
