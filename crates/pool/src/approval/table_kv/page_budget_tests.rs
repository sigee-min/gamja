use super::*;
use crate::{
    approval::{Completion, Footprint, Resource, Runtime, runtime::Action},
    test_support::{create_image, grp_id, rep_id},
};
use contracts::{
    replication::AuthorityTerm,
    slab::acquisition::{TableBatch, row},
};
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
};
use replication::{
    Timer,
    simulation::{Cut, Event, History, Link, Simulation},
};
use std::{cell::Cell, path::Path};
use volume::journal::approval::with_dispatch;
use volume::{Limits, journal::approval::Access};

thread_local! {
    pub(super) static FORCE_PROJECTION_BUDGET_TRIP: Cell<bool> = const { Cell::new(false) };
}

const LEFT: &[u8] = b"\x82tbl/budget-left";
const RIGHT: &[u8] = b"\x82tbl/budget-right";

use TableKvOp::{AssertAbsent, Delete, Put};

fn encode(ops: &[TableKvOp<'_>]) -> Bytes {
    Bytes::from(contracts::table::encode_tkv1_ops(ops.iter().copied(), 64).unwrap())
}

fn submit(rt: &Runtime, table: u64, body: Bytes) -> Result<Completion> {
    let batch = ValidatedTableKvBatch::new(&rt.pool().raw_store(), body)?;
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

fn attach_with(
    dir: &Path,
    replicas: &[Arc<Runtime>],
    primary: usize,
    term: AuthorityTerm,
    sim: Option<Arc<Simulation>>,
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
            client: applier.clone(),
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
    let mut config = QuorumConfig::new(group, replica, term);
    config.network = sim.map(|s| s as Arc<dyn replication::Network>);
    let coord = QuorumCoordinator::new(config, peers, Arc::new(ReplState::new(store)), log)?;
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
            let config = crate::MicroStoreConfig::default();
            crate::microstore::create_missing_images(&config, &disks, 32 << 20)?;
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

    fn attach_with(
        &self,
        dir: &Path,
        primary: usize,
        term: AuthorityTerm,
        sim: Option<Arc<Simulation>>,
    ) -> Result<(Arc<QuorumCoordinator>, Vec<Arc<ReplicaApplier>>)> {
        let (coord, peers) = attach_with(dir, &self.roots, primary, term, sim)?;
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
    let sim = Simulation::new(4717, "3 replicas x 4 shards");
    let (coord, followers) =
        cluster.attach_with(dir.path(), 0, AuthorityTerm(1), Some(sim.clone()))?;
    sim.link(rep_id(2), Link::Delay(20_000));
    coord.read_fence(coord.committed_order())?;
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
    let held = followers[0].last_log().order;
    assert!(held < committed_order);
    assert!(matches!(
        followers[0]
            .replicated_log()
            .commit_through(committed_order),
        Err(Error::Corruption(_))
    ));
    sim.link(rep_id(2), Link::Open);
    sim.run_until(sim.now() + 20_000);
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
    let (coord, followers) = cluster.attach_with(dir.path(), 1, AuthorityTerm(2), None)?;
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
        let mut write = prepare_batch(&store, 1, batch, Arc::default())?;
        write.bind([7; 16], order, 1, 3)?;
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
        let log = rt.read_replicated_log(n - 1, None, 1, usize::MAX, true)?;
        let entry = &log.entries[0];
        let body = entry.payload.as_deref().unwrap();
        let origin = ProjectionOrigin::for_mutation([7; 16], n, 1, 1, &entry.mutation, body)?;
        assert!(origin.persisted(&store)?);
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
    let (coord, followers) = attach_with(dir.path(), &replicas, 0, AuthorityTerm(1), None)?;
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
        let (coord, followers) = cluster.attach_with(dir.path(), 0, AuthorityTerm(1), None)?;
        let primary = &cluster.writers[0];
        let frame = encode(&[Put(LEFT, b"ok")]);
        let start = std::time::Instant::now();
        for _ in 0..48 {
            let job = submit(primary, 1, frame.clone())?;
            assert_eq!(primary.dispatch_batch(Duration::ZERO)?, 1);
            job.blocking_wait()?;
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

    fn drive<T, const N: usize>(
        rt: &Arc<Runtime>,
        times: [u64; N],
        client: impl FnOnce() -> T,
    ) -> T {
        let dispatcher = rt.clone();
        let times = std::cell::RefCell::new(times.into_iter());
        with_dispatch(
            move || {
                if let Some(time) = times.borrow_mut().next() {
                    set_time(time);
                }
                assert_eq!(dispatcher.dispatch_batch(Duration::ZERO).unwrap(), 1);
            },
            client,
        )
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
    fn quorum_intent_and_delayed_decision_survive_promotion_and_restart() -> Result<()> {
        for cut in [
            Cut::BeforeSync,
            Cut::LostCompletion { after: 1 },
            Cut::Delay(2),
        ] {
            let dir = tempfile::tempdir()?;
            let sim = Simulation::new(4713, "3 replicas x 4 shards");
            let cluster = RoutedCluster::open(dir.path())?;
            let (coord, followers) =
                cluster.attach_with(dir.path(), 0, AuthorityTerm(1), Some(sim.clone()))?;
            let rt = &cluster.roots[0];
            let floor = coord.committed_order();
            sim.arm(cut);
            sim.link(rep_id(2), Link::LoseReply);
            sim.link(rep_id(3), Link::Partition);
            let edit = encode(&[AssertAbsent(RIGHT), Put(RIGHT, b"pending")]);
            let result = volume::device::with_journal_disk(sim.clone(), || {
                drive(rt, [], || rt.commit_table_kv_batch_conditional(1, edit))
            });
            assert!(result.is_err());
            assert_eq!(coord.committed_order(), floor);
            assert_eq!(
                followers[0].last_log().order > floor,
                matches!(cut, Cut::Delay(_))
            );
            coord.step_down(coord.term());
            drop((coord, followers, cluster));
            assert_eq!(sim.crash() > 0, cut == Cut::BeforeSync);
            let reopened = RoutedCluster::open(dir.path())?;
            assert_eq!(
                reopened.roots[0].last_order() > floor,
                cut != Cut::BeforeSync
            );
            for root in reopened.roots {
                assert_eq!(root.projected_order(), floor);
                assert!(root.pool().raw_store().get(RIGHT)?.is_none());
            }
        }
        for seed in [4713, 4717] {
            let sim = Simulation::new(seed, "3 replicas x 4 shards");
            assert!(run(sim.clone(), false)?);
            let trace = sim.trace();
            let saved = serde_json::to_vec(&trace).unwrap();
            let mut first = None;
            for wrong in [true, true, false] {
                let replay = Simulation::replay(serde_json::from_slice(&saved).unwrap());
                assert_eq!(run(replay.clone(), wrong)?, !wrong);
                let prefix = replay.trace();
                if wrong {
                    assert_eq!(prefix.events, trace.events[..prefix.events.len()]);
                    let step = prefix.events.len();
                    assert!(step < trace.events.len());
                    eprintln!("seed {seed} first divergence at event {step}");
                    assert_eq!(*first.get_or_insert(step), step);
                    assert!(matches!(
                        prefix.events.last(),
                        Some((_, Event::Observe(key, _))) if key == LEFT
                    ));
                } else {
                    assert_eq!(prefix, trace);
                }
            }
        }
        Ok(())
    }

    fn run(sim: Arc<Simulation>, wrong: bool) -> Result<bool> {
        const ROW: &[u8] = b"\x82tbl/\0\0\0\0\0\0\0\x01/row/key";
        const BODY: &[u8] = b"external body";
        volume::device::with_journal_disk(sim.clone(), || {
            let dir = tempfile::tempdir()?;
            let batch = encode(&[AssertAbsent(LEFT), Put(LEFT, b"original")]);
            let mut history = History::default();
            sim.action("intent");
            {
                let cluster = RoutedCluster::open(dir.path())?;
                let (coord, followers) =
                    cluster.attach_with(dir.path(), 0, AuthorityTerm(1), Some(sim.clone()))?;
                let primary = &cluster.writers[0];
                let mut b = ValidatedTableKvBatch::new(&primary.pool().raw_store(), batch.clone())?;
                b.deadline = Some(Intent(bound(12)));
                set_time(99);
                assert_eq!(drive(primary, [], || primary.submit_kv_batch(1, b))?, None);
                cluster.finish_primary(&followers, coord.committed_order())?;
            }
            sim.crash();
            sim.action("reopen and decide");
            {
                let cluster = RoutedCluster::open(dir.path())?;
                for r in &cluster.routers {
                    r.project_secondary_tails()?;
                }
                let (coord, followers) =
                    cluster.attach_with(dir.path(), 0, AuthorityTerm(2), Some(sim.clone()))?;
                let primary = &cluster.writers[0];
                let (c, f) = (KvCommitStatus::Committed, KvCommitStatus::ConditionFailed);
                sim.link(rep_id(2), Link::Partition);
                sim.link(rep_id(3), Link::LoseNext);
                assert!(primary.read_fence().is_err());
                sim.link(rep_id(2), Link::Open);
                primary.read_fence()?;
                sim.link(rep_id(2), Link::LoseNext);
                sim.link(rep_id(3), Link::DuplicateNext);
                for (id, times, expected) in
                    [(12, [101, 101], f), (1, [99, 100], f), (3, [99, 99], c)]
                {
                    sim.action(&format!("conditional {id} {times:?}"));
                    let status = drive(primary, times, || {
                        primary.commit_conditional_before(1, &batch, bound(id))
                    })?;
                    assert_eq!(status, expected);
                    history.complete(id as u64, LEFT, Some(b"original"), status == c);
                }
                let store = primary.pool().raw_store();
                assert!(cluster.roots[0].pool().raw_store().get(LEFT)?.is_none());
                if wrong {
                    history.complete(7, LEFT, None, true);
                }
                if !history.check(&sim, LEFT, store.get(LEFT)?.as_deref()) {
                    // Stop at the first mismatch, without a graceful handoff RPC.
                    coord.step_down(coord.term());
                    return Ok(false);
                }
                sim.action("publish external row");
                drive(primary, [], || -> Result<()> {
                    let mut group = primary.clone().table_acquisitions()?.unwrap();
                    group.put(BODY)?;
                    let value = row::encode(group.references())?;
                    let edit = encode(&[AssertAbsent(ROW), Put(ROW, &value)]);
                    let applied = group
                        .publish(1, TableBatch::Owner(&edit), None, &[], &mut [])?
                        .is_some();
                    assert!(applied);
                    history.complete(4, ROW, Some(BODY), applied);
                    Ok(())
                })?;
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
                sim.action("promote");
                followers[0].promote_to_term(AuthorityTerm(3), order)?;
                drop((coord, followers));
                let (_coord, _followers) =
                    cluster.attach_with(dir.path(), 1, AuthorityTerm(3), Some(sim.clone()))?;
                let new_primary = &cluster.writers[1];
                sim.action("delete and recreate");
                for (id, value) in [(5, None), (6, Some(b"later".as_slice()))] {
                    let op = value.map_or(Delete(LEFT), |v| Put(LEFT, v));
                    let ok = drive(new_primary, [], || {
                        new_primary.commit_table_kv_batch_conditional(1, encode(&[op]))
                    })?;
                    assert!(ok);
                    history.complete(id, LEFT, value, ok);
                    assert!(history.check(
                        &sim,
                        LEFT,
                        new_primary.pool().raw_store().get(LEFT)?.as_deref()
                    ));
                }
                sim.action("gc tick");
                new_primary.pool().raw_store().reclaim_eligible_segments()?;
                let retry = drive(new_primary, [], || {
                    new_primary.commit_conditional_before(1, &batch, bound(3))
                })?;
                assert_eq!(retry, c);
                history.complete(3, LEFT, Some(b"original"), retry == c);
                cluster.routers[1]
                    .demote_all_to_follower()
                    .unwrap()
                    .shutdown();
            }
            sim.crash();
            sim.action("recover");
            let cluster = RoutedCluster::open(dir.path())?;
            cluster.routers[0].project_secondary_tails()?;
            let source = cluster.writers[0].pool();
            let bytes = source.raw_store().get(ROW)?.unwrap();
            let refs = row::decode(&bytes)?;
            let body = source.blob.slab().get(&refs[0].1)?;
            let cas = source.blob.fabric().unwrap().cas_index();
            assert_eq!(cas.refcount_of(refs[0].1.content_id), Some(1));
            assert_eq!(cas.live_bytes(), u64::from(refs[0].1.stored_len));
            assert!(history.check(&sim, ROW, Some(&body)));
            cluster.routers[1].project_secondary_tails()?;
            let rt = &cluster.writers[1];
            assert_eq!(
                rt.commit_conditional_before(1, &batch, bound(3))?,
                KvCommitStatus::Committed
            );
            let store = rt.pool().raw_store();
            Ok(history.check(&sim, LEFT, store.get(LEFT)?.as_deref()))
        })
    }
}
