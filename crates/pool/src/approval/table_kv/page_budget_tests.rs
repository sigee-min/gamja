use super::*;
use crate::{
    approval::{Completion, Runtime, runtime::Action},
    gc::OnlineGcEngine,
    test_support::{create_image, grp_id, rep_id},
};
use contracts::{
    replication::AuthorityTerm,
    slab::acquisition::{TableBatch, row},
};
use replication::ApprovalApplyPort as _;
use replication::{
    CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState,
    ReplicaApplier,
};
use replication::{
    Timer,
    simulation::{Cut, Event, History, Link, Simulation},
};
use std::{cell::Cell, path::Path};
use volume::journal::approval::with_dispatch;
use volume::{
    Limits,
    journal::approval::{Charge, Service},
};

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
        batch.footprint(),
        Charge {
            service: Some(Service::Keyed),
            owner: table,
            bytes: batch.payload_len(),
        },
        None,
        batch.payload_len(),
    )?;
    pending.submit(
        Action::TableKvBatch(table, batch, Arc::new(OnceLock::new())),
        0,
    )
}

fn open_replica(
    dir: &Path,
    replicas: &[Arc<Runtime>],
    index: usize,
    voters: usize,
    budget: u64,
) -> Result<ReplicaApplier> {
    let runtime = &replicas[index];
    let store = runtime.pool().raw_store();
    let id = index as u8 + 1;
    let mut disks =
        contracts::replication::Disks::from([(rep_id(id), store.block_container().store_id())]);
    if let Some(route) = runtime.shard_project_hook() {
        let extra = 1 + u8::from(runtime.last_order() != 0 && voters == 3);
        for n in 1..=extra {
            let device = route(n.into())?
                .pool()
                .raw_store()
                .block_container()
                .store_id();
            disks.insert(rep_id(id + 10 * n), device);
        }
    }
    let archive = dir.join(format!("archive-{index}"));
    ReplicaApplier::new(
        replication::derive_shard_group_id(grp_id(123), runtime.shard_id()),
        rep_id(index as u8 + 1),
        runtime.clone(),
        Arc::new(ReplState::new(store.clone())),
        Arc::new(CatchupLog::open(archive, store.clone(), budget)?),
        (1..=voters as u8).map(rep_id),
        disks,
    )
}

fn attach_with(
    dir: &Path,
    replicas: &[Arc<Runtime>],
    primary: usize,
    voters: usize,
    budget: u64,
    sim: Option<Arc<Simulation>>,
) -> Result<(Arc<QuorumCoordinator>, Vec<Arc<ReplicaApplier>>)> {
    let (mut appliers, mut peers) = (Vec::new(), Vec::new());
    for (index, runtime) in replicas.iter().enumerate() {
        if index == primary {
            continue;
        }
        runtime.set_follower_mode();
        let applier = Arc::new(open_replica(dir, replicas, index, voters, budget)?);
        let replica = applier.replica_id();
        peers.push(QuorumPeer {
            replica,
            node: format!("replica-{index}"),
            client: applier.clone(),
        });
        appliers.push(applier);
    }
    let runtime = &replicas[primary];
    let candidate = Arc::new(open_replica(dir, replicas, primary, voters, budget)?);
    let mut config = QuorumConfig::new(candidate.group(), candidate.replica_id());
    config.network = sim.map(|s| s as Arc<dyn replication::Network>);
    let coord = candidate.campaign(config, peers)?;
    runtime.attach_quorum(coord.clone())?;
    appliers.push(candidate);
    Ok((coord, appliers))
}

#[test]
fn a_collection_pass_begun_under_one_term_retires_nothing_under_the_next() -> Result<()> {
    use model::{DatasetId, ObjectCondition, ObjectReference};

    let dir = tempfile::tempdir()?;
    let img = dir.path().join("term.img");
    drop(crate::Pool::create_image(
        &img,
        128 << 20,
        Limits::default(),
    )?);
    let runtimes = [Runtime::open(&[img], Limits::default())?];
    let rt = &runtimes[0];
    let slow = OnlineGcEngine::for_runtime(
        rt.clone(),
        crate::gc::OnlineGcConfig {
            max_bytes_per_sec: 1,
            ..Default::default()
        },
    )?;
    let fast = OnlineGcEngine::for_runtime(rt.clone(), Default::default())?;
    let member = rt.clone();
    with_dispatch(
        move || _ = member.dispatch_batch(Duration::ZERO).unwrap(),
        || -> Result<()> {
            let elect = || {
                let budget = DEFAULT_MAX_CATCHUP_BYTES;
                attach_with(dir.path(), &runtimes, 0, 1, budget, None)
            };
            let first = elect()?;
            let objects = rt.user_objects();
            let body = vec![7; 1 << 20];
            let (dataset, missing) = (DatasetId(1), ObjectCondition::Missing);
            let put = objects.put_object_bytes(dataset, "gone", &body, missing, b"")?;
            let ObjectReference::Blob(receipt) = put.into_info().reference else {
                return Err(model::Error::corruption("missing body receipt"));
            };
            objects.delete_object(dataset, "gone", ObjectCondition::Any)?;
            let retired = || {
                let snapshot = rt.pool().raw_store().snapshot()?;
                crate::blob::gc::retired(&snapshot, dataset, receipt.operation_id)
            };
            assert!(!slow.run_once(Default::default())?.ran);
            first.0.shutdown();
            let next = elect()?;
            assert!(next.0.term() > first.0.term());
            assert!(slow.run_once(Default::default()).is_err());
            assert!(retired()?.is_none());
            assert!(fast.run_once(Default::default())?.ran);
            assert!(retired()?.is_some());
            next.0.shutdown();
            Ok(())
        },
    )
}

fn over_budget_frame() -> Bytes {
    let keys: Vec<_> = (0..=REPLICATED_PAGE_LIMIT / (2 * volume::tree::MAX_DEPTH))
        .map(|i| [b"\x82tbl/budget-rejected-", i.to_be_bytes().as_slice()].concat())
        .collect();
    encode(&keys.iter().map(|k| Put(k, b"x")).collect::<Vec<_>>())
}

fn assert_replica_contents(runtime: &Runtime) -> Result<()> {
    let snap = runtime.pool().raw_store().snapshot()?;
    assert_eq!(
        snap.scan_prefix(b"\x82tbl/budget-", None, 3)?.entries.len(),
        2
    );
    for key in [LEFT, RIGHT] {
        assert_eq!(snap.get(key)?.as_deref(), Some(b"ok".as_slice()));
    }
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
            let disks: Vec<_> = ["a", "b"]
                .into_iter()
                .map(|id| crate::DiskSpec {
                    disk_id: format!("disk-{replica}-{id}"),
                    control_path: path.join(id),
                    devices: Vec::new(),
                    media_class: placement::MediaClass::Nvme,
                    shards_override: Some(2),
                })
                .collect();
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
        sim: Option<Arc<Simulation>>,
    ) -> Result<(Arc<QuorumCoordinator>, Vec<Arc<ReplicaApplier>>)> {
        let (coord, mut peers) = attach_with(
            dir,
            &self.roots,
            primary,
            self.roots.len(),
            DEFAULT_MAX_CATCHUP_BYTES,
            sim,
        )?;
        peers.pop();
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
        self.roots[0].quorum().unwrap().shutdown();
        self.routers[0].set_all_follower_mode();
        for f in followers {
            assert_eq!(f.last_log().order, committed_order);
            assert_eq!(f.replicated_log().committed_floor()?, committed_order);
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
    for voters in 1..=3 {
        let dir = tempfile::tempdir()?;
        let c = RoutedCluster::open(dir.path())?;
        let elect = |roots: &[Arc<Runtime>], path: &Path| {
            attach_with(
                path,
                &roots[..voters],
                0,
                voters,
                DEFAULT_MAX_CATCHUP_BYTES,
                Some(Simulation::new(4717, "four lanes")),
            )
        };
        let (leader, peers) = elect(&c.roots, dir.path())?;
        let (sibling, _others) = elect(&c.writers, &dir.path().join("sibling"))?;
        let rt = &c.roots[0];
        let batch = encode(&[Put(LEFT, b"ok")]);
        let approved = submit(rt, 1, batch.clone())?;
        rt.dispatch_batch(Duration::ZERO)?;
        let router = &c.routers[0];
        c.writers[0].confirm_node_authority()?;
        assert_eq!(
            router
                .fence_disk(&router.primary_shard().disk_id, "maintenance")
                .len(),
            2
        );
        approved.blocking_wait()?;
        assert!(leader.is_stepped_down());
        // Its own group still answers; the file's commit must not rest on that.
        assert!(c.writers[0].confirm_node_authority().is_err());
        assert!(elect(&c.roots, dir.path()).is_err());
        assert_eq!(peers.last().unwrap().current_term()?, leader.term());
        let live = &c.writers[0];
        let job = submit(live, 1, batch)?;
        live.dispatch_batch(Duration::ZERO)?;
        job.blocking_wait()?;
        assert_eq!(live.projected_order(), sibling.committed_order());
    }
    let dir = tempfile::tempdir()?;
    let rejected_frame = over_budget_frame();
    let cluster = RoutedCluster::open(dir.path())?;
    let sim = Simulation::new(4717, "3 replicas x 4 shards");
    let (previous, peers) = cluster.attach_with(dir.path(), 0, Some(sim.clone()))?;
    previous.step_down(previous.term());
    drop(peers);
    let (coord, followers) = cluster.attach_with(dir.path(), 0, Some(sim.clone()))?;
    assert!(coord.term() > previous.term());
    assert!(cluster.writers[0].attach_quorum(previous).is_err());
    sim.link(rep_id(1), rep_id(2), Link::Delay(20_000));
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
    assert_eq!(committed_order, start_order + 2);
    assert_eq!(cluster.roots[0].last_order(), committed_order);

    // Held-log guard rejects premature commit while the stalled follower lags, then drains on release.
    let lagging = &followers[0];
    assert!(lagging.last_log().order < committed_order);
    let result = lagging.replicated_log().commit_through(committed_order);
    assert!(matches!(result, Err(Error::Corruption(_))));
    sim.link(rep_id(1), rep_id(2), Link::Open);
    sim.run_until(sim.now() + 20_000);
    cluster.finish_primary(&followers, committed_order)?;

    let assert_log = |root: &Runtime, end: u64| -> Result<()> {
        assert_eq!(root.projected_order(), end);
        let log = root.read_replicated_log(start_order, None, 8, 32 << 10, true)?;
        assert_eq!(log.entries.len() as u64, end - start_order);
        Ok(())
    };
    for (root, writer) in cluster.roots.iter().zip(&cluster.writers) {
        assert_log(root, committed_order)?;
        assert_replica_contents(writer)?;
    }

    drop((coord, followers));
    let (coord, followers) = cluster.attach_with(dir.path(), 1, None)?;
    let promoted_order = cluster.roots[1].last_order();
    assert_eq!(promoted_order, committed_order + 1);
    let job = submit(&cluster.writers[1], 2, rejected_frame)?;
    assert_eq!(cluster.writers[1].dispatch_batch(Duration::ZERO)?, 1);
    assert_over_budget(job);
    assert_eq!(cluster.roots[1].last_order(), promoted_order);
    cluster.roots[1].quorum().unwrap().shutdown();
    cluster.routers[1].set_all_follower_mode();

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
        root.project_through(promoted_order)?;
        assert_log(root, promoted_order)?;
        assert_eq!(
            (observed.load(Ordering::Relaxed), writer.last_order()),
            (0, before_replay[i])
        );
        assert_replica_contents(writer)?;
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
    let (coord, followers) = attach_with(
        dir.path(),
        &replicas,
        0,
        replicas.len(),
        DEFAULT_MAX_CATCHUP_BYTES,
        None,
    )?;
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
        let (coord, followers) = cluster.attach_with(dir.path(), 0, None)?;
        let primary = &cluster.writers[0];
        let frame = encode(&[Put(LEFT, b"ok")]);
        let start = std::time::Instant::now();
        for _ in 0..48 {
            let job = submit(primary, 1, frame.clone())?;
            assert_eq!(primary.dispatch_batch(Duration::ZERO)?, 1);
            job.blocking_wait()?;
        }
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
    use model::ObjectCondition::{Any, Missing};
    use model::{DatasetId, OperationId, PutOutcome, time::ManualClock};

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
        use contracts::replication::{Ballot, BallotReply, QuorumReplica};
        use replication::Network;
        for seed in [4718, 4719, 4720] {
            eprintln!("membership seed {seed}");
            let dir = tempfile::tempdir()?;
            let sim = Simulation::new(seed, "membership gap");
            let cluster = RoutedCluster::open(dir.path())?;
            let elect = |c: &RoutedCluster, i| {
                attach_with(
                    dir.path(),
                    &c.roots,
                    i,
                    3,
                    MAX_VALUE_BYTES as u64,
                    Some(sim.clone()),
                )
            };
            let (leader, peers) = elect(&cluster, 0)?;
            let mut floor = leader.term();
            let [one, two, three] = [1, 2, 3].map(rep_id);
            let lost = &peers[1];
            sim.link(one, three, Link::Partition);
            let member = leader.repl_state().member(one);
            let shard = |i| cluster.routers[0].shard_by_id(i).unwrap();
            let disk = shard(2).block_container().store_id();
            let add = || leader.add_disk(member, rep_id(21), disk);
            let (_, admission) = leader.begin_batch_guard()?;
            std::thread::scope(|scope| {
                let attempt = scope.spawn(add);
                while !attempt.is_finished() && leader.begin_batch_guard().is_ok() {
                    std::thread::yield_now();
                }
                drop(admission);
                attempt.join().unwrap()
            })?;
            if seed == 4720 {
                sim.link(one, three, Link::Open);
                leader.heartbeat(Duration::from_secs(30))?;
                leader.heartbeat(Duration::from_secs(30))?;
                assert_eq!(lost.applied_order(), leader.committed_order());
            }
            if seed == 4719 {
                let rt = &cluster.roots[0];
                while leader.replicated_log().archive().earliest_retained_order()
                    <= lost.applied_order() + 1
                {
                    let body = vec![7; MAX_VALUE_BYTES];
                    drive(rt, [], || {
                        rt.commit_table_kv_batch_conditional(1, encode(&[Put(LEFT, &body)]))
                    })?;
                }
                leader.heartbeat(Duration::from_secs(30))?;
                leader.step_down(floor);
                sim.link(two, one, Link::Partition);
                let mut config = QuorumConfig::new(leader.group(), two);
                config.network = Some(sim.clone());
                let targets = [1, 2].map(|i| QuorumPeer {
                    replica: peers[i].replica_id(),
                    node: format!("peer-{i}"),
                    client: peers[i].clone(),
                });
                assert!(peers[0].campaign(config, targets.into()).is_err());
                floor = floor.next()?;
                assert_eq!(peers[0].current_term()?, floor);
                lost.catch_up_from(peers[0].as_ref())?;
                assert_eq!(lost.applied_order(), leader.committed_order());
                assert_eq!(
                    cluster.roots[2].pool().raw_store().get(LEFT)?.as_deref(),
                    rt.pool().raw_store().get(LEFT)?.as_deref()
                );
                let next = peers[0].campaign(QuorumConfig::new(leader.group(), two), vec![])?;
                assert_eq!(lost.applied_order(), next.committed_order());
            }
            leader.step_down(leader.term());
            drop((peers, leader, cluster));
            let mut cluster = RoutedCluster::open(dir.path())?;
            if seed == 4720 {
                for _ in 0..2 {
                    let (primary, peers) = elect(&cluster, 0)?;
                    floor = floor.next()?;
                    assert_eq!(primary.term(), floor);
                    drop((peers, primary, cluster));
                    cluster = RoutedCluster::open(dir.path())?;
                }
            }
            for from in [two, three] {
                sim.link(from, one, Link::Partition);
            }
            if seed == 4718 {
                assert!(elect(&cluster, 2).is_err());
                let state = ReplState::new(cluster.roots[2].pool().raw_store());
                assert_eq!(state.load_meta()?.unwrap().current_term, floor);
            }
            let mut clock = replication::ElectionTimer::default();
            let mut due = || {
                clock.due(sim.now(), Duration::from_millis(10), 0, false, |lo, hi| {
                    sim.delay(lo, hi)
                })
            };
            assert!(!due());
            sim.run_until(sim.now() + 20);
            assert!(due());
            let (winner, peers) = elect(&cluster, 1)?;
            assert_eq!(winner.term(), floor.next()?);
            assert_eq!(peers[1].applied_order(), winner.committed_order());
            let voter = &peers[1];
            let router = replication::MultiShardQuorumReplica::new(
                three,
                [(one, "a".into()), (two, "b".into())],
                [(winner.group(), voter.clone())],
            )?;
            let state = voter.repl_state();
            let snapshot =
                || Ok::<_, Error>((state.load_meta()?, voter.last_log(), state.configuration()?));
            let held = snapshot()?;
            for (id, principal) in [(one, "b"), (two, ""), (three, "a")] {
                assert!(matches!(
                    router.require_owner(id, principal),
                    Err(Error::Unauthorized)
                ));
            }
            assert_eq!(held, snapshot()?);
            router.require_owner(one, "a")?;
            let grants = Arc::new(AtomicU64::new(0));
            let ask = |term, candidate| {
                let last = winner.replicated_log().last_log()?;
                Ok::<_, Error>(contracts::controller::VoteRequest {
                    group: winner.group(),
                    term,
                    candidate,
                    last_term: last.term,
                    last_order: last.order,
                })
            };
            for candidate in [one, two] {
                let req = ask(winner.term().next()?, candidate)?;
                let ballot = Ballot::Elect(req, (*winner.configuration()).clone());
                let (voter, grants) = (voter.clone(), grants.clone());
                let cast = move |_| {
                    if matches!(voter.ballot(ballot.clone()), Ok(BallotReply::Vote(v)) if v.granted)
                    {
                        grants.fetch_add(1, Ordering::SeqCst);
                    }
                };
                sim.send(candidate, three, Arc::new(cast));
            }
            sim.run_until(sim.now() + 100);
            assert_eq!(grants.load(Ordering::SeqCst), 1);
            // It missed a replacement, and follows the newcomer it then votes for.
            let mut next = winner.configuration().as_ref().clone();
            let (four, store) = (rep_id(4), contracts::slab::StoreId([4; 16]));
            next.voters.remove(&one);
            next.disks.remove(&one);
            next.voters.insert(four, store);
            next.disks.insert(four, [(four, store)].into());
            let (end, log) = (voter.last_log().order, winner.replicated_log());
            let mut beat = log.read(end - 1, 1, 1 << 20)?.batches.remove(0);
            (beat.term, beat.leader) = (winner.term().next()?.next()?, four);
            assert!(voter.replicate_batch(&beat).is_err());
            voter.ballot(Ballot::Elect(ask(beat.term, four)?, next))?;
            voter.replicate_batch(&beat)?;
        }
        {
            let dir = tempfile::tempdir()?;
            let sim = Simulation::new(4716, "leader heard");
            let cluster = RoutedCluster::open(dir.path())?;
            let net = Some(sim.clone());
            let budget = DEFAULT_MAX_CATCHUP_BYTES;
            let (first, members) = attach_with(dir.path(), &cluster.roots, 0, 3, budget, net)?;
            first.step_down(first.term());
            let records = members.iter().map(|member| {
                let sim = sim.clone();
                let lease = Duration::from_secs(1);
                let record = replication::LeaderPresence::new(lease, move || sim.now());
                member.set_leader_presence(record.clone());
                record
            });
            let records: Vec<_> = records.collect();
            let campaign = |who: usize, transfer| {
                let who = &members[who];
                let mut config = QuorumConfig::new(who.group(), who.replica_id());
                (config.transfer, config.rpc_timeout) = (transfer, Duration::from_millis(20));
                config.network = Some(sim.clone());
                let others = members
                    .iter()
                    .filter(|m| m.replica_id() != who.replica_id());
                let peers = others.map(|m| QuorumPeer {
                    replica: m.replica_id(),
                    node: String::new(),
                    client: m.clone(),
                });
                who.campaign(config, peers.collect())
            };
            // Members 0, 1 and 2 are replicas 2, 3 and the leader 1.
            let [two, three, one] = [2, 3, 1].map(rep_id);
            let leader = campaign(2, false)?;
            sim.link(one, three, Link::Partition);
            sim.link(two, three, Link::Partition);
            sim.run_until(sim.now() + 2_000);
            leader.heartbeat(Duration::from_secs(30))?;
            // The leader refuses by its own quorum, then a follower that hears it.
            sim.link(one, three, Link::Open);
            assert!(campaign(1, false).is_err());
            sim.link(one, three, Link::Partition);
            sim.link(two, three, Link::Open);
            assert!(campaign(1, false).is_err());
            assert_eq!(members[0].current_term()?, leader.term());
            sim.link(one, three, Link::Open);
            sim.run_until(sim.now() + 2_000);
            let next = campaign(0, false)?;
            assert_eq!(next.term(), leader.term().next()?);
            next.heartbeat(Duration::from_secs(30))?;
            assert!(campaign(1, false).is_err());
            // Restarted, the leader has forgotten itself; the others have not.
            records[0].forget();
            assert!(campaign(0, false).is_err());
            // The leader that is replaced keeps talking during the transfer.
            cluster.roots[1].attach_quorum(next.clone())?;
            let (term, held) = (next.term(), members[1].clone());
            let log = next.replicated_log();
            let (prev, _) = log.append_control(term, None)?;
            let batch = log
                .read(prev.order, 1, contracts::replication::MAX_FETCH_LOG_BYTES)?
                .batches
                .remove(0);
            sim.send(
                two,
                three,
                Arc::new(move |_| {
                    held.replicate_batch(&batch).unwrap();
                }),
            );
            let promoted = campaign(1, true)?;
            assert_eq!(promoted.term(), term.next()?);
            // The first lane wins before both preview messages on the second
            // are lost. The replacement set must contain two fresh barriers.
            let other = tempfile::tempdir()?;
            let second = Simulation::new(4716, "partial promotion");
            let (prior, siblings) = attach_with(
                other.path(),
                &cluster.writers,
                0,
                3,
                budget,
                Some(second.clone()),
            )?;
            prior.step_down(prior.term());
            let mut peers = Vec::new();
            for i in 0..2 {
                let replica = members[i].replica_id();
                let lanes = [&members[i], &siblings[i]].map(|m| (m.group(), m.clone()));
                let route = |to, lanes| replication::MultiShardQuorumReplica::new(to, [], lanes);
                let ((root, _), (_, other)) = (lanes[0].clone(), lanes[1].clone());
                for (to, refused, why) in [
                    (replica, vec![], "at least one shard lane"),
                    (replica, vec![lanes[0].clone(); 2], "duplicate"),
                    (replica, vec![(root, other)], "group_id disagrees"),
                    (one, lanes.to_vec(), "replica_id disagrees"),
                ] {
                    let Err(Error::InvalidArgument(error)) = route(to, refused) else {
                        panic!("accepted: {why}")
                    };
                    assert!(error.contains(why));
                }
                let router = route(replica, lanes.to_vec())?;
                assert_eq!(router.lane_count(), 2);
                for (group, lane) in &lanes {
                    let reply = router.ballot(Ballot::Identify(*group, replica))?;
                    let own = lane.repl_state().member(replica);
                    assert!(matches!(reply, BallotReply::Identity(m, ..) if m == own));
                }
                let error = router.ballot(Ballot::Identify(grp_id(9), replica));
                assert!(matches!(error, Err(Error::InvalidArgument(m))
                    if m == "unknown shard replica group"));
                peers.push(QuorumPeer {
                    replica,
                    node: String::new(),
                    client: Arc::new(router),
                });
            }
            // Use real senders so a failed round must release every peer client.
            use replication::lane::{Event, Role};
            let first = &members[2];
            let sibling = cluster.writers[0].lane();
            sibling.send(Event::Restrict(true, false))?;
            let candidates = [(0, first), (3, &siblings[2])].into_iter().map(|(id, m)| {
                let mut config = QuorumConfig::new(m.group(), one);
                config.transfer = true;
                (id, m.as_ref(), config)
            });
            let error =
                ReplicaApplier::campaign_lanes(candidates, peers.clone(), |_| Ok(())).unwrap_err();
            assert!(
                matches!(error, Error::Conflict(msg) if msg == "lane unavailable for election")
            );
            let won = first.current_term()?;
            assert_eq!(won, promoted.term().next()?);
            assert_eq!(cluster.roots[0].lane().snapshot().role, Role::Follower);
            assert!(peers.iter().all(|p| Arc::strong_count(&p.client) == 1));
            sibling.send(Event::Restrict(false, false))?;
            let (held, clock) = (cluster.roots[0].lane().clone(), sim.clone());
            second.send(
                two,
                one,
                Arc::new(move |_| {
                    assert_eq!(held.snapshot().role, Role::Elected);
                    let lane = held.clone();
                    clock.send(
                        two,
                        one,
                        Arc::new(move |_| {
                            assert_eq!(lane.snapshot().role, Role::Follower);
                        }),
                    );
                }),
            );
            second.link(one, two, Link::LoseNext);
            second.link(one, three, Link::LoseNext);
            let order = first.last_log().order;
            let lanes = [(0, first, sim), (3, &siblings[2], second)];
            let terms = ReplicaApplier::campaign_lanes(
                lanes.into_iter().map(|(id, m, net)| {
                    let mut config = QuorumConfig::new(m.group(), one);
                    config.transfer = true;
                    config.network = Some(net);
                    (id, m.as_ref(), config)
                }),
                peers,
                |set| Ok([set[&0].term(), set[&3].term()]),
            )?;
            assert_eq!(first.last_log().order, order + 2);
            assert_eq!(terms, [won.next()?.next()?; 2]);
            assert!(promoted.is_stepped_down());
        }
        {
            let dir = tempfile::tempdir()?;
            let sim = Simulation::new(4716, "replace voter");
            let elect = |c: &RoutedCluster, i| {
                attach_with(
                    dir.path(),
                    &c.roots,
                    i,
                    2,
                    DEFAULT_MAX_CATCHUP_BYTES,
                    Some(sim.clone()),
                )
            };
            let cluster = RoutedCluster::open(dir.path())?;
            let (coord, peers) = elect(&cluster, 0)?;
            let BallotReply::Identity(learner, disks, _) =
                peers[1].ballot(Ballot::Identify(coord.group(), coord.replica()))?
            else {
                unreachable!()
            };
            let floor = coord.committed_order();
            assert!(
                coord
                    .add_learner(
                        learner,
                        [(learner.replica, learner.store)].into(),
                        rep_id(1)
                    )
                    .is_err()
            );
            assert_eq!(peers[0].last_log().order, floor);
            sim.link(rep_id(1), rep_id(2), Link::LoseReply);
            assert!(coord.add_learner(learner, disks, rep_id(1)).is_err());
            assert_eq!(cluster.roots[0].projected_order(), floor);
            assert_eq!(peers[0].last_log().order, floor + 1);
            coord.step_down(coord.term());
            drop((coord, peers, cluster));
            sim.link(rep_id(1), rep_id(2), Link::Open);
            let cluster = RoutedCluster::open(dir.path())?;
            let (winner, peers) = elect(&cluster, 1)?;
            let (old, new, source) = (&peers[0], &peers[1], peers[2].as_ref());
            let removed = old.repl_state().member(rep_id(1));
            assert_eq!(winner.configuration().store(rep_id(3)), Some(learner.store));
            assert!(winner.enter_joint().is_err());
            let rt = &cluster.roots[1];
            sim.link(rep_id(2), rep_id(3), Link::Partition);
            let put = |key: &[u8]| {
                drive(rt, [], || {
                    rt.commit_table_kv_batch_conditional(
                        1,
                        encode(&[AssertAbsent(key), Put(key, b"ok")]),
                    )
                })
            };
            assert!(put(LEFT)?);
            use contracts::replication::CheckpointRequest;
            let request = CheckpointRequest {
                group: source.group(),
                learner,
                term: winner.term(),
                page: 0,
                generation: 0,
            };
            assert!(source.checkpoint_page(request)?.complete);
            let value = vec![7; MAX_VALUE_BYTES];
            let edits = encode(&[Put(b"\x82tbl/a", &value), Put(b"\x82tbl/b", &value)]);
            assert!(drive(rt, [], || rt.commit_table_kv_batch_conditional(1, edits))?);
            let first = source.checkpoint_page(request)?;
            assert!(!first.complete);
            sim.run_until(sim.now() + 20_000);
            assert!(winner.expire_checkpoint());
            let lost = source.checkpoint_page(request)?;
            assert!(put(RIGHT)?);
            assert!(source.checkpoint_page(request)? == lost);

            sim.link(rep_id(2), rep_id(3), Link::Open);
            assert_eq!(new.catch_up_from(source)?.applied_entries, 1);
            assert_replica_contents(&cluster.roots[2])?;
            assert_eq!(new.applied_order(), winner.committed_order());
            // The group drops a body before the learner proves it: a later cut.
            upload(rt, DatasetId(1), "gone", &[7; 64 << 10])?;
            assert!(new.catch_up_from(source).is_err());
            unlink(rt, DatasetId(1), "gone")?;
            drive(rt, [], || collect(rt))?;
            new.catch_up_from(source)?;
            sim.link(rep_id(2), rep_id(1), Link::Partition);
            assert!(winner.read_fence(winner.committed_order()).is_err());
            assert_eq!(new.confirmed_term(), AuthorityTerm::ZERO);
            sim.link(rep_id(2), rep_id(1), Link::Open);
            // The next leader's first word to the learner is the proof request.
            sim.link(rep_id(2), rep_id(3), Link::Partition);
            winner.step_down(winner.term());
            drop((peers, winner, cluster));
            let cluster = RoutedCluster::open(dir.path())?;
            let (winner, peers) = elect(&cluster, 1)?;
            sim.link(rep_id(2), rep_id(3), Link::Open);
            peers[1].catch_up_from(peers[2].as_ref())?;
            sim.link(rep_id(2), rep_id(3), Link::PassOnce);
            assert!(winner.enter_joint().is_err());
            assert!(!winner.is_stepped_down());
            winner.step_down(winner.term());
            drop((peers, winner, cluster));
            let cluster = RoutedCluster::open(dir.path())?;
            sim.link(rep_id(2), rep_id(3), Link::Open);
            let (winner, peers) = elect(&cluster, 1)?;
            assert_eq!(winner.configuration().final_order, None);
            let joint = winner.configuration();
            let end = winner.committed_order();
            // Its announcement may arrive after the newcomer has moved on.
            let mut late = winner.replicated_log().read(end - 1, 1, 1 << 20)?.batches;
            peers[1].replicate_batch(&late.remove(0))?;
            drop((peers, winner, cluster));
            let reopened = RoutedCluster::open(dir.path())?;
            assert_eq!(
                open_replica(dir.path(), &reopened.roots, 2, 2, DEFAULT_MAX_CATCHUP_BYTES)?
                    .applied_order(),
                end
            );
            assert_replica_contents(&reopened.roots[2])?;
            sim.link(rep_id(2), rep_id(3), Link::Partition);
            assert!(matches!(elect(&reopened, 1), Err(Error::Conflict(_))));
            sim.link(rep_id(2), rep_id(3), Link::Open);
            let (leader, peers) = elect(&reopened, 1)?;
            sim.link(rep_id(2), rep_id(1), Link::PassOnce);
            assert!(leader.finalize_configuration().is_err());
            assert!(!leader.is_stepped_down());
            sim.link(rep_id(2), rep_id(1), Link::Open);
            leader.heartbeat(Duration::from_secs(30))?;
            let final_cfg = leader.configuration();
            assert_eq!(final_cfg.replaced.get(&rep_id(11)), Some(&rep_id(13)));
            assert_eq!(final_cfg.final_order, Some(leader.committed_order()));
            assert_eq!(
                final_cfg.replaced.get(&removed.replica),
                Some(&learner.replica)
            );
            assert!(
                leader
                    .add_learner(
                        removed,
                        [(removed.replica, removed.store)].into(),
                        learner.replica
                    )
                    .is_err()
            );
            assert!(final_cfg.is_voter(rep_id(3)) && !final_cfg.is_voter(rep_id(1)));
            // Lanes agree on members, whatever their disks, never across a step.
            let mut behind = joint.as_ref().clone();
            behind.joint.clear();
            assert!(!joint.same_members(&behind) && !joint.same_members(&final_cfg));
            for peer in &peers {
                assert_eq!(
                    peer.repl_state().configuration()?.as_ref(),
                    Some(final_cfg.as_ref())
                );
            }
            sim.link(rep_id(2), rep_id(1), Link::Partition);
            leader.read_fence(leader.committed_order())?;
        }
        {
            let dir = tempfile::tempdir()?;
            let cluster = RoutedCluster::open(dir.path())?;
            let sim = Simulation::new(4716, "three voters");
            let (coord, _) = cluster.attach_with(dir.path(), 0, Some(sim.clone()))?;
            let rt = &cluster.roots[0];
            let dataset = model::DatasetId(73);
            let files = drive(rt, [], || rt.filesystem(dataset, true))?;
            let root = files.root();
            let (file, _, _) = drive(rt, [], || {
                files.replace_object(
                    root,
                    "report",
                    &mut &b"prior"[..],
                    contracts::files::EntryCondition::Any,
                    b"",
                )
            })
            .unwrap();
            drive(rt, [], || files.write(file.inode, file.size, b"more")).unwrap();
            coord.read_fence(coord.committed_order())?;
            for peer in &cluster.roots[1..] {
                assert_eq!(peer.projected_order(), coord.committed_order());
                let view = peer.filesystem(dataset, false)?;
                assert_eq!(view.lookup(root, "report").unwrap(), file.inode);
                assert_eq!(
                    view.getattr(file.inode).unwrap(),
                    files.getattr(file.inode).unwrap()
                );
            }
            // One decision retires what no name reaches; each member frees it.
            let rows = |r: &Arc<Runtime>, prefix: &[u8]| -> Result<Vec<Vec<u8>>> {
                let mut rows = Vec::new();
                let mut scan = r.pool().raw_store().snapshot()?.export(Some(prefix))?;
                while let Some(row) = scan.next_row()?.filter(|row| row.key().starts_with(prefix)) {
                    rows.push(row.key().to_vec());
                }
                Ok(rows)
            };
            let manifests = crate::blob::keys::kind_prefix(crate::blob::keys::MANIFEST);
            let live = rows(rt, &manifests)?;
            let (bucket, body) = (model::DatasetId(1), [7; 64 << 10]);
            upload(rt, bucket, "gone", &body)?;
            let reader = rt.pool().raw_store().snapshot()?;
            unlink(rt, bucket, "gone")?;
            drive(rt, [], || collect(rt))?;
            assert!(rows(rt, crate::blob::gc::RETIRED)?.is_empty());
            drop(reader);
            drive(rt, [], || collect(rt))?;
            coord.read_fence(coord.committed_order())?;
            let retired = rows(rt, crate::blob::gc::RETIRED)?;
            assert!(!retired.is_empty());
            for member in &cluster.roots {
                assert_eq!(rows(member, crate::blob::gc::RETIRED)?, retired);
                collect(member)?;
                assert_eq!(rows(member, &manifests)?, live);
            }
            let again = upload(rt, bucket, "again", &body)?.into_info();
            let (objects, mut read) = (rt.user_objects(), Vec::new());
            drive(rt, [], || objects.get_range(&again, 0, 64 << 10, &mut read))?;
            assert_eq!(read, body);
            use contracts::{admission::Credits, block::SECTOR_BYTES, routing::ShardId};
            let shard = ShardId(rt.shard_id());
            let init = |r: &Runtime| {
                crate::test_support::setup_block_vol(
                    r.pool(),
                    shard,
                    9,
                    12,
                    1,
                    8,
                    SECTOR_BYTES as u64,
                )
            };
            let (_, access) = init(rt)?;
            for r in &cluster.roots[1..] {
                init(r)?;
            }
            let credits = Credits::new(16, 4 << 20, 4 << 20, [true; 3])?;
            let block = rt.block_owner(shard);
            drive(rt, [], || {
                block
                    .admit_write(
                        access,
                        0,
                        SECTOR_BYTES,
                        credits.acquire(model::io::Class::Block, 1, SECTOR_BYTES)?,
                    )?
                    .submit(Bytes::from_static(&[7; SECTOR_BYTES]))?
                    .blocking_wait()
            })?;
            rt.settle_all_pending_objects()?;
            let sector = [
                contracts::storage::BLOCK_KEY_PREFIX,
                &shard.0.to_be_bytes(),
                &[9; 16],
                &[0; 8],
            ]
            .concat();
            let edit = encode(&[
                TableKvOp::AssertEq(&sector, &[7; SECTOR_BYTES]),
                Put(RIGHT, b"sector"),
            ]);
            assert!(drive(rt, [], || rt.commit_table_kv_batch_conditional(1, edit))?);
            coord.read_fence(coord.committed_order())?;
            for peer in &cluster.roots {
                assert_eq!(
                    peer.pool().raw_store().get(RIGHT)?.as_deref(),
                    Some(&b"sector"[..])
                );
            }
            upload(rt, dataset, "gone", b"old")?;
            sim.link(rep_id(1), rep_id(2), Link::Partition);
            unlink(rt, dataset, "gone")?;
            drive(rt, [], || files.write(file.inode, file.size + 4, b"!")).unwrap();
            let object = upload(rt, dataset, "retained", b"immutable")?.into_info();
            rt.settle_all_pending_objects()?;
            sim.link(rep_id(1), rep_id(2), Link::Open);
            let worm = cluster.routers[0].primary_shard().worm_lock_store();
            drive(rt, [], || {
                worm.seal_worm_snapshot(&crate::SealWormSnapshotReq {
                    lock_id: "held".into(),
                    target: contracts::security_shield::WormLockTarget {
                        scope: "bucket:fixture".into(),
                        snapshot_id: "held".into(),
                        branch_id: None,
                        base_generation: worm.capture_baseline_snapshot()?,
                        principal_id: "user:alice".into(),
                        reason: "hold".into(),
                    },
                    sealed_at_ms: 10000,
                    retain_secs: 3600,
                    sealed_by: "controller".into(),
                    objects: vec![crate::WormObjectInput::from_object_info(&object)],
                    pinned_receipts: Vec::new(),
                })
            })?;
            coord.read_fence(coord.committed_order())?;
            for r in &cluster.routers {
                r.primary_shard().worm_lock_store().get_worm_lock("held")?;
            }
            let usage = contracts::storage::quota_dataset_bytes_key(dataset);
            for peer in &cluster.roots {
                assert!(matches!(
                    peer.user_objects().head_object(dataset, "gone"),
                    Err(Error::NotFound)
                ));
                assert_eq!(
                    peer.pool().raw_store().get(&usage)?.as_deref(),
                    rt.pool().raw_store().get(&usage)?.as_deref()
                );
            }
            // A member proves what its own device holds, as the store it is.
            upload(rt, bucket, "kept", &body)?;
            coord.read_fence(coord.committed_order())?;
            let mut config = coord.configuration().as_ref().clone();
            rt.verify_stored(&config)?.validate()?;
            let lacking = cluster.roots[1].verify_stored(&config).err().unwrap();
            assert!(replication::BodyRefusal::of(&lacking).is_some());
            config
                .voters
                .insert(rep_id(1), contracts::slab::StoreId([9; 16]));
            assert!(rt.verify_stored(&config).is_err());
            let peer = &cluster.roots[1];
            peer.pool()
                .raw_store()
                .commit_kv_ops(&[KvOp::Put(LEFT, b"other")], Duration::from_secs(1))?;
            let edit = encode(&[AssertAbsent(LEFT), Put(RIGHT, b"approved")]);
            assert!(drive(rt, [], || rt.commit_table_kv_batch_conditional(1, edit))?);
            coord.read_fence(coord.committed_order())?;
            assert!(peer.projected_order() < coord.committed_order());
            assert!(peer.require_healthy().is_err());
            assert_eq!(cluster.roots[2].projected_order(), coord.committed_order());
        }
        for cut in [
            Cut::BeforeSync,
            Cut::LostCompletion { after: 1 },
            Cut::Delay(2),
            Cut::Delay(3),
        ] {
            let dir = tempfile::tempdir()?;
            let sim = Simulation::new(4713, "3 replicas x 4 shards");
            let cluster = RoutedCluster::open(dir.path())?;
            let (coord, followers) = cluster.attach_with(dir.path(), 0, Some(sim.clone()))?;
            let rt = &cluster.roots[0];
            let floor = coord.committed_order();
            assert!(floor > 0);
            assert_eq!(rt.projected_order(), floor);
            assert!(
                followers
                    .iter()
                    .all(|peer| peer.applied_order() == floor
                        && peer.confirmed_term() == coord.term())
            );
            coord.read_fence(floor)?;
            sim.arm(cut);
            sim.link(rep_id(1), rep_id(2), Link::LoseReply);
            sim.link(rep_id(1), rep_id(3), Link::Partition);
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
            if matches!(cut, Cut::Delay(3)) {
                rt.require_healthy()?;
                assert!(matches!(rt.require_writable(), Err(Error::Conflict(_))));
                sim.link(rep_id(1), rep_id(2), Link::Open);
                coord.heartbeat(Duration::from_secs(30))?;
                assert_eq!(rt.projected_order(), floor + 1);
                rt.require_writable()?;
                continue;
            }
            coord.step_down(coord.term());
            drop((coord, followers, cluster));
            assert_eq!(sim.crash() > 0, cut == Cut::BeforeSync);
            let reopened = RoutedCluster::open(dir.path())?;
            assert_eq!(
                reopened.roots[0].last_order() > floor,
                cut != Cut::BeforeSync
            );
            for (idx, root) in reopened.roots.iter().enumerate() {
                let roots = &reopened.roots;
                open_replica(dir.path(), roots, idx, 3, DEFAULT_MAX_CATCHUP_BYTES)?;
                assert_eq!(root.projected_order(), floor);
                assert!(root.pool().raw_store().get(RIGHT)?.is_none());
            }
        }
        for seed in [4713, 4717] {
            let sim = Simulation::new(seed, "3 replicas x 4 shards");
            assert!(run(sim.clone(), false)?, "{sim:?}");
            let trace = sim.trace();
            let saved = serde_json::to_vec(&trace).unwrap();
            let mut first = None;
            for wrong in [true, true, false] {
                let replay = Simulation::replay(serde_json::from_slice(&saved).unwrap());
                assert_eq!(run(replay.clone(), wrong)?, !wrong);
                let prefix = replay.trace();
                if let Some(step) = prefix.first_divergence {
                    assert!(wrong && step < trace.events.len());
                    assert_eq!(prefix.events, trace.events[..step]);
                    eprintln!("seed {seed} first divergence at event {step}");
                    assert_eq!(*first.get_or_insert(step), step);
                } else {
                    assert!(!wrong);
                    assert_eq!(prefix, trace);
                }
            }
        }
        Ok(())
    }

    fn upload(rt: &Arc<Runtime>, at: DatasetId, key: &str, body: &[u8]) -> Result<PutOutcome> {
        let objects = rt.user_objects();
        drive(rt, [], || {
            objects.put_object_bytes(at, key, body, Missing, b"")
        })
    }

    fn unlink(rt: &Arc<Runtime>, at: DatasetId, key: &str) -> Result<()> {
        let objects = rt.user_objects();
        drive(rt, [], || objects.delete_object(at, key, Any))
    }

    fn collect(runtime: &Arc<Runtime>) -> Result<contracts::agent::OnlineGcReport> {
        OnlineGcEngine::for_runtime(runtime.clone(), Default::default())?.run_once(
            contracts::agent::OnlineGcRequest {
                mark_timeout_ms: 60_000,
                dry_run: false,
            },
        )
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
                sim.link(rep_id(1), rep_id(2), Link::LoseReply);
                sim.link(rep_id(1), rep_id(3), Link::Partition);
                sim.link(rep_id(3), rep_id(2), Link::LoseReply);
                sim.link(rep_id(3), rep_id(1), Link::Partition);
                for candidate in [0, 2] {
                    assert!(
                        cluster
                            .attach_with(dir.path(), candidate, Some(sim.clone()))
                            .is_err()
                    );
                }
                sim.link(rep_id(1), rep_id(2), Link::DuplicateNext);
                sim.link(rep_id(1), rep_id(3), Link::Open);
                let (coord, followers) = cluster.attach_with(dir.path(), 0, Some(sim.clone()))?;
                let primary = &cluster.writers[0];
                let mut b = ValidatedTableKvBatch::new(&primary.pool().raw_store(), batch.clone())?;
                b.deadline = Some(Intent(bound(12)));
                set_time(99);
                assert_eq!(drive(primary, [], || primary.submit_kv_batch(1, b))?, None);
                use contracts::replication::QuorumReplica as _;
                let mut batch = coord
                    .replicated_log()
                    .read(0, 1, contracts::replication::MAX_FETCH_LOG_BYTES)?
                    .batches
                    .remove(0);
                batch.leader = rep_id(3);
                assert!(followers[0].replicate_batch(&batch).is_err());
                cluster.finish_primary(&followers, coord.committed_order())?;
            }
            sim.crash();
            sim.action("reopen and decide");
            {
                let cluster = RoutedCluster::open(dir.path())?;
                for r in &cluster.routers {
                    r.project_secondary_tails()?;
                }
                let (coord, followers) = cluster.attach_with(dir.path(), 0, Some(sim.clone()))?;
                let prior = coord
                    .replicated_log()
                    .read(0, 1, contracts::replication::MAX_FETCH_LOG_BYTES)?
                    .batches
                    .remove(0);
                assert_eq!(prior.entry_term, AuthorityTerm(1));
                assert!(matches!(
                    coord.replicate_batch(prior.with_authority(AuthorityTerm(2), rep_id(1))),
                    Err(model::Error::InvalidArgument(_))
                ));
                let idle = sim.trace().events.len();
                coord.heartbeat(Duration::from_secs(30))?;
                assert!(
                    !sim.trace().events[idle..]
                        .iter()
                        .any(|(_, e)| matches!(e, Event::Stage(..) | Event::Sync(..)))
                );
                let primary = &cluster.writers[0];
                let (c, f) = (KvCommitStatus::Committed, KvCommitStatus::ConditionFailed);
                sim.link(rep_id(1), rep_id(2), Link::Partition);
                sim.link(rep_id(1), rep_id(3), Link::LoseNext);
                assert!(primary.read_fence().is_err());
                sim.link(rep_id(1), rep_id(2), Link::Open);
                primary.read_fence()?;
                sim.link(rep_id(1), rep_id(2), Link::LoseNext);
                sim.link(rep_id(1), rep_id(3), Link::LoseNext);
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
                        .publish(1, TableBatch::Owner(&edit), None, &mut [])?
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
                assert_eq!(followers[0].last_log().order, order);
                drop((coord, followers));
                let (_coord, _followers) = cluster.attach_with(dir.path(), 1, Some(sim.clone()))?;
                let new_primary = &cluster.writers[1];
                sim.action("delete and recreate");
                let promoted = new_primary.pool().raw_store();
                for (id, value) in [(5, None), (6, Some(b"later".as_slice()))] {
                    let op = value.map_or(Delete(LEFT), |v| Put(LEFT, v));
                    let ok = drive(new_primary, [], || {
                        new_primary.commit_table_kv_batch_conditional(1, encode(&[op]))
                    })?;
                    assert!(ok);
                    history.complete(id, LEFT, value, ok);
                    assert!(history.check(&sim, LEFT, promoted.get(LEFT)?.as_deref()));
                }
                sim.action("gc tick");
                promoted.reclaim_eligible_segments()?;
                drive(new_primary, [], || collect(new_primary))?;
                let retry = drive(new_primary, [], || {
                    new_primary.commit_conditional_before(1, &batch, bound(3))
                })?;
                assert_eq!(retry, c);
                history.complete(3, LEFT, Some(b"original"), retry == c);
                cluster.roots[1].quorum().unwrap().shutdown();
                cluster.routers[1].set_all_follower_mode();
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
            assert!(cas.live_bytes() <= BODY.len() as u64);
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

/// The product Runtime and its schedule under seeded mixes of two tenants, with
/// callers that go away, a leader change and restarts.
mod seeded_schedule {
    use super::*;
    use contracts::{branch::MergeCtx, branch_merge::ObjectMerge};
    use model::{DatasetId, ObjectCondition, ObjectReference};
    use std::{collections::BTreeMap, sync::mpsc, thread};
    use volume::journal::approval::with_arrival;

    /// Datasets 1 and 2 belong to one tenant, 3 to another.
    const FILES: DatasetId = DatasetId(1);
    const KEYS: [&str; 3] = ["a", "b", "c"];
    const TABLE: u64 = 7;

    enum Message {
        Arrived,
        Done(Result<bool>),
    }

    /// What the accepted answers say is there.
    #[derive(Clone, Default, PartialEq, Debug)]
    struct Model {
        objects: BTreeMap<(u64, &'static str), Vec<u8>>,
        rows: BTreeMap<u8, u8>,
        files: BTreeMap<u64, u8>,
    }

    #[derive(Clone, Copy, Debug)]
    enum Op {
        Put(u64, &'static str, u8),
        Delete(u64, &'static str),
        Rename(u64, &'static str, &'static str),
        Insert(u8, u8),
        Remove(u8),
        Unknown(u8),
        Write(u64, u8),
    }

    impl Model {
        /// The answer in arrival order, and its effect.
        fn apply(&mut self, op: Op) -> Option<bool> {
            match op {
                Op::Put(d, k, v) => drop(self.objects.insert((d, k), vec![v; 8])),
                Op::Delete(d, k) => drop(self.objects.remove(&(d, k))),
                Op::Rename(d, from, to) => {
                    let body = self.objects.remove(&(d, from))?;
                    self.objects.insert((d, to), body);
                }
                Op::Insert(row, v) if self.rows.contains_key(&row) => {
                    let _ = v;
                    return Some(false);
                }
                Op::Insert(row, v) => drop(self.rows.insert(row, v)),
                Op::Remove(row) => drop(self.rows.remove(&row)),
                Op::Unknown(_) => {}
                Op::Write(inode, v) => drop(self.files.insert(inode, v)),
            }
            Some(true)
        }
    }

    fn row(n: u8) -> Vec<u8> {
        [b"\x82tbl/sim-".as_slice(), &[n]].concat()
    }

    fn perform(rt: &Arc<Runtime>, op: Op) -> Result<bool> {
        let (objects, missing) = (rt.user_objects(), ObjectCondition::Any);
        let kv = |ops: &[TableKvOp<'_>]| rt.commit_table_kv_batch_conditional(TABLE, encode(ops));
        match op {
            Op::Put(d, k, v) => {
                objects.put_object_bytes(DatasetId(d), k, &[v; 8], missing, b"")?;
            }
            Op::Delete(d, k) => objects.delete_object(DatasetId(d), k, missing)?,
            Op::Rename(d, from, to) => objects.rename_object(DatasetId(d), from, to)?,
            Op::Insert(n, v) => return kv(&[AssertAbsent(&row(n)), Put(&row(n), &[v])]),
            Op::Remove(n) => return kv(&[Delete(&row(n))]),
            // A branch generation row changes others, so its footprint is unknown.
            Op::Unknown(v) => return kv(&[Put(&unknown_row(), &[v; 8])]),
            Op::Write(inode, v) => {
                let files = rt.filesystem(FILES, false)?;
                files.write(inode, 0, &[v; 4])?;
                files.commit(inode, 0, 4)?;
            }
        }
        Ok(true)
    }

    fn unknown_row() -> Vec<u8> {
        [branch::keys::HIST_GEN, b"sim"].concat()
    }

    /// Callers on their own threads; only the driver dispatches, so a seed
    /// fixes the order of arrival.
    struct Driver<'s, 'e> {
        scope: &'s thread::Scope<'s, 'e>,
        rt: Arc<Runtime>,
        live: Vec<(mpsc::Receiver<Message>, Op, Option<bool>)>,
        model: Model,
        random: u64,
        /// Bodies written before a leader change stay on the first replica.
        bodies: bool,
        /// Set while the leader is gone: every queued caller must be refused.
        lost: bool,
        accepted: usize,
    }

    impl Drop for Driver<'_, '_> {
        fn drop(&mut self) {
            if thread::panicking() {
                for _ in 0..5_000 {
                    let _ = self.rt.dispatch_batch(Duration::from_millis(1));
                }
            }
        }
    }

    impl<'s> Driver<'s, '_> {
        fn draw(&mut self, n: u64) -> u64 {
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            self.random % n
        }

        fn start<T: Send + 's>(
            &self,
            work: impl FnOnce() -> T + Send + 's,
            done: impl FnOnce(T) + Send + 's,
            arrived: mpsc::Sender<Message>,
        ) {
            self.scope.spawn(move || {
                let (first, second) = (arrived.clone(), arrived);
                let value = with_arrival(
                    move || drop(first.send(Message::Arrived)),
                    || with_dispatch(move || drop(second.send(Message::Arrived)), work),
                );
                done(value);
            });
        }

        /// Returns once the caller holds its place in the schedule, or was refused.
        fn arrive(&mut self, op: Op) {
            let (send, receive) = mpsc::channel();
            let (rt, finished) = (self.rt.clone(), send.clone());
            self.start(
                move || perform(&rt, op),
                move |result| drop(finished.send(Message::Done(result))),
                send,
            );
            match receive
                .recv_timeout(Duration::from_secs(20))
                .expect("arrival")
            {
                Message::Arrived => {
                    let expected = self.model.apply(op);
                    self.live.push((receive, op, expected));
                }
                Message::Done(result) => {
                    assert!(
                        self.lost || matches!(result, Err(Error::ResourceExhausted(_))),
                        "{op:?}: {result:?}"
                    );
                }
            }
        }

        fn dispatch(&mut self) {
            let _ = self.rt.dispatch_batch(Duration::from_millis(1));
            let (lost, accepted) = (self.lost, &mut self.accepted);
            self.live.retain(|(receive, op, expected)| {
                loop {
                    let result = match receive.try_recv() {
                        Ok(Message::Arrived) => continue,
                        Ok(Message::Done(result)) => result,
                        Err(_) => return true,
                    };
                    match (&result, expected) {
                        // Nothing is decided without a leader; only an answer
                        // that changes nothing can still be given.
                        _ if lost => assert!(
                            matches!((op, &result), (Op::Delete(..), _) | (_, Err(_) | Ok(false))),
                            "{op:?}: {result:?}"
                        ),
                        (Ok(value), Some(wanted)) if value == wanted => *accepted += 1,
                        (Err(Error::NotFound), None) => {}
                        _ => panic!("{op:?} answered {result:?}, expected {expected:?}"),
                    }
                    return false;
                }
            });
        }

        fn settle(&mut self, at_most: usize) {
            let started = std::time::Instant::now();
            while self.live.len() > at_most {
                self.dispatch();
                assert!(
                    started.elapsed() < Duration::from_secs(20),
                    "waits for ever"
                );
            }
        }

        /// Run a caller to its end beside the queued ones.
        fn finish<T: Send + 's>(&mut self, work: impl FnOnce() -> T + Send + 's) -> T {
            let (send, receive) = mpsc::channel();
            self.start(work, move |v| drop(send.send(v)), mpsc::channel().0);
            let started = std::time::Instant::now();
            loop {
                if let Ok(value) = receive.try_recv() {
                    return value;
                }
                self.dispatch();
                assert!(
                    started.elapsed() < Duration::from_secs(20),
                    "waits for ever"
                );
            }
        }

        fn random_op(&mut self) -> Op {
            let (d, k, v) = (
                1 + self.draw(3),
                self.draw(3) as usize,
                self.draw(200) as u8,
            );
            match self.draw(10) {
                0..3 => Op::Put(d, KEYS[k], v),
                3 => Op::Delete(d, KEYS[k]),
                4 => Op::Rename(d, KEYS[k], KEYS[(k + 1) % 3]),
                5 => Op::Insert(k as u8, v),
                6 => Op::Remove(k as u8),
                7 => Op::Unknown(v),
                _ => {
                    // One writer per file at a time.
                    let inodes: Vec<_> = self.model.files.keys().copied().collect();
                    let inode = inodes[self.draw(inodes.len() as u64) as usize];
                    let busy = self
                        .live
                        .iter()
                        .any(|(_, op, _)| matches!(op, Op::Write(at, _) if *at == inode));
                    if busy || !self.bodies {
                        Op::Put(d, KEYS[k], v)
                    } else {
                        Op::Write(inode, v)
                    }
                }
            }
        }

        /// A PUT that overlaps a removal of its key may be refused by contract.
        fn removing(&self, op: Op) -> bool {
            matches!(op, Op::Put(d, k, _) if self.live.iter().any(|(_, held, _)| match held {
                Op::Delete(at, key) | Op::Rename(at, key, _) => (*at, *key) == (d, k),
                _ => false,
            }))
        }

        fn memory(&self) -> usize {
            let budget = self.rt.pool().raw_store().memory_telemetry().budget;
            (budget.used_bytes - budget.cache_bytes) as usize
        }

        /// File work and a plain PUT on one dataset, in either order of arrival:
        /// the file barrier's own child and the PUT finish while it is held.
        fn file_and_put(&mut self, put_first: bool) -> Result<()> {
            let rt = self.rt.clone();
            let inode = *self.model.files.keys().next().expect("file");
            let put = Op::Put(FILES.0, "a", 201 + u8::from(put_first));
            if put_first {
                self.arrive(put);
            }
            let barrier = rt.enter_barrier(
                crate::files_approval::cow_barrier(FILES, None)?,
                rt.dataset_charge(Service::Files, FILES, 0),
            )?;
            let commit = rt.commit_file(FILES, inode, 0, 4)?;
            if !put_first {
                self.arrive(put);
            }
            self.arrive(Op::Unknown(9));
            self.settle(0);
            drop(barrier);
            self.finish(move || commit.blocking_wait())
        }

        /// Callers that go away while waiting, active, converted and prepared.
        fn abandon(&mut self) -> Result<()> {
            self.settle(0);
            let rt = self.rt.clone();
            let (d, k) = (DatasetId(1 + self.draw(3)), KEYS[self.draw(3) as usize]);
            let charge = rt.dataset_charge(Service::Object, d, 0);
            let before = self.memory();
            let held = rt.admit(rt.object_footprint(d, k)?, charge, None, 0)?;
            drop(rt.admit(rt.object_footprint(d, k)?, charge, None, 0)?);
            drop(held);
            drop(rt.enter_barrier(rt.namespace_footprint(d, &[k])?, charge)?);
            let barrier = rt.enter_barrier(rt.namespace_footprint(d, &[k])?, charge)?;
            drop(rt.decide(&barrier)?);
            assert_eq!(self.memory(), before);
            // A place left behind wakes the caller ordered after it.
            let held = rt.admit(rt.object_footprint(d, k)?, charge, None, 0)?;
            self.arrive(Op::Delete(d.0, k));
            drop(held);
            self.settle(0);
            // A prepared change is decided although nobody waits for it.
            for op in [Op::Insert(9, 1), Op::Remove(9)] {
                let encoded = match op {
                    Op::Insert(n, v) => encode(&[Put(&row(n), &[v])]),
                    _ => encode(&[Delete(&row(9))]),
                };
                drop(submit(&rt, TABLE, encoded)?);
                self.model.apply(op);
            }
            while !rt.bound.shared.executor.is_idle()? {
                self.dispatch();
            }
            Ok(())
        }

        /// One tenant fills its share over two datasets and services; the
        /// other and control work still get in.
        fn flood(&mut self) -> Result<()> {
            self.settle(0);
            let rt = self.rt.clone();
            let before = self.memory();
            let mut held = Vec::new();
            loop {
                let d = DatasetId(1 + held.len() as u64 % 2);
                let service = [Service::Object, Service::Files][held.len() / 2 % 2];
                let footprint = rt.object_footprint(d, &format!("flood-{}", held.len()))?;
                match rt.admit(footprint, rt.dataset_charge(service, d, 0), None, 0) {
                    Ok(pending) => held.push(pending),
                    Err(Error::ResourceExhausted(_)) => break,
                    Err(error) => return Err(error),
                }
            }
            assert_eq!(held.len(), 48);
            drop(rt.admit(rt.object_footprint(FILES, "c")?, Charge::CONTROL, None, 0)?);
            let accepted = self.accepted;
            self.arrive(Op::Put(3, "b", 7));
            self.settle(0);
            assert_eq!(self.accepted, accepted + 1);
            drop(held);
            assert!(self.memory() >= before.saturating_sub(1 << 20));
            Ok(())
        }

        fn merge(&mut self) -> Result<()> {
            let rt = self.rt.clone();
            let (d, k) = (1 + self.draw(3), KEYS[self.draw(3) as usize]);
            let id = format!("sim-{:x}", self.draw(u64::MAX));
            let source = contracts::branch::BranchId::parse(&id)?;
            let progress = branch::codec::MergeProgress {
                merge_id: id.clone(),
                source_branch: source.clone(),
                target_branch: contracts::branch::BranchId::main(),
                strategy: contracts::branch::MergeStrategy::PreferBranch,
                next_cursor: None,
                applied: 0,
                skipped: 0,
                completed: false,
                committed_generation: None,
                merged_at_ms: 1,
            };
            let donor = rt.user_objects().head_object(DatasetId(d), "donor")?;
            let ObjectReference::Blob(receipt) = donor.reference else {
                return Err(Error::corruption("missing donor receipt"));
            };
            let progress_key = branch::keys::branch_merge_key(&id)?;
            let binding = branch::keys::branch_merge_binding_key(&source);
            let raw = branch::codec::encode_merge_progress(&progress)?;
            let bind = encode(&[Put(&progress_key, &raw), Put(&binding, id.as_bytes())]);
            let writer = rt.clone();
            self.finish(move || writer.commit_table_kv_batch(TABLE, bind))?;
            let ctx = MergeCtx {
                merge_id: id,
                source_branch: source,
                target_branch: contracts::branch::BranchId::main(),
                strategy: contracts::branch::MergeStrategy::PreferBranch,
                now_ms: 1,
                cursor: contracts::branch_cow::branch_obj_key(DatasetId(d), k)?,
            };
            self.finish(move || {
                rt.user_objects().merge_object(ObjectMerge {
                    dataset: DatasetId(d),
                    key: k,
                    condition: ObjectCondition::Any,
                    receipt: Some(&receipt),
                    metadata: b"",
                    ctx: &ctx,
                })
            })?;
            // Everything queued before it was decided first.
            self.model.objects.insert((d, k), b"donor".to_vec());
            Ok(())
        }

        fn check(&mut self) -> Result<()> {
            self.settle(0);
            let rt = self.rt.clone();
            let objects = rt.user_objects();
            for d in 1..=3 {
                for k in KEYS {
                    let held = match objects.head_object(DatasetId(d), k) {
                        Ok(info) => match info.reference {
                            ObjectReference::Blob(at) => Some((info.size, at.content_hash)),
                            _ => return Err(Error::corruption("small object without a blob")),
                        },
                        Err(Error::NotFound) => None,
                        Err(error) => return Err(error),
                    };
                    let wanted = self.model.objects.get(&(d, k));
                    let wanted = wanted.map(|v| (v.len() as u64, model::ChunkId::from_bytes(v)));
                    assert_eq!(held, wanted, "{d}/{k}");
                }
            }
            let store = rt.pool().raw_store();
            for n in [0, 1, 2, 9] {
                let held = store.get(&row(n))?.map(|v| v[0]);
                assert_eq!(held, self.model.rows.get(&n).copied(), "row {n}");
            }
            if !self.bodies {
                return Ok(());
            }
            let files = rt.filesystem(FILES, false)?;
            for (inode, value) in &self.model.files {
                let mut body = [0; 4];
                files.read(*inode, 0, &mut body)?;
                assert_eq!(body, [*value; 4], "file {inode}");
            }
            Ok(())
        }
    }

    #[test]
    fn seeded_mixes_keep_arrival_order_room_and_accepted_answers() -> Result<()> {
        let setting = |name: &str, or: u64| std::env::var(name).map_or(Ok(or), |v| v.parse());
        let first = setting("SCHEDULE_SEED", 4718).map_err(|_| Error::corruption("seed"))?;
        let count = setting("SCHEDULE_SEEDS", 3).map_err(|_| Error::corruption("count"))?;
        for seed in first..first + count {
            println!("seed {seed}: accepted {}", run(seed)?);
        }
        Ok(())
    }

    fn run(seed: u64) -> Result<usize> {
        let dir = tempfile::tempdir()?;
        let images: Vec<_> = (1..=3)
            .map(|n| {
                let image = format!("replica-{n}.img");
                crate::test_support::create_image(dir.path(), &image, 192 << 20, Limits::default())
            })
            .collect::<Result<_>>()?;
        let mut model = Model::default();
        let mut total = 0;
        // Three lives of the node; the second changes its leader in the middle.
        for life in 0..3 {
            let runtimes = images
                .iter()
                .map(|image| Runtime::open(std::slice::from_ref(image), Limits::default()))
                .collect::<Result<Vec<_>>>()?;
            for runtime in &runtimes {
                runtime.charge_by_tenant(Arc::new(|d| Some(if d.0 == 3 { 2 } else { 1 })));
                runtime.join_node(vec![Arc::downgrade(runtime)]);
            }
            let sim = Simulation::new(seed + life, "schedule, three voters");
            let elect = |primary| {
                let budget = DEFAULT_MAX_CATCHUP_BYTES;
                attach_with(dir.path(), &runtimes, primary, 3, budget, Some(sim.clone()))
            };
            let mut leader = elect(0)?;
            thread::scope(|scope| -> Result<()> {
                let mut driver = Driver {
                    scope,
                    rt: runtimes[0].clone(),
                    live: Vec::new(),
                    model: model.clone(),
                    random: seed * 31 + life + 1,
                    lost: false,
                    bodies: true,
                    accepted: 0,
                };
                if life == 0 {
                    // The protocol dataset takes no merge, and its delete still waits for one.
                    let (rt, system) = (driver.rt.clone(), crate::SYSTEM_DATASET);
                    let ctx = MergeCtx {
                        merge_id: "system".into(),
                        source_branch: contracts::branch::BranchId::parse("system")?,
                        target_branch: contracts::branch::BranchId::main(),
                        strategy: contracts::branch::MergeStrategy::PreferBranch,
                        now_ms: 1,
                        cursor: contracts::branch_cow::branch_obj_key(system, "k")?,
                    };
                    let merged = rt.merge_object(ObjectMerge {
                        dataset: system,
                        key: "k",
                        condition: ObjectCondition::Any,
                        receipt: None,
                        metadata: b"",
                        ctx: &ctx,
                    });
                    assert!(matches!(merged, Err(Error::InvalidArgument(_))));
                    let held = rt.namespace_footprint(system, &["p/other"])?;
                    let held = rt.enter_barrier(held, Charge::CONTROL)?;
                    let objects = rt.approved_protocol_objects("p", |_| Ok(()))?;
                    let ((send, done), (arrived, at)) = (mpsc::channel(), mpsc::channel());
                    driver.start(
                        move || objects.delete_object(system, "row", ObjectCondition::Any),
                        move |result| drop(send.send(result)),
                        arrived,
                    );
                    assert!(at.recv_timeout(Duration::from_secs(20)).is_ok());
                    assert!(done.recv_timeout(Duration::from_millis(200)).is_err());
                    drop(held);
                    done.recv_timeout(Duration::from_secs(20))
                        .expect("delete")?;
                    let rt = driver.rt.clone();
                    let inodes = driver.finish(move || -> Result<Vec<u64>> {
                        for d in 1..=3 {
                            rt.user_objects().put_object_bytes(
                                DatasetId(d),
                                "donor",
                                b"donor",
                                ObjectCondition::Missing,
                                b"",
                            )?;
                        }
                        let files = rt.filesystem(FILES, true)?;
                        (0..3)
                            .map(|n| {
                                let (file, ..) = files.replace_object(
                                    files.root(),
                                    &format!("file-{n}"),
                                    &mut &b"...."[..],
                                    contracts::files::EntryCondition::Any,
                                    b"",
                                )?;
                                Ok(file.inode)
                            })
                            .collect()
                    })?;
                    for inode in inodes {
                        driver.model.files.insert(inode, b'.');
                    }
                    driver.file_and_put(true)?;
                    driver.file_and_put(false)?;
                }
                driver.check()?;
                for step in 0..60 {
                    match driver.draw(20) {
                        0 => driver.abandon()?,
                        1 if driver.bodies => driver.merge()?,
                        2 => driver.settle(0),
                        3..9 => driver.dispatch(),
                        _ => {
                            let op = driver.random_op();
                            if driver.removing(op) {
                                driver.settle(0);
                            }
                            driver.arrive(op);
                            driver.settle(7);
                        }
                    }
                    if step == 20 {
                        driver.flood()?;
                    }
                    if life == 1 && step == 40 {
                        driver.settle(0);
                        let settled = driver.model.clone();
                        for _ in 0..6 {
                            let op = driver.random_op();
                            if !driver.removing(op) {
                                driver.arrive(op);
                            }
                        }
                        leader.0.step_down(leader.0.term());
                        driver.lost = true;
                        driver.settle(0);
                        driver.lost = false;
                        driver.model = settled;
                        leader = elect(1)?;
                        driver.rt = runtimes[1].clone();
                        driver.bodies = false;
                        driver.check()?;
                    }
                }
                driver.check()?;
                model = driver.model.clone();
                total += driver.accepted;
                Ok(())
            })?;
            // Every place came back, also the abandoned ones.
            for runtime in &runtimes {
                runtime.close_admission()?;
                assert!(runtime.is_closed_and_idle()?);
            }
            leader.0.shutdown();
        }
        Ok(total)
    }
}
