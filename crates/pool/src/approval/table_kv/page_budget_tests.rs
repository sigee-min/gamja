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
use std::sync::{atomic::AtomicBool, mpsc};
use std::{cell::Cell, path::Path};
use volume::{Limits, block_container::RingLane, journal::approval::Access};

thread_local! {
    pub(super) static FORCE_PROJECTION_BUDGET_TRIP: Cell<bool> = const { Cell::new(false) };
}

fn encode(ops: &[TableKvOp<'_>]) -> Bytes {
    Bytes::from(contracts::table::encode_tkv1_ops(ops.iter().copied(), 64).unwrap())
}

fn submit(runtime: &Runtime, table: u64, body: Bytes) -> Result<Completion> {
    submit_validated(
        runtime,
        table,
        ValidatedTableKvBatch::new(&runtime.pool().raw_store(), body)?,
    )
}
fn submit_validated(
    runtime: &Runtime,
    table: u64,
    batch: ValidatedTableKvBatch,
) -> Result<Completion> {
    let pending = runtime.admit(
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

const PEER_TIMEOUT: Duration = Duration::from_secs(3);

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
        blocked.recv_timeout(PEER_TIMEOUT).unwrap_or_else(|error| {
            panic!(
                "replica {:?} held {}, waiting for release to {target}: {error}",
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

fn attach(
    dir: &Path,
    replicas: &[Arc<Runtime>],
    primary: usize,
    term: AuthorityTerm,
) -> Result<(Arc<QuorumCoordinator>, Vec<Arc<ReplicaApplier>>)> {
    attach_with(dir, replicas, primary, term, |peer| peer)
}

fn attach_with(
    dir: &Path,
    replicas: &[Arc<Runtime>],
    primary: usize,
    term: AuthorityTerm,
    wrap: impl Fn(Arc<ReplicaApplier>) -> Arc<dyn QuorumReplica>,
) -> Result<(Arc<QuorumCoordinator>, Vec<Arc<ReplicaApplier>>)> {
    let group = grp_id(123);
    let mut appliers = Vec::new();
    let mut peers = Vec::new();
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

const LEFT: &[u8] = b"\x82tbl/budget-left";
const RIGHT: &[u8] = b"\x82tbl/budget-right";

fn over_budget_frame() -> (Bytes, Vec<Vec<u8>>) {
    let keys: Vec<_> = (0..=REPLICATED_PAGE_LIMIT / (2 * volume::tree::MAX_DEPTH))
        .map(|index| format!("budget-rejected-{index}").into_bytes())
        .map(|suffix| [b"\x82tbl/".as_slice(), &suffix].concat())
        .collect();
    let ops: Vec<_> = keys.iter().map(|key| TableKvOp::Put(key, b"x")).collect();
    (encode(&ops), keys)
}

fn assert_replica_contents(runtime: &Runtime, rejected_keys: &[Vec<u8>]) -> Result<()> {
    let snapshot = runtime.pool().raw_store().snapshot()?;
    assert_eq!(
        snapshot
            .scan_prefix(b"\x82tbl/budget-", None, 3)?
            .entries
            .len(),
        2
    );
    for key in [LEFT, RIGHT] {
        assert_eq!(snapshot.get(key)?.as_deref(), Some(b"ok".as_slice()));
    }
    for key in rejected_keys {
        assert!(snapshot.get(key)?.is_none());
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
        Self::open_with_limits(dir, Limits::default())
    }

    fn open_with_limits(dir: &Path, limits: Limits) -> Result<Self> {
        const SHARDS: usize = 4;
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
                    shards_override: Some(SHARDS),
                }],
                32 << 20,
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )?);
            assert_eq!(router.shards().len(), SHARDS);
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
                for shard in router.shards().iter().filter(|shard| shard.shard_id != 0) {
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
        // Shutdown queues the final read fence and a barrier behind each peer's appends.
        self.routers[0]
            .demote_all_to_follower()
            .expect("primary")
            .shutdown();
        for follower in followers {
            assert_eq!(follower.last_log().order, committed_order);
            assert_eq!(
                follower.replicated_log().committed_floor()?,
                committed_order,
                "replica {:?} held {} but missed the commit fence",
                follower.replica_id(),
                follower.last_log().order
            );
        }
        Ok(())
    }
}

fn assert_over_budget(job: Completion) {
    let Err(error) = job.blocking_wait() else {
        panic!("an over-budget entry was approved");
    };
    let budget = AppendedPageBudgetExceeded::from_error(&error).expect("typed rejection");
    assert_eq!(budget.limit, REPLICATED_PAGE_LIMIT);
    assert!(budget.pages_needed > budget.limit);
}

fn release_lagging_peer(
    follower: &ReplicaApplier,
    entered: mpsc::Receiver<mpsc::Sender<()>>,
    target: u64,
) {
    let release = entered.recv_timeout(PEER_TIMEOUT).unwrap_or_else(|error| {
        panic!(
            "replica {:?} held {}, expected append through {target}: {error}",
            follower.replica_id(),
            follower.last_log().order
        )
    });
    let held = follower.last_log().order;
    assert!(held < target);
    // Reproduce the old fixture's premature commit while the append is blocked.
    let error = follower
        .replicated_log()
        .commit_through(target)
        .unwrap_err();
    let Error::Corruption(message) = error else {
        panic!("expected the held-log guard, got {error}");
    };
    assert_eq!(
        message,
        format!("commit through order {target} exceeds the held log end {held}")
    );
    release.send(()).unwrap();
}

fn stall_first_follower(
    entered: mpsc::Sender<mpsc::Sender<()>>,
) -> impl Fn(Arc<ReplicaApplier>) -> Arc<dyn QuorumReplica> {
    move |inner| {
        if inner.replica_id() == rep_id(2) {
            Arc::new(GatedPeer {
                inner,
                gate: Gate::FirstAppend(AtomicBool::new(true)),
                entered: entered.clone(),
            })
        } else {
            inner
        }
    }
}

fn routed_replay(dir: &Path, reject: bool) -> Result<[u64; 3]> {
    let (rejected_frame, rejected_keys) = over_budget_frame();
    let cluster = RoutedCluster::open(dir)?;
    // Stall the future primary. The other follower can still form a majority.
    let (entered, blocked) = mpsc::channel();
    let (coord, followers) =
        cluster.attach_with(dir, 0, AuthorityTerm(1), stall_first_follower(entered))?;
    let start_order = cluster.roots[0].last_order();
    let primary = &cluster.writers[0];
    let left = submit(primary, 1, encode(&[TableKvOp::Put(LEFT, b"ok")]))?;
    let rejected = reject
        .then(|| submit(primary, 2, rejected_frame.clone()))
        .transpose()?;
    let right = submit(primary, 3, encode(&[TableKvOp::Put(RIGHT, b"ok")]))?;
    assert_eq!(
        primary.dispatch_batch(Duration::ZERO)?,
        2 + usize::from(reject)
    );
    left.blocking_wait()?;
    right.blocking_wait()?;
    if let Some(rejected) = rejected {
        assert_over_budget(rejected);
    }

    let committed_order = coord.committed_order();
    assert_eq!(cluster.roots[0].last_order(), start_order + 2);
    assert_eq!(committed_order, start_order + 2);
    release_lagging_peer(&followers[0], blocked, committed_order);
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
    let (coord, followers) = cluster.attach(dir, 1, AuthorityTerm(2))?;
    let promoted_order = cluster.roots[1].last_order();
    if reject {
        let job = submit(&cluster.writers[1], 2, rejected_frame)?;
        assert_eq!(cluster.writers[1].dispatch_batch(Duration::ZERO)?, 1);
        assert_over_budget(job);
    }
    assert_eq!(cluster.roots[1].last_order(), promoted_order);
    cluster.routers[1]
        .demote_all_to_follower()
        .expect("promoted primary")
        .shutdown();

    let before_replay: [u64; 3] = std::array::from_fn(|i| cluster.writers[i].last_order());
    drop((coord, followers, cluster));
    let reopened = RoutedCluster::open(dir)?;
    let mut additional_applications = [0; 3];
    for (index, (root, writer)) in reopened.roots.iter().zip(&reopened.writers).enumerate() {
        let observed = Arc::new(AtomicU64::new(0));
        let calls = observed.clone();
        writer.install_table_kv_project_observer(
            Arc::new(move |_| {
                calls.fetch_add(1, Ordering::Relaxed);
            }),
            || {},
        );
        reopened.routers[index].project_secondary_tails()?;
        assert_eq!(root.last_order(), committed_order);
        root.project_through(committed_order)?;
        assert_log(root)?;
        assert_eq!(observed.load(Ordering::Relaxed), 0);
        assert_replica_contents(writer, &rejected_keys)?;
        additional_applications[index] = writer.last_order() - before_replay[index];
    }
    Ok(additional_applications)
}

#[test]
fn over_budget_is_absent_from_three_replica_log_after_promotion_and_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let control = routed_replay(&dir.path().join("control"), false)?;
    let rejected = routed_replay(&dir.path().join("rejected"), true)?;
    assert_eq!(control, [0; 3]);
    assert_eq!(rejected, [0; 3]);
    Ok(())
}

#[test]
fn approved_projection_uses_replicated_ceiling_in_both_oversized_wal_paths() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let value = vec![19; MAX_VALUE_BYTES];
    for conditional in [false, true] {
        let path = dir.path().join(format!("fallback-{conditional}.img"));
        // Below 32 MiB, the formatted approval lane can hold a frame that
        // exceeds the smaller OverlayWal lane.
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
            .map(|index| {
                [
                    b"\x82tbl/".as_slice(),
                    format!("fallback-{conditional}-{index}").as_bytes(),
                ]
                .concat()
            })
            .collect();
        let mut ops: Vec<_> = keys.iter().map(|key| TableKvOp::Put(key, &value)).collect();
        if conditional {
            ops.push(TableKvOp::AssertAbsent(&keys[0]));
        }
        let frame = encode(&ops);
        assert!(keys.len() * MAX_VALUE_BYTES > wal_limit);
        assert!(matches!(
            apply_tkv1_bytes(&store, &frame),
            Err(Error::ResourceExhausted(_))
        ));
        for key in &keys {
            assert!(store.get(key)?.is_none());
        }
        // Queue a TKV1 action directly to exercise durable journal projection
        // while keeping this fallback fixture to a single Store.
        let previous_order = runtime.last_order();
        let job = submit(&runtime, 1, frame)?;
        assert_eq!(runtime.dispatch_batch(Duration::ZERO)?, 1);
        job.blocking_wait().unwrap_or_else(|error| {
            panic!("projection with conditional={conditional} failed: {error}")
        });
        assert_eq!(runtime.last_order(), previous_order + 1);
        assert_eq!(store.overlay_pending_ops(), 0);
        for key in &keys {
            assert_eq!(store.get(key)?.as_deref(), Some(value.as_slice()));
        }
    }
    Ok(())
}

#[test]
fn forced_budget_trip_after_append_is_outcome_unknown_and_counted() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let a = create_image(dir.path(), "trip-a.img", 384 << 20, limits.clone())?;
    let b = create_image(dir.path(), "trip-b.img", 384 << 20, limits.clone())?;
    let c = create_image(dir.path(), "trip-c.img", 384 << 20, limits.clone())?;
    let replicas = [
        Runtime::open(&[a], limits.clone())?,
        Runtime::open(&[b], limits.clone())?,
        Runtime::open(&[c], limits)?,
    ];
    let (coord, followers) = attach(dir.path(), &replicas, 0, AuthorityTerm(1))?;
    let order = replicas[0].last_order();
    let trips = || -> u64 {
        Runtime::table_kv_projection_openmetrics()
            .lines()
            .find_map(|line| {
                line.strip_prefix("gamja_table_kv_projection_page_budget_trips_total ")
            })
            .expect("projection budget counter sample")
            .parse()
            .expect("numeric counter value")
    };
    let before = trips();
    let job = submit(&replicas[0], 1, encode(&[TableKvOp::Put(LEFT, b"ok")]))?;
    FORCE_PROJECTION_BUDGET_TRIP.set(true);
    replicas[0].dispatch_batch(Duration::ZERO)?;
    assert!(matches!(job.blocking_wait(), Err(Error::OutcomeUnknown(_))));
    assert!(replicas[0].last_order() > order);
    assert_eq!(trips(), before + 1);
    assert!(replicas[0].pool().raw_store().get(LEFT)?.is_none());
    coord.shutdown();
    drop(followers);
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
        let frame = encode(&[TableKvOp::Put(LEFT, b"ok")]);
        let start = std::time::Instant::now();
        for _ in 0..48 {
            let job = submit(primary, 1, frame.clone())?;
            assert_eq!(primary.dispatch_batch(Duration::ZERO)?, 1);
            job.blocking_wait()?;
        }
        for follower in &followers {
            follower
                .replicated_log()
                .commit_through(coord.committed_order())?;
        }
        samples.push(start.elapsed().as_micros());
        coord.shutdown();
    }
    samples.sort_unstable();
    eprintln!("48 routed approvals (us): {samples:?}");
    Ok(())
}

#[test]
fn routed_origin_survives_guard_failure_checkpoint_and_truncation() -> Result<()> {
    use crate::approval::RoutedShardEntry;

    let dir = tempfile::tempdir()?;
    let deliver = |writer: &Runtime, lane: u8, sequence, term, ops: &[TableKvOp<'_>]| {
        let store = writer.pool().raw_store();
        let batch = ValidatedTableKvBatch::new(&store, encode(ops))?;
        let (mut stage, _context) = prepare_batch(&store, 1, batch, Arc::new(OnceLock::new()))?;
        let (epoch, header, payload) = stage.batch_parts();
        writer.apply_routed_entry(RoutedShardEntry {
            epoch,
            term,
            origin_incarnation: [lane; 16],
            origin_sequence: sequence,
            mutation: &header[Decision::HEADER_BYTES..],
            payload,
        })
    };
    let rejected = [
        TableKvOp::AssertEq(LEFT, b"ready"),
        TableKvOp::Put(RIGHT, b"wrong"),
    ];
    let put = [TableKvOp::Put(LEFT, b"ready")];
    let ddl = b"\x82tbl/\x00\x00\x00\x00\x00\x00\x00\x01/meta/schema";
    let committed = {
        let cluster = RoutedCluster::open(dir.path())?;
        let writer = &cluster.writers[0];
        let start = writer.last_order();
        deliver(writer, 1, 5, 1, &rejected)?;
        deliver(writer, 2, 5, 1, &put)?;
        deliver(writer, 1, 5, 1, &rejected)?;
        deliver(writer, 1, 4, 1, &rejected)?;
        assert_eq!(writer.last_order(), start + 2);
        assert!(writer.pool().raw_store().get(RIGHT)?.is_none());
        start + 2
    };
    {
        let cluster = RoutedCluster::open(dir.path())?;
        let writer = &cluster.writers[0];
        cluster.routers[0].project_secondary_tails()?;
        assert!(writer.pool().raw_store().get(RIGHT)?.is_none());
        assert_eq!(
            writer.pool().raw_store().get(LEFT)?.as_deref(),
            Some(b"ready".as_slice())
        );
        deliver(writer, 1, 6, 1, &[TableKvOp::Put(ddl, b"new")])?;
        assert_eq!(writer.checkpoint(1)?, 1);
        deliver(writer, 1, 5, 1, &rejected)?;
        assert_eq!(writer.checkpoint(8)?, 2);
        let end = writer.last_order();
        assert_eq!(end, committed + 1);
        writer.append_leadership_barrier(2)?;
        writer.truncate_replicated_after(end)?;
        assert_eq!(writer.last_order(), end);
    }
    let cluster = RoutedCluster::open(dir.path())?;
    let writer = &cluster.writers[0];
    assert_eq!(writer.projected_order(), committed + 1);
    deliver(writer, 1, 6, 1, &rejected)?;
    deliver(writer, 2, 5, 1, &rejected)?;
    assert_eq!(writer.last_order(), committed + 1);
    assert_eq!(writer.checkpoint(8)?, 0);
    assert!(writer.pool().raw_store().get(RIGHT)?.is_none());
    assert_eq!(
        writer.pool().raw_store().get(ddl)?.as_deref(),
        Some(b"new".as_slice())
    );
    deliver(writer, 1, 7, 2, &[TableKvOp::Put(RIGHT, b"ok")])?;
    deliver(writer, 1, 6, 1, &rejected)?;
    assert_eq!(writer.last_order(), committed + 2);
    assert_eq!(
        writer.pool().raw_store().get(RIGHT)?.as_deref(),
        Some(b"ok".as_slice())
    );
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
    let fixed = schema.len() + keys.iter().map(|key| key.len() + 1).sum::<usize>();
    let fitting = limits.max_write_bytes - fixed - 56;
    let value = vec![7; fitting + 1];
    let frame = |size, extra| {
        let mut ops = vec![TableKvOp::Put(schema, &value[..size])];
        ops.extend(keys.iter().map(|key| TableKvOp::Put(key, b"x")));
        if extra {
            ops.push(TableKvOp::Put(RIGHT, b"x"));
        }
        encode(&ops)
    };

    // Provision the initial metadata before tightening the transaction limits.
    drop(RoutedCluster::open(dir.path())?);
    let cluster = RoutedCluster::open_with_limits(dir.path(), limits.clone())?;
    // Keep one replica offline so shutdown cannot project its committed entry.
    let (coord, followers) = attach(dir.path(), &cluster.roots[..2], 0, AuthorityTerm(1))?;
    for router in &cluster.routers[1..] {
        router.set_all_follower_mode();
    }
    cluster.writers[0].attach_quorum(coord.clone())?;
    let primary = &cluster.writers[0];
    let root_order = cluster.roots[0].last_order();
    let local_order = primary.last_order();
    // Eight small puts exhaust operations. Seven puts leave only 55 bytes.
    for body in [frame(1, true), frame(fitting + 1, false)] {
        let job = submit(primary, 1, body)?;
        assert_eq!(primary.dispatch_batch(Duration::ZERO)?, 1);
        assert!(matches!(
            job.blocking_wait(),
            Err(Error::ResourceExhausted(_))
        ));
        assert_eq!(cluster.roots[0].last_order(), root_order);
        assert_eq!(primary.last_order(), local_order);
        assert!(primary.pool().raw_store().get(schema)?.is_none());
    }
    let job = submit(primary, 1, frame(fitting, false))?;
    assert_eq!(primary.dispatch_batch(Duration::ZERO)?, 1);
    job.blocking_wait()?;
    let committed = coord.committed_order();
    assert_eq!(committed, root_order + 1);
    assert_eq!(primary.last_order(), local_order + 1);
    followers[0].replicated_log().commit_through(committed)?;
    cluster.routers[0]
        .demote_all_to_follower()
        .expect("primary")
        .shutdown();
    followers[0].promote_to_term(AuthorityTerm(2), committed)?;
    // Deliver the durable root entry to the offline replica without projecting it.
    let log = cluster.roots[0].read_replicated_log(root_order, None, 1, 128 << 10, true)?;
    let entry = &log.entries[0];
    cluster.roots[2].append_replicated_batch(&[volume::journal::approval::ReplicatedRecord {
        order: entry.order,
        epoch: entry.epoch,
        term: entry.term,
        origin_incarnation: entry.origin_incarnation,
        origin_sequence: entry.origin_sequence,
        mutation: &entry.mutation,
        payload: entry.payload.as_deref().unwrap(),
    }])?;
    assert_eq!(cluster.roots[2].last_order(), committed);
    assert_eq!(cluster.writers[2].last_order(), local_order);
    drop((followers, coord, cluster));

    let reopened = RoutedCluster::open_with_limits(dir.path(), limits)?;
    for (index, writer) in reopened.writers.iter().enumerate() {
        reopened.routers[index].project_secondary_tails()?;
        reopened.roots[index].project_through(committed)?;
        assert_eq!(writer.last_order(), local_order + 1);
        let store = writer.pool().raw_store();
        assert_eq!(store.get(schema)?.as_deref(), Some(&value[..fitting]));
        for key in &keys {
            assert_eq!(store.get(key)?.as_deref(), Some(b"x".as_slice()));
        }
        assert!(store.get(RIGHT)?.is_none());
    }
    Ok(())
}

mod exclusive_deadline {
    use super::*;
    use contracts::storage::{
        KvCommitDeadline, KvCommitStatus, KvDurabilityPort, NoopKvDurabilityPort,
    };
    use model::OperationId;

    struct TestClock(AtomicU64);
    impl model::time::Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
    }
    fn set_time(now: u64) {
        DeadlineReceipt::set_test_clock(Arc::new(TestClock(AtomicU64::new(now))));
    }

    #[test]
    fn blocked_writer_samples_after_admission_alongside_ordinary_group() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cluster = RoutedCluster::open(dir.path())?;
        let store = cluster.writers[0].pool().raw_store();
        let writer = store.begin_write()?;
        let clock = Arc::new(TestClock(AtomicU64::new(99)));
        let guarded = store.clone();
        let delayed = clock.clone();
        let pending = std::thread::spawn(move || {
            DeadlineReceipt::set_test_clock(delayed);
            guarded.commit_kv_ops_before(
                1,
                bound(7),
                &[],
                &[KvOp::Put(LEFT, b"too late")],
                Duration::from_secs(10),
            )
        });
        let ordinary = store.clone();
        let neighbor = std::thread::spawn(move || {
            ordinary.commit_kv_ops(&[KvOp::Put(RIGHT, b"ordinary")], Duration::from_secs(10))
        });
        while store.test_overlay_waiters()? < 2 {
            assert!(!pending.is_finished() && !neighbor.is_finished());
            std::thread::yield_now();
        }
        clock.0.store(101, Ordering::Release);
        drop(writer);
        assert!(!pending.join().unwrap()?);
        neighbor.join().unwrap()?;
        assert!(store.get(LEFT)?.is_none());
        assert_eq!(store.get(RIGHT)?.as_deref(), Some(b"ordinary".as_slice()));
        Ok(())
    }

    #[test]
    fn lost_wal_ack_replays_without_reapplying() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let frame = encode(&[
            TableKvOp::AssertAbsent(LEFT),
            TableKvOp::Put(LEFT, b"first"),
        ]);
        {
            let cluster = RoutedCluster::open(dir.path())?;
            let rt = &cluster.writers[0];
            set_time(99);
            rt.pool()
                .raw_store()
                .inject_overlay_wal_sync_failure_after_write()?;
            assert!(matches!(
                rt.commit_conditional_before(1, &frame, bound(8)),
                Err(Error::OutcomeUnknown(_))
            ));
        }
        let cluster = RoutedCluster::open(dir.path())?;
        let rt = &cluster.writers[0];
        set_time(101);
        assert_eq!(
            rt.pool().raw_store().get(LEFT)?.as_deref(),
            Some(b"first".as_slice())
        );
        assert_eq!(
            rt.commit_conditional_before(1, &frame, bound(8))?,
            KvCommitStatus::Committed
        );
        Ok(())
    }

    fn bound(id: u128) -> KvCommitDeadline {
        KvCommitDeadline {
            operation: OperationId(id),
            before_ms: 100,
        }
    }

    #[test]
    fn local_boundary_untrusted_time_retry_and_restart() -> Result<()> {
        struct Unsupported;
        impl KvDurabilityPort for Unsupported {}
        let dir = tempfile::tempdir()?;
        let batch = encode(&[
            TableKvOp::AssertAbsent(LEFT),
            TableKvOp::Put(LEFT, b"first"),
        ]);
        assert!(
            Unsupported
                .commit_conditional_before(1, &batch, bound(1))
                .is_err()
        );
        {
            let cluster = RoutedCluster::open(dir.path())?;
            let rt = &cluster.writers[0];
            let store = rt.pool().raw_store();
            let unbridged = |deadline| -> Result<bool> {
                let status = NoopKvDurabilityPort.commit_conditional_before(1, &batch, deadline)?;
                assert_eq!(status, KvCommitStatus::Unbridged);
                let Edits { guards, ops, .. } =
                    decode_edits(tkv1_decoder(&store, &batch)?, 0, is_allowed_tkv1_kv_key)?;
                store.commit_kv_ops_before(1, deadline, &guards, &ops, Duration::from_secs(10))
            };
            for (id, now) in [(1, 100), (2, 101), (3, 0)] {
                set_time(now);
                assert!(!unbridged(bound(id))?);
                assert!(store.get(LEFT)?.is_none());
            }
            set_time(99);
            assert_eq!(
                rt.commit_conditional_before(1, &batch, bound(1))?,
                KvCommitStatus::ConditionFailed
            );
            assert!(unbridged(bound(4))?);
            assert_eq!(store.get(LEFT)?.as_deref(), Some(b"first".as_slice()));
            rt.commit_kv_ops(1, &encode(&[TableKvOp::Put(LEFT, b"later")]))?;
        }
        let cluster = RoutedCluster::open(dir.path())?;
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
            rt.commit_conditional_before(1, &encode(&[TableKvOp::Put(LEFT, b"other")]), bound(4)),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            rt.pool().raw_store().get(LEFT)?.as_deref(),
            Some(b"later".as_slice())
        );
        Ok(())
    }

    #[test]
    fn oversized_writer_rejects_at_boundary() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cluster = RoutedCluster::open(dir.path())?;
        let store = cluster.writers[0].pool().raw_store();
        let limit = store
            .block_container()
            .ring_wal(RingLane::OverlayWal)
            .max_payload_len();
        let value = vec![42; MAX_VALUE_BYTES];
        let keys: Vec<_> = (0..=limit / MAX_VALUE_BYTES)
            .map(|i| format!("oversize-{i}"))
            .collect();
        let ops: Vec<_> = keys
            .iter()
            .map(|k| KvOp::Put(k.as_bytes(), &value))
            .collect();
        set_time(100);
        assert!(!store.commit_kv_ops_before(1, bound(1), &[], &ops, Duration::from_secs(10))?);
        assert_eq!(store.overlay_pending_ops(), 0);
        for k in keys {
            assert!(store.get(k.as_bytes())?.is_none());
        }
        Ok(())
    }

    #[test]
    fn concurrent_attempts_share_one_decision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cluster = RoutedCluster::open(dir.path())?;
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let threads = [99, 100].map(|now| {
            let rt = cluster.writers[0].clone();
            let gate = barrier.clone();
            std::thread::spawn(move || {
                let batch = encode(&[TableKvOp::AssertAbsent(LEFT), TableKvOp::Put(LEFT, b"one")]);
                set_time(now);
                gate.wait();
                rt.commit_conditional_before(1, &batch, bound(5))
            })
        });
        let [first, second] = threads.map(|t| t.join().unwrap().unwrap());
        assert_eq!(first, second);
        assert_eq!(
            cluster.writers[0].pool().raw_store().get(LEFT)?.is_some(),
            first == KvCommitStatus::Committed
        );
        Ok(())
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
        let frame = encode(&[TableKvOp::Put(LEFT, b"expired")]);
        let queue = |phase| {
            let mut batch = ValidatedTableKvBatch::new(&rt.pool().raw_store(), frame.clone())?;
            batch.deadline = Some(phase);
            submit_validated(rt, 1, batch)
        };
        set_time(99);
        let intent = queue(deadline::DeadlinePhase::Intent(bound(31)))?;
        assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
        intent.blocking_wait()?;
        let guarded = queue(deadline::DeadlinePhase::Decide(bound(31)))?;
        let ordinary = submit(rt, 2, encode(&[TableKvOp::Put(RIGHT, b"ordinary")]))?;
        let clock = Arc::new(TestClock(AtomicU64::new(99)));
        armed.store(true, Ordering::Release);
        let dispatcher = rt.clone();
        let delayed = clock.clone();
        let dispatch = std::thread::spawn(move || {
            DeadlineReceipt::set_test_clock(delayed);
            dispatcher.dispatch_batch(Duration::ZERO)
        });
        // Neither peer can confirm authority until the exclusive bound has passed.
        let releases = [(); 2].map(|_| fences.recv_timeout(Duration::from_secs(3)).unwrap());
        armed.store(false, Ordering::Release);
        clock.0.store(100, Ordering::Release);
        for release in releases {
            release.send(()).unwrap();
        }
        assert_eq!(dispatch.join().unwrap()?, 2);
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
            assert!(store.get(LEFT)?.is_none());
            assert_eq!(store.get(RIGHT)?.as_deref(), Some(b"ordinary".as_slice()));
        }
        Ok(())
    }

    #[test]
    fn distinct_scopes_share_one_absent_key_on_primary_and_replay() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let requests = [
            (1, bound(41), b"first".as_slice()),
            (2, bound(42), b"second".as_slice()),
        ]
        .map(|(scope, deadline, value)| {
            (
                scope,
                deadline,
                value,
                encode(&[TableKvOp::AssertAbsent(LEFT), TableKvOp::Put(LEFT, value)]),
            )
        });
        let verify = |rt: &Runtime| -> Result<Vec<KvCommitStatus>> {
            let mut statuses = Vec::new();
            for (scope, deadline, value, frame) in &requests {
                let store = rt.pool().raw_store();
                let receipt = DeadlineReceipt::new(
                    *scope,
                    *deadline,
                    &[KvGuard::Absent(LEFT)],
                    &[KvOp::Put(LEFT, value)],
                );
                let retained =
                    receipt.retained(&store.get(receipt.key())?.expect("missing decision"))?;
                assert!(retained.is_some());
                let status = rt.commit_conditional_before(*scope, frame, *deadline)?;
                assert_eq!(retained, Some(status == KvCommitStatus::Committed));
                if status == KvCommitStatus::Committed {
                    assert_eq!(rt.pool().raw_store().get(LEFT)?.as_deref(), Some(*value));
                }
                statuses.push(status);
            }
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
            let cluster = RoutedCluster::open(dir.path())?;
            let (coord, followers) = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
            let rt = &cluster.writers[0];
            set_time(99);
            for phase in [
                deadline::DeadlinePhase::Intent,
                deadline::DeadlinePhase::Decide,
            ] {
                let mut jobs = Vec::new();
                for (scope, deadline, _, frame) in &requests {
                    let mut batch =
                        ValidatedTableKvBatch::new(&rt.pool().raw_store(), frame.clone())?;
                    batch.deadline = Some(phase(*deadline));
                    jobs.push(submit_validated(rt, *scope, batch)?);
                }
                assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 2);
                for job in jobs {
                    job.blocking_wait()?;
                }
            }
            set_time(101);
            let expected = verify(rt)?;
            cluster.finish_primary(&followers, coord.committed_order())?;
            expected
        };
        let cluster = RoutedCluster::open(dir.path())?;
        for (router, writer) in cluster.routers.iter().zip(&cluster.writers) {
            router.project_secondary_tails()?;
            assert_eq!(verify(writer)?, expected);
        }
        Ok(())
    }

    #[test]
    fn decision_observes_only_successful_ordinary_prefix_edits() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cluster = RoutedCluster::open(dir.path())?;
        let (coord, followers) = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
        let rt = &cluster.writers[0];
        let frame = encode(&[
            TableKvOp::AssertEq(LEFT, b"visible"),
            TableKvOp::AssertAbsent(RIGHT),
            TableKvOp::Put(LEFT, b"accepted"),
        ]);
        let queue = |phase| {
            let mut batch = ValidatedTableKvBatch::new(&rt.pool().raw_store(), frame.clone())?;
            batch.deadline = Some(phase);
            submit_validated(rt, 4, batch)
        };
        let intent = queue(deadline::DeadlinePhase::Intent(bound(43)))?;
        assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
        intent.blocking_wait()?;
        // The scheduler rotates past the intent slot. Reuse that slot for
        // the decision so the three ordinary writes precede it in the log.
        let jobs = [
            queue(deadline::DeadlinePhase::Decide(bound(43)))?,
            submit(rt, 1, encode(&[TableKvOp::Put(RIGHT, b"temporary")]))?,
            submit(
                rt,
                2,
                encode(&[
                    TableKvOp::AssertEq(RIGHT, b"temporary"),
                    TableKvOp::Delete(RIGHT),
                    TableKvOp::Put(LEFT, b"visible"),
                ]),
            )?,
            submit(
                rt,
                3,
                encode(&[
                    TableKvOp::AssertAbsent(LEFT),
                    TableKvOp::Put(LEFT, b"rejected"),
                ]),
            )?,
        ];
        set_time(99);
        assert_eq!(rt.dispatch_batch(Duration::ZERO)?, jobs.len());
        for job in jobs {
            job.blocking_wait()?;
        }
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
    fn handoff_drains_an_intent_delayed_past_quorum() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cluster = RoutedCluster::open(dir.path())?;
        let (entered, blocked) = mpsc::channel();
        let (coord, followers) = cluster.attach_with(
            dir.path(),
            0,
            AuthorityTerm(1),
            stall_first_follower(entered),
        )?;
        let rt = &cluster.writers[0];
        let frame = encode(&[TableKvOp::Put(LEFT, b"guarded")]);
        let mut batch = ValidatedTableKvBatch::new(&rt.pool().raw_store(), frame)?;
        batch.deadline = Some(deadline::DeadlinePhase::Intent(bound(12)));
        set_time(99);
        let intent = submit_validated(rt, 1, batch)?;
        assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
        intent.blocking_wait()?;

        let order = coord.committed_order();
        release_lagging_peer(&followers[0], blocked, order);
        cluster.finish_primary(&followers, order)?;
        assert!(cluster.writers[1].pool().raw_store().get(LEFT)?.is_none());
        Ok(())
    }

    #[test]
    fn restart_with_only_intent_requires_new_decision() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let frame = encode(&[TableKvOp::Put(LEFT, b"guarded")]);
        {
            let cluster = RoutedCluster::open(dir.path())?;
            let (coord, followers) = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
            let primary = &cluster.writers[0];
            let mut batch = ValidatedTableKvBatch::new(&primary.pool().raw_store(), frame.clone())?;
            batch.deadline = Some(deadline::DeadlinePhase::Intent(bound(12)));
            let rt = primary.clone();
            let handle = std::thread::spawn(move || rt.submit_table_batch(1, batch));
            set_time(99);
            assert_eq!(primary.dispatch_batch(Duration::from_secs(3))?, 1);
            assert_eq!(handle.join().unwrap()?, None);
            assert!(primary.pool().raw_store().get(LEFT)?.is_none());
            cluster.finish_primary(&followers, coord.committed_order())?;
        }
        let cluster = RoutedCluster::open(dir.path())?;
        for router in &cluster.routers {
            router.project_secondary_tails()?;
        }
        let (_coord, _followers) = cluster.attach(dir.path(), 0, AuthorityTerm(2))?;
        let rt = &cluster.writers[0];
        assert_eq!(
            dispatch(rt, 12, frame, &[101, 101])?,
            KvCommitStatus::ConditionFailed
        );
        assert!(rt.pool().raw_store().get(LEFT)?.is_none());
        cluster.routers[0]
            .demote_all_to_follower()
            .unwrap()
            .shutdown();
        Ok(())
    }

    #[test]
    fn delayed_quorum_projection_promotion_and_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let batch = encode(&[
            TableKvOp::AssertAbsent(LEFT),
            TableKvOp::Put(LEFT, b"original"),
        ]);
        {
            let cluster = RoutedCluster::open(dir.path())?;
            let (coord, followers) = cluster.attach(dir.path(), 0, AuthorityTerm(1))?;
            let primary = &cluster.writers[0];
            for (id, time) in [(1, 100), (2, 101)] {
                assert_eq!(
                    dispatch(primary, id, batch.clone(), &[99, time])?,
                    KvCommitStatus::ConditionFailed
                );
                assert!(primary.pool().raw_store().get(LEFT)?.is_none());
            }
            assert_eq!(
                dispatch(primary, 3, batch.clone(), &[99, 99])?,
                KvCommitStatus::Committed
            );
            set_time(999);
            let order = coord.committed_order();
            cluster.finish_primary(&followers, order)?;
            for writer in &cluster.writers {
                assert_eq!(
                    writer.pool().raw_store().get(LEFT)?.as_deref(),
                    Some(b"original".as_slice())
                );
            }
            followers[0].promote_to_term(AuthorityTerm(2), order)?;
            drop((coord, followers));
            let (_coord, _followers) = cluster.attach(dir.path(), 1, AuthorityTerm(2))?;
            let new_primary = &cluster.writers[1];
            let job = submit(new_primary, 1, encode(&[TableKvOp::Put(LEFT, b"later")]))?;
            new_primary.dispatch_batch(Duration::ZERO)?;
            job.blocking_wait()?;
            assert_eq!(
                dispatch(new_primary, 3, batch.clone(), &[])?,
                KvCommitStatus::Committed
            );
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
