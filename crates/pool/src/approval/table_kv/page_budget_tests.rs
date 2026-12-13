use super::*;
use crate::{
    approval::{Completion, Footprint, Resource, Runtime, runtime::Action},
    test_support::{create_image, grp_id, rep_id},
};
use contracts::replication::AuthorityTerm;
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog,
};
use std::{cell::Cell, path::Path};
use volume::{Limits, block_container::RingLane, journal::approval::Access};

thread_local! {
    pub(super) static FORCE_PROJECTION_BUDGET_TRIP: Cell<bool> = const { Cell::new(false) };
}

fn encode(ops: &[TableKvOp<'_>]) -> Bytes {
    Bytes::from(contracts::table::encode_tkv1_ops(ops.iter().copied(), 64).unwrap())
}

fn submit(runtime: &Runtime, table: u64, body: Bytes) -> Result<Completion> {
    let batch = ValidatedTableKvBatch::new(&runtime.pool().raw_store(), body)?;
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

fn attach(
    dir: &Path,
    replicas: &[Arc<Runtime>],
    primary: usize,
    term: AuthorityTerm,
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
        let (coord, peers) = attach(dir, &self.roots, primary, term)?;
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
}

fn routed_replay(dir: &Path, reject: bool) -> Result<[u64; 3]> {
    let (rejected_frame, rejected_keys) = over_budget_frame();
    let cluster = RoutedCluster::open(dir)?;
    let (coord, followers) = cluster.attach(dir, 0, AuthorityTerm(1))?;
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
        let Err(error) = rejected.blocking_wait() else {
            panic!("an over-budget entry was approved");
        };
        let budget = AppendedPageBudgetExceeded::from_error(&error).expect("typed rejection");
        assert_eq!(budget.limit, REPLICATED_PAGE_LIMIT);
        assert!(budget.pages_needed > budget.limit);
    }

    let committed_order = coord.committed_order();
    assert_eq!(cluster.roots[0].last_order(), start_order + 2);
    for follower in &followers {
        follower.replicated_log().commit_through(committed_order)?;
    }
    for (root, writer) in cluster.roots.iter().zip(&cluster.writers) {
        assert_eq!(
            root.read_replicated_log(start_order, None, 8, 32 << 10, true)?
                .entries
                .len(),
            2
        );
        assert_replica_contents(writer, &rejected_keys)?;
    }

    cluster.routers[0]
        .demote_all_to_follower()
        .expect("primary")
        .shutdown();
    followers[0].promote_to_term(AuthorityTerm(2), committed_order)?;
    drop((coord, followers));
    let (coord, followers) = cluster.attach(dir, 1, AuthorityTerm(2))?;
    let promoted_order = cluster.roots[1].last_order();
    if reject {
        let job = submit(&cluster.writers[1], 2, rejected_frame)?;
        assert_eq!(cluster.writers[1].dispatch_batch(Duration::ZERO)?, 1);
        assert!(job.blocking_wait().is_err());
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
        root.project_through(committed_order)?;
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
#[ignore = "manual routed TKV1 projection throughput comparison"]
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
