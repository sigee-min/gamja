#![allow(clippy::unwrap_used, clippy::expect_used)]
pub use gamja_agent::test_support::replicated_pair;

use gamja_agent::AgentNode;

use contracts::{
    agent::{AgentAdmin, SealSegmentRequest},
    branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::ReplicaGroupId,
    slab::{ContentId, ExtentPtr, SlabPort, acquisition::row},
    table::{
        AttributeType, AttributeValue, DeleteItemReq, GetItemReq, GlobalSecondaryIndex,
        KeyAttribute, KeyScalar, KeySchema, PartitionDirectoryPort, PartitionDirectorySnapshot,
        PartitionId, PartitionRange, Projection, PutItemReq, ReturnValues, SplitSealReq,
        SplitSealRole, TableBranchContext, TableId, TableKey, TablePort, TableSchema,
    },
};
use gamja_controller::{
    config::ControllerConfig,
    consensus::ConsensusEngine,
    split_test_support::{self as split, Stop},
    store::{ControllerCommand, ControllerStore, TableSplitPhase},
};
use model::{Error, Result};
use pool::gc::{OnlineGcConfig, OnlineGcEngine};
use replicated_pair::{
    K4ReplicatedAgentPair as Pair, assert_zero_residual_storage, gid, k4_table_spec, rid, test_pki,
};
use std::{
    collections::BTreeMap,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use transport::{SplitPartitionRequest, TableSplitPort};

fn open(dir: &Path) -> Result<Arc<ConsensusEngine>> {
    let cfg: ControllerConfig = serde_json::from_value(serde_json::json!({
        "cluster_id":"agent-integration-shared-ca","group_id":gid(90).to_hex(),
        "replica_id":rid(90).to_hex(),"node_id":"ctrl-1","bind":"127.0.0.1:7443",
        "advertise_addr":"https://127.0.0.1:7443","state_dir":dir,"peers":[]
    }))
    .unwrap();
    let store = ControllerStore::open(dir, cfg.group_id, cfg.replica_id)?;
    let (ca, cert, key) = test_pki().ctrl_tls();
    ConsensusEngine::new(
        cfg,
        Arc::new(store),
        ca.to_vec(),
        cert.to_vec(),
        zeroize::Zeroizing::new(key.to_vec()),
    )
}

fn commit(c: &ConsensusEngine, command: ControllerCommand) -> Result<()> {
    c.propose(command)?.into_result()?;
    Ok(())
}

fn register(c: &ConsensusEngine, pair: &Pair) -> Result<ReplicaGroupRecord> {
    for shard in pair.primary().microstore_router().shards().iter() {
        shard.runtime().read_fence()?;
    }
    let p = test_pki().admin(pair.primary().rpc_addr())?.status()?;
    let f = test_pki().admin(pair.follower().rpc_addr())?.status()?;
    let group = ReplicaGroupRecord {
        group_id: p.group_id.unwrap(),
        leader_replica: p.replica_id,
        term: p.last_term,
        members: vec![p.replica_id, f.replica_id],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    commit(
        c,
        ControllerCommand::UpsertReplicaGroup {
            record: Box::new(group.clone()),
        },
    )?;
    for (s, node) in [(p, pair.primary()), (f, pair.follower())] {
        commit(
            c,
            ControllerCommand::UpsertAgent {
                record: Box::new(AgentRecord {
                    replica_id: s.replica_id,
                    pool_id: s.pool_id.clone(),
                    node_id: s.node_id.clone(),
                    rack: s.rack.clone(),
                    rpc_addr: node.rpc_addr().to_string(),
                    metrics_addr: None,
                    role: s.role,
                    node_state: s.node_state,
                    last_heartbeat_ms: model::time::now_ms(),
                    last_status: Some(s),
                    zone: None,
                    media_class: None,
                    tier_role: None,
                    labels: Default::default(),
                    primary_affinity: None,
                    disks: Vec::new(),
                }),
            },
        )?;
    }
    Ok(group)
}

fn put(table_id: TableId, pk: &str, value: &str) -> PutItemReq {
    PutItemReq {
        table_id,
        item: BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("ts".into(), AttributeValue::N("1".into())),
            ("value".into(), AttributeValue::S(value.into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    }
}

fn get(table_id: TableId, pk: &str) -> GetItemReq {
    GetItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    }
}

fn verify_storage(
    pair: &Pair,
    tid: TableId,
    op: u64,
    role: SplitSealRole,
    rows: usize,
) -> Result<()> {
    for shard in pair.primary().microstore_router().shards().iter() {
        shard.runtime().read_fence()?;
    }
    for node in [pair.primary(), pair.follower()] {
        let state = node
            .table_router()
            .unwrap()
            .engine_for_table(tid)?
            .engine()
            .split_state(tid)?;
        assert_eq!(
            (state.owner_token, state.retired_op_watermark, state.role),
            (0, op, role)
        );
        for prefix in [
            table::keys::row_prefix(tid)?,
            table::keys::lsi_table_prefix(tid)?,
        ] {
            let mut count = 0;
            for shard in node.microstore_router().shards().iter() {
                count += shard
                    .snapshot()?
                    .scan_prefix(&prefix, None, volume::tree::MAX_SCAN)?
                    .entries
                    .len();
            }
            assert_eq!(count, rows, "unexpected entries under {prefix:?}");
        }
        assert_zero_residual_storage(node, &[&table::keys::meta_key(tid, b"split_page/")?])?;
    }
    Ok(())
}

fn publish(
    c: &ConsensusEngine,
    schema: TableSchema,
    group_id: ReplicaGroupId,
) -> Result<(PartitionId, PartitionDirectorySnapshot)> {
    let (table_id, part) = (schema.id, c.store().allocate_partition_id());
    let directory = PartitionDirectorySnapshot {
        table_id,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: part,
            table_id,
            start_key: vec![],
            end_key: None,
            group_id,
            epoch: 1,
        }],
    };
    commit(
        c,
        ControllerCommand::CreateTable {
            schema: Box::new(schema),
            directory: Box::new(directory.clone()),
            replica_groups: vec![],
            audit: None,
        },
    )?;
    Ok((part, directory))
}

/// What the live rows of one node name, walked row by row, against what its
/// slabs count: every reference and every stored byte, and nothing else.
fn assert_exact(node: &AgentNode, tid: TableId) -> Result<()> {
    let mut named = BTreeMap::new();
    for shard in node.microstore_router().shards().iter() {
        let page = shard.snapshot()?.scan_prefix(
            &table::keys::row_prefix(tid)?,
            None,
            volume::tree::MAX_SCAN,
        )?;
        for (_, raw) in &page.entries {
            // A small row carries its body itself and names no slab.
            if raw.first() != Some(&row::TAG) {
                continue;
            }
            for (_, ptr) in row::decode(raw)? {
                let held = named.entry(ptr.content_id).or_insert((0, ptr));
                held.0 += 1;
            }
        }
    }
    let fabric = node.slab_fabric();
    let mut bytes = 0;
    for (id, (count, ptr)) in named {
        assert_eq!(fabric.cas_index().refcount_of(id), Some(count));
        let body = fabric.get_extent_bypass_cache(&ptr)?;
        assert_eq!(ContentId::from_bytes(&body), id);
        bytes += u64::from(ptr.stored_len);
    }
    assert_eq!(fabric.cas_index().live_bytes(), bytes, "{}", node.node_id());
    Ok(())
}

/// Bodies a node must still count, by the rows and retained versions that name
/// them: one reference each, readable wherever relocation put it, and the
/// stored bytes of exactly these.
fn assert_counts(node: &AgentNode, named: &[ExtentPtr], gone: &[ExtentPtr]) -> Result<()> {
    let fabric = node.slab_fabric();
    let mut bytes = 0;
    for ptr in named {
        let at = node.node_id();
        assert_eq!(
            fabric.cas_index().refcount_of(ptr.content_id),
            Some(1),
            "{at}"
        );
        let body = fabric.get_extent_bypass_cache(ptr)?;
        assert_eq!(ContentId::from_bytes(&body), ptr.content_id);
        bytes += u64::from(ptr.stored_len);
    }
    for ptr in gone {
        let refs = fabric.cas_index().refcount_of(ptr.content_id);
        assert_eq!(refs, None, "{} counts a released body", node.node_id());
    }
    assert_eq!(fabric.cas_index().live_bytes(), bytes, "{}", node.node_id());
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Split,
    Cut,
    Delete,
    SameName,
    Relocate,
}

/// A split, a branch cut, a slab relocation, a delete and a recreated name, in
/// a seeded order inside one running collection pass: the pass retires nothing
/// still named, and every byte comes back once the names are gone.
#[test]
fn seeded_changes_inside_a_collection_pass_keep_exact_counts() -> Result<()> {
    use Change::*;
    let seeds = std::env::var("GAMJA_SPLIT_SEEDS").ok();
    let seeds = seeds.and_then(|v| v.parse().ok()).unwrap_or(4u64);
    for seed in 0..seeds {
        let mut order = [Split, Cut, Delete, SameName, Relocate];
        let mut state = seed;
        for i in (1..order.len()).rev() {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            order.swap(i, (state >> 33) as usize % (i + 1));
        }
        // Half the seeds cut before the split and half after it.
        let at = |order: &[Change], of| order.iter().position(|&c| c == of).unwrap();
        let (cut, split_at) = (at(&order, Cut), at(&order, Split));
        if (cut < split_at) != (seed % 2 == 0) {
            order.swap(cut, split_at);
        }
        eprintln!("seed {seed}: {order:?}");

        let dir = tempfile::tempdir()?;
        let mut source = Pair::start("gc-src", 84)?;
        let mut target = Pair::start_with_members("gc-dst", 85, [3, 4])?;
        // Bodies that do not compress, so that rows and dead bytes share
        // slabs and a later seal makes those rows move.
        let bytes = |len: u32, n: u8| -> Vec<u8> {
            (0..len)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 ^ n)
                .collect()
        };
        let router = source.primary().table_router().unwrap();
        let mut spec = k4_table_spec("split_gc".into());
        spec.lsis.clear();
        let schema = router.create_table(&spec)?;
        let tid = schema.id;
        drop(router);
        let src = test_pki().table(source.primary().rpc_addr())?;
        let body = |pk: &str, version: u8| {
            let mut req = put(tid, pk, "");
            let payload = bytes(310_000, pk.as_bytes()[0] + 64 * version);
            req.item.insert("value".into(), AttributeValue::B(payload));
            req
        };
        let named = |pair: &Pair, pk: &str| -> Result<Vec<ExtentPtr>> {
            let key = table::keys::row_key(tid, &get(tid, pk).key)?;
            let router = pair.primary().table_router().unwrap();
            let store = router.engine_for_table(tid)?;
            let raw = store.engine().store().snapshot()?.get(&key)?.unwrap();
            Ok(row::decode(&raw)?.into_iter().map(|(_, p)| p).collect())
        };
        let mut live = BTreeMap::new();
        let mut noise = Vec::new();
        for (n, pk) in (0..).step_by(3).zip(["a", "b", "c", "y", "z"]) {
            for n in n..n + 3 {
                noise.push(source.primary().slab_fabric().put(&bytes(1 << 18, n))?);
            }
            src.put_item(&body(pk, 0))?;
            live.insert(pk, named(&source, pk)?);
        }
        for ptr in &noise {
            source.primary().slab_fabric().release(ptr)?;
        }
        let c = open(dir.path())?;
        let group = register(&c, &source)?.group_id;
        register(&c, &target)?;
        let (part, _) = publish(&c, schema, group)?;

        let slow = OnlineGcConfig {
            max_bytes_per_sec: 1,
            snapshot_pin_ttl: Duration::from_secs(600),
            high_pressure_pin_ttl: Duration::from_secs(600),
            ..Default::default()
        };
        let mut passes = Vec::new();
        for shard in source.primary().microstore_router().shards().iter() {
            let runtime = shard.runtime().clone();
            passes.push(OnlineGcEngine::for_runtime(runtime, slow.clone())?);
        }
        let running = || -> Result<()> {
            for pass in &passes {
                assert!(!pass.run_once(Default::default())?.ran, "the pass ended");
            }
            Ok(())
        };
        let branch_id = BranchId::parse("cut")?;
        let (mut retained, mut moved, mut released) = (Vec::new(), Vec::new(), Vec::new());
        // What a read through the branch returned when it was cut.
        let mut seen = Vec::new();
        // The copies the target owns.
        let mut there = Vec::new();
        running()?;
        for change in order {
            match change {
                Split => {
                    let req = SplitPartitionRequest {
                        table_id: tid,
                        partition_id: part,
                        expected_epoch: Some(1),
                        split_key: Some(KeyScalar::String("m".into()).encode_order_key()?),
                    };
                    let caller = pki::PeerPrincipal {
                        fingerprint: [7; 16],
                        role: pki::PeerRole::CliAdmin,
                        node_id: "split-test".into(),
                    };
                    finished(&c, split::start(&c, &caller, req, RUN))?;
                    for pk in ["y", "z"] {
                        moved.extend(live.remove(pk).unwrap());
                        there.extend(named(&target, pk)?);
                    }
                }
                Cut => {
                    let router = source.primary().table_router().unwrap();
                    let lane = router.engine_for_table(tid)?;
                    lane.branch_store().create_branch(&CreateBranchReq {
                        branch_id: branch_id.clone(),
                        parent_branch: None,
                        scope: BranchScope::Table("split_gc".into()),
                        as_of: None,
                        owner: None,
                    })?;
                    retained = live.values().flatten().copied().collect();
                    for &pk in live.keys().filter(|&&pk| pk < "m") {
                        seen.push((pk, src.get_item(&get(tid, pk))?.item));
                    }
                }
                Delete | SameName => {
                    let pk = if change == Delete { "b" } else { "a" };
                    src.delete_item(&DeleteItemReq {
                        table_id: tid,
                        key: get(tid, pk).key,
                        condition: None,
                        return_values: ReturnValues::None,
                    })?;
                    released.extend(live.remove(pk).unwrap());
                    if change == SameName {
                        src.put_item(&body(pk, 1))?;
                        live.insert(pk, named(&source, pk)?);
                    }
                }
                Relocate => {
                    let fabric = source.primary().slab_fabric();
                    let admin = test_pki().admin(source.primary().rpc_addr())?;
                    admin.seal_segment(SealSegmentRequest { dry_run: false })?;
                    admin.trigger_online_gc(Default::default())?;
                    let elsewhere = |p: &ExtentPtr| fabric.resolve(p).slab_id != p.slab_id;
                    assert!(
                        live.values().flatten().any(elsewhere),
                        "seed {seed}: no slab moved"
                    );
                }
            }
            running()?;
        }
        // The same passes, their cursors now behind both the split and the
        // relocation, go on to their end.
        for (shard, pass) in passes.iter().enumerate() {
            let started = Instant::now();
            let report = loop {
                let report = pass.run_once(Default::default())?;
                if report.ran {
                    break report;
                }
                assert!(started.elapsed() < Duration::from_secs(120));
            };
            let scratch = report.detail.split("scratch_peak_bytes=").nth(1);
            let scratch: u64 = scratch.unwrap().parse().unwrap();
            assert!(0 < scratch && scratch <= slow.max_mark_pages * 4096);
            eprintln!("seed={seed} shard={shard} mark_scratch_peak_bytes={scratch}");
        }
        drop(passes);
        drop(c);
        // The pinned read: the branch still answers as it did at its cut.
        let router = source.primary().table_router().unwrap();
        let lane = router.engine_for_table(tid)?;
        let ctx = TableBranchContext {
            branch_name: Some(branch_id.as_str().into()),
            as_of_ms: None,
        };
        for (pk, item) in seen {
            let read = lane.engine().get_item_branch(&get(tid, pk), Some(&ctx))?;
            assert_eq!(read.item, item, "seed {seed}: {pk}");
        }
        drop((lane, router));

        let mut held: Vec<ExtentPtr> = live.values().flatten().copied().collect();
        for ptr in &retained {
            if !held.iter().any(|p| p.content_id == ptr.content_id) {
                held.push(*ptr);
            }
        }
        released.append(&mut moved);
        let fresh = tempfile::tempdir()?;
        released.retain(|r| !held.iter().any(|p| p.content_id == r.content_id));
        for released_all in [false, true] {
            if released_all {
                let router = source.primary().table_router().unwrap();
                let lane = router.engine_for_table(tid)?;
                let cut = DeleteBranchReq {
                    branch_id: branch_id.clone(),
                };
                accepted(|| lane.branch_store().delete_branch(&cut))?;
                accepted(|| lane.branch_store().prune_history_through(None))?;
                accepted(|| lane.engine().prune_unpinned_branch_history())?;
                drop((lane, router));
                let src = test_pki().table(source.primary().rpc_addr())?;
                let dst = test_pki().table(target.primary().rpc_addr())?;
                let owners = live.keys().map(|&pk| (&src, pk));
                for (owner, pk) in owners.chain(["y", "z"].map(|pk| (&dst, pk))) {
                    let row = DeleteItemReq {
                        table_id: tid,
                        key: get(tid, pk).key,
                        condition: None,
                        return_values: ReturnValues::None,
                    };
                    accepted(|| owner.delete_item(&row))?;
                }
                released.append(&mut held);
            }
            // Before a restart and again after it, which promotes one side,
            // the source and the target in turn over the seeds.
            for restarted in [false, true] {
                if restarted {
                    source.restart(seed % 2 == 0)?;
                    target.restart(seed % 2 == 1)?;
                }
                fenced(&source)?;
                fenced(&target)?;
                // Every page the current roots use is still there to read.
                for node in [source.primary(), target.primary()] {
                    for shard in node.microstore_router().shards().iter() {
                        let store = shard.runtime().pool().raw_store();
                        let mut rows = store.snapshot()?.export(None)?;
                        while rows.next_row()?.is_some() {}
                    }
                }
                for node in [source.primary(), source.follower()] {
                    assert_counts(node, &held, &released)?;
                }
                let (named, gone) = match released_all {
                    true => (&[][..], &there[..]),
                    false => (&there[..], &[][..]),
                };
                for node in [target.primary(), target.follower()] {
                    assert_counts(node, named, gone)?;
                }
            }
            // Half the seeds replace a source disk set while all is retained.
            if !released_all && seed % 4 >= 2 {
                source.replace_follower(3, fresh.path())?;
                let near = source.primary().slab_fabric();
                let far = source.follower().slab_fabric();
                for slab in held.iter().map(|ptr| near.resolve(ptr).slab_id) {
                    for disk in near.targets_snapshot() {
                        if near.transport().is_local_disk(disk.replica) {
                            far.transport().describe_slab(disk.replica, slab)?;
                        }
                    }
                }
                fenced(&source)?;
                assert_counts(source.follower(), &held, &released)?;
            }
        }
        source.shutdown()?;
        target.shutdown()?;
    }
    Ok(())
}

/// Repeat a write that a lane still taking over answers with "retry".
fn accepted<T>(mut write: impl FnMut() -> Result<T>) -> Result<T> {
    let started = Instant::now();
    loop {
        match write() {
            Err(Error::Conflict(why)) if why.ends_with("retry") => {
                assert!(started.elapsed() < Duration::from_secs(30), "{why}");
                std::thread::park_timeout(Duration::from_millis(5));
            }
            done => return done,
        }
    }
}

/// Under load a decision may still be pending when the controller returns: the
/// operation stays recorded and the reconciler takes it to its end.
fn finished<T>(c: &ConsensusEngine, started: Result<T>) -> Result<()> {
    match started {
        Ok(_) => Ok(()),
        Err(Error::OutcomeUnknown(_) | Error::Conflict(_)) => {
            let since = Instant::now();
            while let Err(err) = split::recover(c, Some(RUN)) {
                assert!(since.elapsed() < Duration::from_secs(30), "{err:?}");
                std::thread::park_timeout(Duration::from_millis(5));
            }
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// One full collection pass on every shard of the primary.
fn collect(pair: &Pair) -> Result<()> {
    for shard in pair.primary().microstore_router().shards().iter() {
        let runtime = shard.runtime().clone();
        let config = OnlineGcConfig::default();
        OnlineGcEngine::for_runtime(runtime, config)?.run_once(Default::default())?;
    }
    Ok(())
}

fn fenced(pair: &Pair) -> Result<()> {
    for shard in pair.primary().microstore_router().shards().iter() {
        shard.runtime().read_fence()?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Start(Stop),
    Recover(Stop),
    Refused(Stop),
    /// Narrow the source before the target holds anything more.
    Shrink,
    PromoteSource,
    PromoteTarget,
    /// The source still serves the whole range: change a row that will move.
    Rewrite,
}

// `Restored` is reached only by an abort, so it lets a forward run finish.
const RUN: Stop = Stop::Restored;

#[test]
fn a_split_of_slab_rows_moves_them() -> Result<()> {
    slab_rows_split(&[Step::Start(RUN)], true)
}

#[test]
fn a_split_refused_while_copying_keeps_the_original_range() -> Result<()> {
    slab_rows_split(&[Step::Refused(Stop::Copy)], false)
}

#[test]
fn a_split_refused_after_the_source_seal_restores_the_range() -> Result<()> {
    slab_rows_split(&[Step::Refused(Stop::Fenced)], false)
}

#[test]
fn a_split_stopped_at_every_step_completes_through_promotions() -> Result<()> {
    use Step::*;
    let steps = [
        Start(Stop::Copy),
        Rewrite,
        Recover(Stop::Copy),
        Rewrite,
        Recover(Stop::Fenced),
        PromoteSource,
        Recover(Stop::Sealed),
        PromoteTarget,
        Recover(RUN),
    ];
    slab_rows_split(&steps, true)
}

#[test]
fn a_split_with_a_narrowed_source_completes() -> Result<()> {
    use Step::*;
    let steps = [Start(Stop::Copy), Shrink, PromoteSource, Recover(RUN)];
    slab_rows_split(&steps, true)
}

/// Rows whose bodies live in slabs move between independent groups, or stay
/// where they were, with collection off and on.
fn slab_rows_split(steps: &[Step], moved: bool) -> Result<()> {
    use Step::*;
    for gc in [false, true] {
        {
            let what = format!("collection {gc}");
            let dir = tempfile::tempdir()?;
            let mut source = Pair::start("move-src", 86)?;
            let mut target = Pair::start_with_members("move-dst", 87, [3, 4])?;
            let router = source.primary().table_router().unwrap();
            let mut spec = k4_table_spec("split_rows".into());
            spec.lsis.clear();
            let schema = router.create_table(&spec)?;
            let tid = schema.id;
            drop(router);
            let rewrites = std::cell::Cell::new(0);
            let body = |pk: &str| {
                let mut req = put(tid, pk, "");
                // "y" is on the first page of the copy.
                let changed = if pk == "y" { rewrites.get() } else { 0 };
                let payload = vec![pk.as_bytes()[0] + changed; 310_000];
                req.item.insert("value".into(), AttributeValue::B(payload));
                req
            };
            let src = test_pki().table(source.primary().rpc_addr())?;
            for pk in ["a", "y", "z"] {
                src.put_item(&body(pk))?;
            }
            let mut c = open(dir.path())?;
            let group = register(&c, &source)?.group_id;
            register(&c, &target)?;
            let (part, _) = publish(&c, schema, group)?;
            let split_key = KeyScalar::String("m".into()).encode_order_key()?;
            if gc {
                collect(&source)?;
            }
            for &step in steps {
                let start = |c: &ConsensusEngine, stop| {
                    let req = SplitPartitionRequest {
                        table_id: tid,
                        partition_id: part,
                        expected_epoch: Some(1),
                        split_key: Some(split_key.clone()),
                    };
                    let caller = pki::PeerPrincipal {
                        fingerprint: [7; 16],
                        role: pki::PeerRole::CliAdmin,
                        node_id: "split-test".into(),
                    };
                    split::start(c, &caller, req, stop)
                };
                match step {
                    Start(stop) if stop == RUN => finished(&c, start(&c, stop))?,
                    Start(stop) => assert!(start(&c, stop).is_err(), "{what} {step:?}"),
                    Recover(stop) if stop == RUN => finished(&c, split::recover(&c, Some(stop)))?,
                    Recover(stop) => {
                        let done = split::recover(&c, Some(stop));
                        assert!(done.is_err(), "{what} {step:?}: {done:?}");
                    }
                    Refused(stop) => {
                        split::refuse_next();
                        let err = start(&c, stop).unwrap_err();
                        assert!(matches!(err, Error::ResourceExhausted(_)), "{err:?}");
                    }
                    Shrink => {
                        let op = c.store().get_table_split_op(tid).unwrap();
                        let group = &op.source_group;
                        let seal = SplitSealReq::conditional(
                            tid,
                            vec![],
                            Some(split_key.clone()),
                            0,
                            op.owner_token,
                        );
                        test_pki()
                            .table(source.primary().rpc_addr())?
                            .with_split_primary(group.group_id, group.leader_replica, group.term)
                            .seal_split_range(&seal.with_op_id(op.op_id))?;
                    }
                    Rewrite => {
                        rewrites.set(rewrites.get() + 1);
                        src.put_item(&body("y"))?;
                    }
                    PromoteSource | PromoteTarget => {
                        drop(c);
                        let pair = match step {
                            PromoteSource => &mut source,
                            _ => &mut target,
                        };
                        pair.restart(true)?;
                        c = open(dir.path())?;
                        register(&c, pair)?;
                    }
                }
                if gc {
                    collect(&source)?;
                    collect(&target)?;
                }
            }
            drop(c);
            let c = open(dir.path())?;
            assert!(c.store().get_table_split_op(tid).is_none(), "{what}");
            let directory = c.store().get_partition_directory(tid)?.unwrap();
            assert_eq!(directory.epoch, 1 + u64::from(moved), "{what}");
            assert_eq!(directory.partitions.len(), 1 + usize::from(moved), "{what}");
            drop(c);

            source.restart(true)?;
            target.restart(true)?;
            let src = test_pki().table(source.primary().rpc_addr())?;
            let dst = test_pki().table(target.primary().rpc_addr())?;
            for pk in ["a", "y", "z"] {
                let (owner, other) = match moved && pk != "a" {
                    true => (&dst, &src),
                    false => (&src, &dst),
                };
                let held = owner.get_item(&get(tid, pk))?.item;
                assert!(held == Some(body(pk).item), "{what}: {pk} is not served");
                owner.put_item(&body(pk))?;
                assert!(other.put_item(&body(pk)).is_err(), "{what}: two owners");
                assert!(other.get_item(&get(tid, pk)).is_err(), "{what}");
            }
            for released in [false, true] {
                if released {
                    let src = test_pki().table(source.primary().rpc_addr())?;
                    let dst = test_pki().table(target.primary().rpc_addr())?;
                    for pk in ["a", "y", "z"] {
                        let owner = if moved && pk != "a" { &dst } else { &src };
                        owner.delete_item(&DeleteItemReq {
                            table_id: tid,
                            key: get(tid, pk).key,
                            condition: None,
                            return_values: ReturnValues::None,
                        })?;
                    }
                }
                if gc {
                    collect(&source)?;
                    collect(&target)?;
                }
                if released {
                    source.restart(false)?;
                    target.restart(false)?;
                }
                for pair in [&source, &target] {
                    fenced(pair)?;
                    for node in [pair.primary(), pair.follower()] {
                        assert_exact(node, tid)?;
                    }
                }
            }
            source.shutdown()?;
            target.shutdown()?;
        }
    }
    Ok(())
}

#[test]
fn replicated_split_recovers_copy_and_seal_on_promoted_primaries() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut source = Pair::start("split-src", 81)?;
    let mut target = Pair::start_with_members("split-dst", 82, [3, 4])?;
    let router = source.primary().table_router().unwrap();
    let mut spec = k4_table_spec("split_k4".into());
    spec.gsis.push(GlobalSecondaryIndex {
        name: "by_pk".into(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        projection: Projection::KeysOnly,
    });
    let schema = router.create_table(&spec)?;
    let tid = schema.id;
    let other = router
        .create_table(&k4_table_spec("unrelated_k4".into()))?
        .id;
    drop(router);
    let src = test_pki().table(source.primary().rpc_addr())?;
    src.put_item(&put(tid, "a", "lower"))?;
    src.put_item(&put(tid, "z", "warm"))?;
    src.put_item(&put(other, "z", "untouched"))?;
    for i in 0..40 {
        src.put_item(&put(tid, &format!("zz-{i:02}"), &"x".repeat(2048)))?;
    }
    let c = open(dir.path())?;
    let initial = register(&c, &source)?;
    register(&c, &target)?;
    let (part, original) = publish(&c, schema, initial.group_id)?;
    let key = KeyScalar::String("m".into()).encode_order_key()?;
    let start = |c: &ConsensusEngine| {
        let req = SplitPartitionRequest {
            table_id: tid,
            partition_id: part,
            expected_epoch: Some(1),
            split_key: Some(key.clone()),
        };
        let caller = pki::PeerPrincipal {
            fingerprint: [7; 16],
            role: pki::PeerRole::CliAdmin,
            node_id: "split-test".into(),
        };
        let err = split::start(c, &caller, req, Stop::Copy).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown(_)), "{err:?}");
        let op = c.store().get_table_split_op(tid).unwrap();
        assert_eq!(op.phase, TableSplitPhase::Preparing);
        op.op_id
    };
    let first = start(&c);
    let stale_target = c.store().get_table_split_op(tid).unwrap().target_group;
    let old_seal = SplitSealReq::target_seal(tid, key.clone(), None, first);
    let old_abort = SplitSealReq::target_abort(tid, key.clone(), None, first);
    let unbound = test_pki().table(target.primary().rpc_addr())?;
    assert!(unbound.seal_split_range(&old_abort).is_err());
    assert!(
        unbound
            .with_split_primary(gid(83), stale_target.leader_replica, stale_target.term)
            .seal_split_range(&old_abort)
            .is_err()
    );
    drop(c);
    target.restart(true)?;
    src.put_item(&put(tid, "z", "final"))?;
    let c = open(dir.path())?;
    register(&c, &target)?;
    assert!(split::recover(&c, Some(Stop::Sealed)).is_err());
    let op = c.store().get_table_split_op(tid).unwrap();
    assert_eq!((op.op_id, op.phase), (first, TableSplitPhase::Sealing));
    assert!(src.put_item(&put(tid, "z", "late")).is_err());
    for node in [target.primary(), target.follower()] {
        let stale = test_pki().table(node.rpc_addr())?.with_split_primary(
            stale_target.group_id,
            stale_target.leader_replica,
            stale_target.term,
        );
        assert!(stale.seal_split_range(&old_abort).is_err());
    }
    let delayed = split::delayed_flip(&op, &original)?;
    verify_storage(&target, tid, first, SplitSealRole::TargetComplete, 41)?;
    drop(c);

    let replacement = tempfile::tempdir()?;
    target.replace_follower(5, replacement.path())?;
    verify_storage(&target, tid, first, SplitSealRole::TargetComplete, 41)?;
    let c = open(dir.path())?;
    register(&c, &target)?;
    // The replacement group has moved to new endpoints and a higher term.
    // Until registration catches up no target RPC can complete.
    target.restart(false)?;
    assert!(split::recover(&c, None).is_err());
    assert_eq!(
        c.store().get_table_split_op(tid).unwrap().phase,
        TableSplitPhase::Aborting
    );
    src.put_item(&put(tid, "z", "restored"))?;
    verify_storage(&source, tid, first, SplitSealRole::SourceAbort, 42)?;
    verify_storage(&target, tid, first, SplitSealRole::TargetComplete, 41)?;
    let shadow = table::keys::split_gsi_prefix(tid)?;
    for node in [target.primary(), target.follower()] {
        let mut staged = 0;
        for shard in node.microstore_router().shards().iter() {
            staged += shard
                .snapshot()?
                .scan_prefix(&shadow, None, 1)?
                .entries
                .len();
        }
        assert!(staged > 0, "target cleanup must still be pending");
    }
    let replacement = register(&c, &target)?;
    assert!(split::recover(&c, Some(Stop::Restored)).is_err());
    assert_eq!(
        c.store().get_table_split_op(tid).unwrap().phase,
        TableSplitPhase::Aborting
    );
    assert!(commit(&c, delayed.clone()).is_err());
    drop(c);

    let c = open(dir.path())?;
    assert_eq!(split::recover(&c, None)?, 1);
    assert!(commit(&c, delayed).is_err());
    assert_eq!(c.store().get_partition_directory(tid)?, Some(original));
    assert_eq!(
        c.store().find_replica_group(gid(82))?.as_deref(),
        Some(&replacement)
    );
    assert!(c.store().get_table_split_op(tid).is_none());
    let dst = test_pki().table(target.primary().rpc_addr())?;
    let live = test_pki()
        .table(target.primary().rpc_addr())?
        .with_split_primary(
            replacement.group_id,
            replacement.leader_replica,
            replacement.term,
        );
    live.seal_split_range(&old_abort)?;
    assert!(live.seal_split_range(&old_seal).is_err());
    assert!(dst.route_key(tid, &key).is_err());
    assert!(dst.put_item(&put(tid, "z", "invalid")).is_err());
    verify_storage(&source, tid, first, SplitSealRole::SourceAbort, 42)?;
    verify_storage(&target, tid, first, SplitSealRole::TargetAbort, 0)?;
    for pair in [&source, &target] {
        for node in [pair.primary(), pair.follower()] {
            assert_zero_residual_storage(node, &[&shadow])?;
        }
    }
    assert_eq!(
        src.get_item(&get(other, "z"))?.item,
        Some(put(other, "z", "untouched").item)
    );

    let second = start(&c);
    assert!(second > first);
    assert!(live.seal_split_range(&old_abort).is_err());
    drop(c);
    target.restart(true)?;
    src.put_item(&put(tid, "z", "latest"))?;
    let c = open(dir.path())?;
    register(&c, &target)?;
    assert!(split::recover(&c, Some(Stop::Sealed)).is_err());
    assert_eq!(
        c.store().get_table_split_op(tid).unwrap().phase,
        TableSplitPhase::Sealing
    );
    verify_storage(&target, tid, second, SplitSealRole::TargetComplete, 41)?;
    drop(c);
    source.restart(true)?;
    target.restart(true)?;
    let c = open(dir.path())?;
    register(&c, &source)?;
    register(&c, &target)?;
    assert_eq!(split::recover(&c, None)?, 1);
    drop(c);
    let c = open(dir.path())?;
    assert_eq!(split::recover(&c, None)?, 0);
    assert!(c.store().get_table_split_op(tid).is_none());
    let published = c.store().get_partition_directory(tid)?.unwrap();
    assert_eq!(published.epoch, 2);
    assert_eq!(published.locate(&key)?.group_id, gid(82));
    assert_eq!(
        published
            .locate(&KeyScalar::String("a".into()).encode_order_key()?)?
            .group_id,
        gid(81)
    );
    let dst = test_pki().table(target.primary().rpc_addr())?;
    let src = test_pki().table(source.primary().rpc_addr())?;
    assert_eq!(dst.route_key(tid, &key)?.group_id, gid(82));
    assert!(src.route_key(tid, &key).is_err());
    assert_eq!(
        dst.get_item(&get(tid, "z"))?.item,
        Some(put(tid, "z", "latest").item)
    );
    assert_eq!(
        src.get_item(&get(tid, "a"))?.item,
        Some(put(tid, "a", "lower").item)
    );
    assert!(dst.put_item(&put(tid, "a", "invalid")).is_err());
    assert!(src.put_item(&put(tid, "z", "invalid")).is_err());
    verify_storage(&source, tid, second, SplitSealRole::SourceRelease, 1)?;
    verify_storage(&target, tid, second, SplitSealRole::TargetComplete, 41)?;
    for pair in [&source, &target] {
        pair.primary().table_router().unwrap().delete_table(tid)?;
        for shard in pair.primary().microstore_router().shards().iter() {
            shard.runtime().read_fence()?;
        }
        for node in [pair.primary(), pair.follower()] {
            assert_zero_residual_storage(node, &[&table::keys::table_prefix(tid)?])?;
        }
    }
    assert_eq!(
        src.get_item(&get(other, "z"))?.item,
        Some(put(other, "z", "untouched").item)
    );
    source.shutdown()?;
    target.shutdown()
}
