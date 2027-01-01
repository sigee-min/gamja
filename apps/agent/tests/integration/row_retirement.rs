use super::super::replicated_pair;
use super::*;
use contracts::{
    slab::acquisition::row,
    table::{DeleteItemReq, TableId},
};

fn payload_put(table_id: TableId, pk: &str, fill: u8) -> PutItemReq {
    PutItemReq {
        table_id,
        item: Item::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("payload".into(), AttributeValue::B(vec![fill; 310_000])),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    }
}

fn delete_of(table_id: TableId, pk: &str) -> DeleteItemReq {
    DeleteItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        condition: None,
        return_values: ReturnValues::None,
    }
}

fn release_fixture(pair: &K4ReplicatedAgentPair) -> Result<(PutItemReq, DeleteItemReq)> {
    let router = pair.primary().table_router().unwrap();
    let mut spec = replicated_pair::k4_table_spec("release_rows".into());
    spec.lsis.clear();
    let table_id = router.create_table(&spec)?.id;
    let put = payload_put(table_id, "plan", 42);
    let delete = delete_of(table_id, "plan");
    router.put_item(&put)?;
    let lane = router.engine_for_table(table_id)?;
    lane.pool_runtime().read_fence()?;
    Ok((put, delete))
}

fn row_refs(
    pair: &K4ReplicatedAgentPair,
    req: &DeleteItemReq,
) -> Result<Vec<(Acquisition, ExtentPtr)>> {
    let router = pair.primary().table_router().unwrap();
    let rt = router.engine_for_table(req.table_id)?;
    let key = table::keys::row_key(req.table_id, &req.key)?;
    let raw = rt.engine().store().snapshot()?.get(&key)?.unwrap();
    row::decode(&raw)
}

fn assert_released(pair: &K4ReplicatedAgentPair, id: TableId) -> Result<()> {
    for node in [pair.primary(), pair.follower()] {
        replicated_pair::assert_zero_residual_storage(
            node,
            &[&table::keys::row_prefix(id)?, row::RELEASE],
        )?;
    }
    Ok(())
}

#[test]
fn delete_while_slab_owner_is_follower() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("row-release", 89)?;
    let (put, delete) = release_fixture(&pair)?;
    let old = row_refs(&pair, &delete)?;
    assert_eq!(old.len(), 2);
    assert_ne!(old[0].0.token(), old[1].0.token());
    let id = delete.table_id;
    for node in [pair.primary(), pair.follower()] {
        for &(_, ptr) in &old {
            node.slab_fabric().pin(&ptr)?;
        }
    }
    pair.restart(true)?;
    let router = pair.primary().table_router().unwrap();
    // An identical replacement gets independent references.
    router.put_item(&put)?;
    let rt = router.engine_for_table(id)?;
    rt.pool_runtime().read_fence()?;
    let next = row_refs(&pair, &delete)?;
    for ((first, ptr), (second, new)) in old.iter().zip(&next) {
        assert_eq!(ptr, new);
        assert_ne!(first.token(), second.token());
        counts(&pair, ptr.content_id, 2, 2);
    }
    router.delete_item(&delete)?;
    rt.pool_runtime().read_fence()?;
    drop((rt, router));
    pair.restart(false)?;
    let lane = pair.primary().slab_acquisition_runtime(next[0].0)?;
    let term = lane.authority()?.1;
    let retry = |id, ptr| lane.commit_references(term, &[], &[row::release(id, ptr)], &[]);
    let (mut missing, ptr) = next[0];
    missing.operation[31] ^= 1;
    assert!(retry(missing, ptr).is_err());
    for &(id, ptr) in old.iter().chain(&next).chain(&next) {
        retry(id, ptr)?;
    }
    drop(lane);
    for node in [pair.primary(), pair.follower()] {
        let fabric = node.slab_fabric();
        for &(_, ptr) in &old {
            assert_eq!(fabric.cas_index().refcount_of(ptr.content_id), Some(1));
            fabric.release(&ptr)?;
        }
    }
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn pinned_row_retires_only_after_history_pruning() -> Result<()> {
    use contracts::agent::{AgentAdmin, SealSegmentRequest};
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq};
    let mut pair = K4ReplicatedAgentPair::start("pinned-row", 91)?;
    // Dead bytes beside the row make the seal below move it.
    let noise: Vec<_> = (0..=255u8)
        .flat_map(|i| model::ChunkId::from_bytes(&[i]).0)
        .collect();
    let dead = pair.primary().slab_fabric().put(&noise)?;
    let (put, delete) = release_fixture(&pair)?;
    let id = delete.table_id;
    let old = row_refs(&pair, &delete)?;
    let router = pair.primary().table_router().unwrap();
    let rt = router.engine_for_table(id)?;
    let branch_id = BranchId::parse("retain-row")?;
    rt.branch_store().create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Table("release_rows".into()),
        as_of: None,
        owner: None,
    })?;
    rt.pool_runtime().read_fence()?;
    drop((router, rt));
    assert!(old.iter().all(|(_, ptr)| ptr.slab_id == dead.slab_id));
    pair.primary().slab_fabric().release(&dead)?;
    let admin = replicated_pair::test_pki().admin(pair.primary().rpc_addr())?;
    admin.seal_segment(SealSegmentRequest { dry_run: false })?;
    admin.trigger_online_gc(Default::default())?;
    let moved = pair.primary().slab_fabric().resolve(&old[0].1);
    assert_ne!(moved.slab_id, dead.slab_id);
    let fresh = tempfile::tempdir()?;
    pair.replace_follower(3, fresh.path())?;
    // Static peers name members only; the membership names their other disks.
    let (near, far) = (pair.primary().slab_fabric(), pair.follower().slab_fabric());
    for disk in near.targets_snapshot() {
        if near.transport().is_local_disk(disk.replica) {
            far.transport().describe_slab(disk.replica, dead.slab_id)?;
        }
    }
    for (_, ptr) in &old {
        let bytes = pair.follower().slab_fabric().get_extent_bypass_cache(ptr)?;
        assert_eq!(ContentId::from_bytes(&bytes), ptr.content_id);
    }
    pair.restart(true)?;
    // The newcomer's own write shares the pins it rebuilt for the moved row.
    let router = pair.primary().table_router().unwrap();
    router.put_item(&put)?;
    let rt = router.engine_for_table(id)?;
    rt.engine().delete_item(&delete)?;
    rt.engine().prune_unpinned_branch_history()?;
    rt.pool_runtime().read_fence()?;
    for &(_, ptr) in &old {
        counts(&pair, ptr.content_id, 2, 2);
    }
    rt.branch_store()
        .delete_branch(&DeleteBranchReq { branch_id })?;
    rt.branch_store().prune_history_through(None)?;
    rt.engine().prune_unpinned_branch_history()?;
    rt.pool_runtime().read_fence()?;
    drop((router, rt));
    pair.restart(false)?;
    assert_released(&pair, id)?;
    let again = tempfile::tempdir()?;
    pair.replace_follower(4, again.path())?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn replaced_aborted_and_imported_rows_settle_once() -> Result<()> {
    use contracts::{
        slab::acquisition::TableBatch,
        storage::{KvBatchOp as Op, KvDurabilityPort, encode_tkv1_ops},
        table::{TransactWriteAction, TransactWriteReq},
    };
    use transport::TableSplitPort;
    let mut pair = K4ReplicatedAgentPair::start("row-counts", 93)?;
    let (_, plan) = release_fixture(&pair)?;
    let (id, other) = (plan.table_id, delete_of(plan.table_id, "other"));
    let old = row_refs(&pair, &plan)?;

    // A repeated request replaces the row once.
    let router = pair.primary().table_router().unwrap();
    let request = TransactWriteReq {
        client_request_token: Some("replace".into()),
        items: vec![std::sync::Arc::new(TransactWriteAction::Put {
            table_id: id,
            item: payload_put(id, "plan", 43).item,
            condition: None,
        })],
    };
    router.transact_write(&request)?;
    router.transact_write(&request)?;
    let rt = router.engine_for_table(id)?;
    rt.pool_runtime().read_fence()?;
    for (_, ptr) in &old {
        counts(&pair, ptr.content_id, 0, 0);
    }
    for (_, ptr) in row_refs(&pair, &plan)? {
        counts(&pair, ptr.content_id, 1, 1);
    }

    // Staged references that never commit: a lost condition and an abandoned writer.
    let lost = [vec![44; 4096], vec![46; 4096]];
    let row = table::keys::row_key(id, &plan.key)?;
    let ops = encode_tkv1_ops([Op::AssertAbsent(&row), Op::Put(&row, b"lost")], 64)?;
    for (raw, publish) in lost.iter().zip([true, false]) {
        let mut staged = rt.pool_runtime().clone().table_acquisitions()?.unwrap();
        staged.put(raw)?;
        if publish {
            let outcome = staged.publish(id.0, TableBatch::Owner(&ops), None, &mut []);
            assert_eq!(outcome?, None);
        }
    }
    // Neither local hold can be reclaimed until the floor excludes it.
    for raw in &lost {
        counts(&pair, ContentId::from_bytes(raw), 1, 0);
    }
    drop((rt, router));
    pair.restart(true)?;
    let router = pair.primary().table_router().unwrap();
    router.put_item(&payload_put(id, "other", 45))?;
    router.engine_for_table(id)?.pool_runtime().read_fence()?;
    for raw in &lost {
        counts(&pair, ContentId::from_bytes(raw), 0, 0);
    }

    // One import takes its own references for every row, and its replay adds none.
    let snapshot = router.export_range_snapshot(id, &[], None)?;
    for _ in 0..2 {
        assert_eq!(router.import_range_snapshot(&snapshot, 7)?, 2);
    }
    router.engine_for_table(id)?.pool_runtime().read_fence()?;
    let (first, second) = (row_refs(&pair, &plan)?, row_refs(&pair, &other)?);
    assert_ne!(row::release_key(first[0].0), row::release_key(second[0].0));
    for (_, ptr) in first.iter().chain(&second) {
        counts(&pair, ptr.content_id, 1, 1);
    }
    drop(router);
    pair.restart(false)?;
    let router = pair.primary().table_router().unwrap();
    router.delete_item(&plan)?;
    router.delete_item(&other)?;
    router.engine_for_table(id)?.pool_runtime().read_fence()?;
    for (_, ptr) in first.iter().chain(&second) {
        counts(&pair, ptr.content_id, 0, 0);
    }
    drop(router);
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn single_agent_row_bytes_follow_the_row() -> Result<()> {
    let mut agent = super::super::k4_harness::K4AgentNode::start("row-single")?;
    let live = |node: &gamja_agent::AgentNode| node.slab_fabric().cas_index().live_bytes();
    let router = agent.node().table_router().unwrap();
    let mut spec = replicated_pair::k4_table_spec("release_rows".into());
    spec.lsis.clear();
    let id = router.create_table(&spec)?.id;
    router.put_item(&payload_put(id, "plan", 42))?;
    let one_row = live(agent.node());
    assert!(one_row > 0);
    for fill in [42, 43] {
        router.put_item(&payload_put(id, "plan", fill))?;
        assert_eq!(live(agent.node()), one_row);
    }
    drop(router);
    agent.restart()?;
    assert_eq!(live(agent.node()), one_row);
    let router = agent.node().table_router().unwrap();
    router.delete_item(&delete_of(id, "plan"))?;
    assert_eq!(live(agent.node()), 0);
    drop(router);
    agent.restart()?;
    assert_eq!(live(agent.node()), 0);
    agent.shutdown()
}

#[test]
fn bodies_survive_takeover_collection_and_replacement() -> Result<()> {
    use contracts::{
        ObjectService,
        agent::{AgentAdmin, OnlineGcRequest, SealSegmentRequest},
        sqs::{CreateQueueReq, DeleteMessageReq, ReceiveMessageReq, SendMessageReq, SqsPort},
    };
    use model::{DatasetId, ObjectCondition::*};
    let mut pair = K4ReplicatedAgentPair::start("retained", 97)?;
    let pki = replicated_pair::test_pki();
    let addr = |p: &K4ReplicatedAgentPair| p.primary().rpc_addr();
    let bucket = crate::outbox_fixture::create_bucket_req("retained");
    let ds = DatasetId(pki.create(addr(&pair), bucket)?.dataset);
    let bytes = |seed: u32, n: u32| {
        (0..n)
            .flat_map(|i: u32| model::ChunkId::from_bytes(&(i + seed).to_be_bytes()).0)
            .collect::<Vec<_>>()
    };
    let body = bytes(7, 256);
    pki.objects(addr(&pair), 1, "user")?
        .put_object_bytes(ds, "a", &body, Missing, b"")?;
    pair.restart(true)?;
    let objects = pki.objects(addr(&pair), 1, "user")?;
    let cid = ContentId::from_bytes(&body);
    let refs = |p: &K4ReplicatedAgentPair| p.primary().slab_fabric().cas_index().refcount_of(cid);
    assert_eq!(refs(&pair), Some(1));
    let payload = bytes(512, 3072);
    objects.put_object_bytes(ds, "noise", &payload, Missing, b"")?;
    objects.put_object_bytes(ds, "b", &body, Missing, b"")?;
    assert_eq!(refs(&pair), Some(2));
    {
        let router = pair.primary().microstore_router();
        let shard = router.shard_for_dataset_healthy(ds)?;
        let gc =
            pool::gc::OnlineGcEngine::for_runtime(shard.runtime().clone(), Default::default())?;
        for key in ["a", "noise"] {
            objects.delete_object(ds, key, Any)?;
            for _ in 0..4 {
                gc.run_once(OnlineGcRequest::default())?;
            }
        }
        pki.admin(addr(&pair))?
            .seal_segment(SealSegmentRequest { dry_run: false })?;
        assert_eq!(refs(&pair), Some(1));
        let info = objects.head_object(ds, "b")?;
        let mut out = Vec::new();
        objects.get_range(&info, 0, info.size, &mut out)?;
        assert_eq!(out, body);
        let worm = shard.worm_lock_store();
        worm.seal_worm_snapshot(&pool::SealWormSnapshotReq {
            lock_id: "lock".into(),
            target: contracts::security_shield::WormLockTarget {
                scope: "bucket:retained".into(),
                snapshot_id: "snap".into(),
                branch_id: None,
                base_generation: worm.capture_baseline_snapshot()?,
                principal_id: "user:test".into(),
                reason: "hold".into(),
            },
            sealed_at_ms: model::time::now_ms(),
            retain_secs: 3600,
            sealed_by: "user".into(),
            objects: vec![pool::WormObjectInput::inline(
                ds.0,
                "file",
                1,
                payload.clone(),
                vec![],
            )],
            pinned_receipts: vec![],
        })?;
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let (ca, cert, key) = pki.ctrl_tls();
    let client = |p: &K4ReplicatedAgentPair| {
        transport::DirectPeerPool::new_mtls(ca, cert, key)?
            .sqs_client(addr(p), std::time::Duration::from_secs(20))
    };
    let mut queues = vec![];
    for n in [1024, 16384] {
        let queue_name = format!("retained-{n}");
        let queue_url = rt
            .block_on(client(&pair)?.create_queue(&CreateQueueReq {
                namespace: "root".into(),
                queue_name,
                ..Default::default()
            }))
            .unwrap()
            .queue_url;
        let message_body = "q".repeat(n);
        rt.block_on(client(&pair)?.send_message(&SendMessageReq {
            queue_url: queue_url.clone(),
            message_body: message_body.clone(),
            ..Default::default()
        }))
        .unwrap();
        queues.push((queue_url, message_body));
    }
    let (first, second) = (tempfile::tempdir()?, tempfile::tempdir()?);
    for (member, dir) in [(3, &first), (4, &second)] {
        pair.replace_follower(member, dir.path())?;
        pair.restart(true)?;
        let router = pair.primary().microstore_router();
        let shard = router.shard_for_dataset_healthy(ds)?;
        let locked = shard.worm_lock_store().restore_from_worm_lock("lock")?;
        assert_eq!(locked.objects[0].payload, payload);
        for (url, body) in &queues {
            let got = rt
                .block_on(client(&pair)?.receive_message(&ReceiveMessageReq {
                    queue_url: url.clone(),
                    visibility_timeout: Some(if member == 3 { 0 } else { 60 }),
                    ..Default::default()
                }))
                .unwrap();
            let message = &got.messages[0];
            assert_eq!(&message.body, body);
            if member == 4 {
                rt.block_on(client(&pair)?.delete_message(&DeleteMessageReq {
                    queue_url: url.clone(),
                    receipt_handle: message.receipt_handle.clone(),
                }))
                .unwrap();
                for lane in router.shards().iter() {
                    lane.runtime().read_fence()?;
                }
                counts(&pair, ContentId::from_bytes(body.as_bytes()), 0, 0);
            }
        }
    }
    pair.shutdown()
}

#[test]
fn a_new_primary_returns_dropped_rows_and_keeps_shared_ones() -> Result<()> {
    use contracts::{
        agent::{AgentAdmin, SealSegmentRequest},
        containers::Directory,
        ops::{StorageProfile, StorageProtectionPolicy, StorageTier},
        rdb::{RdbPort, RdbSessionContext, RdbValue},
        slab::{
            ContentId, SlabId, SlabRef,
            forward::{PREFIX, Piece, Plan, Write, encode_row, row_key},
            publication::decide_moves,
        },
        table::PlatformTableClient,
    };
    use model::{DatasetId, ObjectCondition};
    let mut pair = K4ReplicatedAgentPair::start("drop-slots", 85)?;
    let pki = replicated_pair::test_pki();
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let sql = |pair: &K4ReplicatedAgentPair, db: &str, text: &str| {
        let (ca, cert, key) = pki.ctrl_tls();
        let pool = transport::DirectPeerPool::new_mtls(ca, cert, key).unwrap();
        let client = pool
            .rdb_client(
                pair.primary().rpc_addr(),
                std::time::Duration::from_secs(30),
            )
            .unwrap();
        let session = RdbSessionContext {
            cluster: "default".into(),
            database: db.into(),
            schema: "public".into(),
            user: "postgres".into(),
            ..Default::default()
        };
        let done = tokio.block_on(client.execute_statement(&session, text, &[]));
        done.unwrap_or_else(|error| panic!("{db}: {text:.60}: {error:?}"))
    };
    let body = |tag: u8| -> String {
        (0..400u16)
            .map(|i| model::ChunkId::from_bytes(&[tag, i as u8, (i >> 8) as u8]).0)
            .flat_map(|hash| hash.into_iter().take(16))
            .map(|byte| format!("{byte:02x}"))
            .collect()
    };
    let rows = |node: &gamja_agent::AgentNode| -> Vec<usize> {
        let router = node.microstore_router();
        let count = |shard: &pool::microstore::MicroStoreShard| {
            let snap = shard.snapshot().unwrap();
            let max = volume::tree::MAX_SCAN;
            snap.scan_prefix_iter(b"\x83rdb/", max).count()
        };
        router.shards().iter().map(|shard| count(shard)).collect()
    };
    let mut dbs = Vec::new();
    let mut covered = [false; 4];
    for i in 0..48u8 {
        let db = format!("drop_db_{i}");
        sql(&pair, "postgres", &format!("CREATE DATABASE {db}"));
        let before = rows(pair.primary());
        for text in [
            "CREATE TABLE docs (id BIGINT PRIMARY KEY, tag TEXT, body TEXT, emb VECTOR(2))".into(),
            "CREATE INDEX idx_docs_tag ON docs (tag)".into(),
            "CREATE INDEX idx_docs_emb ON docs USING hnsw (emb vector_l2_ops)".into(),
            format!(
                "INSERT INTO docs VALUES (1, 'a', '{}', '[1,2]'), (2, 'b', '{}', '[2,1]')",
                body(2 * i),
                body(2 * i + 1)
            ),
        ] {
            sql(&pair, &db, &text);
        }
        let shard = (0..4).find(|&s| rows(pair.primary())[s] > before[s]);
        covered[shard.expect("rows landed on a shard")] = true;
        dbs.push(db);
        if covered == [true; 4] {
            break;
        }
    }
    assert_eq!(covered, [true; 4]);
    let keep = |pair: &K4ReplicatedAgentPair, table: &str, tag| {
        let create = format!("CREATE TABLE {table} (id BIGINT PRIMARY KEY, body TEXT)");
        sql(pair, &dbs[0], &create);
        let insert = format!("INSERT INTO {table} VALUES (1, '{}')", body(tag));
        sql(pair, &dbs[0], &insert)
    };
    // One body the first dropped table also holds.
    keep(&pair, "kept", 0);
    // On every shard one object to keep and one to drop, in a bound slab; and
    // a bound slab with nothing but objects to drop.
    let bound = StorageProfile {
        profile_id: "two-nodes".into(),
        revision: 7,
        disk_class: "nvme".into(),
        required_tags: Default::default(),
        strict_tier: true,
        tier_role: StorageTier::Hybrid,
        protection: StorageProtectionPolicy::Replicated {
            factor: 2,
            write_quorum: 2,
        },
        rf1_risk_ack: None,
        min_distinct_nodes: Some(2),
        updated_at_ms: 0,
    };
    let slab = pair.primary().slab_fabric().active_slab_id();
    // The disks these conditions name are known once a member lists them.
    let tag = |pair: &K4ReplicatedAgentPair| -> Result<()> {
        for node in [pair.primary(), pair.follower()] {
            let mut targets = node.slab_fabric().targets_snapshot();
            for target in &mut targets {
                target.labels = [("disk_class".into(), "nvme".into())].into();
                target.backing_devices = vec![target.node.clone()];
            }
            node.slab_fabric().update_targets(targets, None)?;
        }
        Ok(())
    };
    tag(&pair)?;
    let object = |shard: u8, tag: u8| body(100 + 10 * shard + tag).repeat(1 + usize::from(tag));
    let addr = pair.primary().rpc_addr();
    let (catalog, tables) = (pki.catalog(addr)?, pki.platform_table(addr)?);
    let tables = PlatformTableClient::from_unified(std::sync::Arc::new(tables));
    let mut buckets = [None; 4];
    for i in 0..48 {
        let request = crate::outbox_fixture::create_bucket_req(&format!("bound-{i}"));
        let made = catalog.create(replicated_pair::reserved(&tables, request)?)?;
        let ds = DatasetId(made.dataset);
        let router = pair.primary().microstore_router();
        buckets[router.shard_for_dataset(ds).shard_id as usize] = Some(ds);
        if !buckets.contains(&None) {
            break;
        }
    }
    let buckets = buckets.map(Option::unwrap);
    let objects = |pair: &K4ReplicatedAgentPair, shard: u8| {
        let shard = usize::from(shard);
        let router = pair.primary().microstore_router();
        (buckets[shard], router.shards()[shard].user_objects())
    };
    let write = |names: &[u8]| -> Result<()> {
        let scope = pair
            .primary()
            .slab_fabric()
            .prepare_profile_write_scope(&bound)?;
        replication::slab::with_profile_write_scope(scope, || {
            for shard in 0..4 {
                for &name in names {
                    let bytes = object(shard, name).into_bytes();
                    let key = name.to_string();
                    let any = ObjectCondition::Any;
                    let (ds, objects) = objects(&pair, shard);
                    objects.put_object_bytes(ds, &key, &bytes, any, b"")?;
                }
            }
            Ok(())
        })
    };
    write(&[0, 2])?;
    write(&[1])?;
    let bound_slabs = |pair: &K4ReplicatedAgentPair| -> Vec<_> {
        let fabric = pair.primary().slab_fabric();
        let dir = fabric.directory();
        let mut slabs = dir.list_slab_ids(None, dir.slab_count());
        slabs.retain(|&slab| fabric.slab_storage_profile(slab).is_some());
        slabs
    };
    let written = bound_slabs(&pair);
    assert_eq!(written.len(), 2);
    for shard in 0..4 {
        for name in ["1", "2"] {
            let (ds, objects) = objects(&pair, shard);
            objects.delete_object(ds, name, ObjectCondition::Any)?;
        }
    }
    let seal = |pair: &K4ReplicatedAgentPair| {
        pki.admin(pair.primary().rpc_addr())?
            .seal_segment(SealSegmentRequest { dry_run: false })
    };
    seal(&pair)?;
    for db in &dbs {
        sql(&pair, db, "DROP TABLE docs");
    }
    let disks = |pair: &K4ReplicatedAgentPair| {
        [pair.primary(), pair.follower()].map(|node| {
            let shards = node.slab_fabric().transport().list_local_shards().unwrap();
            shards.iter().map(|shard| shard.size_bytes).sum::<u64>()
        })
    };
    let level = |pair: &K4ReplicatedAgentPair| -> Result<()> {
        let follower = pair.follower().microstore_router();
        for (lane, shard) in pair
            .primary()
            .microstore_router()
            .shards()
            .iter()
            .enumerate()
        {
            shard.runtime().read_fence()?;
            let order = shard.runtime().projected_order();
            let began = std::time::Instant::now();
            while follower.shards()[lane].runtime().projected_order() < order {
                assert!(
                    began.elapsed() < std::time::Duration::from_secs(20),
                    "lane {lane}"
                );
                std::thread::park_timeout(std::time::Duration::from_millis(5));
            }
        }
        Ok(())
    };
    let collect = |pair: &K4ReplicatedAgentPair| -> Result<()> {
        level(pair)?;
        // Object manifests are each member's own; the primary decides what moves.
        for node in [pair.follower(), pair.primary()] {
            let admin = pki.admin(node.rpc_addr())?;
            admin.trigger_online_gc(Default::default())?;
        }
        level(pair)
    };
    // Bytes of one slab on either disk.
    let of = |pair: &K4ReplicatedAgentPair, slab: SlabRef| {
        [pair.primary(), pair.follower()].map(|node| {
            let shards = node.slab_fabric().transport().list_local_shards().unwrap();
            let shards = shards.iter().filter(|shard| shard.slab_id == slab);
            shards.map(|shard| shard.size_bytes).sum::<u64>()
        })
    };
    let read = |pair: &K4ReplicatedAgentPair| {
        let read = sql(pair, &dbs[0], "SELECT body FROM kept");
        assert!(matches!(&read.rows[0].values[0], RdbValue::Text(text) if *text == body(0)));
        for shard in 0..4 {
            let mut got = Vec::new();
            let (ds, objects) = objects(pair, shard);
            let info = objects.head_object(ds, "0").unwrap();
            objects.get_range(&info, 0, info.size, &mut got).unwrap();
            assert_eq!(got, object(shard, 0).into_bytes());
        }
    };
    let held = disks(&pair);
    pair.restart(true)?;
    let stays = [slab, written[0]].map(|slab| (slab, of(&pair, slab)));
    assert!(
        stays.iter().all(|(_, bytes)| !bytes.contains(&0)),
        "{stays:?} of {written:?}, before {held:?}"
    );

    // A frame the new primary cannot read hides what its disk holds, and no
    // disk it knows meets the conditions of the bound slab.
    let transport = pair.primary().slab_fabric().transport().clone();
    let local = transport.list_local_shards()?;
    let local = local.iter().find(|shard| shard.slab_id == slab).unwrap();
    let described = transport.describe_slab(local.replica, slab)?.unwrap();
    let stripes = described.stripes;
    let last = &stripes[stripes.len() - 2];
    let frame = last.disk_offset + u64::from(last.frame.header.shard_bytes) + 4;
    let index_of = local.shard_index;
    let intact = transport.read_range(local.replica, slab, index_of, frame, 1)?;
    transport.repair_range(local.replica, slab, index_of, frame, &[!intact[0]])?;
    collect(&pair)?;
    for (slab, bytes) in stays {
        assert_eq!(of(&pair, slab), bytes);
    }
    // The other member may still count what a lane it follows has not released.
    assert_eq!(of(&pair, written[1])[0], 0);
    let index = |pair: &K4ReplicatedAgentPair| {
        let cas = pair.primary().slab_fabric().cas_index();
        (cas.total_bytes(), cas.live_bytes())
    };
    assert_eq!(index(&pair).0, None);
    read(&pair);
    transport.repair_range(local.replica, slab, index_of, frame, &intact)?;
    drop(transport);

    // With both removed only what is referred to is left, each kind in its own slab.
    tag(&pair)?;
    collect(&pair)?;
    for slab in [slab, written[0], written[1]] {
        assert_eq!(of(&pair, slab), [0; 2]);
    }
    let moved = bound_slabs(&pair);
    let profile = pair.primary().slab_fabric().slab_storage_profile(moved[0]);
    assert_eq!((moved.len(), profile.as_ref()), (1, Some(&bound)));
    let (total, live) = index(&pair);
    assert!(total == Some(live) && live > 0, "{total:?} of {live}");
    read(&pair);
    let left = disks(&pair);
    pair.restart(false)?;
    collect(&pair)?;
    assert_eq!((index(&pair), disks(&pair)), ((total, live), left));
    assert_eq!(bound_slabs(&pair), moved);
    read(&pair);

    // The newcomer's own rows are foreign to the one that takes over from it.
    keep(&pair, "later", 200);
    seal(&pair)?;
    sql(&pair, &dbs[0], "DROP TABLE kept");
    for shard in 0..4 {
        let (ds, objects) = objects(&pair, shard);
        objects.delete_object(ds, "0", ObjectCondition::Any)?;
    }
    collect(&pair)?;
    pair.restart(true)?;
    sql(&pair, &dbs[0], "DROP TABLE later");
    collect(&pair)?;
    for restart in [false, true] {
        if restart {
            pair.restart(false)?;
            // Proven again only once the lists are read.
            collect(&pair)?;
        }
        assert_eq!(disks(&pair), [0; 2], "held before the takeover: {held:?}");
        // A member that does not decide moves reads no list and proves no total.
        for (node, total) in [(pair.primary(), Some(0)), (pair.follower(), None)] {
            let cas = node.slab_fabric();
            assert_eq!(
                (cas.cas_index().total_bytes(), cas.cas_index().live_bytes()),
                (total, 0)
            );
        }
    }

    // A move wider than one decision reaches both members whole.
    let leader = std::sync::Arc::clone(&pair.primary().microstore_router().shards()[0]);
    let durability = leader.kv_durability();
    let fabric = pair.primary().slab_fabric();
    let [source, to] = [1000, 1001].map(|n| fabric.slab_ref(SlabId(n)));
    let moves: Vec<_> = (0..300u32)
        .map(|at| {
            let content = ContentId::from_bytes(&at.to_be_bytes());
            let from = at;
            Write {
                key: row_key((source, at)),
                before: None,
                after: Some(encode_row(&[Piece {
                    content,
                    from,
                    to,
                    at,
                }])),
            }
        })
        .collect();
    let plan = Plan {
        epoch: durability.acquisition_epoch()?,
        configuration: None,
    };
    decide_moves(
        durability.as_ref(),
        &*leader.runtime().pool().raw_store(),
        0,
        &plan,
        &moves,
    )?;
    level(&pair)?;
    for node in [pair.primary(), pair.follower()] {
        let snap = node.microstore_router().shards()[0].snapshot()?;
        let held = snap.scan_prefix_iter(PREFIX, volume::tree::MAX_SCAN);
        assert_eq!(held.count(), moves.len());
    }
    pair.shutdown()
}
