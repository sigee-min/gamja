use super::*;
use crate::table_runtime::{GsiPartitionRouter, GsiPartitionTarget, GsiPeer};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
};

const INDEX: &str = "by-orbit-73";
const REMOTE: ReplicaGroupId = ReplicaGroupId([82; 16]);

struct Peer {
    tables: MicroStoreTableRouter,
    calls: AtomicUsize,
    deferred: AtomicBool,
    moved: AtomicBool,
    unavailable: AtomicBool,
}

impl Peer {
    fn new(owner: &Replica) -> Arc<Self> {
        Arc::new(Self {
            tables: owner.tables(),
            calls: 0.into(),
            deferred: false.into(),
            moved: false.into(),
            unavailable: false.into(),
        })
    }
}

impl StreamConsumerPort for Peer {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        self.tables.poll_cdc(req)
    }
}

impl GsiPeer for Peer {
    fn branch_call(
        &self,
        _: contracts::table::BranchTableRpcReqRef<'_>,
    ) -> Result<contracts::table::BranchTableRpcResp> {
        panic!("unexpected branch call")
    }
    fn fenced_batch_get(&self, fence: (TableId, u64), req: &BatchGetReq) -> Result<BatchGetResp> {
        self.calls.fetch_add(1, SeqCst);
        assert_eq!(req.tables.len(), 1);
        assert!(req.tables[0].consistent_read);
        if self.unavailable.load(SeqCst) {
            return Err(Error::resource_exhausted("offline"));
        }
        let mut reply = TablePort::with_schema_fences(&self.tables, &[fence])
            .unwrap()
            .batch_get(req)?;
        reply.tables[0].items.reverse();
        if self.deferred.load(SeqCst) {
            reply.tables[0].items.clear();
            reply.tables[0]
                .unprocessed_keys
                .clone_from(&req.tables[0].keys);
        }
        Ok(reply)
    }
}

struct Routes(Arc<Peer>);

impl GsiPartitionRouter for Routes {
    fn directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let split = KeyScalar::String("m".into()).encode_order_key()?;
        // Change the directory between the owner call and page publication.
        let epoch = if self.0.moved.load(SeqCst) && self.0.calls.load(SeqCst) > 0 {
            3
        } else {
            2
        };
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch,
            partitions: vec![
                PartitionRange {
                    id: PartitionId(1),
                    table_id,
                    start_key: vec![],
                    end_key: Some(split.clone()),
                    group_id: GROUP,
                    epoch,
                },
                PartitionRange {
                    id: PartitionId(2),
                    table_id,
                    start_key: split,
                    end_key: None,
                    group_id: REMOTE,
                    epoch,
                },
            ],
        })
    }

    fn target_for_range(&self, range: &PartitionRange) -> Result<GsiPartitionTarget> {
        if range.group_id == GROUP {
            Ok(GsiPartitionTarget::Local(range.id))
        } else {
            Ok(GsiPartitionTarget::Remote {
                partition_id: range.id,
                client: self.0.clone(),
            })
        }
    }
}

fn schema(id: TableId) -> TableSchema {
    let mut s = user_schema(id, "orbital-census");
    s.incarnation = allocate_table_incarnation();
    s.key_schema.sort_key = Some(KeyAttribute {
        name: "slot".into(),
        kind: AttributeType::Number,
    });
    s.ttl = Some(TtlSpec {
        attr_name: "until".into(),
        enabled: true,
    });
    s.gsis.push(GlobalSecondaryIndex {
        name: INDEX.into(),
        projection: Projection::All,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "orbit".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "rank".into(),
                kind: AttributeType::Number,
            }),
        },
    });
    s
}

fn bucket() -> String {
    (0..128)
        .map(|i| format!("new-moon-{i}"))
        .find(|s| {
            let pk = KeyScalar::String(s.clone()).encode_order_key().unwrap();
            gsi_partition_index(INDEX, &pk, 2).unwrap() == 0
        })
        .unwrap()
}

fn row(pk: &str, rank: usize, large: bool) -> Item {
    let mut row = item(pk, &"z".repeat(if large { 5000 } else { 7 }));
    row.insert("slot".into(), AttributeValue::N(rank.to_string()));
    row.insert("orbit".into(), AttributeValue::S(bucket()));
    row.insert("rank".into(), AttributeValue::N(rank.to_string()));
    row.insert("until".into(), AttributeValue::N("4102444800".into()));
    row
}

fn query(table_id: TableId) -> QueryReq {
    QueryReq {
        table_id,
        index_name: Some(INDEX.into()),
        key_condition: KeyCondition {
            expression: "orbit = :x".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(":x".into(), AttributeValue::S(bucket()))]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: 32,
        exclusive_start_key: None,
    }
}

fn seed(index: &MicroStoreTableRouter, peer: &Peer, s: &TableSchema, rows: &[Item]) -> Result<()> {
    index.create_table_with_id(s)?;
    peer.tables.create_table_with_id(s)?;
    let mut mutations = Vec::new();
    for row in rows {
        let base_key = TableKey::from_item(row, &s.key_schema)?;
        let gsi = TableKey::from_item(row, &s.gsis[0].key_schema)?;
        let target = if base_key.pk == KeyScalar::String("alpha".into()) {
            index
        } else {
            &peer.tables
        };
        assert!(
            target
                .batch_write(&batch(s.id, vec![row.clone()]))?
                .unprocessed
                .is_empty()
        );
        mutations.push(GsiMutation::Put {
            index_name: INDEX.into(),
            gsi_pk: gsi.pk,
            gsi_sk: gsi.sk,
            base_key,
            projected_item: row.clone(),
        });
    }
    index.apply_gsi_batch(&ApplyGsiBatchReq {
        directory_epoch: 1,
        table_id: s.id,
        partition_id: PartitionId(1),
        mutations,
    })?;
    Ok(())
}

fn clean(replica: &Replica, id: TableId) -> Result<()> {
    replica.tables().delete_table(id)?;
    assert!(
        replica
            .snapshot()?
            .scan_prefix(&keys::table_prefix(id)?, None, 1)?
            .entries
            .is_empty()
    );
    assert_ttl_drained(replica, id)
}

#[test]
fn routed_gsi_resumes_inside_ties_and_partition_only_batches() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let index = Replica::open(dir.path(), 1)?;
    let owner = Replica::open(dir.path(), 2)?;
    let mut iw = index.start_workers()?;
    let mut ow = owner.start_workers()?;
    let peer = Peer::new(&owner);
    let tables = index.tables();
    tables.attach_gsi_router(Arc::new(Routes(peer.clone())));
    for partition_only in [false, true] {
        let id = index.table_id(7801)?;
        let mut s = schema(id);
        if partition_only {
            s.gsis[0].key_schema.sort_key = None;
        }
        let rows: Vec<_> = (1..=5)
            .map(|slot| {
                let mut item = row(&"z".repeat(1500), slot, false);
                item.insert("rank".into(), AttributeValue::N("7".into()));
                item
            })
            .collect();
        seed(&tables, &peer, &s, &rows)?;
        // Leave stale entries at both ends. In either direction the second
        // batch contains the last row of page one and the first of page two.
        for stale in [&rows[0], &rows[4]] {
            peer.tables.delete_item(&DeleteItemReq {
                table_id: id,
                key: TableKey::from_item(stale, &s.key_schema)?,
                condition: None,
                return_values: ReturnValues::None,
            })?;
        }
        let fenced =
            TablePort::with_schema_fences(&tables, &[(id, s.incarnation_fingerprint())]).unwrap();
        for forward in [true, false] {
            let mut req = query(id);
            req.scan_index_forward = forward;
            req.limit = 2;
            let first = fenced.query(&req)?;
            assert_eq!(first.items.len(), 2);
            let cursor = json_codec::QueryCursor::Secondary(&s.gsis[0].key_schema.partition_key);
            let frame = encode_rpc_response(&TableRpcResponse::Query(first.clone()))?;
            let TableRpcResponse::Query(page) = decode_rpc_response(&frame)? else {
                unreachable!()
            };
            let last = page.last_evaluated_key.unwrap();
            let json = cursor.encode(&last);
            req.exclusive_start_key = Some(cursor.decode(&json)?);
            let frame = encode_rpc_request(&TableRpcRequest::Query(req.clone()))?;
            assert_eq!(
                decode_rpc_request(&frame)?,
                TableRpcRequest::Query(req.clone())
            );
            assert_eq!(req.exclusive_start_key.as_ref(), Some(&last));
            let second = fenced.query(&req)?;
            assert!(second.last_evaluated_key.is_none());
            let mut seen = first.items;
            seen.extend(second.items);
            if !forward {
                seen.reverse();
            }
            assert_eq!(seen, rows[1..4]);
            req.exclusive_start_key.as_mut().unwrap().sk = Some(KeyScalar::Binary(vec![0]));
            assert!(matches!(fenced.query(&req), Err(Error::InvalidArgument(_))));
        }
        clean(&owner, id)?;
        clean(&index, id)?;
    }
    iw.shutdown().unwrap();
    ow.shutdown().unwrap();
    Ok(())
}

#[test]
fn routed_gsi_owner_visibility_and_page_fences() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let index = Replica::open(dir.path(), 1)?;
    let owner = Replica::open(dir.path(), 2)?;
    let mut iw = index.start_workers()?;
    let mut ow = owner.start_workers()?;
    let peer = Peer::new(&owner);
    let tables = index.tables();
    let id = index.table_id(7800)?;
    let s = schema(id);
    let runtime = tables.engine_for_table(id)?;
    tables.attach_gsi_router(Arc::new(Routes(peer.clone())));
    let mut rows = vec![
        row("zeta", 1, true),
        row("alpha", 2, false),
        row("sigma", 3, false),
        row("theta", 4, true),
        row("alpha", 5, true),
        row("zeta", 6, false),
    ];
    seed(&tables, &peer, &s, &rows)?;
    let req = query(id);
    assert_eq!(runtime.query(&req)?.items, rows);
    assert_eq!(peer.calls.swap(0, SeqCst), 1);
    let fenced =
        TablePort::with_schema_fences(&tables, &[(id, s.incarnation_fingerprint())]).unwrap();
    assert_eq!(fenced.query(&req)?.items, rows);
    assert_eq!(peer.calls.swap(0, SeqCst), 1);

    // Change payloads without advancing CDC. The old inline image cannot supply the result.
    rows[1] = row("alpha", 2, true);
    rows[2].insert("val".into(), AttributeValue::S("replacement".into()));
    tables.batch_write(&batch(id, vec![rows[1].clone()]))?;
    peer.tables.batch_write(&batch(id, vec![rows[2].clone()]))?;
    for forward in [true, false] {
        let mut paged = req.clone();
        paged.scan_index_forward = forward;
        paged.limit = 2;
        let mut seen = Vec::new();
        for _ in 0..3 {
            let page = fenced.query(&paged)?;
            seen.extend(page.items);
            paged.exclusive_start_key = page.last_evaluated_key;
        }
        let mut expected = rows.clone();
        if !forward {
            expected.reverse();
        }
        assert_eq!(seen, expected);
        assert!(paged.exclusive_start_key.is_none());
    }
    assert_eq!(peer.calls.swap(0, SeqCst), 6);
    for fault in [&peer.deferred, &peer.unavailable, &peer.moved] {
        fault.store(true, SeqCst);
        let err = fenced.query(&req).unwrap_err();
        if peer.moved.load(SeqCst) {
            assert!(is_partition_moved_error(&err));
        } else {
            assert!(matches!(err, Error::ResourceExhausted(_)));
        }
        assert_eq!(peer.calls.swap(0, SeqCst), 1);
        fault.store(false, SeqCst);
    }

    let expired = runtime
        .engine()
        .clone()
        .with_clock(Arc::new(|| 4_102_444_800_000));
    assert!(expired.query(&req)?.items.is_empty());
    let mut moved = rows[2].clone();
    moved.insert("orbit".into(), AttributeValue::S("outer".into()));
    let mut reranked = rows[3].clone();
    reranked.insert("rank".into(), AttributeValue::N("9".into()));
    peer.tables.batch_write(&batch(id, vec![moved, reranked]))?;
    peer.tables.delete_item(&DeleteItemReq {
        table_id: id,
        key: TableKey::from_item(&rows[0], &s.key_schema)?,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    let live = vec![rows[1].clone(), rows[4].clone(), rows[5].clone()];
    assert_eq!(runtime.query(&req)?.items, live);
    // Stale entries leave unused budget in the first batch. Do not advance over
    // the next batch's final live candidate when the page fills mid-batch.
    let mut partial = req.clone();
    partial.limit = 2;
    let first = fenced.query(&partial)?;
    assert_eq!(first.items, live[..2]);
    partial.exclusive_start_key = first.last_evaluated_key;
    assert_eq!(fenced.query(&partial)?.items, live[2..]);
    peer.tables.delete_table(id)?;
    peer.tables.create_table_with_id(&schema(id))?;
    peer.tables.batch_write(&batch(id, vec![rows[0].clone()]))?;
    assert!(matches!(fenced.query(&req), Err(Error::Conflict(_))));
    clean(&owner, id)?;
    clean(&index, id)?;
    iw.shutdown().unwrap();
    ow.shutdown().unwrap();
    Ok(())
}

fn recovered(index: &Replica, peer: &Arc<Peer>, s: &TableSchema, rows: &[Item]) -> Result<()> {
    let tables = index.tables();
    tables.attach_gsi_router(Arc::new(Routes(peer.clone())));
    let fenced =
        TablePort::with_schema_fences(&tables, &[(s.id, s.incarnation_fingerprint())]).unwrap();
    let order = index.root.last_order();
    assert_eq!(fenced.query(&query(s.id))?.items, rows);
    assert_eq!(index.root.last_order(), order);
    assert_eq!(peer.calls.swap(0, SeqCst), 1);
    Ok(())
}

#[test]
fn routed_gsi_approved_page_survives_promotion_and_replay() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::open(dir.path(), 1)?;
    let b = Replica::open(dir.path(), 2)?;
    let c = Replica::open(dir.path(), 3)?;
    let owner = Replica::open(dir.path(), 4)?;
    let mut ow = owner.start_workers()?;
    let peer = Peer::new(&owner);
    b.router.set_all_follower_mode();
    c.router.set_all_follower_mode();
    let term = AuthorityTerm(1);
    let primary = QuorumCoordinator::new(
        QuorumConfig::new(GROUP, a.id, term),
        vec![b.peer(), c.peer()],
        a.applier.repl_state().clone(),
        a.applier.replicated_log().clone(),
    )?;
    a.applier.attach_coordinator(&primary);
    a.router.attach_quorum_all(&primary)?;
    let mut aw = a.start_workers()?;
    let id = a.table_id(8700)?;
    let s = schema(id);
    let rows = [
        row("alpha", 1, false),
        row("theta", 2, true),
        row("zeta", 3, false),
    ];
    let before = a.root.last_order();
    seed(&a.tables(), &peer, &s, &rows)?;
    let order = primary.committed_order();
    assert_eq!(order, a.root.last_order());
    assert!(order > before);
    let journal = a
        .root
        .read_replicated_log(before, None, 16, 128 << 10, true)?;
    let mut approved = Vec::new();
    for entry in journal.entries {
        let payload = entry.payload.as_deref().unwrap();
        for op in decode_tkv1_ops(payload, &Tkv1Limits::default(), |_| true)? {
            if let TableKvOp::Put(k, _) = op {
                if k.starts_with(&keys::row_prefix(id)?) {
                    approved.push("row");
                }
                if k.starts_with(&keys::gsi_table_prefix(id)?) {
                    approved.push("index");
                }
            }
        }
    }
    assert_eq!(approved, ["row", "index", "index", "index"]);
    for follower in [&b, &c] {
        follower.commit_through(order)?;
    }
    recovered(&a, &peer, &s, &rows)?;
    aw.shutdown().unwrap();
    let (_, cut) = primary.planned_step_down(term, Duration::from_secs(5))?;
    a.router.demote_all_shards_to_follower();
    primary.shutdown();
    let term = AuthorityTerm(2);
    let shard = b.router.shard_by_id(3).unwrap();
    let runtime = shard.runtime();
    while runtime.checkpoint(runtime.checkpoint_batch_limit())? > 0 {}
    drop(shard);
    b.applier.promote_to_term(term, cut)?;
    let promoted = b.applier.assume_leadership(
        QuorumConfig::new(GROUP, b.id, term),
        vec![a.peer(), c.peer()],
    )?;
    b.router.replace_quorum_all(&promoted)?;
    recovered(&b, &peer, &s, &rows)?;
    let order = promoted.committed_order();
    for follower in [&a, &c] {
        follower.commit_through(order)?;
    }
    b.router.demote_all_shards_to_follower();
    promoted.shutdown();
    ow.shutdown().unwrap();
    drop((a, b, c, primary, promoted, peer, owner));
    let owner = Replica::open(dir.path(), 4)?;
    let mut ow = owner.start_workers()?;
    let peer = Peer::new(&owner);
    for n in 1..=3 {
        let index = Replica::open(dir.path(), n)?;
        index.root.project_through(order)?;
        recovered(&index, &peer, &s, &rows)?;
        let mut workers = index.start_workers()?;
        clean(&index, id)?;
        workers.shutdown().unwrap();
    }
    clean(&owner, id)?;
    ow.shutdown().unwrap();
    Ok(())
}
