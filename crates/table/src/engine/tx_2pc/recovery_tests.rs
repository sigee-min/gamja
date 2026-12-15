use super::*;
use crate::test_support::{
    K4TableCluster, assert_zero_residual_storage, get, put, simple_schema, tkey,
};
use contracts::{
    slab::SlabPort,
    table::{AttributeValue, Item, TablePort, TransactWriteAction, UpdateExpr, decision::*},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

const TABLE: TableId = TableId(61);
const BLOCKED: TransactId = TransactId([1; 16]);

type LookupHook = Box<dyn FnOnce() -> Result<()> + Send>;

#[derive(Default)]
struct Authority {
    records: TestDecisions,
    on_lookup: parking_lot::Mutex<Option<LookupHook>>,
    offline: AtomicBool,
    lose_ack: AtomicBool,
}

impl DecisionPort for Authority {
    fn decision(&self, req: &DecisionRequest) -> Result<DecisionReply> {
        if matches!(req, DecisionRequest::Lookup(id) if id.transaction == BLOCKED)
            && self.offline.load(Ordering::SeqCst)
        {
            return Err(Error::outcome_unknown("injected authority outage"));
        }
        if matches!(req, DecisionRequest::Lookup(_)) {
            let hook = self.on_lookup.lock().take();
            if let Some(hook) = hook {
                hook()?;
            }
        }
        let reply = self.records.decision(req)?;
        if matches!(req, DecisionRequest::Ack { .. }) && self.lose_ack.swap(false, Ordering::SeqCst)
        {
            return Err(Error::outcome_unknown("injected lost ack"));
        }
        Ok(reply)
    }
}

fn row(pk: &str) -> Item {
    Item::from([("pk".into(), AttributeValue::S(pk.into()))])
}

fn request(i: u8, partition_id: PartitionId) -> PrepareTransactReq {
    let tx_id = TransactId([i; 16]);
    let pk = i.to_string();
    let action = if i == 2 {
        TransactWriteAction::Update {
            table_id: TABLE,
            key: tkey(&pk, None),
            condition: None,
            update: UpdateExpr {
                expression: "SET val = :v".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: [(":v".into(), AttributeValue::S("v".repeat(32 * 1024)))].into(),
            },
        }
    } else {
        let mut item = row(&pk);
        if i == 1 {
            item.insert(
                "blob".into(),
                AttributeValue::B((0..399 * 1024).map(|n| n as u8).collect()),
            );
        }
        TransactWriteAction::Put {
            table_id: TABLE,
            item,
            condition: None,
        }
    };
    PrepareTransactReq {
        decision_id: DecisionId::table(tx_id),
        tx_id,
        partition_id,
        action: action.into(),
    }
}

fn attach(
    engine: &TableEngine,
    authority: &Arc<Authority>,
    clock: &Arc<AtomicU64>,
) -> Result<TableEngine> {
    engine.attach_decisions(authority.clone())?;
    let clock = clock.clone();
    Ok(engine
        .clone()
        .with_clock(Arc::new(move || clock.load(Ordering::SeqCst))))
}

#[test]
fn blocked_writes_and_gc_survive_outage_promotion_and_lost_ack() -> Result<()> {
    let mut cluster = K4TableCluster::new("lock-metadata")?;
    let clock = Arc::new(AtomicU64::new(1000));
    let mut authorities = Vec::new();
    for (index, engine) in cluster.primary_engines.iter().enumerate() {
        let authority = Arc::new(Authority::default());
        let engine = attach(engine, &authority, &clock)?;
        engine.create_table(&simple_schema(TABLE, "locks", "pk", false))?;
        let partition = PartitionId(index as u64 + 1);
        for i in 1..=6 {
            let req = request(i, partition);
            authority.records.reserve(req.tx_id, TABLE, partition);
            engine.prepare_transact_item(&req)?;
        }
        engine.transact_write(&TransactWriteReq {
            client_request_token: Some("token".into()),
            items: vec![
                TransactWriteAction::Put {
                    table_id: TABLE,
                    item: row("token"),
                    condition: None,
                }
                .into(),
            ],
        })?;
        authority.records.finish(BLOCKED, Outcome::Commit);
        authority.offline.store(true, Ordering::SeqCst);
        authorities.push(authority);
    }
    cluster.slab.seal_active_slab()?;
    cluster.promote();
    for (engine, authority) in cluster.primary_engines.iter().zip(&authorities) {
        let engine = attach(engine, authority, &clock)?;
        let reads = || cluster.slab.reader().stats().direct_1hop_reads;
        let before = reads();
        for pk in ["1", "2", "1", "2"] {
            let error = put(&engine, TABLE, row(pk)).unwrap_err();
            assert_eq!(TableConflict::of(&error), Some(TableConflict::ItemLocked));
        }
        assert_eq!(reads(), before);
        clock.store(1000 + DEFAULT_2PC_LOCK_TTL_MS, Ordering::SeqCst);
        assert!(matches!(
            put(&engine, TABLE, row("1")),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(reads(), before);
        assert!(matches!(
            engine.sweep_expired_2pc_state_once(2),
            Err(Error::OutcomeUnknown(_))
        ));
        for _ in 0..2 {
            assert_eq!(engine.sweep_expired_2pc_state_once(2)?, 2);
        }
        let locks = keys::global_meta_key(b"2pc_lock/")?;
        assert_eq!(
            engine
                .store
                .snapshot()?
                .scan_prefix(&locks, None, 8)?
                .entries
                .len(),
            1
        );
        assert!(get(&engine, TABLE, tkey("1", None), true)?.is_none());
        // Wrap and sweep with a one-entry budget while the oldest prepare
        // is still unavailable. Both the independent token and markers expire.
        clock.store(
            1000 + DEFAULT_2PC_LOCK_TTL_MS + TX_DONE_TTL_MS,
            Ordering::SeqCst,
        );
        assert_eq!(engine.sweep_expired_2pc_state_once(1)?, 0);
        assert!(matches!(
            engine.sweep_expired_2pc_state_once(1),
            Err(Error::OutcomeUnknown(_))
        ));
        for _ in 0..6 {
            assert_eq!(engine.sweep_expired_2pc_state_once(1)?, 1);
        }
        assert!(
            engine
                .store
                .snapshot()?
                .get(&tx_token_key("token")?)?
                .is_none()
        );
        clock.store(1000, Ordering::SeqCst);
    }
    cluster.promote();
    for (index, (engine, authority)) in cluster.primary_engines.iter().zip(&authorities).enumerate()
    {
        let engine = attach(engine, authority, &clock)?;
        clock.store(1000 + DEFAULT_2PC_LOCK_TTL_MS, Ordering::SeqCst);
        authority.offline.store(false, Ordering::SeqCst);
        authority.lose_ack.store(true, Ordering::SeqCst);
        assert!(matches!(
            put(&engine, TABLE, row("1")),
            Err(Error::OutcomeUnknown(_))
        ));
        let generation = engine.store.generation()?;
        engine.commit_transact(&CommitTransactReq {
            decision_id: DecisionId::table(BLOCKED),
            tx_id: BLOCKED,
            table_id: TABLE,
            partition_id: PartitionId(index as u64 + 1),
        })?;
        assert_eq!(engine.store.generation()?, generation);
        assert!(
            matches!(&get(&engine,TABLE,tkey("1",None),true)?.unwrap()["blob"], AttributeValue::B(b) if b.len() == 399*1024)
        );
        clock.store(u64::MAX, Ordering::SeqCst);
        assert_eq!(engine.sweep_expired_2pc_state_once(16)?, 1);
        engine.delete_table(TABLE)?;
    }
    check_clean(&mut cluster)
}

fn check_clean(cluster: &mut K4TableCluster) -> Result<()> {
    cluster.restart();
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        for store in stores {
            for prefix in [
                b"2pc/".as_slice(),
                b"2pc_lock/",
                b"2pc_gc/",
                b"2pc_done/",
                b"tx_token/",
            ] {
                assert!(
                    store
                        .snapshot()?
                        .scan_prefix(&keys::global_meta_key(prefix)?, None, 1)?
                        .entries
                        .is_empty()
                );
            }
        }
    }
    cluster.slab.seal_active_slab()?;
    cluster.slab.compact()?;
    for stores in [&cluster.primary_stores, &cluster.follower_stores] {
        assert_zero_residual_storage(stores, &[TABLE], &cluster.slab)?;
    }
    Ok(())
}

#[test]
fn direct_commit_requires_matching_lock_incarnation() -> Result<()> {
    let (_dir, store, engine) = crate::test_support::temp_engine("direct-prepare.img")?;
    let clock = Arc::new(AtomicU64::new(1_000));
    let authority = Arc::new(Authority::default());
    let engine = attach(&engine, &authority, &clock)?;
    let schema = simple_schema(TABLE, "direct", "pk", false);
    engine.create_table(&schema)?;
    let partition_id = PartitionId(1);
    let req = request(4, partition_id);
    authority.records.reserve(req.tx_id, TABLE, partition_id);
    engine.prepare_transact_item(&req)?;
    assert_eq!(
        TableConflict::of(&engine.delete_table(TABLE).unwrap_err()),
        Some(TableConflict::ItemLocked)
    );
    let lock_key = PreparedTxRecord::global_lock_key(&keys::row_key(TABLE, &tkey("4", None))?)?;
    let mut lock = store
        .snapshot()?
        .get_with(&lock_key, RowLock::decode)?
        .unwrap();
    let id = engine.get_table_schema(TABLE)?.incarnation_fingerprint();
    assert_eq!(lock.incarnation, id);
    let original = lock.encode()?;
    let replace = |bytes: &[u8]| {
        engine.execute_write_tx(
            TABLE,
            &WriteContext {
                table_id: TABLE,
                kind: WriteOpKind::PrepareTransact,
            },
            |tx| tx.put(&lock_key, bytes),
        )
    };
    lock.incarnation ^= 1;
    replace(&lock.encode()?)?;
    authority.records.finish(req.tx_id, Outcome::Commit);
    let commit = CommitTransactReq {
        decision_id: req.decision_id,
        tx_id: req.tx_id,
        table_id: TABLE,
        partition_id,
    };
    assert_eq!(
        TableConflict::of(&engine.commit_transact(&commit).unwrap_err()),
        Some(TableConflict::PreparedItemChanged)
    );
    assert!(store.snapshot()?.get(&lock_key)?.is_some());
    let magic = model::binary::Magic::TableLockRecord.as_bytes();
    let body = model::binary::verify_blake3_frame(&original, magic, 8)?;
    for missing in [1, 8] {
        let short = model::binary::seal_blake3_frame(magic, &body[..body.len() - missing]);
        replace(&short)?;
        assert!(engine.commit_transact(&commit).is_err());
        assert_eq!(
            store.snapshot()?.get(&lock_key)?.unwrap().as_ref(),
            short.as_slice()
        );
    }
    replace(&original)?;
    engine.commit_transact(&commit)?;
    assert_eq!(get(&engine, TABLE, tkey("4", None), true)?, Some(row("4")));
    engine.delete_table(TABLE)?;
    engine.create_table(&schema)?;
    let generation = store.generation()?;
    engine.commit_transact(&commit)?;
    assert_eq!(store.generation()?, generation);
    assert!(get(&engine, TABLE, tkey("4", None), true)?.is_none());
    engine.delete_table(TABLE)?;
    clock.store(u64::MAX, Ordering::SeqCst);
    let gc_key = gc::gc_done_key(1_000 + TX_DONE_TTL_MS, req.tx_id, partition_id)?;
    let done_key = tx_done_key(req.tx_id, partition_id)?;
    let owner = store.snapshot()?.get(&gc_key)?.unwrap();
    let marker = store.snapshot()?.get(&done_key)?.unwrap();
    let overwrite = |key: &[u8], bytes: &[u8]| {
        engine.execute_write_tx(
            TABLE,
            &WriteContext {
                table_id: TABLE,
                kind: WriteOpKind::AbortTransact,
            },
            |tx| tx.put(key, bytes),
        )
    };
    let mut unbound = TABLE.get().to_be_bytes().to_vec();
    req.decision_id.encode_into(&mut unbound);
    for (key, bytes, invalid) in [
        (&gc_key, &owner, unbound.as_slice()),
        (&gc_key, &owner, &owner[..owner.len() - 8]),
        (&gc_key, &owner, &owner[..owner.len() - 1]),
        (&done_key, &marker, &marker[..9]),
    ] {
        overwrite(key, invalid)?;
        let generation = store.generation()?;
        assert!(engine.sweep_expired_2pc_state_once(16).is_err());
        assert_eq!(store.generation()?, generation);
        overwrite(key, bytes)?;
    }
    assert_eq!(engine.sweep_expired_2pc_state_once(16)?, 1);
    Ok(())
}

#[test]
fn drop_and_recreate_fence_prepare_and_terminal_replay() -> Result<()> {
    let mut cluster = K4TableCluster::new("incarnation")?;
    let clock = Arc::new(AtomicU64::new(1000));
    let mut authorities = Vec::new();
    let schema = simple_schema(TABLE, "locks", "pk", false);
    for (i, engine) in cluster.primary_engines.iter().enumerate() {
        let authority = Arc::new(Authority::default());
        let engine = attach(engine, &authority, &clock)?;
        engine.create_table(&schema)?;
        let pid = PartitionId(i as u64 + 1);
        // Deterministically let DDL win between admission and the write lock.
        let racing = request(3, pid);
        authority.records.reserve(racing.tx_id, TABLE, pid);
        let ddl = engine.clone();
        let replacement = schema.clone();
        *authority.on_lookup.lock() = Some(Box::new(move || {
            ddl.delete_table(TABLE)?;
            ddl.create_table(&replacement)?;
            Ok(())
        }));
        let error = engine.prepare_transact_item(&racing).unwrap_err();
        assert_eq!(
            TableConflict::of(&error),
            Some(TableConflict::PreparedItemChanged)
        );
        authority.records.finish(racing.tx_id, Outcome::Abort);
        let old = request(4, pid);
        authority.records.reserve(old.tx_id, TABLE, pid);
        engine.prepare_transact_item(&old)?;
        assert_eq!(
            TableConflict::of(&engine.delete_table(TABLE).unwrap_err()),
            Some(TableConflict::ItemLocked)
        );
        authorities.push(authority);
    }
    for phase in 0..2 {
        cluster.promote();
        for (i, (engine, authority)) in cluster.primary_engines.iter().zip(&authorities).enumerate()
        {
            clock.store(1000, Ordering::SeqCst);
            let engine = attach(engine, authority, &clock)?;
            let pid = PartitionId(i as u64 + 1);
            let old = request(4, pid);
            let deliver = |req: &PrepareTransactReq, commit: bool| {
                if commit {
                    engine.commit_transact(&CommitTransactReq {
                        decision_id: req.decision_id,
                        tx_id: req.tx_id,
                        partition_id: pid,
                        table_id: TABLE,
                    })
                } else {
                    engine.abort_transact(&AbortTransactReq {
                        decision_id: req.decision_id,
                        tx_id: req.tx_id,
                        partition_id: pid,
                        table_id: TABLE,
                    })
                }
            };
            let commit = i % 2 == 0;
            let mut new = request(5, pid);
            new.action = old.action.clone();
            if phase == 0 {
                let id = engine.get_table_schema(TABLE)?.incarnation_fingerprint();
                assert_eq!(
                    TableConflict::of(&engine.delete_table(TABLE).unwrap_err()),
                    Some(TableConflict::ItemLocked)
                );
                authority.records.finish(
                    old.tx_id,
                    if commit {
                        Outcome::Commit
                    } else {
                        Outcome::Abort
                    },
                );
                deliver(&old, commit)?;
                assert_eq!(
                    get(&engine, TABLE, tkey("4", None), true)?.is_some(),
                    commit
                );
                engine.delete_table(TABLE)?;
                engine.create_table(&schema)?;
                let replacement = engine.get_table_schema(TABLE)?.incarnation_fingerprint();
                assert_ne!(id, replacement);
                let marker = engine
                    .store
                    .snapshot()?
                    .get(&tx_done_key(old.tx_id, pid)?)?
                    .unwrap();
                assert_eq!(gc::replay(&marker, TABLE, old.decision_id, id)?.0, commit);
                assert!(gc::replay(&marker, TABLE, old.decision_id, replacement).is_err());
                authority.records.reserve(new.tx_id, TABLE, pid);
                engine.prepare_transact_item(&new)?;
            }
            let generation = engine.store.generation()?;
            assert!(engine.prepare_transact_item(&old).is_err());
            deliver(&old, commit)?;
            assert!(deliver(&old, !commit).is_err());
            assert_eq!(engine.store.generation()?, generation);
            assert!(get(&engine, TABLE, tkey("4", None), true)?.is_none());
            assert_eq!(
                TableConflict::of(&put(&engine, TABLE, row("4")).unwrap_err()),
                Some(TableConflict::ItemLocked)
            );
            if phase == 1 {
                authority.records.finish(new.tx_id, Outcome::Commit);
                deliver(&new, true)?;
                assert_eq!(get(&engine, TABLE, tkey("4", None), true)?, Some(row("4")));
                engine.delete_table(TABLE)?;
                clock.store(u64::MAX, Ordering::SeqCst);
                assert_eq!(engine.sweep_expired_2pc_state_once(16)?, 2);
            }
        }
    }
    check_clean(&mut cluster)
}

#[test]
fn row_lock_is_a_sealed_bounded_header() {
    let lock = RowLock {
        participant: Participant {
            table: TABLE,
            action: BLOCKED,
            partition: PartitionId(1),
        },
        decision: DecisionId::table(BLOCKED),
        expiry: 1234,
        incarnation: 78,
    };
    model::binary::assert_sealed_codec_contract(
        &lock,
        model::binary::Magic::TableLockRecord,
        RowLock::encode,
        RowLock::decode,
    );
}

#[test]
fn compact_terminal_evidence_preserves_scope_authority_and_incarnation() -> Result<()> {
    use contracts::replication::{AuthorityTerm, ReplicaGroupId};
    let (_dir, store, engine) = crate::test_support::temp_engine("decision-owner")?;
    let local = DecisionId::table(BLOCKED);
    let routed = DecisionId {
        authority: Some(DecisionAuthority {
            group: ReplicaGroupId([7; 16]),
            term: AuthorityTerm(2),
        }),
        ..local
    };
    let ids = [local, DecisionId::publication(BLOCKED), routed];
    for (i, id) in ids.into_iter().enumerate() {
        let p = Participant {
            table: TABLE,
            partition: PartitionId(i as u64 + 1),
            action: BLOCKED,
        };
        let ctx = WriteContext {
            table_id: TABLE,
            kind: WriteOpKind::CommitTransact,
        };
        engine.execute_write_tx(TABLE, &ctx, |tx| {
            write_done_marker_tx(tx, id, p, 42, true, 100)
        })?;
        let snap = store.snapshot()?;
        let marker = snap.get(&tx_done_key(p.action, p.partition)?)?.unwrap();
        let owner = snap
            .get(&gc::gc_done_key(
                100 + TX_DONE_TTL_MS,
                p.action,
                p.partition,
            )?)?
            .unwrap();
        if id == local {
            // The lock gains eight bytes. Together these values must still
            // fit the original nine-byte marker and 80-byte expiry evidence.
            assert_eq!(marker.len() + owner.len() + 8, 9 + 80);
        }
        assert_eq!(gc::terminal_result(&snap, id, p)?, Some(true));
        assert!(gc::replay(&marker, TABLE, id, 43).is_err());
        for other in ids.into_iter().filter(|other| *other != id) {
            assert!(gc::terminal_result(&snap, other, p).is_err());
            assert!(gc::replay(&marker, TABLE, other, 42).is_err());
        }
    }
    Ok(())
}
