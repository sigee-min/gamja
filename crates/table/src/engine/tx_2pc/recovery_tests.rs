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

#[derive(Default)]
struct Authority {
    records: TestDecisions,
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
    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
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
    std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
    cluster.restart();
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
fn row_lock_is_a_sealed_bounded_header() {
    let lock = RowLock {
        participant: Participant {
            table: TABLE,
            action: BLOCKED,
            partition: PartitionId(1),
        },
        decision: DecisionId::table(BLOCKED),
        expiry: 1234,
    };
    model::binary::assert_sealed_codec_contract(
        &lock,
        model::binary::Magic::TableLockRecord,
        RowLock::encode,
        RowLock::decode,
    );
}
