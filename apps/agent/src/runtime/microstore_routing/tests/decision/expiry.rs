use super::*;
use std::sync::{
    Barrier,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

#[derive(Default)]
struct Clock(AtomicU64);
impl model::time::Clock for Clock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn counters(tables: &MicroStoreTableRouter, token: Option<&str>) -> Result<TransactWriteReq> {
    let mut items = vec![];
    for i in 0..4 {
        let table_id = (1000..2000)
            .map(TableId)
            .find(|t| tables.shard_for_table(*t).is_ok_and(|s| s.shard_id == i))
            .unwrap();
        tables.create_table_with_id(&user_schema(table_id, &format!("counter_{i}")))?;
        items.push(TransactWriteAction::Update {
            table_id,
            key: key("home"),
            update: UpdateExpr {
                expression: "ADD n :one".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: [(":one".into(), AttributeValue::N("1".into()))].into(),
            },
            condition: None,
        });
    }
    Ok(TransactWriteReq {
        items,
        client_request_token: token.map(str::to_owned),
    })
}

fn check(
    tables: &MicroStoreTableRouter,
    req: &TransactWriteReq,
    value: Option<&str>,
) -> Result<()> {
    for action in &req.items {
        let result = tables.get_item(&GetItemReq {
            table_id: action.table_id(),
            key: key("home"),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })?;
        assert_eq!(
            result.item.map(|it| it["n"].clone()),
            value.map(|n| AttributeValue::N(n.into()))
        );
    }
    Ok(())
}

#[test]
fn replay_window_and_action_generations_survive_restart() -> Result<()> {
    let dir = TempDir::new()?;
    let clock = Arc::new(Clock::default());
    let (req, first) = {
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        tables.decision_clock = clock.clone();
        let req = counters(&tables, Some("daily"))?;
        tables.transact_write(&req)?;
        let id = DecisionId::table(TransactId::from_token_and_digest(
            "daily",
            hash_transact_write_req(&req)?,
        ));
        let first =
            record(MicroStoreTx2pcResolver(&tables).decision(&DecisionRequest::Lookup(id))?);
        assert!(first.settled());
        assert_eq!(first.deadline_ms, TX_TOKEN_TTL_MS);
        (req, first.reservation)
    };
    for (now, expected, attempt) in [
        (TX_TOKEN_TTL_MS - 1, "1", 1),
        (TX_TOKEN_TTL_MS, "2", 2),
        (TX_TOKEN_TTL_MS + 1, "2", 2),
        (2 * TX_TOKEN_TTL_MS, "3", 3),
    ] {
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        clock.0.store(now, Ordering::SeqCst);
        tables.decision_clock = clock.clone();
        tables.transact_write(&req)?;
        let current =
            record(MicroStoreTx2pcResolver(&tables).decision(&DecisionRequest::Lookup(first.id))?);
        assert!(current.settled());
        assert_eq!(current.reservation.attempt, attempt);
        if attempt > 1 {
            for (i, p) in first.participants.iter().enumerate() {
                assert!(
                    current
                        .reservation
                        .participants
                        .iter()
                        .all(|new| new.action != p.action)
                );
                assert!(tables.commit_transact(&commit_req(&first, i)).is_err());
                assert!(
                    tables
                        .prepare_transact_item(&PrepareTransactReq {
                            decision_id: first.id,
                            tx_id: p.action,
                            partition_id: p.partition,
                            action: req
                                .items
                                .iter()
                                .find(|a| a.table_id() == p.table)
                                .unwrap()
                                .clone(),
                        })
                        .is_err()
                );
            }
        }
        check(&tables, &req, Some(expected))?;
    }
    Ok(())
}

struct PauseOnce {
    pause: AtomicBool,
    gate: Barrier,
}
impl model::time::Clock for PauseOnce {
    fn now_ms(&self) -> u64 {
        if self.pause.swap(false, Ordering::SeqCst) {
            self.gate.wait();
            self.gate.wait();
        }
        RESERVATION_TTL_MS
    }
}

#[test]
fn restart_before_first_prepare_expires_or_loses_to_live_commit() -> Result<()> {
    for live in [false, true] {
        let dir = TempDir::new()?;
        let (req, r) = {
            let node = Node::open(dir.path())?;
            let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
            tables.decision_clock = Arc::new(Clock::default());
            let req = counters(&tables, None)?;
            let digest = hash_transact_write_req(&req)?;
            let id =
                DecisionId::table(transport::table_2pc::base_tx_for_request(&req, digest).unwrap());
            let mut participants: Vec<_> = req
                .items
                .iter()
                .enumerate()
                .map(|(i, a)| Participant {
                    table: a.table_id(),
                    partition: tables.config.partition_id,
                    action: id.action(1, i),
                })
                .collect();
            participants.sort_unstable();
            let r = Reservation {
                groups: vec![],
                id,
                digest,
                attempt: 1,
                participants,
            };
            let saved = record(
                MicroStoreTx2pcResolver(&tables).decision(&DecisionRequest::Reserve(r.clone()))?,
            );
            assert_eq!(saved.deadline_ms, RESERVATION_TTL_MS);
            (req, r)
        };
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let cursor = DecisionCursor {
            bucket: r.id.bucket(),
            after: None,
        };
        tables.decision_clock = Arc::new(Clock(AtomicU64::new(RESERVATION_TTL_MS - 1)));
        assert_eq!(tables.recover_decisions(&mut cursor.clone())?, 0);
        let clock = Arc::new(PauseOnce {
            pause: AtomicBool::new(live),
            gate: Barrier::new(2),
        });
        tables.decision_clock = clock.clone();
        let resolver = MicroStoreTx2pcResolver(&tables);
        let lookup = DecisionRequest::Lookup(r.id);
        assert_eq!(record(resolver.decision(&lookup)?).decision, None);
        let prepare = |i: usize| {
            tables.prepare_transact_item(&PrepareTransactReq {
                decision_id: r.id,
                tx_id: r.id.action(1, i),
                partition_id: tables.config.partition_id,
                action: req.items[i].clone(),
            })
        };
        if live {
            std::thread::scope(|scope| -> Result<()> {
                let recovery = scope.spawn(|| tables.recover_decisions(&mut cursor.clone()));
                // Recovery holds an undecided page. Finish voting before its CAS.
                clock.gate.wait();
                let winner = (|| -> Result<_> {
                    for i in 0..4 {
                        prepare(i)?;
                    }
                    resolver.decision(&decide(&r, Outcome::Commit))
                })();
                clock.gate.wait();
                assert_eq!(record(winner?).decision, Some(Outcome::Commit));
                assert_eq!(recovery.join().unwrap()?, 0);
                Ok(())
            })?;
        }
        assert_eq!(tables.recover_decisions(&mut cursor.clone())?, 4);
        assert_eq!(tables.recover_decisions(&mut cursor.clone())?, 0);
        let saved = record(resolver.decision(&lookup)?);
        assert!(saved.settled());
        assert_eq!(
            saved.decision,
            Some(if live {
                Outcome::Commit
            } else {
                Outcome::Abort
            })
        );
        if !live {
            assert!(prepare(0).is_err());
            assert_eq!(
                resolver.decision(&decide(&r, Outcome::Commit))?,
                DecisionReply::Rejected
            );
        }
        check(&tables, &req, live.then_some("1"))?;
    }
    Ok(())
}
