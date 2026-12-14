use super::*;
use std::sync::{
    Barrier,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

use transport::table_2pc::{ResolvedTxAction, Table2pcCoordinator, Tx2pcCancelKind, Tx2pcError};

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
        items: items.into_iter().map(Arc::new).collect(),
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
        let id = DecisionId::table(TransactId::from_client_token("daily"));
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

#[test]
fn conditional_abort_releases_changed_digest_at_exact_deadline_after_restart() -> Result<()> {
    let dir = TempDir::new()?;
    let clock = Arc::new(Clock(AtomicU64::new(37)));
    let lookup =
        DecisionRequest::Lookup(DecisionId::table(TransactId::from_client_token("correct")));
    let (corrected, aborted) = {
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        tables.decision_clock = clock.clone();
        let corrected = counters(&tables, Some("correct"))?;
        let mut failed = corrected.clone();
        let TransactWriteAction::Update { condition, .. } = Arc::make_mut(&mut failed.items[3])
        else {
            unreachable!()
        };
        *condition = Some(ConditionExpr {
            expression: "attribute_exists(pk)".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: Default::default(),
        });
        let resolver = MicroStoreTx2pcResolver(&tables);
        let failure = Table2pcCoordinator::execute(&resolver, &failed).unwrap_err();
        let Tx2pcError::Canceled { failures, .. } = failure else {
            panic!("expected conditional failure, got {failure:?}");
        };
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].index, 3);
        assert_eq!(failures[0].kind, Tx2pcCancelKind::ConditionalCheckFailed);
        let aborted = record(resolver.decision(&lookup)?);
        assert_eq!(aborted.decision, Some(Outcome::Abort));
        assert!(aborted.settled());
        assert_eq!(aborted.deadline_ms, 37 + TX_TOKEN_TTL_MS);
        check(&tables, &corrected, None)?;
        (corrected, aborted)
    };
    for now in [aborted.deadline_ms - 1, aborted.deadline_ms] {
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        clock.0.store(now, Ordering::SeqCst);
        tables.decision_clock = clock.clone();
        let resolver = MicroStoreTx2pcResolver(&tables);
        assert_eq!(record(resolver.decision(&lookup)?), aborted);
        if now < aborted.deadline_ms {
            assert_eq!(
                TableConflict::of(&tables.transact_write(&corrected).unwrap_err()),
                Some(TableConflict::ClientRequestTokenReused)
            );
            assert_eq!(record(resolver.decision(&lookup)?), aborted);
            check(&tables, &corrected, None)?;
        } else {
            tables.transact_write(&corrected)?;
            let committed = record(resolver.decision(&lookup)?);
            assert_eq!(committed.decision, Some(Outcome::Commit));
            assert!(committed.settled());
            assert_eq!(committed.reservation.attempt, 2);
            assert_eq!(
                committed.reservation.digest,
                hash_transact_write_req(&corrected)?
            );
            check(&tables, &corrected, Some("1"))?;
        }
    }
    Ok(())
}

// Stop at the directory refresh boundary so the successor has to rediscover
// the durable abort. All prepares, deliveries and decisions use real stores.
struct StaleDirectory<'a> {
    local: MicroStoreTx2pcResolver<'a>,
    moved: TableId,
    refreshed: AtomicBool,
}

impl DecisionPort for StaleDirectory<'_> {
    fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
        self.local.decision(request)
    }
}

impl Tx2pcResolver for StaleDirectory<'_> {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        if self.refreshed.load(Ordering::SeqCst) {
            return Err(Tx2pcError::PartitionMoved(vec![self.moved]));
        }
        let mut routes = self.local.resolve_actions(req)?;
        let stale = routes
            .iter_mut()
            .find(|r| r.table_id == self.moved)
            .unwrap();
        stale.partition_id = PartitionId(stale.partition_id.0 + 1);
        Ok(routes)
    }

    fn refresh_directory(&self, table: TableId) {
        assert_eq!(table, self.moved);
        self.refreshed.store(true, Ordering::SeqCst);
    }
}

#[test]
fn moved_abort_survives_restart_and_gateway_replay_fences_old_siblings() -> Result<()> {
    let dir = TempDir::new()?;
    let id = DecisionId::table(TransactId::from_client_token("moved"));
    let lookup = DecisionRequest::Lookup(id);
    let (req, aborted) = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let req = counters(&tables, Some("moved"))?;
        let moved = req.items[3].table_id();
        tables.seal_split_range(&SplitSealReq::unconditional(moved, vec![0xff], None))?;
        let stale = StaleDirectory {
            local: MicroStoreTx2pcResolver(&tables),
            moved,
            refreshed: AtomicBool::new(false),
        };
        assert!(matches!(
            Table2pcCoordinator::execute(&stale, &req),
            Err(Tx2pcError::PartitionMoved(_))
        ));
        assert!(stale.refreshed.load(Ordering::SeqCst));
        let aborted = record(stale.decision(&lookup)?);
        assert_eq!(aborted.decision, Some(Outcome::Abort));
        assert_eq!(aborted.reservation.attempt, 1);
        assert!(aborted.settled());
        (req, aborted)
    };
    let (response, committed) = {
        let node = Node::open(dir.path())?;
        let tables = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
        let moved = req.items[3].table_id();
        tables.seal_split_range(&SplitSealReq::unconditional(moved, vec![], None))?;
        check(&tables, &req, None)?;
        let (pool, _server, _) = rpc_fixture(pki::PeerRole::GatewayTable, tables.clone())?;
        let gateway = pool.pooled_table();
        assert_eq!(record(gateway.decision(&lookup)?), aborted);
        let response = gateway.transact_write(&req)?;
        let committed = record(gateway.decision(&lookup)?);
        assert!(committed.settled());
        assert_eq!(committed.decision, Some(Outcome::Commit));
        assert_eq!(committed.reservation.attempt, 2);
        for (index, old) in aborted.reservation.participants.iter().enumerate() {
            let new = committed
                .reservation
                .participants
                .iter()
                .find(|p| p.table == old.table)
                .unwrap();
            assert_eq!(old.partition != new.partition, old.table == moved);
            assert_ne!(old.action, new.action);
            assert!(
                tables
                    .commit_transact(&commit_req(&aborted.reservation, index))
                    .is_err()
            );
            assert!(
                tables
                    .abort_transact(&AbortTransactReq {
                        decision_id: id,
                        table_id: old.table,
                        tx_id: old.action,
                        partition_id: old.partition,
                    })
                    .is_err()
            );
        }
        check(&tables, &req, Some("1"))?;
        (response, committed)
    };
    let node = Node::open(dir.path())?;
    let tables = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
    let (pool, _server, _) = rpc_fixture(pki::PeerRole::GatewayTable, tables.clone())?;
    let other = pool.pooled_table();
    assert_eq!(other.transact_write(&req)?, response);
    let mut changed = req.clone();
    let TransactWriteAction::Update { update, .. } = Arc::make_mut(&mut changed.items[0]) else {
        unreachable!()
    };
    update
        .expr_attr_values
        .insert(":one".into(), AttributeValue::N("2".into()));
    assert_eq!(
        TableConflict::of(&other.transact_write(&changed).unwrap_err()),
        Some(TableConflict::ClientRequestTokenReused)
    );
    assert_eq!(record(other.decision(&lookup)?), committed);
    check(&tables, &req, Some("1"))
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
            let id = DecisionId::table(transport::table_2pc::base_tx_for_request(&req).unwrap());
            let r = unprepared(&tables, &req, id)?;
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

fn decision_time(now: u64) {
    volume::transaction::DeadlineReceipt::set_test_clock(Arc::new(Clock(AtomicU64::new(now))));
}

struct PausedDecision {
    ready: tokio::sync::mpsc::Sender<()>,
    resume: Arc<Barrier>,
    time: Arc<AtomicU64>,
}

impl model::time::Clock for PausedDecision {
    fn now_ms(&self) -> u64 {
        self.ready.blocking_send(()).unwrap();
        self.resume.wait();
        self.time.load(Ordering::SeqCst)
    }
}

#[test]
fn local_guard_samples_after_validation_and_replays_without_a_new_decision() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let mut req = counters(&tables, None)?;
    req.items.truncate(1);
    let rt = tables.engine_for_table(req.items[0].table_id())?;
    let engine = rt.engine().clone().with_clock(Arc::new(|| 1));
    assert!(engine.transact_write_before(&req, 100).is_err());
    for now in [0, 100, 101, 99] {
        req.client_request_token = Some(format!("local-{now}"));
        // Pause at the writer's clock read, after validation has seen 1.
        let result = std::thread::scope(|scope| {
            let (ready, mut waiting) = tokio::sync::mpsc::channel(1);
            let resume = Arc::new(Barrier::new(2));
            let time = Arc::new(AtomicU64::new(1));
            let writer = Arc::new(PausedDecision {
                ready,
                resume: resume.clone(),
                time: time.clone(),
            });
            let engine = &engine;
            let req = &req;
            let task = scope.spawn(move || {
                volume::transaction::DeadlineReceipt::set_test_clock(writer);
                engine.transact_write_before(req, 100)
            });
            waiting.blocking_recv().unwrap();
            time.store(now, Ordering::SeqCst);
            resume.wait();
            task.join().unwrap()
        });
        if now == 99 {
            result?;
            decision_time(101);
            engine.transact_write_before(&req, 100)?;
            assert_eq!(
                engine
                    .transact_write_before(&req, 101)
                    .unwrap_err()
                    .to_string(),
                Error::from(TableConflict::ClientRequestTokenReused).to_string()
            );
        } else {
            assert_eq!(
                TableConflictReason::of(&result.unwrap_err()),
                Some(TableConflictReason::ConditionFailed)
            );
        }
        check(&tables, &req, (now == 99).then_some("1"))?;
    }
    Ok(())
}

fn prepare_guarded(tables: &MicroStoreTableRouter, req: &TransactWriteReq) -> Result<Reservation> {
    let (base, digest) = guarded_identity(req, 100)?;
    let id = DecisionId::table(base);
    let mut participants: Vec<_> = req
        .items
        .iter()
        .enumerate()
        .map(|(index, item)| Participant {
            table: item.table_id(),
            partition: tables.config.partition_id,
            action: id.action(1, index),
        })
        .collect();
    participants.sort_unstable();
    let reservation = Reservation {
        id,
        digest,
        participants,
        attempt: 1,
        groups: vec![],
        commit_before_ms: Some(100),
    };
    let saved =
        record(MicroStoreTx2pcResolver(tables).decision(&DecisionRequest::Reserve(reservation))?);
    use model::binary::{
        Magic,
        contract::{assert_rejects_legacy_json, assert_unchecksummed_codec_contract},
    };
    assert_unchecksummed_codec_contract(
        &saved,
        Magic::TableWire,
        DecisionRecord::encode,
        DecisionRecord::decode,
    );
    assert_rejects_legacy_json(DecisionRecord::decode);
    assert_unchecksummed_codec_contract(
        &TableRpcRequest::TransactWriteBefore(req.clone(), 100),
        Magic::TableWire,
        encode_rpc_request,
        decode_rpc_request,
    );
    for (i, action) in req.items.iter().enumerate() {
        assert!(
            tables
                .prepare_transact_item(&PrepareTransactReq {
                    decision_id: saved.reservation.id,
                    tx_id: id.action(1, i),
                    partition_id: tables.config.partition_id,
                    action: action.clone(),
                })?
                .prepared
        );
    }
    Ok(saved.reservation)
}

#[test]
fn guarded_restart_before_and_after_decision_delayed_cleanup_and_lost_ack() -> Result<()> {
    for now in [99, 100, 101, 0] {
        let dir = TempDir::new()?;
        let (req, reservation) = {
            let node = Node::open(dir.path())?;
            let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
            tables.decision_clock = Arc::new(Clock(AtomicU64::new(1)));
            let req = counters(&tables, Some("guarded"))?;
            decision_time(1);
            let r = prepare_guarded(&tables, &req)?;
            check(&tables, &req, None)?;
            (req, r)
        };
        let expected = if now == 99 {
            Outcome::Commit
        } else {
            Outcome::Abort
        };
        {
            let node = Node::open(dir.path())?;
            let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
            tables.decision_clock = Arc::new(Clock(AtomicU64::new(1)));
            let authority = MicroStoreTx2pcResolver(&tables);
            decision_time(now);
            let winner = record(authority.decision(&decide(&reservation, Outcome::Commit))?);
            assert_eq!(winner.decision, Some(expected));
            assert_eq!(winner.reservation, reservation);
            check(&tables, &req, None)?;
            if expected == Outcome::Commit {
                // Deliver one participant but lose its acknowledgment.
                tables.commit_transact(&commit_req(&reservation, 0))?;
            }
        }
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        tables.decision_clock = Arc::new(Clock(AtomicU64::new(2 * TX_TOKEN_TTL_MS)));
        decision_time(2 * TX_TOKEN_TTL_MS);
        assert_eq!(
            expire(&tables, &reservation, 3)?.sweep_expired_2pc_state_once(8)?,
            1
        );
        let mut cursor = DecisionCursor {
            bucket: reservation.id.bucket(),
            after: None,
        };
        assert_eq!(tables.recover_decisions(&mut cursor)?, 3);
        let lookup = DecisionRequest::Lookup(reservation.id);
        let final_record = record(MicroStoreTx2pcResolver(&tables).decision(&lookup)?);
        assert!(final_record.settled());
        assert_eq!(final_record.decision, Some(expected));
        let mismatch = tables.transact_write_before(&req, 101).unwrap_err();
        assert_eq!(
            TableConflictReason::of(&mismatch),
            Some(TableConflictReason::IdempotencyMismatch)
        );
        if expected == Outcome::Commit {
            tables.transact_write_before(&req, 100)?;
        } else {
            assert!(tables.transact_write_before(&req, 100).is_err());
        }
        check(&tables, &req, (now == 99).then_some("1"))?;
        for p in &reservation.participants {
            let rt = tables.engine_for_table(p.table)?;
            let snap = rt.engine().store().snapshot()?;
            for prefix in [b"2pc/".as_slice(), b"2pc_lock/"] {
                assert!(
                    snap.scan_prefix(&::table::keys::global_meta_key(prefix)?, None, 1)?
                        .entries
                        .is_empty()
                );
            }
        }
    }
    Ok(())
}

#[test]
fn guarded_quorum_decision_survives_promotion() -> Result<()> {
    promotion(Some(u64::MAX))
}

#[test]
fn autopilot_guarded_transaction_via_platform_rpc() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let router = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
    let (pool, _server, _start) = rpc_fixture(pki::PeerRole::Autopilot, router.clone())?;
    let tables = router.as_ref();
    let platform = pool.platform_tables();
    let lease = platform.ensure_table(&platform_specs::autopilot_leases_spec())?;
    let state = platform.ensure_table(&platform_specs::autopilot_state_spec())?;
    let mut req = TransactWriteReq {
        client_request_token: Some("expired-autopilot".into()),
        items: [lease, state]
            .into_iter()
            .map(|table_id| TransactWriteAction::Update {
                table_id,
                key: key("home"),
                condition: None,
                update: UpdateExpr {
                    expression: "ADD n :one".into(),
                    expr_attr_names: Default::default(),
                    expr_attr_values: [(":one".into(), AttributeValue::N("1".into()))].into(),
                },
            })
            .map(Into::into)
            .collect(),
    };
    let port = platform.tables();
    assert!(port.transact_write_before(&req, 1).is_err());
    check(tables, &req, None)?;
    req.client_request_token = Some("live-autopilot".into());
    port.transact_write_before(&req, u64::MAX)?;
    port.transact_write_before(&req, u64::MAX)?;
    assert!(port.transact_write_before(&req, u64::MAX - 1).is_err());
    check(tables, &req, Some("1"))?;
    let id = DecisionId::table(guarded_identity(&req, u64::MAX)?.0);
    let saved = record(MicroStoreTx2pcResolver(tables).decision(&DecisionRequest::Lookup(id))?);
    assert!(saved.settled());
    assert_eq!(saved.reservation.commit_before_ms, Some(u64::MAX));
    assert_eq!(saved.reservation.participants.len(), 2);
    Ok(())
}

fn unprepared(
    tables: &MicroStoreTableRouter,
    req: &TransactWriteReq,
    id: DecisionId,
) -> Result<Reservation> {
    let digest = hash_transact_write_req(req)?;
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
        commit_before_ms: None,
        groups: vec![],
        id,
        digest,
        attempt: 1,
        participants,
    };
    Ok(r)
}

fn in_bucket(bucket: u8) -> impl Iterator<Item = DecisionId> {
    (1..100_000u128)
        .map(|n| DecisionId::table(TransactId(n.to_be_bytes())))
        .filter(move |id| id.bucket() == bucket)
}

#[test]
fn recovery_tick_restarts_before_sweep_and_reaches_last_bucket() -> Result<()> {
    let dir = TempDir::new()?;
    let mut ids = in_bucket(255);
    let expired = ids.next().unwrap();
    let live = ids.next().unwrap();
    let current = {
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let clock = Arc::new(Clock::default());
        tables.decision_clock = clock.clone();
        let req = counters(&tables, None)?;
        let reserve = |id| -> Result<_> {
            Ok(record(tables.decision(&DecisionRequest::Reserve(
                unprepared(&tables, &req, id)?,
            ))?))
        };
        reserve(expired)?;
        clock.0.store(RESERVATION_TTL_MS - 1, Ordering::SeqCst);
        reserve(live)?
    };
    let key = ::table::keys::global_meta_key(b"2pc_recovery")?;
    for pass in 0..4 {
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        tables.decision_clock = Arc::new(Clock(AtomicU64::new(RESERVATION_TTL_MS)));
        for step in 1..=8 {
            let tick = pass * 8 + step;
            assert_eq!(
                tables.recover_decision_tick()?,
                if tick == 32 { 4 } else { 0 }
            );
            let saved = tables.router.primary_shard().snapshot()?.get(&key)?;
            assert_eq!(
                saved.as_deref(),
                (tick < 32)
                    .then_some([(tick * 8) as u8])
                    .as_ref()
                    .map(|a| a.as_slice())
            );
        }
        let r = record(tables.decision(&DecisionRequest::Lookup(expired))?);
        assert_eq!(r.decision, (pass == 3).then_some(Outcome::Abort));
        assert_eq!(r.settled(), pass == 3);
        assert_eq!(
            record(tables.decision(&DecisionRequest::Lookup(live))?),
            current
        );
    }
    Ok(())
}

#[test]
fn recovery_tick_resumes_on_promotion_after_lost_abort_reply() -> Result<()> {
    with_promotion(
        |before| {
            let req = counters(before, None)?;
            let r = unprepared(before, &req, in_bucket(15).next().unwrap())?;
            let r = record(before.decision(&DecisionRequest::Reserve(r))?).reservation;
            let winner = record(before.decision(&decide(&r, Outcome::Abort))?);
            let p = r.participants[0];
            before.abort_transact(&AbortTransactReq {
                decision_id: r.id,
                table_id: p.table,
                tx_id: p.action,
                partition_id: p.partition,
            })?;
            // Lose the reply before recording the acknowledgement.
            assert_eq!(before.recover_decision_tick()?, 0);
            Ok(winner)
        },
        |old, winner| {
            assert!(old.recover_decision_tick().is_err());
            Ok(winner)
        },
        |after, winner| {
            let lookup = DecisionRequest::Lookup(winner.reservation.id);
            assert_eq!(record(after.decision(&lookup)?), winner);
            assert_eq!(after.recover_decision_tick()?, 4);
            let r = record(after.decision(&lookup)?);
            assert!(r.settled());
            assert_eq!(r.decision, Some(Outcome::Abort));
            assert_eq!(r.revision, winner.revision + 4);
            Ok(())
        },
    )
}

#[test]
fn recovery_tick_persists_an_exclusive_page_boundary() -> Result<()> {
    let dir = TempDir::new()?;
    let mut ids: Vec<_> = in_bucket(0).take(MAX_DECISION_PAGE + 1).collect();
    ids.sort_by(|a, b| a.logical_key().cmp(&b.logical_key()));
    let last = *ids.last().unwrap();
    {
        let node = Node::open(dir.path())?;
        let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let clock = Arc::new(Clock::default());
        tables.decision_clock = clock.clone();
        let req = counters(&tables, None)?;
        // Only the last record expires. A worker that revisits page one
        // after a restart would leave that reservation undecided.
        for &id in ids.iter().rev() {
            record(tables.decision(&DecisionRequest::Reserve(unprepared(&tables, &req, id)?))?);
            clock.0.store(1, Ordering::SeqCst);
        }
        clock.0.store(RESERVATION_TTL_MS, Ordering::SeqCst);
        assert_eq!(tables.recover_decision_tick()?, 0);
        assert_eq!(
            record(tables.decision(&DecisionRequest::Lookup(last))?).decision,
            None
        );
    }
    let node = Node::open(dir.path())?;
    let mut tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
    tables.decision_clock = Arc::new(Clock(AtomicU64::new(RESERVATION_TTL_MS)));
    assert_eq!(tables.recover_decision_tick()?, 4);
    assert!(record(tables.decision(&DecisionRequest::Lookup(last))?).settled());
    Ok(())
}
