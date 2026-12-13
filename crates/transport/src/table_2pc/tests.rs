use super::{ResolvedTxAction, Table2pcCoordinator, Tx2pcError, Tx2pcResolver};
use contracts::table::decision::*;
use contracts::table::{
    AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
    CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PartitionId,
    PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
    TableMetricsSnapshot, TablePort, TransactId, TransactWriteAction, TransactWriteReq,
    TransactWriteResp, UpdateItemReq, UpdateItemResp,
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

#[derive(Clone)]
enum PrepareBehavior {
    Ok,
    ConditionFailed,
    PartitionMoved,
    /// Acquires the prepared lock on the participant, then returns an indeterminate I/O error.
    IndeterminateAfterLock,
}

#[derive(Clone)]
enum AbortBehavior {
    Ok,
    IoError,
    Timeout,
}

#[derive(Default)]
struct MockState {
    prepare_calls: usize,
    commit_calls: usize,
    abort_calls: usize,
    prepared: Vec<(DecisionId, TransactId)>,
    aborted: BTreeSet<(TransactId, PartitionId)>,
    held_locks: BTreeSet<(TransactId, PartitionId)>,
}

struct MockParticipant {
    prepare_behavior: PrepareBehavior,
    abort_behavior: AbortBehavior,
    state: Mutex<MockState>,
}

impl MockParticipant {
    fn new(prepare_behavior: PrepareBehavior, abort_behavior: AbortBehavior) -> Arc<Self> {
        Arc::new(Self {
            prepare_behavior,
            abort_behavior,
            state: Mutex::new(MockState::default()),
        })
    }

    fn snapshot(&self) -> (usize, usize, usize, usize) {
        let st = self.state.lock();
        (
            st.prepare_calls,
            st.commit_calls,
            st.abort_calls,
            st.held_locks.len(),
        )
    }
}

impl TablePort for MockParticipant {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        let mut st = self.state.lock();
        st.prepare_calls += 1;
        st.prepared.push((req.decision_id, req.tx_id));
        if st.aborted.contains(&(req.tx_id, req.partition_id)) {
            return Err(contracts::table::TableConflict::TransactionAborted.into());
        }
        match self.prepare_behavior {
            PrepareBehavior::Ok => {
                st.held_locks.insert((req.tx_id, req.partition_id));
                Ok(PrepareTransactResp { prepared: true })
            }
            PrepareBehavior::ConditionFailed => {
                Err(Error::Conflict("ConditionalCheckFailed".into()))
            }
            PrepareBehavior::PartitionMoved => Err(contracts::table::partition_out_of_split_range(
                req.action.table_id(),
                2,
            )),
            PrepareBehavior::IndeterminateAfterLock => {
                st.held_locks.insert((req.tx_id, req.partition_id));
                Err(Error::Io(std::io::Error::other(
                    "prepare reply lost after lock",
                )))
            }
        }
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        let mut state = self.state.lock();
        if state.aborted.contains(&(req.tx_id, req.partition_id)) {
            return Err(contracts::table::TableConflict::TransactionAborted.into());
        }
        state.commit_calls += 1;
        state.held_locks.remove(&(req.tx_id, req.partition_id));
        Ok(())
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        let mut st = self.state.lock();
        st.abort_calls += 1;
        match self.abort_behavior {
            AbortBehavior::Ok => {
                st.aborted.insert((req.tx_id, req.partition_id));
                st.held_locks.remove(&(req.tx_id, req.partition_id));
                Ok(())
            }
            AbortBehavior::IoError => Err(Error::Io(std::io::Error::other(
                "abort RPC failed before applying",
            ))),
            AbortBehavior::Timeout => Err(Error::outcome_unknown("abort RPC timed out")),
        }
    }

    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        Err(Error::invalid_input("table_2pc_mock", "unused in 2pc mock"))
    }
}

type Routes = Vec<(PartitionId, Arc<dyn TablePort>)>;

struct StaticResolver {
    attempts: Mutex<Vec<u64>>,
    lose_decision_reply: std::sync::atomic::AtomicBool,
    decisions: Arc<TestDecisions>,
    refreshed: Option<Routes>,
    ports: Routes,
    refreshes: AtomicUsize,
}

impl StaticResolver {
    fn new(ports: Routes) -> Self {
        Self {
            ports,
            refreshed: None,
            attempts: Default::default(),
            decisions: Default::default(),
            lose_decision_reply: Default::default(),
            refreshes: AtomicUsize::new(0),
        }
    }

    fn refresh_count(&self) -> usize {
        self.refreshes.load(Ordering::SeqCst)
    }
}

impl DecisionPort for StaticResolver {
    fn decision(&self, request: &DecisionRequest) -> model::Result<DecisionReply> {
        if let DecisionRequest::Reserve(r) = request {
            self.attempts.lock().push(r.attempt);
        }
        let reply = self.decisions.decision(request)?;
        if matches!(request, DecisionRequest::Decide { .. })
            && self.lose_decision_reply.swap(false, Ordering::SeqCst)
        {
            return Err(Error::outcome_unknown("lost durable decision reply"));
        }
        Ok(reply)
    }
}
impl Tx2pcResolver for StaticResolver {
    fn resolve_actions(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
        let ports = if self.refresh_count() == 0 {
            &self.ports
        } else {
            self.refreshed.as_ref().unwrap_or(&self.ports)
        };
        assert_eq!(req.items.len(), ports.len());
        Ok(ports
            .iter()
            .enumerate()
            .map(|(index, (pid, port))| ResolvedTxAction {
                group: None,
                index,
                table_id: TableId(42),
                partition_id: *pid,
                participant_key: (42, pid.0),
                port: Arc::clone(port),
            })
            .collect())
    }

    fn refresh_directory(&self, _table_id: TableId) {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
    }
}

fn put_action(pk: &str) -> TransactWriteAction {
    let mut item = BTreeMap::new();
    item.insert("pk".to_owned(), AttributeValue::S(pk.to_owned()));
    TransactWriteAction::Put {
        table_id: TableId(42),
        item,
        condition: None,
    }
}

fn three_item_req(token: &str) -> TransactWriteReq {
    TransactWriteReq {
        client_request_token: Some(token.to_owned()),
        items: vec![put_action("a"), put_action("b"), put_action("c")],
    }
}

#[test]
fn prepared_participant_abort_failure_returns_outcome_unknown_and_rolls_back_peers() {
    let p1 = MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::IoError);
    let p2 = MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok);
    let p3 = MockParticipant::new(PrepareBehavior::ConditionFailed, AbortBehavior::Ok);
    let resolver = StaticResolver::new(vec![
        (PartitionId(1), p1.clone()),
        (PartitionId(2), p2.clone()),
        (PartitionId(3), p3.clone()),
    ]);

    let err = Table2pcCoordinator::execute(&resolver, &three_item_req("tok-prep-abort-fail"))
        .unwrap_err();
    assert!(
        matches!(err, Tx2pcError::OutcomeUnknown(_)),
        "expected OutcomeUnknown when prepared participant abort fails, got {err:?}"
    );

    // P1's abort failed before applying, so its prepared lock persists.
    assert_eq!(p1.snapshot(), (1, 0, 1, 1));
    // P2 is healthy and must still be aborted with zero residual locks.
    assert_eq!(p2.snapshot(), (1, 0, 1, 0));
    // Even a rejected prepare receives the terminal fence for delayed deliveries.
    assert_eq!(p3.snapshot(), (1, 0, 1, 0));
}

#[test]
fn indeterminate_participant_abort_failure_returns_outcome_unknown_and_rolls_back_peers() {
    let p1 = MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok);
    let p2 = MockParticipant::new(
        PrepareBehavior::IndeterminateAfterLock,
        AbortBehavior::Timeout,
    );
    let p3 = MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok);
    let resolver = StaticResolver::new(vec![
        (PartitionId(1), p1.clone()),
        (PartitionId(2), p2.clone()),
        (PartitionId(3), p3.clone()),
    ]);

    let err = Table2pcCoordinator::execute(&resolver, &three_item_req("tok-indet-abort-fail"))
        .unwrap_err();
    assert!(
        matches!(err, Tx2pcError::OutcomeUnknown(_)),
        "expected OutcomeUnknown when indeterminate participant abort fails, got {err:?}"
    );

    // Healthy prepared peers are rolled back cleanly.
    assert_eq!(p1.snapshot(), (1, 0, 1, 0));
    assert_eq!(p3.snapshot(), (1, 0, 1, 0));
    // Indeterminate peer attempted abort once and retains its unconfirmed lock.
    assert_eq!(p2.snapshot(), (1, 0, 1, 1));
}

#[test]
fn partition_moved_does_not_retry_when_prepared_abort_fails() {
    let p1 = MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::IoError);
    let p2 = MockParticipant::new(PrepareBehavior::PartitionMoved, AbortBehavior::Ok);
    let p3 = MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok);
    let resolver = StaticResolver::new(vec![
        (PartitionId(1), p1.clone()),
        (PartitionId(2), p2.clone()),
        (PartitionId(3), p3.clone()),
    ]);

    let err = Table2pcCoordinator::execute(&resolver, &three_item_req("tok-move-abort-fail"))
        .unwrap_err();
    assert!(
        matches!(err, Tx2pcError::OutcomeUnknown(_)),
        "expected OutcomeUnknown instead of PartitionMoved retry, got {err:?}"
    );
    assert_eq!(
        resolver.refresh_count(),
        0,
        "must not refresh directory or retry while prior prepared abort is unconfirmed"
    );

    // Every participant saw only attempt 1; P1 still holds its lock, P3 was cleaned up.
    assert_eq!(p1.snapshot(), (1, 0, 1, 1));
    assert_eq!(p2.snapshot(), (1, 0, 1, 0));
    assert_eq!(p3.snapshot(), (1, 0, 1, 0));
}

#[test]
fn lost_decision_reply_defers_all_delivery_and_replay_skips_prepare() {
    let peers: Vec<_> = (0..4)
        .map(|_| MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok))
        .collect();
    let resolver = StaticResolver::new(
        peers
            .iter()
            .enumerate()
            .map(|(i, p)| (PartitionId(i as u64 + 1), p.clone() as Arc<dyn TablePort>))
            .collect(),
    );
    let mut req = three_item_req("decision-ack-loss");
    req.items.push(put_action("d"));
    resolver.lose_decision_reply.store(true, Ordering::SeqCst);
    assert!(matches!(
        Table2pcCoordinator::execute(&resolver, &req),
        Err(Tx2pcError::OutcomeUnknown(_))
    ));
    for p in &peers {
        assert_eq!(p.snapshot(), (1, 0, 0, 1));
    }
    Table2pcCoordinator::execute(&resolver, &req).unwrap();
    Table2pcCoordinator::execute(&resolver, &req).unwrap();
    for p in &peers {
        assert_eq!(p.snapshot(), (1, 1, 0, 0));
    }
}

#[test]
fn refresh_fences_old_actions_and_replays_only_the_settled_generation() {
    for tokenized in [true, false] {
        let peers: Vec<_> = (0..4)
            .map(|_| MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok))
            .collect();
        let moved = MockParticipant::new(PrepareBehavior::PartitionMoved, AbortBehavior::Ok);
        let routes: Vec<_> = peers
            .iter()
            .enumerate()
            .map(|(i, p)| (PartitionId(i as u64 + 1), p.clone() as Arc<dyn TablePort>))
            .collect();
        let mut resolver = StaticResolver::new(routes.clone());
        resolver.ports[3] = (PartitionId(5), moved.clone());
        resolver.refreshed = Some(routes.clone());
        let mut req = three_item_req("split");
        req.items.push(put_action("d"));
        if !tokenized {
            req.client_request_token = None;
        }
        let response = Table2pcCoordinator::execute(&resolver, &req).unwrap();
        assert_eq!(resolver.refresh_count(), 1);
        assert_eq!(*resolver.attempts.lock(), [1, 2]);
        assert_eq!(moved.snapshot(), (1, 0, 1, 0));
        let id = peers[0].state.lock().prepared[0].0;
        let DecisionReply::Record(record) =
            resolver.decision(&DecisionRequest::Lookup(id)).unwrap()
        else {
            panic!("missing decision")
        };
        assert_eq!(record.reservation.attempt, 2);
        assert_eq!(record.decision, Some(Outcome::Commit));
        assert!(record.settled());
        if tokenized {
            let mut restarted = StaticResolver::new(routes);
            restarted.decisions = resolver.decisions.clone();
            assert_eq!(
                Table2pcCoordinator::execute(&restarted, &req).unwrap(),
                response
            );
        }
        for (i, peer) in peers.iter().enumerate() {
            let prepared = peer.state.lock().prepared.clone();
            assert_eq!(prepared.last(), Some(&(id, id.action(2, i))));
            if i < 3 {
                assert_eq!(prepared[0], (id, id.action(1, i)));
                assert!(
                    peer.commit_transact(&CommitTransactReq {
                        decision_id: id,
                        table_id: TableId(42),
                        partition_id: PartitionId(i as u64 + 1),
                        tx_id: id.action(1, i),
                    })
                    .is_err()
                );
                assert_eq!(peer.snapshot(), (2, 1, 1, 0));
            } else {
                assert_eq!(peer.snapshot(), (1, 1, 0, 0));
            }
        }
    }
}

#[test]
fn competing_gateways_bind_one_payload_across_single_and_distributed_routes() {
    let peers: Vec<_> = (0..4)
        .map(|_| MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok))
        .collect();
    let mut single = StaticResolver::new(vec![(PartitionId(1), peers[0].clone()); 4]);
    let distributed = StaticResolver::new(
        peers
            .iter()
            .enumerate()
            .map(|(i, p)| (PartitionId(i as u64 + 1), p.clone() as Arc<dyn TablePort>))
            .collect(),
    );
    single.decisions = distributed.decisions.clone();
    let mut original = three_item_req("compete");
    original.items.push(put_action("d"));
    let mut changed = original.clone();
    changed.items[2] = put_action("changed");
    let start = std::sync::Barrier::new(2);
    let (a, b) = std::thread::scope(|scope| {
        let local = scope.spawn(|| {
            start.wait();
            Table2pcCoordinator::execute(&single, &original)
        });
        start.wait();
        let remote = Table2pcCoordinator::execute(&distributed, &changed);
        (local.join().unwrap(), remote)
    });
    let (winner, loser, response, error, other) = match (a, b) {
        (Ok(r), Err(e)) => (&original, &changed, r, e, &distributed),
        (Err(e), Ok(r)) => (&changed, &original, r, e, &single),
        result => panic!("expected exactly one winner: {result:?}"),
    };
    for err in [
        error,
        Table2pcCoordinator::execute(other, loser).unwrap_err(),
    ] {
        assert_eq!(
            contracts::table::TableConflict::of(&err.into_model_error()),
            Some(contracts::table::TableConflict::ClientRequestTokenReused)
        );
    }
    assert_eq!(
        Table2pcCoordinator::execute(other, winner).unwrap(),
        response
    );
    assert_eq!(peers.iter().map(|p| p.snapshot().0).sum::<usize>(), 4);
    assert_eq!(peers.iter().map(|p| p.snapshot().1).sum::<usize>(), 4);
    assert!(peers.iter().all(|p| p.snapshot().3 == 0));
}

#[test]
fn changed_digest_can_advance_only_after_settled_commit_retention() {
    let id = DecisionId::table(TransactId::from_client_token("window"));
    let reservation = |attempt, digest| Reservation {
        id,
        attempt,
        digest: [digest; 32],
        groups: vec![],
        participants: vec![Participant {
            table: TableId(42),
            partition: PartitionId(1),
            action: id.action(attempt, 0),
        }],
    };
    let changed = reservation(2, 2);
    let mut row = DecisionRecord::reserved(reservation(1, 1), 0);
    assert!(!row.can_advance(&changed, u64::MAX));
    for outcome in [Outcome::Abort, Outcome::Commit] {
        row.decision = Some(outcome);
        row.acknowledged.clear();
        assert!(!row.can_advance(&changed, u64::MAX));
        row.record_ack(row.reservation.participants[0], 12).unwrap();
        assert!(!row.can_advance(&changed, 12 + TX_TOKEN_TTL_MS - 1));
        assert_eq!(
            row.can_advance(&changed, 12 + TX_TOKEN_TTL_MS),
            outcome == Outcome::Commit
        );
    }
}
