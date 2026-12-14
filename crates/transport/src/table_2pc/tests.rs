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
    RejectOnce,
    After(Arc<MockParticipant>),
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
    actions: Vec<Arc<TransactWriteAction>>,
    split: bool,
    commit_calls: usize,
    abort_calls: usize,
    prepared: Vec<(DecisionId, TransactId)>,
    held_locks: BTreeSet<(TransactId, PartitionId)>,
}

struct MockParticipant {
    prepare_behavior: PrepareBehavior,
    abort_behavior: AbortBehavior,
    state: Mutex<MockState>,
    prepared: parking_lot::Condvar,
}

impl MockParticipant {
    fn new(prepare_behavior: PrepareBehavior, abort_behavior: AbortBehavior) -> Arc<Self> {
        Arc::new(Self {
            prepare_behavior,
            abort_behavior,
            state: Mutex::new(MockState::default()),
            prepared: parking_lot::Condvar::new(),
        })
    }

    fn snapshot(&self) -> (usize, usize, usize, usize) {
        let st = self.state.lock();
        (
            st.actions.len(),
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
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        assert!(req.client_request_token.is_none());
        Ok(TransactWriteResp {
            committed_at_ms: 42,
        })
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        if let PrepareBehavior::After(peer) = &self.prepare_behavior {
            peer.prepared
                .wait_while(&mut peer.state.lock(), |s| s.actions.is_empty());
        }
        let mut st = self.state.lock();
        st.actions.push(Arc::clone(&req.action));
        self.prepared.notify_all();
        st.prepared.push((req.decision_id, req.tx_id));
        match self.prepare_behavior {
            PrepareBehavior::RejectOnce if st.actions.len() == 1 => {
                Ok(PrepareTransactResp { prepared: false })
            }
            PrepareBehavior::Ok | PrepareBehavior::After(_) | PrepareBehavior::RejectOnce => {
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
        state.commit_calls += 1;
        if state.split {
            return Err(contracts::table::partition_out_of_split_range(
                req.table_id,
                2,
            ));
        }
        state.held_locks.remove(&(req.tx_id, req.partition_id));
        Ok(())
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        let mut st = self.state.lock();
        st.abort_calls += 1;
        match self.abort_behavior {
            AbortBehavior::Ok => {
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
    split: Option<(Arc<MockParticipant>, Arc<MockParticipant>)>,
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
            split: None,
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
        if matches!(
            request,
            DecisionRequest::Decide {
                outcome: Outcome::Commit,
                ..
            }
        ) && let Some((old, promoted)) = &self.split
        {
            assert!(
                matches!(&reply, DecisionReply::Record(r) if r.decision == Some(Outcome::Commit))
            );
            let mut state = old.state.lock();
            assert_eq!(state.commit_calls, 0);
            state.split = true;
            promoted.state.lock().held_locks = std::mem::take(&mut state.held_locks);
        }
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
        let split = self
            .split
            .as_ref()
            .is_some_and(|(old, _)| old.state.lock().split);
        let ports = if self.refresh_count() == 0 && !split {
            &self.ports
        } else {
            self.refreshed.as_ref().unwrap_or(&self.ports)
        };
        assert_eq!(req.items.len(), ports.len());
        Ok(ports
            .iter()
            .enumerate()
            .map(|(index, (pid, port))| ResolvedTxAction {
                group: self
                    .split
                    .as_ref()
                    .map(|_| contracts::replication::ReplicaGroupId([1; 16])),
                index,
                table_id: TableId(42),
                partition_id: *pid,
                participant_key: (42, pid.0),
                port: Arc::clone(port),
            })
            .collect())
    }

    fn delivery_port(
        &self,
        p: Participant,
        group: contracts::replication::ReplicaGroupId,
    ) -> Option<Arc<dyn TablePort>> {
        assert_eq!(self.refresh_count(), 1);
        assert_eq!(p.partition, PartitionId(1));
        assert_eq!(group, contracts::replication::ReplicaGroupId([1; 16]));
        Some(self.split.as_ref()?.1.clone())
    }

    fn refresh_directory(&self, _table_id: TableId) {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
    }
}

fn put_action(pk: &str) -> Arc<TransactWriteAction> {
    let mut item = BTreeMap::new();
    item.insert("pk".to_owned(), AttributeValue::S(pk.to_owned()));
    TransactWriteAction::Put {
        table_id: TableId(42),
        item,
        condition: None,
    }
    .into()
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

thread_local! {
    pub(super) static DIGEST_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
fn digest_is_only_computed_for_reservations() {
    for local in [true, false] {
        for tokenized in [true, false] {
            let mut req = three_item_req("route");
            if !tokenized {
                req.client_request_token = None;
            }
            let peer = MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok);
            let resolver = StaticResolver::new(
                (1..=3)
                    .map(|i| {
                        (
                            PartitionId(if local { 1 } else { i }),
                            peer.clone() as Arc<dyn TablePort>,
                        )
                    })
                    .collect(),
            );
            DIGEST_CALLS.set(0);
            let resp = Table2pcCoordinator::execute(&resolver, &req).unwrap();
            let reserved = tokenized || !local;
            assert_eq!(DIGEST_CALLS.get(), usize::from(reserved));
            assert_eq!(resolver.attempts.lock().len(), usize::from(reserved));
            if !reserved {
                assert_eq!(resp.committed_at_ms, 42);
            }
        }
    }
}

#[test]
fn automatic_refresh_preserves_identity_and_advances_each_action() {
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
        resolver.refreshed = Some(routes);
        let mut req = three_item_req("split");
        req.items.push(put_action("d"));
        if !tokenized {
            req.client_request_token = None;
        }
        DIGEST_CALLS.set(0);
        Table2pcCoordinator::execute(&resolver, &req).unwrap();
        assert_eq!(DIGEST_CALLS.get(), 1);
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
        for (i, peer) in peers.iter().enumerate() {
            let prepared = peer.state.lock().prepared.clone();
            assert_eq!(prepared.last(), Some(&(id, id.action(2, i))));
            if i < 3 {
                assert_eq!(prepared[0], (id, id.action(1, i)));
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
fn changed_digest_can_advance_only_after_terminal_retention() {
    let id = DecisionId::table(TransactId::from_client_token("window"));
    let reservation = |attempt, digest| Reservation {
        commit_before_ms: None,
        id,
        attempt,
        digest: [digest; 32],
        groups: vec![],
        participants: (0..2)
            .map(|i| Participant {
                table: TableId(42),
                partition: PartitionId(i as u64 + 1),
                action: id.action(attempt, i),
            })
            .collect(),
    };
    let same = reservation(2, 1);
    let changed = reservation(2, 2);
    for outcome in [Outcome::Abort, Outcome::Commit] {
        let mut row = DecisionRecord::reserved(reservation(1, 1), 0);
        assert!(!row.can_advance(&changed, u64::MAX));
        row.decision = Some(outcome);
        let first = row.reservation.participants[0];
        let last = row.reservation.participants[1];
        assert!(row.record_ack(first, 1).unwrap());
        assert!(!row.can_advance(&same, u64::MAX));
        assert!(!row.can_advance(&changed, u64::MAX));
        assert!(row.record_ack(last, 12).unwrap());
        assert_eq!(row.can_advance(&same, 12), outcome == Outcome::Abort);
        assert!(!row.record_ack(last, 13).unwrap());
        assert!(!row.can_advance(&changed, 12 + TX_TOKEN_TTL_MS - 1));
        assert!(row.can_advance(&changed, 12 + TX_TOKEN_TTL_MS));
    }
}

#[test]
fn transaction_wire_fixture() {
    use contracts::table::{TableRpcRequest, encode_rpc_request, hash_transact_write_req};
    use model::hex::encode;
    let req = three_item_req("shared");
    let id = DecisionId::table(super::base_tx_for_request(&req).unwrap());
    let prepare = PrepareTransactReq {
        decision_id: id,
        tx_id: id.action(1, 1),
        partition_id: PartitionId(2),
        action: req.items[1].clone(),
    };
    // Captured with the owned DTOs on 097c1d96.
    assert_eq!(
        encode(&hash_transact_write_req(&req).unwrap()),
        "1c7b67d948b3c8f973e94123ecf90904771b6d89c07f01d2affbefadcccace89"
    );
    assert_eq!(
        encode(&id.action(1, 1).0),
        "1ea44d8b093fdd1a2bc3d8fa404b6cd7"
    );
    assert_eq!(
        encode(&id.action(2, 1).0),
        "f619a11714a8459fbcdc963e88a1c0e2"
    );
    assert_eq!(
        encode(&encode_rpc_request(&TableRpcRequest::TransactWrite(req)).unwrap()),
        "474a54423031050801000000067368617265640000000301000000000000002a0000000100000002706b0000000001610001000000000000002a0000000100000002706b0000000001620001000000000000002a0000000100000002706b00000000016300"
    );
    assert_eq!(
        encode(&encode_rpc_request(&TableRpcRequest::PrepareTransact(prepare)).unwrap()),
        "474a5442303105098c126054037ff1cb888598f9d3b3055f7267fc6d3fb45ae6017a0ac3bc3789830718a6fd21a3b7a706e68648687aa7340000000000000000000000000000000000000000000000001ea44d8b093fdd1a2bc3d8fa404b6cd7000000000000000201000000000000002a0000000100000002706b00000000016200"
    );
}

#[test]
fn large_puts_share_allocations_through_reordered_failure_and_retry() {
    const BYTES: usize = 399 * 1024;
    for count in [4, 8, 16] {
        let req = TransactWriteReq {
            client_request_token: Some(format!("large-{count}")),
            items: (0..count)
                .map(|i| {
                    Arc::new(TransactWriteAction::Put {
                        table_id: TableId(42),
                        item: BTreeMap::from([
                            ("pk".into(), AttributeValue::S(i.to_string())),
                            ("blob".into(), AttributeValue::B(vec![i as u8; BYTES])),
                        ]),
                        condition: None,
                    })
                })
                .collect(),
        };
        // Slot zero waits for slot one's rejection. No sleep or latency threshold.
        let rejected = MockParticipant::new(PrepareBehavior::RejectOnce, AbortBehavior::Ok);
        let peers: Vec<_> = (0..count)
            .map(|i| match i {
                0 => MockParticipant::new(
                    PrepareBehavior::After(rejected.clone()),
                    AbortBehavior::Ok,
                ),
                1 => rejected.clone(),
                _ => MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok),
            })
            .collect();
        let resolver = StaticResolver::new(
            peers
                .iter()
                .enumerate()
                .map(|(i, p)| (PartitionId(i as u64 + 1), p.clone() as Arc<dyn TablePort>))
                .collect(),
        );
        let err = Table2pcCoordinator::execute(&resolver, &req).unwrap_err();
        let Tx2pcError::Canceled {
            total_items,
            failures,
        } = err
        else {
            panic!("unexpected prepare error: {err:?}");
        };
        assert_eq!(total_items, count);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].index, 1);
        assert_eq!(
            failures[0].kind,
            super::Tx2pcCancelKind::ConditionalCheckFailed
        );
        assert!(peers.iter().all(|p| p.snapshot() == (1, 0, 1, 0)));

        Table2pcCoordinator::execute(&resolver, &req).unwrap();
        // A fresh call replays the settled abort before reserving the successor.
        assert_eq!(*resolver.attempts.lock(), [1, 1, 2]);
        // Keep both attempts live, so allocator reuse cannot hide a payload copy.
        let mut buffers = BTreeMap::new();
        for (i, peer) in peers.iter().enumerate() {
            assert_eq!(peer.snapshot(), (2, 1, 1, 0));
            let state = peer.state.lock();
            let id = state.prepared[0].0;
            assert_eq!(
                state.prepared,
                [(id, id.action(1, i)), (id, id.action(2, i))]
            );
            for action in state.actions.iter().chain([&req.items[i]]) {
                assert!(Arc::ptr_eq(action, &req.items[i]));
                let TransactWriteAction::Put { item, .. } = action.as_ref() else {
                    unreachable!()
                };
                let AttributeValue::B(blob) = &item["blob"] else {
                    unreachable!()
                };
                buffers.insert(blob.as_ptr(), blob.len());
            }
        }
        assert_eq!(buffers.len(), count);
        assert_eq!(buffers.values().sum::<usize>(), count * BYTES);
    }
}

#[test]
fn streaming_digest_matches_buffered_wire_at_boundaries() -> Result<()> {
    use contracts::table::{
        KeyScalar, MAX_REQ_TOKEN_BYTES, MAX_TRANSACT_WRITE_ITEMS, MAX_WIRE_FRAME_BYTES, TableKey,
        encode_transact_action_into, hash_transact_write_req,
    };
    use model::binary::{BinaryWriter, Endian, Magic};

    let delete = Arc::new(TransactWriteAction::Delete {
        table_id: TableId(42),
        key: TableKey {
            pk: KeyScalar::String("delete".into()),
            sk: None,
        },
        condition: None,
    });
    for count in [0, 1, 2, MAX_TRANSACT_WRITE_ITEMS] {
        let mut items = vec![delete.clone(); count];
        if let Some(first) = items.first_mut() {
            *first = put_action(&"a".repeat(399 * 1024));
        }
        for token in [
            None,
            Some("x".into()),
            Some("é".repeat(MAX_REQ_TOKEN_BYTES / 2)),
        ] {
            let req = TransactWriteReq {
                items: items.clone(),
                client_request_token: token,
            };
            // Frozen pre-streaming layout, including the per-action frame lengths.
            let mut wire = BinaryWriter::new();
            wire.write_bytes(&Magic::TableTxReqHash.as_6());
            wire.write_opt_str_u16(
                req.client_request_token.as_deref(),
                MAX_REQ_TOKEN_BYTES,
                "client_request_token",
                Endian::Big,
            )?;
            wire.write_len_u32(
                count,
                MAX_TRANSACT_WRITE_ITEMS,
                "transact_write_items",
                Endian::Big,
            )?;
            for action in &req.items {
                let mut frame = Vec::new();
                encode_transact_action_into(action, &mut frame)?;
                wire.write_bytes_u32(
                    &frame,
                    MAX_WIRE_FRAME_BYTES,
                    "transact_write_action",
                    Endian::Big,
                )?;
            }
            assert_eq!(
                hash_transact_write_req(&req)?,
                model::ChunkId::from_bytes(wire.as_bytes()).0
            );
        }
    }
    let mut invalid = three_item_req(&"x".repeat(MAX_REQ_TOKEN_BYTES + 1));
    assert!(hash_transact_write_req(&invalid).is_err());
    invalid.client_request_token = None;
    invalid.items.resize(MAX_TRANSACT_WRITE_ITEMS + 1, delete);
    assert!(hash_transact_write_req(&invalid).is_err());
    Ok(())
}

#[test]
fn split_after_decision_delivers_to_promoted_source_once() {
    for lose_reply in [false, true] {
        check_split_delivery(lose_reply);
    }
}

fn check_split_delivery(lose_reply: bool) {
    let peer = || MockParticipant::new(PrepareBehavior::Ok, AbortBehavior::Ok);
    let old = peer();
    let promoted = peer();
    let upper = peer();
    let siblings = [peer(), peer(), peer()];
    let mut routes: Routes = vec![(PartitionId(1), old.clone())];
    for (i, sibling) in siblings.iter().enumerate() {
        routes.push((PartitionId(i as u64 + 2), sibling.clone()));
    }
    let mut resolver = StaticResolver::new(routes.clone());
    resolver.split = Some((old.clone(), promoted.clone()));
    // The key now maps to the new upper partition. Its prepared action
    // remains on the original partition, under a new primary.
    routes[0] = (PartitionId(5), upper.clone());
    resolver.refreshed = Some(routes);
    let mut req = three_item_req("post-decision-split");
    req.items.push(put_action("d"));
    if lose_reply {
        resolver.lose_decision_reply.store(true, Ordering::SeqCst);
        assert!(matches!(
            Table2pcCoordinator::execute(&resolver, &req),
            Err(Tx2pcError::OutcomeUnknown(_))
        ));
        assert_eq!(promoted.snapshot(), (0, 0, 0, 1));
    }
    let first = Table2pcCoordinator::execute(&resolver, &req).unwrap();
    let replay = Table2pcCoordinator::execute(&resolver, &req).unwrap();
    assert_eq!(first.committed_at_ms, replay.committed_at_ms);
    assert_eq!(resolver.refresh_count(), 1);
    assert_eq!(old.snapshot(), (1, usize::from(!lose_reply), 0, 0));
    assert_eq!(promoted.snapshot(), (0, 1, 0, 0));
    assert_eq!(upper.snapshot(), (0, 0, 0, 0));
    for sibling in siblings {
        assert_eq!(sibling.snapshot(), (1, 1, 0, 0));
    }
    let (id, action) = old.state.lock().prepared[0];
    let DecisionReply::Record(record) = resolver.decision(&DecisionRequest::Lookup(id)).unwrap()
    else {
        panic!("missing decision")
    };
    assert_eq!(record.decision, Some(Outcome::Commit));
    assert_eq!(record.reservation.attempt, 1);
    assert!(record.settled());
    assert!(record.acknowledged.contains(&Participant {
        table: TableId(42),
        partition: PartitionId(1),
        action
    }));
}
