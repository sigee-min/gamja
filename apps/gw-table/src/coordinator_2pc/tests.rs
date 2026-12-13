#![allow(clippy::disallowed_types)]
use super::*;
use crate::{
    error::DynamoErrorCode,
    test_support::{
        ConcurrencyProbe, MapCluster, TestTablePort, impl_table_port, make_schema, pk_item,
        split_dir,
    },
};
use contracts::table::{
    AbortTransactReq, AttributeValue, CommitTransactReq, ConditionCheck, ConditionExpr, Item,
    KeyScalar, PartitionId, PrepareTransactReq, PrepareTransactResp, TableConflict, TableId,
    TableKey, TransactId, TransactWriteAction, hash_transact_write_req,
};
use model::{Error as ModelError, Result};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{
        Barrier, Condvar, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use transport::table_2pc::base_tx_for_request;

#[derive(Clone)]
enum PrepareFault {
    ReturnFalse,
    Conflict(TableConflict),
    Timeout(String),
    Io(String),
    InvalidArg(&'static str),
    PartitionEpochMismatch,
    Panic(&'static str),
    /// The prepare applies (record + row lock) but its reply is lost.
    AppliedThenLost(String),
    /// The prepare applies (record + row lock) and then the worker panics.
    AppliedThenPanic(&'static str),
}

#[derive(Clone)]
enum PhaseFault {
    Timeout(String),
    Io(String),
    NotFound,
    Panic(&'static str),
}

struct Gate {
    state: Mutex<(bool, bool)>,
    cv: Condvar,
}

impl Gate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((false, false)),
            cv: Condvar::new(),
        })
    }

    fn arrive_and_wait(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.0 = true;
        self.cv.notify_all();
        while !guard.1 {
            guard = self.cv.wait(guard).unwrap();
        }
    }

    fn wait_arrived(&self) {
        let mut guard = self.state.lock().unwrap();
        while !guard.0 {
            guard = self.cv.wait(guard).unwrap();
        }
    }

    fn release(&self) {
        let mut guard = self.state.lock().unwrap();
        guard.1 = true;
        self.cv.notify_all();
    }
}

#[derive(Default)]
struct Partition2pcState {
    committed: BTreeMap<String, Item>,
    committed_txs: BTreeSet<(TransactId, PartitionId)>,
    tx_tokens: BTreeMap<String, ([u8; 32], u64)>,
    prepared: BTreeMap<(TransactId, PartitionId), TransactWriteAction>,
    row_locks: BTreeMap<String, TransactId>,
    tx_calls: usize,
    prepare_calls: usize,
    commit_calls: usize,
    abort_calls: usize,
    prepare_faults: BTreeMap<String, VecDeque<PrepareFault>>,
    commit_faults: VecDeque<PhaseFault>,
    abort_faults: VecDeque<PhaseFault>,
    prepare_barrier: Option<Arc<Barrier>>,
    prepare_gate: Option<Arc<Gate>>,
    commit_gate: Option<Arc<Gate>>,
}

struct Faultable2pcPort {
    st: Mutex<Partition2pcState>,
    prep_probe: Option<Arc<ConcurrencyProbe>>,
    commit_probe: Option<Arc<ConcurrencyProbe>>,
    abort_probe: Option<Arc<ConcurrencyProbe>>,
}

impl Faultable2pcPort {
    fn new(
        prep_probe: Option<Arc<ConcurrencyProbe>>,
        commit_probe: Option<Arc<ConcurrencyProbe>>,
        abort_probe: Option<Arc<ConcurrencyProbe>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            st: Mutex::default(),
            prep_probe,
            commit_probe,
            abort_probe,
        })
    }

    fn queue_prepare_fault(&self, pk: &str, fault: PrepareFault) {
        self.st
            .lock()
            .unwrap()
            .prepare_faults
            .entry(pk.to_owned())
            .or_default()
            .push_back(fault);
    }

    fn queue_commit_fault(&self, fault: PhaseFault) {
        self.st.lock().unwrap().commit_faults.push_back(fault);
    }

    fn queue_abort_fault(&self, fault: PhaseFault) {
        self.st.lock().unwrap().abort_faults.push_back(fault);
    }

    fn set_prepare_barrier(&self, barrier: Arc<Barrier>) {
        self.st.lock().unwrap().prepare_barrier = Some(barrier);
    }

    fn set_prepare_gate(&self, gate: Option<Arc<Gate>>) {
        self.st.lock().unwrap().prepare_gate = gate;
    }

    fn set_commit_gate(&self, gate: Option<Arc<Gate>>) {
        self.st.lock().unwrap().commit_gate = gate;
    }

    fn snapshot_counts(&self) -> (usize, usize, usize) {
        let g = self.st.lock().unwrap();
        (g.prepare_calls, g.commit_calls, g.abort_calls)
    }
}

fn action_pk(action: &TransactWriteAction) -> String {
    match action {
        TransactWriteAction::Put { item, .. } => match item.get("pk") {
            Some(AttributeValue::S(s)) => s.clone(),
            _ => String::new(),
        },
        TransactWriteAction::ConditionCheck { key, .. }
        | TransactWriteAction::Update { key, .. }
        | TransactWriteAction::Delete { key, .. } => match &key.pk {
            KeyScalar::String(s) => s.clone(),
            _ => String::new(),
        },
    }
}

fn apply_action(committed: &mut BTreeMap<String, Item>, action: &TransactWriteAction) {
    match action {
        TransactWriteAction::Put { item, .. } => {
            if let Some(AttributeValue::S(pk)) = item.get("pk") {
                committed.insert(pk.clone(), item.clone());
            }
        }
        TransactWriteAction::Delete { key, .. } => {
            if let KeyScalar::String(pk) = &key.pk {
                committed.remove(pk);
            }
        }
        TransactWriteAction::ConditionCheck { .. } | TransactWriteAction::Update { .. } => {}
    }
}

impl TestTablePort for Faultable2pcPort {
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let digest = hash_transact_write_req(req)?;
        let mut g = self.st.lock().unwrap();
        g.tx_calls += 1;
        if let Some(token) = &req.client_request_token
            && let Some(&(prev_digest, prev_ts)) = g.tx_tokens.get(token)
        {
            if prev_digest != digest {
                return Err(TableConflict::ClientRequestTokenReused.into());
            }
            return Ok(TransactWriteResp {
                committed_at_ms: prev_ts,
            });
        }
        for action in &req.items {
            let pk = action_pk(action);
            if g.row_locks.contains_key(&pk) {
                return Err(TableConflict::ItemLocked.into());
            }
        }
        for action in &req.items {
            apply_action(&mut g.committed, action);
        }
        let ts = model::time::now_ms().max(1);
        if let Some(token) = &req.client_request_token {
            g.tx_tokens.insert(token.clone(), (digest, ts));
        }
        Ok(TransactWriteResp {
            committed_at_ms: ts,
        })
    }

    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        if let Some(probe) = &self.prep_probe {
            probe.enter_and_wait();
        }
        let (barrier, gate) = {
            let g = self.st.lock().unwrap();
            (g.prepare_barrier.clone(), g.prepare_gate.clone())
        };
        if let Some(barrier) = barrier {
            barrier.wait();
        }

        let pk = action_pk(&req.action);
        let injected = {
            let mut g = self.st.lock().unwrap();
            g.prepare_calls += 1;
            g.prepare_faults.get_mut(&pk).and_then(VecDeque::pop_front)
        };
        let mut lost_reply = None;
        let mut panic_after_apply = None;
        if let Some(fault) = injected {
            match fault {
                PrepareFault::AppliedThenLost(msg) => lost_reply = Some(msg),
                PrepareFault::AppliedThenPanic(msg) => panic_after_apply = Some(msg),
                PrepareFault::ReturnFalse => return Ok(PrepareTransactResp { prepared: false }),
                PrepareFault::Conflict(conflict) => return Err(conflict.into()),
                PrepareFault::Timeout(msg) => return Err(ModelError::OutcomeUnknown(msg.into())),
                PrepareFault::Io(msg) => return Err(ModelError::Io(std::io::Error::other(msg))),
                PrepareFault::InvalidArg(msg) => {
                    return Err(ModelError::InvalidArgument(msg.into()));
                }
                PrepareFault::PartitionEpochMismatch => {
                    return Err(ModelError::Conflict(
                        contracts::table::PARTITION_OUT_OF_SPLIT_RANGE.into(),
                    ));
                }
                PrepareFault::Panic(msg) => panic!("{msg}"),
            }
        }

        {
            let mut g = self.st.lock().unwrap();
            if g.committed_txs.contains(&(req.tx_id, req.partition_id)) {
                return Ok(PrepareTransactResp { prepared: true });
            }
            if g.row_locks
                .get(&pk)
                .is_some_and(|holder| *holder != req.tx_id)
            {
                return Err(TableConflict::ItemLocked.into());
            }
            g.row_locks.insert(pk, req.tx_id);
            g.prepared
                .insert((req.tx_id, req.partition_id), req.action.clone());
        }
        if let Some(msg) = panic_after_apply {
            panic!("{msg}");
        }
        if let Some(msg) = lost_reply {
            return Err(ModelError::OutcomeUnknown(msg.into()));
        }

        if let Some(gate) = gate {
            gate.arrive_and_wait();
        }
        Ok(PrepareTransactResp { prepared: true })
    }

    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        if let Some(probe) = &self.commit_probe {
            probe.enter_and_wait();
        }
        let gate = self.st.lock().unwrap().commit_gate.clone();
        if let Some(gate) = gate {
            gate.arrive_and_wait();
        }

        let injected = {
            let mut g = self.st.lock().unwrap();
            g.commit_calls += 1;
            g.commit_faults.pop_front()
        };
        if let Some(fault) = injected {
            match fault {
                PhaseFault::Timeout(msg) => return Err(ModelError::OutcomeUnknown(msg.into())),
                PhaseFault::Io(msg) => return Err(ModelError::Io(std::io::Error::other(msg))),
                PhaseFault::NotFound => return Err(ModelError::NotFound),
                PhaseFault::Panic(msg) => panic!("{msg}"),
            }
        }
        let mut g = self.st.lock().unwrap();
        if g.committed_txs.contains(&(req.tx_id, req.partition_id)) {
            return Ok(());
        }
        let action = g
            .prepared
            .remove(&(req.tx_id, req.partition_id))
            .ok_or(ModelError::NotFound)?;
        let pk = action_pk(&action);
        if g.row_locks.get(&pk) == Some(&req.tx_id) {
            g.row_locks.remove(&pk);
        }
        g.committed_txs.insert((req.tx_id, req.partition_id));
        apply_action(&mut g.committed, &action);
        Ok(())
    }

    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        if let Some(probe) = &self.abort_probe {
            probe.enter_and_wait();
        }
        let injected = {
            let mut g = self.st.lock().unwrap();
            g.abort_calls += 1;
            g.abort_faults.pop_front()
        };
        if let Some(fault) = injected {
            match fault {
                PhaseFault::Timeout(msg) => return Err(ModelError::OutcomeUnknown(msg.into())),
                PhaseFault::Io(msg) => return Err(ModelError::Io(std::io::Error::other(msg))),
                PhaseFault::NotFound => return Err(ModelError::NotFound),
                PhaseFault::Panic(msg) => panic!("{msg}"),
            }
        }
        let mut g = self.st.lock().unwrap();
        if let Some(action) = g.prepared.remove(&(req.tx_id, req.partition_id)) {
            let pk = action_pk(&action);
            if g.row_locks.get(&pk) == Some(&req.tx_id) {
                g.row_locks.remove(&pk);
            }
        }
        Ok(())
    }
}
impl_table_port!(Faultable2pcPort);

fn cluster_3p(
    prep_probe: Option<Arc<ConcurrencyProbe>>,
    commit_probe: Option<Arc<ConcurrencyProbe>>,
    abort_probe: Option<Arc<ConcurrencyProbe>>,
) -> Arc<MapCluster<Faultable2pcPort>> {
    let schema = make_schema(77, "tx_tbl", false, 0, 0);
    let dir = split_dir(schema.id, 1, &["g", "p"]);
    let ports = [1, 2, 3]
        .into_iter()
        .map(|i| {
            (
                PartitionId(i),
                Faultable2pcPort::new(
                    prep_probe.clone(),
                    commit_probe.clone(),
                    abort_probe.clone(),
                ),
            )
        })
        .collect();
    MapCluster::with_ports(Some(schema), Some(dir), ports)
}

fn put_action(pk: &str) -> TransactWriteAction {
    TransactWriteAction::Put {
        table_id: TableId(77),
        item: pk_item(pk, None),
        condition: None,
    }
}

fn put_action_val(pk: &str, val: &str) -> TransactWriteAction {
    let mut item = pk_item(pk, None);
    item.insert("v".into(), AttributeValue::S(val.into()));
    TransactWriteAction::Put {
        table_id: TableId(77),
        item,
        condition: None,
    }
}

fn condition_check_action(pk: &str) -> TransactWriteAction {
    TransactWriteAction::ConditionCheck {
        table_id: TableId(77),
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        },
        condition: ConditionExpr {
            expression: "attribute_exists(pk)".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        },
    }
}

fn assert_all_partitions_clean(cluster: &MapCluster<Faultable2pcPort>, expect_committed: usize) {
    let mut total_committed = 0usize;
    for pid in [PartitionId(1), PartitionId(2), PartitionId(3)] {
        let port = cluster.port(pid);
        let st = port.st.lock().unwrap();
        assert!(
            st.prepared.is_empty(),
            "partition {pid:?} leaked prepared entries: {}",
            st.prepared.len()
        );
        assert!(
            st.row_locks.is_empty(),
            "partition {pid:?} leaked row locks: {:?}",
            st.row_locks
        );
        total_committed += st.committed.len();
    }
    assert_eq!(total_committed, expect_committed);
}

#[test]
fn multi_partition_2pc_parallel_commit_idempotency_abort_and_ordered_reasons() {
    let (pp, cp) = (
        Arc::new(ConcurrencyProbe::new(3)),
        Arc::new(ConcurrencyProbe::new(3)),
    );
    let cluster = cluster_3p(Some(pp.clone()), Some(cp.clone()), None);
    let coord = Arc::new(TransactCoordinator::new(cluster.clone()));
    let req = TransactWriteReq {
        client_request_token: Some("parallel-tok".into()),
        items: ["alpha", "mike", "zeta"]
            .into_iter()
            .map(put_action)
            .collect(),
    };
    let first = coord.execute(&req).unwrap();
    assert!(first.committed_at_ms > 0);
    assert_eq!((pp.peak(), cp.peak()), (3, 3));
    assert_all_partitions_clean(&cluster, 3);

    let hits = AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            let (cl, r, h) = (Arc::clone(&cluster), &req, &hits);
            s.spawn(move || {
                let replica = TransactCoordinator::new(cl);
                assert!(replica.execute(r).unwrap().committed_at_ms > 0);
                h.fetch_add(1, Ordering::Relaxed);
            });
        }
    });
    assert_eq!(hits.load(Ordering::Relaxed), 4);
    assert_all_partitions_clean(&cluster, 3);

    // Parallel abort + index-ordered cancellation reasons using deterministic barrier.
    let ap = Arc::new(ConcurrencyProbe::new(2));
    let cl = cluster_3p(None, None, Some(ap.clone()));
    let prep_barrier = Arc::new(Barrier::new(3));
    for pid in [PartitionId(1), PartitionId(2), PartitionId(3)] {
        cl.port(pid).set_prepare_barrier(Arc::clone(&prep_barrier));
    }
    cl.port(PartitionId(1)).queue_prepare_fault(
        "alpha",
        PrepareFault::Conflict(TableConflict::Condition(ConditionCheck::TxPut)),
    );

    let err = TransactCoordinator::new(cl.clone())
        .execute(&TransactWriteReq {
            client_request_token: None,
            items: ["alpha", "mike", "zeta"]
                .into_iter()
                .map(put_action)
                .collect(),
        })
        .unwrap_err();
    assert_eq!(
        (err.code, ap.peak()),
        (DynamoErrorCode::TransactionCanceledException, 2)
    );
    assert_eq!(
        err.cancellation_reasons
            .iter()
            .map(|r| r.code.as_str())
            .collect::<Vec<_>>(),
        vec!["ConditionalCheckFailed", "None", "None"]
    );
    assert_all_partitions_clean(&cl, 0);
    for pid in [PartitionId(2), PartitionId(3)] {
        assert_eq!(cl.port(pid).snapshot_counts().2, 1);
    }

    let cl2 = cluster_3p(None, None, None);
    cl2.port(PartitionId(1))
        .queue_prepare_fault("alpha", PrepareFault::Conflict(TableConflict::ItemLocked));
    cl2.port(PartitionId(3)).queue_prepare_fault(
        "zeta",
        PrepareFault::Conflict(TableConflict::Condition(ConditionCheck::TxPut)),
    );
    let err2 = TransactCoordinator::new(cl2.clone())
        .execute(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                condition_check_action("alpha"),
                put_action("mike"),
                put_action("zeta"),
            ],
        })
        .unwrap_err();
    assert_eq!(
        err2.cancellation_reasons
            .iter()
            .map(|r| r.code.as_str())
            .collect::<Vec<_>>(),
        vec!["TransactionConflict", "None", "ConditionalCheckFailed"]
    );
    assert_eq!(cl2.port(PartitionId(2)).snapshot_counts().2, 1);
    assert_all_partitions_clean(&cl2, 0);
}

#[test]
fn coordinator_crash_and_transport_failure_between_prepare_and_commit_never_caches_token() {
    let cases = [
        (
            "timeout",
            PhaseFault::Timeout("commit RPC timed out after prepare".into()),
            DynamoErrorCode::InternalServerError,
        ),
        (
            "io-reset",
            PhaseFault::Io("connection reset before commit ack".into()),
            DynamoErrorCode::InternalServerError,
        ),
        // Other participants already committed: a definite-looking 4xx would hide a partial
        // commit, so every commit-phase failure is reported as an unknown outcome.
        (
            "participant-lost-prepared",
            PhaseFault::NotFound,
            DynamoErrorCode::InternalServerError,
        ),
        (
            "commit-worker-panic",
            PhaseFault::Panic("simulated coordinator commit worker crash"),
            DynamoErrorCode::InternalServerError,
        ),
    ];

    for (label, fault, expected_code) in cases {
        let pp = Arc::new(ConcurrencyProbe::new(3));
        let cluster = cluster_3p(Some(pp.clone()), None, None);
        let repeat = match &fault {
            PhaseFault::Timeout(_) | PhaseFault::Io(_) => 4,
            PhaseFault::NotFound | PhaseFault::Panic(_) => 1,
        };
        for _ in 0..repeat {
            cluster
                .port(PartitionId(2))
                .queue_commit_fault(fault.clone());
        }

        let coord = TransactCoordinator::new(cluster.clone());
        let req = TransactWriteReq {
            client_request_token: Some(format!("tok-crash-{label}")),
            items: [
                put_action_val("alpha", "v1"),
                put_action_val("mike", "v1"),
                put_action_val("zeta", "v1"),
            ]
            .into(),
        };

        let err = coord.execute(&req).unwrap_err();
        assert_eq!(err.code, expected_code, "case={label}");
        assert_eq!(pp.peak(), 3, "all 3 partitions must have prepared: {label}");
        assert_eq!(
            cluster
                .port(PartitionId(2))
                .st
                .lock()
                .unwrap()
                .committed
                .len(),
            0,
            "failed commit partition must not mark item committed: {label}"
        );
        // Partition 2 still holds its uncommitted prepared lock until participant recovery expires it.
        assert_eq!(
            cluster
                .port(PartitionId(2))
                .st
                .lock()
                .unwrap()
                .row_locks
                .len(),
            1,
            "uncommitted prepared lock remains until abort/expiry: {label}"
        );

        // Recovery redelivers the durable commit without preparing a second time.
        let recovered = coord.execute(&req).unwrap();
        assert_all_partitions_clean(&cluster, 3);
        for (pid, pk) in [
            (PartitionId(1), "alpha"),
            (PartitionId(2), "mike"),
            (PartitionId(3), "zeta"),
        ] {
            assert_eq!(
                cluster.port(pid).st.lock().unwrap().committed[pk].get("v"),
                Some(&AttributeValue::S("v1".into())),
                "recovered value mismatch for {label}/{pk}"
            );
        }

        // Replay from a fresh stateless coordinator converges idempotently via durable participant
        // `committed_txs` (`2pc_done`) without duplicating mutations or leaking row locks.
        let replica = TransactCoordinator::new(cluster.clone());
        let replayed = replica.execute(&req).unwrap();
        assert!(recovered.committed_at_ms > 0 && replayed.committed_at_ms > 0);
        assert_all_partitions_clean(&cluster, 3);
        for (pid, pk) in [
            (PartitionId(1), "alpha"),
            (PartitionId(2), "mike"),
            (PartitionId(3), "zeta"),
        ] {
            assert_eq!(
                cluster.port(pid).st.lock().unwrap().committed[pk].get("v"),
                Some(&AttributeValue::S("v1".into())),
                "idempotent replay must preserve committed value for {label}/{pk}"
            );
        }
    }
}

#[test]
fn participant_prepare_failure_matrix_enforces_zero_partial_commit_and_full_rollback() {
    let cases = [
        (
            "prepare-returned-false",
            PrepareFault::ReturnFalse,
            DynamoErrorCode::TransactionCanceledException,
            Some("ConditionalCheckFailed"),
        ),
        (
            "condition-conflict",
            PrepareFault::Conflict(TableConflict::Condition(ConditionCheck::TxConditionCheck)),
            DynamoErrorCode::TransactionCanceledException,
            Some("ConditionalCheckFailed"),
        ),
        (
            "row-locked-conflict",
            PrepareFault::Conflict(TableConflict::TxIdPreparedWithDifferentAction),
            DynamoErrorCode::TransactionCanceledException,
            Some("TransactionConflict"),
        ),
        (
            "prepare-timeout",
            PrepareFault::Timeout("participant prepare RPC timeout".into()),
            DynamoErrorCode::TransactionCanceledException,
            Some("TransactionConflict"),
        ),
        (
            "prepare-io-error",
            PrepareFault::Io("broken pipe during prepare".into()),
            DynamoErrorCode::TransactionCanceledException,
            Some("TransactionConflict"),
        ),
        (
            "prepare-validation",
            PrepareFault::InvalidArg("malformed update expression"),
            DynamoErrorCode::TransactionCanceledException,
            Some("ValidationError"),
        ),
        (
            "prepare-worker-panic",
            PrepareFault::Panic("simulated participant worker panic"),
            DynamoErrorCode::InternalServerError,
            None,
        ),
    ];

    for (label, fault, expected_code, expected_reason) in cases {
        let cluster = cluster_3p(None, None, None);
        let barrier = Arc::new(Barrier::new(3));
        for pid in [PartitionId(1), PartitionId(2), PartitionId(3)] {
            cluster.port(pid).set_prepare_barrier(Arc::clone(&barrier));
        }
        cluster
            .port(PartitionId(2))
            .queue_prepare_fault("mike", fault);

        let coord = TransactCoordinator::new(cluster.clone());
        let req = TransactWriteReq {
            client_request_token: Some(format!("tok-prep-{label}")),
            items: [
                put_action_val("alpha", "atomic"),
                put_action_val("mike", "atomic"),
                put_action_val("zeta", "atomic"),
            ]
            .into(),
        };

        let err = coord.execute(&req).unwrap_err();
        assert_eq!(err.code, expected_code, "case={label}");
        if let Some(reason) = expected_reason {
            assert_eq!(
                err.cancellation_reasons
                    .iter()
                    .map(|r| r.code.as_str())
                    .collect::<Vec<_>>(),
                vec!["None", reason, "None"],
                "case={label}"
            );
        }

        // Zero partial commits, zero commit calls, all prepared peers aborted, zero leaked locks.
        assert_all_partitions_clean(&cluster, 0);
        for pid in [PartitionId(1), PartitionId(2), PartitionId(3)] {
            let (prep, commit, abort) = cluster.port(pid).snapshot_counts();
            assert_eq!(prep, 1, "case={label} pid={pid:?}");
            assert_eq!(
                commit, 0,
                "commit must never run on prepare failure: {label}"
            );
            assert_eq!(abort, 1, "every participant receives the terminal fence");
        }

        // Because the token was NOT cached on prepare failure, retrying the exact request now
        // (with no queued faults) succeeds cleanly across all 3 partitions.
        let ok = coord.execute(&req).unwrap();
        assert!(ok.committed_at_ms > 0);
        assert_all_partitions_clean(&cluster, 3);
    }
}

#[test]
fn abort_transport_failure_still_rolls_back_healthy_participants() {
    let cluster = cluster_3p(None, None, None);
    let barrier = Arc::new(Barrier::new(3));
    for pid in [PartitionId(1), PartitionId(2), PartitionId(3)] {
        cluster.port(pid).set_prepare_barrier(Arc::clone(&barrier));
    }
    cluster.port(PartitionId(3)).queue_prepare_fault(
        "zeta",
        PrepareFault::Timeout("prepare timeout on p3".into()),
    );
    cluster
        .port(PartitionId(1))
        .queue_abort_fault(PhaseFault::Io("network drop during abort on p1".into()));

    let coord = TransactCoordinator::new(cluster.clone());
    let err = coord
        .execute(&TransactWriteReq {
            client_request_token: Some("tok-abort-fault".into()),
            items: ["alpha", "mike", "zeta"]
                .into_iter()
                .map(put_action)
                .collect(),
        })
        .unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::InternalServerError);
    assert!(err.cancellation_reasons.is_empty());

    // Partition 1's abort failed with an I/O error before applying, so its prepared lock persists.
    {
        let p1 = cluster.port(PartitionId(1));
        let st = p1.st.lock().unwrap();
        assert_eq!((st.commit_calls, st.abort_calls), (0, 1));
        assert!(
            !st.prepared.is_empty() && !st.row_locks.is_empty(),
            "failed abort on prepared participant p1 must leave its residual lock observable"
        );
    }
    // Partition 2 is healthy and MUST still be aborted and have its lock released despite p1 abort I/O failure.
    {
        let p2 = cluster.port(PartitionId(2));
        let st = p2.st.lock().unwrap();
        assert_eq!((st.commit_calls, st.abort_calls), (0, 1));
        assert!(st.prepared.is_empty() && st.row_locks.is_empty() && st.committed.is_empty());
    }
    // Zero commits across the entire cluster.
    for pid in [PartitionId(1), PartitionId(2), PartitionId(3)] {
        let port = cluster.port(pid);
        let st = port.st.lock().unwrap();
        assert_eq!(st.commit_calls, 0);
        assert!(st.committed.is_empty());
    }
}

#[test]
fn partition_moved_aborts_prepared_releases_locks_refreshes_and_retries() {
    // 1. Single retry succeeds after directory refresh.
    let cluster = cluster_3p(None, None, None);
    let p4 = Faultable2pcPort::new(None, None, None);
    cluster
        .ports
        .lock()
        .unwrap()
        .insert(PartitionId(4), p4.clone());
    // Refreshed epoch 2 directory splits at ["g", "k", "p"] so "mike" routes to Partition 3 and "zeta" to Partition 4.
    *cluster.refreshed_dir.lock().unwrap() =
        Some(Arc::new(split_dir(TableId(77), 2, &["g", "k", "p"])));

    cluster
        .port(PartitionId(2))
        .queue_prepare_fault("mike", PrepareFault::PartitionEpochMismatch);

    let coord = TransactCoordinator::new(cluster.clone());
    let req = TransactWriteReq {
        client_request_token: Some("tok-split-retry".into()),
        items: [
            put_action_val("alpha", "after-split"),
            put_action_val("mike", "after-split"),
            put_action_val("zeta", "after-split"),
        ]
        .into(),
    };
    coord.execute(&req).unwrap();

    // Directory must have advanced to epoch 2.
    assert_eq!(cluster.directory(TableId(77)).unwrap().epoch, 2);
    // Partition 1 & 3 prepared on attempt 1, were aborted on PartitionMoved, releasing all locks!
    assert_eq!(cluster.port(PartitionId(1)).snapshot_counts().2, 1);
    assert_eq!(cluster.port(PartitionId(3)).snapshot_counts().2, 1);
    // All 4 partitions have zero leaked prepared entries or row locks; 3 total items committed.
    let mut committed_keys = Vec::new();
    for pid in [
        PartitionId(1),
        PartitionId(2),
        PartitionId(3),
        PartitionId(4),
    ] {
        let port = cluster.port(pid);
        let st = port.st.lock().unwrap();
        assert!(st.prepared.is_empty() && st.row_locks.is_empty());
        committed_keys.extend(st.committed.keys().cloned());
    }
    committed_keys.sort();
    assert_eq!(committed_keys, vec!["alpha", "mike", "zeta"]);

    // 2. Persistent PartitionMoved across both attempts fails closed with zero commits and zero leaked locks.
    let cl_double = cluster_3p(None, None, None);
    cl_double
        .port(PartitionId(2))
        .queue_prepare_fault("mike", PrepareFault::PartitionEpochMismatch);
    cl_double
        .port(PartitionId(2))
        .queue_prepare_fault("mike", PrepareFault::PartitionEpochMismatch);
    let err = TransactCoordinator::new(cl_double.clone())
        .execute(&req)
        .unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::TransactionCanceledException);
    assert_eq!(err.cancellation_reasons[0].code, "TransactionConflict");
    assert_all_partitions_clean(&cl_double, 0);
    // Both attempt 1 and attempt 2 aborted prepared peers (p1 and p3).
    assert_eq!(cl_double.port(PartitionId(1)).snapshot_counts().2, 2);
    assert_eq!(cl_double.port(PartitionId(3)).snapshot_counts().2, 2);
}

#[test]
fn idempotency_key_replay_under_duplicate_and_out_of_order_retries() {
    let cluster = cluster_3p(None, None, None);
    let coord = Arc::new(TransactCoordinator::new(cluster.clone()));

    let req_t1 = TransactWriteReq {
        client_request_token: Some("idem-t1".into()),
        items: [
            put_action_val("alpha", "t1"),
            put_action_val("mike", "t1"),
            put_action_val("zeta", "t1"),
        ]
        .into(),
    };
    let req_t2 = TransactWriteReq {
        client_request_token: Some("idem-t2".into()),
        items: [
            put_action_val("beta", "t2"),
            put_action_val("november", "t2"),
        ]
        .into(),
    };
    let req_t3 = TransactWriteReq {
        client_request_token: Some("idem-t3".into()),
        items: [
            put_action_val("charlie", "t3"),
            put_action_val("oscar", "t3"),
        ]
        .into(),
    };

    // T1 commits first.
    let r1 = coord.execute(&req_t1).unwrap();
    assert!(r1.committed_at_ms > 0);
    // T3 fails on attempt 1 (transient prepare timeout), so T3 is NOT committed.
    cluster
        .port(PartitionId(2))
        .queue_prepare_fault("oscar", PrepareFault::Timeout("transient timeout".into()));
    assert_eq!(
        coord.execute(&req_t3).unwrap_err().code,
        DynamoErrorCode::TransactionCanceledException
    );
    // T2 commits out-of-order while T3 is still retrying.
    let r2 = coord.execute(&req_t2).unwrap();
    assert!(r2.committed_at_ms > 0);
    // Out-of-order replay of T1 and T2 across stateless coordinator replicas converges via
    // deterministic `TransactId::from_token_and_digest` + participant `committed_txs` (`2pc_done`).
    let coord_b = TransactCoordinator::new(cluster.clone());
    assert!(coord_b.execute(&req_t1).unwrap().committed_at_ms > 0);
    assert!(coord_b.execute(&req_t2).unwrap().committed_at_ms > 0);

    // Now T3 retries cleanly and commits.
    let r3 = coord_b.execute(&req_t3).unwrap();
    assert!(r3.committed_at_ms > 0);
    // Concurrent out-of-order replays of T1, T2, T3 across stateless replicas converge without duplicating writes.
    std::thread::scope(|s| {
        for req in [&req_t3, &req_t1, &req_t2, &req_t3] {
            let cl = Arc::clone(&cluster);
            s.spawn(move || {
                let replica = TransactCoordinator::new(cl);
                assert!(replica.execute(req).unwrap().committed_at_ms > 0);
            });
        }
    });
    assert_all_partitions_clean(&cluster, 7);
}

#[test]
fn lock_and_fence_release_guarantees_after_abort_and_concurrent_conflict() {
    let cluster = cluster_3p(None, None, None);
    let coord = Arc::new(TransactCoordinator::new(cluster.clone()));

    // Pause Tx A deterministically after Partition 1 acquires the row lock on "alpha" (and before commit).
    let tx_a_gate = Gate::new();
    cluster
        .port(PartitionId(1))
        .set_prepare_gate(Some(Arc::clone(&tx_a_gate)));
    // Tx A will fail prepare on Partition 3 so it must abort Partition 1 and release "alpha"'s lock.
    cluster.port(PartitionId(3)).queue_prepare_fault(
        "zeta",
        PrepareFault::Conflict(TableConflict::Condition(ConditionCheck::TxPut)),
    );

    let tx_a_req = TransactWriteReq {
        client_request_token: Some("tx-a".into()),
        items: [
            put_action_val("alpha", "from-a"),
            put_action_val("mike", "from-a"),
            put_action_val("zeta", "from-a"),
        ]
        .into(),
    };
    let tx_b_req = TransactWriteReq {
        client_request_token: Some("tx-b".into()),
        items: [
            put_action_val("alpha", "from-b"),
            put_action_val("november", "from-b"),
            put_action_val("yankee", "from-b"),
        ]
        .into(),
    };

    std::thread::scope(|s| {
        let coord_a = Arc::clone(&coord);
        let handle_a = s.spawn(move || coord_a.execute(&tx_a_req));

        // Wait until Tx A deterministically holds the lock on "alpha" in Partition 1.
        tx_a_gate.wait_arrived();
        // Clear gate so Tx B does not block on it.
        cluster.port(PartitionId(1)).set_prepare_gate(None);

        // Concurrent Tx B collides with Tx A's active row lock on "alpha" -> TransactionConflict!
        let err_b = coord.execute(&tx_b_req).unwrap_err();
        assert_eq!(err_b.code, DynamoErrorCode::TransactionCanceledException);
        assert_eq!(err_b.cancellation_reasons[0].code, "TransactionConflict");
        // Tx B's prepared locks on "november" (p2) and "yankee" (p3) MUST already be released!
        assert!(
            !cluster
                .port(PartitionId(2))
                .st
                .lock()
                .unwrap()
                .row_locks
                .contains_key("november")
        );
        assert!(
            !cluster
                .port(PartitionId(3))
                .st
                .lock()
                .unwrap()
                .row_locks
                .contains_key("yankee")
        );

        // Release Tx A; Tx A fails on Partition 3 and aborts Partition 1 & 2, releasing "alpha" & "mike".
        tx_a_gate.release();
        let err_a = handle_a.join().unwrap().unwrap_err();
        assert_eq!(err_a.code, DynamoErrorCode::TransactionCanceledException);
    });

    // Zero locks remain anywhere, zero partial commits.
    assert_all_partitions_clean(&cluster, 0);

    // Immediately retrying Tx B on the exact same keys MUST now succeed with zero stale lock fences!
    coord.execute(&tx_b_req).unwrap();
    assert_all_partitions_clean(&cluster, 3);
    assert_eq!(
        cluster.port(PartitionId(1)).st.lock().unwrap().committed["alpha"].get("v"),
        Some(&AttributeValue::S("from-b".into()))
    );

    // Also verify lock release after a commit-phase gate & clean completion allows immediate follow-up write.
    let commit_gate = Gate::new();
    cluster
        .port(PartitionId(2))
        .set_commit_gate(Some(Arc::clone(&commit_gate)));
    let tx_c_req = TransactWriteReq {
        client_request_token: Some("tx-c".into()),
        items: [
            put_action_val("alpha", "from-c"),
            put_action_val("november", "from-c"),
        ]
        .into(),
    };
    std::thread::scope(|s| {
        let coord_c = Arc::clone(&coord);
        let handle_c = s.spawn(move || coord_c.execute(&tx_c_req));
        commit_gate.wait_arrived();
        cluster.port(PartitionId(2)).set_commit_gate(None);
        commit_gate.release();
        handle_c.join().unwrap().unwrap();
    });
    assert_all_partitions_clean(&cluster, 3);
    assert_eq!(
        cluster.port(PartitionId(1)).st.lock().unwrap().committed["alpha"].get("v"),
        Some(&AttributeValue::S("from-c".into()))
    );
    assert_eq!(
        cluster.port(PartitionId(2)).st.lock().unwrap().committed["november"].get("v"),
        Some(&AttributeValue::S("from-c".into()))
    );
}

/// One authority maps table conflicts inside `TransactWriteItems`: concurrent-transaction and
/// transient conflicts are `TransactionConflict`, only failed conditions are
/// `ConditionalCheckFailed`, and token reuse / resource state are request-level exceptions.
#[test]
fn single_partition_tx_errors_follow_the_transact_write_items_spec() {
    use super::phases::map_single_tx_error;
    let cases: [(ModelError, DynamoErrorCode, Option<&str>); 9] = [
        (
            TableConflict::Condition(ConditionCheck::TxPut).into(),
            DynamoErrorCode::TransactionCanceledException,
            Some("ConditionalCheckFailed"),
        ),
        (
            TableConflict::ItemLocked.into(),
            DynamoErrorCode::TransactionCanceledException,
            Some("TransactionConflict"),
        ),
        (
            TableConflict::TxIdPreparedWithDifferentAction.into(),
            DynamoErrorCode::TransactionCanceledException,
            Some("TransactionConflict"),
        ),
        (
            TableConflict::StoreFencedOrDraining.into(),
            DynamoErrorCode::TransactionCanceledException,
            Some("TransactionConflict"),
        ),
        (
            TableConflict::ClientRequestTokenReused.into(),
            DynamoErrorCode::IdempotentParameterMismatchException,
            None,
        ),
        (
            contracts::table::branch_not_active("b1"),
            DynamoErrorCode::ResourceInUseException,
            None,
        ),
        (
            ModelError::ResourceExhausted("busy".into()),
            DynamoErrorCode::ProvisionedThroughputExceededException,
            None,
        ),
        (
            ModelError::InvalidArgument("bad".into()),
            DynamoErrorCode::ValidationException,
            None,
        ),
        // Single-partition apply may have happened: never a definite cancellation.
        (
            ModelError::OutcomeUnknown("lost".into()),
            DynamoErrorCode::InternalServerError,
            None,
        ),
    ];
    for (err, code, reason) in cases {
        let label = err.to_string();
        let mapped = map_single_tx_error(err, &[put_action("a"), put_action("b")]);
        assert_eq!(mapped.code, code, "{label}");
        match reason {
            Some(reason) => assert!(
                mapped.cancellation_reasons.len() == 2
                    && mapped.cancellation_reasons.iter().all(|r| r.code == reason),
                "{label}: {:?}",
                mapped.cancellation_reasons
            ),
            None => assert!(mapped.cancellation_reasons.is_empty(), "{label}"),
        }
    }
}

#[test]
fn prepare_failures_use_the_same_conflict_authority_as_single_partition() {
    use super::phases::{map_cancel_kind, map_single_tx_error};
    use crate::error::DynamoErrorMapper;
    use transport::table_2pc::PrepareFailure;
    for conflict in TableConflict::ALL {
        let single = map_single_tx_error(conflict.into(), &[put_action("a")]);
        match PrepareFailure::from_error(conflict.into()) {
            PrepareFailure::Cancel(kind, message) => {
                assert_eq!(message, conflict.message());
                assert_eq!(
                    single.cancellation_reasons[0].code,
                    map_cancel_kind(kind).as_str(),
                    "{conflict:?}"
                );
            }
            PrepareFailure::Request(err) => {
                assert_eq!(
                    DynamoErrorMapper::from_model_error(err),
                    single,
                    "{conflict:?}"
                )
            }
            PrepareFailure::Indeterminate(_) => panic!("a conflict is definite: {conflict:?}"),
        }
    }
    for (err, expected) in [
        (
            ModelError::ResourceExhausted("busy".into()),
            Some("ProvisionedThroughputExceeded"),
        ),
        (
            ModelError::InvalidArgument("bad".into()),
            Some("ValidationError"),
        ),
        (
            ModelError::OutcomeUnknown("t".into()),
            Some("TransactionConflict"),
        ),
        (
            ModelError::Io(std::io::Error::other("reset")),
            Some("TransactionConflict"),
        ),
        (ModelError::NotFound, None),
        (ModelError::Unauthorized, None),
        (ModelError::Corruption("crc".into()), None),
    ] {
        let label = err.to_string();
        match (PrepareFailure::from_error(err), expected) {
            (PrepareFailure::Cancel(kind, message), Some(expected)) => {
                assert_eq!(map_cancel_kind(kind).as_str(), expected, "{label}");
                assert!(!message.starts_with("resource exhausted:"), "{label}");
            }
            (PrepareFailure::Indeterminate(message), Some("TransactionConflict")) => {
                assert!(!message.is_empty(), "{label}");
            }
            (PrepareFailure::Request(_), None) => {}
            _ => panic!("unexpected prepare failure mapping for {label}"),
        }
    }
}

#[test]
fn request_level_prepare_failure_aborts_peers_and_wins_over_item_reasons() {
    let cl = cluster_3p(None, None, None);
    cl.port(PartitionId(1)).queue_prepare_fault(
        "alpha",
        PrepareFault::Conflict(TableConflict::Condition(ConditionCheck::TxPut)),
    );
    cl.port(PartitionId(3)).queue_prepare_fault(
        "zeta",
        PrepareFault::Conflict(TableConflict::TableSchemaMismatch),
    );
    let err = TransactCoordinator::new(cl.clone())
        .execute(&TransactWriteReq {
            client_request_token: None,
            items: ["alpha", "mike", "zeta"]
                .into_iter()
                .map(put_action)
                .collect(),
        })
        .unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::ResourceInUseException);
    assert!(err.cancellation_reasons.is_empty());
    assert_all_partitions_clean(&cl, 0);
    assert_eq!(cl.port(PartitionId(2)).snapshot_counts().2, 1);
}

/// A prepare that applied but whose reply was lost must be aborted, or its
/// item lock would fail every later transaction on that item forever.
#[test]
fn indeterminate_prepare_is_aborted_so_its_item_lock_is_released() {
    let cluster = cluster_3p(None, None, None);
    cluster.port(PartitionId(2)).queue_prepare_fault(
        "mike",
        PrepareFault::AppliedThenLost("prepare reply lost".into()),
    );
    let coord = TransactCoordinator::new(cluster.clone());
    let req = TransactWriteReq {
        client_request_token: Some("tok-lost-prepare".into()),
        items: ["alpha", "mike", "zeta"]
            .into_iter()
            .map(put_action)
            .collect(),
    };
    let err = coord.execute(&req).unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::TransactionCanceledException);
    assert_eq!(
        err.cancellation_reasons
            .iter()
            .map(|r| r.code.as_str())
            .collect::<Vec<_>>(),
        vec!["None", "TransactionConflict", "None"]
    );
    assert_eq!(cluster.port(PartitionId(2)).snapshot_counts(), (1, 0, 1));
    assert_all_partitions_clean(&cluster, 0);

    // A new transaction on the same item is not blocked by a leaked lock.
    let ok = coord
        .execute(&TransactWriteReq {
            client_request_token: Some("tok-after-lost-prepare".into()),
            items: ["alpha", "mike", "zeta"]
                .into_iter()
                .map(put_action)
                .collect(),
        })
        .unwrap();
    assert!(ok.committed_at_ms > 0);
    assert_all_partitions_clean(&cluster, 3);
}

/// When the abort of an indeterminate prepare also fails, the coordinator
/// cannot promise the participant released its lock, so it reports an
/// internal (outcome-unknown) error instead of a definite cancellation.
#[test]
fn unconfirmed_abort_of_an_indeterminate_prepare_is_not_a_definite_cancel() {
    let cluster = cluster_3p(None, None, None);
    let p2 = cluster.port(PartitionId(2));
    p2.queue_prepare_fault(
        "mike",
        PrepareFault::AppliedThenLost("prepare reply lost".into()),
    );
    p2.queue_abort_fault(PhaseFault::Timeout("abort reply lost".into()));
    let err = TransactCoordinator::new(cluster.clone())
        .execute(&TransactWriteReq {
            client_request_token: Some("tok-lost-abort".into()),
            items: ["alpha", "mike", "zeta"]
                .into_iter()
                .map(put_action)
                .collect(),
        })
        .unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::InternalServerError);
    assert!(err.cancellation_reasons.is_empty());
    for pid in [PartitionId(1), PartitionId(2), PartitionId(3)] {
        assert_eq!(cluster.port(pid).snapshot_counts().1, 0, "never committed");
    }
}

/// `CancellationReasons` is index-aligned with `TransactItems`: only the item whose
/// condition failed carries `ConditionalCheckFailed`, every other item carries `None`.
#[test]
fn single_partition_condition_failure_names_only_the_failing_item() {
    use super::phases::map_single_tx_error;
    let codes = |err: DynamoError| {
        assert_eq!(err.code, DynamoErrorCode::TransactionCanceledException);
        err.cancellation_reasons
            .into_iter()
            .map(|r| r.code)
            .collect::<Vec<_>>()
    };
    let items = [
        put_action("a"),
        condition_check_action("b"),
        put_action("c"),
    ];
    assert_eq!(
        codes(map_single_tx_error(
            TableConflict::Condition(ConditionCheck::TxConditionCheck).into(),
            &items,
        )),
        ["None", "ConditionalCheckFailed", "None"]
    );

    // Two items could have produced the same condition text: both are named
    // (the participant stops at the first failure without its index), the
    // unconditional item is not.
    let ambiguous = [
        condition_check_action("a"),
        put_action("b"),
        condition_check_action("c"),
    ];
    assert_eq!(
        codes(map_single_tx_error(
            TableConflict::Condition(ConditionCheck::TxConditionCheck).into(),
            &ambiguous,
        )),
        ["ConditionalCheckFailed", "None", "ConditionalCheckFailed"]
    );

    // A lock conflict is not attributable to one item.
    assert_eq!(
        codes(map_single_tx_error(
            TableConflict::ItemLocked.into(),
            &items
        )),
        ["TransactionConflict"; 3]
    );
}

#[test]
fn b3_collision_free_random_tx_ids_and_deterministic_base_tx_across_replicas() {
    let req_no_token = TransactWriteReq {
        client_request_token: None,
        items: vec![put_action_val("alpha", "v1"), put_action_val("mike", "v1")],
    };
    let digest_no_token = hash_transact_write_req(&req_no_token).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..32 {
        let tx = base_tx_for_request(&req_no_token, digest_no_token).unwrap();
        assert!(tx.validate().is_ok());
        assert!(
            seen.insert(tx),
            "random TransactId collided across replicas"
        );
    }

    let req_tok_a = TransactWriteReq {
        client_request_token: Some("stateless-replica-tok".into()),
        items: vec![
            put_action_val("alpha", "v1"),
            put_action_val("mike", "v1"),
            put_action_val("zeta", "v1"),
        ],
    };
    let req_tok_b = req_tok_a.clone();
    let d_a = hash_transact_write_req(&req_tok_a).unwrap();
    let d_b = hash_transact_write_req(&req_tok_b).unwrap();
    assert_eq!(d_a, d_b);
    let tx_a = base_tx_for_request(&req_tok_a, d_a).unwrap();
    let tx_b = base_tx_for_request(&req_tok_b, d_b).unwrap();
    assert_eq!(tx_a, tx_b);
    for idx in 0..3 {
        assert_eq!(tx_a.derive_sub_tx_id(idx), tx_b.derive_sub_tx_id(idx));
    }

    // Different token or payload produces a different deterministic base_tx.
    let diff_tok = TransactWriteReq {
        client_request_token: Some("other-tok".into()),
        ..req_tok_a.clone()
    };
    let diff_payload = TransactWriteReq {
        client_request_token: Some("stateless-replica-tok".into()),
        items: vec![
            put_action_val("alpha", "v2"),
            put_action_val("mike", "v1"),
            put_action_val("zeta", "v1"),
        ],
    };
    assert_ne!(
        tx_a,
        base_tx_for_request(&diff_tok, hash_transact_write_req(&diff_tok).unwrap()).unwrap()
    );
    assert_ne!(
        tx_a,
        base_tx_for_request(
            &diff_payload,
            hash_transact_write_req(&diff_payload).unwrap()
        )
        .unwrap()
    );

    // Two independent TransactCoordinator instances retrying after a post-prepare crash converge on
    // the exact same sub-transaction IDs on participants.
    let cluster = cluster_3p(None, None, None);
    let coord_replica_1 = TransactCoordinator::new(cluster.clone());
    let coord_replica_2 = TransactCoordinator::new(cluster.clone());

    // Simulate replica 1 preparing all 3 partitions and then failing commit on P2 (exhausting retries)
    // while P1 and P3 already committed.
    for _ in 0..4 {
        cluster
            .port(PartitionId(2))
            .queue_commit_fault(PhaseFault::Timeout("replica1 commit lost".into()));
    }
    let err = coord_replica_1.execute(&req_tok_a).unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::InternalServerError);

    // Record exact sub_tx_id held in P2's prepared state from replica 1.
    let held_tx_p2 = *cluster
        .port(PartitionId(2))
        .st
        .lock()
        .unwrap()
        .row_locks
        .get("mike")
        .expect("P2 must still hold prepared lock");
    assert_eq!(held_tx_p2, tx_a.derive_sub_tx_id(1));

    // When replica 2 executes the retry for the same (token, payload), its P2 prepare request
    // carries the exact same deterministic sub_tx_id, converges via done_key on P1/P3, and
    // finishes committing P2 without hitting ItemLocked or double-applying!
    let recovered = coord_replica_2.execute(&req_tok_a).unwrap();
    assert!(recovered.committed_at_ms > 0);
    assert_all_partitions_clean(&cluster, 3);
    assert_eq!(cluster.port(PartitionId(1)).snapshot_counts().1, 1);
    assert_eq!(cluster.port(PartitionId(2)).snapshot_counts().1, 5);
    assert_eq!(cluster.port(PartitionId(3)).snapshot_counts().1, 1);
}

#[test]
fn b3c_post_prepare_transient_commit_failure_retries_idempotently_and_commits() {
    let cluster = cluster_3p(None, None, None);
    let p2 = cluster.port(PartitionId(2));
    p2.queue_commit_fault(PhaseFault::Timeout("transient commit timeout".into()));
    p2.queue_commit_fault(PhaseFault::Io("transient commit io reset".into()));

    let coord = TransactCoordinator::new(cluster.clone());
    let req = TransactWriteReq {
        client_request_token: Some("tok-commit-retry".into()),
        items: [
            put_action_val("alpha", "committed"),
            put_action_val("mike", "committed"),
            put_action_val("zeta", "committed"),
        ]
        .into(),
    };

    let resp = coord.execute(&req).unwrap();
    assert!(resp.committed_at_ms > 0);
    assert_all_partitions_clean(&cluster, 3);
    assert_eq!(cluster.port(PartitionId(1)).snapshot_counts(), (1, 1, 0));
    assert_eq!(cluster.port(PartitionId(2)).snapshot_counts(), (1, 3, 0));
    assert_eq!(cluster.port(PartitionId(3)).snapshot_counts(), (1, 1, 0));
}

#[test]
fn b6_prepare_parallel_aborts_prepared_indeterminate_and_panicked_participants() {
    // 1. P1=Ok, P2=OutcomeUnknown (actually prepared locally!), P3=Conflict -> abort sent to P1 & P2.
    let cluster = cluster_3p(None, None, None);
    cluster.port(PartitionId(2)).queue_prepare_fault(
        "mike",
        PrepareFault::AppliedThenLost("prepare ack lost".into()),
    );
    cluster.port(PartitionId(3)).queue_prepare_fault(
        "zeta",
        PrepareFault::Conflict(TableConflict::Condition(ConditionCheck::TxPut)),
    );

    let coord = TransactCoordinator::new(cluster.clone());
    let req = TransactWriteReq {
        client_request_token: None,
        items: vec![
            put_action_val("alpha", "v1"),
            put_action_val("mike", "v1"),
            put_action_val("zeta", "v1"),
        ],
    };
    let err = coord.execute(&req).unwrap_err();
    assert_eq!(err.code, DynamoErrorCode::TransactionCanceledException);
    assert_eq!(cluster.port(PartitionId(1)).snapshot_counts().2, 1);
    assert_eq!(cluster.port(PartitionId(2)).snapshot_counts().2, 1);
    assert_all_partitions_clean(&cluster, 0);

    // Follow-up transaction on P2 succeeds cleanly because P2's lock was aborted and released.
    coord
        .execute(&TransactWriteReq {
            client_request_token: None,
            items: vec![put_action_val("alpha", "v2"), put_action_val("mike", "v2")],
        })
        .unwrap();
    assert_all_partitions_clean(&cluster, 2);

    // 2. P2 applies prepare lock and then panics -> abort_transact is sent to P1, P2, P3 and lock releases.
    let cl_panic = cluster_3p(None, None, None);
    cl_panic.port(PartitionId(2)).queue_prepare_fault(
        "mike",
        PrepareFault::AppliedThenPanic("panic after lock acquired"),
    );
    let panic_coord = TransactCoordinator::new(cl_panic.clone());
    let err_p = panic_coord
        .execute(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                put_action_val("alpha", "p"),
                put_action_val("mike", "p"),
                put_action_val("zeta", "p"),
            ],
        })
        .unwrap_err();
    assert_eq!(err_p.code, DynamoErrorCode::InternalServerError);
    assert_eq!(cl_panic.port(PartitionId(1)).snapshot_counts().2, 1);
    assert_eq!(cl_panic.port(PartitionId(2)).snapshot_counts().2, 1);
    assert_eq!(cl_panic.port(PartitionId(3)).snapshot_counts().2, 1);
    assert_all_partitions_clean(&cl_panic, 0);
}

#[test]
fn a18_stateless_replicas_rely_solely_on_durable_table_idempotency() {
    let cluster = cluster_3p(None, None, None);
    let replica_1 = TransactCoordinator::new(cluster.clone());
    let replica_2 = TransactCoordinator::new(cluster.clone());

    // 1. Single-partition `ClientRequestToken` idempotency and mismatch enforcement across two
    //    independent stateless `TransactCoordinator` replicas (zero gateway-local `token_cache`).
    let single_req = TransactWriteReq {
        client_request_token: Some("a18-single-tok".into()),
        items: vec![put_action_val("alpha", "v1")],
    };
    let first = replica_1.execute(&single_req).unwrap();
    let replayed = replica_2.execute(&single_req).unwrap();
    assert_eq!(replayed.committed_at_ms, first.committed_at_ms);

    let mismatched = TransactWriteReq {
        client_request_token: Some("a18-single-tok".into()),
        items: vec![put_action_val("alpha", "v2-different")],
    };
    assert_eq!(
        replica_2.execute(&mismatched).unwrap_err().code,
        DynamoErrorCode::IdempotentParameterMismatchException
    );
    assert_eq!(
        cluster.port(PartitionId(1)).st.lock().unwrap().tx_calls,
        3,
        "all requests must reach the durable partition authority"
    );

    // 2. Multi-partition 2PC replay across independent stateless replicas converges via `GJTXH1`
    //    `TransactId::from_token_and_digest` + durable participant `2pc_done` without re-applying.
    let multi_req = TransactWriteReq {
        client_request_token: Some("a18-multi-tok".into()),
        items: vec![
            put_action_val("alpha", "m1"),
            put_action_val("mike", "m1"),
            put_action_val("zeta", "m1"),
        ],
    };
    assert!(replica_1.execute(&multi_req).unwrap().committed_at_ms > 0);
    assert!(replica_2.execute(&multi_req).unwrap().committed_at_ms > 0);
    assert_all_partitions_clean(&cluster, 3);
}
