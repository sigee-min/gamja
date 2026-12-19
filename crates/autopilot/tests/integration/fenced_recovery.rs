#![allow(clippy::unwrap_used, clippy::expect_used)]
pub use gamja_agent::test_support::replicated_pair;

use autopilot::{
    engine::{AskOperation, outbox::Outcome},
    *,
};
use contracts::{events::EventSeverity, table::PlatformTableClient};
use replicated_pair::{K4ReplicatedAgentPair as Pair, test_pki};
use serde_json::{Value, json};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

#[derive(Default)]
struct LostReply(AtomicUsize);

impl ClusterBackend for LostReply {
    fn execute_tier0<'a>(&'a self, _: &'a Tier0Tool) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async { Ok(json!({})) })
    }
    fn execute_tier1<'a>(
        &'a self,
        _: &'a Tier1Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Err("reply lost".into()) })
    }
    fn execute_tier2_approved<'a>(
        &'a self,
        _: &'a Tier2Action,
        _: &'a ExecutionContext,
    ) -> BoxFuture<'a, Result<Value, String>> {
        panic!("unexpected approval")
    }
}

fn client(pair: &Pair) -> PlatformTableClient {
    assert_eq!(pair.primary().microstore_router().shards().len(), 4);
    PlatformTableClient::from_unified(Arc::new(
        test_pki()
            .platform_table(pair.primary().rpc_addr())
            .unwrap(),
    ))
}

fn leader(pair: &Pair, name: &str) -> Arc<PlatformTableAutopilotStore> {
    let store = Arc::new(
        PlatformTableAutopilotStore::open(client(pair), name, DEFAULT_REPLICA_LEASE_TTL_MS)
            .unwrap(),
    );
    assert!(matches!(
        store.try_become_leader(now_ms()).unwrap(),
        LeaseAcquireOutcome::Leader { .. }
    ));
    store
}

fn ask(engine: &mut AutopilotEngine, metadata: &str) -> OperatorAnswer {
    let op = AskOperation::new(Some("console:a"), Some("request"), "question", None).unwrap();
    let PreparedAsk::Immediate(answer) = engine
        .prepare_request(op, "question", metadata, now_ms(), |_, a| Ok(a))
        .unwrap()
    else {
        panic!("expected native answer")
    };
    answer
}

fn incident() -> AlertEvent {
    AlertEvent {
        event_id: "fenced".into(),
        cluster: "prod".into(),
        zone: "az-1".into(),
        subject: "node-1".into(),
        event_type: "io.gamja.scrub".into(),
        severity: EventSeverity::Critical,
        timestamp_ms: now_ms(),
        summary: "node degraded".into(),
        details: json!({"scrub_lag_pct":90}),
    }
}

#[test]
fn promoted_agent_preserves_the_effect_gap_and_original_ask() {
    let mut pair = Pair::start("ask-replay", 80).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let backend = Arc::new(LostReply::default());
    let open = |store| {
        AutopilotEngine::with_durability(AutopilotConfig::default(), backend.clone(), store)
            .unwrap()
    };
    let alert = incident();
    let (answer, snapshot) = {
        let store = leader(&pair, "a");
        let mut engine = open(store.clone());
        store
            .commit(&store.capture_cursor(None).unwrap(), StateWrite::Cursor(42))
            .unwrap();
        let answer = ask(&mut engine, "initial");
        assert!(
            runtime
                .block_on(engine.prepare_event(alert.clone(), Some((42, 43))))
                .is_err()
        );
        assert_eq!(backend.0.load(Ordering::SeqCst), 1);
        let snapshot = store.load_engine_state().unwrap().unwrap();
        store.release_lease().unwrap();
        (answer, snapshot)
    };
    pair.restart(true).unwrap();
    {
        let store = leader(&pair, "b");
        let mut engine = open(store.clone());
        assert_eq!(ask(&mut engine, "different"), answer);
        let Outcome::InFlight(effects) = &engine.outbox_event().unwrap().outcome else {
            panic!("lost reservation")
        };
        assert_eq!(effects[0].id, "controller/43/0");
        assert!(
            engine
                .outbox_replay(42, 43)
                .unwrap_err()
                .to_string()
                .contains("outcome_unknown")
        );
        assert!(
            runtime
                .block_on(engine.prepare_event(alert, Some((42, 43))))
                .is_err()
        );
        assert!(engine.skip_outbox(42, 44, "filtered").is_err());
        assert_eq!(backend.0.load(Ordering::SeqCst), 1);
        assert_eq!(store.load_outbox_cursor().unwrap(), Some(42));
        assert_eq!(store.load_engine_state().unwrap().unwrap(), snapshot);
        store.release_lease().unwrap();
    }
    pair.shutdown().unwrap();
}

// Measure every allocation on the synchronous Autopilot caller thread,
// including capture, serialization, table client calls, audit and reclamation.
// Independent agent and network workers are outside the engine save boundary.
#[test]
fn whole_save_allocation_does_not_scale_with_retained_payload() {
    const MIB: usize = 1024 * 1024;
    let pair = Pair::start("save-allocation", 81).unwrap();
    let store = leader(&pair, "writer");
    let open = || {
        AutopilotEngine::with_durability(
            AutopilotConfig::default(),
            Arc::new(LostReply::default()),
            store.clone(),
        )
        .unwrap()
    };
    let mut engine = open();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut alert = incident();
    alert.event_type = "io.gamja.cluster.node_degraded".into();
    alert.details = json!({"offline_nodes":1});
    runtime.block_on(engine.decide_now(alert)).unwrap();
    let (rev, mut state) = store.load_engine_state().unwrap().unwrap();
    let mut template = state.cards[0].clone();
    template.dossier = None;
    let client = client(&pair);
    use contracts::table::{
        AttributeValue, GetItemReq, KeyScalar, TableKey, platform_specs::autopilot_state_spec,
    };
    let table_id = client.ensure_tables(&[autopilot_state_spec()]).unwrap()[0];
    let read = |key| {
        client
            .tables()
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(key),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })
            .unwrap()
            .item
    };
    let mut baseline = 0;
    let mut revision = rev;
    for bytes in [0, MIB / 2] {
        store.try_become_leader(now_ms()).unwrap();
        state
            .cards
            .retain(|card| card.status == ApprovalCardStatus::Pending);
        let first = state.cards.len();
        for i in 0..3 {
            let mut card = template.clone();
            card.card_id = format!("card-{:06}", state.next_card_seq);
            state.next_card_seq += 1;
            if i > 0 {
                card.evidence_summary = "x".repeat(bytes);
            }
            state.cards.push(card);
        }
        revision = store
            .commit(
                &store.capture(revision).unwrap(),
                StateWrite::Snapshot(&state),
            )
            .unwrap();
        let mut loaded = open();
        let allocated = allocation_counter::measure(|| {
            loaded
                .reject_card(&state.cards[first].card_id, "operator", "no", 1)
                .unwrap();
        })
        .bytes_total;
        let retired = blake3::hash(&serde_json::to_vec(&state.cards[first]).unwrap());
        assert!(read(format!("record/{retired}/0")).is_none());
        assert_eq!(
            read("engine-staging".into()).unwrap()["payload"],
            AttributeValue::B(b"[]".to_vec())
        );
        revision += 1;
        let unchanged = allocation_counter::measure(|| {
            revision = store
                .commit_engine(&store.capture(revision).unwrap(), &loaded)
                .unwrap();
        })
        .bytes_total;
        eprintln!(
            "retained={} reject={} unchanged={}",
            bytes * 2,
            allocated,
            unchanged
        );
        assert!(allocated < MIB as u64 && unchanged < MIB as u64);
        state = store.load_engine_state().unwrap().unwrap().1;
        if bytes == 0 {
            baseline = allocated;
        } else {
            assert!(allocated <= baseline + 128 * 1024);
        }
    }
    store.release_lease().unwrap();
    pair.shutdown().unwrap();
}

#[test]
fn capacity_rejection_reloads_while_matching_error_text_invalidates_fence() {
    struct MatchingErrorStore(AtomicUsize);
    impl AutopilotDurabilityPort for MatchingErrorStore {
        fn held_epoch(&self) -> Option<u64> {
            Some(1)
        }
        fn load_mode(&self) -> Result<Option<Tier2ApprovalMode>, String> {
            Ok(None)
        }
        fn save_mode(&self, _: Tier2ApprovalMode) -> Result<(), String> {
            Ok(())
        }
        fn load_engine_state(&self) -> Result<Option<(u64, PersistedEngineState)>, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(None)
        }
        fn capture(&self, revision: u64) -> Result<CommitFence, String> {
            Ok(CommitFence {
                holder_id: "stub".into(),
                epoch: std::num::NonZeroU64::new(1).unwrap(),
                expires_at_ms: u64::MAX,
                revision,
            })
        }
        fn commit(&self, _: &CommitFence, _: StateWrite<'_>) -> Result<u64, String> {
            Err("autopilot card capacity exhausted".into())
        }
        fn verify_replica_fence(&self) -> Result<u64, String> {
            Ok(1)
        }
    }
    struct TypedCapacityStore(MatchingErrorStore);
    impl AutopilotDurabilityPort for TypedCapacityStore {
        fn held_epoch(&self) -> Option<u64> {
            self.0.held_epoch()
        }
        fn load_mode(&self) -> Result<Option<Tier2ApprovalMode>, String> {
            self.0.load_mode()
        }
        fn save_mode(&self, mode: Tier2ApprovalMode) -> Result<(), String> {
            self.0.save_mode(mode)
        }
        fn load_engine_state(&self) -> Result<Option<(u64, PersistedEngineState)>, String> {
            self.0.load_engine_state()
        }
        fn capture(&self, revision: u64) -> Result<CommitFence, String> {
            self.0.capture(revision)
        }
        fn commit(&self, fence: &CommitFence, write: StateWrite<'_>) -> Result<u64, String> {
            self.0.commit(fence, write)
        }
        fn commit_engine_outcome(
            &self,
            _: &CommitFence,
            _: &AutopilotEngine,
        ) -> Result<persistence::CommitOutcome, String> {
            Ok(persistence::CommitOutcome::CapacityExhausted)
        }
        fn verify_replica_fence(&self) -> Result<u64, String> {
            self.0.verify_replica_fence()
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let backend = Arc::new(LostReply::default());
    let mut alert = incident();
    alert.event_type = "io.gamja.cluster.node_degraded".into();
    alert.details = json!({"offline_nodes":1});

    let matching = Arc::new(MatchingErrorStore(AtomicUsize::new(0)));
    let typed = Arc::new(TypedCapacityStore(MatchingErrorStore(AtomicUsize::new(0))));
    let cases: [(Arc<dyn AutopilotDurabilityPort>, Option<u64>, usize); 2] =
        [(matching.clone(), None, 1), (typed.clone(), Some(1), 2)];
    let counters = [&matching.0, &typed.0.0];
    for ((store, expected_epoch, expected_loads), counter) in cases.into_iter().zip(counters) {
        let mut engine =
            AutopilotEngine::with_durability(AutopilotConfig::default(), backend.clone(), store)
                .unwrap();
        let err = runtime
            .block_on(engine.decide_now(alert.clone()))
            .unwrap_err();
        assert!(matches!(
            err,
            AutopilotError::Unavailable(ref msg) if msg == "autopilot card capacity exhausted"
        ));
        assert_eq!(engine.policy_epoch(), expected_epoch);
        assert_eq!(counter.load(Ordering::SeqCst), expected_loads);
    }

    let pair = Pair::start("capacity-outcome", 82).unwrap();
    let store = leader(&pair, "writer");
    let mut engine =
        AutopilotEngine::with_durability(AutopilotConfig::default(), backend, store.clone())
            .unwrap();
    runtime.block_on(engine.decide_now(alert)).unwrap();
    let before = store.load_engine_state().unwrap().unwrap();
    let mut overflow = before.1.clone();
    let mut template = overflow.cards[0].clone();
    template.dossier = None;
    template.ai_review = None;
    template.evidence_summary.clear();
    while overflow.cards.len() <= MAX_RETAINED_CARDS {
        let mut card = template.clone();
        card.card_id = format!("card-{:06}", overflow.next_card_seq);
        overflow.next_card_seq += 1;
        overflow.cards.push(card);
    }
    let err = store
        .commit(
            &store.capture(before.0).unwrap(),
            StateWrite::Snapshot(&overflow),
        )
        .unwrap_err();
    assert_eq!(err, "autopilot card capacity exhausted");
    assert_eq!(store.load_engine_state().unwrap().unwrap(), before);
    store.release_lease().unwrap();
    pair.shutdown().unwrap();
}
