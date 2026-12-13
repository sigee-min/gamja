#![forbid(unsafe_code)]
//! Comprehensive unit, failure-path, crash-resume, concurrency, latency, and property tests
//! for `stack::engine` (Phase S2, #1501).

mod support;

use model::hash::splitmix64;
use model::time::Clock;
use serde_json::json;
use stack::engine::{
    ApplyOptions, ChangeAction, ChangeReason, DEFAULT_CONCURRENCY, DEFAULT_LEASE_TTL,
    DeletionPolicy, DeploymentRecord, DriverRegistry, EngineError, GraphError, JournalEntry,
    PLAN_FORMAT_V1, Pending, PendingOp, PhysicalId, Plan, PlanError, PlanOptions, ReplaceStrategy,
    ResourceAddr, ResourceGraph, ResourceKind, ResourceNode, StackStatePort, StackTarget,
    StateError, apply, drift, plan,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use support::fake::{CrashTrigger, FakeCluster, FakeDriver, FakeOp};
use support::memory_state::InMemoryStackState;
use tokio::sync::Notify;

struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(start_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(start_ms),
        }
    }

    fn advance(&self, delta: Duration) {
        let delta_ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

fn node(
    kind: ResourceKind,
    logical: &str,
    desired: serde_json::Value,
    deps: Vec<ResourceAddr>,
    deletion: DeletionPolicy,
) -> ResourceNode {
    match ResourceNode::new(
        ResourceAddr::new(kind, logical),
        format!("phys-{logical}"),
        desired,
        deps,
        deletion,
        false,
    ) {
        Ok(n) => n,
        Err(e) => panic!("node construction failed: {e}"),
    }
}

fn target() -> StackTarget {
    StackTarget::new("acme", "shop", "main")
}

#[test]
fn graph_rejects_cycles_dangling_deps_and_duplicates() {
    let a = ResourceAddr::new(ResourceKind::Bucket, "a");
    let b = ResourceAddr::new(ResourceKind::Table, "b");
    let c = ResourceAddr::new(ResourceKind::Function, "c");

    // Duplicate address.
    let dup = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![],
            DeletionPolicy::Retain,
        ),
    ]);
    assert_eq!(dup.unwrap_err(), GraphError::DuplicateNode(a.clone()));

    // Dangling dependency.
    let dangling = ResourceGraph::new(vec![node(
        ResourceKind::Function,
        "c",
        json!({}),
        vec![b.clone()],
        DeletionPolicy::Delete,
    )]);
    assert_eq!(
        dangling.unwrap_err(),
        GraphError::DanglingDep {
            from: c.clone(),
            missing: b.clone(),
        }
    );

    // Self-cycle.
    let self_cycle = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "a",
        json!({}),
        vec![a.clone()],
        DeletionPolicy::Retain,
    )]);
    assert!(matches!(self_cycle.unwrap_err(), GraphError::Cycle(p) if p.len() == 2));

    // 3-node cycle a -> b -> c -> a.
    let cycle3 = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![c.clone()],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Table,
            "b",
            json!({}),
            vec![a.clone()],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Function,
            "c",
            json!({}),
            vec![b.clone()],
            DeletionPolicy::Delete,
        ),
    ]);
    assert!(matches!(cycle3.unwrap_err(), GraphError::Cycle(p) if p.len() >= 4));

    // Valid diamond DAG: a -> {b, c} -> d.
    let d = ResourceAddr::new(ResourceKind::Trigger, "d");
    let graph = ResourceGraph::new(vec![
        node(
            ResourceKind::Trigger,
            "d",
            json!({}),
            vec![b.clone(), c.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Function,
            "c",
            json!({}),
            vec![a.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Table,
            "b",
            json!({}),
            vec![a.clone()],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![],
            DeletionPolicy::Retain,
        ),
    ])
    .expect("valid diamond");
    assert_eq!(
        graph.levels(),
        &[vec![a.clone()], vec![b.clone(), c.clone()], vec![d.clone()],]
    );
}

#[tokio::test]
async fn plan_rules_cover_create_drifted_deleted_update_adopt_not_owned_and_json_contract() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    // Pre-seed an unowned bucket live.
    cluster.seed_live(
        ResourceKind::Bucket,
        "phys-existing",
        "bucket:phys-existing",
        json!({"versioning": false}),
    );

    // 1. Present live without adopt => PlanError::NotOwned.
    let n_unowned = node(
        ResourceKind::Bucket,
        "existing",
        json!({"versioning": true}),
        vec![],
        DeletionPolicy::Retain,
    );
    let g_unowned = ResourceGraph::new(vec![n_unowned.clone()]).expect("graph");
    let p_unowned = plan(&tgt, &g_unowned, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    assert_eq!(p_unowned.format, PLAN_FORMAT_V1);
    assert!(matches!(
        p_unowned.errors.as_slice(),
        [PlanError::NotOwned { addr, .. }] if *addr == n_unowned.addr
    ));

    // Apply fails closed with zero mutations when plan has errors.
    let err = apply(&tgt, &g_unowned, &state, &drivers, &ApplyOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::PlanErrors(_)));
    assert_eq!(cluster.total_mutations(), 0);

    // Plan JSON v1 round-trip.
    let json_bytes = serde_json::to_vec(&p_unowned).expect("serialize plan");
    let decoded: Plan = serde_json::from_slice(&json_bytes).expect("deserialize plan");
    assert_eq!(decoded, p_unowned);

    // 2. Setting adopt = true produces Adopt and brings resource into inventory without re-creating.
    let mut n_adopt = n_unowned;
    n_adopt.adopt = true;
    let n_fresh = node(
        ResourceKind::Queue,
        "jobs",
        json!({"timeout": 30}),
        vec![],
        DeletionPolicy::Delete,
    );
    let g_adopt = ResourceGraph::new(vec![n_adopt.clone(), n_fresh.clone()]).expect("graph");
    let p_adopt = plan(&tgt, &g_adopt, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    assert!(!p_adopt.has_errors());
    assert_eq!(
        p_adopt
            .changes
            .iter()
            .find(|c| c.addr == n_adopt.addr)
            .expect("adopt change")
            .action,
        ChangeAction::Adopt
    );
    assert_eq!(
        p_adopt
            .changes
            .iter()
            .find(|c| c.addr == n_fresh.addr)
            .expect("create change")
            .reason,
        ChangeReason::Missing
    );

    // Input node order invariance of plan_digest.
    let g_reversed = ResourceGraph::new(vec![n_fresh.clone(), n_adopt.clone()]).expect("graph");
    let p_reversed = plan(&tgt, &g_reversed, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    assert_eq!(p_adopt.plan_digest, p_reversed.plan_digest);

    let report = apply(&tgt, &g_adopt, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply");
    assert!(report.is_success());
    assert_eq!(cluster.create_count(&n_adopt.addr), 0);
    assert_eq!(cluster.create_count(&n_fresh.addr), 1);

    // 3. Delete live queue out-of-band => Create with reason DriftedDeleted; mutate bucket => Update.
    let rec = state.load(&tgt).await.expect("load");
    let queue_id = rec.inventory()[&n_fresh.addr].id.clone();
    let bucket_id = rec.inventory()[&n_adopt.addr].id.clone();
    assert!(cluster.delete_live(&queue_id));
    assert!(cluster.mutate_live(&bucket_id, json!({"versioning": false})));

    let p_drift = plan(&tgt, &g_adopt, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    let q_change = p_drift
        .changes
        .iter()
        .find(|c| c.addr == n_fresh.addr)
        .expect("queue change");
    assert_eq!(q_change.action, ChangeAction::Create);
    assert_eq!(q_change.reason, ChangeReason::DriftedDeleted);

    let b_change = p_drift
        .changes
        .iter()
        .find(|c| c.addr == n_adopt.addr)
        .expect("bucket change");
    assert_eq!(b_change.action, ChangeAction::Update);
    assert_eq!(b_change.reason, ChangeReason::FieldChanged);
}

#[tokio::test]
async fn immutable_change_fails_plan_on_data_kinds_and_replaces_on_function() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let data_kinds = [
        ResourceKind::Bucket,
        ResourceKind::Table,
        ResourceKind::RdbDatabase,
        ResourceKind::KvCluster,
    ];

    let initial_nodes: Vec<ResourceNode> = data_kinds
        .iter()
        .enumerate()
        .map(|(idx, &kind)| {
            node(
                kind,
                &format!("data-{idx}"),
                json!({"engine": "v1", "tag": "a"}),
                vec![],
                DeletionPolicy::Retain,
            )
        })
        .chain(std::iter::once(node(
            ResourceKind::Function,
            "worker",
            json!({"runtime": "js-1", "memoryMb": 256}),
            vec![],
            DeletionPolicy::Delete,
        )))
        .collect();

    let g1 = ResourceGraph::new(initial_nodes).expect("g1");
    let r1 = apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply g1");
    assert!(r1.is_success());

    // Mutate immutable field `engine` on each data kind => PlanError::ImmutableChange for every one.
    for (idx, &kind) in data_kinds.iter().enumerate() {
        let mut mutated: Vec<ResourceNode> = g1.nodes().values().cloned().collect();
        let addr = ResourceAddr::new(kind, format!("data-{idx}"));
        let target_node = mutated
            .iter_mut()
            .find(|n| n.addr == addr)
            .expect("node exists");
        *target_node = node(
            kind,
            &format!("data-{idx}"),
            json!({"engine": "v2", "tag": "a"}),
            vec![],
            DeletionPolicy::Retain,
        );
        let g_bad = ResourceGraph::new(mutated).expect("g_bad");
        let p_bad = plan(&tgt, &g_bad, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan");
        assert!(
            matches!(
                p_bad.errors.as_slice(),
                [PlanError::ImmutableChange { addr: err_addr, fields }]
                if *err_addr == addr && fields == &vec!["/engine".to_owned()]
            ),
            "expected ImmutableChange for data kind {kind}, got {:?}",
            p_bad.errors
        );

        let before_mutations = cluster.total_mutations();
        let apply_err = apply(&tgt, &g_bad, &state, &drivers, &ApplyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(apply_err, EngineError::PlanErrors(_)));
        assert_eq!(cluster.total_mutations(), before_mutations);
    }

    // Mutate immutable field `runtime` on Function => ChangeAction::Replace, succeeds cleanly.
    let mut fn_mutated: Vec<ResourceNode> = g1.nodes().values().cloned().collect();
    let fn_addr = ResourceAddr::new(ResourceKind::Function, "worker");
    let fn_node = fn_mutated
        .iter_mut()
        .find(|n| n.addr == fn_addr)
        .expect("fn exists");
    *fn_node = node(
        ResourceKind::Function,
        "worker",
        json!({"runtime": "js-2", "memoryMb": 256}),
        vec![],
        DeletionPolicy::Delete,
    );
    let g_fn = ResourceGraph::new(fn_mutated).expect("g_fn");
    let p_fn = plan(&tgt, &g_fn, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    assert!(!p_fn.has_errors());
    let fn_change = p_fn
        .changes
        .iter()
        .find(|c| c.addr == fn_addr)
        .expect("fn change");
    assert_eq!(fn_change.action, ChangeAction::Replace);

    let r_fn = apply(&tgt, &g_fn, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply replace");
    assert!(r_fn.is_success());

    let p_after = plan(&tgt, &g_fn, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan after");
    assert!(
        p_after
            .changes
            .iter()
            .all(|c| c.action == ChangeAction::NoOp)
    );
}

#[tokio::test]
async fn replace_create_before_delete_updates_dependents_before_deleting_old() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let fn_addr = ResourceAddr::new(ResourceKind::Function, "ingest");
    let trig_addr = ResourceAddr::new(ResourceKind::Trigger, "on-order");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::Function,
            "ingest",
            json!({"runtime": "js-1"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "on-order",
            json!({"batchSize": 10}),
            vec![fn_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g1");

    assert!(
        apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1")
            .is_success()
    );
    let old_fn_id = state.load(&tgt).await.expect("load").inventory()[&fn_addr]
        .id
        .clone();
    cluster.clear_events();

    // Immutable change on Function (CreateBeforeDelete) + mutable update on dependent Trigger.
    let g2 = ResourceGraph::new(vec![
        node(
            ResourceKind::Function,
            "ingest",
            json!({"runtime": "js-2"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "on-order",
            json!({"batchSize": 25}),
            vec![fn_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g2");

    let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply g2");
    assert!(r2.is_success());

    let events = cluster.events();
    let create_new_fn = events
        .iter()
        .position(|e| e.op == FakeOp::Create && e.addr.as_ref() == Some(&fn_addr))
        .expect("create new fn");
    let update_trig = events
        .iter()
        .position(|e| e.op == FakeOp::Update && e.addr.as_ref() == Some(&trig_addr))
        .expect("update trig");
    let delete_old_fn = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.id == old_fn_id)
        .expect("delete old fn");

    assert!(create_new_fn < update_trig);
    assert!(update_trig < delete_old_fn);

    let new_fn_id = state.load(&tgt).await.expect("load").inventory()[&fn_addr]
        .id
        .clone();
    assert_ne!(new_fn_id, old_fn_id);
    assert!(
        !plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan")
            .has_changes()
    );
}

#[tokio::test]
async fn replace_delete_before_create_detaches_dependents_first() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let q_addr = ResourceAddr::new(ResourceKind::Queue, "orders");
    let trig_addr = ResourceAddr::new(ResourceKind::Trigger, "on-queue");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::Queue,
            "orders",
            json!({"fifo": false}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "on-queue",
            json!({"batchSize": 5}),
            vec![q_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g1");

    assert!(
        apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1")
            .is_success()
    );
    cluster.clear_events();

    // Immutable change `fifo` on Queue (DeleteBeforeCreate).
    let g2 = ResourceGraph::new(vec![
        node(
            ResourceKind::Queue,
            "orders",
            json!({"fifo": true}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "on-queue",
            json!({"batchSize": 5}),
            vec![q_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g2");

    let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply g2");
    assert!(r2.is_success());

    let events = cluster.events();
    let detach_trig = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&trig_addr))
        .expect("detach trig");
    let delete_q = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&q_addr))
        .expect("delete old queue");
    let create_q = events
        .iter()
        .position(|e| e.op == FakeOp::Create && e.addr.as_ref() == Some(&q_addr))
        .expect("create new queue");
    let recreate_trig = events
        .iter()
        .position(|e| e.op == FakeOp::Create && e.addr.as_ref() == Some(&trig_addr))
        .expect("recreate trig");

    assert!(detach_trig < delete_q);
    assert!(delete_q < create_q);
    assert!(create_q < recreate_trig);

    assert!(
        !plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan")
            .has_changes()
    );
}

#[tokio::test]
async fn replace_delete_before_create_rejects_data_dependent_detach() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let role_addr = ResourceAddr::new(ResourceKind::IamRole, "app-role");
    let bucket_addr = ResourceAddr::new(ResourceKind::Bucket, "data-bucket");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::IamRole,
            "app-role",
            json!({"immutable": "v1"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Bucket,
            "data-bucket",
            json!({"tag": "a"}),
            vec![role_addr.clone()],
            DeletionPolicy::Retain,
        ),
    ])
    .expect("g1");
    assert!(
        apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1")
            .is_success()
    );

    let g2 = ResourceGraph::new(vec![
        node(
            ResourceKind::IamRole,
            "app-role",
            json!({"immutable": "v2"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Bucket,
            "data-bucket",
            json!({"tag": "a"}),
            vec![role_addr.clone()],
            DeletionPolicy::Retain,
        ),
    ])
    .expect("g2");

    let p2 = plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan g2");
    assert!(matches!(
        p2.errors.as_slice(),
        [PlanError::DataDependentDetach { addr, dependent }]
        if *addr == role_addr && *dependent == bucket_addr
    ));
}

#[tokio::test]
async fn prune_orphans_retain_nodes_and_deletes_dependents_before_dependencies() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let keep_addr = ResourceAddr::new(ResourceKind::Bucket, "keep");
    let root_addr = ResourceAddr::new(ResourceKind::Bucket, "drop-root");
    let mid_addr = ResourceAddr::new(ResourceKind::BucketPolicy, "drop-mid");
    let leaf_addr = ResourceAddr::new(ResourceKind::Trigger, "drop-leaf");
    let stay_addr = ResourceAddr::new(ResourceKind::Queue, "stay");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "keep",
            json!({"tier": "hot"}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Bucket,
            "drop-root",
            json!({"tier": "tmp"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::BucketPolicy,
            "drop-mid",
            json!({"effect": "allow"}),
            vec![root_addr.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "drop-leaf",
            json!({"enabled": true}),
            vec![mid_addr.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Queue,
            "stay",
            json!({"fifo": false}),
            vec![],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g1");

    assert!(
        apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1")
            .is_success()
    );
    let keep_id = state.load(&tgt).await.expect("load").inventory()[&keep_addr]
        .id
        .clone();
    cluster.clear_events();

    // Remove `keep` (Retain) and the entire `drop-*` chain (Delete), keeping only `stay`.
    let g2 = ResourceGraph::new(vec![node(
        ResourceKind::Queue,
        "stay",
        json!({"fifo": false}),
        vec![],
        DeletionPolicy::Delete,
    )])
    .expect("g2");

    let p2 = plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan g2");
    assert_eq!(
        p2.changes
            .iter()
            .find(|c| c.addr == keep_addr)
            .expect("keep")
            .action,
        ChangeAction::Orphan
    );
    for addr in [&root_addr, &mid_addr, &leaf_addr] {
        assert_eq!(
            p2.changes
                .iter()
                .find(|c| c.addr == *addr)
                .expect("drop")
                .action,
            ChangeAction::Delete
        );
    }

    let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply g2");
    assert!(r2.is_success());

    // Retained node was NOT deleted live, yet was dropped from inventory.
    let live = cluster.live_resources();
    assert!(live.contains_key(&keep_id));
    let loaded = state.load(&tgt).await.expect("load");
    let inv = loaded.inventory();
    assert_eq!(inv.keys().cloned().collect::<Vec<_>>(), vec![stay_addr]);

    // Deleted chain ran in strict reverse topological order: leaf -> mid -> root.
    let events = cluster.events();
    assert!(
        !events.iter().any(|e| e.id == keep_id),
        "retained resource must never receive a delete call"
    );
    let del_leaf = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&leaf_addr))
        .expect("del leaf");
    let del_mid = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&mid_addr))
        .expect("del mid");
    let del_root = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&root_addr))
        .expect("del root");
    assert!(del_leaf < del_mid);
    assert!(del_mid < del_root);
}

#[tokio::test]
async fn expected_plan_digest_mismatch_returns_plan_stale_with_zero_mutations() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let g1 = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "assets",
        json!({"versioning": false}),
        vec![],
        DeletionPolicy::Retain,
    )])
    .expect("g1");
    let p1 = plan(&tgt, &g1, &state, &drivers, &PlanOptions::default())
        .await
        .expect("p1");

    // Mutate the desired graph so re-plan under lease yields a different digest.
    let g2 = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "assets",
        json!({"versioning": true}),
        vec![],
        DeletionPolicy::Retain,
    )])
    .expect("g2");

    let err = apply(
        &tgt,
        &g2,
        &state,
        &drivers,
        &ApplyOptions::with_expected_plan(&p1),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, EngineError::PlanStale { .. }));
    assert_eq!(cluster.total_mutations(), 0);
}

#[tokio::test]
async fn concurrent_applies_allow_one_holder_and_reject_other_with_stack_busy() {
    let cluster = Arc::new(FakeCluster::new());
    cluster.set_mutation_latency(Duration::from_millis(60));
    let state = Arc::new(InMemoryStackState::new());
    let drivers = cluster.registry(&state);
    let tgt = target();

    let graph = Arc::new(
        ResourceGraph::new(vec![
            node(
                ResourceKind::Bucket,
                "b1",
                json!({}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::Function,
                "f1",
                json!({"runtime": "js"}),
                vec![ResourceAddr::new(ResourceKind::Bucket, "b1")],
                DeletionPolicy::Delete,
            ),
        ])
        .expect("graph"),
    );

    let opts_a = ApplyOptions {
        holder: "holder-a".to_owned(),
        ..ApplyOptions::default()
    };
    let opts_b = ApplyOptions {
        holder: "holder-b".to_owned(),
        ..ApplyOptions::default()
    };

    let (res_a, res_b) = tokio::join!(
        apply(&tgt, &graph, state.as_ref(), &drivers, &opts_a),
        apply(&tgt, &graph, state.as_ref(), &drivers, &opts_b),
    );

    let (ok_count, busy_count) = match (res_a, res_b) {
        (Ok(r), Err(EngineError::StackBusy { .. })) if r.is_success() => (1, 1),
        (Err(EngineError::StackBusy { .. }), Ok(r)) if r.is_success() => (1, 1),
        (a, b) => panic!("expected exactly one Ok and one StackBusy, got ({a:?}, {b:?})"),
    };
    assert_eq!((ok_count, busy_count), (1, 1));
    // Exactly 2 creates (only the winning holder mutated).
    assert_eq!(cluster.total_mutations(), 2);
}

#[tokio::test]
async fn lease_renewal_keeps_lease_alive_and_expired_lease_allows_takeover() {
    // Part A: deterministic clock verifies TTL 30s takeover and fencing of stale lease.
    let clock = Arc::new(ManualClock::new(1_000));
    let state = InMemoryStackState::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let tgt = target();

    let lease1 = state
        .acquire_lease(&tgt, "holder-1", DEFAULT_LEASE_TTL)
        .await
        .expect("acquire 1");
    clock.advance(Duration::from_millis(29_999));
    assert!(matches!(
        state
            .acquire_lease(&tgt, "holder-2", DEFAULT_LEASE_TTL)
            .await,
        Err(StateError::StackBusy { .. })
    ));

    clock.advance(Duration::from_millis(1));
    let lease2 = state
        .acquire_lease(&tgt, "holder-2", DEFAULT_LEASE_TTL)
        .await
        .expect("takeover after 30s TTL");
    assert_ne!(lease1.token, lease2.token);

    // Stale holder is fenced on journal and commit.
    assert!(matches!(
        state
            .journal(
                &tgt,
                &lease1,
                JournalEntry::Removed {
                    addr: ResourceAddr::new(ResourceKind::Bucket, "x"),
                },
            )
            .await,
        Err(StateError::LeaseLost { .. })
    ));
    state.release_lease(&tgt, &lease2).await.expect("release");

    // Part B: background renewal extends a short-TTL lease across a multi-level apply.
    let cluster = Arc::new(FakeCluster::new());
    cluster.set_mutation_latency(Duration::from_millis(25));
    let real_state = InMemoryStackState::new();
    let drivers = cluster.registry(&real_state);

    let mut nodes = Vec::new();
    let mut prev: Option<ResourceAddr> = None;
    for i in 0..4 {
        let addr = ResourceAddr::new(ResourceKind::Queue, format!("q-{i}"));
        let deps = prev.into_iter().collect();
        nodes.push(node(
            ResourceKind::Queue,
            &format!("q-{i}"),
            json!({"step": i}),
            deps,
            DeletionPolicy::Delete,
        ));
        prev = Some(addr);
    }
    let g_chain = ResourceGraph::new(nodes).expect("chain");
    let opts = ApplyOptions {
        holder: "renewing-holder".to_owned(),
        lease_ttl: Duration::from_millis(60),
        lease_renew_interval: Duration::from_millis(15),
        ..ApplyOptions::default()
    };
    let report = apply(&tgt, &g_chain, &real_state, &drivers, &opts)
        .await
        .expect("apply survives past initial TTL via renewal");
    assert!(report.is_success());
    assert_eq!(report.applied.len(), 4);
}

#[tokio::test]
async fn crash_after_every_driver_mutation_converges_with_no_duplicate_creates() {
    // 10-node DAG across 4 topological levels mixing data, name-keyed, and server-ID kinds.
    let b1 = ResourceAddr::new(ResourceKind::Bucket, "b1");
    let t1 = ResourceAddr::new(ResourceKind::Table, "t1");
    let r1 = ResourceAddr::new(ResourceKind::IamRole, "r1");
    let q1 = ResourceAddr::new(ResourceKind::Queue, "q1");
    let bp1 = ResourceAddr::new(ResourceKind::BucketPolicy, "bp1");
    let fn1 = ResourceAddr::new(ResourceKind::Function, "fn1");
    let fn2 = ResourceAddr::new(ResourceKind::Function, "fn2");
    let tr1 = ResourceAddr::new(ResourceKind::Trigger, "tr1");
    let tr2 = ResourceAddr::new(ResourceKind::Trigger, "tr2");
    let ai1 = ResourceAddr::new(ResourceKind::AutoIndex, "ai1");

    let graph = Arc::new(
        ResourceGraph::new(vec![
            node(
                ResourceKind::Bucket,
                "b1",
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::Table,
                "t1",
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::IamRole,
                "r1",
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Queue,
                "q1",
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::BucketPolicy,
                "bp1",
                json!({"v": 1}),
                vec![b1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::AutoIndex,
                "ai1",
                json!({"v": 1}),
                vec![b1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Function,
                "fn1",
                json!({"v": 1}),
                vec![r1.clone(), t1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Function,
                "fn2",
                json!({"v": 1}),
                vec![r1.clone(), q1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Trigger,
                "tr1",
                json!({"v": 1}),
                vec![fn1.clone(), t1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Trigger,
                "tr2",
                json!({"v": 1}),
                vec![fn2.clone(), q1.clone()],
                DeletionPolicy::Delete,
            ),
        ])
        .expect("graph"),
    );

    let total_creates = graph.len();
    for crash_step in 1..=total_creates {
        let clock = Arc::new(ManualClock::new(10_000));
        let state = Arc::new(InMemoryStackState::with_clock(
            Arc::clone(&clock) as Arc<dyn Clock>
        ));
        let cluster = Arc::new(FakeCluster::new());
        let drivers = Arc::new(cluster.registry(&state));
        let tgt = target();

        let reached = Arc::new(Notify::new());
        cluster.set_crash_trigger(Some(CrashTrigger {
            target_seq: crash_step,
            reached: Arc::clone(&reached),
        }));

        // Run with concurrency = 1 so every single mutation step 1..=N is deterministically hit.
        let handle = {
            let tgt = tgt.clone();
            let graph = Arc::clone(&graph);
            let state = Arc::clone(&state);
            let drivers = Arc::clone(&drivers);
            tokio::spawn(async move {
                let opts = ApplyOptions {
                    concurrency: 1,
                    holder: "crashed-holder".to_owned(),
                    ..ApplyOptions::default()
                };
                apply(&tgt, &graph, state.as_ref(), &drivers, &opts).await
            })
        };

        reached.notified().await;
        handle.abort();
        let _ = handle.await;

        // Lease must still be held before TTL expiry.
        clock.advance(Duration::from_secs(10));
        let busy = apply(
            &tgt,
            &graph,
            state.as_ref(),
            &drivers,
            &ApplyOptions {
                holder: "early-resumer".to_owned(),
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(busy, Err(EngineError::StackBusy { .. })));

        // Advance past 30s TTL for takeover, disarm crash trigger, and resume.
        clock.advance(Duration::from_secs(21));
        cluster.set_crash_trigger(None);

        let resumed = apply(
            &tgt,
            &graph,
            state.as_ref(),
            &drivers,
            &ApplyOptions {
                holder: "resumer".to_owned(),
                ..ApplyOptions::default()
            },
        )
        .await
        .expect("resumed apply succeeds");
        assert!(resumed.is_success());
        assert!(
            resumed.resumed_pending >= 1,
            "crash step {crash_step} must leave at least one pending entry to resume"
        );

        // Verify convergence and zero duplicate creates.
        let rec = state.load(&tgt).await.expect("load");
        assert!(rec.pending().is_empty());
        assert_eq!(
            rec.inventory().keys().collect::<BTreeSet<_>>(),
            graph.nodes().keys().collect::<BTreeSet<_>>()
        );
        for addr in graph.nodes().keys() {
            assert_eq!(
                cluster.create_count(addr),
                1,
                "crash step {crash_step}: duplicate or missing create for {addr}"
            );
        }
        let post_plan = plan(
            &tgt,
            &graph,
            state.as_ref(),
            &drivers,
            &PlanOptions::default(),
        )
        .await
        .expect("post plan");
        assert!(
            post_plan
                .changes
                .iter()
                .all(|c| c.action == ChangeAction::NoOp),
            "crash step {crash_step}: expected all NoOp after resume"
        );
    }

    // Also verify crash after every mutation during an update + prune transition!
    let g_next = Arc::new(
        ResourceGraph::new(vec![
            node(
                ResourceKind::Bucket,
                "b1",
                json!({"v": 2}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::Table,
                "t1",
                json!({"v": 2}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::IamRole,
                "r1",
                json!({"v": 2}),
                vec![],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Function,
                "fn1",
                json!({"v": 2}),
                vec![r1.clone(), t1.clone()],
                DeletionPolicy::Delete,
            ),
            // Removed: bp1, ai1, q1, fn2, tr1, tr2 (all Delete).
        ])
        .expect("g_next"),
    );

    // 4 updates + 6 deletes = 10 driver mutations.
    for crash_step in 1..=10 {
        let clock = Arc::new(ManualClock::new(10_000));
        let state = Arc::new(InMemoryStackState::with_clock(
            Arc::clone(&clock) as Arc<dyn Clock>
        ));
        let cluster = Arc::new(FakeCluster::new());
        let drivers = Arc::new(cluster.registry(&state));
        let tgt = target();

        assert!(
            apply(
                &tgt,
                &graph,
                state.as_ref(),
                &drivers,
                &ApplyOptions::default()
            )
            .await
            .expect("seed g1")
            .is_success()
        );
        let base_mutations = cluster.total_mutations();

        let reached = Arc::new(Notify::new());
        cluster.set_crash_trigger(Some(CrashTrigger {
            target_seq: base_mutations + crash_step,
            reached: Arc::clone(&reached),
        }));

        let handle = {
            let tgt = tgt.clone();
            let g_next = Arc::clone(&g_next);
            let state = Arc::clone(&state);
            let drivers = Arc::clone(&drivers);
            tokio::spawn(async move {
                apply(
                    &tgt,
                    &g_next,
                    state.as_ref(),
                    &drivers,
                    &ApplyOptions {
                        concurrency: 1,
                        holder: "crash-v2".to_owned(),
                        ..ApplyOptions::default()
                    },
                )
                .await
            })
        };
        reached.notified().await;
        handle.abort();
        let _ = handle.await;

        clock.advance(Duration::from_secs(31));
        cluster.set_crash_trigger(None);

        let resumed = apply(
            &tgt,
            &g_next,
            state.as_ref(),
            &drivers,
            &ApplyOptions {
                holder: "resume-v2".to_owned(),
                ..ApplyOptions::default()
            },
        )
        .await
        .expect("resume v2");
        assert!(resumed.is_success());

        let rec = state.load(&tgt).await.expect("load");
        assert!(rec.pending().is_empty());
        assert_eq!(
            rec.inventory().keys().collect::<BTreeSet<_>>(),
            g_next.nodes().keys().collect::<BTreeSet<_>>()
        );
        for (addr, count) in cluster.all_create_counts() {
            assert!(
                count <= 1,
                "transition crash step {crash_step}: create count {count} > 1 for {addr}"
            );
        }
        assert!(
            !plan(
                &tgt,
                &g_next,
                state.as_ref(),
                &drivers,
                &PlanOptions::default()
            )
            .await
            .expect("post plan v2")
            .has_changes()
        );
    }

    let _ = (bp1, fn2, tr1, tr2, ai1);
}

#[tokio::test]
async fn driver_failure_stops_new_work_preserves_completed_work_and_converges_on_retry() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let a = ResourceAddr::new(ResourceKind::Bucket, "a");
    let b = ResourceAddr::new(ResourceKind::Function, "b");
    let c = ResourceAddr::new(ResourceKind::Trigger, "c");

    let graph = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Function,
            "b",
            json!({}),
            vec![a.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "c",
            json!({}),
            vec![b.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("graph");

    cluster.fail_next_create(b.clone());

    let report1 = apply(&tgt, &graph, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply returns report on driver error");
    assert!(!report1.is_success());
    assert_eq!(report1.failed.as_ref().expect("failed").addr, b);
    // Completed work (`a`) stays journaled (no rollback); downstream (`c`) never started.
    assert_eq!(cluster.create_count(&a), 1);
    assert_eq!(cluster.create_count(&b), 0);
    assert_eq!(cluster.create_count(&c), 0);
    let rec1 = state.load(&tgt).await.expect("load");
    assert!(rec1.inventory().contains_key(&a));

    // Next apply converges cleanly without recreating `a`.
    let report2 = apply(&tgt, &graph, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("retry apply");
    assert!(report2.is_success());
    assert_eq!(cluster.create_count(&a), 1);
    assert_eq!(cluster.create_count(&b), 1);
    assert_eq!(cluster.create_count(&c), 1);
    assert!(
        !plan(&tgt, &graph, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan")
            .has_changes()
    );

    // Transient update failure on `b` stops before `c`, then converges on retry.
    let g_upd = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "a",
            json!({"v": 2}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Function,
            "b",
            json!({"v": 2}),
            vec![a.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "c",
            json!({"v": 2}),
            vec![b.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g_upd");
    cluster.fail_next_update(b.clone());
    let r_upd1 = apply(&tgt, &g_upd, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("update fail report");
    assert_eq!(r_upd1.failed.as_ref().expect("failed update").addr, b);
    assert!(
        apply(&tgt, &g_upd, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("update retry")
            .is_success()
    );

    // Transient delete failure on `c` stops before deleting `b`, then converges on retry.
    let c_id = state.load(&tgt).await.expect("load").inventory()[&c]
        .id
        .clone();
    cluster.fail_next_delete(c_id);
    let g_prune = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "a",
        json!({"v": 2}),
        vec![],
        DeletionPolicy::Retain,
    )])
    .expect("g_prune");
    let r_del1 = apply(&tgt, &g_prune, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("delete fail report");
    assert_eq!(r_del1.failed.as_ref().expect("failed delete").addr, c);
    assert!(
        state
            .load(&tgt)
            .await
            .expect("load")
            .inventory()
            .contains_key(&b)
    );
    assert!(
        apply(&tgt, &g_prune, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("delete retry")
            .is_success()
    );
    assert!(
        !plan(&tgt, &g_prune, &state, &drivers, &PlanOptions::default())
            .await
            .expect("post prune plan")
            .has_changes()
    );
}

#[tokio::test]
async fn drift_reports_all_non_noop_changes() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let b = ResourceAddr::new(ResourceKind::Bucket, "assets");
    let q = ResourceAddr::new(ResourceKind::Queue, "events");
    let f = ResourceAddr::new(ResourceKind::Function, "handler");

    let graph = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "assets",
            json!({"tag": "prod"}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Queue,
            "events",
            json!({"timeout": 30}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Function,
            "handler",
            json!({"mem": 128}),
            vec![],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("graph");

    assert!(
        apply(&tgt, &graph, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply")
            .is_success()
    );

    let clean = drift(&tgt, &graph, &state, &drivers, &PlanOptions::default())
        .await
        .expect("drift clean");
    assert!(!clean.has_drift);
    assert!(clean.drifted.is_empty());

    let loaded = state.load(&tgt).await.expect("load");
    let inv = loaded.inventory();
    cluster.mutate_live(&inv[&b].id, json!({"tag": "tampered"}));
    cluster.delete_live(&inv[&q].id);

    let report = drift(&tgt, &graph, &state, &drivers, &PlanOptions::default())
        .await
        .expect("drift detected");
    assert!(report.has_drift);
    assert_eq!(report.drifted.len(), 2);
    assert!(
        report
            .drifted
            .iter()
            .all(|c| c.action != ChangeAction::NoOp)
    );
    assert!(
        report
            .drifted
            .iter()
            .any(|c| c.addr == b && c.action == ChangeAction::Update)
    );
    assert!(report.drifted.iter().any(|c| c.addr == q
        && c.action == ChangeAction::Create
        && c.reason == ChangeReason::DriftedDeleted));
    assert!(!report.drifted.iter().any(|c| c.addr == f));
}

#[tokio::test]
async fn plan_500_nodes_5ms_latency_concurrency_16_under_1s_bounded_parallelism() {
    let cluster = Arc::new(FakeCluster::new());
    cluster.set_describe_latency(Duration::from_millis(5));
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let nodes: Vec<ResourceNode> = (0..500)
        .map(|i| {
            let kind = ResourceKind::ALL[i % ResourceKind::ALL.len()];
            node(
                kind,
                &format!("res-{i:04}"),
                json!({"index": i}),
                vec![],
                kind.default_deletion_policy(),
            )
        })
        .collect();
    let graph = ResourceGraph::new(nodes).expect("500-node graph");

    cluster.reset_peak_describes();
    let start = Instant::now();
    let planned = plan(
        &tgt,
        &graph,
        &state,
        &drivers,
        &PlanOptions {
            concurrency: DEFAULT_CONCURRENCY,
        },
    )
    .await
    .expect("plan 500 nodes");
    let elapsed = start.elapsed();

    assert_eq!(planned.changes.len(), 500);
    assert!(!planned.has_errors());
    assert!(
        elapsed < Duration::from_secs(1),
        "planning 500 nodes at 5ms latency / concurrency 16 took {elapsed:?} (>= 1s)"
    );
    let peak = cluster.peak_describes();
    assert!(
        peak > 1 && peak <= DEFAULT_CONCURRENCY,
        "expected bounded parallelism 1 < peak <= {DEFAULT_CONCURRENCY}, got {peak}"
    );
}

#[tokio::test]
async fn property_1000_random_graphs_up_to_200_nodes_converge_idempotently() {
    let mut seed: u64 = 0x57AC_1501_2026_0001;
    let mut next_u64 = || {
        seed = splitmix64(seed.wrapping_add(model::hash::SPLITMIX_GAMMA));
        seed
    };

    let cluster_template_kinds = ResourceKind::ALL;

    for iter in 0..1_000usize {
        let cluster = Arc::new(FakeCluster::new());
        // Register all 12 kinds with varied replace strategies (default mix of CreateBeforeDelete & DeleteBeforeCreate).
        let state = InMemoryStackState::new();
        let mut drivers = DriverRegistry::new();
        for kind in cluster_template_kinds {
            let strat = if kind == ResourceKind::Function || kind == ResourceKind::Trigger {
                ReplaceStrategy::CreateBeforeDelete
            } else {
                ReplaceStrategy::DeleteBeforeCreate
            };
            drivers.register(Arc::new(
                FakeDriver::new(Arc::clone(&cluster), kind, &state).with_replace_strategy(strat),
            ));
        }

        let tgt = StackTarget::new("prop", format!("s-{iter}"), "main");

        // Size distributed across 1..=200 (ensuring top end 200 is exercised repeatedly).
        let n_nodes = if iter % 25 == 0 {
            200
        } else {
            ((next_u64() as usize) % 200) + 1
        };

        let mut nodes = Vec::with_capacity(n_nodes);
        let mut addrs: Vec<ResourceAddr> = Vec::with_capacity(n_nodes);

        for idx in 0..n_nodes {
            let kind = cluster_template_kinds[(next_u64() as usize) % cluster_template_kinds.len()];
            let addr = ResourceAddr::new(kind, format!("n{idx}"));
            let deletion = if (next_u64() & 1) == 0 {
                DeletionPolicy::Delete
            } else {
                DeletionPolicy::Retain
            };

            // Forward-only edges (dep_idx < idx) guarantee an acyclic DAG.
            let max_deps = idx.min(3);
            let dep_count = if max_deps == 0 {
                0
            } else {
                (next_u64() as usize) % (max_deps + 1)
            };
            let mut deps = Vec::with_capacity(dep_count);
            for _ in 0..dep_count {
                let dep_idx = (next_u64() as usize) % idx;
                deps.push(addrs[dep_idx].clone());
            }

            let desired = json!({
                "immutable": format!("imm-{}", next_u64() % 4),
                "mutable": next_u64() % 100,
            });
            nodes.push(
                ResourceNode::new(
                    addr.clone(),
                    format!("p-{iter}-{idx}"),
                    desired,
                    deps,
                    deletion,
                    false,
                )
                .expect("node"),
            );
            addrs.push(addr);
        }

        let g1 = ResourceGraph::new(nodes).expect("random DAG must be valid");

        // 1. Apply G1.
        let r1 = apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1");
        assert!(
            r1.is_success(),
            "iter {iter}: g1 apply failed: {:?}",
            r1.failed
        );

        // 2. Plan after apply gives all NoOp.
        let p1 = plan(&tgt, &g1, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan g1");
        assert!(!p1.has_errors(), "iter {iter}: unexpected plan errors");
        assert!(
            p1.changes.iter().all(|c| c.action == ChangeAction::NoOp),
            "iter {iter}: expected all NoOp after apply"
        );

        // 3. Applying twice performs zero driver mutations.
        let before_second = cluster.total_mutations();
        let r1_second = apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("second apply g1");
        assert!(r1_second.is_success());
        assert_eq!(
            cluster.total_mutations(),
            before_second,
            "iter {iter}: second apply must perform zero driver mutations"
        );

        // 4. Inventory equals graph.
        let rec1 = state.load(&tgt).await.expect("load rec1");
        assert_eq!(
            rec1.inventory().keys().collect::<BTreeSet<_>>(),
            g1.nodes().keys().collect::<BTreeSet<_>>(),
            "iter {iter}: inventory mismatch after g1"
        );

        // 5. Every 4th iteration also tests a transition G1 -> G2 (updates, prunes, orphans, additions).
        if iter % 4 == 0 {
            let mut next_nodes = Vec::new();
            let mut kept_addrs: BTreeSet<ResourceAddr> = BTreeSet::new();
            let mut orphan_ids: Vec<PhysicalId> = Vec::new();
            let mut deleted_ids: Vec<PhysicalId> = Vec::new();

            for n in g1.nodes().values() {
                // Keep ~70% of nodes whose dependencies are all kept (so graph remains closed).
                let deps_kept = n.deps.iter().all(|d| kept_addrs.contains(d));
                let keep = deps_kept && (next_u64() % 10) < 7;
                if keep {
                    let mut desired = n.desired.clone();
                    if (next_u64() & 1) == 0
                        && let Some(obj) = desired.as_object_mut()
                    {
                        obj.insert("mutable".to_owned(), json!(next_u64() % 1000));
                    }
                    kept_addrs.insert(n.addr.clone());
                    next_nodes.push(
                        ResourceNode::new(
                            n.addr.clone(),
                            n.physical.clone(),
                            desired,
                            n.deps.clone(),
                            n.deletion,
                            false,
                        )
                        .expect("node"),
                    );
                } else {
                    let pid = rec1.inventory()[&n.addr].id.clone();
                    match n.deletion {
                        DeletionPolicy::Retain => orphan_ids.push(pid),
                        DeletionPolicy::Delete => deleted_ids.push(pid),
                    }
                }
            }

            // Add 1..=3 new leaf nodes depending on kept nodes.
            let kept_vec: Vec<ResourceAddr> = kept_addrs.iter().cloned().collect();
            let extra = ((next_u64() as usize) % 3) + 1;
            for k in 0..extra {
                let kind =
                    cluster_template_kinds[(next_u64() as usize) % cluster_template_kinds.len()];
                let addr = ResourceAddr::new(kind, format!("added-{k}"));
                let deps = if kept_vec.is_empty() {
                    Vec::new()
                } else {
                    vec![kept_vec[(next_u64() as usize) % kept_vec.len()].clone()]
                };
                next_nodes.push(
                    ResourceNode::new(
                        addr,
                        format!("p-{iter}-added-{k}"),
                        json!({"immutable": "new", "mutable": k}),
                        deps,
                        DeletionPolicy::Delete,
                        false,
                    )
                    .expect("added node"),
                );
            }

            let g2 = ResourceGraph::new(next_nodes).expect("g2");
            let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
                .await
                .expect("apply g2");
            assert!(
                r2.is_success(),
                "iter {iter}: g2 apply failed: {:?}",
                r2.failed
            );

            let p2 = plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
                .await
                .expect("plan g2");
            assert!(
                p2.changes.iter().all(|c| c.action == ChangeAction::NoOp),
                "iter {iter}: expected all NoOp after g2 apply"
            );

            let before_g2_second = cluster.total_mutations();
            let r2_second = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
                .await
                .expect("second apply g2");
            assert!(r2_second.is_success());
            assert_eq!(cluster.total_mutations(), before_g2_second);

            // Inventory equals g2 (orphans dropped from inventory, still live; deleted gone live).
            let rec2 = state.load(&tgt).await.expect("load rec2");
            assert_eq!(
                rec2.inventory().keys().collect::<BTreeSet<_>>(),
                g2.nodes().keys().collect::<BTreeSet<_>>(),
                "iter {iter}: inventory mismatch after g2"
            );
            let live = cluster.live_resources();
            for oid in &orphan_ids {
                assert!(
                    live.contains_key(oid),
                    "iter {iter}: orphan {oid} must remain live"
                );
            }
            for did in &deleted_ids {
                assert!(
                    !live.contains_key(did),
                    "iter {iter}: pruned {did} must be deleted live"
                );
            }
        }
    }
}

#[tokio::test]
async fn resume_handles_pending_create_absent_live_and_deployment_record_json_roundtrip() {
    let clock = Arc::new(ManualClock::new(1_000));
    let state = InMemoryStackState::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry(&state);
    let tgt = target();

    let n1 = node(
        ResourceKind::Bucket,
        "uploads",
        json!({"versioning": true}),
        vec![],
        DeletionPolicy::Retain,
    );
    let graph = ResourceGraph::new(vec![n1.clone()]).expect("graph");

    // Simulate a crash right after journaling Pending::Create and BEFORE driver.create ran.
    let crashed_lease = state
        .acquire_lease(&tgt, "crashed-before-create", DEFAULT_LEASE_TTL)
        .await
        .expect("lease");
    state
        .journal(
            &tgt,
            &crashed_lease,
            JournalEntry::Pending(Pending {
                addr: n1.addr.clone(),
                op: PendingOp::Create,
                physical: n1.physical.clone(),
                desired_digest: n1.desired_digest.clone(),
                desired: n1.desired.clone(),
                operation_id: "interrupted-create".into(),
                bindings: vec![],
                deletion: n1.deletion,
                deps: vec![],
            }),
        )
        .await
        .expect("journal pending");

    // Takeover after TTL expiry: resume sees Live::Absent -> clears pending -> creates once.
    clock.advance(Duration::from_secs(31));
    let report = apply(&tgt, &graph, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("resume apply");
    assert!(report.is_success());
    assert_eq!(report.resumed_pending, 1);
    assert_eq!(cluster.create_count(&n1.addr), 1);

    // DeploymentRecord JSON serialization round-trip (inventory keyed by ResourceAddr).
    let rec = state.load(&tgt).await.expect("load");
    let encoded = serde_json::to_vec(&rec).expect("serialize DeploymentRecord");
    let decoded: DeploymentRecord =
        serde_json::from_slice(&encoded).expect("deserialize DeploymentRecord");
    assert_eq!(decoded, rec);
}

#[tokio::test]
async fn crash_mid_create_before_delete_replace_converges_without_duplicate_creates() {
    let fn_addr = ResourceAddr::new(ResourceKind::Function, "worker");
    let trig_addr = ResourceAddr::new(ResourceKind::Trigger, "hook");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::Function,
            "worker",
            json!({"runtime": "js-1"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "hook",
            json!({"batch": 10}),
            vec![fn_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g1");
    let g2 = Arc::new(
        ResourceGraph::new(vec![
            node(
                ResourceKind::Function,
                "worker",
                json!({"runtime": "js-2"}),
                vec![],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Trigger,
                "hook",
                json!({"batch": 20}),
                vec![fn_addr.clone()],
                DeletionPolicy::Delete,
            ),
        ])
        .expect("g2"),
    );

    // Replace has 3 mutations: 1=create new fn, 2=update trigger, 3=delete old fn.
    for crash_step in 1..=3 {
        let clock = Arc::new(ManualClock::new(5_000));
        let state = Arc::new(InMemoryStackState::with_clock(
            Arc::clone(&clock) as Arc<dyn Clock>
        ));
        let cluster = Arc::new(FakeCluster::new());
        let drivers = Arc::new(cluster.registry(&state));
        let tgt = target();

        assert!(
            apply(
                &tgt,
                &g1,
                state.as_ref(),
                &drivers,
                &ApplyOptions::default()
            )
            .await
            .expect("seed g1")
            .is_success()
        );
        let base_mutations = cluster.total_mutations();
        let initial_fn_creates = cluster.create_count(&fn_addr);

        let reached = Arc::new(Notify::new());
        cluster.set_crash_trigger(Some(CrashTrigger {
            target_seq: base_mutations + crash_step,
            reached: Arc::clone(&reached),
        }));

        let handle = {
            let tgt = tgt.clone();
            let g2 = Arc::clone(&g2);
            let state = Arc::clone(&state);
            let drivers = Arc::clone(&drivers);
            tokio::spawn(async move {
                apply(
                    &tgt,
                    &g2,
                    state.as_ref(),
                    &drivers,
                    &ApplyOptions {
                        concurrency: 1,
                        holder: "crash-replace".to_owned(),
                        ..ApplyOptions::default()
                    },
                )
                .await
            })
        };
        reached.notified().await;
        handle.abort();
        let _ = handle.await;

        clock.advance(Duration::from_secs(31));
        cluster.set_crash_trigger(None);

        let resumed = apply(
            &tgt,
            &g2,
            state.as_ref(),
            &drivers,
            &ApplyOptions::default(),
        )
        .await
        .expect("resume replace");
        assert!(resumed.is_success());

        // Exactly 1 replacement create for `worker` (no duplicate creates after crash!).
        assert_eq!(
            cluster.create_count(&fn_addr) - initial_fn_creates,
            1,
            "crash step {crash_step}: expected exactly 1 replacement create"
        );
        assert_eq!(
            cluster.create_count(&trig_addr),
            1,
            "crash step {crash_step}: trigger should only be updated, never recreated"
        );
        // Old function must be cleaned up (only 2 live resources total: new fn + trigger).
        assert_eq!(
            cluster.live_resources().len(),
            2,
            "crash step {crash_step}: old replaced resource must not leak"
        );
        assert!(
            !plan(&tgt, &g2, state.as_ref(), &drivers, &PlanOptions::default())
                .await
                .expect("plan after replace resume")
                .has_changes()
        );
    }
}

#[tokio::test]
async fn expected_plan_digest_matching_allows_apply_to_succeed() {
    let cluster = Arc::new(FakeCluster::new());
    let state = InMemoryStackState::new();
    let drivers = cluster.registry(&state);
    let tgt = target();

    let graph = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "assets",
        json!({"versioning": true}),
        vec![],
        DeletionPolicy::Retain,
    )])
    .expect("graph");

    let planned = plan(&tgt, &graph, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    let report = apply(
        &tgt,
        &graph,
        &state,
        &drivers,
        &ApplyOptions::with_expected_plan(&planned),
    )
    .await
    .expect("matching plan digest succeeds");
    assert!(report.is_success());
    assert_eq!(report.plan_digest, planned.plan_digest);
    assert_eq!(report.generation, 1);
}

struct RecoveryFixture {
    clock: Arc<ManualClock>,
    state: Arc<InMemoryStackState>,
    cluster: Arc<FakeCluster>,
    drivers: Arc<DriverRegistry>,
}

impl RecoveryFixture {
    fn new() -> Self {
        let clock = Arc::new(ManualClock::new(1_000));
        let state = Arc::new(InMemoryStackState::with_clock(
            Arc::clone(&clock) as Arc<dyn Clock>
        ));
        let cluster = Arc::new(FakeCluster::new());
        let drivers = Arc::new(cluster.registry(&state));
        Self {
            clock,
            state,
            cluster,
            drivers,
        }
    }

    async fn apply(&self, graph: &ResourceGraph) -> stack::engine::ApplyReport {
        apply(
            &target(),
            graph,
            self.state.as_ref(),
            &self.drivers,
            &ApplyOptions::default(),
        )
        .await
        .unwrap_or_else(|err| panic!("apply: {err}"))
    }

    async fn plan(&self, graph: &ResourceGraph) -> Plan {
        plan(
            &target(),
            graph,
            self.state.as_ref(),
            &self.drivers,
            &PlanOptions::default(),
        )
        .await
        .unwrap_or_else(|err| panic!("plan: {err}"))
    }

    async fn record(&self) -> DeploymentRecord {
        self.state
            .load(&target())
            .await
            .unwrap_or_else(|err| panic!("load record: {err}"))
    }

    async fn apply_pinned(&self, graph: &ResourceGraph) -> stack::engine::ApplyReport {
        let planned = self.plan(graph).await;
        assert!(!planned.has_errors(), "{:?}", planned.errors);
        let report = apply(
            &target(),
            graph,
            self.state.as_ref(),
            &self.drivers,
            &ApplyOptions::with_expected_plan(&planned),
        )
        .await
        .unwrap_or_else(|err| panic!("pending-aware pinned apply: {err}"));
        assert!(report.is_success(), "{:?}", report.failed);
        assert_eq!(report.plan_digest, planned.plan_digest);
        report
    }

    fn start(
        &self,
        graph: &ResourceGraph,
        options: ApplyOptions,
    ) -> tokio::task::JoinHandle<Result<stack::engine::ApplyReport, EngineError>> {
        let state = self.state.clone();
        let drivers = self.drivers.clone();
        let graph = graph.clone();
        tokio::spawn(
            async move { apply(&target(), &graph, state.as_ref(), &drivers, &options).await },
        )
    }

    async fn crash(&self, graph: &ResourceGraph, step: usize) {
        let reached = Arc::new(Notify::new());
        self.cluster.set_crash_trigger(Some(CrashTrigger {
            target_seq: self.cluster.total_mutations() + step,
            reached: reached.clone(),
        }));
        let handle = self.start(
            graph,
            ApplyOptions {
                concurrency: 1,
                ..ApplyOptions::default()
            },
        );
        tokio::time::timeout(Duration::from_secs(2), reached.notified())
            .await
            .unwrap_or_else(|err| panic!("crash boundary reached: {err}"));
        handle.abort();
        assert!(matches!(handle.await, Err(err) if err.is_cancelled()));
        self.cluster.set_crash_trigger(None);
        self.clock.advance(Duration::from_secs(31));
    }

    async fn assert_rejected_without_mutations(
        &self,
        graph: &ResourceGraph,
        invalid: &ResourceGraph,
    ) {
        let before = self.record().await;
        let mutations = self.cluster.total_mutations();
        assert!(matches!(
            apply(
                &target(),
                graph,
                self.state.as_ref(),
                &self.drivers,
                &ApplyOptions {
                    expected_plan_digest: Some("stale".into()),
                    ..ApplyOptions::default()
                }
            )
            .await,
            Err(EngineError::PlanStale { .. })
        ));
        assert_eq!(self.record().await, before);
        assert_eq!(self.cluster.total_mutations(), mutations);
        assert!(matches!(
            apply(
                &target(),
                invalid,
                self.state.as_ref(),
                &self.drivers,
                &ApplyOptions::default()
            )
            .await,
            Err(EngineError::PlanErrors(_))
        ));
        assert_eq!(self.record().await, before);
        assert_eq!(self.cluster.total_mutations(), mutations);
    }
}

fn graph_from(nodes: Vec<ResourceNode>) -> ResourceGraph {
    ResourceGraph::new(nodes).unwrap_or_else(|err| panic!("valid graph: {err}"))
}

fn replacement_pair() -> (ResourceNode, ResourceNode, ResourceNode) {
    let old = node(
        ResourceKind::Function,
        "parent",
        json!({"runtime": "v1"}),
        vec![],
        DeletionPolicy::Delete,
    );
    let new = node(
        ResourceKind::Function,
        "parent",
        json!({"runtime": "v2"}),
        vec![],
        DeletionPolicy::Delete,
    );
    let child = node(
        ResourceKind::Trigger,
        "child",
        json!({"batch": 10}),
        vec![old.addr.clone()],
        DeletionPolicy::Delete,
    );
    (old, new, child)
}

#[tokio::test]
async fn failed_wide_create_update_and_prune_waves_drain_without_scheduling_queued_items() {
    let f = RecoveryFixture::new();
    let nodes: Vec<_> = (0..6)
        .map(|i| {
            node(
                ResourceKind::Queue,
                &format!("wide-{i}"),
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Delete,
            )
        })
        .collect();
    let graph = graph_from(nodes.clone());
    let opts = ApplyOptions {
        concurrency: 2,
        ..ApplyOptions::default()
    };
    f.cluster.fail_next_create(nodes[0].addr.clone());
    let failed = apply(&target(), &graph, f.state.as_ref(), &f.drivers, &opts)
        .await
        .expect("create failure report");
    assert_eq!(failed.failed.unwrap().addr, nodes[0].addr);
    assert_eq!(
        f.cluster.create_count(&nodes[1].addr),
        1,
        "already dispatched work drains"
    );
    for n in &nodes[2..] {
        assert_eq!(f.cluster.create_count(&n.addr), 0);
    }
    assert!(f.apply(&graph).await.is_success());

    let changed = graph_from(
        (0..6)
            .map(|i| {
                node(
                    ResourceKind::Queue,
                    &format!("wide-{i}"),
                    json!({"v": 2}),
                    vec![],
                    DeletionPolicy::Delete,
                )
            })
            .collect(),
    );
    f.cluster.clear_events();
    f.cluster.fail_next_update(nodes[0].addr.clone());
    let failed = apply(&target(), &changed, f.state.as_ref(), &f.drivers, &opts)
        .await
        .expect("update failure report");
    assert_eq!(failed.failed.unwrap().addr, nodes[0].addr);
    assert!(
        f.cluster
            .events()
            .iter()
            .all(|e| e.addr.as_ref() == Some(&nodes[1].addr))
    );
    assert_eq!(f.cluster.events().len(), 1);
    assert!(f.apply(&changed).await.is_success());

    let before = f.record().await;
    f.cluster.clear_events();
    f.cluster
        .fail_next_delete(before.inventory()[&nodes[0].addr].id.clone());
    let empty = graph_from(vec![]);
    let failed = apply(&target(), &empty, f.state.as_ref(), &f.drivers, &opts)
        .await
        .expect("prune failure report");
    assert_eq!(failed.failed.unwrap().addr, nodes[0].addr);
    assert_eq!(f.cluster.events().len(), 1);
    assert_eq!(f.cluster.events()[0].addr.as_ref(), Some(&nodes[1].addr));
    assert!(f.apply(&empty).await.is_success());
    assert!(f.cluster.live_resources().is_empty());
}

#[tokio::test]
async fn failed_wide_detach_wave_stops_before_replacing_parent() {
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let parent = node(
        ResourceKind::Queue,
        "parent",
        json!({"fifo":false}),
        vec![],
        DeletionPolicy::Delete,
    );
    let children: Vec<_> = (0..6)
        .map(|i| {
            node(
                ResourceKind::Trigger,
                &format!("child-{i}"),
                json!({}),
                vec![parent.addr.clone()],
                DeletionPolicy::Delete,
            )
        })
        .collect();
    let g1 = graph_from(
        std::iter::once(parent.clone())
            .chain(children.clone())
            .collect(),
    );
    assert!(f.apply(&g1).await.is_success());
    let old = f.record().await;
    let changed = node(
        ResourceKind::Queue,
        "parent",
        json!({"fifo":true}),
        vec![],
        DeletionPolicy::Delete,
    );
    let g2 = graph_from(std::iter::once(changed).chain(children.clone()).collect());
    f.cluster.clear_events();
    f.cluster
        .fail_next_delete(old.inventory()[&children[0].addr].id.clone());
    let failed = apply(
        &target(),
        &g2,
        f.state.as_ref(),
        &f.drivers,
        &ApplyOptions {
            concurrency: 2,
            ..ApplyOptions::default()
        },
    )
    .await
    .expect("detach failure report");
    assert_eq!(failed.failed.unwrap().addr, children[0].addr);
    assert_eq!(f.cluster.events().len(), 1);
    assert_eq!(f.cluster.events()[0].addr.as_ref(), Some(&children[1].addr));
    assert!(
        f.cluster
            .live_resources()
            .contains_key(&old.inventory()[&parent.addr].id)
    );
    assert!(f.apply(&g2).await.is_success());
}

#[tokio::test]
async fn pending_replacement_and_prune_are_read_only_until_plan_validation() {
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let (old, new, child) = replacement_pair();
    let g1 = graph_from(vec![old.clone(), child.clone()]);
    let g2 = graph_from(vec![new.clone(), child.clone()]);
    assert!(f.apply(&g1).await.is_success());
    let old_id = f.record().await.inventory()[&old.addr].id.clone();
    f.crash(&g2, 1).await;
    assert_eq!(f.record().await.pending().len(), 1);
    assert!(f.cluster.live_resources().contains_key(&old_id));

    let unowned = node(
        ResourceKind::Queue,
        "unowned",
        json!({}),
        vec![],
        DeletionPolicy::Delete,
    );
    f.cluster.seed_live(
        unowned.addr.kind,
        unowned.physical.clone(),
        "unowned-id",
        unowned.desired.clone(),
    );
    let invalid = graph_from(vec![new.clone(), child.clone(), unowned.clone()]);
    f.assert_rejected_without_mutations(&g2, &invalid).await;
    f.apply_pinned(&g2).await;
    assert!(!f.cluster.live_resources().contains_key(&old_id));
    assert!(f.record().await.retiring().is_empty());

    let only_parent = graph_from(vec![new.clone()]);
    f.crash(&only_parent, 1).await;
    assert!(matches!(
        f.record()
            .await
            .pending()
            .values()
            .next()
            .expect("pending")
            .op,
        PendingOp::Delete { .. }
    ));
    f.assert_rejected_without_mutations(&only_parent, &graph_from(vec![new, unowned]))
        .await;
    let report = f.apply_pinned(&only_parent).await;
    assert_eq!(report.resumed_pending, 1);
    assert!(f.record().await.pending().is_empty());
    assert_eq!(f.record().await.inventory().len(), 1);
}

#[tokio::test]
async fn unchanged_and_removed_dependents_are_reconciled_before_old_identity_at_every_crash_boundary()
 {
    for step in 1..=4 {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let (old, new, child) = replacement_pair();
        let removed = node(
            ResourceKind::Trigger,
            "removed",
            json!({}),
            vec![old.addr.clone()],
            DeletionPolicy::Delete,
        );
        let g1 = graph_from(vec![old.clone(), child.clone(), removed.clone()]);
        let g2 = graph_from(vec![new, child.clone()]);
        assert!(f.apply(&g1).await.is_success());
        let before = f.record().await;
        let old_id = before.inventory()[&old.addr].id.clone();
        let removed_id = before.inventory()[&removed.addr].id.clone();
        let plan = f.plan(&g2).await;
        assert!(
            plan.changes
                .iter()
                .any(|c| c.addr == child.addr && c.action == ChangeAction::Update)
        );
        f.cluster.clear_events();
        f.crash(&g2, step).await;
        f.apply_pinned(&g2).await;
        let after = f.record().await;
        let new_id = &after.inventory()[&old.addr].id;
        let live = f.cluster.live_resources();
        assert_ne!(new_id, &old_id);
        assert_eq!(
            live[&after.inventory()[&child.addr].id].bindings,
            vec![stack::engine::DependencyBinding {
                addr: old.addr.clone(),
                id: new_id.clone()
            }]
        );
        assert_eq!(live.len(), 2);
        assert_eq!(f.cluster.create_count(&old.addr), 2);
        let events = f.cluster.events();
        let update = events
            .iter()
            .position(|e| e.op == FakeOp::Update && e.addr.as_ref() == Some(&child.addr))
            .unwrap();
        let prune = events
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.id == removed_id)
            .unwrap();
        let retire = events
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.id == old_id)
            .unwrap();
        assert!(
            update < retire && prune < retire,
            "crash at {step}: {events:?}"
        );
        assert!(after.pending().is_empty() && after.retiring().is_empty());
    }
}

#[tokio::test]
async fn delete_first_validates_removed_retained_and_data_nodes_in_old_transitive_closure() {
    for (leaf_kind, policy) in [
        (ResourceKind::Function, DeletionPolicy::Retain),
        (ResourceKind::Bucket, DeletionPolicy::Delete),
    ] {
        let f = RecoveryFixture::new();
        let old = node(
            ResourceKind::Queue,
            "parent",
            json!({"fifo": false}),
            vec![],
            DeletionPolicy::Delete,
        );
        let new = node(
            ResourceKind::Queue,
            "parent",
            json!({"fifo": true}),
            vec![],
            DeletionPolicy::Delete,
        );
        let mid = node(
            ResourceKind::Trigger,
            "mid",
            json!({}),
            vec![old.addr.clone()],
            DeletionPolicy::Delete,
        );
        let leaf = node(leaf_kind, "leaf", json!({}), vec![mid.addr.clone()], policy);
        let g1 = graph_from(vec![old.clone(), mid, leaf.clone()]);
        let g2 = graph_from(vec![new]);
        assert!(f.apply(&g1).await.is_success());
        let before = f.record().await;
        let mutations = f.cluster.total_mutations();
        let planned = f.plan(&g2).await;
        assert!(planned.errors.iter().any(|error| match error {
            PlanError::DataDependentDetach { addr, dependent } if leaf_kind.is_data_kind() =>
                addr == &old.addr && dependent == &leaf.addr,
            PlanError::RetainedDependentDetach { addr, dependent }
                if policy == DeletionPolicy::Retain =>
                addr == &old.addr && dependent == &leaf.addr,
            _ => false,
        }));
        if policy == DeletionPolicy::Retain {
            assert!(
                planned
                    .changes
                    .iter()
                    .any(|c| c.addr == leaf.addr && c.action == ChangeAction::Orphan)
            );
        }
        assert!(matches!(
            apply(
                &target(),
                &g2,
                f.state.as_ref(),
                &f.drivers,
                &ApplyOptions::default()
            )
            .await,
            Err(EngineError::PlanErrors(_))
        ));
        assert_eq!(f.record().await, before);
        assert_eq!(f.cluster.total_mutations(), mutations);
    }
}

#[tokio::test]
async fn delete_first_detaches_transitive_old_edges_even_when_desired_edges_change() {
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let old = node(
        ResourceKind::Queue,
        "parent",
        json!({"fifo": false}),
        vec![],
        DeletionPolicy::Delete,
    );
    let new = node(
        ResourceKind::Queue,
        "parent",
        json!({"fifo": true}),
        vec![],
        DeletionPolicy::Delete,
    );
    let mid = node(
        ResourceKind::Trigger,
        "mid",
        json!({}),
        vec![old.addr.clone()],
        DeletionPolicy::Delete,
    );
    let leaf = node(
        ResourceKind::Function,
        "leaf",
        json!({}),
        vec![mid.addr.clone()],
        DeletionPolicy::Delete,
    );
    let g1 = graph_from(vec![old.clone(), mid.clone(), leaf.clone()]);
    let g2 = graph_from(vec![
        new,
        node(
            ResourceKind::Function,
            "leaf",
            json!({}),
            vec![],
            DeletionPolicy::Delete,
        ),
    ]);
    assert!(f.apply(&g1).await.is_success());
    let p = f.plan(&g2).await;
    assert_eq!(
        p.detach,
        vec![vec![leaf.addr.clone()], vec![mid.addr.clone()]]
    );
    assert!(
        p.changes
            .iter()
            .any(|c| c.addr == leaf.addr && c.action == ChangeAction::Replace)
    );
    f.cluster.clear_events();
    f.apply_pinned(&g2).await;
    let events = f.cluster.events();
    assert_eq!(events[0].addr.as_ref(), Some(&leaf.addr));
    assert_eq!(events[1].addr.as_ref(), Some(&mid.addr));
    assert!(
        events
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&old.addr))
            .unwrap()
            > 1
    );
    assert_eq!(f.cluster.live_resources().len(), 2);
}

#[tokio::test]
async fn immutable_adoption_is_a_replacement_and_live_data_dependents_block_in_any_describe_order()
{
    for dependent_kind in [ResourceKind::Trigger, ResourceKind::Bucket] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let mut root = node(
            ResourceKind::Queue,
            "adopt-root",
            json!({"fifo": true}),
            vec![],
            DeletionPolicy::Delete,
        );
        let mut dependent = node(
            dependent_kind,
            "adopt-child",
            json!({}),
            vec![root.addr.clone()],
            DeletionPolicy::Delete,
        );
        root.adopt = true;
        dependent.adopt = true;
        let root_id: PhysicalId = "external-root".into();
        let dep_id: PhysicalId = "external-child".into();
        f.cluster.seed_live(
            root.addr.kind,
            root.physical.clone(),
            root_id.clone(),
            json!({"fifo":false}),
        );
        f.cluster.seed_live(
            dependent.addr.kind,
            dependent.physical.clone(),
            dep_id.clone(),
            json!({}),
        );
        f.cluster.bind_live(
            &dep_id,
            vec![stack::engine::DependencyBinding {
                addr: root.addr.clone(),
                id: root_id.clone(),
            }],
        );
        let graph = graph_from(vec![root.clone(), dependent.clone()]);
        f.cluster
            .set_kind_describe_latency(root.addr.kind, Duration::from_millis(10));
        let first = f.plan(&graph).await;
        f.cluster
            .set_kind_describe_latency(root.addr.kind, Duration::ZERO);
        f.cluster
            .set_kind_describe_latency(dependent.addr.kind, Duration::from_millis(10));
        let second = f.plan(&graph).await;
        assert_eq!(first, second);
        assert!(
            first
                .changes
                .iter()
                .any(|c| c.addr == root.addr && c.action == ChangeAction::Replace)
        );
        if dependent_kind.is_data_kind() {
            assert!(
                matches!(first.errors.as_slice(), [PlanError::DataDependentDetach { addr, dependent: d }]
                if *addr == root.addr && *d == dependent.addr)
            );
            assert!(matches!(
                apply(
                    &target(),
                    &graph,
                    f.state.as_ref(),
                    &f.drivers,
                    &ApplyOptions::default()
                )
                .await,
                Err(EngineError::PlanErrors(_))
            ));
            assert_eq!(f.cluster.total_mutations(), 0);
        } else {
            assert_eq!(first.detach, vec![vec![dependent.addr.clone()]]);
            f.apply_pinned(&graph).await;
            let events = f.cluster.events();
            assert_eq!(events[0].id, dep_id);
            assert_eq!(events[0].op, FakeOp::Delete);
            assert_eq!(events[1].id, root_id);
            assert_eq!(events[1].op, FakeOp::Delete);
        }
    }
}

#[tokio::test]
async fn interrupted_drift_recreation_recovers_new_server_id_exactly_once() {
    let f = RecoveryFixture::new();
    let (old, _, _) = replacement_pair();
    let graph = graph_from(vec![old.clone()]);
    assert!(f.apply(&graph).await.is_success());
    let old_id = f.record().await.inventory()[&old.addr].id.clone();
    assert!(f.cluster.delete_live(&old_id));
    f.crash(&graph, 1).await;
    assert_eq!(f.record().await.inventory()[&old.addr].id, old_id);
    f.apply_pinned(&graph).await;
    let recovered = f.record().await;
    assert_ne!(recovered.inventory()[&old.addr].id, old_id);
    assert_eq!(f.cluster.create_count(&old.addr), 2);
    assert_eq!(f.cluster.live_resources().len(), 1);
    assert!(!f.plan(&graph).await.has_changes());
}

#[tokio::test]
async fn takeover_resolves_journaled_physical_identity_not_incoming_name() {
    let f = RecoveryFixture::new();
    let (old, mut renamed, _) = replacement_pair();
    renamed.physical = "different-physical".into();
    f.crash(&graph_from(vec![old.clone()]), 1).await;
    let old_id = f.cluster.live_resources().into_keys().next().unwrap();
    let unrelated = node(
        ResourceKind::Function,
        "unrelated",
        json!({}),
        vec![],
        DeletionPolicy::Delete,
    );
    f.cluster.seed_live(
        unrelated.addr.kind,
        renamed.physical.clone(),
        "unrelated-id",
        json!({}),
    );
    let incoming = graph_from(vec![renamed.clone()]);
    let before = f.record().await;
    assert!(f.plan(&incoming).await.has_errors());
    assert_eq!(f.record().await, before);
    assert!(f.cluster.delete_live(&"unrelated-id".into()));
    f.apply_pinned(&incoming).await;
    let rec = f.record().await;
    assert_eq!(rec.inventory()[&old.addr].physical, renamed.physical);
    assert!(!f.cluster.live_resources().contains_key(&old_id));
    assert_eq!(f.cluster.create_count(&old.addr), 2);

    let f = RecoveryFixture::new();
    let (old, new, child) = replacement_pair();
    f.cluster.enforce_dependencies();
    assert!(
        f.apply(&graph_from(vec![old.clone(), child.clone()]))
            .await
            .is_success()
    );
    f.crash(&graph_from(vec![new.clone(), child.clone()]), 1)
        .await;
    renamed = new;
    renamed.physical = "third-physical".into();
    f.apply_pinned(&graph_from(vec![renamed.clone(), child.clone()]))
        .await;
    let rec = f.record().await;
    assert_eq!(rec.inventory()[&old.addr].physical, renamed.physical);
    assert_eq!(f.cluster.create_count(&old.addr), 3);
    assert_eq!(f.cluster.live_resources().len(), 2);
    assert!(rec.retiring().is_empty());

    let f = RecoveryFixture::new();
    let mut retained = old;
    retained.deletion = DeletionPolicy::Retain;
    f.crash(&graph_from(vec![retained.clone()]), 1).await;
    let retained_id = f.cluster.live_resources().into_keys().next().unwrap();
    f.apply_pinned(&graph_from(vec![])).await;
    assert!(f.record().await.inventory().is_empty());
    assert!(f.cluster.live_resources().contains_key(&retained_id));
}

#[tokio::test]
async fn physical_aliases_and_logical_renames_cannot_claim_existing_owned_identity() {
    let f = RecoveryFixture::new();
    let mut a = node(
        ResourceKind::Queue,
        "alias-a",
        json!({}),
        vec![],
        DeletionPolicy::Delete,
    );
    let mut b = node(
        ResourceKind::Queue,
        "alias-b",
        json!({}),
        vec![],
        DeletionPolicy::Delete,
    );
    a.adopt = true;
    b.adopt = true;
    f.cluster
        .seed_live(a.addr.kind, a.physical.clone(), "one-id", json!({}));
    f.cluster
        .seed_alias(b.addr.kind, b.physical.clone(), "one-id".into());
    let graph = graph_from(vec![a, b]);
    assert!(
        f.plan(&graph)
            .await
            .errors
            .iter()
            .any(|e| matches!(e, PlanError::PhysicalConflict { .. }))
    );
    assert!(matches!(
        apply(
            &target(),
            &graph,
            f.state.as_ref(),
            &f.drivers,
            &ApplyOptions::default()
        )
        .await,
        Err(EngineError::PlanErrors(_))
    ));
    assert_eq!(f.cluster.total_mutations(), 0);
    assert!(f.record().await.inventory().is_empty());

    for policy in [DeletionPolicy::Delete, DeletionPolicy::Retain] {
        let f = RecoveryFixture::new();
        let old = node(ResourceKind::Queue, "old", json!({}), vec![], policy);
        assert!(f.apply(&graph_from(vec![old.clone()])).await.is_success());
        let mut renamed = node(ResourceKind::Queue, "renamed", json!({}), vec![], policy);
        renamed.physical = old.physical.clone();
        renamed.adopt = true;
        let next = graph_from(vec![renamed]);
        let before = f.record().await;
        let mutations = f.cluster.total_mutations();
        assert!(
            f.plan(&next)
                .await
                .errors
                .iter()
                .any(|e| matches!(e, PlanError::PhysicalConflict { .. }))
        );
        assert!(matches!(
            apply(
                &target(),
                &next,
                f.state.as_ref(),
                &f.drivers,
                &ApplyOptions::default()
            )
            .await,
            Err(EngineError::PlanErrors(_))
        ));
        assert_eq!(f.record().await, before);
        assert_eq!(f.cluster.total_mutations(), mutations);
    }
}

#[tokio::test]
async fn pending_orphan_recovers_without_a_registered_driver() {
    let f = RecoveryFixture::new();
    let retained = node(
        ResourceKind::Bucket,
        "retained",
        json!({}),
        vec![],
        DeletionPolicy::Retain,
    );
    assert!(
        f.apply(&graph_from(vec![retained.clone()]))
            .await
            .is_success()
    );
    let id = f.record().await.inventory()[&retained.addr].id.clone();
    let lease = f
        .state
        .acquire_lease(&target(), "crashed", DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    f.state
        .journal(
            &target(),
            &lease,
            JournalEntry::Pending(Pending {
                addr: retained.addr,
                op: PendingOp::Orphan,
                physical: retained.physical,
                desired: retained.desired,
                desired_digest: retained.desired_digest,
                operation_id: "orphan-interruption".into(),
                deletion: retained.deletion,
                deps: vec![],
                bindings: vec![],
            }),
        )
        .await
        .unwrap();
    f.clock.advance(Duration::from_secs(31));
    let empty = graph_from(vec![]);
    let drivers = DriverRegistry::new();
    let planned = plan(
        &target(),
        &empty,
        f.state.as_ref(),
        &drivers,
        &PlanOptions::default(),
    )
    .await
    .unwrap();
    assert!(!planned.has_errors());
    let report = apply(
        &target(),
        &empty,
        f.state.as_ref(),
        &drivers,
        &ApplyOptions::with_expected_plan(&planned),
    )
    .await
    .unwrap();
    assert!(report.is_success());
    assert_eq!(report.resumed_pending, 1);
    let record = f.record().await;
    assert!(record.pending().is_empty() && record.inventory().is_empty());
    assert!(f.cluster.live_resources().contains_key(&id));
}

#[tokio::test]
async fn delayed_remote_create_and_retirement_cannot_commit_after_lease_takeover() {
    for op in [FakeOp::Create, FakeOp::Delete] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let (old, new, child) = replacement_pair();
        let graph = graph_from(vec![new, child.clone()]);
        if op == FakeOp::Delete {
            assert!(
                f.apply(&graph_from(vec![old.clone(), child]))
                    .await
                    .is_success()
            );
        }
        let started = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let finished = Arc::new(Notify::new());
        f.cluster.set_remote_gate(support::fake::RemoteGate {
            op,
            started: started.clone(),
            resume: resume.clone(),
            finished: finished.clone(),
        });
        let handle = f.start(
            &graph,
            ApplyOptions {
                lease_renew_interval: Duration::from_millis(5),
                ..ApplyOptions::default()
            },
        );
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        f.clock.advance(Duration::from_secs(31));
        let result = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            result,
            Err(EngineError::State(StateError::LeaseLost { .. }))
        ));
        let takeover = f
            .state
            .acquire_lease(&target(), "new-holder", DEFAULT_LEASE_TTL)
            .await
            .unwrap();
        let before = f.cluster.live_resources();
        let record = f.record().await;
        let mutations = f.cluster.total_mutations();
        resume.notify_one();
        tokio::time::timeout(Duration::from_secs(2), finished.notified())
            .await
            .unwrap();
        assert_eq!(
            f.cluster.live_resources(),
            before,
            "stale remote {:?} published an effect",
            op
        );
        assert_eq!(f.cluster.total_mutations(), mutations);
        assert_eq!(f.record().await, record);
        f.state.release_lease(&target(), &takeover).await.unwrap();
        f.apply_pinned(&graph).await;
        assert_eq!(f.cluster.live_resources().len(), 2);
        assert_eq!(
            f.cluster.create_count(&old.addr),
            if op == FakeOp::Delete { 2 } else { 1 }
        );
        assert!(f.record().await.retiring().is_empty());
        assert!(f.record().await.pending().is_empty());
    }
}

#[tokio::test]
async fn retained_dependent_can_orphan_only_after_rebinding_to_successor() {
    for step in [1, 2] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let (old, new, mut child) = replacement_pair();
        child.deletion = DeletionPolicy::Retain;
        assert!(
            f.apply(&graph_from(vec![old.clone(), child.clone()]))
                .await
                .is_success()
        );
        let original = f.record().await;
        let child_id = original.inventory()[&child.addr].id.clone();
        let old_id = original.inventory()[&old.addr].id.clone();
        f.crash(&graph_from(vec![new.clone(), child.clone()]), step)
            .await;
        let incoming = graph_from(vec![new.clone()]);
        let planned = f.plan(&incoming).await;
        if step == 1 {
            let before = f.record().await;
            let mutations = f.cluster.total_mutations();
            assert!(planned.errors.iter().any(
                |e| matches!(e, PlanError::RetainedDependentDetach {
                addr, dependent
            } if addr == &old.addr && dependent == &child.addr)
            ));
            assert!(matches!(
                apply(
                    &target(),
                    &incoming,
                    f.state.as_ref(),
                    &f.drivers,
                    &ApplyOptions::default()
                )
                .await,
                Err(EngineError::PlanErrors(_))
            ));
            assert_eq!(f.record().await, before);
            assert_eq!(f.cluster.total_mutations(), mutations);
            f.apply_pinned(&graph_from(vec![new.clone(), child.clone()]))
                .await;
        } else {
            assert!(!planned.has_errors(), "{:?}", planned.errors);
        }
        f.apply_pinned(&incoming).await;
        let record = f.record().await;
        let live = f.cluster.live_resources();
        assert!(!live.contains_key(&old_id));
        assert_eq!(
            live[&child_id].bindings[0].id,
            record.inventory()[&old.addr].id
        );
        assert!(!record.inventory().contains_key(&child.addr));
    }
}

#[tokio::test]
async fn state_journal_rejects_duplicate_physical_identity_atomically() {
    let f = RecoveryFixture::new();
    let a = node(
        ResourceKind::Queue,
        "a",
        json!({}),
        vec![],
        DeletionPolicy::Delete,
    );
    assert!(f.apply(&graph_from(vec![a.clone()])).await.is_success());
    let before = f.record().await;
    let id = before.inventory()[&a.addr].id.clone();
    let b = ResourceAddr::new(ResourceKind::Queue, "b");
    let lease = f
        .state
        .acquire_lease(&target(), "journal-test", DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    let result = f
        .state
        .journal(
            &target(),
            &lease,
            JournalEntry::Committed {
                addr: b.clone(),
                id: id.clone(),
                physical: "distinct-name".into(),
                digest: "digest".into(),
                deletion: DeletionPolicy::Delete,
                deps: vec![],
                bindings: vec![],
            },
        )
        .await;
    assert_eq!(
        result,
        Err(StateError::PhysicalOwnershipConflict {
            addr: b,
            other: a.addr,
            id
        })
    );
    assert_eq!(f.record().await, before);
    f.state.release_lease(&target(), &lease).await.unwrap();
}

#[tokio::test]
async fn deferred_cleanup_checks_current_lease_after_dependent_journal_commit() {
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let (old, new, child) = replacement_pair();
    assert!(
        f.apply(&graph_from(vec![old.clone(), child.clone()]))
            .await
            .is_success()
    );
    let old_id = f.record().await.inventory()[&old.addr].id.clone();
    f.state
        .revoke_after_inventory_commit(&target(), child.addr.clone());
    let graph = graph_from(vec![new, child]);
    let before = f.cluster.total_mutations();
    let result = apply(
        &target(),
        &graph,
        f.state.as_ref(),
        &f.drivers,
        &ApplyOptions::default(),
    )
    .await;
    assert!(matches!(
        result,
        Err(EngineError::State(StateError::LeaseLost { .. }))
    ));
    assert_eq!(
        f.cluster.total_mutations(),
        before + 2,
        "only replacement create and rebind"
    );
    assert!(f.cluster.live_resources().contains_key(&old_id));
    assert_eq!(f.record().await.retiring().len(), 1);
    f.apply_pinned(&graph).await;
    assert!(!f.cluster.live_resources().contains_key(&old_id));
    assert_eq!(f.cluster.total_mutations(), before + 3);
}

#[tokio::test]
async fn adopt_live_dependent_during_delete_before_create_uses_observed_bindings() {
    // 1. Unbound live trigger (and one bound only to an unrelated queue ID) must be adopted
    // in place and rebound to the replacement queue without being deleted first.
    for external_binding in [None, Some(PhysicalId::from("queue:unrelated"))] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let old_q = node(
            ResourceKind::Queue,
            "q",
            json!({"fifo": false}),
            vec![],
            DeletionPolicy::Delete,
        );
        let new_q = node(
            ResourceKind::Queue,
            "q",
            json!({"fifo": true}),
            vec![],
            DeletionPolicy::Delete,
        );
        assert!(f.apply(&graph_from(vec![old_q.clone()])).await.is_success());
        let old_q_id = f.record().await.inventory()[&old_q.addr].id.clone();

        let mut trig = node(
            ResourceKind::Trigger,
            "trig",
            json!({"batch": 10}),
            vec![old_q.addr.clone()],
            DeletionPolicy::Delete,
        );
        trig.adopt = true;
        let live_trig_id: PhysicalId = "trigger:live-existing".into();
        f.cluster.seed_live(
            trig.addr.kind,
            trig.physical.clone(),
            live_trig_id.clone(),
            json!({"batch": 10}),
        );
        if let Some(other_id) = external_binding {
            f.cluster.seed_live(
                ResourceKind::Queue,
                "unrelated",
                other_id.clone(),
                json!({"fifo": false}),
            );
            f.cluster.bind_live(
                &live_trig_id,
                vec![stack::engine::DependencyBinding {
                    addr: old_q.addr.clone(),
                    id: other_id,
                }],
            );
        }

        let incoming = graph_from(vec![new_q.clone(), trig.clone()]);
        let planned = f.plan(&incoming).await;
        assert!(!planned.has_errors(), "{:?}", planned.errors);
        assert!(
            planned.detach.is_empty(),
            "future dependency must not schedule unbound adoption candidate for detach: {:?}",
            planned.detach
        );
        assert_eq!(
            planned
                .changes
                .iter()
                .find(|c| c.addr == trig.addr)
                .expect("trig change")
                .action,
            ChangeAction::Adopt
        );

        f.cluster.clear_events();
        f.apply_pinned(&incoming).await;
        let rec = f.record().await;
        assert_eq!(rec.inventory()[&trig.addr].id, live_trig_id);
        assert_eq!(f.cluster.create_count(&trig.addr), 0);
        assert!(
            !f.cluster
                .events()
                .iter()
                .any(|e| e.op == FakeOp::Delete && e.id == live_trig_id),
            "adopted trigger must not be deleted"
        );
        let live = f.cluster.live_resources();
        assert_eq!(
            live[&live_trig_id].bindings,
            vec![stack::engine::DependencyBinding {
                addr: old_q.addr.clone(),
                id: rec.inventory()[&old_q.addr].id.clone(),
            }]
        );
        assert!(live.contains_key(&old_q_id) || rec.inventory()[&old_q.addr].id != old_q_id);
        assert_eq!(
            live[&rec.inventory()[&old_q.addr].id].observed,
            json!({"fifo": true})
        );
    }

    // 2. A live adoption candidate that IS genuinely bound to the replaced queue must be
    // detached (deleted) before the queue is replaced, then recreated against the new queue.
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let old_q = node(
        ResourceKind::Queue,
        "q",
        json!({"fifo": false}),
        vec![],
        DeletionPolicy::Delete,
    );
    let new_q = node(
        ResourceKind::Queue,
        "q",
        json!({"fifo": true}),
        vec![],
        DeletionPolicy::Delete,
    );
    assert!(f.apply(&graph_from(vec![old_q.clone()])).await.is_success());
    let old_q_id = f.record().await.inventory()[&old_q.addr].id.clone();

    let mut trig = node(
        ResourceKind::Trigger,
        "trig",
        json!({"batch": 10}),
        vec![old_q.addr.clone()],
        DeletionPolicy::Delete,
    );
    trig.adopt = true;
    let bound_trig_id: PhysicalId = "trigger:live-bound".into();
    f.cluster.seed_live(
        trig.addr.kind,
        trig.physical.clone(),
        bound_trig_id.clone(),
        json!({"batch": 10}),
    );
    f.cluster.bind_live(
        &bound_trig_id,
        vec![stack::engine::DependencyBinding {
            addr: old_q.addr.clone(),
            id: old_q_id.clone(),
        }],
    );

    let incoming = graph_from(vec![new_q, trig.clone()]);
    let planned = f.plan(&incoming).await;
    assert!(!planned.has_errors(), "{:?}", planned.errors);
    assert_eq!(planned.detach, vec![vec![trig.addr.clone()]]);
    assert_eq!(
        planned
            .changes
            .iter()
            .find(|c| c.addr == trig.addr)
            .expect("trig change")
            .action,
        ChangeAction::Replace
    );

    f.cluster.clear_events();
    f.apply_pinned(&incoming).await;
    let events = f.cluster.events();
    let del_trig = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.id == bound_trig_id)
        .expect("bound trigger deleted");
    let del_q = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.id == old_q_id)
        .expect("old queue deleted");
    assert!(del_trig < del_q);
    let rec = f.record().await;
    assert_ne!(rec.inventory()[&trig.addr].id, bound_trig_id);
    assert!(!f.cluster.live_resources().contains_key(&bound_trig_id));
    assert_eq!(
        f.cluster.live_resources()[&rec.inventory()[&trig.addr].id].bindings,
        vec![stack::engine::DependencyBinding {
            addr: old_q.addr.clone(),
            id: rec.inventory()[&old_q.addr].id.clone(),
        }]
    );
}

#[tokio::test]
async fn retiring_dependent_is_cleaned_up_before_delete_before_create_replacement() {
    // Cover both crash-before-journal (pending ReplacementCreated recovery) and durable
    // retirement-pending takeover when the incoming spec also replaces the queue.
    for crash_before_journal in [true, false] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let q_old = node(
            ResourceKind::Queue,
            "q",
            json!({"fifo": false}),
            vec![],
            DeletionPolicy::Delete,
        );
        let q_new = node(
            ResourceKind::Queue,
            "q",
            json!({"fifo": true}),
            vec![],
            DeletionPolicy::Delete,
        );
        let fn_v1 = node(
            ResourceKind::Function,
            "fn",
            json!({"runtime": "v1"}),
            vec![q_old.addr.clone()],
            DeletionPolicy::Delete,
        );
        let fn_v2 = node(
            ResourceKind::Function,
            "fn",
            json!({"runtime": "v2"}),
            vec![q_old.addr.clone()],
            DeletionPolicy::Delete,
        );
        assert!(
            f.apply(&graph_from(vec![q_old.clone(), fn_v1.clone()]))
                .await
                .is_success()
        );
        let orig = f.record().await;
        let q_old_id = orig.inventory()[&q_old.addr].id.clone();
        let fn_v1_id = orig.inventory()[&fn_v1.addr].id.clone();

        if crash_before_journal {
            f.crash(&graph_from(vec![q_old.clone(), fn_v2.clone()]), 1)
                .await;
        } else {
            f.cluster.fail_next_delete(fn_v1_id.clone());
            let partial = f
                .apply(&graph_from(vec![q_old.clone(), fn_v2.clone()]))
                .await;
            assert_eq!(partial.failed.expect("retirement failure").addr, fn_v1.addr);
            assert_eq!(f.record().await.retiring().len(), 1);
        }

        // Next spec changes an immutable queue field while keeping fn_v2.
        let takeover = graph_from(vec![q_new.clone(), fn_v2.clone()]);
        let planned = f.plan(&takeover).await;
        assert!(!planned.has_errors(), "{:?}", planned.errors);
        assert_eq!(planned.detach, vec![vec![fn_v2.addr.clone()]]);

        f.cluster.clear_events();
        f.apply_pinned(&takeover).await;
        let events = f.cluster.events();
        let del_fn_v1 = events
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.id == fn_v1_id)
            .expect("retiring function deleted");
        let del_q = events
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.id == q_old_id)
            .expect("old queue deleted");
        assert!(del_fn_v1 < del_q);

        let rec = f.record().await;
        assert!(rec.retiring().is_empty());
        assert!(rec.pending().is_empty());
        let live = f.cluster.live_resources();
        assert_eq!(live.len(), 2);
        assert!(!live.contains_key(&fn_v1_id));
        assert_eq!(
            live[&rec.inventory()[&q_new.addr].id].observed,
            json!({"fifo": true})
        );
        assert_eq!(
            live[&rec.inventory()[&fn_v2.addr].id].bindings,
            vec![stack::engine::DependencyBinding {
                addr: q_new.addr.clone(),
                id: rec.inventory()[&q_new.addr].id.clone(),
            }]
        );
        let follow_up = f.plan(&takeover).await;
        assert!(!follow_up.has_changes() && !follow_up.has_errors());
    }

    // If the successor function no longer depends on the queue, only the retiring original
    // function is retired before replacing the queue; the current successor stays untouched.
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let q_old = node(
        ResourceKind::Queue,
        "q",
        json!({"fifo": false}),
        vec![],
        DeletionPolicy::Delete,
    );
    let q_new = node(
        ResourceKind::Queue,
        "q",
        json!({"fifo": true}),
        vec![],
        DeletionPolicy::Delete,
    );
    let fn_v1 = node(
        ResourceKind::Function,
        "fn",
        json!({"runtime": "v1"}),
        vec![q_old.addr.clone()],
        DeletionPolicy::Delete,
    );
    let fn_v2_detached = node(
        ResourceKind::Function,
        "fn",
        json!({"runtime": "v2"}),
        vec![],
        DeletionPolicy::Delete,
    );
    assert!(
        f.apply(&graph_from(vec![q_old.clone(), fn_v1.clone()]))
            .await
            .is_success()
    );
    let fn_v1_id = f.record().await.inventory()[&fn_v1.addr].id.clone();
    f.cluster.fail_next_delete(fn_v1_id.clone());
    let partial = f
        .apply(&graph_from(vec![q_old.clone(), fn_v2_detached.clone()]))
        .await;
    assert_eq!(partial.failed.expect("retirement failure").addr, fn_v1.addr);
    let fn_v2_id = f.record().await.inventory()[&fn_v2_detached.addr]
        .id
        .clone();
    assert_ne!(fn_v2_id, fn_v1_id);

    let takeover = graph_from(vec![q_new.clone(), fn_v2_detached.clone()]);
    let planned = f.plan(&takeover).await;
    assert!(!planned.has_errors(), "{:?}", planned.errors);
    assert_eq!(
        planned
            .changes
            .iter()
            .find(|c| c.addr == fn_v2_detached.addr)
            .expect("fn change")
            .action,
        ChangeAction::NoOp
    );
    f.apply_pinned(&takeover).await;
    let rec = f.record().await;
    assert!(rec.retiring().is_empty());
    assert_eq!(rec.inventory()[&fn_v2_detached.addr].id, fn_v2_id);
    assert!(!f.cluster.live_resources().contains_key(&fn_v1_id));

    // A retained dependent still bound to the retiring function still blocks replacing the queue.
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let child_retain = node(
        ResourceKind::Trigger,
        "child",
        json!({"batch": 1}),
        vec![fn_v1.addr.clone()],
        DeletionPolicy::Retain,
    );
    assert!(
        f.apply(&graph_from(vec![
            q_old.clone(),
            fn_v1.clone(),
            child_retain.clone()
        ]))
        .await
        .is_success()
    );
    f.crash(
        &graph_from(vec![
            q_old.clone(),
            fn_v2_detached.clone(),
            child_retain.clone(),
        ]),
        1,
    )
    .await;
    let blocked = f
        .plan(&graph_from(vec![
            q_new,
            fn_v2_detached,
            child_retain.clone(),
        ]))
        .await;
    assert!(blocked.errors.iter().any(|e| matches!(
        e,
        PlanError::RetainedDependentDetach { addr, dependent }
            if addr == &q_old.addr && dependent == &child_retain.addr
    )));
}

#[tokio::test]
async fn retained_removal_verifies_live_bindings_and_preserves_inventory_on_unsafe_retirement() {
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let (old, new, mut child) = replacement_pair();
    child.deletion = DeletionPolicy::Retain;
    assert!(
        f.apply(&graph_from(vec![old.clone(), child.clone()]))
            .await
            .is_success()
    );
    let initial = f.record().await;
    let old_id = initial.inventory()[&old.addr].id.clone();
    let child_id = initial.inventory()[&child.addr].id.clone();

    // Replace parent and rebind retained child to the successor, journaling both, then interrupt
    // before retiring the old parent identity.
    f.cluster.fail_next_delete(old_id.clone());
    let partial = f.apply(&graph_from(vec![new.clone(), child.clone()])).await;
    assert_eq!(partial.failed.expect("retire failure").addr, old.addr);
    let after_rebind = f.record().await;
    let new_id = after_rebind.inventory()[&old.addr].id.clone();
    assert_ne!(new_id, old_id);
    assert!(after_rebind.pending().is_empty());
    assert_eq!(after_rebind.retiring().len(), 1);
    assert_eq!(after_rebind.inventory()[&child.addr].bindings[0].id, new_id);

    // Out-of-band drift rebinds the retained child back to the retiring parent ID.
    f.cluster.bind_live(
        &child_id,
        vec![stack::engine::DependencyBinding {
            addr: old.addr.clone(),
            id: old_id.clone(),
        }],
    );

    // Next spec removes the Retain node. Planning must verify the child's live binding instead of
    // trusting the stale inventory entry, reject retirement, and preserve the child's inventory.
    let incoming = graph_from(vec![new.clone()]);
    let before = f.record().await;
    let mutations = f.cluster.total_mutations();
    let planned = f.plan(&incoming).await;
    assert!(planned.errors.iter().any(|e| matches!(
        e,
        PlanError::RetainedDependentDetach { addr, dependent }
            if addr == &old.addr && dependent == &child.addr
    )));
    assert!(matches!(
        apply(
            &target(),
            &incoming,
            f.state.as_ref(),
            &f.drivers,
            &ApplyOptions::default()
        )
        .await,
        Err(EngineError::PlanErrors(_))
    ));
    assert_eq!(f.record().await, before);
    assert_eq!(f.cluster.total_mutations(), mutations);
    assert!(f.record().await.inventory().contains_key(&child.addr));

    // Without a driver for the retained candidate's kind, safety cannot be established while
    // retirement is pending: fail closed and preserve inventory.
    let mut fn_only_drivers = DriverRegistry::new();
    fn_only_drivers.register(f.drivers.get(ResourceKind::Function).unwrap().clone());
    assert!(matches!(
        plan(
            &target(),
            &incoming,
            f.state.as_ref(),
            &fn_only_drivers,
            &PlanOptions::default()
        )
        .await,
        Err(EngineError::MissingDriver(ResourceKind::Trigger))
    ));
    assert_eq!(f.record().await, before);

    // Once the retained child is live-bound back to the successor, planning succeeds, and if
    // retirement still fails (e.g. transient/TOCTOU delete error), the retained inventory entry
    // must NOT be orphaned prematurely.
    f.cluster.bind_live(
        &child_id,
        vec![stack::engine::DependencyBinding {
            addr: old.addr.clone(),
            id: new_id.clone(),
        }],
    );
    let safe_plan = f.plan(&incoming).await;
    assert!(!safe_plan.has_errors(), "{:?}", safe_plan.errors);
    f.cluster.fail_next_delete(old_id.clone());
    let failed_retire = apply(
        &target(),
        &incoming,
        f.state.as_ref(),
        &f.drivers,
        &ApplyOptions::with_expected_plan(&safe_plan),
    )
    .await
    .expect("retirement failure report");
    assert_eq!(failed_retire.failed.expect("retire failed").addr, old.addr);
    let mid = f.record().await;
    assert!(
        mid.inventory().contains_key(&child.addr),
        "retained inventory must be preserved when retirement fails"
    );
    assert_eq!(mid.retiring().len(), 1);

    // Final retry retires old_id first, then orphans child while keeping it live on new_id.
    f.apply_pinned(&incoming).await;
    let final_rec = f.record().await;
    assert!(final_rec.retiring().is_empty());
    assert!(!final_rec.inventory().contains_key(&child.addr));
    let live = f.cluster.live_resources();
    assert!(!live.contains_key(&old_id));
    assert_eq!(live[&child_id].bindings[0].id, new_id);
}

#[test]
fn kind_wire_names_are_stable_in_serde_and_addresses() {
    let names = [
        "bucket",
        "bucketPolicy",
        "table",
        "rdbDatabase",
        "rdbRole",
        "kvCluster",
        "queue",
        "function",
        "iamPolicy",
        "iamRole",
        "trigger",
        "autoIndex",
    ];
    assert_eq!(ResourceKind::ALL.map(ResourceKind::as_str), names);
    for (kind, name) in ResourceKind::ALL.into_iter().zip(names) {
        assert_eq!(serde_json::to_value(kind).unwrap(), name);
        assert_eq!(
            serde_json::from_value::<ResourceKind>(json!(name)).unwrap(),
            kind
        );
        let addr = ResourceAddr::new(kind, "demo:local");
        assert_eq!(addr.to_key(), format!("{name}:demo:local"));
        assert_eq!(ResourceAddr::parse_key(&addr.to_key()), Some(addr));
    }
    for invalid in ["unknown", "Bucket", ""] {
        assert_eq!(ResourceKind::parse(invalid), None);
        assert_eq!(ResourceAddr::parse_key(&format!("{invalid}:demo")), None);
        assert!(serde_json::from_value::<ResourceKind>(json!(invalid)).is_err());
    }
}

#[test]
fn canonical_digest_matches_sorted_wire_at_numeric_and_string_boundaries() {
    use stack::engine::{canonical_json_bytes, canonical_json_digest};
    // Deliberately emit keys out of order even when serde_json maps are sorted.
    #[derive(serde::Serialize)]
    struct Reversed<T> {
        z: T,
        a: T,
    }
    let nested = Reversed {
        z: Reversed { z: 4, a: 3 },
        a: Reversed { z: 2, a: 1 },
    };
    let sorted = br#"{"a":{"a":1,"z":2},"z":{"a":3,"z":4}}"#;
    assert_eq!(canonical_json_bytes(&nested).unwrap(), sorted);
    assert_eq!(
        canonical_json_digest(&nested).unwrap().0,
        model::hex::encode(&model::crypto::sha256(sorted))
    );
    let repeated = "a\nb\"\\";
    let value = json!({"z":[{"z":u64::MAX,"a":repeated},true,null,repeated], "a":i64::MIN});
    let bytes = br#"{"a":-9223372036854775808,"z":[{"a":"a\nb\"\\","z":18446744073709551615},true,null,"a\nb\"\\"]}"#;
    assert_eq!(canonical_json_bytes(&value).expect("bytes"), bytes);
    assert_eq!(
        canonical_json_digest(&value).expect("digest").0,
        model::hex::encode(&model::crypto::sha256(bytes))
    );
    let reordered = json!({"a":i64::MIN,"z":[{"a":repeated,"z":u64::MAX},true,null,repeated]});
    assert_eq!(
        canonical_json_digest(&value).expect("digest"),
        canonical_json_digest(&reordered).expect("digest")
    );
}

#[tokio::test]
async fn desired_observation_borrows_graph_at_each_concurrency() {
    let f = RecoveryFixture::new();
    let graph = graph_from(
        (0..8)
            .map(|i| {
                node(
                    ResourceKind::Function,
                    &format!("node{i}"),
                    json!({"payload":"a".repeat(16384)}),
                    vec![],
                    DeletionPolicy::Delete,
                )
            })
            .collect(),
    );
    f.apply_pinned(&graph).await;
    let expected: BTreeSet<_> = graph
        .nodes()
        .values()
        .map(|node| std::ptr::from_ref(node).addr())
        .collect();
    f.cluster.set_describe_latency(Duration::from_millis(1));
    let mut baseline = None;
    for concurrency in [1, 4] {
        *f.cluster.described_nodes.lock() = Some(Vec::new());
        f.cluster.reset_peak_describes();
        let planned = plan(
            &target(),
            &graph,
            f.state.as_ref(),
            &f.drivers,
            &PlanOptions { concurrency },
        )
        .await
        .expect("plan");
        let nodes = f
            .cluster
            .described_nodes
            .lock()
            .take()
            .expect("recorded probes");
        assert_eq!(nodes.len(), expected.len());
        assert_eq!(nodes.into_iter().collect::<BTreeSet<_>>(), expected);
        assert_eq!(f.cluster.peak_describes(), concurrency);
        assert!(!planned.has_changes());
        assert_eq!(&planned, baseline.get_or_insert_with(|| planned.clone()));
    }
}

#[tokio::test]
async fn drift_shares_nested_fields_and_apply_moves_driver_diff() {
    let f = RecoveryFixture::new();
    let graph = |value: &str| {
        graph_from(vec![node(
            ResourceKind::Function,
            "worker",
            json!({"data":{"nested":[value.repeat(8192)]}}),
            vec![],
            DeletionPolicy::Delete,
        )])
    };
    f.apply_pinned(&graph("a")).await;
    let changed = graph("b");
    let report = drift(
        &target(),
        &changed,
        f.state.as_ref(),
        &f.drivers,
        &PlanOptions::default(),
    )
    .await
    .expect("drift");
    let fields = &report.plan.changes[0].fields;
    assert!(Arc::ptr_eq(fields, &report.drifted[0].fields));
    assert_eq!(
        fields.as_ptr().addr(),
        f.cluster.diff_buffer.load(Ordering::Relaxed)
    );
    let wire = serde_json::to_value(&report).expect("report JSON");
    assert_eq!(wire["plan"]["changes"], wire["drifted"]);
    assert_eq!(
        wire["drifted"][0]["fields"][0]["after"]["nested"][0],
        "b".repeat(8192)
    );
    f.apply_pinned(&changed).await;
    assert_eq!(
        f.cluster.diff_buffer.load(Ordering::Relaxed),
        f.cluster.update_buffer.load(Ordering::Relaxed)
    );
}

fn replacement(addr: &ResourceAddr, old: &str, new: &str) -> JournalEntry {
    let item = |id: &str| stack::engine::InventoryItem {
        id: id.into(),
        digest: Default::default(),
        physical: id.into(),
        deletion: DeletionPolicy::Delete,
        deps: vec![],
        bindings: vec![],
    };
    JournalEntry::ReplacementCreated {
        addr: addr.clone(),
        old: item(old),
        item: item(new),
    }
}

#[test]
fn reload_rebuilds_ownership_and_conflicts_are_atomic() {
    let a = ResourceAddr::new(ResourceKind::Function, "a");
    let b = ResourceAddr::new(ResourceKind::Function, "b");
    let mut record = DeploymentRecord::default();
    record
        .apply_journal(replacement(&a, "old", "current"))
        .expect("publish");
    let wire = serde_json::to_value(&record).expect("wire");
    assert!(wire.get("owners").is_none());
    assert!(
        wire["inventory"].is_object() && wire["pending"].is_array() && wire["retiring"].is_array()
    );
    let mut invalid = wire.clone();
    invalid["retiring"][0]["old"]["id"] = json!("current");
    assert!(serde_json::from_value::<DeploymentRecord>(invalid).is_err());
    let mut restored: DeploymentRecord = serde_json::from_value(wire.clone()).expect("reload");
    for entry in [
        replacement(&b, "other", "current"),
        replacement(&b, "old", "free"),
        replacement(&a, "current", "old"),
    ] {
        assert!(matches!(
            restored.apply_journal(entry),
            Err(StateError::PhysicalOwnershipConflict { .. })
        ));
        assert_eq!(restored, record);
        assert_eq!(serde_json::to_value(&restored).expect("wire"), wire);
    }
    restored
        .apply_journal(JournalEntry::Removed { addr: a.clone() })
        .expect("remove current");
    assert!(
        restored
            .apply_journal(replacement(&b, "old", "current"))
            .is_err()
    );
    restored
        .apply_journal(JournalEntry::Retired {
            addr: a,
            id: "old".into(),
        })
        .expect("retire");
    restored
        .apply_journal(replacement(&b, "old", "current"))
        .expect("released");
}

#[tokio::test]
async fn retirement_recovery_keeps_distinct_ids_and_sorted_wire_order() {
    let f = RecoveryFixture::new();
    let addr = ResourceAddr::new(ResourceKind::Function, "worker");
    let lease = f
        .state
        .acquire_lease(&target(), "writer", DEFAULT_LEASE_TTL)
        .await
        .expect("lease");
    for i in (1..=500).rev() {
        let old = format!("id-{i:03}");
        let new = format!("id-{:03}", i - 1);
        f.state
            .journal(&target(), &lease, replacement(&addr, &old, &new))
            .await
            .expect("journal");
        if i != 250 {
            f.cluster.seed_live(addr.kind, old.clone(), old, json!({}));
        }
    }
    let record = f.record().await;
    let wire = serde_json::to_value(&record).expect("wire");
    assert_eq!(wire["retiring"][0]["old"]["id"], "id-001");
    let mut reloaded: DeploymentRecord = serde_json::from_value(wire).expect("reload");
    assert_eq!(record, reloaded);
    reloaded
        .apply_journal(JournalEntry::Retired {
            addr: addr.clone(),
            id: "id-250".into(),
        })
        .expect("remove");
    let empty = graph_from(vec![]);
    let planned = f.plan(&empty).await;
    assert_eq!(planned.recovery_entries, 1);
    assert_eq!(
        planned.retire,
        reloaded.retiring().values().cloned().collect::<Vec<_>>()
    );
    assert_eq!(
        planned
            .retire
            .iter()
            .map(|row| row.old.id.as_str())
            .collect::<Vec<_>>(),
        (1..=500)
            .filter(|i| *i != 250)
            .map(|i| format!("id-{i:03}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(planned.plan_digest, f.plan(&empty).await.plan_digest);
    assert_eq!(record, f.record().await);
}

#[tokio::test]
async fn overlapping_replacements_keep_all_blockers_and_reverse_waves() {
    for kind in [ResourceKind::Queue, ResourceKind::Function] {
        let f = RecoveryFixture::new();
        let chain = |version: u32| {
            let mut nodes = Vec::new();
            let mut deps = vec![];
            for i in 0..6 {
                let n = node(
                    kind,
                    &format!("r{i}"),
                    json!({"immutable":version}),
                    deps,
                    if i == 5 {
                        DeletionPolicy::Retain
                    } else {
                        DeletionPolicy::Delete
                    },
                );
                deps = vec![n.addr.clone()];
                nodes.push(n);
            }
            graph_from(nodes)
        };
        f.apply_pinned(&chain(1)).await;
        let mut next = chain(2).nodes().clone();
        let leaf = ResourceAddr::new(kind, "r5");
        next.remove(&leaf);
        let planned = f.plan(&graph_from(next.into_values().collect())).await;
        let roots: Vec<_> = (0..5)
            .map(|i| ResourceAddr::new(kind, format!("r{i}")))
            .collect();
        assert_eq!(
            planned.errors,
            roots
                .iter()
                .map(|addr| PlanError::RetainedDependentDetach {
                    addr: addr.clone(),
                    dependent: leaf.clone()
                })
                .collect::<Vec<_>>()
        );
        if kind == ResourceKind::Queue {
            assert_eq!(
                planned.detach,
                roots[1..]
                    .iter()
                    .rev()
                    .map(|addr| vec![addr.clone()])
                    .collect::<Vec<_>>()
            );
        } else {
            assert!(planned.detach.is_empty());
        }
    }
}

#[tokio::test]
async fn live_cycle_between_overlapping_delete_first_roots_fails_closed() {
    let f = RecoveryFixture::new();
    let pair = |version: u32| {
        let root = node(
            ResourceKind::Queue,
            "root",
            json!({"immutable":version}),
            vec![],
            DeletionPolicy::Delete,
        );
        let child = node(
            ResourceKind::Queue,
            "child",
            json!({"immutable":version}),
            vec![root.addr.clone()],
            DeletionPolicy::Delete,
        );
        graph_from(vec![root, child])
    };
    f.apply_pinned(&pair(1)).await;
    let record = f.record().await;
    let root = ResourceAddr::new(ResourceKind::Queue, "root");
    let child = ResourceAddr::new(ResourceKind::Queue, "child");
    f.cluster.bind_live(
        &record.inventory()[&root].id,
        vec![stack::engine::DependencyBinding {
            addr: child.clone(),
            id: record.inventory()[&child].id.clone(),
        }],
    );
    let result = plan(
        &target(),
        &pair(2),
        f.state.as_ref(),
        &f.drivers,
        &PlanOptions::default(),
    )
    .await;
    assert!(
        matches!(result, Err(EngineError::Graph(GraphError::Cycle(addrs)))
        if addrs.iter().collect::<BTreeSet<_>>() == BTreeSet::from([&root,&child]))
    );
    assert_eq!(record, f.record().await);
}

#[path = "reconcile_engine/performance.rs"]
mod performance;
