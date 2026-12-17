//! Integration tests for `stack::engine` (DAG planning, reconcile, locking, crash recovery,
//! replacement ordering, fencing, and bounded parallelism).

use model::time::{Clock, ManualClock};
use serde_json::{Value, json};
use stack::engine::{
    ApplyOptions, ApplyReport, ChangeAction, ChangeReason, DEFAULT_CONCURRENCY, DEFAULT_LEASE_TTL,
    DeletionPolicy, DependencyBinding, DeploymentRecord, DriverRegistry, EngineError, GraphError,
    InventoryItem, JournalEntry, LeaseIntent, PLAN_FORMAT_V1, Pending, PendingOp, PhysicalId, Plan,
    PlanError, PlanOptions, ResourceAddr, ResourceGraph, ResourceKind, ResourceNode,
    StackStatePort, StackTarget, StateError, apply, canonical_json_bytes, canonical_json_digest,
    drift, plan,
};
use stack::test_support::{
    self as support,
    fake::{CrashTrigger, FakeCluster, FakeDriver, FakeOp, RemoteGate},
    memory_state::InMemoryStackState,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;

fn node(
    kind: ResourceKind,
    name: &str,
    desired: Value,
    deps: Vec<ResourceAddr>,
    deletion: stack::engine::DeletionPolicy,
) -> ResourceNode {
    let addr = if kind == ResourceKind::RdbRole {
        ResourceAddr::rdb_role("db", name).unwrap_or_else(|e| panic!("valid role: {e}"))
    } else {
        ResourceAddr::new(kind, name)
    };
    ResourceNode::new(addr, format!("phys-{name}"), desired, deps, deletion, false)
        .unwrap_or_else(|e| panic!("valid resource node: {e}"))
}

fn target() -> StackTarget {
    StackTarget::new("acct-1", "my-app", "prod")
}

fn graph_from(nodes: Vec<ResourceNode>) -> ResourceGraph {
    ResourceGraph::new(nodes).unwrap_or_else(|err| panic!("valid graph: {err}"))
}

fn replacement_pair() -> (ResourceNode, ResourceNode, ResourceNode) {
    use stack::engine::DeletionPolicy::Delete;
    let old = node(
        ResourceKind::Function,
        "parent",
        json!({"runtime": "v1"}),
        vec![],
        Delete,
    );
    let new = node(
        ResourceKind::Function,
        "parent",
        json!({"runtime": "v2"}),
        vec![],
        Delete,
    );
    let child = node(
        ResourceKind::Trigger,
        "child",
        json!({"batch": 10}),
        vec![old.addr.clone()],
        Delete,
    );
    (old, new, child)
}

fn replacement(addr: &ResourceAddr, old: &str, new: &str) -> JournalEntry {
    let item = |id: &str| InventoryItem {
        context: Default::default(),
        adopted: false,
        id: id.into(),
        digest: Default::default(),
        physical: id.into(),
        deletion: stack::engine::DeletionPolicy::Delete,
        deps: vec![],
        bindings: vec![],
    };
    JournalEntry::ReplacementCreated {
        addr: addr.clone(),
        old: item(old),
        item: item(new),
    }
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
        let drivers = Arc::new(cluster.registry(state.as_ref()));
        Self {
            clock,
            state,
            cluster,
            drivers,
        }
    }

    async fn apply(&self, graph: &ResourceGraph) -> ApplyReport {
        self.apply_opts(graph, &ApplyOptions::default())
            .await
            .unwrap_or_else(|e| panic!("apply: {e}"))
    }

    async fn apply_opts(
        &self,
        graph: &ResourceGraph,
        opts: &ApplyOptions,
    ) -> Result<ApplyReport, EngineError> {
        apply(&target(), graph, self.state.as_ref(), &self.drivers, opts).await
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
        .unwrap_or_else(|e| panic!("plan: {e}"))
    }

    async fn record(&self) -> DeploymentRecord {
        self.state
            .load(&target())
            .await
            .unwrap_or_else(|e| panic!("load: {e}"))
    }

    async fn apply_pinned(&self, graph: &ResourceGraph) -> ApplyReport {
        let planned = self.plan(graph).await;
        assert!(!planned.has_errors(), "{:?}", planned.errors);
        let report = self
            .apply_opts(graph, &ApplyOptions::with_expected_plan(&planned))
            .await
            .unwrap_or_else(|e| panic!("pinned apply: {e}"));
        assert!(report.is_success(), "{:?}", report.failed);
        assert_eq!(report.plan_digest, planned.plan_digest);
        report
    }

    fn start(
        &self,
        graph: &ResourceGraph,
        options: ApplyOptions,
    ) -> tokio::task::JoinHandle<Result<ApplyReport, EngineError>> {
        let (state, drivers, graph) = (self.state.clone(), self.drivers.clone(), graph.clone());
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
            .unwrap_or_else(|e| panic!("crash boundary reached: {e}"));
        handle.abort();
        assert!(matches!(handle.await, Err(err) if err.is_cancelled()));
        self.cluster.set_crash_trigger(None);
        self.clock.advance_ms(31_000);
    }

    async fn assert_rejected_without_mutations(
        &self,
        graph: &ResourceGraph,
        invalid: &ResourceGraph,
    ) {
        let before = self.record().await;
        let mutations = self.cluster.total_mutations();
        assert!(matches!(
            self.apply_opts(
                graph,
                &ApplyOptions {
                    expected_plan_digest: Some("stale".into()),
                    ..ApplyOptions::default()
                }
            )
            .await,
            Err(EngineError::PlanStale { .. })
        ));
        assert_eq!(
            (self.record().await, self.cluster.total_mutations()),
            (before.clone(), mutations)
        );
        assert!(matches!(
            self.apply_opts(invalid, &ApplyOptions::default()).await,
            Err(EngineError::PlanErrors(_))
        ));
        assert_eq!(
            (self.record().await, self.cluster.total_mutations()),
            (before, mutations)
        );
    }
}

#[test]
fn graph_and_wire_contracts() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    let a = ResourceAddr::new(ResourceKind::Bucket, "a");
    let b = ResourceAddr::new(ResourceKind::Table, "b");
    let c = ResourceAddr::new(ResourceKind::Function, "c");
    let d = ResourceAddr::new(ResourceKind::Trigger, "d");

    assert_eq!(
        ResourceGraph::new(vec![
            node(ResourceKind::Bucket, "a", json!({}), vec![], Retain),
            node(ResourceKind::Bucket, "a", json!({}), vec![], Retain),
        ])
        .unwrap_err(),
        GraphError::DuplicateNode(a.clone())
    );
    assert_eq!(
        ResourceGraph::new(vec![node(
            ResourceKind::Function,
            "c",
            json!({}),
            vec![b.clone()],
            Delete
        )])
        .unwrap_err(),
        GraphError::DanglingDep {
            from: c.clone(),
            missing: b.clone()
        }
    );
    assert!(matches!(
        ResourceGraph::new(vec![node(ResourceKind::Bucket, "a", json!({}), vec![a.clone()], Retain)]).unwrap_err(),
        GraphError::Cycle(p) if p.len() == 2
    ));
    assert!(matches!(
        ResourceGraph::new(vec![
            node(ResourceKind::Bucket, "a", json!({}), vec![c.clone()], Retain),
            node(ResourceKind::Table, "b", json!({}), vec![a.clone()], Retain),
            node(ResourceKind::Function, "c", json!({}), vec![b.clone()], Delete),
        ]).unwrap_err(),
        GraphError::Cycle(p) if p.len() >= 4
    ));
    let diamond = graph_from(vec![
        node(
            ResourceKind::Trigger,
            "d",
            json!({}),
            vec![b.clone(), c.clone()],
            Delete,
        ),
        node(
            ResourceKind::Function,
            "c",
            json!({}),
            vec![a.clone()],
            Delete,
        ),
        node(ResourceKind::Table, "b", json!({}), vec![a.clone()], Retain),
        node(ResourceKind::Bucket, "a", json!({}), vec![], Retain),
    ]);
    assert_eq!(diamond.levels(), &[vec![a], vec![b, c], vec![d]]);

    // Kind wire names and canonical digest stability.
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
        assert_eq!(ResourceAddr::parse_key(&addr.to_key()), Some(addr));
    }
    for invalid in ["unknown", "Bucket", ""] {
        assert_eq!(ResourceKind::parse(invalid), None);
        assert!(serde_json::from_value::<ResourceKind>(json!(invalid)).is_err());
    }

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
    let v1 = json!({"z":[{"z":u64::MAX,"a":repeated},true,null,repeated], "a":i64::MIN});
    let v2 = json!({"a":i64::MIN,"z":[{"a":repeated,"z":u64::MAX},true,null,repeated]});
    assert_eq!(
        canonical_json_digest(&v1).unwrap(),
        canonical_json_digest(&v2).unwrap()
    );
}

#[tokio::test]
async fn plan_rules_drift_and_expected_plan_digest() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    let f = RecoveryFixture::new();
    f.cluster.seed_live(
        ResourceKind::Bucket,
        "phys-existing",
        "bucket:phys-existing",
        json!({"versioning": false}),
    );

    // Present live without adopt => NotOwned, zero mutations, JSON roundtrip.
    let n_unowned = node(
        ResourceKind::Bucket,
        "existing",
        json!({"versioning": true}),
        vec![],
        Retain,
    );
    let g_unowned = graph_from(vec![n_unowned.clone()]);
    let p_unowned = f.plan(&g_unowned).await;
    assert_eq!(p_unowned.format, PLAN_FORMAT_V1);
    assert!(
        matches!(p_unowned.errors.as_slice(), [PlanError::NotOwned { addr, .. }] if *addr == n_unowned.addr)
    );
    assert!(matches!(
        f.apply_opts(&g_unowned, &ApplyOptions::default()).await,
        Err(EngineError::PlanErrors(_))
    ));
    assert_eq!(f.cluster.total_mutations(), 0);
    assert_eq!(
        serde_json::from_slice::<Plan>(&serde_json::to_vec(&p_unowned).unwrap()).unwrap(),
        p_unowned
    );

    // Adopt + Create, order-invariant plan digest, stale plan rejection, matching plan apply.
    let mut n_adopt = n_unowned;
    n_adopt.adopt = true;
    let n_fresh = node(
        ResourceKind::Queue,
        "jobs",
        json!({"timeout": 30}),
        vec![],
        Delete,
    );
    let g_adopt = graph_from(vec![n_adopt.clone(), n_fresh.clone()]);
    let p_adopt = f.plan(&g_adopt).await;
    assert!(!p_adopt.has_errors());
    assert_eq!(
        p_adopt
            .changes
            .iter()
            .find(|c| c.addr == n_adopt.addr)
            .unwrap()
            .action,
        ChangeAction::Adopt
    );
    assert_eq!(
        p_adopt
            .changes
            .iter()
            .find(|c| c.addr == n_fresh.addr)
            .unwrap()
            .reason,
        ChangeReason::Missing
    );
    assert_eq!(
        p_adopt.plan_digest,
        f.plan(&graph_from(vec![n_fresh.clone(), n_adopt.clone()]))
            .await
            .plan_digest
    );

    let g_changed = graph_from(vec![
        n_adopt.clone(),
        node(
            ResourceKind::Queue,
            "jobs",
            json!({"timeout": 60}),
            vec![],
            Delete,
        ),
    ]);
    assert!(matches!(
        f.apply_opts(&g_changed, &ApplyOptions::with_expected_plan(&p_adopt))
            .await,
        Err(EngineError::PlanStale { .. })
    ));
    assert_eq!(f.cluster.total_mutations(), 0);

    let report = f.apply_pinned(&g_adopt).await;
    assert_eq!(report.generation, 1);
    assert_eq!(
        (
            f.cluster.create_count(&n_adopt.addr),
            f.cluster.create_count(&n_fresh.addr)
        ),
        (0, 1)
    );

    // Out-of-band delete & mutation reported by drift() and plan().
    let rec = f.record().await;
    assert!(f.cluster.delete_live(&rec.inventory()[&n_fresh.addr].id));
    assert!(f.cluster.mutate_live(
        &rec.inventory()[&n_adopt.addr].id,
        json!({"versioning": false})
    ));
    let drift_report = drift(
        &target(),
        &g_adopt,
        f.state.as_ref(),
        &f.drivers,
        &PlanOptions::default(),
    )
    .await
    .unwrap();
    assert!(drift_report.has_drift);
    assert_eq!(drift_report.drifted.len(), 2);
    assert_eq!(
        drift_report
            .drifted
            .iter()
            .find(|c| c.addr == n_fresh.addr)
            .unwrap()
            .reason,
        ChangeReason::DriftedDeleted
    );
    assert_eq!(
        drift_report
            .drifted
            .iter()
            .find(|c| c.addr == n_adopt.addr)
            .unwrap()
            .action,
        ChangeAction::Update
    );
}

#[tokio::test]
async fn immutable_change_fails_plan_on_data_kinds_and_replaces_on_function() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    let f = RecoveryFixture::new();
    let data_kinds = [
        ResourceKind::Bucket,
        ResourceKind::Table,
        ResourceKind::RdbDatabase,
        ResourceKind::KvCluster,
    ];
    let g1 = graph_from(
        data_kinds
            .iter()
            .enumerate()
            .map(|(i, &k)| {
                node(
                    k,
                    &format!("data-{i}"),
                    json!({"engine": "v1"}),
                    vec![],
                    Retain,
                )
            })
            .chain(std::iter::once(node(
                ResourceKind::Function,
                "worker",
                json!({"runtime": "js-1"}),
                vec![],
                Delete,
            )))
            .collect(),
    );
    assert!(f.apply(&g1).await.is_success());

    for (idx, &kind) in data_kinds.iter().enumerate() {
        let mut nodes: Vec<_> = g1.nodes().values().cloned().collect();
        let addr = ResourceAddr::new(kind, format!("data-{idx}"));
        *nodes.iter_mut().find(|n| n.addr == addr).unwrap() = node(
            kind,
            &format!("data-{idx}"),
            json!({"engine": "v2"}),
            vec![],
            Retain,
        );
        let g_bad = graph_from(nodes);
        let p_bad = f.plan(&g_bad).await;
        assert!(
            matches!(p_bad.errors.as_slice(), [PlanError::ImmutableChange { addr: a, fields }] if *a == addr && fields == &vec!["/engine".to_owned()])
        );
        let before = f.cluster.total_mutations();
        assert!(matches!(
            f.apply_opts(&g_bad, &ApplyOptions::default()).await,
            Err(EngineError::PlanErrors(_))
        ));
        assert_eq!(f.cluster.total_mutations(), before);
    }

    let mut nodes: Vec<_> = g1.nodes().values().cloned().collect();
    let fn_addr = ResourceAddr::new(ResourceKind::Function, "worker");
    *nodes.iter_mut().find(|n| n.addr == fn_addr).unwrap() = node(
        ResourceKind::Function,
        "worker",
        json!({"runtime": "js-2"}),
        vec![],
        Delete,
    );
    let g_fn = graph_from(nodes);
    assert_eq!(
        f.plan(&g_fn)
            .await
            .changes
            .iter()
            .find(|c| c.addr == fn_addr)
            .unwrap()
            .action,
        ChangeAction::Replace
    );
    f.apply_pinned(&g_fn).await;
    assert!(!f.plan(&g_fn).await.has_changes());
}

#[tokio::test]
async fn replace_create_before_delete_and_crash_boundaries() {
    for step in 1..=4 {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let (old, new, child) = replacement_pair();
        let removed = node(
            ResourceKind::Trigger,
            "removed",
            json!({}),
            vec![old.addr.clone()],
            stack::engine::DeletionPolicy::Delete,
        );
        let g1 = graph_from(vec![old.clone(), child.clone(), removed.clone()]);
        let g2 = graph_from(vec![new, child.clone()]);
        assert!(f.apply(&g1).await.is_success());
        let before = f.record().await;
        let old_id = before.inventory()[&old.addr].id.clone();
        let removed_id = before.inventory()[&removed.addr].id.clone();
        assert!(
            f.plan(&g2)
                .await
                .changes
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
            vec![DependencyBinding {
                addr: old.addr.clone(),
                id: new_id.clone()
            }]
        );
        assert_eq!((live.len(), f.cluster.create_count(&old.addr)), (2, 2));
        let events = f.cluster.events();
        let create_new = events
            .iter()
            .position(|e| e.op == FakeOp::Create && e.addr.as_ref() == Some(&old.addr))
            .unwrap();
        let update_child = events
            .iter()
            .position(|e| e.op == FakeOp::Update && e.addr.as_ref() == Some(&child.addr))
            .unwrap();
        let prune_removed = events
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.id == removed_id)
            .unwrap();
        let retire_old = events
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.id == old_id)
            .unwrap();
        assert!(
            create_new < update_child && update_child < retire_old && prune_removed < retire_old,
            "step {step}: {events:?}"
        );
        assert!(
            after.pending().is_empty()
                && after.retiring().is_empty()
                && !f.plan(&g2).await.has_changes()
        );
    }
}

#[tokio::test]
async fn replace_delete_before_create_detach_order_and_data_or_retained_blockers() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    // 1. Transitive old edges detach leaf -> mid -> old queue -> recreate even when desired edges change.
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let old = node(
        ResourceKind::Queue,
        "parent",
        json!({"fifo": false}),
        vec![],
        Delete,
    );
    let new = node(
        ResourceKind::Queue,
        "parent",
        json!({"fifo": true}),
        vec![],
        Delete,
    );
    let mid = node(
        ResourceKind::Trigger,
        "mid",
        json!({}),
        vec![old.addr.clone()],
        Delete,
    );
    let leaf = node(
        ResourceKind::Function,
        "leaf",
        json!({}),
        vec![mid.addr.clone()],
        Delete,
    );
    assert!(
        f.apply(&graph_from(vec![old.clone(), mid.clone(), leaf.clone()]))
            .await
            .is_success()
    );
    let g2 = graph_from(vec![
        new.clone(),
        node(ResourceKind::Function, "leaf", json!({}), vec![], Delete),
    ]);
    let p = f.plan(&g2).await;
    assert_eq!(
        p.detach,
        vec![vec![leaf.addr.clone()], vec![mid.addr.clone()]]
    );
    f.cluster.clear_events();
    f.apply_pinned(&g2).await;
    let events = f.cluster.events();
    let del_leaf = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&leaf.addr))
        .unwrap();
    let del_mid = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&mid.addr))
        .unwrap();
    let del_old = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&old.addr))
        .unwrap();
    let create_new = events
        .iter()
        .position(|e| e.op == FakeOp::Create && e.addr.as_ref() == Some(&old.addr))
        .unwrap();
    assert!(del_leaf < del_mid && del_mid < del_old && del_old < create_new);

    // 2. Data or Retained nodes in the old transitive closure block delete-before-create with zero mutations.
    for (leaf_kind, policy) in [
        (ResourceKind::Function, Retain),
        (ResourceKind::Bucket, Delete),
    ] {
        let f = RecoveryFixture::new();
        let leaf = node(leaf_kind, "leaf", json!({}), vec![mid.addr.clone()], policy);
        assert!(
            f.apply(&graph_from(vec![old.clone(), mid.clone(), leaf.clone()]))
                .await
                .is_success()
        );
        let before = (f.record().await, f.cluster.total_mutations());
        let g_rm = graph_from(vec![new.clone()]);
        let planned = f.plan(&g_rm).await;
        assert!(planned.errors.iter().any(|e| match e {
            PlanError::DataDependentDetach { addr, dependent } if leaf_kind.is_data_kind() =>
                addr == &old.addr && dependent == &leaf.addr,
            PlanError::RetainedDependentDetach { addr, dependent } if policy == Retain =>
                addr == &old.addr && dependent == &leaf.addr,
            _ => false,
        }));
        assert!(matches!(
            f.apply_opts(&g_rm, &ApplyOptions::default()).await,
            Err(EngineError::PlanErrors(_))
        ));
        assert_eq!((f.record().await, f.cluster.total_mutations()), before);
    }
}

#[tokio::test]
async fn prune_orphans_retain_nodes_deletes_reverse_order_and_absent_data_kinds() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    let f = RecoveryFixture::new();
    let keep = node(ResourceKind::Bucket, "keep", json!({}), vec![], Retain);
    let root = node(ResourceKind::Bucket, "drop-root", json!({}), vec![], Delete);
    let mid = node(
        ResourceKind::BucketPolicy,
        "drop-mid",
        json!({}),
        vec![root.addr.clone()],
        Delete,
    );
    let leaf = node(
        ResourceKind::Trigger,
        "drop-leaf",
        json!({}),
        vec![mid.addr.clone()],
        Delete,
    );
    let stay = node(ResourceKind::Queue, "stay", json!({}), vec![], Delete);
    assert!(
        f.apply(&graph_from(vec![
            keep.clone(),
            root.clone(),
            mid.clone(),
            leaf.clone(),
            stay.clone()
        ]))
        .await
        .is_success()
    );
    let keep_id = f.record().await.inventory()[&keep.addr].id.clone();
    f.cluster.clear_events();

    let g2 = graph_from(vec![stay.clone()]);
    let p2 = f.plan(&g2).await;
    assert_eq!(
        p2.changes
            .iter()
            .find(|c| c.addr == keep.addr)
            .unwrap()
            .action,
        ChangeAction::Orphan
    );
    f.apply_pinned(&g2).await;
    assert!(f.cluster.live_resources().contains_key(&keep_id));
    assert_eq!(
        f.record()
            .await
            .inventory()
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec![stay.addr]
    );
    let events = f.cluster.events();
    assert!(!events.iter().any(|e| e.id == keep_id));
    let pos = |a: &ResourceAddr| {
        events
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(a))
            .unwrap()
    };
    assert!(pos(&leaf.addr) < pos(&mid.addr) && pos(&mid.addr) < pos(&root.addr));

    // Absent database/role/kvCluster prune without issuing remote deletes.
    let f2 = RecoveryFixture::new();
    let data_nodes: Vec<_> = [
        ResourceKind::RdbDatabase,
        ResourceKind::RdbRole,
        ResourceKind::KvCluster,
    ]
    .into_iter()
    .map(|k| node(k, "orders", json!({}), vec![], Delete))
    .collect();
    assert!(f2.apply(&graph_from(data_nodes)).await.is_success());
    for item in f2.record().await.inventory().values() {
        assert!(f2.cluster.delete_live(&item.id));
    }
    f2.cluster.clear_events();
    f2.apply_pinned(&graph_from(vec![])).await;
    assert!(f2.cluster.events().is_empty() && f2.record().await.inventory().is_empty());
}

#[tokio::test]
async fn lease_exclusivity_renewal_takeover_and_fencing() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    // 1. Concurrent applies allow one holder and reject the other with StackBusy.
    let f = RecoveryFixture::new();
    f.cluster.set_mutation_latency(Duration::from_millis(50));
    let b1 = node(ResourceKind::Bucket, "b1", json!({}), vec![], Retain);
    let f1 = node(
        ResourceKind::Function,
        "f1",
        json!({}),
        vec![b1.addr.clone()],
        Delete,
    );
    let g = graph_from(vec![b1, f1]);
    let opts_a = ApplyOptions {
        holder: "a".into(),
        ..ApplyOptions::default()
    };
    let opts_b = ApplyOptions {
        holder: "b".into(),
        ..ApplyOptions::default()
    };
    let (a, b) = tokio::join!(f.apply_opts(&g, &opts_a), f.apply_opts(&g, &opts_b));
    assert!(
        matches!((a, b), (Ok(r), Err(EngineError::StackBusy { .. })) | (Err(EngineError::StackBusy { .. }), Ok(r)) if r.is_success())
    );
    assert_eq!(f.cluster.total_mutations(), 2);

    // 2. Deterministic TTL expiry, stale lease fencing, and background renewal on real clock.
    let f = RecoveryFixture::new();
    let l1 = f
        .state
        .acquire_lease(&target(), "h1", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    f.clock.advance_ms(29_999);
    assert!(matches!(
        f.state
            .acquire_lease(&target(), "h2", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await,
        Err(StateError::StackBusy { .. })
    ));
    f.clock.advance_ms(1);
    let l2 = f
        .state
        .acquire_lease(&target(), "h2", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    assert_ne!(l1.token, l2.token);
    assert!(matches!(
        f.state
            .journal(
                &target(),
                &l1,
                JournalEntry::Removed {
                    addr: ResourceAddr::new(ResourceKind::Bucket, "x")
                }
            )
            .await,
        Err(StateError::LeaseLost { .. })
    ));
    f.state.release_lease(&target(), &l2).await.unwrap();

    let real_cluster = Arc::new(FakeCluster::new());
    real_cluster.set_mutation_latency(Duration::from_millis(25));
    let real_state = InMemoryStackState::new();
    let real_drivers = real_cluster.registry(&real_state);
    let mut prev = None;
    let chain = graph_from(
        (0..4)
            .map(|i| {
                let n = node(
                    ResourceKind::Queue,
                    &format!("q-{i}"),
                    json!({"step": i}),
                    prev.take().into_iter().collect(),
                    Delete,
                );
                prev = Some(n.addr.clone());
                n
            })
            .collect(),
    );
    let rep = apply(
        &target(),
        &chain,
        &real_state,
        &real_drivers,
        &ApplyOptions {
            lease_ttl: Duration::from_millis(60),
            lease_renew_interval: Duration::from_millis(15),
            ..ApplyOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(rep.is_success() && rep.applied.len() == 4);

    // 3. Delayed remote create/delete cannot commit after lease takeover.
    for op in [FakeOp::Create, FakeOp::Delete] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let (old, new, child) = replacement_pair();
        let g = graph_from(vec![new, child.clone()]);
        if op == FakeOp::Delete {
            assert!(
                f.apply(&graph_from(vec![old.clone(), child]))
                    .await
                    .is_success()
            );
        }
        let (started, resume, finished) = (
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
            Arc::new(Notify::new()),
        );
        f.cluster.set_remote_gate(RemoteGate {
            op,
            started: started.clone(),
            resume: resume.clone(),
            finished: finished.clone(),
        });
        let handle = f.start(
            &g,
            ApplyOptions {
                lease_renew_interval: Duration::from_millis(5),
                ..ApplyOptions::default()
            },
        );
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        f.clock.advance_ms(31_000);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), handle)
                .await
                .unwrap()
                .unwrap(),
            Err(EngineError::State(StateError::LeaseLost { .. }))
        ));
        let takeover = f
            .state
            .acquire_lease(&target(), "new", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await
            .unwrap();
        let before = (
            f.cluster.live_resources(),
            f.record().await,
            f.cluster.total_mutations(),
        );
        resume.notify_one();
        tokio::time::timeout(Duration::from_secs(2), finished.notified())
            .await
            .unwrap();
        assert_eq!(
            (
                f.cluster.live_resources(),
                f.record().await,
                f.cluster.total_mutations()
            ),
            before
        );
        f.state.release_lease(&target(), &takeover).await.unwrap();
        f.apply_pinned(&g).await;
        assert!(f.record().await.retiring().is_empty() && f.record().await.pending().is_empty());
    }

    // 4. Deferred cleanup checks current lease after dependent journal commit.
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
    let g = graph_from(vec![new, child]);
    let before = f.cluster.total_mutations();
    assert!(matches!(
        f.apply_opts(&g, &ApplyOptions::default()).await,
        Err(EngineError::State(StateError::LeaseLost { .. }))
    ));
    assert_eq!(f.cluster.total_mutations(), before + 2);
    assert!(f.cluster.live_resources().contains_key(&old_id));
    f.apply_pinned(&g).await;
    assert!(!f.cluster.live_resources().contains_key(&old_id));
}

#[tokio::test]
async fn crash_after_every_driver_mutation_converges_with_no_duplicate_creates() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    let b1 = node(ResourceKind::Bucket, "b1", json!({"v": 1}), vec![], Retain);
    let r1 = node(ResourceKind::IamRole, "r1", json!({"v": 1}), vec![], Delete);
    let bp1 = node(
        ResourceKind::BucketPolicy,
        "bp1",
        json!({"v": 1}),
        vec![b1.addr.clone()],
        Delete,
    );
    let fn1 = node(
        ResourceKind::Function,
        "fn1",
        json!({"v": 1}),
        vec![r1.addr.clone()],
        Delete,
    );
    let tr1 = node(
        ResourceKind::Trigger,
        "tr1",
        json!({"v": 1}),
        vec![fn1.addr.clone()],
        Delete,
    );
    let g1 = graph_from(vec![b1.clone(), r1.clone(), bp1, fn1, tr1]);

    // Crash after every single create mutation (1..=5).
    for step in 1..=g1.len() {
        let f = RecoveryFixture::new();
        f.crash(&g1, step).await;
        let resumed = f.apply(&g1).await;
        assert!(resumed.is_success() && resumed.resumed_pending >= 1);
        let rec = f.record().await;
        assert!(rec.pending().is_empty());
        assert_eq!(
            rec.inventory().keys().collect::<BTreeSet<_>>(),
            g1.nodes().keys().collect::<BTreeSet<_>>()
        );
        for addr in g1.nodes().keys() {
            assert_eq!(f.cluster.create_count(addr), 1, "step {step} addr {addr}");
        }
        assert!(!f.plan(&g1).await.has_changes());
    }

    // Crash after every update + prune mutation (2 updates + 3 deletes = 5).
    let g2 = graph_from(vec![
        node(ResourceKind::Bucket, "b1", json!({"v": 2}), vec![], Retain),
        node(ResourceKind::IamRole, "r1", json!({"v": 2}), vec![], Delete),
    ]);
    for step in 1..=5 {
        let f = RecoveryFixture::new();
        assert!(f.apply(&g1).await.is_success());
        f.crash(&g2, step).await;
        assert!(f.apply(&g2).await.is_success());
        let rec = f.record().await;
        assert!(rec.pending().is_empty());
        assert_eq!(
            rec.inventory().keys().collect::<BTreeSet<_>>(),
            g2.nodes().keys().collect::<BTreeSet<_>>()
        );
        assert!(f.cluster.all_create_counts().values().all(|&c| c <= 1));
        assert!(!f.plan(&g2).await.has_changes());
    }
}

#[tokio::test]
async fn driver_failure_and_wide_waves_drain_without_scheduling_queued_items() {
    use stack::engine::DeletionPolicy::Delete;
    let f = RecoveryFixture::new();
    let nodes: Vec<_> = (0..6)
        .map(|i| {
            node(
                ResourceKind::Queue,
                &format!("w-{i}"),
                json!({"v": 1}),
                vec![],
                Delete,
            )
        })
        .collect();
    let g1 = graph_from(nodes.clone());
    let opts = ApplyOptions {
        concurrency: 2,
        ..ApplyOptions::default()
    };

    // Create wave failure drains in-flight without scheduling queued items; retry converges.
    f.cluster.fail_next_create(nodes[0].addr.clone());
    assert_eq!(
        f.apply_opts(&g1, &opts).await.unwrap().failed.unwrap().addr,
        nodes[0].addr
    );
    assert_eq!(f.cluster.create_count(&nodes[1].addr), 1);
    assert!(
        nodes[2..]
            .iter()
            .all(|n| f.cluster.create_count(&n.addr) == 0)
    );
    assert!(f.apply(&g1).await.is_success());

    // Update & prune waves drain identically.
    let g2 = graph_from(
        (0..6)
            .map(|i| {
                node(
                    ResourceKind::Queue,
                    &format!("w-{i}"),
                    json!({"v": 2}),
                    vec![],
                    Delete,
                )
            })
            .collect(),
    );
    f.cluster.clear_events();
    f.cluster.fail_next_update(nodes[0].addr.clone());
    assert_eq!(
        f.apply_opts(&g2, &opts).await.unwrap().failed.unwrap().addr,
        nodes[0].addr
    );
    assert_eq!(f.cluster.events().len(), 1);
    assert!(f.apply(&g2).await.is_success());

    let before = f.record().await;
    f.cluster.clear_events();
    f.cluster
        .fail_next_delete(before.inventory()[&nodes[0].addr].id.clone());
    let empty = graph_from(vec![]);
    assert_eq!(
        f.apply_opts(&empty, &opts)
            .await
            .unwrap()
            .failed
            .unwrap()
            .addr,
        nodes[0].addr
    );
    assert_eq!(f.cluster.events().len(), 1);
    assert!(f.apply(&empty).await.is_success() && f.cluster.live_resources().is_empty());

    // Detach wave failure stops before replacing parent.
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let parent = node(
        ResourceKind::Queue,
        "parent",
        json!({"fifo": false}),
        vec![],
        Delete,
    );
    let children: Vec<_> = (0..6)
        .map(|i| {
            node(
                ResourceKind::Trigger,
                &format!("c-{i}"),
                json!({}),
                vec![parent.addr.clone()],
                Delete,
            )
        })
        .collect();
    assert!(
        f.apply(&graph_from(
            std::iter::once(parent.clone())
                .chain(children.clone())
                .collect()
        ))
        .await
        .is_success()
    );
    let old = f.record().await;
    let g_rep = graph_from(
        std::iter::once(node(
            ResourceKind::Queue,
            "parent",
            json!({"fifo": true}),
            vec![],
            Delete,
        ))
        .chain(children.clone())
        .collect(),
    );
    f.cluster.clear_events();
    f.cluster
        .fail_next_delete(old.inventory()[&children[0].addr].id.clone());
    assert_eq!(
        f.apply_opts(&g_rep, &opts)
            .await
            .unwrap()
            .failed
            .unwrap()
            .addr,
        children[0].addr
    );
    assert_eq!(f.cluster.events().len(), 1);
    assert!(
        f.cluster
            .live_resources()
            .contains_key(&old.inventory()[&parent.addr].id)
    );
    assert!(f.apply(&g_rep).await.is_success());
}

#[tokio::test]
async fn plan_500_nodes_5ms_latency_concurrency_16_under_1s_bounded_parallelism() {
    let f = RecoveryFixture::new();
    f.cluster.set_describe_latency(Duration::from_millis(5));
    let graph = graph_from(
        (0..500)
            .map(|i| {
                node(
                    ResourceKind::Queue,
                    &format!("q-{i:03}"),
                    json!({"idx": i}),
                    vec![],
                    stack::engine::DeletionPolicy::Delete,
                )
            })
            .collect(),
    );
    f.cluster.reset_peak_describes();
    let start = Instant::now();
    let p = f.plan(&graph).await;
    let elapsed = start.elapsed();
    assert!(!p.has_errors() && p.changes.len() == 500);
    assert!(
        elapsed < Duration::from_secs(1),
        "500-node plan took {elapsed:?} (>= 1s)"
    );
    let peak = f.cluster.peak_describes();
    assert!(peak > 1 && peak <= DEFAULT_CONCURRENCY, "peak={peak}");
}

mod scale {
    use super::*;
    #[tokio::test]
    async fn convergence() {
        support::property::run(InMemoryStackState::new, 10)
            .await
            .unwrap();
    }
    #[tokio::test]
    #[ignore = "heavy: 1000 in-memory graphs"]
    async fn property_1000_random_graphs_up_to_200_nodes_converge_idempotently() {
        support::property::converge(InMemoryStackState::new)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn pending_recovery_boundaries_and_read_only_plan_validation() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    // 1. Pending::Create with Live::Absent clears pending, creates once, and DeploymentRecord JSON round-trips.
    let f = RecoveryFixture::new();
    let n1 = node(
        ResourceKind::Bucket,
        "uploads",
        json!({"versioning": true}),
        vec![],
        Retain,
    );
    let lease = f
        .state
        .acquire_lease(&target(), "crashed", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    f.state
        .journal(
            &target(),
            &lease,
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
        .unwrap();
    f.clock.advance_ms(31_000);
    let g1 = graph_from(vec![n1.clone()]);
    let rep = f.apply(&g1).await;
    assert!(rep.is_success() && rep.resumed_pending == 1 && f.cluster.create_count(&n1.addr) == 1);
    let rec = f.record().await;
    assert_eq!(
        serde_json::from_slice::<DeploymentRecord>(&serde_json::to_vec(&rec).unwrap()).unwrap(),
        rec
    );

    // 2. Pending replacement & pending delete remain read-only until plan validation passes.
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let (old, new, child) = replacement_pair();
    assert!(
        f.apply(&graph_from(vec![old.clone(), child.clone()]))
            .await
            .is_success()
    );
    let old_id = f.record().await.inventory()[&old.addr].id.clone();
    let g2 = graph_from(vec![new.clone(), child.clone()]);
    f.crash(&g2, 1).await;
    let unowned = node(ResourceKind::Queue, "unowned", json!({}), vec![], Delete);
    f.cluster.seed_live(
        unowned.addr.kind,
        unowned.physical.clone(),
        "unowned-id",
        unowned.desired.clone(),
    );
    f.assert_rejected_without_mutations(
        &g2,
        &graph_from(vec![new.clone(), child, unowned.clone()]),
    )
    .await;
    f.apply_pinned(&g2).await;
    assert!(
        !f.cluster.live_resources().contains_key(&old_id) && f.record().await.retiring().is_empty()
    );

    let only_parent = graph_from(vec![new.clone()]);
    f.crash(&only_parent, 1).await;
    f.assert_rejected_without_mutations(&only_parent, &graph_from(vec![new.clone(), unowned]))
        .await;
    assert_eq!(f.apply_pinned(&only_parent).await.resumed_pending, 1);

    // 3. Leased receipt recovery requires ApplyRequired on plan and validates before journaling.
    for replace in [false, true] {
        let mut f = RecoveryFixture::new();
        let (old, new, child) = replacement_pair();
        let mut drv = FakeDriver::new(f.cluster.clone(), new.addr.kind, f.state.as_ref());
        drv.leased_recovery = true;
        Arc::make_mut(&mut f.drivers).register(Arc::new(drv));
        if replace {
            assert!(f.apply(&graph_from(vec![old])).await.is_success());
        }
        let g = graph_from(vec![new.clone()]);
        f.crash(&g, 1).await;
        let created = f.cluster.create_count(&new.addr);
        assert!(
            matches!(plan(&target(), &g, f.state.as_ref(), &f.drivers, &PlanOptions::default()).await, Err(EngineError::ApplyRequired(a)) if a == new.addr)
        );
        f.cluster.seed_live(
            child.addr.kind,
            child.physical.clone(),
            "u",
            child.desired.clone(),
        );
        f.assert_rejected_without_mutations(&g, &graph_from(vec![new.clone(), child]))
            .await;
        let rep = f.apply(&g).await;
        assert!(
            rep.is_success()
                && rep.resumed_pending == 1
                && f.cluster.create_count(&new.addr) == created
        );
    }

    // 4. Interrupted drift recreation recovers new server ID exactly once; pending orphan recovers without driver.
    let f = RecoveryFixture::new();
    let g_old = graph_from(vec![old.clone()]);
    assert!(f.apply(&g_old).await.is_success());
    let old_id = f.record().await.inventory()[&old.addr].id.clone();
    assert!(f.cluster.delete_live(&old_id));
    f.crash(&g_old, 1).await;
    f.apply_pinned(&g_old).await;
    assert_ne!(f.record().await.inventory()[&old.addr].id, old_id);
    assert_eq!(
        (
            f.cluster.create_count(&old.addr),
            f.cluster.live_resources().len()
        ),
        (2, 1)
    );

    let f = RecoveryFixture::new();
    let retained = node(ResourceKind::Bucket, "retained", json!({}), vec![], Retain);
    assert!(
        f.apply(&graph_from(vec![retained.clone()]))
            .await
            .is_success()
    );
    let id = f.record().await.inventory()[&retained.addr].id.clone();
    let lease = f
        .state
        .acquire_lease(&target(), "crashed", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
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
                operation_id: "orphan".into(),
                deletion: Retain,
                deps: vec![],
                bindings: vec![],
            }),
        )
        .await
        .unwrap();
    f.clock.advance_ms(31_000);
    let empty = graph_from(vec![]);
    let no_drivers = DriverRegistry::new();
    let planned = plan(
        &target(),
        &empty,
        f.state.as_ref(),
        &no_drivers,
        &PlanOptions::default(),
    )
    .await
    .unwrap();
    let rep = apply(
        &target(),
        &empty,
        f.state.as_ref(),
        &no_drivers,
        &ApplyOptions::with_expected_plan(&planned),
    )
    .await
    .unwrap();
    assert!(
        rep.is_success()
            && rep.resumed_pending == 1
            && f.cluster.live_resources().contains_key(&id)
    );
}

#[tokio::test]
async fn takeover_and_ownership_conflicts_fail_closed_atomically() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    // 1. Takeover resolves journaled physical identity, not incoming name; retained pending orphans cleanly.
    let f = RecoveryFixture::new();
    let (old, mut renamed, _) = replacement_pair();
    renamed.physical = "different-physical".into();
    f.crash(&graph_from(vec![old.clone()]), 1).await;
    let old_id = f.cluster.live_resources().into_keys().next().unwrap();
    f.cluster.seed_live(
        ResourceKind::Function,
        renamed.physical.clone(),
        "unrelated-id",
        json!({}),
    );
    let incoming = graph_from(vec![renamed.clone()]);
    assert!(f.plan(&incoming).await.has_errors());
    assert!(f.cluster.delete_live(&"unrelated-id".into()));
    f.apply_pinned(&incoming).await;
    assert!(
        !f.cluster.live_resources().contains_key(&old_id) && f.cluster.create_count(&old.addr) == 2
    );

    // 2. Physical aliases and logical renames cannot claim an existing owned identity.
    let f = RecoveryFixture::new();
    let (mut a, mut b) = (
        node(ResourceKind::Queue, "alias-a", json!({}), vec![], Delete),
        node(ResourceKind::Queue, "alias-b", json!({}), vec![], Delete),
    );
    (a.adopt, b.adopt) = (true, true);
    f.cluster
        .seed_live(a.addr.kind, a.physical.clone(), "one-id", json!({}));
    f.cluster
        .seed_alias(b.addr.kind, b.physical.clone(), "one-id".into());
    assert!(
        f.plan(&graph_from(vec![a, b]))
            .await
            .errors
            .iter()
            .any(|e| matches!(e, PlanError::PhysicalConflict { .. }))
    );

    for policy in [Delete, Retain] {
        let f = RecoveryFixture::new();
        let old = node(ResourceKind::Queue, "old", json!({}), vec![], policy);
        assert!(f.apply(&graph_from(vec![old.clone()])).await.is_success());
        let mut ren = node(ResourceKind::Queue, "renamed", json!({}), vec![], policy);
        ren.physical = old.physical;
        ren.adopt = true;
        assert!(
            f.plan(&graph_from(vec![ren]))
                .await
                .errors
                .iter()
                .any(|e| matches!(e, PlanError::PhysicalConflict { .. }))
        );
    }

    // 3. Create conflict observes winner and requires explicit adoption.
    for adopt in [false, true] {
        let f = RecoveryFixture::new();
        let mut bucket = node(ResourceKind::Bucket, "race", json!({}), vec![], Retain);
        bucket.adopt = adopt;
        let g = graph_from(vec![bucket.clone()]);
        let (started, resume) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        f.cluster.set_remote_gate(RemoteGate {
            op: FakeOp::Create,
            started: started.clone(),
            resume: resume.clone(),
            finished: Arc::new(Notify::new()),
        });
        let task = f.start(&g, ApplyOptions::default());
        started.notified().await;
        let id = PhysicalId::from("bucket:phys-race");
        f.cluster.seed_live(
            ResourceKind::Bucket,
            bucket.physical,
            id.clone(),
            bucket.desired,
        );
        resume.notify_one();
        let out = task.await.unwrap();
        if adopt {
            assert!(
                out.unwrap().is_success() && f.record().await.inventory()[&bucket.addr].id == id
            );
        } else {
            assert!(
                matches!(out, Err(EngineError::PlanErrors(e)) if matches!(e.as_slice(), [PlanError::NotOwned { .. }]))
            );
        }
        assert_eq!(f.cluster.total_mutations(), 0);
    }

    // 4. Reload rebuilds ownership index and journal conflicts fail atomically.
    let (ra, rb) = (
        ResourceAddr::new(ResourceKind::Function, "a"),
        ResourceAddr::new(ResourceKind::Function, "b"),
    );
    let mut rec = DeploymentRecord::default();
    rec.apply_journal(replacement(&ra, "old", "current"))
        .unwrap();
    let wire = serde_json::to_value(&rec).unwrap();
    assert!(wire.get("owners").is_none());
    let mut bad = wire.clone();
    bad["retiring"][0]["old"]["id"] = json!("current");
    assert!(serde_json::from_value::<DeploymentRecord>(bad).is_err());
    let mut restored: DeploymentRecord = serde_json::from_value(wire).unwrap();
    for entry in [
        replacement(&rb, "other", "current"),
        replacement(&rb, "old", "free"),
        replacement(&ra, "current", "old"),
    ] {
        assert!(matches!(
            restored.apply_journal(entry),
            Err(StateError::PhysicalOwnershipConflict { .. })
        ));
        assert_eq!(restored, rec);
    }
    restored
        .apply_journal(JournalEntry::Removed { addr: ra.clone() })
        .unwrap();
    assert!(
        restored
            .apply_journal(replacement(&rb, "old", "current"))
            .is_err()
    );
    restored
        .apply_journal(JournalEntry::Retired {
            addr: ra,
            id: "old".into(),
        })
        .unwrap();
    restored
        .apply_journal(replacement(&rb, "old", "current"))
        .unwrap();
}

#[tokio::test]
async fn adoption_retiring_and_retained_dependents_during_replacement() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    // 1. Immutable adoption is a replacement and live data dependents block in any describe order.
    for dep_kind in [ResourceKind::Trigger, ResourceKind::Bucket] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let mut root = node(
            ResourceKind::Queue,
            "adopt-root",
            json!({"fifo": true}),
            vec![],
            Delete,
        );
        let mut dep = node(
            dep_kind,
            "adopt-child",
            json!({}),
            vec![root.addr.clone()],
            Delete,
        );
        (root.adopt, dep.adopt) = (true, true);
        let (root_id, dep_id) = (PhysicalId::from("ext-root"), PhysicalId::from("ext-child"));
        f.cluster.seed_live(
            root.addr.kind,
            root.physical.clone(),
            root_id.clone(),
            json!({"fifo": false}),
        );
        f.cluster.seed_live(
            dep.addr.kind,
            dep.physical.clone(),
            dep_id.clone(),
            json!({}),
        );
        f.cluster.bind_live(
            &dep_id,
            vec![DependencyBinding {
                addr: root.addr.clone(),
                id: root_id.clone(),
            }],
        );
        let g = graph_from(vec![root.clone(), dep.clone()]);
        f.cluster
            .set_kind_describe_latency(root.addr.kind, Duration::from_millis(5));
        let p1 = f.plan(&g).await;
        f.cluster
            .set_kind_describe_latency(root.addr.kind, Duration::ZERO);
        f.cluster
            .set_kind_describe_latency(dep.addr.kind, Duration::from_millis(5));
        assert_eq!(p1, f.plan(&g).await);
        if dep_kind.is_data_kind() {
            assert!(
                matches!(p1.errors.as_slice(), [PlanError::DataDependentDetach { addr, dependent }] if *addr == root.addr && *dependent == dep.addr)
            );
        } else {
            f.apply_pinned(&g).await;
            let ev = f.cluster.events();
            assert_eq!(
                (ev[0].op, &ev[0].id, ev[1].op, &ev[1].id),
                (FakeOp::Delete, &dep_id, FakeOp::Delete, &root_id)
            );
        }
    }

    // 2. Adopt live dependent during delete-before-create: unbound adopts in-place; bound detaches first.
    for bound_to_old in [false, true] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let old_q = node(
            ResourceKind::Queue,
            "q",
            json!({"fifo": false}),
            vec![],
            Delete,
        );
        let new_q = node(
            ResourceKind::Queue,
            "q",
            json!({"fifo": true}),
            vec![],
            Delete,
        );
        assert!(f.apply(&graph_from(vec![old_q.clone()])).await.is_success());
        let old_q_id = f.record().await.inventory()[&old_q.addr].id.clone();
        let mut trig = node(
            ResourceKind::Trigger,
            "trig",
            json!({"batch": 10}),
            vec![old_q.addr.clone()],
            Delete,
        );
        trig.adopt = true;
        let trig_id = PhysicalId::from("trigger:live");
        f.cluster.seed_live(
            trig.addr.kind,
            trig.physical.clone(),
            trig_id.clone(),
            json!({"batch": 10}),
        );
        if bound_to_old {
            f.cluster.bind_live(
                &trig_id,
                vec![DependencyBinding {
                    addr: old_q.addr.clone(),
                    id: old_q_id.clone(),
                }],
            );
        }
        let g = graph_from(vec![new_q, trig.clone()]);
        let p = f.plan(&g).await;
        assert_eq!(p.detach.is_empty(), !bound_to_old);
        f.apply_pinned(&g).await;
        let rec = f.record().await;
        assert_eq!(rec.inventory()[&trig.addr].id == trig_id, !bound_to_old);
    }

    // 3. Retiring dependent is cleaned up before delete-before-create replacement (both crash & durable retire).
    for crash_before_journal in [true, false] {
        let f = RecoveryFixture::new();
        f.cluster.enforce_dependencies();
        let q_old = node(
            ResourceKind::Queue,
            "q",
            json!({"fifo": false}),
            vec![],
            Delete,
        );
        let q_new = node(
            ResourceKind::Queue,
            "q",
            json!({"fifo": true}),
            vec![],
            Delete,
        );
        let fn_v1 = node(
            ResourceKind::Function,
            "fn",
            json!({"runtime": "v1"}),
            vec![q_old.addr.clone()],
            Delete,
        );
        let fn_v2 = node(
            ResourceKind::Function,
            "fn",
            json!({"runtime": "v2"}),
            vec![q_old.addr.clone()],
            Delete,
        );
        assert!(
            f.apply(&graph_from(vec![q_old.clone(), fn_v1.clone()]))
                .await
                .is_success()
        );
        let (q_old_id, fn_v1_id) = (
            f.record().await.inventory()[&q_old.addr].id.clone(),
            f.record().await.inventory()[&fn_v1.addr].id.clone(),
        );
        if crash_before_journal {
            f.crash(&graph_from(vec![q_old, fn_v2.clone()]), 1).await;
        } else {
            f.cluster.fail_next_delete(fn_v1_id.clone());
            assert_eq!(
                f.apply(&graph_from(vec![q_old, fn_v2.clone()]))
                    .await
                    .failed
                    .unwrap()
                    .addr,
                fn_v1.addr
            );
        }
        f.cluster.clear_events();
        f.apply_pinned(&graph_from(vec![q_new, fn_v2])).await;
        let ev = f.cluster.events();
        let d_fn = ev
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.id == fn_v1_id)
            .unwrap();
        let d_q = ev
            .iter()
            .position(|e| e.op == FakeOp::Delete && e.id == q_old_id)
            .unwrap();
        assert!(d_fn < d_q && f.record().await.retiring().is_empty());
    }

    // 4. Retained dependent verifies live bindings on removal and preserves inventory on unsafe/failed retirement.
    let f = RecoveryFixture::new();
    f.cluster.enforce_dependencies();
    let (old, new, mut child) = replacement_pair();
    child.deletion = Retain;
    assert!(
        f.apply(&graph_from(vec![old.clone(), child.clone()]))
            .await
            .is_success()
    );
    let (old_id, child_id) = (
        f.record().await.inventory()[&old.addr].id.clone(),
        f.record().await.inventory()[&child.addr].id.clone(),
    );
    f.cluster.fail_next_delete(old_id.clone());
    assert_eq!(
        f.apply(&graph_from(vec![new.clone(), child.clone()]))
            .await
            .failed
            .unwrap()
            .addr,
        old.addr
    );
    let new_id = f.record().await.inventory()[&old.addr].id.clone();

    // Drift rebinds child back to retiring old_id -> removal fails closed & preserves inventory.
    f.cluster.bind_live(
        &child_id,
        vec![DependencyBinding {
            addr: old.addr.clone(),
            id: old_id.clone(),
        }],
    );
    let incoming = graph_from(vec![new.clone()]);
    assert!(f.plan(&incoming).await.errors.iter().any(|e| matches!(e, PlanError::RetainedDependentDetach { addr, dependent } if addr == &old.addr && dependent == &child.addr)));
    assert!(f.record().await.inventory().contains_key(&child.addr));

    // Rebound to successor -> transient retire failure keeps inventory; final retry retires old_id & orphans child.
    f.cluster.bind_live(
        &child_id,
        vec![DependencyBinding {
            addr: old.addr.clone(),
            id: new_id.clone(),
        }],
    );
    f.cluster.fail_next_delete(old_id.clone());
    let p_safe = f.plan(&incoming).await;
    assert_eq!(
        f.apply_opts(&incoming, &ApplyOptions::with_expected_plan(&p_safe))
            .await
            .unwrap()
            .failed
            .unwrap()
            .addr,
        old.addr
    );
    assert!(f.record().await.inventory().contains_key(&child.addr));
    f.apply_pinned(&incoming).await;
    assert!(
        !f.cluster.live_resources().contains_key(&old_id)
            && !f.record().await.inventory().contains_key(&child.addr)
    );
    assert_eq!(f.cluster.live_resources()[&child_id].bindings[0].id, new_id);
}

#[tokio::test]
async fn retirement_recovery_overlapping_replacements_and_live_cycles() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    // 1. Retirement recovery keeps distinct IDs in sorted wire order.
    let f = RecoveryFixture::new();
    let addr = ResourceAddr::new(ResourceKind::Function, "worker");
    let lease = f
        .state
        .acquire_lease(&target(), "writer", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    for i in (1..=50).rev() {
        let (old, new) = (format!("id-{i:03}"), format!("id-{:03}", i - 1));
        f.state
            .journal(&target(), &lease, replacement(&addr, &old, &new))
            .await
            .unwrap();
        if i != 25 {
            f.cluster.seed_live(addr.kind, old.clone(), old, json!({}));
        }
    }
    let rec = f.record().await;
    let wire = serde_json::to_value(&rec).unwrap();
    assert_eq!(wire["retiring"][0]["old"]["id"], "id-001");
    let planned = f.plan(&graph_from(vec![])).await;
    assert_eq!(planned.recovery_entries, 1);
    assert_eq!(planned.retire.len(), 49);

    // 2. Overlapping replacements keep all blockers and reverse detach waves.
    for kind in [ResourceKind::Queue, ResourceKind::Function] {
        let f = RecoveryFixture::new();
        let chain = |v: u32| {
            let mut deps = vec![];
            graph_from(
                (0..6)
                    .map(|i| {
                        let n = node(
                            kind,
                            &format!("r{i}"),
                            json!({"immutable": v}),
                            deps.clone(),
                            if i == 5 { Retain } else { Delete },
                        );
                        deps = vec![n.addr.clone()];
                        n
                    })
                    .collect(),
            )
        };
        f.apply_pinned(&chain(1)).await;
        let mut next = chain(2).nodes().clone();
        let leaf = ResourceAddr::new(kind, "r5");
        next.remove(&leaf);
        let p = f.plan(&graph_from(next.into_values().collect())).await;
        let roots: Vec<_> = (0..5)
            .map(|i| ResourceAddr::new(kind, format!("r{i}")))
            .collect();
        assert_eq!(
            p.errors,
            roots
                .iter()
                .map(|a| PlanError::RetainedDependentDetach {
                    addr: a.clone(),
                    dependent: leaf.clone()
                })
                .collect::<Vec<_>>()
        );
        if kind == ResourceKind::Queue {
            assert_eq!(
                p.detach,
                roots[1..]
                    .iter()
                    .rev()
                    .map(|a| vec![a.clone()])
                    .collect::<Vec<_>>()
            );
        } else {
            assert!(p.detach.is_empty());
        }
    }

    // 3. Live cycle between overlapping delete-first roots fails closed.
    let f = RecoveryFixture::new();
    let pair = |v: u32| {
        let r = node(
            ResourceKind::Queue,
            "root",
            json!({"immutable": v}),
            vec![],
            Delete,
        );
        let c = node(
            ResourceKind::Queue,
            "child",
            json!({"immutable": v}),
            vec![r.addr.clone()],
            Delete,
        );
        graph_from(vec![r, c])
    };
    f.apply_pinned(&pair(1)).await;
    let rec = f.record().await;
    let (root, child) = (
        ResourceAddr::new(ResourceKind::Queue, "root"),
        ResourceAddr::new(ResourceKind::Queue, "child"),
    );
    f.cluster.bind_live(
        &rec.inventory()[&root].id,
        vec![DependencyBinding {
            addr: child.clone(),
            id: rec.inventory()[&child].id.clone(),
        }],
    );
    assert!(matches!(
        plan(&target(), &pair(2), f.state.as_ref(), &f.drivers, &PlanOptions::default()).await,
        Err(EngineError::Graph(GraphError::Cycle(addrs))) if addrs.iter().collect::<BTreeSet<_>>() == BTreeSet::from([&root, &child])
    ));
}

#[tokio::test]
async fn fenced_observation_and_cancelled_or_expired_plan_release() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    // 1. Retained database observation is fenced during function replacement.
    let mut f = RecoveryFixture::new();
    let db_node = node(ResourceKind::RdbDatabase, "db", json!({}), vec![], Retain);
    let fn_node = |v| {
        node(
            ResourceKind::Function,
            "fn",
            json!({"immutable": v}),
            vec![],
            Delete,
        )
    };
    assert!(
        f.apply(&graph_from(vec![db_node, fn_node(1)]))
            .await
            .is_success()
    );
    let mut db = FakeCluster::new();
    db.observation_gate = Some(Default::default());
    db.observation_gate.as_ref().unwrap().1.notify_one();
    let mut drivers = f.cluster.registry(f.state.as_ref());
    drivers.register(Arc::new(FakeDriver::new(
        Arc::new(db),
        ResourceKind::RdbDatabase,
        f.state.as_ref(),
    )));
    f.drivers = Arc::new(drivers);
    let planned = f.plan(&graph_from(vec![fn_node(2)])).await;
    assert!(
        !planned.has_errors()
            && planned
                .changes
                .iter()
                .any(|c| c.action == ChangeAction::Replace)
    );

    // 2. Cancelled or lease-expired observation releases lease without applying.
    let clock = Arc::new(ManualClock::new(1));
    let state = InMemoryStackState::with_clock(clock.clone());
    let mut cluster = FakeCluster::new();
    cluster.observation_gate = Some((Notify::new(), Notify::new()));
    let cluster = Arc::new(cluster);
    let (entered, resume) = cluster.observation_gate.as_ref().unwrap();
    let drivers = cluster.registry(&state);
    let g = graph_from(vec![node(
        ResourceKind::RdbDatabase,
        "shop",
        json!({}),
        vec![],
        Retain,
    )]);
    let t = target();
    let opts = PlanOptions::default();
    for cancel in [true, false] {
        let mut task = Box::pin(plan(&t, &g, &state, &drivers, &opts));
        tokio::select! {
            _ = entered.notified() => {},
            early = &mut task => panic!("unexpected observation {early:?}"),
        }
        if cancel {
            drop(task);
        } else {
            clock.advance_ms(u64::try_from(DEFAULT_LEASE_TTL.as_millis()).unwrap());
            resume.notify_one();
            assert!(matches!(
                task.await,
                Err(EngineError::State(StateError::LeaseLost { .. }))
            ));
        }
        state.released.notified().await;
        assert_eq!(
            (
                state.load(&target()).await.unwrap(),
                cluster.total_mutations()
            ),
            (DeploymentRecord::default(), 0)
        );
    }
}

#[path = "reconcile_engine/performance.rs"]
mod performance;
