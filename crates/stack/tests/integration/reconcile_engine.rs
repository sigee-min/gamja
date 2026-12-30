//! Integration tests for `stack::engine` (DAG planning, reconcile, locking, crash recovery,
//! replacement ordering, fencing, and bounded parallelism).

use model::time::{Clock, ManualClock};
use serde_json::{Value, json};
use stack::engine::{
    ApplyOptions, ApplyReport, ChangeAction, ChangeReason, DEFAULT_LEASE_TTL, DependencyBinding,
    DeploymentRecord, DriftReport, DriverRegistry, EngineError, JournalEntry, LeaseIntent,
    PLAN_FORMAT_V1, Plan, PlanError, PlanOptions, ResourceAddr, ResourceGraph, ResourceKind,
    ResourceNode, StackStatePort, StackTarget, StateError, apply, drift, plan,
};
use stack::test_support::{
    self as support,
    fake::{CrashTrigger, FakeCluster, FakeDriver, FakeOp, RemoteGate},
    memory_state::InMemoryStackState,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;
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
    let mut d = drift_report;
    assert_eq!(DriftReport::from_plan(d.plan.clone()), d);
    d.plan.changes.clear();
    d.plan.recovery_entries = 1;
    let pd = DriftReport::from_plan(d.plan);
    assert!(pd.has_drift && pd.drifted.is_empty());

    // Canonical plan-digest goldens frozen at bb07d7c27 prove streamed projections emit identical bytes.
    use stack::engine::plan::{BranchPlanContext, plan_with_branch};
    let (fx, bt) = (
        RecoveryFixture::new(),
        StackTarget::new("123456789012", "s32", "main"),
    );
    let (opts, empty_g) = (PlanOptions::default(), graph_from(vec![]));
    let bctx = BranchPlanContext {
        target: bt.clone(),
        main_generation: 0,
        members: vec![],
    };
    let p_e = plan_with_branch(&bt, &empty_g, fx.state.as_ref(), &fx.drivers, &opts, None)
        .await
        .unwrap();
    let p_eb = plan_with_branch(
        &bt,
        &empty_g,
        fx.state.as_ref(),
        &fx.drivers,
        &opts,
        Some(&bctx),
    )
    .await
    .unwrap();
    assert_eq!(
        p_e.plan_digest.0,
        "d997ae2604ba67de8e0a6ab308a086bf5a17aecd246828e77706d107fe214fae"
    );
    assert_eq!(
        p_eb.plan_digest.0,
        "7e369ae08ea810b96d053c27c8809a11b0a77d7f99dd3c168815e293f34bf3eb"
    );
    let p_br = plan_with_branch(
        &bt,
        &g_adopt,
        fx.state.as_ref(),
        &fx.drivers,
        &opts,
        Some(&bctx),
    )
    .await
    .unwrap();
    let p_bn = plan_with_branch(&bt, &g_adopt, fx.state.as_ref(), &fx.drivers, &opts, None)
        .await
        .unwrap();
    assert_ne!(p_br.plan_digest, p_bn.plan_digest);

    let (fm, k, r) = (
        RecoveryFixture::new(),
        ResourceKind::Bucket,
        Arc::<AtomicUsize>::default(),
    );
    let mut mn = node(k, "m", json!({"v": 1}), vec![], Retain);
    fm.cluster
        .seed_live(k, "phys-m", "bucket:m", json!({"v": 1}));
    mn.adopt = true;
    let (gm, o) = (graph_from(vec![mn.clone()]), ApplyOptions::default());
    let ra = fm.apply_pinned(&gm).await;
    assert!(ra.applied[0].action == ChangeAction::Adopt && fm.cluster.total_mutations() == 0);
    let rn = fm.apply_pinned(&gm).await;
    assert!(rn.applied.is_empty() && rn.generation == ra.generation);
    mn.deletion = Delete;
    let rs = fm.apply_pinned(&graph_from(vec![mn.clone()])).await;
    let inv = fm.record().await.inventory()[&mn.addr].clone();
    assert!(rs.applied.is_empty() && rs.generation == ra.generation + 1);
    assert!(fm.cluster.total_mutations() == 0 && inv.deletion == Delete && inv.adopted);
    mn.desired = json!({"v": 2});
    let ru = fm.apply_pinned(&graph_from(vec![mn.clone()])).await;
    assert!(ru.applied[0].action == ChangeAction::Update && fm.cluster.total_mutations() == 1);
    assert!(fm.record().await.inventory()[&mn.addr].adopted);
    let dr = DriverRegistry::new().with_driver(Arc::new(FailRead(r.clone(), None, None)));
    let res = apply(&target(), &gm, fm.state.as_ref(), &dr, &o).await;
    assert!(matches!(res, Err(ED { addr, source: DE::Conflict }) if addr == mn.addr));
    assert_eq!(r.load(SeqCst), 1);

    use ChangeAction::{NoOp as N, Replace as R, Update as U};
    use ChangeReason::{DependencyChanged as Dc, ImmutableFieldChanged as Ic, InSync as Sy};
    let (fk, ba) = (ResourceKind::Function, |n: &str| ResourceAddr::new(k, n));
    let (b0, b1, fa, bx) = (ba("b0"), ba("b1"), ResourceAddr::new(fk, "f0"), ba("x"));
    let (i0, i1, ad) = ("bucket:b0", "bucket:b1", [&b0, &b1, &fa, &bx]);
    let ex = [(0, i0), (1, i1), (2, "f0"), (3, "x")];
    let m = [
        ("c", false, 0, &[][..], N, Sy),
        ("c", true, 0, &ex[..3], N, Sy),
        ("c", true, 0, &[(2, "f0"), (1, i1), (0, i0)], N, Sy),
        ("c", true, 1, &ex[..2], U, Dc),
        ("c", true, 0, &[(0, i1), (1, i0), (2, "f0")], U, Dc),
        ("c", true, 0, &ex[..2], U, Dc),
        ("c", true, 0, &ex, U, Dc),
        ("c", true, 0, &[(0, "bad"), (1, i1), (2, "f0")], U, Dc),
        ("c", true, 0, &[(0, i0), (1, i1), (2, "bad")], U, Dc),
        ("c", true, 2, &ex[..3], U, Dc),
        ("imm", true, 0, &[(0, "bad"), (1, i1), (2, "f0")], R, Ic),
        ("imm", true, 1, &ex[..2], R, Ic),
        ("imm", true, 2, &ex[..3], R, Ic),
    ];
    for (i, &(nm, hd, fm, bds, ea, er)) in m.iter().enumerate() {
        let (fx, ta, t) = (RecoveryFixture::new(), ba(nm), target());
        let deps = if hd {
            vec![b0.clone(), b1.clone(), fa.clone()]
        } else {
            vec![]
        };
        let lb = bds
            .iter()
            .map(|&(j, id)| DB {
                addr: ad[j].clone(),
                id: id.into(),
            })
            .collect();
        let lm = TM::new(LiveMap::from([
            (b0.clone(), (Some(b0.to_key()), vec![])),
            (b1.clone(), (Some(b1.to_key()), vec![])),
            (ta.clone(), (Some(ta.to_key()), lb)),
        ]));
        let l = fx
            .state
            .acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await
            .unwrap();
        let cid = format!("bucket:{nm}");
        let mut sd = vec![
            (&b0, i0, &[][..], "retain"),
            (&b1, i1, &[], "retain"),
            (&ta, cid.as_str(), &deps, "retain"),
        ];
        if fm != 1 {
            fx.cluster
                .seed_live(fk, "phys-f0", "f0", json!({"runtime": "v1"}));
            sd.push((&fa, "f0", &[], "delete"));
        }
        for (a, id, ds, del) in sd {
            let e = json!({"entry":"committed","addr":a,"id":id,"digest":"","physical":format!("phys-{}", a.logical),"deletion":del,"deps":ds,"bindings":[]});
            fx.state
                .journal(&t, &l, serde_json::from_value(e).unwrap())
                .await
                .unwrap();
        }
        fx.state.release_lease(&t, &l).await.unwrap();
        let rt = if fm == 2 { "v2" } else { "v1" };
        let g = graph_from(vec![
            node(k, "b0", json!({}), vec![], Retain),
            node(k, "b1", json!({}), vec![], Retain),
            node(fk, "f0", json!({"runtime": rt}), vec![], Delete),
            node(k, nm, json!({}), deps, Retain),
        ]);
        let w = Wave(0, Default::default(), lm, fx.clock.clone());
        let dr = fx
            .cluster
            .registry(fx.state.as_ref())
            .with_driver(Arc::new(FailRead(r.clone(), None, Some(w))));
        let p = plan(&t, &g, fx.state.as_ref(), &dr, &opts).await.unwrap();
        let ch = p.changes.iter().find(|c| c.addr == ta).unwrap();
        let ic_e = (nm == "imm").then(|| PlanError::ImmutableChange {
            addr: ta,
            fields: vec!["/dependencies".into()],
        });
        assert_eq!(
            (ch.action, ch.reason, p.errors),
            (ea, er, ic_e.into_iter().collect()),
            "row {i}"
        );
        if nm == "imm" {
            assert!(
                matches!(
                    apply(&t, &g, fx.state.as_ref(), &dr, &o).await,
                    Err(EngineError::PlanErrors(_))
                ) && fx.cluster.total_mutations() == 0
            );
        }
    }
}

use stack::engine::{
    Digest as D, DriverError as DE, FieldDiff as FD, Live as L, MutationFence as MF,
    PhysicalId as PI, ReplaceStrategy as RS, Review as Rv,
};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use tokio::sync::Mutex as TM;
use {DependencyBinding as DB, EngineError::Driver as ED, ResourceNode as RN};
type LiveMap = std::collections::BTreeMap<ResourceAddr, (Option<String>, Vec<DB>)>;
struct Wave(u8, [Notify; 3], TM<LiveMap>, Arc<ManualClock>);
struct FailRead(Arc<AtomicUsize>, Option<Vec<ResourceAddr>>, Option<Wave>);
#[async_trait::async_trait]
impl stack::engine::Driver for FailRead {
    fn kind(&self) -> ResourceKind {
        ResourceKind::Bucket
    }
    async fn describe(&self, n: &RN, _: Option<&PI>, rv: &mut Rv<'_>) -> Result<L, DE> {
        self.0.fetch_add(1, SeqCst);
        if let Some(w) = &self.2 {
            let Some((owned_marker, bindings)) = w.2.lock().await.get(&n.addr).cloned() else {
                return Ok(L::Absent);
            };
            let id = format!("bucket:{}", n.addr.logical).into();
            return Ok(L::Present {
                id,
                observed: json!({}),
                owned_marker,
                bindings,
            });
        }
        let Some(deps) = &self.1 else {
            return Err(DE::Conflict);
        };
        rv.prepared = Some(RN {
            deps: deps.clone(),
            ..n.clone()
        });
        Ok(L::Absent)
    }
    async fn recover_create(&self, _: &RN, _: &D, _: &[DB], _: Option<&dyn MF>) -> Result<L, DE> {
        Ok(L::Absent)
    }
    fn diff(&self, _: &RN, _: &Value) -> FD {
        FD::default()
    }
    fn replace_strategy(&self) -> RS {
        RS::DeleteBeforeCreate
    }
    fn binding_change_requires_replacement(&self, n: &RN) -> bool {
        n.addr.logical == "imm"
    }
    async fn create(&self, n: &RN, b: &[DB], _: &D, _: &dyn MF) -> Result<PI, DE> {
        let Some(w) = &self.2 else {
            return Ok("bucket:bad".into());
        };
        let (l, m) = (n.addr.logical.as_str(), w.0);
        let i = usize::from(l.as_bytes()[1] - b'0');
        if i > 0 {
            w.1[i - 1].notified().await;
        }
        let mut live = w.2.lock().await;
        let res = match (m, i) {
            (0, 1) => {
                live.insert(n.addr.clone(), (None, vec![]));
                Err(DE::Conflict)
            }
            (1, 1) | (2, 2) => Err(DE::Conflict),
            (1, 2) | (2, 1) => Err(DE::failed("boom")),
            _ => {
                if (m, i) == (2, 3) {
                    w.3.advance_ms(31_000);
                }
                live.insert(n.addr.clone(), (Some(n.addr.to_key()), b.to_vec()));
                Ok(format!("bucket:{l}").into())
            }
        };
        if let Some(g) = w.1.get(i) {
            g.notify_one();
        }
        res
    }
    async fn update(&self, n: &RN, _: &PI, _: &D, _: &FD, b: &[DB], _: &dyn MF) -> Result<(), DE> {
        if let Some(w) = &self.2 {
            w.2.lock()
                .await
                .insert(n.addr.clone(), (Some(n.addr.to_key()), b.to_vec()));
        }
        Ok(())
    }
    async fn delete(&self, _: &RN, _: &PI, _: Option<&D>, _: &dyn MF) -> Result<(), DE> {
        unreachable!()
    }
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
    assert_eq!(
        p.plan_digest.0,
        "84e84fe634cf2ab365cc76b7d8e93018b7252a96daffc962f02e13606abcdb12"
    );
    let proj = p.redacted_review();
    let raw = serde_json::to_value(&proj).unwrap();
    let i = raw["changes"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| !c["fields"].as_array().unwrap().is_empty())
        .unwrap();
    let red = &raw["changes"][i]["fields"][0];
    assert_eq!(
        (&proj.plan_digest, &red["before"], &red["after"]),
        (&p.plan_digest, &json!("[redacted]"), &json!("[redacted]"))
    );
    assert_eq!(serde_json::from_value::<Plan>(raw.clone()).unwrap(), proj);
    let mut bad = raw.clone();
    bad["changes"][i]["fields"][0]["before"] = json!(false);
    let mut det = raw;
    det["detach"] = json!([]);
    for b in [bad, det] {
        assert_eq!(b["planDigest"], json!(p.plan_digest));
        assert_ne!(serde_json::from_value::<Plan>(b).unwrap(), proj);
    }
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

    // 3. Borrowed ownership conflicts across live and retiring rows, and detach cycle.
    let (f, t, opts) = (RecoveryFixture::new(), target(), PlanOptions::default());
    let (ta, qa) = (
        |n: &str| ResourceAddr::new(ResourceKind::Trigger, n),
        old.addr.clone(),
    );
    let q = |name, physical: &str| {
        let mut queue = node(ResourceKind::Queue, name, json!({}), vec![], Delete);
        queue.physical = physical.into();
        queue
    };
    let conflicts = |plan: Plan| -> Vec<(String, String)> {
        let pair = |e| match e {
            PlanError::PhysicalConflict { addr, other } => Some((addr.logical, other.logical)),
            _ => None,
        };
        plan.errors.into_iter().filter_map(pair).collect()
    };
    for (east, west) in [("east", "west"), ("west", "east")] {
        let roles = RecoveryFixture::new();
        let lease = roles
            .state
            .acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await
            .unwrap();
        let mut nodes = vec![];
        for (name, cluster) in [("a", east), ("b", west)] {
            let mut role = node(
                ResourceKind::RdbRole,
                name,
                json!({"cluster":cluster}),
                vec![],
                Delete,
            );
            role.physical = "app".into();
            let row = json!({"entry":"committed","addr":role.addr,"id":name,"physical":"app",
                "context":role.desired,"digest":"","deletion":"delete","deps":[],"bindings":[]});
            roles
                .state
                .journal(&t, &lease, serde_json::from_value(row).unwrap())
                .await
                .unwrap();
            roles
                .cluster
                .seed_live(ResourceKind::RdbRole, "app", name, role.desired.clone());
            nodes.push(role);
        }
        roles.state.release_lease(&t, &lease).await.unwrap();
        assert!(conflicts(roles.plan(&graph_from(nodes.clone())).await).is_empty());
        nodes[0].desired = json!({});
        let a = nodes[0].addr.logical.clone();
        let b = nodes[1].addr.logical.clone();
        let expected = [(a.clone(), b.clone()), (b, a)];
        assert_eq!(conflicts(roles.plan(&graph_from(nodes)).await), expected);
    }
    let ba = [("b".to_owned(), "a".to_owned())];
    // One axis changes: a rename keeps the ID, then a live ID swap keeps the name.
    let g_ab = graph_from(vec![q("a", "phys-a"), q("b", "phys-b")]);
    assert!(f.apply(&g_ab).await.is_success());
    let renamed = graph_from(vec![q("a", "phys-a"), q("b", "phys-a")]);
    assert_eq!(conflicts(f.plan(&renamed).await), ba);
    f.cluster.delete_live(&"queue:phys-b".into());
    (f.cluster).seed_live(ResourceKind::Queue, "phys-b", "queue:phys-a", json!({}));
    assert_eq!(conflicts(f.plan(&g_ab).await), ba);
    // Each desired owner sees another live claimant, even when its own observation came first.
    let f = RecoveryFixture::new();
    (f.cluster).seed_live(ResourceKind::Queue, "phys-a", "queue:phys-a", json!({}));
    let mut other_kind = node(ResourceKind::Function, "a", json!({}), vec![], Delete);
    other_kind.physical = "phys-a".into();
    let shared = vec![q("c", "phys-a"), q("a", "phys-a"), q("b", "phys-a")];
    let g_dup = graph_from([shared, vec![other_kind]].concat());
    let all = [
        ("a".into(), "b".into()),
        ba[0].clone(),
        ("c".into(), "a".into()),
    ];
    assert_eq!(conflicts(f.plan(&g_dup).await), all);

    let f = RecoveryFixture::new();
    let mut live_ret = node(
        ResourceKind::Trigger,
        "live",
        json!({}),
        vec![qa.clone()],
        Retain,
    );
    assert!(
        f.apply(&graph_from(vec![old, mid.clone(), live_ret.clone()]))
            .await
            .is_success()
    );
    let rec = f.record().await;
    let l = f
        .state
        .acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    let shared = rec.inventory()[&live_ret.addr].clone();
    let entries = [
        JournalEntry::Removed {
            addr: live_ret.addr.clone(),
        },
        JournalEntry::ReplacementCreated {
            addr: mid.addr.clone(),
            item: rec.inventory()[&mid.addr].clone(),
            old: shared,
        },
    ];
    for e in entries {
        f.state.journal(&t, &l, e).await.unwrap();
    }
    f.state.release_lease(&t, &l).await.unwrap();
    (live_ret.deps, live_ret.adopt) = (vec![], true);
    let p_prec = f.plan(&graph_from(vec![new.clone(), live_ret])).await;
    assert!(p_prec.errors.iter().any(|e| matches!(e, PlanError::RetainedDependentDetach { addr, dependent } if addr == &qa && dependent.logical == "live")));
    assert_eq!(
        conflicts(p_prec),
        [("live".into(), "mid".into()), ("mid".into(), "live".into())]
    );

    let f = RecoveryFixture::new();
    let l = f
        .state
        .acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    f.cluster.seed_live(
        ResourceKind::Queue,
        "phys-parent",
        "rq",
        json!({"fifo": false}),
    );
    for (addr, id, phys, deps) in [
        (qa.clone(), "rq", "phys-parent", vec![]),
        (ta("c1"), "c1", "phys-c1", vec![qa.clone(), ta("c2")]),
        (ta("c2"), "c2", "phys-c2", vec![ta("c1")]),
    ] {
        if addr != qa {
            f.cluster
                .seed_live(ResourceKind::Trigger, phys, id, json!({}));
        }
        let e = json!({"entry":"committed","addr":addr,"id":id,"digest":"","physical":phys,"deletion":"delete","deps":deps,"bindings":[]});
        f.state
            .journal(&t, &l, serde_json::from_value(e).unwrap())
            .await
            .unwrap();
    }
    f.state.release_lease(&t, &l).await.unwrap();
    let cyc = plan(
        &t,
        &graph_from(vec![new]),
        f.state.as_ref(),
        &f.drivers,
        &opts,
    )
    .await;
    assert!(
        matches!(cyc, Err(EngineError::Graph(stack::engine::GraphError::Cycle(addrs))) if addrs == vec![ta("c1"), ta("c2")])
    );

    // 4. Defer old detach graph construction until a live delete-before-create root exists.
    let (fx, t) = (RecoveryFixture::new(), target());
    let qn = |fifo| {
        node(
            ResourceKind::Queue,
            "q0",
            json!({"fifo": fifo}),
            vec![],
            Delete,
        )
    };
    let q0 = qn(false);
    let mk = |k, n: &str, v| node(k, n, v, vec![q0.addr.clone()], Delete);
    let (f0, tr) = (
        mk(ResourceKind::Function, "fn", json!({"runtime": "v1"})),
        mk(ResourceKind::Trigger, "tr", json!({"batch": 1})),
    );
    let base_g = graph_from(vec![q0.clone(), f0.clone(), tr.clone()]);
    assert!(fx.apply(&base_g).await.is_success());
    let rec = fx.record().await;
    let l = fx
        .state
        .acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    let ret = json!({"entry":"replacementCreated","addr":q0.addr,"item":rec.inventory()[&q0.addr],"old":{"id":"queue:stale","digest":"","physical":"phys-stale","deletion":"delete","deps":[],"bindings":[]}});
    let f_v2 = mk(ResourceKind::Function, "fn", json!({"runtime": "v2"}));
    let tr_v2 = mk(ResourceKind::Trigger, "tr", json!({"batch": 2}));
    // no-op, update, create-before-delete, and retirement-only all build zero old detach edges.
    let cases = [
        (false, base_g.clone()),
        (false, graph_from(vec![q0.clone(), f0.clone(), tr_v2])),
        (false, graph_from(vec![q0.clone(), f_v2, tr.clone()])),
        (true, base_g),
    ];
    for (add_ret, g) in cases {
        if add_ret {
            fx.state
                .journal(&t, &l, serde_json::from_value(ret.clone()).unwrap())
                .await
                .unwrap();
            fx.state.release_lease(&t, &l).await.unwrap();
            fx.cluster
                .seed_live(ResourceKind::Queue, "phys-stale", "queue:stale", json!({}));
        }
        #[cfg(debug_assertions)]
        stack::engine::work::take();
        let p = fx.plan(&g).await;
        #[cfg(debug_assertions)]
        assert_eq!(stack::engine::work::take().edges, 0);
        assert!(p.detach.is_empty() && p.retire.len() == usize::from(add_ret));
    }
    // Delete-before-create root builds old detach graph and excludes absent dependents.
    fx.cluster.delete_live(&rec.inventory()[&tr.addr].id);
    #[cfg(debug_assertions)]
    stack::engine::work::take();
    let p_dbc = fx.plan(&graph_from(vec![qn(true), f0.clone(), tr])).await;
    #[cfg(debug_assertions)]
    assert!(stack::engine::work::take().edges > 0);
    assert_eq!(p_dbc.detach, vec![vec![f0.addr]]);

    // 5. Retirement-only probe refreshes stale bindings without journaling a removal or mutating state.
    let (rf, rt) = (RecoveryFixture::new(), target());
    let rq = node(ResourceKind::Queue, "rq", json!({}), vec![], Delete);
    let rfn = |v| {
        node(
            ResourceKind::Function,
            "rf",
            json!({"runtime": v}),
            vec![rq.addr.clone()],
            Delete,
        )
    };
    let (rg1, rg2, addr) = (
        graph_from(vec![rq.clone(), rfn("v1")]),
        graph_from(vec![rfn("v2"), rq.clone()]),
        rfn("v2").addr,
    );
    assert!(rf.apply(&rg1).await.is_success());
    let mut r_old = rf.record().await.inventory()[&addr].clone();
    let (exp_b, mut r_new) = (r_old.bindings.clone(), r_old.clone());
    (r_old.bindings, r_new.id) = (vec![], "function:rf-new".into());
    let rl = rf
        .state
        .acquire_lease(&rt, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    let je = JournalEntry::ReplacementCreated {
        addr,
        item: r_new,
        old: r_old,
    };
    rf.state.journal(&rt, &rl, je).await.unwrap();
    rf.state.release_lease(&rt, &rl).await.unwrap();
    rf.cluster.seed_live(
        ResourceKind::Function,
        "phys-rf",
        "function:rf-new",
        json!({"runtime": "v2"}),
    );
    let rp = rf.plan(&rg2).await;
    assert_eq!((rp.recovery_entries, rp.retire.len()), (0, 1));
    assert!(!exp_b.is_empty() && rp.retire[0].old.bindings == exp_b);
    let rrec = rf.record().await;
    assert!(
        rrec.pending().is_empty() && rrec.retiring().values().all(|r| r.old.bindings.is_empty())
    );
    let rep = rf.apply_pinned(&rg2).await;
    assert!(rep.resumed_pending == 0 && rf.record().await.retiring().is_empty());
    let stale = rf
        .apply_opts(&rg2, &ApplyOptions::with_expected_plan(&rp))
        .await;
    assert!(matches!(stale, Err(EngineError::PlanStale { .. })));
    let (settled, srep) = (rf.plan(&rg2).await, rf.apply_pinned(&rg2).await);
    assert!(!settled.has_changes() && srep.applied.is_empty() && srep.resumed_pending == 0);
    // An already-absent old identity retires in the plan's projection, not in the stored record.
    let item = rf.record().await.inventory()[&rfn("v2").addr].clone();
    let mut old = item.clone();
    old.id = "function:rf-gone".into();
    let rl = rf
        .state
        .acquire_lease(&rt, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    let addr = rfn("v2").addr;
    let je = JournalEntry::ReplacementCreated { addr, item, old };
    rf.state.journal(&rt, &rl, je).await.unwrap();
    rf.state.release_lease(&rt, &rl).await.unwrap();
    let gone = rf.plan(&rg2).await;
    assert_eq!((gone.recovery_entries, gone.retire.len()), (1, 0));
    assert_eq!(rf.record().await.retiring().len(), 1);
    rf.apply_pinned(&rg2).await;
    assert!(rf.record().await.retiring().is_empty());

    // 6. Deduplicated wave addrs, multi-identity detach, retiring-only, and removed-only failure/recovery.
    let (fx, d, f) = (RecoveryFixture::new(), Delete, ResourceKind::Function);
    let q = |fifo| node(ResourceKind::Queue, "q", json!({"fifo": fifo}), vec![], d);
    let fn_ = |n, v, deps| node(f, n, json!({"runtime": v}), deps, d);
    let q0 = q(false);
    let both = |v| fn_("both", v, vec![q0.addr.clone()]);
    let rm = node(
        ResourceKind::Trigger,
        "rm",
        json!({}),
        vec![q0.addr.clone()],
        d,
    );
    let g0 = graph_from(vec![
        q0.clone(),
        both("v1"),
        fn_("ret", "v1", vec![q0.addr.clone()]),
        rm.clone(),
    ]);
    assert!(fx.apply(&g0).await.is_success());
    let old_inv = fx.record().await.inventory().clone();
    let (ob, or) = (
        old_inv[&both("v1").addr].id.clone(),
        old_inv[&fn_("ret", "v1", vec![]).addr].id.clone(),
    );
    fx.cluster.fail_next_delete(ob.clone());
    fx.cluster.fail_next_delete(or.clone());
    let g1 = graph_from(vec![
        q0.clone(),
        both("v2"),
        fn_("ret", "v2", vec![]),
        rm.clone(),
    ]);
    assert!(fx.apply(&g1).await.failed.is_some());
    let inv = fx.record().await.inventory().clone();
    let (ba, ra, rid) = (
        both("v2").addr,
        fn_("ret", "v2", vec![]).addr,
        inv[&rm.addr].id.clone(),
    );
    assert_eq!(fx.record().await.retiring().len(), 2);
    let g2 = graph_from(vec![q(true), both("v2"), fn_("ret", "v2", vec![])]);
    let p6 = fx.plan(&g2).await;
    assert_eq!(
        p6.detach,
        vec![vec![ba.clone(), ra.clone(), rm.addr.clone()]]
    );
    fx.cluster.fail_next_delete(rid.clone());
    let fr = fx
        .apply_opts(&g2, &ApplyOptions::with_expected_plan(&p6))
        .await
        .unwrap();
    assert!(fr.failed.is_some_and(|x| x.addr == rm.addr));
    let cc = |a| fx.cluster.create_count(a);
    assert_eq!((cc(&q0.addr), cc(&ba), cc(&ra)), (1, 2, 2));
    fx.apply_pinned(&g2).await;
    let (r6, lv) = (fx.record().await, fx.cluster.live_resources());
    assert!(r6.pending().is_empty() && r6.retiring().is_empty());
    assert!(!lv.contains_key(&ob) && !lv.contains_key(&or) && !lv.contains_key(&rid));
    assert!(lv.contains_key(&inv[&ra].id) && !lv.contains_key(&inv[&ba].id));
    assert_eq!((cc(&ba), cc(&ra)), (3, 2));
    assert!(!fx.plan(&g2).await.has_changes());

    // 7. Connected/isolated roots, self-edge root, and 256-node chain preserve errors and edges.
    let (kq, kb) = (ResourceKind::Queue, ResourceKind::Bucket);
    let (qr, q_a) = (
        |n, v, deps| node(kq, n, json!({"fifo": v}), deps, Retain),
        |n: &str| ResourceAddr::new(kq, n),
    );
    let bk = |n, dep| node(kb, n, json!({}), vec![dep], Retain);
    let (fx, r0, r1) = (RecoveryFixture::new(), q_a("r0"), q_a("r1"));
    let gc = |v| {
        graph_from(vec![
            qr("r0", v, vec![]),
            qr("r1", v, vec![r0.clone()]),
            qr("r2", v, vec![]),
            bk("bk", r1.clone()),
        ])
    };
    let (g_c2, ba) = (gc(true), ResourceAddr::new(kb, "bk"));
    assert!(fx.apply(&gc(false)).await.is_success());
    let dd = |a: &ResourceAddr, dep: &ResourceAddr| PlanError::DataDependentDetach {
        addr: a.clone(),
        dependent: dep.clone(),
    };
    let rd = |a: &ResourceAddr, dep: &ResourceAddr| PlanError::RetainedDependentDetach {
        addr: a.clone(),
        dependent: dep.clone(),
    };
    let bm = fx.cluster.total_mutations();
    assert_eq!(
        fx.plan(&g_c2).await.errors,
        [rd(&r0, &r1), dd(&r0, &ba), dd(&r1, &ba)]
    );
    assert!(
        matches!(
            fx.apply_opts(&g_c2, &ApplyOptions::default()).await,
            Err(EngineError::PlanErrors(_))
        ) && fx.cluster.total_mutations() == bm
    );
    let (fx, t, sq) = (RecoveryFixture::new(), target(), q_a("sq"));
    let l = fx
        .state
        .acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    fx.cluster
        .seed_live(kq, "phys-sq", "sq", json!({"fifo": false}));
    let se = json!({"entry":"committed","addr":sq,"id":"sq","digest":"","physical":"phys-sq","deletion":"retain","deps":[sq],"bindings":[{"addr":sq,"id":"sq"}]});
    fx.state
        .journal(&t, &l, serde_json::from_value(se).unwrap())
        .await
        .unwrap();
    fx.state.release_lease(&t, &l).await.unwrap();
    let g_sq = graph_from(vec![qr("sq", true, vec![])]);
    assert_eq!(fx.plan(&g_sq).await.errors, [rd(&sq, &sq)]);
    assert!(
        matches!(
            fx.apply_opts(&g_sq, &ApplyOptions::default()).await,
            Err(EngineError::PlanErrors(_))
        ) && fx.cluster.total_mutations() == 0
    );
    let (fx, mut ns, mut p) = (
        RecoveryFixture::new(),
        vec![qr("c0", false, vec![])],
        q_a("c0"),
    );
    for i in 1..255 {
        let nd = node(f, &format!("f{i:03}"), json!({}), vec![p], d);
        p = nd.addr.clone();
        ns.push(nd);
    }
    let tl = bk("tl", p);
    ns.push(tl.clone());
    assert!(fx.apply(&graph_from(ns)).await.is_success());
    #[cfg(debug_assertions)]
    stack::engine::work::take();
    let (tl_a, p_ch) = (
        tl.addr.clone(),
        fx.plan(&graph_from(vec![
            qr("c0", true, vec![]),
            node(kb, "tl", json!({}), vec![], Retain),
        ]))
        .await,
    );
    #[cfg(debug_assertions)]
    assert_eq!(stack::engine::work::take().edges, 3 * 255);
    assert_eq!(p_ch.errors, [dd(&q_a("c0"), &tl_a)]);

    // 8. Display order, not physical-ID order; a second identity of `a2` repeats its blocker.
    let (fx, t, q0) = (RecoveryFixture::new(), target(), q_a("q0"));
    let a2 = bk("a2", q0.clone());
    let g = |v| {
        let keep = node(f, "keep", json!({}), vec![q0.clone()], Retain);
        vec![qr("q0", v, vec![]), bk("a1", q0.clone()), a2.clone(), keep]
    };
    fx.apply(&graph_from(g(false))).await;
    let old = fx.record().await.inventory()[&a2.addr].clone();
    let mut item = old.clone();
    item.id = "bucket:new-a2".into();
    (fx.cluster).seed_live(kb, "phys-a2", "bucket:new-a2", json!({}));
    let l = (fx.state).acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL);
    let (l, addr) = (l.await.unwrap(), a2.addr.clone());
    let entry = JournalEntry::ReplacementCreated { addr, item, old };
    fx.state.journal(&t, &l, entry).await.unwrap();
    fx.state.release_lease(&t, &l).await.unwrap();
    let before = (fx.record().await, fx.cluster.total_mutations());
    let planned = fx.plan(&graph_from(g(true))).await;
    let (a1, keep) = (ResourceAddr::new(kb, "a1"), ResourceAddr::new(f, "keep"));
    assert_eq!(
        planned.errors,
        [rd(&q0, &keep), dd(&q0, &a1), dd(&q0, &a2.addr)]
    );
    let shuffled = graph_from(g(true).into_iter().rev().collect());
    assert_eq!(fx.plan(&shuffled).await, planned);
    let reviewed = ApplyOptions::with_expected_plan(&planned);
    assert_eq!(
        fx.apply_opts(&shuffled, &reviewed).await,
        Err(EngineError::PlanErrors(planned.errors))
    );
    assert_eq!((fx.record().await, fx.cluster.total_mutations()), before);
}

#[tokio::test]
async fn prune_orphans_retain_nodes_deletes_reverse_order_and_absent_data_kinds() {
    use stack::engine::DeletionPolicy::{Delete, Retain};
    let f = RecoveryFixture::new();
    for (kind, name) in [
        (ResourceKind::Bucket, "phys-docs"),
        (ResourceKind::Table, "rag.phys-docs"),
    ] {
        let case = RecoveryFixture::new();
        let mut drop = node(kind, "docs", json!({}), vec![], Delete);
        drop.physical = name.into();
        let index = node(ResourceKind::AutoIndex, "docs", json!({}), vec![], Delete);
        let initial = graph_from(vec![drop, index]);
        assert!(case.apply(&initial).await.is_success());
        let before = case.record().await;
        let err = case
            .apply_opts(&graph_from(vec![]), &ApplyOptions::default())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("Preserve the Auto-Index"));
        assert_eq!(case.record().await, before);
    }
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
    // Desired and removed changes merge in address order.
    assert_eq!(
        p2.changes
            .iter()
            .map(|c| c.addr.logical.as_str())
            .collect::<Vec<_>>(),
        ["drop-root", "keep", "drop-mid", "stay", "drop-leaf"]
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

#[test]
fn graph_ordering_errors_and_bounded_cycle_reporting() {
    use stack::engine::{DeletionPolicy::Delete, Digest, GraphError as E};
    let q = |n: &str| ResourceAddr::new(ResourceKind::Queue, n);
    let qn = |n: &str, d: &[&str]| {
        node(
            ResourceKind::Queue,
            n,
            json!({}),
            d.iter().map(|s| q(s)).collect(),
            Delete,
        )
    };
    let fwd = vec![
        qn("a", &[]),
        qn("b", &["a", "a"]),
        qn("c", &["a"]),
        qn("d", &["c", "b", "c"]),
    ];
    let g1 = ResourceGraph::new(fwd.clone()).unwrap();
    let g2 = ResourceGraph::new(fwd.iter().rev().cloned().collect()).unwrap();
    let explicit = Digest("deadbeef".into());
    let g3 = ResourceGraph::with_spec_digest(fwd, explicit.clone()).unwrap();
    assert_eq!((&g1, g3.spec_digest()), (&g2, &explicit));
    assert_eq!(
        g1.levels(),
        &[vec![q("a")], vec![q("b"), q("c")], vec![q("d")]]
    );
    assert_eq!(g1.node(&q("d")).unwrap().deps, vec![q("b"), q("c")]);
    assert!(g1.node(&q("x")).is_none());
    assert_eq!(g1.clone(), g1);
    let f = |n: &str, d: &[ResourceAddr]| {
        node(ResourceKind::Function, n, json!({}), d.to_vec(), Delete)
    };
    let mixed = [
        qn("n0", &[]),
        qn("n1", &["n0"]),
        f("n1", &[q("n0")]),
        qn("n2", &["n1", "n0"]),
        f("n3", &[q("n2"), q("n0")]),
    ];
    let gm = ResourceGraph::new(mixed.to_vec()).unwrap();
    let gs = ResourceGraph::new([3, 1, 4, 0, 2].map(|i| mixed[i].clone()).to_vec()).unwrap();
    assert_eq!(gm, gs);
    assert_eq!(
        gm.levels(),
        &[
            vec![q("n0")],
            vec![q("n1"), ResourceAddr::new(ResourceKind::Function, "n1")],
            vec![q("n2")],
            vec![ResourceAddr::new(ResourceKind::Function, "n3")],
        ]
    );
    assert!(gm.node(&q("n3")).is_none());
    let empty = ResourceGraph::new(vec![]).unwrap();
    assert!(empty.is_empty() && empty.levels().is_empty());
    let indep = [qn("c", &[]), qn("a", &[]), qn("b", &[])];
    let gi1 = ResourceGraph::new(indep.to_vec()).unwrap();
    let gi2 = ResourceGraph::new([indep[1].clone(), indep[2].clone(), indep[0].clone()].to_vec())
        .unwrap();
    assert_eq!(
        (&gi1, gi1.levels()),
        (&gi2, &[vec![q("a"), q("b"), q("c")]][..])
    );
    for (input, expected) in [
        (vec![qn("a", &[]), qn("a", &[])], E::DuplicateNode(q("a"))),
        (
            vec![qn("a", &["z"])],
            E::DanglingDep {
                from: q("a"),
                missing: q("z"),
            },
        ),
        (vec![qn("a", &["a", "a"])], E::Cycle(vec![q("a"), q("a")])),
        (vec![qn("a", &["z", "a"])], E::Cycle(vec![q("a"), q("a")])),
        (
            vec![qn("b", &["b"]), qn("a", &["z"])],
            E::DanglingDep {
                from: q("a"),
                missing: q("z"),
            },
        ),
        (
            vec![
                qn("a", &[]),
                qn("b", &["a"]),
                qn("d", &["c"]),
                qn("c", &["d"]),
            ],
            E::Cycle(vec![q("c"), q("d"), q("c")]),
        ),
        (
            vec![
                qn("y1", &["y2"]),
                qn("y2", &["y1"]),
                qn("x2", &["x1"]),
                qn("x1", &["x2"]),
            ],
            E::Cycle(vec![q("x1"), q("x2"), q("x1")]),
        ),
    ] {
        assert_eq!(ResourceGraph::new(input), Err(expected));
    }
    let names: Vec<_> = (0..10_000).map(|i| format!("n{i:05}")).collect();
    let tail: Vec<_> = (0..10_000)
        .rev()
        .map(|i| {
            qn(
                &names[i],
                &[&names[if i + 1 < 10_000 { i + 1 } else { i - 1 }]],
            )
        })
        .collect();
    let err = std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(move || ResourceGraph::new(tail))
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(
        err,
        Err(E::Cycle(vec![q("n09998"), q("n09999"), q("n09998")]))
    );
    // Levels stay exact when the node indices on both ends of an edge pass `u16::MAX`.
    let wide = |i: usize| format!("w{i:05}");
    let nodes = (0..65_538).map(|i| match i {
        65_536 => qn(&wide(i), &[&wide(0)]),
        65_537 => qn(&wide(i), &[&wide(65_536)]),
        _ => qn(&wide(i), &[]),
    });
    let graph = ResourceGraph::with_spec_digest(nodes.collect(), explicit).unwrap();
    assert_eq!(graph.levels()[0].len(), 65_536);
    assert_eq!(
        &graph.levels()[1..],
        &[vec![q(&wide(65_536))], vec![q(&wide(65_537))]]
    );
}

#[tokio::test]
async fn cleanup_orphan_blockers_bounded_and_exact() {
    use stack::engine::DeletionPolicy::{Delete as D, Retain as R};
    let fa = |n: &str| ResourceAddr::new(ResourceKind::Function, n);
    let f = |n: &str, v, d: &[&str], p| {
        node(
            ResourceKind::Function,
            n,
            json!({"runtime": v}),
            d.iter().map(|s| fa(s)).collect(),
            p,
        )
    };
    let blk = |a: &str, d: &str| PlanError::RetainedDependentDetach {
        addr: fa(a),
        dependent: fa(d),
    };
    // 1. Shared chain at N=32/128/512: exact N blockers and linear edge visits.
    for n in [32usize, 128, 512] {
        let (fx, mut nodes, mut prev) = (
            RecoveryFixture::new(),
            vec![f("r", 1, &[], D)],
            "r".to_owned(),
        );
        for i in 0..n {
            let c = format!("c{i:03}");
            nodes.push(f(&c, 1, &[&prev], D));
            prev = c;
        }
        let exp: Vec<_> = (0..n)
            .map(|i| {
                let o = format!("o{i:03}");
                nodes.push(f(&o, 1, &[&prev], R));
                blk("r", &o)
            })
            .collect();
        assert!(fx.apply(&graph_from(nodes)).await.is_success());
        #[cfg(debug_assertions)]
        stack::engine::work::take();
        let p = fx.plan(&graph_from(vec![f("r", 2, &[], D)])).await;
        #[cfg(debug_assertions)]
        assert!(stack::engine::work::take().edges <= 6 * n, "n={n}");
        assert_eq!(p.errors, exp);
    }
    // 2. Diamond, multi-retirement, orphan-on-orphan, retiring-on-retiring, unrelated orphan.
    let (fx, empty) = (RecoveryFixture::new(), graph_from(vec![]));
    let s1 = [
        ("r0", &[][..], D),
        ("r1", &["r0"], D),
        ("a", &["r1"], D),
        ("b", &["r1"], D),
        ("o0", &["a", "b"], R),
        ("o1", &["o0"], R),
        ("u", &[], R),
    ];
    let g1 = graph_from(s1.map(|(n, d, p)| f(n, 1, d, p)).into());
    assert!(fx.apply(&g1).await.is_success());
    let g2 = graph_from(vec![f("r0", 2, &[], D), f("r1", 2, &["r0"], D)]);
    assert_eq!(
        fx.plan(&g2).await.errors,
        [("r0", "o0"), ("r0", "o1"), ("r1", "o0"), ("r1", "o1")].map(|(a, d)| blk(a, d))
    );
    // 3. Wave regrouping with orphan removed (d2 -> o -> d1), repeated bindings, external
    //    edge, retiring at same addr, and canonical key order ("p-10" < "p-2" < "p-9").
    let (fx, t) = (RecoveryFixture::new(), target());
    let p_fn = |n: &str, phys: &str, d: &[&str], p| {
        let mut r = f(n, 1, d, p);
        r.physical = phys.into();
        r
    };
    let ext = p_fn("ext", "ext", &[], D);
    let g3 = graph_from(vec![
        ext.clone(),
        p_fn("b", "p-10", &["ext"], D),
        p_fn("o", "o", &["b"], R),
        p_fn("a", "p-2", &["o", "ext"], D),
    ]);
    assert!(fx.apply(&g3).await.is_success());
    let rec = fx.record().await;
    let inv = rec.inventory();
    let (d1_id, o_id, d2_id, ext_id) = (
        inv[&fa("b")].id.clone(),
        inv[&fa("o")].id.clone(),
        inv[&fa("a")].id.clone(),
        inv[&fa("ext")].id.clone(),
    );
    let l = fx
        .state
        .acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
        .await
        .unwrap();
    let ret_id = "function:p-9";
    let ret_item = json!({"id":ret_id,"digest":"","physical":"p-9","deletion":"delete","deps":[],"bindings":[{"addr":fa("b"),"id":d1_id},{"addr":fa("o"),"id":o_id},{"addr":fa("b"),"id":d1_id},{"addr":fa("ext"),"id":ext_id},{"addr":fa("o"),"id":o_id}]});
    let ret_e =
        json!({"entry":"replacementCreated","addr":fa("a"),"item":inv[&fa("a")],"old":ret_item});
    fx.state
        .journal(&t, &l, serde_json::from_value(ret_e).unwrap())
        .await
        .unwrap();
    fx.state.release_lease(&t, &l).await.unwrap();
    fx.cluster
        .seed_live(ResourceKind::Function, "p-9", ret_id, json!({}));
    fx.cluster.clear_events();
    let opts = ApplyOptions {
        concurrency: 1,
        ..Default::default()
    };
    let rep = fx.apply_opts(&graph_from(vec![ext]), &opts).await.unwrap();
    assert!(rep.is_success());
    let dels: Vec<_> = fx
        .cluster
        .events()
        .into_iter()
        .filter(|e| e.op == FakeOp::Delete)
        .map(|e| e.id.0)
        .collect();
    assert_eq!(dels, vec![d1_id.0, d2_id.0, ret_id.to_owned()]);
    assert!(
        fx.cluster.live_resources().contains_key(&o_id) && fx.record().await.inventory().len() == 1
    );
    // 4. Orphan-only cycle and self-edge are rejected before filtering orphans.
    for cyc in [
        &[("ca", "a", "cb", "b"), ("cb", "b", "ca", "a")][..],
        &[("cs", "s", "cs", "s")][..],
    ] {
        let (fx, t, l_opt) = (RecoveryFixture::new(), target(), PlanOptions::default());
        let l = fx
            .state
            .acquire_lease(&t, "t", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
            .await
            .unwrap();
        for &(a, i, da, di) in cyc {
            fx.cluster
                .seed_live(ResourceKind::Function, i, i, json!({}));
            let e = json!({"entry":"committed","addr":fa(a),"id":i,"digest":"","physical":i,"deletion":"retain","deps":[fa(da)],"bindings":[{"addr":fa(da),"id":di}]});
            fx.state
                .journal(&t, &l, serde_json::from_value(e).unwrap())
                .await
                .unwrap();
        }
        fx.state.release_lease(&t, &l).await.unwrap();
        assert!(matches!(
            plan(&t, &empty, fx.state.as_ref(), &fx.drivers, &l_opt).await,
            Err(EngineError::Graph(stack::engine::GraphError::Cycle(_)))
        ));
    }
    // 5. Multi-wave detach boundaries with cross-wired wave-1 discovery, and all-orphan cleanup.
    let (fx, qa) = (
        RecoveryFixture::new(),
        ResourceAddr::new(ResourceKind::Queue, "q"),
    );
    let q = |fifo| node(ResourceKind::Queue, "q", json!({"fifo": fifo}), vec![], D);
    let m = |n: &str| {
        let mut r = f(n, 1, &[], D);
        r.deps = vec![qa.clone()];
        r
    };
    let g_dw = graph_from(vec![
        q(false),
        m("m-2"),
        m("m-10"),
        f("d-2", 1, &["m-10"], D),
        f("d-10", 1, &["m-2"], D),
    ]);
    assert!(fx.apply(&g_dw).await.is_success());
    let g_q = graph_from(vec![q(true)]);
    assert_eq!(
        fx.plan(&g_q).await.detach,
        vec![vec![fa("d-10"), fa("d-2")], vec![fa("m-10"), fa("m-2")]]
    );
    fx.cluster.clear_events();
    assert!(fx.apply_opts(&g_q, &opts).await.unwrap().is_success());
    let dels: Vec<_> = fx
        .cluster
        .events()
        .into_iter()
        .filter(|e| e.op == FakeOp::Delete)
        .filter_map(|e| e.addr)
        .collect();
    assert_eq!(&dels[..4], &[fa("d-10"), fa("d-2"), fa("m-10"), fa("m-2")]);
    let fx = RecoveryFixture::new();
    assert!(
        fx.apply(&graph_from(vec![
            f("o1", 1, &[], R),
            f("o2", 1, &["o1"], R)
        ]))
        .await
        .is_success()
    );
    fx.cluster.clear_events();
    fx.apply_pinned(&empty).await;
    assert!(
        fx.cluster.events().is_empty()
            && fx.record().await.inventory().is_empty()
            && fx.cluster.live_resources().len() == 2
    );
}

#[tokio::test]
async fn inventory_wire_order_streaming_decode_and_reload_contracts() {
    use stack::engine::{DeletionPolicy::Delete, canonical_json_bytes};
    use std::collections::BTreeMap;

    let f = RecoveryFixture::new();
    let mixed = ResourceKind::ALL
        .into_iter()
        .rev()
        .enumerate()
        .map(|(i, k)| node(k, &format!("n{i:02}"), json!({}), vec![], Delete));
    assert!(f.apply(&graph_from(mixed.collect())).await.is_success());
    let base_rec = f.record().await;
    let template = base_rec.inventory().values().next().unwrap().clone();
    let raw_base = String::from_utf8(serde_json::to_vec(&base_rec).unwrap()).unwrap();
    let frozen = "autoIndex,bucket,bucketPolicy,function,iamPolicy,iamRole,kvCluster,queue,rdbDatabase,rdbRole,table,trigger";
    let pos: Vec<_> = frozen
        .split(',')
        .map(|k| raw_base.find(&format!("\"{k}:")).unwrap())
        .collect();
    assert!(pos.is_sorted());
    for n in [1usize, 128, 4096] {
        let inv: BTreeMap<_, _> = (0..n)
            .map(|i| {
                let mut item = template.clone();
                (item.id, item.physical) =
                    (format!("id-{i:04}").into(), format!("p-{i:04}").into());
                let kind = ResourceKind::ALL[i % ResourceKind::ALL.len()];
                (ResourceAddr::new(kind, format!("r-{i:04}")), item)
            })
            .collect();
        let rec =
            DeploymentRecord::from_rows_with_branch(inv.clone(), vec![], vec![], None).unwrap();
        let bytes = serde_json::to_vec(&rec).unwrap();
        let ref_inv: BTreeMap<String, _> = inv.iter().map(|(k, v)| (k.to_key(), v)).collect();
        let exp = format!(
            "\"inventory\":{},\"pending\":",
            serde_json::to_string(&ref_inv).unwrap()
        );
        assert!(std::str::from_utf8(&bytes).unwrap().contains(&exp), "n={n}");
        assert_eq!(
            serde_json::from_slice::<DeploymentRecord>(&bytes).unwrap(),
            rec
        );
    }

    // Canonical bytes: decoded-key order at every depth, last duplicate wins, scalar keys only.
    #[derive(serde::Serialize)]
    struct Nested {
        b: Vec<BTreeMap<u32, Value>>,
        a: u8,
        #[serde(flatten)]
        rest: BTreeMap<&'static str, u8>,
    }
    let nested = Nested {
        b: vec![BTreeMap::from([(2, json!({"z": [{}], "y": 0})), (10, json!({}))]); 2],
        a: 1,
        rest: BTreeMap::from([("a", 2), ("\n", 3), ("A", 4), ("\"", 5)]),
    };
    let row = r#"{"10":{},"2":{"y":0,"z":[{}]}}"#;
    assert_eq!(
        String::from_utf8(canonical_json_bytes(&nested).unwrap()).unwrap(),
        format!(r#"{{"\n":3,"\"":5,"A":4,"a":2,"b":[{row},{row}]}}"#)
    );
    struct Unstable(AtomicUsize);
    impl serde::Serialize for Unstable {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.collect_map([(self.0.fetch_add(1, SeqCst), 0)])
        }
    }
    for bad in [
        canonical_json_bytes(&BTreeMap::from([((1, 2), 0)])),
        canonical_json_bytes(&[("k", Unstable(AtomicUsize::new(0)))]),
    ] {
        assert!(matches!(bad, Err(EngineError::Serialization(_))));
    }

    let before = (base_rec, f.cluster.total_mutations());
    let one = serde_json::to_string(&template).unwrap();
    let mut other = template;
    other.id = "id-other".into();
    let alt = serde_json::to_string(&other).unwrap();
    let h = r#"{"generation":1,"specDigest":"","appliedDigest":"","inventory":{"#;
    let t = r#"},"pending":[],"retiring":[]}"#;
    let ret = format!(
        r#"{h}"bucket:a":{one}}},"pending":[],"retiring":[{{"addr":{{"kind":"bucket","logical":"b"}},"old":{one}}}]}}"#
    );
    for bad in [
        format!(r#"{h}"bucket:a":{one},"bucket:a":{one}{t}"#),
        format!(r#"{h}"bucket:a":{one},"bucket:a":{alt}{t}"#),
        format!(r#"{h}"bucket:a":{one},"bucket:\u0061":{alt}{t}"#),
        format!(r#"{h}"bogus:a":{one}{t}"#),
        format!(r#"{h}"bucket":{one}{t}"#),
        format!(r#"{h}"bucket:a":{one},"bucket:b":{one}{t}"#),
        ret,
    ] {
        assert!(
            serde_json::from_slice::<DeploymentRecord>(bad.as_bytes()).is_err(),
            "{bad}"
        );
    }
    assert_eq!((f.record().await, f.cluster.total_mutations()), before);

    let f2 = RecoveryFixture::new();
    let (old, new, child) = replacement_pair();
    assert!(
        f2.apply(&graph_from(vec![old, child.clone()]))
            .await
            .is_success()
    );
    let g2 = graph_from(vec![new, child]);
    f2.crash(&g2, 2).await;
    let crashed = f2.record().await;
    assert!(!crashed.pending().is_empty() && !crashed.retiring().is_empty());
    let raw = serde_json::to_vec(&crashed).unwrap();
    assert_eq!(
        serde_json::from_slice::<DeploymentRecord>(&raw).unwrap(),
        crashed
    );
    f2.apply_pinned(&g2).await;
    assert!(f2.record().await.pending().is_empty() && f2.record().await.retiring().is_empty());
}

#[tokio::test]
async fn apply_releases_identities_across_shapes_and_rejects_prepared_dep_drift() {
    use stack::engine::{DeletionPolicy::Delete as Del, ResourceKind::Queue as Q};
    let qa = |i: usize| ResourceAddr::new(Q, format!("q-{i:04}"));
    let qn = |k, n: &str, deps| node(k, n, json!({}), deps, Del);
    let (a, b, d) = (qa(0), qa(1), qa(9));
    let g_chk = graph_from(vec![
        qn(Q, "q-0000", vec![]),
        qn(Q, "q-0001", vec![]),
        qn(ResourceKind::Bucket, "leaf", vec![a.clone(), b.clone()]),
    ]);
    let (t, def) = (target(), ApplyOptions::default());
    for bad in [
        vec![a.clone(), a.clone(), b.clone()],
        vec![a.clone()],
        vec![b.clone(), a.clone()],
        vec![a, b, d],
    ] {
        let f = RecoveryFixture::new();
        let dr = f
            .cluster
            .registry(f.state.as_ref())
            .with_driver(Arc::new(FailRead(Default::default(), Some(bad), None)));
        let res = apply(&t, &g_chk, f.state.as_ref(), &dr, &def).await;
        assert!(matches!(
            res,
            Err(EngineError::State(StateError::Storage(_)))
        ));
        assert!(f.cluster.total_mutations() == 0 && f.record().await.inventory().is_empty());
    }
    let n = 100usize;
    for shape in 0..3u8 {
        let nodes = (0..n).map(|i| {
            let deps = match (shape, i) {
                (0, i) if i > 0 => vec![qa(i - 1)],
                (2, i) if i > 0 && i + 1 < n => vec![qa(0)],
                (2, i) if i + 1 == n => (1..n - 1).map(qa).collect(),
                _ => vec![],
            };
            qn(Q, &format!("q-{i:04}"), deps)
        });
        let g = graph_from(nodes.collect());
        for concurrency in [1, 8] {
            let (f, opts) = (
                RecoveryFixture::new(),
                ApplyOptions {
                    concurrency,
                    ..def.clone()
                },
            );
            let rep = f.apply_opts(&g, &opts).await.unwrap();
            let (rec, live) = (f.record().await, f.cluster.live_resources());
            assert!(rep.is_success() && rep.applied.len() == n);
            assert!(f.cluster.all_create_counts().values().all(|&c| c == 1));
            for (addr, nd) in g.nodes() {
                let id = |x| rec.inventory()[x].id.clone();
                let exp: Vec<_> = nd
                    .deps
                    .iter()
                    .map(|x| DB {
                        addr: x.clone(),
                        id: id(x),
                    })
                    .collect();
                assert_eq!(live[&rec.inventory()[addr].id].bindings, exp);
            }
            assert!(!f.plan(&g).await.has_changes());
        }
    }
    let f = RecoveryFixture::new();
    let base_nodes = vec![qn(Q, "q-0000", vec![]), qn(Q, "q-0001", vec![])];
    assert!(f.apply(&graph_from(base_nodes.clone())).await.is_success());
    let mut with_child = base_nodes;
    with_child.push(qn(Q, "q-0002", vec![qa(0)]));
    let opts = ApplyOptions {
        concurrency: 8,
        ..def
    };
    let rep = f.apply_opts(&graph_from(with_child), &opts).await.unwrap();
    let (rec, live) = (f.record().await, f.cluster.live_resources());
    assert!(rep.is_success() && rep.applied.len() == 1);
    assert_eq!(
        live[&rec.inventory()[&qa(2)].id].bindings,
        vec![DB {
            addr: qa(0),
            id: rec.inventory()[&qa(0)].id.clone(),
        }]
    );
    let bk = ResourceKind::Bucket;
    let ba = |i| ResourceAddr::new(bk, format!("b{i}"));
    let (cr, ad) = (ChangeAction::Create, ChangeAction::Adopt);
    let o = ApplyOptions {
        concurrency: 4,
        ..opts
    };
    for (mode, n, wg, dn) in [(0u8, 3, 1, 6), (1, 4, 0, 4), (2, 4, 0, 4)] {
        let (f, desc) = (RecoveryFixture::new(), Arc::<AtomicUsize>::default());
        let w = Wave(
            mode,
            Default::default(),
            Default::default(),
            f.clock.clone(),
        );
        let drv = Arc::new(FailRead(desc.clone(), None, Some(w)));
        let dr = f.cluster.registry(f.state.as_ref()).with_driver(drv);
        let root = qn(Q, "root", vec![]);
        let mut nodes = vec![root.clone()];
        for i in 0..n {
            let mut b = qn(bk, &format!("b{i}"), vec![root.addr.clone()]);
            (b.deletion, b.adopt) = (stack::engine::DeletionPolicy::Retain, true);
            nodes.push(b);
        }
        let g = graph_from(nodes);
        let res = apply(&t, &g, f.state.as_ref(), &dr, &o).await;
        assert_eq!(desc.load(SeqCst), dn);
        if mode == 2 {
            assert!(matches!(
                res,
                Err(EngineError::State(StateError::LeaseLost { .. }))
            ));
            continue;
        }
        let r = res.unwrap();
        let ord: Vec<_> = r.applied.into_iter().map(|c| (c.addr, c.action)).collect();
        let exp = if mode == 0 {
            (None, vec![(root.addr, cr), (ba(1), ad)])
        } else {
            (Some(ba(2)), vec![(root.addr, cr), (ba(0), cr), (ba(3), cr)])
        };
        assert_eq!(
            (r.generation, r.failed.map(|x| x.addr), ord),
            (wg, exp.0, exp.1)
        );
        if mode == 0 {
            let p = plan(&t, &g, f.state.as_ref(), &dr, &PlanOptions::default()).await;
            assert!(!p.unwrap().has_changes());
        }
    }
}
