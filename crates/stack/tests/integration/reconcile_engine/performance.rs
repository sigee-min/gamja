//! Keep fixture setup, serialization checks and unrelated tasks out of the measurements.
use super::*;
use allocation_counter::measure;
#[cfg(debug_assertions)]
use stack::engine::work;
use stack::engine::{canonical_json_bytes, canonical_json_digest};

#[cfg(debug_assertions)]
#[tokio::test]
async fn overlapping_replacement_plans_expand_linear_edges() {
    for kind in [ResourceKind::Queue, ResourceKind::Function] {
        let mut previous = None;
        for size in [250, 500] {
            let f = RecoveryFixture::new();
            let chain = |version| {
                let mut nodes = Vec::new();
                let mut deps = vec![];
                for i in 0..size {
                    let n = node(
                        kind,
                        &format!("r{i}"),
                        json!({"immutable":version}),
                        deps,
                        DeletionPolicy::Delete,
                    );
                    deps = vec![n.addr.clone()];
                    nodes.push(n);
                }
                // Activate create-before-delete's orphan safety check without
                // putting a blocker downstream of any replacement.
                if version == 1 {
                    nodes.push(node(
                        kind,
                        "unrelated",
                        json!({}),
                        vec![],
                        DeletionPolicy::Retain,
                    ));
                }
                graph_from(nodes)
            };
            f.apply_pinned(&chain(1)).await;
            let changed = chain(2);
            work::take();
            let planned = f.plan(&changed).await;
            let visits = work::take().edges;
            assert!(!planned.has_errors(), "{:?}", planned.errors);
            assert_eq!(
                planned
                    .changes
                    .iter()
                    .filter(|c| c.action == ChangeAction::Replace)
                    .count(),
                size
            );
            assert_eq!(
                planned.detach.len(),
                if kind == ResourceKind::Queue {
                    size - 1
                } else {
                    0
                }
            );
            assert!(
                (size - 1..=2 * size).contains(&visits),
                "{kind:?} {size}: {visits}"
            );
            if let Some(small) = previous {
                assert!(visits <= 2 * small + 2, "{kind:?}: {small} -> {visits}");
            }
            previous = Some(visits);
        }
    }
}

fn commit(addr: ResourceAddr, id: String, physical: String) -> JournalEntry {
    JournalEntry::Committed {
        context: Default::default(),
        adopted: false,
        addr,
        id: id.into(),
        digest: Default::default(),
        physical: physical.into(),
        deletion: DeletionPolicy::Delete,
        deps: vec![],
        bindings: vec![],
    }
}

#[cfg(debug_assertions)]
#[test]
fn reloaded_ownership_probes_stay_bounded_per_batch() {
    let mut record = DeploymentRecord::default();
    let addr = |i| ResourceAddr::new(ResourceKind::Function, format!("worker{i:04}"));
    for i in 0..512 {
        record
            .apply_journal(replacement(
                &addr(i),
                &format!("old{i}"),
                &format!("live{i}"),
            ))
            .unwrap();
    }
    let mut restored: DeploymentRecord =
        serde_json::from_value(serde_json::to_value(record).unwrap()).unwrap();
    // Count key comparisons after index construction, including updates to
    // the index. Even a scan of just the retirement tail costs >400 per op.
    for batch in ["create", "update", "retiring conflict"] {
        work::take();
        for i in 448..512 {
            let (owner, id) = match batch {
                "create" => (addr(i + 512), format!("new{i}")),
                "update" => (addr(i), format!("live{i}")),
                _ => (addr(i), format!("old{i}")),
            };
            let result = restored.apply_journal(commit(owner, id, format!("physical{i}")));
            if batch == "retiring conflict" {
                assert!(matches!(
                    result,
                    Err(StateError::PhysicalOwnershipConflict { .. })
                ));
            } else {
                result.unwrap();
            }
        }
        let probes = work::take().comparisons;
        assert!((64..=64 * 128).contains(&probes), "{batch}: {probes}");
    }
}

#[test]
fn digest_scratch_is_independent_of_payload_length() {
    let scratch = |size| {
        let input = json!({"data":{"rows":vec!["\n".repeat(size); 16]}});
        let bytes = canonical_json_bytes(&input).unwrap();
        let mut digest = None;
        let stats = measure(|| digest = Some(canonical_json_digest(&input).unwrap()));
        assert_eq!(
            digest.unwrap().0,
            model::hex::encode(&model::crypto::sha256(&bytes))
        );
        (stats.bytes_max, stats.bytes_total)
    };
    assert_eq!(scratch(1024), scratch(64 * 1024));
}

#[tokio::test]
async fn observation_peak_only_includes_active_probes() {
    const N: usize = 32;
    const PAYLOAD: usize = 16 * 1024;
    for prune in [false, true] {
        for concurrency in [1, 4] {
            let mut peaks = vec![];
            for len in [0, PAYLOAD] {
                let f = RecoveryFixture::new();
                let mut nodes = Vec::new();
                let target = target();
                if prune {
                    let lease = f
                        .state
                        .acquire_lease(&target, "writer", LeaseIntent::Apply, DEFAULT_LEASE_TTL)
                        .await
                        .unwrap();
                    for i in 0..N {
                        let addr = ResourceAddr::new(ResourceKind::Function, format!("worker{i}"));
                        f.state
                            .journal(
                                &target,
                                &lease,
                                commit(addr, format!("id{i}"), format!("{i}{}", "x".repeat(len))),
                            )
                            .await
                            .unwrap();
                    }
                } else {
                    for i in 0..N {
                        nodes.push(node(
                            ResourceKind::Function,
                            &format!("worker{i}"),
                            json!({"payload":"x".repeat(len)}),
                            vec![],
                            DeletionPolicy::Delete,
                        ));
                    }
                }
                let graph = graph_from(nodes);
                // Poll exactly once with all describes suspended. No clock
                // advancement or later classification/digest work is measured.
                f.cluster.set_describe_latency(Duration::from_secs(3600));
                let opts = PlanOptions { concurrency };
                let mut future =
                    std::pin::pin!(plan(&target, &graph, f.state.as_ref(), &f.drivers, &opts));
                let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
                let stats = measure(|| assert!(future.as_mut().poll(&mut cx).is_pending()));
                assert_eq!(f.cluster.peak_describes(), concurrency);
                peaks.push(stats.bytes_max);
            }
            // Loading and recovery each copy inventory once. Only active
            // prune probes may own another physical name. Desired data is borrowed.
            let copies = if prune { 2 * N + concurrency } else { 0 };
            let expected = (copies * PAYLOAD) as u64;
            let growth = peaks[1].saturating_sub(peaks[0]);
            assert!(
                growth.abs_diff(expected) < 4096,
                "prune={prune} concurrency={concurrency} peaks={peaks:?} expected={expected}"
            );
        }
    }
}

#[test]
fn nested_field_allocation_counts() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let mut counts = Vec::new();
    for width in [1, 1025] {
        let f = RecoveryFixture::new();
        let graph = |value: &str| {
            graph_from(vec![node(
                ResourceKind::Function,
                "worker",
                json!({"data":{"nested":vec![value; width]}}),
                vec![],
                DeletionPolicy::Delete,
            )])
        };
        rt.block_on(f.apply_pinned(&graph("before")));
        let changed = graph("after");
        let plan_stats = measure(|| {
            let p = rt.block_on(f.plan(&changed));
            assert_eq!(p.changes[0].action, ChangeAction::Update);
        });
        let drift_stats = measure(|| {
            let d = rt
                .block_on(drift(
                    &target(),
                    &changed,
                    f.state.as_ref(),
                    &f.drivers,
                    &PlanOptions::default(),
                ))
                .unwrap();
            assert_eq!(d.drifted.len(), 1);
        });
        let apply_stats = measure(|| {
            let a = rt.block_on(f.apply(&changed));
            assert!(a.failed.is_none());
            assert_eq!(a.applied.len(), 1);
        });
        counts.push([
            plan_stats.count_total,
            drift_stats.count_total,
            apply_stats.count_total,
        ]);
    }
    // Subtract fixed overhead. Per extra string, the fake describe and
    // before/after diff allocate three times. Drift shares the diff. Apply also copies
    // desired data twice for journaling and twice for the fake update.
    // Leave room for runtime bookkeeping, well below one extra deep copy.
    for (i, (phase, budget)) in [("plan", 3), ("drift", 3), ("apply", 7)]
        .into_iter()
        .enumerate()
    {
        let extra = counts[1][i] - counts[0][i];
        assert!(
            extra <= 1024 * budget + 64,
            "{phase}: {extra} extra allocations"
        );
    }
}

#[test]
fn canonical_sinks_reject_changed_key_order_on_replay() {
    #[derive(Default)]
    struct Alternating(std::cell::Cell<bool>);

    impl serde::Serialize for Alternating {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut entries = [("a", 1), ("b", 2)];
            if self.0.replace(!self.0.get()) {
                entries.reverse();
            }
            serializer.collect_map(entries)
        }
    }

    assert!(matches!(
        canonical_json_bytes(&Alternating::default()),
        Err(EngineError::Serialization(_))
    ));
    assert!(matches!(
        canonical_json_digest(&Alternating::default()),
        Err(EngineError::Serialization(_))
    ));
}
