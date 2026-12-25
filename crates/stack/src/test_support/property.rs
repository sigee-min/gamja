//! Identical S2 convergence assertions for each state port fixture.
use super::{
    TestAuthority,
    fake::{FakeCluster, FakeDriver},
};
use crate::engine::*;
use model::hash::splitmix64;
use serde_json::json;
use std::{collections::BTreeSet, sync::Arc};

fn graph_addr(kind: ResourceKind, name: String) -> Result<ResourceAddr, EngineError> {
    if kind == ResourceKind::RdbRole {
        ResourceAddr::rdb_role("db", &name).map_err(|e| EngineError::Serialization(e.to_string()))
    } else {
        Ok(ResourceAddr::new(kind, name))
    }
}

pub async fn converge<A: TestAuthority>(factory: impl Fn() -> A) -> Result<(), EngineError> {
    run(factory, 1000).await
}

pub async fn run<A: TestAuthority>(
    factory: impl Fn() -> A,
    iterations: usize,
) -> Result<(), EngineError> {
    run_range(factory, 0..iterations).await
}

/// Each case has its own seed so both backends exercise the same graphs
/// regardless of how the transport fixture partitions them across tests.
pub async fn run_range<A: TestAuthority>(
    factory: impl Fn() -> A,
    cases: std::ops::Range<usize>,
) -> Result<(), EngineError> {
    // Auto-Index needs a real parent identity and publication evidence.
    let cluster_template_kinds = ResourceKind::ALL
        .into_iter()
        .filter(|k| *k != ResourceKind::AutoIndex)
        .collect::<Vec<_>>();

    for iter in cases {
        let mut seed = 0x57AC_1501_2026_0001_u64.wrapping_add(iter as u64);
        let mut next_u64 = || {
            seed = splitmix64(seed.wrapping_add(model::hash::SPLITMIX_GAMMA));
            seed
        };
        let cluster = Arc::new(FakeCluster::new());
        let state = factory();
        let mut drivers = DriverRegistry::new();
        for &kind in &cluster_template_kinds {
            let strat = if kind == ResourceKind::Function || kind == ResourceKind::Trigger {
                ReplaceStrategy::CreateBeforeDelete
            } else {
                ReplaceStrategy::DeleteBeforeCreate
            };
            drivers.register(Arc::new(
                FakeDriver::new(Arc::clone(&cluster), kind, &state).with_replace_strategy(strat),
            ));
        }

        let tgt = StackTarget::new(format!("prop-{iter}"), format!("s-{iter}"), "main");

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
            let addr = graph_addr(kind, format!("n{idx}"))?;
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
            nodes.push(ResourceNode::new(
                addr.clone(),
                format!("p-{iter}-{idx}"),
                desired,
                deps,
                deletion,
                false,
            )?);
            addrs.push(addr);
        }

        let g1 = ResourceGraph::new(nodes)?;

        // 1. Apply G1.
        let r1 = apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default()).await?;
        assert!(
            r1.is_success(),
            "iter {iter}: g1 apply failed: {:?}",
            r1.failed
        );

        // 2. Plan after apply gives all NoOp.
        let p1 = plan(&tgt, &g1, &state, &drivers, &PlanOptions::default()).await?;
        assert!(!p1.has_errors(), "iter {iter}: unexpected plan errors");
        assert!(
            p1.changes.iter().all(|c| c.action == ChangeAction::NoOp),
            "iter {iter}: expected all NoOp after apply"
        );

        // 3. Applying twice performs zero driver mutations.
        let before_second = cluster.total_mutations();
        let r1_second = apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default()).await?;
        assert!(r1_second.is_success());
        assert_eq!(
            cluster.total_mutations(),
            before_second,
            "iter {iter}: second apply must perform zero driver mutations"
        );

        // 4. Inventory equals graph.
        let rec1 = state.load(&tgt).await?;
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
                    next_nodes.push(ResourceNode::new(
                        n.addr.clone(),
                        n.physical.clone(),
                        desired,
                        n.deps.clone(),
                        n.deletion,
                        false,
                    )?);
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
                let addr = graph_addr(kind, format!("added-{k}"))?;
                let deps = if kept_vec.is_empty() {
                    Vec::new()
                } else {
                    vec![kept_vec[(next_u64() as usize) % kept_vec.len()].clone()]
                };
                next_nodes.push(ResourceNode::new(
                    addr,
                    format!("p-{iter}-added-{k}"),
                    json!({"immutable": "new", "mutable": k}),
                    deps,
                    DeletionPolicy::Delete,
                    false,
                )?);
            }

            let g2 = ResourceGraph::new(next_nodes)?;
            let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default()).await?;
            assert!(
                r2.is_success(),
                "iter {iter}: g2 apply failed: {:?}",
                r2.failed
            );

            let p2 = plan(&tgt, &g2, &state, &drivers, &PlanOptions::default()).await?;
            assert!(
                p2.changes.iter().all(|c| c.action == ChangeAction::NoOp),
                "iter {iter}: expected all NoOp after g2 apply"
            );

            let before_g2_second = cluster.total_mutations();
            let r2_second = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default()).await?;
            assert!(r2_second.is_success());
            assert_eq!(cluster.total_mutations(), before_g2_second);

            // Inventory equals g2 (orphans dropped from inventory, still live; deleted gone live).
            let rec2 = state.load(&tgt).await?;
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
    Ok(())
}
