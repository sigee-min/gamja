//! Wave 16A (`K = 4` multi-shard) end-to-end integration tests verifying:
//! 1. Multi-shard Raft consensus (`ReplicationCluster` per-shard lanes `0..3`), Primary->Follower
//!    replication + uniform Follower write-fencing across all 4 shards, and zero zombie `raw_store`
//!    disk capacity double-counting.
//! 2. Single node-wide `1.0x` `Arc<MemoryBudget>` shared across all 4 shards and multi-shard
//!    `:9090/readyz` & `AgentAdmin` degraded/fenced health transitions.
//! 3. `MicroStoreBranchRouter` COW branch `create -> write -> diff -> merge -> delete` on a
//!    non-zero shard (`shard_id > 0`) with exact zero residual branch keys.
//! 4. Restart-persistent `AgentQuotaRuntime` byte ledger enforcement + clean dataset retirement
//!    eviction (`0` orphaned `\x82ops/quota/ds_bytes/` keys).
//! 5. Replicated `KvDurabilityPort` for WORM / snapshot schedule / ILM cold markers across shards
//!    and `AgentProjectionRpc` fail-closed `Error::NotFound` + `O(1)` `projection_id` routing.

pub(super) use super::replicated_pair::{ReplSpec, attach_repl, k4_agent_cfg};
use super::{http_get, test_pki};
use contracts::agent::{AgentAdmin, NodeState};
use gamja_agent::AgentNode;
use model::{Error, Result};
use std::net::{Ipv4Addr, SocketAddr};
use volume::budget::Class as BudgetClass;

#[test]
fn wave16a_k4_shared_node_memory_budget_and_multishard_readyz_fencing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = k4_agent_cfg(
        "w16a-budget",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        true,
        32,
    );
    let node = AgentNode::start(cfg)?;
    let router = node.microstore_router();
    assert_eq!(router.shards().len(), 4);

    // 1. Single node-wide 1.0x MemoryBudget (32 MiB) shared across ALL 4 shards.
    let node_budget = router.memory_budget();
    assert_eq!(node_budget.limits().memory_bytes, 32 * 1024 * 1024);
    let shared_probe = node_budget.reserve(4096, BudgetClass::General)?;
    for shard in router.shards().iter() {
        assert!(
            shard.raw_store().owns_memory_lease(&shared_probe),
            "shard {} must share the single node-wide MemoryBudget",
            shard.shard_id
        );
    }
    drop(shared_probe);

    // Reserving 20 MiB from shard 0 + 20 MiB from shard 1 MUST fail closed (1.0x 32 MiB ceiling,
    // NOT 4x 128 MiB overcommit!).
    let hold_s0 = router.shards()[0]
        .raw_store()
        .reserve_memory(20 * 1024 * 1024)?;
    assert!(matches!(
        router.shards()[1]
            .raw_store()
            .reserve_memory(20 * 1024 * 1024),
        Err(Error::ResourceExhausted(_))
    ));
    drop(hold_s0);

    // 2. Multi-shard :9090/readyz & AgentAdmin fencing transitions.
    let metrics_addr = node.metrics_addr().expect("metrics enabled");
    let admin = test_pki().admin(node.rpc_addr())?;
    assert_eq!(http_get(metrics_addr, "/readyz")?.0, 200);
    assert_eq!(admin.status()?.node_state, NodeState::Active);

    // Fencing 1 of 4 shards marks the node Degraded while keeping /readyz 200 for healthy shards.
    router.shards()[2].fence("simulated shard-2 EIO");
    assert!(router.any_shard_fenced());
    assert!(!router.all_shards_fenced());
    assert_eq!(admin.status()?.node_state, NodeState::Degraded);
    assert_eq!(http_get(metrics_addr, "/readyz")?.0, 200);

    // Fencing the remaining shards transitions node_state -> Fenced and :9090/readyz -> 503.
    for shard in router.shards().iter() {
        shard.fence("simulated full-node disk loss");
    }
    assert!(router.all_shards_fenced());
    assert_eq!(admin.status()?.node_state, NodeState::Fenced);
    assert_eq!(http_get(metrics_addr, "/readyz")?.0, 503);

    node.shutdown()
}
