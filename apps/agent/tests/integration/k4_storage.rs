//! Four-shard configuration and storage assertions shared with signed S3 integration tests.
use gamja_agent::{AgentConfig, AgentNode};
use model::Result;
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};

/// Constitutional default multi-shard count (`Law 4`: `K >= 4`).
pub const DEFAULT_TEST_SHARD_COUNT: usize = 4;

/// Canonical agent KV prefixes expected to reach `0` after object/branch/dataset retirement + GC.
pub const AGENT_ZERO_RESIDUAL_PREFIXES: &[&[u8]] = &[
    b"\x80pool/blob/v1/m",
    b"\x80pool/blob/v1/n",
    b"\x82br/",
    b"\x82ops/quota/ds_bytes/",
];

pub(super) fn agent_config(
    node_id: &str,
    rack: &str,
    data_dir: &Path,
    rpc_bind: SocketAddr,
    metrics: bool,
    memory_mib: usize,
    tls_dir: &str,
) -> AgentConfig {
    let mut cfg: AgentConfig = toml::from_str(&format!(
        "node_id={node_id:?}\nrack={rack:?}\ndevices=[{:?}]\nrpc_bind={:?}\nheartbeat_interval_ms=1000\nmax_blocking_workers=4\ndrain_timeout_seconds=15\ntls_dir={:?}\nallow_console_admin=true\nbuckets_enabled=true\nshares_enabled=true\n[limits]\nmemory_bytes={}\n[storage]\nmedia_class=\"nvme\"\nnvme_shards_per_disk=4\n[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[ec]\nauto_seal_enabled=false\nauto_seal_interval_secs=0\norphan_scrub_interval_secs=0\n",
        data_dir.to_str().unwrap(),
        rpc_bind.to_string(),
        tls_dir,
        memory_mib * 1024 * 1024,
    ))
    .unwrap();
    cfg.network.metrics_bind = metrics.then(|| SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    cfg
}

/// Count live extents across every slab in `SlabFabric::cas_index()`.
fn slab_live_extent_count(node: &AgentNode) -> u64 {
    let slab = node.slab_fabric();
    let cas = slab.cas_index();
    slab.directory()
        .list_slab_ids(None, usize::MAX)
        .into_iter()
        .filter_map(|id| cas.slab_live_extents(id))
        .sum()
}

pub fn assert_zero_residual_kv(node: &AgentNode, kv_prefixes: &[&[u8]]) -> Result<()> {
    let router = node.microstore_router();
    assert!(
        router.shards().len() >= DEFAULT_TEST_SHARD_COUNT,
        "Law 4 requires shard_count >= {DEFAULT_TEST_SHARD_COUNT}, got {}",
        router.shards().len()
    );
    for shard in router.shards().iter() {
        let snap = shard.snapshot()?;
        for &prefix in kv_prefixes {
            let count = snap
                .scan_prefix_iter(prefix, volume::tree::MAX_SCAN)
                .count();
            assert_eq!(
                count,
                0,
                "shard {} leaked {count} KV keys under prefix {:?}",
                shard.shard_id,
                String::from_utf8_lossy(prefix)
            );
        }
    }
    Ok(())
}

/// Exact Zero-Residual storage assertion (`Law 4`):
/// verifies `0` orphaned KV keys under every given prefix across all `K = 4` `MicroStoreShard`s
/// AND `0` leaked live bytes & extents in `AgentNode::slab_fabric().cas_index()`.
pub fn assert_zero_residual_storage(node: &AgentNode, kv_prefixes: &[&[u8]]) -> Result<()> {
    assert_zero_residual_kv(node, kv_prefixes)?;
    let slab = node.slab_fabric();
    let live_bytes = slab.cas_index().live_bytes();
    let live_extents = slab_live_extent_count(node);
    assert_eq!(
        live_bytes, 0,
        "AgentNode SlabFabric CasIndex leaked {live_bytes} live bytes"
    );
    assert_eq!(
        live_extents, 0,
        "AgentNode SlabFabric CasIndex leaked {live_extents} live extents"
    );
    Ok(())
}
