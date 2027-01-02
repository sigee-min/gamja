//! Wave 16A (`K = 4` multi-shard) end-to-end integration tests verifying:
//! 1. Multi-shard Raft consensus (`ReplicationCluster` per-shard lanes `0..3`), Primary->Follower
//!    replication + uniform Follower write-fencing across all 4 shards, and zero zombie `raw_store`
//!    disk capacity double-counting.
//! 2. Single node-wide `1.0x` `Arc<MemoryBudget>` shared across all 4 shards and multi-shard
//!    `:9090/readyz` & `AgentAdmin` degraded/fenced health transitions.
//! 3. `MicroStoreBranchRouter` COW branch `create -> write -> diff -> merge -> delete` on a
//!    non-zero shard (`shard_id > 0`) with exact zero residual branch keys.
//! 4. Recovery of committed dataset contributions across restarts and clean dataset retirement
//!    eviction (`0` orphaned `\x82ops/quota/ds_bytes/` keys).
//! 5. Replicated `KvDurabilityPort` for WORM / snapshot schedule / ILM cold markers across shards
//!    and `AgentProjectionRpc` fail-closed `Error::NotFound` + `O(1)` `projection_id` routing.

pub(super) use super::replicated_pair::k4_agent_cfg;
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

/// One shard whose mark always fails neither stops the others nor is skipped
/// for good, at the default budget and at one far below a whole mark.
#[test]
fn collection_converges_beside_a_shard_that_keeps_failing() -> Result<()> {
    use contracts::agent::OnlineGcRequest;
    use contracts::controller::MediaClass;
    use gamja_agent::runtime::housekeeping::{NodeHousekeeping, NodeHousekeepingParams};
    use model::{DatasetId, ObjectCondition};
    use pool::{
        DiskSpec, MicroStoreConfig, MicroStoreRouter,
        gc::{OnlineGcConfig, OnlineGcEngine},
    };
    use std::{
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    use volume::KvOp;

    for (rate, mark_timeout_ms) in [(None, 30_000), (Some(8 << 20), 3)] {
        let dir = tempfile::tempdir()?;
        for shard in 0..3 {
            let path = dir.path().join(format!("disk-00/shard-{shard:03}"));
            std::fs::create_dir_all(&path)?;
            pool::Pool::create_image(path.join("pool.img"), 128 << 20, Default::default())?;
        }
        let router = Arc::new(MicroStoreRouter::open(
            MicroStoreConfig::default(),
            vec![DiskSpec {
                disk_id: "disk-00".into(),
                control_path: dir.path().join("disk-00"),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(3),
            }],
        )?);
        let mut gc_config = OnlineGcConfig::default();
        if let Some(rate) = rate {
            gc_config.max_bytes_per_sec = rate;
        }
        let housekeeping = NodeHousekeeping::new(NodeHousekeepingParams {
            router: router.clone(),
            gc_config: gc_config.clone(),
            scrub_config: Default::default(),
            scrub_iops_limit: Default::default(),
        });
        let shards: Vec<_> = router.shards().iter().cloned().collect();
        let request = OnlineGcRequest {
            mark_timeout_ms,
            dry_run: false,
        };
        let manifests = |shard: usize| -> Result<usize> {
            let snapshot = shards[shard].raw_store().snapshot()?;
            let deleted = [
                b"\x80pool/blob/v1/m".as_slice(),
                &(100 + shard as u64).to_be_bytes(),
            ]
            .concat();
            Ok(snapshot.scan_prefix(&deleted, None, 64)?.entries.len())
        };
        let broken = [
            contracts::branch_cow::BRANCH_HIST_PREFIX,
            b"corrupt-no-terminator",
        ]
        .concat();
        let (stop, checkpoints) = (AtomicBool::new(false), parking_lot::RwLock::new(()));
        std::thread::scope(|scope| -> Result<()> {
            for shard in &shards {
                let (runtime, stop, checkpoints) = (shard.runtime(), &stop, &checkpoints);
                scope.spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        runtime.dispatch_batch(Duration::from_millis(5)).unwrap();
                        // Held back while memory is measured, without a wait: a pass needs dispatch.
                        if let Some(_turn) = checkpoints.try_read() {
                            let _ = runtime.background_checkpoint(runtime.checkpoint_batch_limit());
                        }
                    }
                });
            }
            // A failed assertion must still let the dispatchers end.
            struct Stop<'a>(&'a AtomicBool);
            impl Drop for Stop<'_> {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::SeqCst);
                }
            }
            let _stop = Stop(&stop);
            {
                for (n, shard) in shards.iter().enumerate() {
                    let objects = shard.runtime().user_objects();
                    let dataset = DatasetId(100 + n as u64);
                    let body = vec![n as u8 + 1; 512 << 10];
                    objects.put_object_bytes(
                        dataset,
                        "gone",
                        &body,
                        ObjectCondition::Missing,
                        &[],
                    )?;
                    objects.delete_object(dataset, "gone", ObjectCondition::Any)?;
                    assert!(manifests(n)? > 0, "the shard has something to collect");
                }
                shards[0]
                    .raw_store()
                    .commit_kv_ops(&[KvOp::Put(&broken, b"x")], Duration::from_secs(5))?;
                // Passes, time, (mean, worst) write, the pass at which each shard
                // had nothing left, and the worst held bytes, retained segments
                // and horizon age seen between passes.
                type Run = (usize, Duration, (Duration, Duration), [usize; 3], [u64; 3]);
                let put = |name: String| -> Result<Duration> {
                    let (write, objects) = (Instant::now(), shards[1].runtime().user_objects());
                    let any = ObjectCondition::Any;
                    objects.put_object_bytes(DatasetId(200), &name, b"x", any, &[])?;
                    Ok(write.elapsed())
                };
                let collect = |until: &[usize]| -> Result<Run> {
                    let started = Instant::now();
                    let (mut ticks, mut slowest) = (0, Duration::ZERO);
                    let (mut writing, mut cleared, mut worst) = (Duration::ZERO, [0; 3], [0; 3]);
                    loop {
                        // Foreground work beside the pass. A name used again would leave garbage.
                        let write = put(format!("live-{until:?}-{ticks}"))?;
                        slowest = slowest.max(write);
                        writing += write;
                        let pass = housekeeping.try_run_gc_once(request).map(|_| ());
                        assert!(pass.is_ok() || until != [0], "{pass:?}");
                        ticks += 1;
                        let seen = housekeeping.online_gc_snapshot();
                        if let Some(report) = &seen.last_report {
                            let held = report.detail.split("held_bytes=").nth(1);
                            let held = held.and_then(|v| v.split(' ').next()?.parse().ok());
                            worst[0] = worst[0].max(held.unwrap_or(0));
                            worst[1] = worst[1].max(report.retained_segments);
                        }
                        worst[2] = worst[2].max(seen.oldest_pinned_snapshot_age_secs);
                        let mut left = [0; 3];
                        for &shard in until {
                            left[shard] = manifests(shard)?;
                            if left[shard] == 0 && cleared[shard] == 0 {
                                cleared[shard] = ticks;
                            }
                        }
                        if left == [0; 3] {
                            let write = (writing / ticks as u32, slowest);
                            return Ok((ticks, started.elapsed(), write, cleared, worst));
                        }
                        assert!(
                            started.elapsed() < Duration::from_secs(60),
                            "left={left:?} cleared={cleared:?} {pass:?} {:?}",
                            seen.last_report
                        );
                    }
                };
                // The same write with no collection beside it.
                let (mut idle, mut idling) = (Duration::ZERO, Duration::ZERO);
                for n in 0..16 {
                    let write = put(format!("idle-{n}"))?;
                    idle = idle.max(write);
                    idling += write;
                }
                let idle = (idling / 16, idle);
                let healthy = collect(&[1, 2])?;
                // The short budget really is shorter than one mark.
                assert!(rate.is_none() || healthy.0 > 3);
                assert!(manifests(0)? > 0, "the failed shard reclaimed nothing");
                assert!(housekeeping.run_gc_once(request).is_err());
                shards[0]
                    .raw_store()
                    .commit_kv_ops(&[KvOp::Delete(&broken)], Duration::from_secs(5))?;
                let repaired = collect(&[0])?;
                assert!(healthy.3[1] > 0 && healthy.3[2] > 0 && repaired.3[0] > 0);
                // Two different figures for a mark. The page limit is the
                // smallest the bound estimate passes under; it is not what the
                // mark holds. The held peak is what the node's memory budget
                // charged beyond its idle level between the steps of a pass; the
                // tables themselves are in an unlinked scratch file, which the
                // budget does not see.
                let _quiet = checkpoints.write();
                for (n, shard) in shards.iter().enumerate() {
                    let marks = |pages: u64| -> Result<bool> {
                        let config = OnlineGcConfig {
                            max_mark_pages: pages,
                            ..gc_config.clone()
                        };
                        let runtime = shard.runtime().clone();
                        let engine = OnlineGcEngine::for_runtime(runtime, config)?;
                        match engine.run_once(OnlineGcRequest {
                            mark_timeout_ms: 30_000,
                            dry_run: true,
                        }) {
                            Ok(_) => Ok(true),
                            Err(model::Error::ResourceExhausted(why))
                                if why.contains("scratch") =>
                            {
                                Ok(false)
                            }
                            Err(err) => Err(err),
                        }
                    };
                    let (mut short, mut enough) = (0, gc_config.max_mark_pages);
                    assert!(marks(enough)?);
                    while enough - short > 1 {
                        let half = short + (enough - short) / 2;
                        match marks(half)? {
                            true => enough = half,
                            false => short = half,
                        }
                    }
                    let held = || -> usize {
                        let stats = router.memory_budget().stats();
                        stats.used_bytes - stats.cache_bytes
                    };
                    // A few KiB a step, so that the pass parks often.
                    let parked = OnlineGcConfig {
                        max_mark_pages: enough,
                        max_bytes_per_sec: 4 << 20,
                        ..gc_config.clone()
                    };
                    let runtime = shard.runtime().clone();
                    let pass = OnlineGcEngine::for_runtime(runtime, parked)?;
                    // What a pass deletes is charged until its checkpoint and flush.
                    let level = || -> Result<usize> {
                        shard.runtime().settle_all_pending_objects()?;
                        shard.raw_store().flush_delta_overlay()?;
                        Ok(held())
                    };
                    let (idle, mut peak) = (level()?, 0);
                    let started = std::time::Instant::now();
                    let report = loop {
                        let report = pass.run_once(OnlineGcRequest {
                            mark_timeout_ms: 1,
                            dry_run: false,
                        })?;
                        if report.ran {
                            break report;
                        }
                        assert!(started.elapsed().as_secs() < 30, "shard={n} {peak}");
                        peak = peak.max(held().saturating_sub(idle));
                    };
                    let scratch = report.detail.split("scratch_peak_bytes=").nth(1);
                    let scratch: u64 = scratch.unwrap().parse().unwrap();
                    assert!(
                        0 < scratch && scratch <= enough * 4096,
                        "shard={n} {scratch}"
                    );
                    assert!(peak >= 2 * 4096, "shard={n} {peak}");
                    drop(pass);
                    assert_eq!(level()?, idle, "shard={n}");
                    eprintln!(
                        "budget_ms={mark_timeout_ms} shard={n} mark_page_limit={enough} \
                         mark_held_peak_bytes={peak} mark_scratch_peak_bytes={scratch}"
                    );
                }
                let snapshot = housekeeping.online_gc_snapshot();
                eprintln!(
                    "budget_ms={mark_timeout_ms} idle={idle:?} healthy={healthy:?} repaired={repaired:?} \
                     reclaimed={} last={:?}",
                    snapshot.reclaimed_bytes_total,
                    snapshot.last_report.map(|report| report.detail),
                );
                Ok(())
            }
        })?;
    }
    Ok(())
}
