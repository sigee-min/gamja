use super::*;
use crate::{
    Pool,
    test_support::{create_image, make_target, pattern_bytes, rep_id},
};
use contracts::replication::{ErasurePolicy, ErasureScheme, ReplicaId};
use contracts::slab::{SlabId, SlabPort};
use model::{DatasetId, ObjectCondition, exec::global_fanout_pool};
use parking_lot::Condvar;
use placement::PlacementPolicy;
use replication::{BlockTransport, ShardTransport, SlabConfig, SlabFabric};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, AtomicUsize},
    time::{Duration, Instant},
};

fn open_embedded_block_transport(
    dir: &std::path::Path,
    prefix: &str,
    nodes: u8,
) -> Result<Arc<BlockTransport>> {
    let local = Arc::new(BlockTransport::new());
    for i in 1..=nodes {
        local.open_or_format_disk(
            rep_id(i),
            dir.join(format!("{prefix}-disk-{i}.img")),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            format!("{prefix}-disk-{i}"),
        )?;
    }
    Ok(local)
}

fn flip_shard_bit(
    tx: &dyn ShardTransport,
    replica: ReplicaId,
    slab_id: SlabId,
    shard_index: u8,
    offset: u64,
) -> Result<()> {
    let mut b = tx.read_range(replica, slab_id, shard_index, offset, 1)?;
    b[0] ^= 0x80;
    tx.repair_range(replica, slab_id, shard_index, offset, &b)
}

fn build_slab_fabric(
    dir: &std::path::Path,
    nodes: u8,
    erasure_scheme: ErasureScheme,
    transport: Option<Arc<dyn ShardTransport>>,
) -> Result<(Arc<BlockTransport>, Arc<SlabFabric>)> {
    let local = open_embedded_block_transport(dir, "slabs", nodes)?;
    let targets: Vec<_> = (1..=nodes)
        .map(|i| make_target(i, &format!("rack-{}", (i - 1) % 4)))
        .collect();
    let policy = PlacementPolicy {
        erasure_policy: ErasurePolicy::Manual(erasure_scheme),
        ..PlacementPolicy::default()
    };
    let mut cfg = SlabConfig::new(targets);
    cfg.fault_tolerance = 1;
    cfg.primary_hint = Some(rep_id(1));
    cfg.placement_policy.store(Arc::new(policy));
    let tx = transport.unwrap_or_else(|| Arc::clone(&local) as Arc<dyn ShardTransport>);
    let fabric = Arc::new(SlabFabric::new(cfg, tx)?);
    Ok((local, fabric))
}

fn run_repair(
    nodes: u8,
    erasure_scheme: ErasureScheme,
    grp_n: u8,
    payload_len: usize,
    victim_idx: usize,
    offset: u64,
    with_extents: bool,
) -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(
        dir.path(),
        "scrub.img",
        128 << 20,
        volume::Limits::default(),
    )?;
    let pool = Pool::open(&[img], volume::Limits::default())?;
    let store = pool.raw_store();

    if with_extents {
        pool.user_objects().put_object_bytes(
            DatasetId(1),
            "scrub-blob",
            b"verified-blob-payload",
            ObjectCondition::Missing,
            &[],
        )?;
        let ext_payload = vec![0x3Cu8; 8192];
        store.transaction(|tx| {
            tx.put(b"vec/1/0", &ext_payload)?;
            tx.put(b"vec/1/1", &ext_payload)
        })?;
        pool.checkpoint()?;
    }

    let (local, fabric) = build_slab_fabric(dir.path(), nodes, erasure_scheme, None)?;
    let payload = pattern_bytes(payload_len, grp_n as u64);
    let ptr = fabric.put(&payload)?;
    let slab_id = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab_id);
    assert!(!stripes.is_empty());

    let victim_loc = &stripes[0].location.shards[victim_idx];
    let victim_off = stripes[0].shard_disk_offsets[victim_idx].unwrap() + offset;
    flip_shard_bit(
        local.as_ref(),
        ReplicaId(victim_loc.replica),
        slab_id,
        victim_loc.index,
        victim_off,
    )?;

    let scrubber = BitRotScrubber::new(store)?;
    if with_extents {
        let ext_report = scrubber.scrub_extents()?;
        assert!(ext_report.extents_checked >= 2 && ext_report.corruptions_detected == 0);
        assert!(
            ext_report.events.iter().any(
                |e| e.event_type == "scrub.pass_completed" && e.severity == EventSeverity::Info
            )
        );
    }

    let report = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(
        (report.corruptions_detected, report.corruptions_repaired),
        (1, 1)
    );
    assert!(report.shards_checked >= u64::from(nodes));
    assert!(
        report
            .events
            .iter()
            .any(|e| e.event_type == "scrub.corruption_repaired"
                && e.severity == EventSeverity::Warning
                && e.validate().is_ok())
    );
    if with_extents {
        assert!(
            report
                .events
                .iter()
                .any(|e| e.event_type == "scrub.pass_completed"
                    && e.severity == EventSeverity::Info
                    && e.validate().is_ok())
        );
    }

    assert_eq!(
        fabric.get_extent_bypass_cache(&ptr)?.as_ref(),
        payload.as_slice()
    );
    let clean = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(
        (clean.corruptions_detected, clean.corruptions_repaired),
        (0, 0)
    );
    Ok(())
}

#[test]
fn bitrot_scrubber_detects_and_repairs_silent_rs42_shard_corruption_and_scrubs_extents()
-> Result<()> {
    run_repair(6, ErasureScheme::RS_4_2, 1, 260 * 1024, 1, 128, true)
}

#[test]
fn bitrot_scrubber_repairs_lrc_12_2_2_silent_shard_corruption() -> Result<()> {
    run_repair(16, ErasureScheme::LRC_12_2_2, 2, 780 * 1024, 3, 512, false)
}

#[test]
fn bitrot_scrubber_and_worm_store_operate_over_raw_volume_store() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("port-pool.img"),
        64 << 20,
        volume::Limits::default(),
    )?;
    let store = pool.raw_store();
    let scrubber = BitRotScrubber::new(Arc::clone(&store))?;
    let report = scrubber.scrub_extents()?;
    assert_eq!(report.corruptions_detected, 0);

    let worm = crate::WormLockStore::new(Arc::clone(&store));
    assert!(worm.list_worm_locks()?.is_empty());

    let ring = Arc::new(crate::TelemetryRingBuffer::open(dir.path().join("ring"))?);
    let rollups = crate::TelemetryRollupStore::new(store, ring);
    rollups.record_sample(crate::TelemetrySample::point("port_metric", 60_000, 7))?;
    assert_eq!(rollups.flush_pending()?.flushed_to_store, 1);
    Ok(())
}

#[test]
fn bitrot_scrubber_respects_live_dynamic_iops_limit_on_next_tick() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(
        dir.path(),
        "scrub-dynamic.img",
        64 << 20,
        volume::Limits::default(),
    )?;
    let pool = Pool::open(&[img], volume::Limits::default())?;
    let store = pool.raw_store();

    // Commit 6 distinct out-of-line B+Tree rows so partial ticks are directly observable.
    for idx in 0..6u8 {
        let ext_key = format!("dyn/{idx}");
        let ext_payload = vec![0x40u8 + idx; 4096];
        store.transaction(|tx| tx.put(ext_key.as_bytes(), &ext_payload))?;
    }
    pool.checkpoint()?;
    let mut total_pages = 0u64;
    {
        let snap = store.snapshot()?;
        volume::tree::Tree::new(snap.root()).visit_pages(&snap, &mut |_| {
            total_pages += 1;
            Ok(())
        })?;
    }
    assert!(total_pages >= 6);

    let dynamic_limit = Arc::new(AtomicU32::new(0));
    let scrubber = BitRotScrubber::with_config(
        store,
        ScrubConfig {
            max_extents_per_tick: total_pages as usize + 4,
            ..ScrubConfig::default()
        },
    )?
    .with_dynamic_iops_limit(Arc::clone(&dynamic_limit));

    // Default 0 falls back to static `config.max_extents_per_tick`.
    assert_eq!(
        scrubber.effective_max_extents_per_tick(),
        total_pages as usize + 4
    );

    // Override to 2 extents/tick: next tick checks exactly 2 extents and does not complete pass.
    dynamic_limit.store(2, Ordering::Release);
    assert_eq!(scrubber.effective_max_extents_per_tick(), 2);
    let tick1 = scrubber.scrub_once(None)?;
    assert_eq!(tick1.extents_checked, 2);
    assert!(
        !tick1
            .events
            .iter()
            .any(|e| e.event_type == "scrub.pass_completed")
    );

    // Tighten live to 1 extent/tick: immediately honored on the very next tick.
    dynamic_limit.store(1, Ordering::Release);
    assert_eq!(scrubber.effective_max_extents_per_tick(), 1);
    let tick2 = scrubber.scrub_once(None)?;
    assert_eq!(tick2.extents_checked, 1);

    // Values above 4096 clamp to 4096.
    dynamic_limit.store(99_999, Ordering::Release);
    assert_eq!(scrubber.effective_max_extents_per_tick(), 4096);

    // Resetting back to 0 restores static limit and finishes the remaining pages.
    dynamic_limit.store(0, Ordering::Release);
    assert_eq!(
        scrubber.effective_max_extents_per_tick(),
        total_pages as usize + 4
    );
    let tick3 = scrubber.scrub_once(None)?;
    assert_eq!(tick3.extents_checked, total_pages - 3);
    assert!(
        tick3
            .events
            .iter()
            .any(|e| e.event_type == "scrub.pass_completed")
    );
    Ok(())
}

#[test]
fn scrub_report_merge_saturates_counters_at_u64_max() {
    let mut report = ScrubReport {
        extents_checked: u64::MAX - 2,
        shards_checked: u64::MAX - 3,
        corruptions_detected: u64::MAX - 4,
        corruptions_repaired: u64::MAX - 5,
        ..ScrubReport::default()
    };

    report.merge(ScrubReport {
        extents_checked: 3,
        shards_checked: 3,
        corruptions_detected: 2,
        corruptions_repaired: 1,
        ..ScrubReport::default()
    });
    assert_eq!(
        report,
        ScrubReport {
            extents_checked: u64::MAX,
            shards_checked: u64::MAX,
            corruptions_detected: u64::MAX - 2,
            corruptions_repaired: u64::MAX - 4,
            ..ScrubReport::default()
        }
    );

    report.merge(ScrubReport {
        extents_checked: 1,
        shards_checked: 1,
        corruptions_detected: 3,
        corruptions_repaired: 5,
        ..ScrubReport::default()
    });
    let saturated = ScrubReport {
        extents_checked: u64::MAX,
        shards_checked: u64::MAX,
        corruptions_detected: u64::MAX,
        corruptions_repaired: u64::MAX,
        ..ScrubReport::default()
    };
    assert_eq!(report, saturated);
    report.merge(ScrubReport::default());
    assert_eq!(report, saturated);
}

#[test]
fn local_extent_cursor_restarts_at_changed_root_and_finishes_at_exact_limit() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("scrub-root.img"),
        64 << 20,
        volume::Limits::default(),
    )?;
    let store = pool.raw_store();
    let scrubber = BitRotScrubber::with_config(
        Arc::clone(&store),
        ScrubConfig {
            max_extents_per_tick: 1,
            verify_payload_read: false,
            ..ScrubConfig::default()
        },
    )?;
    let payload = [42; volume::PAGE_BYTES];
    store.transaction(|tx| tx.put(b"first", &payload))?;
    let root_before = store.snapshot()?.root();

    // Hold the old-root tick in its physical read while the next root is
    // committed and a competing tick starts. No timing assumptions or sleeps.
    let (old_tick, new_tick, expected_pages) = std::thread::scope(|scope| -> Result<_> {
        use tokio::sync::mpsc::channel;

        let (entered_tx, mut entered_rx) = channel(1);
        let (resume_tx, mut resume_rx) = channel(1);
        let scrubber = &scrubber;
        let old = scope.spawn(move || {
            let mut first_read = true;
            scrubber.scrub_extents_with(|snap, address, output| {
                if std::mem::take(&mut first_read) {
                    assert_eq!(snap.root(), root_before);
                    assert!(scrubber.local_pages.try_lock().is_none());
                    entered_tx.blocking_send(()).unwrap();
                    resume_rx.blocking_recv().unwrap();
                }
                snap.read_bytes(address, output)
            })
        });
        entered_rx.blocking_recv().unwrap();

        store.transaction(|tx| tx.put(b"second", &payload))?;
        let mut expected_pages = 0;
        let root_after = {
            let snap = store.snapshot()?;
            assert_ne!(snap.root(), root_before);
            volume::tree::Tree::new(snap.root()).visit_pages(&snap, |_| {
                expected_pages += 1;
                Ok(())
            })?;
            snap.root()
        };
        let (queued_tx, mut queued_rx) = channel(1);
        let new = scope.spawn(move || {
            assert!(scrubber.local_pages.try_lock().is_none());
            queued_tx.blocking_send(()).unwrap();
            scrubber.scrub_extents_with(|snap, address, output| {
                assert_eq!(snap.root(), root_after);
                snap.read_bytes(address, output)
            })
        });
        queued_rx.blocking_recv().unwrap();
        resume_tx.blocking_send(()).unwrap();
        Ok((old.join().unwrap()?, new.join().unwrap()?, expected_pages))
    })?;
    for tick in [old_tick, new_tick] {
        assert_eq!(tick.extents_checked, 1);
        assert!(tick.findings.is_empty());
    }
    assert!(expected_pages >= 3);
    for i in 2..=expected_pages {
        let tick = scrubber.scrub_extents()?;
        assert_eq!(tick.extents_checked, 1);
        if i == expected_pages {
            assert!(matches!(
                tick.findings.as_slice(),
                [ScrubFinding::PassCompleted(
                    ScrubPassSummary::Extents { .. }
                )]
            ));
        } else {
            assert!(tick.findings.is_empty());
        }
    }
    let next_pass = scrubber.scrub_extents()?;
    assert_eq!(next_pass.extents_checked, 1);
    assert!(next_pass.findings.is_empty());
    Ok(())
}

#[test]
fn local_scrub_checks_current_page_bytes_with_warm_and_cold_caches() -> Result<()> {
    use std::os::unix::fs::FileExt;
    use volume::{Limits, PAGE_BYTES, Store, device::Group, page::PageRead};

    let dir = tempfile::tempdir()?;
    for warm in [true, false] {
        let path = dir.path().join(format!("scrub-cache-{warm}.img"));
        let mut limits = Limits::default();
        if !warm {
            limits.cache_bytes = 0;
        }
        let store = Arc::new(Store::new(Group::create_image(&path, 64 << 20)?, limits)?);
        store.transaction(|tx| tx.put(b"page", &[42; PAGE_BYTES]))?;
        let snap = store.snapshot()?;
        let mut pages = Vec::new();
        volume::tree::Tree::new(snap.root()).visit_pages(&snap, |addr| {
            pages.push(addr);
            Ok(())
        })?;
        // A framed leaf and a raw packed value whose digest is in that leaf.
        assert_eq!(pages.len(), 2);
        assert_eq!(Some(pages[0]), snap.root());

        let file = std::fs::OpenOptions::new().write(true).open(&path)?;
        let scrubber = BitRotScrubber::with_config(
            Arc::clone(&store),
            ScrubConfig {
                // Disabling payload reads must not disable tree checksums.
                verify_payload_read: !warm,
                ..ScrubConfig::default()
            },
        )?;
        let clean = scrubber.scrub_extents()?;
        assert_eq!(clean.extents_checked, 2);

        for (index, addr) in pages.into_iter().enumerate() {
            // Model a media fault after the immutable page has been read.
            let byte = snap.read_page(addr)?[PAGE_BYTES - 1];
            let physical =
                store.block_container().btree_window().0 + volume::format::physical(addr)?;
            file.write_all_at(&[byte ^ 1], physical + PAGE_BYTES as u64 - 1)?;
            assert_eq!(snap.get(b"page").is_ok(), warm);

            let report = scrubber.scrub_extents()?;
            assert_eq!(report.extents_checked, index as u64);
            assert_eq!(report.corruptions_detected, 1);
            assert!(matches!(
                report.findings.as_slice(),
                [ScrubFinding::ExtentCorruption {
                    device,
                    segment,
                    generation,
                    offset,
                    bytes,
                    ..
                }] if (*device, *segment, *generation, *offset, *bytes)
                    == (addr.device, addr.segment, addr.generation, addr.offset, PAGE_BYTES as u64)
            ));
            assert_eq!(report.events[0].event_type, "scrub.corruption_detected");

            if !warm && index == 0 {
                // A cold-cache error must not prevent unrelated Tier 2 work.
                let (_, fabric) = build_slab_fabric(dir.path(), 6, ErasureScheme::RS_4_2, None)?;
                fabric.put(&[0x5a; 8192])?;
                fabric.seal_active_slab()?;
                let combined = scrubber.scrub_once(Some(&fabric))?;
                assert_eq!(combined.extents_checked, 0);
                assert_eq!(combined.corruptions_detected, 1);
                assert!(combined.shards_checked > 0);
                assert!(combined.findings.iter().any(|finding| matches!(
                    finding,
                    ScrubFinding::PassCompleted(ScrubPassSummary::Tier2Stripes { .. })
                )));
            }

            file.write_all_at(&[byte], physical + PAGE_BYTES as u64 - 1)?;
            let recovered = scrubber.scrub_extents()?;
            assert_eq!(recovered.extents_checked, 2);
            assert_eq!(recovered.corruptions_detected, 0);
            assert!(matches!(
                recovered.findings.as_slice(),
                [ScrubFinding::PassCompleted(
                    ScrubPassSummary::Extents { .. }
                )]
            ));
        }
    }
    Ok(())
}

#[test]
fn local_scrub_does_not_count_partial_reads_or_resume_failed_passes() -> Result<()> {
    use volume::{Limits, PAGE_BYTES, Store, device::Group};

    let dir = tempfile::tempdir()?;
    let limits = Limits {
        max_transfer_bytes: PAGE_BYTES / 2,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(dir.path().join("scrub-io.img"), 64 << 20)?,
        limits,
    )?);
    store.transaction(|tx| tx.put(b"external", &[42; PAGE_BYTES]))?;
    let snap = store.snapshot()?;
    let scrubber = BitRotScrubber::new(Arc::clone(&store))?;
    let mut continuation = None;
    let mut reads = 0;
    let incomplete = scrubber.scrub_snapshot(&snap, &mut continuation, |address, output| {
        assert_eq!(output.len(), PAGE_BYTES / 2);
        reads += 1;
        if reads == 4 {
            return Err(Error::Io(std::io::Error::other("injected read failure")));
        }
        snap.read_bytes(address, output)
    })?;
    assert_eq!(reads, 4);
    assert_eq!(incomplete.extents_checked, 1);
    assert_eq!(incomplete.corruptions_detected, 0);
    assert!(incomplete.findings.is_empty());
    assert!(continuation.is_none());

    let retry = scrubber.scrub_snapshot(&snap, &mut continuation, |address, output| {
        snap.read_bytes(address, output)
    })?;
    assert!(retry.extents_checked > incomplete.extents_checked);
    assert_eq!(retry.corruptions_detected, 0);
    assert!(matches!(
        retry.findings.as_slice(),
        [ScrubFinding::PassCompleted(
            ScrubPassSummary::Extents { .. }
        )]
    ));

    // Revoke a real pin after the first successful chunk and before its
    // second read. The cursor must not count a partially checked page.
    let mut reads = 0;
    let expired = scrubber.scrub_snapshot(&snap, &mut continuation, |address, output| {
        reads += 1;
        snap.read_bytes(address, output)?;
        assert_eq!(
            store.expire_stale_snapshot_pins_at(
                Instant::now() + volume::DEFAULT_SNAPSHOT_PIN_TTL,
                100
            ),
            1
        );
        Ok(())
    })?;
    assert_eq!(reads, 2);
    assert!(snap.is_pin_revoked());
    assert_eq!(expired.extents_checked, 0);
    assert_eq!(expired.corruptions_detected, 0);
    assert!(expired.findings.is_empty());
    assert!(continuation.is_none());

    // Even cached enumeration must obey a revoked pin.
    let expired = scrubber.scrub_snapshot(&snap, &mut continuation, |_, _| {
        panic!("revoked pin reached a physical read")
    })?;
    assert_eq!(expired, ScrubReport::default());
    assert!(continuation.is_none());

    let fresh = scrubber.scrub_extents()?;
    assert_eq!(fresh.extents_checked, retry.extents_checked);
    assert_eq!(fresh.corruptions_detected, 0);
    assert!(matches!(
        fresh.findings.as_slice(),
        [ScrubFinding::PassCompleted(
            ScrubPassSummary::Extents { .. }
        )]
    ));
    Ok(())
}

#[test]
fn scrub_report_merge_preserves_output_order_and_public_json() -> Result<()> {
    let shard = Tier2ShardIdentity {
        segment: "bb".repeat(16),
        shard_index: 3,
        replica: "cc".repeat(16),
        node: "node-03".into(),
        digest: "dd".repeat(32),
        shard_bytes: 65536,
    };
    let cases = [
        (
            ScrubFinding::ExtentCorruption {
                device: 1,
                segment: 2,
                generation: 3,
                offset: 4096,
                bytes: 8192,
                detail: "crc mismatch".into(),
            },
            "scrub.corruption_detected",
            EventSeverity::Warning,
            "extent:1:2:4096",
            r#"{"bytes":8192,"detail":"crc mismatch","device":1,"generation":3,"offset":4096,"segment":2}"#,
        ),
        (
            ScrubFinding::LocatorCorruption {
                dataset: 9,
                handle: 42,
                hash: "aa".repeat(32),
                detail: "digest mismatch".into(),
            },
            "scrub.corruption_detected",
            EventSeverity::Warning,
            "locator:9:42",
            &format!(
                r#"{{"dataset":9,"detail":"digest mismatch","handle":42,"hash":"{}"}}"#,
                "aa".repeat(32)
            ),
        ),
        (
            ScrubFinding::Tier2ShardDetected {
                shard: shard.clone(),
                detail: "shard integrity check failed".into(),
            },
            "scrub.corruption_detected",
            EventSeverity::Warning,
            &format!("{}:3", "bb".repeat(16)),
            &format!(
                r#"{{"detail":"shard integrity check failed","digest":"{}","node":"node-03","replica":"{}","segment":"{}","shard_bytes":65536,"shard_index":3}}"#,
                "dd".repeat(32),
                "cc".repeat(16),
                "bb".repeat(16)
            ),
        ),
        (
            ScrubFinding::Tier2ShardRepairFailed {
                shard: shard.clone(),
                repair_failure: Tier2RepairFailure::ReconstructionFailed,
            },
            "scrub.repair_failed",
            EventSeverity::Critical,
            &format!("{}:3", "bb".repeat(16)),
            &format!(
                r#"{{"digest":"{}","node":"node-03","repair_failure":"reconstruction_failed","replica":"{}","segment":"{}","shard_bytes":65536,"shard_index":3}}"#,
                "dd".repeat(32),
                "cc".repeat(16),
                "bb".repeat(16)
            ),
        ),
        (
            ScrubFinding::Tier2ShardRepaired(shard),
            "scrub.corruption_repaired",
            EventSeverity::Warning,
            &format!("{}:3", "bb".repeat(16)),
            &format!(
                r#"{{"digest":"{}","node":"node-03","replica":"{}","segment":"{}","shard_bytes":65536,"shard_index":3}}"#,
                "dd".repeat(32),
                "cc".repeat(16),
                "bb".repeat(16)
            ),
        ),
        (
            ScrubFinding::PassCompleted(ScrubPassSummary::Extents {
                extents_checked: 12,
                corruptions_detected: 1,
            }),
            "scrub.pass_completed",
            EventSeverity::Info,
            "local-extents",
            r#"{"corruptions_detected":1,"extents_checked":12,"scope":"extents"}"#,
        ),
        (
            ScrubFinding::PassCompleted(ScrubPassSummary::Tier2Stripes {
                shards_checked: 16,
                corruptions_detected: 2,
                corruptions_repaired: 2,
            }),
            "scrub.pass_completed",
            EventSeverity::Info,
            "tier2-stripes",
            r#"{"corruptions_detected":2,"corruptions_repaired":2,"scope":"tier2_stripes","shards_checked":16}"#,
        ),
    ];

    let mut report = ScrubReport::default();
    for (index, (finding, ..)) in cases.iter().enumerate() {
        let event = CloudEvent::new(
            format!("scrub-test-{index}"),
            "gamja-pool/scrub",
            finding.event_type(),
            1,
            finding.subject(),
            finding.severity(),
            finding.to_json_value()?,
        );
        report.merge(ScrubReport {
            findings: vec![finding.clone()],
            events: vec![event],
            ..ScrubReport::default()
        });
    }
    assert_eq!(report.findings.len(), cases.len());
    assert_eq!(report.events.len(), cases.len());
    for ((finding, event), (expected_finding, exp_type, exp_sev, exp_subj, exp_json)) in
        report.findings.into_iter().zip(report.events).zip(cases)
    {
        assert_eq!(finding, expected_finding);
        assert_eq!(event.event_type, exp_type);
        assert_eq!(event.severity, exp_sev);
        assert_eq!(event.subject, exp_subj);
        let expected: serde_json::Value = serde_json::from_str(exp_json).unwrap();
        assert_eq!(event.data, expected);
        let decoded_event: CloudEvent =
            serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
        assert_eq!(decoded_event, event);
        let decoded_finding: ScrubFinding = serde_json::from_value(decoded_event.data).unwrap();
        assert_eq!(decoded_finding, finding);
    }
    Ok(())
}

struct ConcurrentGate {
    target: usize,
    arrived: Mutex<usize>,
    ready: Condvar,
}

impl ConcurrentGate {
    fn new(target: usize) -> Self {
        Self {
            target,
            arrived: Mutex::new(0),
            ready: Condvar::new(),
        }
    }

    fn arrive_and_wait(&self, timeout: Duration) -> bool {
        let mut arrived = self.arrived.lock();
        *arrived += 1;
        if *arrived >= self.target {
            self.ready.notify_all();
            return true;
        }
        let deadline = Instant::now() + timeout;
        while *arrived < self.target {
            if self.ready.wait_until(&mut arrived, deadline).timed_out() {
                return *arrived >= self.target;
            }
        }
        true
    }
}

struct OneShotSignal {
    done: Mutex<bool>,
    ready: Condvar,
}

impl OneShotSignal {
    fn new() -> Self {
        Self {
            done: Mutex::new(false),
            ready: Condvar::new(),
        }
    }

    fn signal(&self) {
        let mut done = self.done.lock();
        *done = true;
        self.ready.notify_all();
    }

    fn wait(&self, timeout: Duration) -> bool {
        let mut done = self.done.lock();
        let deadline = Instant::now() + timeout;
        while !*done {
            if self.ready.wait_until(&mut done, deadline).timed_out() {
                return *done;
            }
        }
        true
    }
}

struct ParallelProbeStats {
    gate: ConcurrentGate,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    gate_timeouts: AtomicUsize,
    non_background_io: AtomicUsize,
}

impl ParallelProbeStats {
    fn new(target_concurrency: usize) -> Self {
        Self {
            gate: ConcurrentGate::new(target_concurrency),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            gate_timeouts: AtomicUsize::new(0),
            non_background_io: AtomicUsize::new(0),
        }
    }
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Copy)]
enum RepairFault {
    RejectWrite,
    IgnoreWrite,
    ReadbackError,
    ShortReadback,
}

struct InstrumentedSlabTransport {
    inner: Arc<BlockTransport>,
    stats: Arc<ParallelProbeStats>,
    unavailable_replica: Mutex<Option<ReplicaId>>,
    wait_replica: Option<ReplicaId>,
    signal_replica: Option<ReplicaId>,
    wait_for_peer: Option<Arc<OneShotSignal>>,
    signal_peer: Option<Arc<OneShotSignal>>,
    wait_once: AtomicBool,
    gate_enabled: AtomicBool,
    panic_read: Mutex<Option<(SlabId, u8, u64)>>,
    repair_faults: Mutex<BTreeMap<u8, RepairFault>>,
    readback_fault: Mutex<Option<(SlabId, u8, u64, RepairFault)>>,
    unhealthy_hint_replica: Mutex<Option<ReplicaId>>,
    read_counts: Mutex<BTreeMap<u8, usize>>,
    repair_counts: Mutex<BTreeMap<u8, usize>>,
}

impl InstrumentedSlabTransport {
    fn new(
        inner: Arc<BlockTransport>,
        stats: Arc<ParallelProbeStats>,
        unavailable_replica: Option<ReplicaId>,
        wait_replica: Option<ReplicaId>,
        signal_replica: Option<ReplicaId>,
        signal: Option<Arc<OneShotSignal>>,
    ) -> Self {
        Self {
            inner,
            stats,
            unavailable_replica: Mutex::new(unavailable_replica),
            wait_replica,
            signal_replica,
            wait_for_peer: wait_replica.and(signal.clone()),
            signal_peer: signal_replica.and(signal),
            wait_once: AtomicBool::new(true),
            gate_enabled: AtomicBool::new(false),
            panic_read: Mutex::new(None),
            repair_faults: Mutex::new(BTreeMap::new()),
            readback_fault: Mutex::new(None),
            unhealthy_hint_replica: Mutex::new(None),
            read_counts: Mutex::new(BTreeMap::new()),
            repair_counts: Mutex::new(BTreeMap::new()),
        }
    }

    fn reset_counts(&self) {
        self.read_counts.lock().clear();
        self.repair_counts.lock().clear();
    }

    fn read_count(&self, shard_index: u8) -> usize {
        self.read_counts
            .lock()
            .get(&shard_index)
            .copied()
            .unwrap_or(0)
    }

    fn repair_count(&self, shard_index: u8) -> usize {
        self.repair_counts
            .lock()
            .get(&shard_index)
            .copied()
            .unwrap_or(0)
    }
}

impl ShardTransport for InstrumentedSlabTransport {
    fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        self.inner.append_stripe(
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        )
    }

    fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        *self.read_counts.lock().entry(shard_index).or_insert(0) += 1;
        let mut panic_read = self.panic_read.lock();
        if *panic_read == Some((slab_id, shard_index, offset)) {
            *panic_read = None;
            drop(panic_read);
            panic!("simulated scrub shard worker failure");
        }
        drop(panic_read);
        {
            let mut readback = self.readback_fault.lock();
            if readback.as_ref().is_some_and(|(slab, index, off, _)| {
                (*slab, *index, *off) == (slab_id, shard_index, offset)
            }) && let Some((_, _, _, fault)) = readback.take()
            {
                match fault {
                    RepairFault::ReadbackError => {
                        return Err(Error::backend_message("simulated readback error"));
                    }
                    RepairFault::ShortReadback => return Ok(Vec::new()),
                    _ => panic!("unexpected readback fault"),
                }
            }
        }
        if self.gate_enabled.load(Ordering::Acquire) {
            if io::current() != io::Class::Background {
                self.stats.non_background_io.fetch_add(1, Ordering::Relaxed);
            }
            let current = self.stats.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            let _guard = InFlightGuard(&self.stats.in_flight);
            self.stats
                .max_in_flight
                .fetch_max(current, Ordering::AcqRel);

            if !self.stats.gate.arrive_and_wait(Duration::from_secs(5)) {
                self.stats.gate_timeouts.fetch_add(1, Ordering::AcqRel);
            }
            if self.wait_replica == Some(replica)
                && let Some(peer) = &self.wait_for_peer
                && self.wait_once.swap(false, Ordering::AcqRel)
                && !peer.wait(Duration::from_secs(5))
            {
                self.stats.gate_timeouts.fetch_add(1, Ordering::AcqRel);
            }
        }
        if *self.unavailable_replica.lock() == Some(replica) {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "simulated unavailable slab peer",
            )));
        }
        let result = self
            .inner
            .read_range(replica, slab_id, shard_index, offset, len);
        if self.gate_enabled.load(Ordering::Acquire)
            && self.signal_replica == Some(replica)
            && let Some(peer) = &self.signal_peer
        {
            peer.signal();
        }
        result
    }

    fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        *self.repair_counts.lock().entry(shard_index).or_insert(0) += 1;
        let fault = self.repair_faults.lock().get(&shard_index).copied();
        match fault {
            Some(RepairFault::RejectWrite) => {
                return Err(Error::backend_message("simulated repair rejection"));
            }
            Some(RepairFault::IgnoreWrite) => return Ok(()),
            _ => {}
        }
        self.inner
            .repair_range(replica, slab_id, shard_index, offset, data)?;
        if let Some(fault @ (RepairFault::ReadbackError | RepairFault::ShortReadback)) = fault {
            *self.readback_fault.lock() = Some((slab_id, shard_index, offset, fault));
        }
        Ok(())
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.inner.delete_shard(replica, slab_id, shard_index)
    }

    fn is_healthy(&self, replica: ReplicaId) -> bool {
        *self.unhealthy_hint_replica.lock() != Some(replica)
    }
}

#[test]
fn tier2_scrub_verifies_shards_concurrently_and_repairs_in_deterministic_order() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(
        dir.path(),
        "scrub-parallel.img",
        128 << 20,
        volume::Limits::default(),
    )?;
    let pool = Pool::open(&[img], volume::Limits::default())?;
    let store = pool.raw_store();

    let total_shards = 7usize;
    let local = open_embedded_block_transport(dir.path(), "parallel", 7)?;
    let expected_concurrency = (global_fanout_pool().active_workers() + 1).min(total_shards);
    assert!(
        expected_concurrency >= 2,
        "global fanout pool should support at least 2 concurrent shard checks"
    );

    let stats = Arc::new(ParallelProbeStats::new(expected_concurrency));
    let signal = Arc::new(OneShotSignal::new());
    let probe_dir = dir.path().join("probe");
    let rs_4_3 = ErasureScheme::Rs {
        data_shards: 4,
        parity_shards: 3,
    };
    let (_, fab_probe) = build_slab_fabric(&probe_dir, 7, rs_4_3, None)?;
    let payload = pattern_bytes(60 * 1024, 42);
    let _ptr0 = fab_probe.put(&payload)?;
    let slab0 = fab_probe.seal_active_slab()?;
    let stripes0 = fab_probe.directory().slab_stripes(slab0);
    let loc0 = &stripes0[0].location;
    let rep1 = ReplicaId(loc0.shards[1].replica);
    let rep4 = ReplicaId(loc0.shards[4].replica);
    let rep5 = ReplicaId(loc0.shards[5].replica);

    let tx = Arc::new(InstrumentedSlabTransport::new(
        Arc::clone(&local),
        Arc::clone(&stats),
        Some(rep5),
        Some(rep1),
        Some(rep4),
        Some(signal),
    ));
    let run_dir = dir.path().join("run");
    let (_, fabric) = build_slab_fabric(&run_dir, 7, rs_4_3, Some(tx.clone()))?;
    let ptr = fabric.put(&payload)?;
    let slab_id = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab_id);
    assert_eq!(stripes.len(), 1);

    for victim_idx in [1usize, 4usize] {
        let victim = &stripes[0].location.shards[victim_idx];
        let off = stripes[0].shard_disk_offsets[victim_idx].unwrap() + 128;
        flip_shard_bit(
            local.as_ref(),
            ReplicaId(victim.replica),
            slab_id,
            victim.index,
            off,
        )?;
    }

    tx.gate_enabled.store(true, Ordering::Release);
    let scrubber = BitRotScrubber::new(store)?;
    let report = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    tx.gate_enabled.store(false, Ordering::Release);

    assert_eq!(stats.gate_timeouts.load(Ordering::Acquire), 0);
    assert_eq!(stats.non_background_io.load(Ordering::Relaxed), 0);
    assert!(
        stats.max_in_flight.load(Ordering::Acquire) >= expected_concurrency,
        "expected >= {expected_concurrency} overlapping shard checks, saw {}",
        stats.max_in_flight.load(Ordering::Acquire)
    );
    assert_eq!(
        (
            report.shards_checked,
            report.corruptions_detected,
            report.corruptions_repaired,
        ),
        (total_shards as u64, 2, 2)
    );

    let repaired_order: Vec<u8> = report
        .findings
        .iter()
        .filter_map(|finding| match finding {
            ScrubFinding::Tier2ShardRepaired(shard) => Some(shard.shard_index),
            _ => None,
        })
        .collect();
    assert_eq!(repaired_order, vec![1, 4]);
    assert_eq!(
        fabric.get_extent_bypass_cache(&ptr)?.as_ref(),
        payload.as_slice()
    );
    Ok(())
}

#[test]
fn queued_tier2_tick_rechecks_node_eligibility_before_advancing() -> Result<()> {
    use crate::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
    use placement::MediaClass;
    use tokio::sync::mpsc::channel;

    let dir = tempfile::tempdir()?;
    let fabric = Arc::new(SlabFabric::open_embedded_image(
        dir.path().join("queued-scrub-slabs.img"),
        volume::block_container::MIN_CONTAINER_CAPACITY,
        None,
    )?);
    let disks = (0..4)
        .map(|i| DiskSpec {
            disk_id: format!("disk-{i}"),
            control_path: dir.path().join(format!("disk-{i}")),
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })
        .collect();
    let router = MicroStoreRouter::open_with_fabric(
        MicroStoreConfig::default(),
        disks,
        16 << 20,
        Some(Arc::clone(&fabric)),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    )?;
    assert_eq!(router.shards().len(), 4);
    for shard in &router.shards()[..3] {
        assert!(shard.fence("test unavailable store"));
    }
    let last = Arc::clone(&router.shards()[3]);
    let scrubber = router.primary_shard().bit_rot_scrubber(ScrubConfig {
        max_stripes_per_tick: 1,
        ..ScrubConfig::default()
    })?;
    let eligible = || {
        router
            .shards()
            .iter()
            .any(|shard| !shard.is_fenced() && !shard.is_draining())
    };
    for seed in 1..=2 {
        fabric.put(&pattern_bytes(60 * 1024, seed))?;
    }
    let slab = fabric.seal_active_slab()?;
    assert_eq!(fabric.directory().slab_stripes(slab).len(), 2);

    let (first, skipped) = std::thread::scope(|scope| -> Result<_> {
        let (admitted_tx, mut admitted_rx) = channel(1);
        let (resume_tx, mut resume_rx) = channel(1);
        let scrubber = &scrubber;
        let fabric = &fabric;

        // Pause the first tick at admission while it owns the progress lock.
        let first = scope.spawn(move || {
            scrubber.scrub_tier2_stripes(fabric, || {
                assert!(eligible());
                assert!(scrubber.tier2_progress.try_lock().is_none());
                admitted_tx.blocking_send(()).unwrap();
                resume_rx.blocking_recv().unwrap();
                true
            })
        });
        admitted_rx.blocking_recv().unwrap();

        // The competing tick sees the last Store available and attempts to
        // acquire progress while the first tick still owns it.
        let (queued_tx, mut queued_rx) = channel(1);
        let queued = scope.spawn(move || {
            assert!(eligible());
            assert!(scrubber.tier2_progress.try_lock().is_none());
            queued_tx.blocking_send(()).unwrap();
            scrubber.scrub_tier2_stripes(fabric, eligible)
        });
        queued_rx.blocking_recv().unwrap();

        let drained = last.drain(Duration::from_secs(2));
        assert!(!eligible());
        resume_tx.blocking_send(()).unwrap();
        drained?;
        Ok((first.join().unwrap()?, queued.join().unwrap()?))
    })?;
    assert_eq!(first.shards_checked, 1);
    assert!(first.findings.is_empty());
    assert_eq!(skipped, ScrubReport::default());

    // Explicitly admit an independent fabric-only tick to inspect the shared
    // checkpoint: the skipped tick must not have consumed the second stripe.
    let remaining = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(remaining.shards_checked, 1);
    assert_eq!(
        remaining.findings,
        [ScrubFinding::PassCompleted(
            ScrubPassSummary::Tier2Stripes {
                shards_checked: 2,
                corruptions_detected: 0,
                corruptions_repaired: 0,
            }
        )]
    );
    Ok(())
}

#[test]
fn tier2_scrub_caps_stripes_and_resumes_failed_page_with_pass_totals() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = create_image(
        dir.path(),
        "scrub-pages.img",
        64 << 20,
        volume::Limits::default(),
    )?;
    let pool = Pool::open(&[img], volume::Limits::default())?;
    let local = open_embedded_block_transport(dir.path(), "pages", 6)?;
    let tx = Arc::new(InstrumentedSlabTransport::new(
        Arc::clone(&local),
        Arc::new(ParallelProbeStats::new(1)),
        None,
        None,
        None,
        None,
    ));
    let (_, fabric) = build_slab_fabric(
        &dir.path().join("fabric"),
        6,
        ErasureScheme::RS_4_2,
        Some(tx.clone()),
    )?;

    for seed in 1..=4 {
        fabric.put(&pattern_bytes(60 * 1024, seed))?;
    }
    let slab = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab);
    assert_eq!(stripes.len(), 4);
    fabric.put(&pattern_bytes(60 * 1024, 5))?;
    assert_eq!(
        fabric
            .directory()
            .slab_stripes(fabric.active_slab_id())
            .len(),
        1
    );

    for &index in &[0, 2, 3] {
        let victim = &stripes[index].location.shards[0];
        let offset = stripes[index].shard_disk_offsets[0].unwrap();
        flip_shard_bit(
            local.as_ref(),
            ReplicaId(victim.replica),
            slab,
            victim.index,
            offset,
        )?;
    }

    let scrubber = BitRotScrubber::with_config(
        pool.raw_store(),
        ScrubConfig {
            max_stripes_per_tick: 2,
            ..ScrubConfig::default()
        },
    )?;
    let first = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(first.shards_checked, 12);
    assert_eq!(
        (first.corruptions_detected, first.corruptions_repaired),
        (1, 1)
    );
    assert_eq!(first.events.len(), 2);
    assert_eq!(first.events[0].event_type, "scrub.corruption_detected");
    assert_eq!(first.events[1].event_type, "scrub.corruption_repaired");
    assert_eq!(first.events[0].subject, first.events[1].subject);

    let failed_stripe = &stripes[3];
    *tx.panic_read.lock() = Some((
        slab,
        failed_stripe.location.shards[0].index,
        failed_stripe.shard_disk_offsets[0].unwrap(),
    ));
    assert!(matches!(
        scrubber.scrub_tier2_stripes(&fabric, || true),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(tx.panic_read.lock().is_none());

    let retry = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(retry.shards_checked, 6);
    assert_eq!(
        (retry.corruptions_detected, retry.corruptions_repaired),
        (1, 1)
    );
    assert_eq!(retry.findings.len(), 3);
    assert_eq!(
        retry.findings.last(),
        Some(&ScrubFinding::PassCompleted(
            ScrubPassSummary::Tier2Stripes {
                shards_checked: 24,
                corruptions_detected: 3,
                corruptions_repaired: 3,
            }
        ))
    );
    assert_eq!(retry.events[2].event_type, "scrub.pass_completed");

    let next_first = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(next_first.shards_checked, 12);
    assert!(next_first.events.is_empty());
    let next_last = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(next_last.shards_checked, 12);
    assert_eq!(next_last.events.len(), 1);
    assert_eq!(next_last.events[0].event_type, "scrub.pass_completed");
    assert_eq!(
        next_last.findings,
        [ScrubFinding::PassCompleted(
            ScrubPassSummary::Tier2Stripes {
                shards_checked: 24,
                corruptions_detected: 0,
                corruptions_repaired: 0,
            }
        )]
    );
    Ok(())
}

#[test]
fn tier2_scrub_reports_every_detected_shard_and_requires_verified_readback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("scrub-outcomes.img"),
        64 << 20,
        volume::Limits::default(),
    )?;
    let local = open_embedded_block_transport(dir.path(), "outcomes", 6)?;
    let tx = Arc::new(InstrumentedSlabTransport::new(
        Arc::clone(&local),
        Arc::new(ParallelProbeStats::new(1)),
        None,
        None,
        None,
        None,
    ));
    tx.repair_faults.lock().extend([
        (0, RepairFault::RejectWrite),
        (1, RepairFault::IgnoreWrite),
        (2, RepairFault::ReadbackError),
        (3, RepairFault::ShortReadback),
    ]);
    let (_, fabric) = build_slab_fabric(
        &dir.path().join("fabric"),
        6,
        ErasureScheme::RS_4_2,
        Some(tx),
    )?;

    use Tier2RepairFailure::*;
    let cases: &[&[(usize, Option<Tier2RepairFailure>)]] = &[
        &[
            (0, Some(ReconstructionFailed)),
            (1, Some(ReconstructionFailed)),
            (2, Some(ReconstructionFailed)),
        ],
        &[(0, Some(WriteFailed))],
        &[(1, Some(ReadbackMismatch))],
        &[(2, Some(ReadbackFailed))],
        &[(3, Some(ReadbackMismatch))],
        &[(4, None)],
    ];
    for seed in 1..=cases.len() {
        fabric.put(&pattern_bytes(60 * 1024, seed as u64))?;
    }
    let slab = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab);
    assert_eq!(stripes.len(), cases.len());
    for (stripe, victims) in stripes.iter().zip(cases) {
        for &(index, _) in *victims {
            let victim = &stripe.location.shards[index];
            flip_shard_bit(
                local.as_ref(),
                ReplicaId(victim.replica),
                slab,
                victim.index,
                stripe.shard_disk_offsets[index].unwrap(),
            )?;
        }
    }

    let scrubber = BitRotScrubber::with_config(
        pool.raw_store(),
        ScrubConfig {
            max_stripes_per_tick: 1,
            ..ScrubConfig::default()
        },
    )?;
    for (stripe, victims) in stripes.iter().zip(cases) {
        // Exercise the combined tick consumed by the scheduled worker.
        let report = scrubber.scrub_once(Some(&fabric))?;
        assert_eq!(report.shards_checked, 6);
        assert_eq!(report.corruptions_detected, victims.len() as u64);
        assert_eq!(
            report.corruptions_repaired,
            victims
                .iter()
                .filter(|(_, failure)| failure.is_none())
                .count() as u64,
        );
        let shard_events: Vec<_> = report
            .events
            .iter()
            .filter(|event| event.event_type != "scrub.pass_completed")
            .collect();
        assert_eq!(shard_events.len(), 2 * victims.len());

        for (pair, &(index, failure)) in shard_events.as_chunks::<2>().0.iter().zip(*victims) {
            let loc = &stripe.location.shards[index];
            let subject = format!(
                "slab-{:016x}:{}:{}",
                slab.0, stripe.header.stripe_index, loc.index
            );
            assert_eq!(pair[0].event_type, "scrub.corruption_detected");
            assert_eq!(pair[0].severity, EventSeverity::Warning);
            for event in pair {
                event.validate()?;
                assert_eq!(event.subject, subject);
                assert_eq!(event.data["shard_index"], serde_json::json!(index));
                assert_eq!(
                    event.data["replica"],
                    serde_json::json!(ReplicaId(loc.replica).to_hex())
                );
                assert_eq!(event.data["node"], serde_json::json!(loc.node));
                assert_eq!(
                    event.data["digest"],
                    serde_json::json!(model::hex::encode(&stripe.shard_digests[index].0))
                );
            }
            match failure {
                Some(reason) => {
                    assert_eq!(pair[1].event_type, "scrub.repair_failed");
                    assert_eq!(pair[1].severity, EventSeverity::Critical);
                    assert_eq!(pair[1].data["repair_failure"], serde_json::json!(reason));
                }
                None => {
                    assert_eq!(pair[1].event_type, "scrub.corruption_repaired");
                    assert_eq!(pair[1].severity, EventSeverity::Warning);
                }
            }
        }
        let pass = report.findings.iter().find_map(|finding| match finding {
            ScrubFinding::PassCompleted(summary @ ScrubPassSummary::Tier2Stripes { .. }) => {
                Some(summary)
            }
            _ => None,
        });
        if stripe.header.stripe_index == stripes.last().unwrap().header.stripe_index {
            assert_eq!(
                pass,
                Some(&ScrubPassSummary::Tier2Stripes {
                    shards_checked: 36,
                    corruptions_detected: 8,
                    corruptions_repaired: 1,
                })
            );
        } else {
            assert!(pass.is_none());
        }
    }
    Ok(())
}

#[test]
fn tier2_scrub_repair_fetches_each_candidate_once_for_rs_and_lrc_and_verifies_readback()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("scrub-reuse.img"),
        64 << 20,
        volume::Limits::default(),
    )?;

    let cases: &[(&str, ErasureScheme, usize, &[usize])] = &[
        ("rs_4_2", ErasureScheme::RS_4_2, 6, &[1, 4]),
        ("lrc_12_2_2", ErasureScheme::LRC_12_2_2, 16, &[0, 7]),
    ];

    for &(profile, scheme, total_shards, victims) in cases {
        let local = open_embedded_block_transport(dir.path(), profile, total_shards as u8)?;
        let tx = Arc::new(InstrumentedSlabTransport::new(
            Arc::clone(&local),
            Arc::new(ParallelProbeStats::new(1)),
            None,
            None,
            None,
            None,
        ));
        let (_, fabric) = build_slab_fabric(
            &dir.path().join(format!("fabric-{profile}")),
            total_shards as u8,
            scheme,
            Some(tx.clone()),
        )?;
        let payload = pattern_bytes(60 * 1024, total_shards as u64 + 7);
        let ptr = fabric.put(&payload)?;
        let slab_id = fabric.seal_active_slab()?;
        let stripes = fabric.directory().slab_stripes(slab_id);
        assert_eq!(stripes.len(), 1);

        for &victim_idx in victims {
            let victim = &stripes[0].location.shards[victim_idx];
            let off = stripes[0].shard_disk_offsets[victim_idx].unwrap() + 64;
            flip_shard_bit(
                local.as_ref(),
                ReplicaId(victim.replica),
                slab_id,
                victim.index,
                off,
            )?;
        }

        tx.reset_counts();
        let scrubber = BitRotScrubber::new(pool.raw_store())?;
        let report = scrubber.scrub_tier2_stripes(&fabric, || true)?;
        assert_eq!(report.shards_checked, total_shards as u64);
        assert_eq!(report.corruptions_detected, victims.len() as u64);
        assert_eq!(report.corruptions_repaired, victims.len() as u64);

        for idx in 0..total_shards {
            let shard_idx = idx as u8;
            if victims.contains(&idx) {
                assert_eq!(
                    tx.repair_count(shard_idx),
                    1,
                    "{profile}: victim shard {idx} must be repaired once"
                );
                assert_eq!(
                    tx.read_count(shard_idx),
                    2,
                    "{profile}: victim shard {idx} must be fetched once during probe and once for independent readback"
                );
            } else {
                assert_eq!(
                    tx.repair_count(shard_idx),
                    0,
                    "{profile}: healthy candidate shard {idx} must not be repaired"
                );
                assert_eq!(
                    tx.read_count(shard_idx),
                    1,
                    "{profile}: healthy candidate shard {idx} must be fetched exactly once (reused for reconstruction)"
                );
            }
        }
        assert_eq!(
            fabric.get_extent_bypass_cache(&ptr)?.as_ref(),
            payload.as_slice()
        );

        // Failure path: if the repair write is ignored on disk, independent readback must
        // still catch the mismatch while healthy candidates are still fetched only once.
        let victim_idx = victims[0];
        let victim = &stripes[0].location.shards[victim_idx];
        let off = stripes[0].shard_disk_offsets[victim_idx].unwrap() + 32;
        flip_shard_bit(
            local.as_ref(),
            ReplicaId(victim.replica),
            slab_id,
            victim.index,
            off,
        )?;
        tx.repair_faults
            .lock()
            .insert(victim.index, RepairFault::IgnoreWrite);
        tx.reset_counts();
        let fail_report = scrubber.scrub_tier2_stripes(&fabric, || true)?;
        assert_eq!(fail_report.corruptions_detected, 1);
        assert_eq!(fail_report.corruptions_repaired, 0);
        assert!(fail_report.findings.iter().any(|finding| {
            matches!(
                finding,
                ScrubFinding::Tier2ShardRepairFailed {
                    shard,
                    repair_failure: Tier2RepairFailure::ReadbackMismatch,
                } if shard.shard_index == victim.index
            )
        }));
        for idx in 0..total_shards {
            let expected_reads = if idx == victim_idx { 2 } else { 1 };
            assert_eq!(
                tx.read_count(idx as u8),
                expected_reads,
                "{profile}: unexpected fetch count for shard {idx} on readback mismatch path"
            );
        }
    }
    Ok(())
}

#[test]
fn tier2_scrub_repairs_at_threshold_using_readable_candidate_with_false_health_hint() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("scrub-stale-hint.img"),
        64 << 20,
        volume::Limits::default(),
    )?;

    // RS(4, 2): 6 shards total, recovery threshold = 4.
    let local = open_embedded_block_transport(dir.path(), "rs_4_2_hint", 6)?;
    let tx = Arc::new(InstrumentedSlabTransport::new(
        Arc::clone(&local),
        Arc::new(ParallelProbeStats::new(1)),
        None,
        None,
        None,
        None,
    ));
    let (_, fabric) = build_slab_fabric(
        &dir.path().join("fabric-hint-live"),
        6,
        ErasureScheme::RS_4_2,
        Some(tx.clone()),
    )?;
    let payload = pattern_bytes(60 * 1024, 91);
    let ptr = fabric.put(&payload)?;
    let slab_id = fabric.seal_active_slab()?;
    let stripes = fabric.directory().slab_stripes(slab_id);
    assert_eq!(stripes.len(), 1);

    // Corrupt shard 1, make shard 4 return a read error, and give shard 5 a stale/false
    // unhealthy hint while keeping it readable. Probe verifies only shards 0, 2, 3 (3 < 4),
    // so repair must read hint-skipped shard 5 once to reach the recovery threshold.
    let victim_idx = 1usize;
    let unavailable_idx = 4usize;
    let hint_skipped_idx = 5usize;
    let victim = &stripes[0].location.shards[victim_idx];
    let victim_off = stripes[0].shard_disk_offsets[victim_idx].unwrap() + 64;
    flip_shard_bit(
        local.as_ref(),
        ReplicaId(victim.replica),
        slab_id,
        victim.index,
        victim_off,
    )?;
    *tx.unavailable_replica.lock() = Some(ReplicaId(
        stripes[0].location.shards[unavailable_idx].replica,
    ));
    *tx.unhealthy_hint_replica.lock() = Some(ReplicaId(
        stripes[0].location.shards[hint_skipped_idx].replica,
    ));
    tx.reset_counts();

    let scrubber = BitRotScrubber::new(pool.raw_store())?;
    let report = scrubber.scrub_tier2_stripes(&fabric, || true)?;
    assert_eq!(report.shards_checked, 6);
    assert_eq!(report.corruptions_detected, 1);
    assert_eq!(report.corruptions_repaired, 1);
    assert_eq!(tx.repair_count(victim_idx as u8), 1);

    // Verified shards (0, 2, 3), failed peer (4), and hint-skipped peer (5) are each read once;
    // corrupt victim (1) is read twice (probe + independent readback).
    for idx in 0..6usize {
        let expected_reads = if idx == victim_idx { 2 } else { 1 };
        assert_eq!(
            tx.read_count(idx as u8),
            expected_reads,
            "unexpected read count for shard {idx}"
        );
    }

    *tx.unavailable_replica.lock() = None;
    *tx.unhealthy_hint_replica.lock() = None;
    assert_eq!(
        fabric.get_extent_bypass_cache(&ptr)?.as_ref(),
        payload.as_slice()
    );
    Ok(())
}
