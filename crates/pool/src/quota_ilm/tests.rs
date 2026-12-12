use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

#[test]
fn quota_enforcer_tracks_usage_decisions_and_token_buckets() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::bucket("analytics");
    enforcer.set_rule(
        scope.clone(),
        QuotaRule {
            soft_bytes: Some(1_000),
            hard_bytes: Some(1_200),
            max_iops: Some(2),
            max_bandwidth_bps: Some(1_000),
            warn_at_pct: 80,
        },
        0,
    )?;

    assert_eq!(
        enforcer.check_capacity(&scope, 500, 500)?,
        QuotaDecision::Allow
    );
    enforcer.apply_usage_delta(&scope, 800, 600)?;
    assert_eq!(
        enforcer.check_capacity(&scope, 50, 50)?,
        QuotaDecision::WarnNearSoft
    );
    assert_eq!(
        enforcer.check_capacity(&scope, 401, 100)?,
        QuotaDecision::RejectHardLimit
    );
    assert_eq!(
        enforcer.check_capacity(&scope, 10, 601)?,
        QuotaDecision::RejectHardLimit
    );

    let (a1, a2, a3) = (
        enforcer.admit_write(&scope, 10, 10, 400, 0)?,
        enforcer.admit_write(&scope, 10, 10, 400, 0)?,
        enforcer.admit_write(&scope, 10, 10, 100, 0)?,
    );
    assert!(
        a1.is_allowed()
            && a2.is_allowed()
            && !a3.is_allowed()
            && matches!(a3.iops_limit, RateLimitDecision::Throttled { .. })
    );
    assert!(enforcer.admit_write(&scope, 10, 10, 500, 500)?.is_allowed());
    Ok(())
}

#[test]
fn quota_enforcer_sync_rules_headroom_and_removal_preserve_counters() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    assert!(!enforcer.has_rules());

    let s_bucket = QuotaScope::bucket("analytics");
    let s_tenant = QuotaScope::tenant("acme");
    let rule_1k = QuotaRule {
        soft_bytes: Some(600),
        hard_bytes: Some(1_000),
        max_iops: Some(2),
        max_bandwidth_bps: None,
        warn_at_pct: 80,
    };
    enforcer.sync_rules(
        &[(s_bucket.clone(), rule_1k), (s_tenant.clone(), rule_1k)],
        0,
    )?;
    assert!(enforcer.has_rules() && enforcer.has_scope(&s_bucket) && enforcer.has_scope(&s_tenant));

    enforcer.apply_usage_delta(&s_bucket, 700, 700)?;
    assert!(
        enforcer
            .try_reserve(std::slice::from_ref(&s_bucket), 301)
            .is_none()
    );
    let held = enforcer.try_reserve(std::slice::from_ref(&s_bucket), 300);
    assert_eq!(enforcer.reserved_bytes(&s_bucket), 300);
    drop(held);

    // Exhaust IOPS tokens on s_bucket; syncing the same max_iops must NOT reset the bucket.
    assert!(enforcer.admit_write(&s_bucket, 0, 0, 0, 0)?.is_allowed());
    assert!(enforcer.admit_write(&s_bucket, 0, 0, 0, 0)?.is_allowed());
    assert!(!enforcer.admit_write(&s_bucket, 0, 0, 0, 0)?.is_allowed());

    // Invalid rule snapshot must fail closed without mutating existing rules or counters.
    let bad = QuotaRule {
        soft_bytes: Some(2_000),
        hard_bytes: Some(1_000),
        max_iops: None,
        max_bandwidth_bps: None,
        warn_at_pct: 80,
    };
    assert!(enforcer.sync_rules(&[(s_bucket.clone(), bad)], 10).is_err());
    assert_eq!(enforcer.usage(&s_bucket)?.logical_bytes, 700);
    assert!(enforcer.has_scope(&s_tenant));

    // Raise hard_bytes on s_bucket and lift s_tenant completely.
    let raised = QuotaRule {
        hard_bytes: Some(2_000),
        ..rule_1k
    };
    enforcer.sync_rules(&[(s_bucket.clone(), raised)], 0)?;
    assert_eq!(enforcer.usage(&s_bucket)?.logical_bytes, 700);
    assert!(
        enforcer
            .try_reserve(std::slice::from_ref(&s_bucket), 1_301)
            .is_none()
    );
    assert!(
        enforcer
            .try_reserve(std::slice::from_ref(&s_bucket), 1_300)
            .is_some()
    );
    assert_eq!(enforcer.reserved_bytes(&s_bucket), 0);
    assert!(!enforcer.has_scope(&s_tenant));
    // Unchanged max_iops token bucket stays depleted at t=0 until time advances.
    assert!(!enforcer.admit_write(&s_bucket, 0, 0, 0, 0)?.is_allowed());
    assert!(
        enforcer
            .admit_write(&s_bucket, 0, 0, 0, 1_000)?
            .is_allowed()
    );

    // Seed explicit usage & remove rule.
    assert!(enforcer.set_usage(&s_bucket, 400, 400));
    assert_eq!(enforcer.usage(&s_bucket)?.logical_bytes, 400);
    assert!(enforcer.remove_rule(&s_bucket));
    assert!(!enforcer.has_rules());
    assert!(
        enforcer
            .settle_usage_delta(&s_bucket, 10, 10, &mut QuotaReservation::default())
            .is_none()
    );
    Ok(())
}

#[test]
fn ilm_evaluator_skips_internal_prefixes_and_orders_deterministically() {
    let rules = vec![
        IlmRule {
            id: "r-cold".into(),
            prefix: "".into(),
            action: IlmAction::TransitionCold { after_days: 7 },
            enabled: true,
        },
        IlmRule {
            id: "r-expire".into(),
            prefix: "logs/".into(),
            action: IlmAction::Expire { after_days: 30 },
            enabled: true,
        },
        IlmRule {
            id: "r-disabled".into(),
            prefix: "keep/".into(),
            action: IlmAction::Expire { after_days: 1 },
            enabled: false,
        },
    ];
    let obj = |key: &str, created_at_ms, size_bytes, storage_class| IlmObject {
        dataset_id: 1,
        key: key.into(),
        created_at_ms,
        size_bytes,
        storage_class,
    };
    let objects = vec![
        obj("\u{0082}ops/1m/foo", 0, 100, IlmStorageClass::Hot),
        obj("_gamja_ops/rollups/1", 0, 100, IlmStorageClass::Hot),
        obj("bucket/_gamja_ops/internal", 0, 100, IlmStorageClass::Hot),
        obj("logs/app.log", 0, 500, IlmStorageClass::Hot),
        obj(
            "data/archive.tar",
            30 * MS_PER_DAY,
            900,
            IlmStorageClass::Hot,
        ),
        obj("keep/pinned.bin", 0, 200, IlmStorageClass::Cold),
    ];

    let plan = IlmEvaluator::evaluate(&rules, &objects, 40 * MS_PER_DAY);
    assert!(
        is_internal_system_key(b"\x82ops/1m/foo")
            && is_internal_system_key(b"\x82tbl/1")
            && !is_internal_system_key(b"logs/app.log")
    );
    assert_eq!(
        (
            plan.skipped_internal,
            plan.to_expire.len(),
            plan.to_cold.len()
        ),
        (3, 1, 1)
    );
    assert_eq!(
        (plan.to_expire[0].key.as_str(), plan.to_cold[0].key.as_str()),
        ("logs/app.log", "data/archive.tar")
    );
}

#[test]
fn quota_and_ilm_operate_natively_over_microstore_router_and_shard_stores() -> Result<()> {
    use crate::{
        DiskSpec, MicroStoreConfig, MicroStoreRouter, PrimaryMicroStoreSpec, approval::Owner,
    };
    use std::sync::Arc;

    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::volume("vol-1");
    enforcer.set_rule(
        scope.clone(),
        QuotaRule {
            soft_bytes: Some(10_000),
            hard_bytes: Some(20_000),
            max_iops: Some(100),
            max_bandwidth_bps: None,
            warn_at_pct: 80,
        },
        0,
    )?;

    let rules = vec![IlmRule {
        id: "r1".into(),
        prefix: "logs/".into(),
        action: IlmAction::Expire { after_days: 1 },
        enabled: true,
    }];
    let objects = vec![IlmObject {
        dataset_id: 1,
        key: "logs/old.txt".into(),
        created_at_ms: 0,
        size_bytes: 128,
        storage_class: IlmStorageClass::Hot,
    }];

    // Build a 2-disk MicroStoreRouter and verify multi-shard capacity aggregation,
    // healthy write admission, ILM evaluation, and fail-closed behavior while draining.
    let dir = tempfile::tempdir()?;
    let img0 = dir.path().join("shard-0.img");
    let img1 = dir.path().join("shard-1.img");
    drop(crate::Pool::create_image(
        &img0,
        64 << 20,
        volume::Limits::default(),
    )?);
    let owner0 = Arc::new(Owner::open_for_serving(&[img0], volume::Limits::default())?);
    let router = MicroStoreRouter::open_with_primary_and_fabric(PrimaryMicroStoreSpec {
        config: MicroStoreConfig::default(),
        primary_owner: Arc::clone(&owner0),
        primary_disk_id: "disk-0".into(),
        primary_media_class: placement::MediaClass::Nvme,
        extra_disks: vec![DiskSpec {
            disk_id: "disk-1".into(),
            control_path: img1,
            devices: Vec::new(),
            media_class: placement::MediaClass::Nvme,
            shards_override: Some(1),
        }],
        image_capacity: 64 << 20,
        fabric: None,
        branch_frame_format: contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    })?;

    let shard0_cap = QuotaEnforcer::storage_capacity(&router.primary_shard().store)?.1;
    let (_, total_cap) = QuotaEnforcer::router_capacity(&router)?;
    assert!(shard0_cap > 0);
    assert_eq!(total_cap, shard0_cap * 2);

    let shard0 = router.primary_shard();
    assert!(
        enforcer
            .admit_write_for_store(&shard0.store, &scope, 512, 512, 512, 10)?
            .is_allowed()
    );
    assert_eq!(
        IlmEvaluator::evaluate_for_store(&shard0.store, &rules, &objects, 10 * MS_PER_DAY)?
            .to_expire
            .len(),
        1
    );

    // Draining a shard store fails closed for quota admission and skips ILM planning.
    shard0.store.drain(std::time::Duration::from_secs(5))?;
    assert!(matches!(
        enforcer.admit_write_for_store(&shard0.store, &scope, 512, 512, 512, 10),
        Err(model::Error::ResourceExhausted(_))
    ));
    assert!(
        IlmEvaluator::evaluate_for_store(&shard0.store, &rules, &objects, 10 * MS_PER_DAY)?
            .to_expire
            .is_empty()
    );
    Ok(())
}

fn hard_rule(hard: u64) -> QuotaRule {
    QuotaRule {
        soft_bytes: None,
        hard_bytes: Some(hard),
        max_iops: None,
        max_bandwidth_bps: None,
        warn_at_pct: 80,
    }
}

#[test]
fn quota_reservations_never_over_admit_concurrent_writers_at_the_hard_cap() -> Result<()> {
    const WRITERS: usize = 16;
    const ROUNDS: usize = 64;
    const CHUNK: u64 = 100;
    const HARD: u64 = 1_000;
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::bucket("contended");
    enforcer.set_rule(scope.clone(), hard_rule(HARD), 0)?;
    let barrier = std::sync::Barrier::new(WRITERS);
    let admitted = AtomicU64::new(0);
    std::thread::scope(|s| {
        for _ in 0..WRITERS {
            s.spawn(|| {
                barrier.wait();
                for _ in 0..ROUNDS {
                    // Streaming writers open at zero bytes and grow; admission and settlement
                    // share the scope ledger lock, so no growth can pass against a committed
                    // value another writer has already settled past.
                    let mut held = enforcer
                        .try_reserve(std::slice::from_ref(&scope), 0)
                        .unwrap();
                    if !enforcer.try_grow(&mut held, std::slice::from_ref(&scope), CHUNK) {
                        continue;
                    }
                    let (usage, _) = enforcer
                        .settle_usage_delta(&scope, 100, 100, &mut held)
                        .unwrap();
                    assert!(usage.logical_bytes <= HARD);
                    admitted.fetch_add(CHUNK, Ordering::Relaxed);
                    drop(held);
                }
            });
        }
    });
    assert_eq!(admitted.load(Ordering::Relaxed), HARD);
    assert_eq!(enforcer.usage(&scope)?.logical_bytes, HARD);
    assert_eq!(enforcer.reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn quota_reservation_is_all_or_nothing_across_scopes_and_released_on_abort() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let bucket = QuotaScope::bucket("b");
    let tenant = QuotaScope::tenant("t");
    enforcer.set_rule(bucket.clone(), hard_rule(1_000), 0)?;
    enforcer.set_rule(tenant.clone(), hard_rule(300), 0)?;
    let scopes = [bucket.clone(), tenant.clone()];

    // Exact boundary admits; one byte more is rejected without leaving a partial hold.
    let first = enforcer
        .try_reserve(&scopes, 300)
        .ok_or(model::Error::NotFound)?;
    assert_eq!(first.bytes(), 300);
    assert!(enforcer.try_reserve(&scopes, 1).is_none());
    assert_eq!(enforcer.reserved_bytes(&bucket), 300);
    assert_eq!(
        enforcer.check_capacity(&tenant, 1, 1)?,
        QuotaDecision::RejectHardLimit
    );

    // A publish failure drops the reservation and returns every held byte.
    drop(first);
    assert_eq!(enforcer.reserved_bytes(&bucket), 0);
    assert_eq!(enforcer.reserved_bytes(&tenant), 0);

    // Incremental growth (streaming) is all-or-nothing and capped by the strictest scope.
    let mut streaming = enforcer
        .try_reserve(&scopes, 0)
        .ok_or(model::Error::NotFound)?;
    assert!(enforcer.try_grow(&mut streaming, &scopes, 200));
    assert!(!enforcer.try_grow(&mut streaming, &scopes, 301));
    assert_eq!(streaming.bytes(), 200);
    assert_eq!(enforcer.reserved_bytes(&bucket), 200);
    assert_eq!(enforcer.reserved_bytes(&tenant), 200);
    assert!(enforcer.try_grow(&mut streaming, &scopes, 300));
    drop(streaming);
    assert_eq!(enforcer.reserved_bytes(&tenant), 0);
    Ok(())
}

#[test]
fn quota_reservations_survive_rule_refresh_and_scope_removal() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::volume("v");
    enforcer.sync_rules(&[(scope.clone(), hard_rule(500))], 0)?;
    let held = enforcer
        .try_reserve(std::slice::from_ref(&scope), 400)
        .ok_or(model::Error::NotFound)?;

    // A policy refresh keeps outstanding reservations visible to new admissions.
    enforcer.sync_rules(&[(scope.clone(), hard_rule(600))], 0)?;
    enforcer.set_rule(scope.clone(), hard_rule(600), 0)?;
    assert_eq!(enforcer.reserved_bytes(&scope), 400);
    assert!(
        enforcer
            .try_reserve(std::slice::from_ref(&scope), 201)
            .is_none()
    );
    drop(held);
    assert_eq!(enforcer.reserved_bytes(&scope), 0);

    // A reservation outliving its scope's removal releases into the retired counter only.
    let orphan = enforcer
        .try_reserve(std::slice::from_ref(&scope), 100)
        .ok_or(model::Error::NotFound)?;
    enforcer.sync_rules(&[], 0)?;
    enforcer.sync_rules(&[(scope.clone(), hard_rule(600))], 0)?;
    assert_eq!(enforcer.reserved_bytes(&scope), 0);
    drop(orphan);
    assert_eq!(enforcer.reserved_bytes(&scope), 0);
    assert!(
        enforcer
            .try_reserve(std::slice::from_ref(&scope), 600)
            .is_some()
    );
    Ok(())
}

#[test]
fn held_reservation_gates_hard_cap_but_not_soft_warning_on_committed_usage() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::tenant("analytics");
    let rule = QuotaRule {
        soft_bytes: Some(500),
        hard_bytes: Some(1_000),
        max_iops: None,
        max_bandwidth_bps: None,
        warn_at_pct: 80,
    };
    enforcer.set_rule(scope.clone(), rule, 0)?;

    // A writer records its committed delta while its own reservation is still held: the soft
    // warning must see committed usage (300 < 400) instead of counting those bytes twice.
    let held = enforcer
        .try_reserve(std::slice::from_ref(&scope), 300)
        .ok_or(model::Error::NotFound)?;
    enforcer.apply_usage_delta(&scope, 300, 300)?;
    assert_eq!(enforcer.check_capacity(&scope, 0, 0)?, QuotaDecision::Allow);

    // Outstanding reservations still count against the hard cap (300 + 300 + 401 > 1_000).
    assert_eq!(
        enforcer.check_capacity(&scope, 401, 401)?,
        QuotaDecision::RejectHardLimit
    );
    assert_eq!(
        enforcer.check_capacity(&scope, 100, 100)?,
        QuotaDecision::WarnNearSoft
    );
    drop(held);
    assert_eq!(
        enforcer.check_capacity(&scope, 401, 401)?,
        QuotaDecision::WarnNearSoft
    );
    Ok(())
}

#[test]
fn reservation_admission_is_serialized_with_usage_settlement() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::bucket("settle");
    let scopes = std::slice::from_ref(&scope);
    enforcer.set_rule(scope.clone(), hard_rule(1_000), 0)?;

    // Writer A opens a streaming write with nothing committed and nothing reserved.
    let mut a = enforcer
        .try_reserve(scopes, 0)
        .ok_or(model::Error::NotFound)?;
    // Writer B reserves, publishes, and settles 600 bytes before A grows: the pending counter is
    // back at zero, but the settlement committed the bytes in the same critical section.
    let mut b = enforcer
        .try_reserve(scopes, 600)
        .ok_or(model::Error::NotFound)?;
    let (usage, decision) = enforcer
        .settle_usage_delta(&scope, 600, 600, &mut b)
        .ok_or(model::Error::NotFound)?;
    assert_eq!((usage.logical_bytes, decision), (600, QuotaDecision::Allow));
    assert_eq!(enforcer.reserved_bytes(&scope), 0);
    drop(b);
    assert_eq!(enforcer.reserved_bytes(&scope), 0);

    // A's growth is admitted against the settled usage, never a stale committed snapshot.
    assert!(!enforcer.try_grow(&mut a, scopes, 600));
    assert_eq!((a.bytes(), enforcer.reserved_bytes(&scope)), (0, 0));
    assert!(enforcer.try_grow(&mut a, scopes, 400));
    let (usage, _) = enforcer
        .settle_usage_delta(&scope, 400, 400, &mut a)
        .ok_or(model::Error::NotFound)?;
    assert_eq!(usage.logical_bytes, 1_000);
    drop(a);
    assert_eq!(enforcer.reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn try_grow_revalidates_held_bytes_against_lowered_cap_and_recreated_scope() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::bucket("refresh");
    let scopes = std::slice::from_ref(&scope);
    enforcer.sync_rules(&[(scope.clone(), hard_rule(1_000))], 0)?;
    let mut staged = enforcer
        .try_reserve(scopes, 600)
        .ok_or(model::Error::NotFound)?;

    // The cap drops below the already-held bytes: revalidation without growth fails closed and
    // leaves the hold untouched, while a hold that fits the new cap is accepted.
    enforcer.sync_rules(&[(scope.clone(), hard_rule(500))], 0)?;
    assert!(!enforcer.try_grow(&mut staged, scopes, 600));
    assert_eq!(
        (staged.bytes(), enforcer.reserved_bytes(&scope)),
        (600, 600)
    );
    assert!(enforcer.try_grow(&mut staged, scopes, 500));
    assert_eq!(enforcer.reserved_bytes(&scope), 500);

    // The rule is removed and reinstalled: the new counter was never charged by the old hold,
    // so revalidation charges it and sees the new writer's bytes.
    enforcer.sync_rules(&[], 0)?;
    enforcer.sync_rules(&[(scope.clone(), hard_rule(1_000))], 0)?;
    let other = enforcer
        .try_reserve(scopes, 500)
        .ok_or(model::Error::NotFound)?;
    assert!(!enforcer.try_grow(&mut staged, scopes, 600));
    assert_eq!(enforcer.reserved_bytes(&scope), 500);
    assert!(enforcer.try_grow(&mut staged, scopes, 500));
    assert_eq!(enforcer.reserved_bytes(&scope), 1_000);
    drop(other);
    drop(staged);
    assert_eq!(enforcer.reserved_bytes(&scope), 0);
    Ok(())
}

#[test]
fn settled_soft_warning_ignores_other_writers_pending_holds() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scope = QuotaScope::tenant("soft");
    let scopes = std::slice::from_ref(&scope);
    // Warning threshold: 80% of 500 = 400 bytes.
    let rule = QuotaRule {
        soft_bytes: Some(500),
        hard_bytes: Some(1_000),
        max_iops: None,
        max_bandwidth_bps: None,
        warn_at_pct: 80,
    };
    enforcer.set_rule(scope.clone(), rule, 0)?;

    // A separate 300-byte write is pending while a 200-byte write settles: 200 committed bytes
    // stay below the threshold, so no warning is raised. The pending write then aborts.
    let pending = enforcer
        .try_reserve(scopes, 300)
        .ok_or(model::Error::NotFound)?;
    let mut write = enforcer
        .try_reserve(scopes, 200)
        .ok_or(model::Error::NotFound)?;
    let (_, decision) = enforcer
        .settle_usage_delta(&scope, 200, 200, &mut write)
        .ok_or(model::Error::NotFound)?;
    assert_eq!(decision, QuotaDecision::Allow);
    drop(pending);

    // Only this write's own committed growth crosses the threshold.
    let mut write = enforcer
        .try_reserve(scopes, 200)
        .ok_or(model::Error::NotFound)?;
    let (usage, decision) = enforcer
        .settle_usage_delta(&scope, 200, 200, &mut write)
        .ok_or(model::Error::NotFound)?;
    assert_eq!(
        (usage.logical_bytes, decision),
        (400, QuotaDecision::WarnNearSoft)
    );
    Ok(())
}

#[test]
fn failed_multiscope_shrink_never_admits_a_competing_hold() -> Result<()> {
    let enforcer = QuotaEnforcer::new();
    let scopes: Vec<_> = (0..32).map(|i| QuotaScope::bucket(i.to_string())).collect();
    for scope in &scopes {
        enforcer.set_rule(scope.clone(), hard_rule(100), 0)?;
    }
    let mut hold = enforcer.try_reserve(&scopes, 100).unwrap();
    enforcer.set_rule(scopes.last().unwrap().clone(), hard_rule(40), 0)?;
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            start.wait();
            for _ in 0..2048 {
                assert!(enforcer.try_reserve(&scopes[..1], 1).is_none());
            }
        });
        start.wait();
        for _ in 0..128 {
            assert!(!enforcer.try_grow(&mut hold, &scopes, 50));
        }
    });
    assert_eq!(hold.bytes(), 100);
    for scope in &scopes {
        assert_eq!(enforcer.reserved_bytes(scope), 100);
    }
    Ok(())
}
