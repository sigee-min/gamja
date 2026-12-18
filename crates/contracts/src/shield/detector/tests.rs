use super::*;
use std::{sync::Barrier, thread};

#[test]
fn concurrent_policy_updates_and_waitfree_exempt_reads_stay_consistent() {
    let initial = ShieldPolicy {
        exempt_principals: vec!["svc:initial".into()],
        ..Default::default()
    };
    let detector = Arc::new(ShieldDetector::new(initial).unwrap());
    let barrier = Barrier::new(5);

    thread::scope(|scope| {
        let writer_det = Arc::clone(&detector);
        let b = &barrier;
        scope.spawn(move || {
            b.wait();
            for step in 0..64u64 {
                let next = ShieldPolicy {
                    enabled: step % 2 == 0,
                    window_secs: 30 + (step % 10),
                    exempt_principals: if step % 3 == 0 {
                        vec!["svc:alpha".into()]
                    } else {
                        vec!["svc:beta".into()]
                    },
                    ..Default::default()
                };
                writer_det.update_policy(next).unwrap();
            }
        });

        for _ in 0..4 {
            let reader_det = Arc::clone(&detector);
            let b = &barrier;
            scope.spawn(move || {
                b.wait();
                for _ in 0..256 {
                    let snap = reader_det.policy();
                    assert!(snap.window_secs >= 30 && snap.window_secs < 40);
                    let _ = reader_det.is_exempt("svc:alpha", "bkt");
                    let _ = reader_det.is_exempt("svc:beta", "bkt");
                    assert!(!reader_det.is_exempt("user:never", "bkt"));
                }
            });
        }
    });
}

#[test]
fn in_flight_observation_retains_one_compiled_revision() {
    let principal = "user:sample";
    let bucket = "records";
    let old = ShieldPolicy {
        compression_ratio_floor: 0.75,
        auto_quarantine_principal: false,
        ..test_policy(2, 200, 10)
    };
    let detector = ShieldDetector::new(old.clone()).unwrap();

    let mut first = write_obs(principal, bucket, "sample.bin", 100, true, 10_000);
    first.compressed_bytes = 75;
    assert!(detector.record_write(first).is_none());
    detector.record_delete(principal, bucket, "sample.bin", 10_001);

    // Hold the entry snapshot while another thread publishes a revision with different
    // thresholds, exemptions, window and enforcement. Evaluation must finish on the old view.
    let captured = detector.policy.load();
    let next = ShieldPolicy {
        enabled: false,
        compression_ratio_floor: 1.0,
        min_burst_ops: 3,
        min_burst_bytes: 201,
        window_secs: 1,
        auto_quarantine_principal: true,
        exempt_principals: vec![principal.into()],
        exempt_buckets: vec![bucket.into()],
        ..old.clone()
    };
    thread::scope(|scope| {
        scope
            .spawn(|| detector.update_policy(next.clone()).unwrap())
            .join()
            .unwrap();
    });
    assert_eq!(detector.policy(), next);
    assert!(!detector.is_enabled());
    assert!(detector.is_exempt(principal, "other"));
    assert!(detector.is_exempt("user:other", bucket));

    // The retained 10-second window still contains the initial sample at its last millisecond.
    // Both the per-write and aggregate ratio are exactly at the old floor, and the count and
    // byte totals exactly meet the old thresholds.
    detector.record_delete_with_policy(principal, bucket, 19_998, &captured);
    let mut last = write_obs(principal, bucket, "sample.bin", 100, true, 19_999);
    last.compressed_bytes = 75;
    let alert = detector.record_write_with_policy(last, &captured).unwrap();
    assert!(Arc::ptr_eq(&alert.policy, &captured));
    assert_eq!(alert.payload.window_secs, old.window_secs);
    assert_eq!(alert.payload.burst_ops, 2);
    assert_eq!(alert.payload.burst_bytes, 200);
    assert_eq!(alert.payload.observed_ratio_pct, 75);
    assert_eq!(alert.payload.delete_ops, 2);
    assert!(!alert.auto_quarantine_principal());

    // Newly started observations and window queries see the new revision.
    assert_eq!(
        detector.observed_window_totals(principal, bucket, 19_999),
        None
    );
    detector.record_delete("user:new", "new", "sample.bin", 20_000);
    assert!(
        detector
            .record_write(write_obs(
                "user:new",
                "new",
                "sample.bin",
                1000,
                true,
                20_000
            ))
            .is_none()
    );
    assert_eq!(detector.active_slot_count(), 1);
    assert_eq!(detector.suspected_alerts_total(), 1);
}

#[test]
fn rejected_policy_update_leaves_the_published_revision_unchanged() {
    let detector = ShieldDetector::new(test_policy(2, 200, 10)).unwrap();
    let captured = detector.policy.load();
    let invalid = ShieldPolicy {
        enabled: false,
        window_secs: 0,
        ..detector.policy()
    };
    assert!(detector.update_policy(invalid).is_err());
    assert!(Arc::ptr_eq(&captured, &detector.policy.load()));
    assert!(detector.is_enabled());
}

#[test]
fn slot_write_event_lookup_mode_and_counter_updates() {
    let create_ext = SlotWriteEvent {
        raw_bytes: 4096,
        clamped_compressed_bytes: 4000,
        mutation: WriteMutation::Create,
        extension: ExtensionMutation::RansomwareSuffix,
        ransom_note: RansomNoteMatch::None,
    };
    assert_eq!(
        create_ext.lookup_mode(),
        SlotLookupMode::RequirePriorDestructiveActivity
    );

    let overwrite = SlotWriteEvent {
        raw_bytes: 2048,
        clamped_compressed_bytes: 2048,
        mutation: WriteMutation::OverwriteOrDelete,
        extension: ExtensionMutation::None,
        ransom_note: RansomNoteMatch::None,
    };
    assert_eq!(overwrite.lookup_mode(), SlotLookupMode::LocateOrClaim);

    let ransom_note = SlotWriteEvent {
        raw_bytes: 512,
        clamped_compressed_bytes: 256,
        mutation: WriteMutation::Create,
        extension: ExtensionMutation::RansomwareSuffix,
        ransom_note: RansomNoteMatch::Detected,
    };
    assert_eq!(ransom_note.lookup_mode(), SlotLookupMode::LocateOrClaim);

    let mut slot = SlotState::empty();
    let t1 = record_slot_write(&mut slot, overwrite);
    assert_eq!(
        t1,
        SlotWriteTotals {
            ops: 1,
            total_raw_bytes: 2048,
            total_compressed_bytes: 2048,
        }
    );
    assert_eq!(
        read_slot_signals(&slot).alert_severity(),
        AlertSeverity::Suspected
    );

    let t2 = record_slot_write(&mut slot, create_ext);
    assert_eq!(
        t2,
        SlotWriteTotals {
            ops: 2,
            total_raw_bytes: 6144,
            total_compressed_bytes: 6048,
        }
    );
    let signals = read_slot_signals(&slot);
    assert_eq!(signals.overwrite_ops, 1);
    assert_eq!(signals.extension_mutated_ops, 1);
    assert!(!signals.ransom_note_detected);
    assert_eq!(signals.alert_severity(), AlertSeverity::Definite);

    let _ = record_slot_write(&mut slot, ransom_note);
    let final_signals = read_slot_signals(&slot);
    assert!(final_signals.ransom_note_detected);
    assert_eq!(final_signals.extension_mutated_ops, 2);
}

#[test]
fn alert_claim_allows_in_window_escalation_from_suspected_to_definite() {
    let mut slot = SlotState::empty();
    assert!(try_claim_alert_window(
        &mut slot,
        AlertClaimRequest {
            now_ms: 1_000,
            window_ms: 10_000,
            severity: AlertSeverity::Suspected,
        }
    ));
    assert!(!try_claim_alert_window(
        &mut slot,
        AlertClaimRequest {
            now_ms: 2_000,
            window_ms: 10_000,
            severity: AlertSeverity::Suspected,
        }
    ));
    assert!(try_claim_alert_window(
        &mut slot,
        AlertClaimRequest {
            now_ms: 3_000,
            window_ms: 10_000,
            severity: AlertSeverity::Definite,
        }
    ));
    assert!(!try_claim_alert_window(
        &mut slot,
        AlertClaimRequest {
            now_ms: 4_000,
            window_ms: 10_000,
            severity: AlertSeverity::Definite,
        }
    ));
}

fn colliding_principals(target_bucket: usize, bucket: &str, count: usize) -> Vec<String> {
    let mut found = Vec::with_capacity(count);
    let mut candidate = 0u64;
    while found.len() < count {
        let principal = format!("user:collide-{candidate}");
        let tag = hash_principal_bucket(&principal, bucket);
        if slots::bucket_index(tag) == target_bucket {
            found.push(principal);
        }
        candidate += 1;
    }
    found
}

fn test_policy(min_burst_ops: u32, min_burst_bytes: u64, window_secs: u64) -> ShieldPolicy {
    ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops,
        min_burst_bytes,
        window_secs,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: Vec::new(),
    }
}

fn write_obs<'a>(
    principal: &'a str,
    bucket: &'a str,
    key: &'a str,
    raw_bytes: u64,
    is_overwrite_or_delete: bool,
    now_ms: u64,
) -> WriteObservation<'a> {
    WriteObservation {
        principal,
        bucket,
        key,
        magic: b"\xa7\x41\x99\x03",
        raw_bytes,
        compressed_bytes: raw_bytes,
        is_overwrite_or_delete,
        now_ms,
    }
}

#[test]
fn controlled_saturation_has_zero_cross_identity_contributions_and_reclaims_after_expiry() {
    let bucket = "finance";
    let chunk_bytes = 64 * 1024;
    let detector = ShieldDetector::new(test_policy(5, 5 * chunk_bytes, 10)).unwrap();
    let principals = colliding_principals(0, bucket, slots::PROBE_LEN + 2);

    // Fill all PROBE_LEN slots sharing base index 0 with 4 active identities, each 1 op shy of alerting.
    for p in &principals[..slots::PROBE_LEN] {
        for i in 0..4u64 {
            assert!(
                detector
                    .record_write(write_obs(
                        p,
                        bucket,
                        &format!("docs/file-{i}.dat"),
                        chunk_bytes,
                        true,
                        10_000 + i,
                    ))
                    .is_none()
            );
        }
    }
    assert_eq!(detector.active_slot_count(), slots::PROBE_LEN);
    assert_eq!(detector.suspected_alerts_total(), 0);
    assert_eq!(detector.unavailable_slot_observations_total(), 0);

    // Saturated identities mapping to the same probe window must not alias active slots or alert.
    let sat_a = &principals[slots::PROBE_LEN];
    for i in 0..10u64 {
        assert!(
            detector
                .record_write(write_obs(
                    sat_a,
                    bucket,
                    &format!("evil-{i}.locked"),
                    chunk_bytes,
                    true,
                    10_100 + i,
                ))
                .is_none()
        );
        detector.record_delete(sat_a, bucket, &format!("victim-{i}.pdf"), 10_200 + i);
    }
    assert!(
        detector
            .record_write(write_obs(
                sat_a,
                bucket,
                "README_DECRYPT.txt",
                chunk_bytes,
                false,
                10_300,
            ))
            .is_none()
    );

    let sat_b = &principals[slots::PROBE_LEN + 1];
    for i in 0..5u64 {
        assert!(
            detector
                .record_write(write_obs(
                    sat_b,
                    bucket,
                    &format!("other-{i}.locked"),
                    chunk_bytes,
                    true,
                    10_400 + i,
                ))
                .is_none()
        );
    }

    assert_eq!(detector.suspected_alerts_total(), 0);
    assert_eq!(detector.unavailable_slot_observations_total(), 26);

    // Each active owner's 5th write must reflect only its own observations (zero leakage from sat_a/sat_b).
    for p in &principals[..slots::PROBE_LEN] {
        let alert = detector
            .record_write(write_obs(
                p,
                bucket,
                "docs/final.dat",
                chunk_bytes,
                true,
                10_500,
            ))
            .expect("active identity should alert on its own 5th write");
        assert_eq!(alert.payload.principal_id, *p);
        assert_eq!(alert.payload.bucket, bucket);
        assert_eq!(alert.payload.burst_ops, 5);
        assert_eq!(alert.payload.burst_bytes, 5 * chunk_bytes);
        assert_eq!(alert.payload.overwrite_ops, 5);
        assert_eq!(alert.payload.delete_ops, 0);
        assert_eq!(alert.payload.extension_mutated_ops, 0);
        assert!(!alert.payload.ransom_note_detected);
    }

    // Once the active window expires, sat_a reclaims a stale slot with clean counters and no cooldown carryover.
    let mut reclaimed_alert = None;
    for i in 0..5u64 {
        let res = detector.record_write(write_obs(
            sat_a,
            bucket,
            &format!("fresh-{i}.dat"),
            chunk_bytes,
            true,
            25_000 + i,
        ));
        if i < 4 {
            assert!(
                res.is_none(),
                "reclaimed slot must start with zeroed counters"
            );
        } else {
            reclaimed_alert = res;
        }
    }
    let reclaimed = reclaimed_alert.expect("reclaimed slot must alert without stale cooldown");
    assert_eq!(reclaimed.payload.principal_id, *sat_a);
    assert_eq!(reclaimed.payload.burst_ops, 5);
    assert_eq!(reclaimed.payload.delete_ops, 0);
    assert_eq!(reclaimed.payload.extension_mutated_ops, 0);
    assert!(!reclaimed.payload.ransom_note_detected);
}

#[test]
fn concurrent_rollover_and_reclaim_produce_zero_cross_identity_contributions() {
    let bucket = "shared-bucket";
    let chunk_bytes = 1024;
    let detector = Arc::new(ShieldDetector::new(test_policy(4, 4 * chunk_bytes, 1)).unwrap());
    let principals = colliding_principals(17, bucket, slots::PROBE_LEN + 2);
    let epochs = 40u64;
    let barrier = Barrier::new(principals.len());

    thread::scope(|scope| {
        for (idx, principal) in principals.iter().enumerate() {
            let det = Arc::clone(&detector);
            let b = &barrier;
            let is_benign = idx >= slots::PROBE_LEN;
            scope.spawn(move || {
                for epoch in 0..epochs {
                    b.wait();
                    let base_ts = 10_000 + epoch * 1_500;
                    if is_benign {
                        // Strictly sub-threshold (2 < 4) plain overwrites; must never alert.
                        for i in 0..2u64 {
                            let alert = det.record_write(write_obs(
                                principal,
                                bucket,
                                &format!("benign-{epoch}-{i}.bin"),
                                chunk_bytes,
                                true,
                                base_ts + i,
                            ));
                            assert!(
                                alert.is_none(),
                                "benign sub-threshold identity {principal} received cross-identity alert: {alert:?}"
                            );
                        }
                    } else {
                        det.record_delete(
                            principal,
                            bucket,
                            &format!("orig-{epoch}.pdf"),
                            base_ts,
                        );
                        for i in 0..4u64 {
                            if let Some(alert) = det.record_write(write_obs(
                                principal,
                                bucket,
                                &format!("enc-{epoch}-{i}.locked"),
                                chunk_bytes,
                                true,
                                base_ts + 1 + i,
                            )) {
                                assert_eq!(alert.payload.principal_id, *principal);
                                assert_eq!(alert.payload.bucket, bucket);
                                assert!(
                                    alert.payload.burst_ops <= 5,
                                    "burst_ops {} exceeded single-window writes",
                                    alert.payload.burst_ops
                                );
                                assert!(
                                    alert.payload.delete_ops <= 1,
                                    "delete_ops {} leaked from another identity or window",
                                    alert.payload.delete_ops
                                );
                            }
                        }
                        if let Some(alert) = det.record_write(write_obs(
                            principal,
                            bucket,
                            "README_DECRYPT.txt",
                            chunk_bytes,
                            false,
                            base_ts + 10,
                        )) {
                            assert_eq!(alert.payload.principal_id, *principal);
                            assert!(alert.payload.burst_ops <= 5);
                            assert!(alert.payload.delete_ops <= 1);
                        }
                    }
                }
            });
        }
    });
}

