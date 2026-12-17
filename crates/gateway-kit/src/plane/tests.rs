use super::*;
use crate::{
    config::{
        MAX_CONTROL_PLANE_CONCURRENT, MAX_DATA_PLANE_CONCURRENT, MAX_PLANE_BURST,
        MAX_PLANE_CONCURRENCY_RETRY_AFTER_SECS, MAX_PLANE_RATE_LIMIT_RPS, MAX_PREAUTH_CONCURRENT,
        PlaneBudgetLimits, PlaneBudgetLimitsWire, PlaneIsolationLimits, PlaneIsolationLimitsWire,
    },
    lifecycle::start_gateway_metrics_with_extra,
};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
};
use transport::{AgentPool, AgentPoolConfig};

use model::time::ManualClock;

fn test_agent_pool() -> AgentPool {
    let now = pki::now_secs();
    let (mat, ca) = pki::CaAuthority::generate("gateway-kit-plane-test", now).expect("ca");
    let dns = ["localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let kp = pki::generate_keypair_and_pop(|_| b"pop".to_vec()).expect("kp");
    let signed = ca
        .sign_leaf(&pki::LeafCertSpec {
            serial: 1,
            role: pki::PeerRole::GatewayS3,
            node_id: "gw-plane-test",
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now,
            ttl_secs: 3600,
        })
        .expect("leaf");
    let cfg = AgentPoolConfig::mtls(
        mat.cert_pem.as_bytes(),
        signed.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )
    .expect("pool cfg");
    AgentPool::new(vec![], cfg).expect("agent pool")
}

fn test_limits(
    preauth: PlaneBudgetLimits,
    control: PlaneBudgetLimits,
    data: PlaneBudgetLimits,
    concurrency_retry_after_secs: u64,
) -> PlaneIsolationLimits {
    PlaneIsolationLimits {
        preauth,
        control,
        data,
        concurrency_retry_after_secs,
    }
}

#[test]
fn unclassified_defaults_to_data_never_control() {
    assert_eq!(PlaneClass::default_unclassified(), PlaneClass::Data);
    assert_eq!(PlaneClass::default(), PlaneClass::Data);
    assert_eq!(PlaneClass::Control.as_str(), "control");
    assert_eq!(PlaneClass::Data.as_str(), "data");
    assert_eq!(AdmissionPlane::PreAuth.as_str(), "preauth");
    assert_eq!(
        AdmissionPlane::from(PlaneClass::Control),
        AdmissionPlane::Control
    );
    assert_eq!(AdmissionPlane::from(PlaneClass::Data), AdmissionPlane::Data);
}

#[test]
fn exhausting_data_plane_never_starves_control_plane() {
    let clock = ManualClock::arc(10_000);
    let iso = PlaneIsolation::with_clock(
        test_limits(
            PlaneBudgetLimits {
                max_concurrent: 4,
                rate_limit_rps: 100,
                burst: 100,
            },
            PlaneBudgetLimits {
                max_concurrent: 2,
                rate_limit_rps: 10,
                burst: 2,
            },
            PlaneBudgetLimits {
                max_concurrent: 2,
                rate_limit_rps: 10,
                burst: 2,
            },
            3,
        ),
        clock.clone(),
    )
    .expect("valid limits");

    // Exhaust 100% of Data concurrency AND Data burst tokens.
    let d1 = iso.try_acquire_post_auth(PlaneClass::Data).expect("d1");
    let d2 = iso.try_acquire_post_auth(PlaneClass::Data).expect("d2");
    let err_conc = iso.try_acquire_post_auth(PlaneClass::Data).unwrap_err();
    assert_eq!(
        err_conc,
        PlaneRejection {
            plane: AdmissionPlane::Data,
            reason: RejectionReason::ConcurrencyLimit,
            retry_after_secs: 3,
        }
    );

    // Drop one Data permit to free concurrency, then hit Data rate limit.
    drop(d2);
    let err_rate = iso.try_acquire_post_auth(PlaneClass::Data).unwrap_err();
    assert_eq!(err_rate.plane, AdmissionPlane::Data);
    assert_eq!(err_rate.reason, RejectionReason::RateLimit);
    assert!(err_rate.retry_after_secs >= 1);

    // 100% of Control slots and tokens remain completely untouched.
    let c1 = iso.try_acquire_post_auth(PlaneClass::Control).expect("c1");
    let c2 = iso.try_acquire_post_auth(PlaneClass::Control).expect("c2");
    assert_eq!(c1.class(), PlaneClass::Control);
    assert_eq!(c2.class(), PlaneClass::Control);

    let snap = iso.snapshot();
    assert_eq!(snap.data.inflight, 1);
    assert_eq!(snap.data.admitted_total, 2);
    assert_eq!(snap.data.rejected_concurrency_total, 1);
    assert_eq!(snap.data.rejected_rate_limit_total, 1);
    assert_eq!(snap.control.inflight, 2);
    assert_eq!(snap.control.admitted_total, 2);
    assert_eq!(snap.control.rejected_concurrency_total, 0);
    assert_eq!(snap.control.rejected_rate_limit_total, 0);

    drop((d1, c1, c2));
    let final_snap = iso.snapshot();
    assert_eq!(final_snap.data.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
}

#[test]
fn exhausting_control_plane_never_starves_data_plane() {
    let clock = ManualClock::arc(20_000);
    let iso = PlaneIsolation::with_clock(
        test_limits(
            PlaneBudgetLimits {
                max_concurrent: 4,
                rate_limit_rps: 0,
                burst: 0,
            },
            PlaneBudgetLimits {
                max_concurrent: 2,
                rate_limit_rps: 5,
                burst: 2,
            },
            PlaneBudgetLimits {
                max_concurrent: 3,
                rate_limit_rps: 5,
                burst: 3,
            },
            2,
        ),
        clock.clone(),
    )
    .expect("valid limits");

    // Exhaust 100% of Control concurrency and tokens.
    let c1 = iso.try_acquire_post_auth(PlaneClass::Control).expect("c1");
    let c2 = iso.try_acquire_post_auth(PlaneClass::Control).expect("c2");
    assert_eq!(
        iso.try_acquire_post_auth(PlaneClass::Control)
            .unwrap_err()
            .reason,
        RejectionReason::ConcurrencyLimit
    );
    drop(c2);
    assert_eq!(
        iso.try_acquire_post_auth(PlaneClass::Control)
            .unwrap_err()
            .reason,
        RejectionReason::RateLimit
    );

    // 100% of Data slots and tokens remain available.
    let d1 = iso.try_acquire_post_auth(PlaneClass::Data).expect("d1");
    let d2 = iso.try_acquire_post_auth(PlaneClass::Data).expect("d2");
    let d3 = iso.try_acquire_post_auth(PlaneClass::Data).expect("d3");

    let snap = iso.snapshot();
    assert_eq!(snap.data.inflight, 3);
    assert_eq!(snap.data.admitted_total, 3);
    assert_eq!(snap.data.rejected_concurrency_total, 0);
    assert_eq!(snap.data.rejected_rate_limit_total, 0);

    drop((c1, d1, d2, d3));
    assert_eq!(iso.snapshot().control.inflight, 0);
    assert_eq!(iso.snapshot().data.inflight, 0);
}

#[test]
fn preauth_flood_isolated_from_control_and_data_and_releases_on_rate_limit() {
    let clock = ManualClock::arc(30_000);
    let iso = PlaneIsolation::with_clock(
        test_limits(
            PlaneBudgetLimits {
                max_concurrent: 2,
                rate_limit_rps: 2,
                burst: 2,
            },
            PlaneBudgetLimits {
                max_concurrent: 2,
                rate_limit_rps: 2,
                burst: 2,
            },
            PlaneBudgetLimits {
                max_concurrent: 2,
                rate_limit_rps: 2,
                burst: 2,
            },
            4,
        ),
        clock.clone(),
    )
    .expect("valid limits");

    // Exhaust PreAuth concurrency and burst.
    let p1 = iso.try_acquire_preauth().expect("p1");
    let p2 = iso.try_acquire_preauth().expect("p2");
    let err_conc = iso.try_acquire_preauth().unwrap_err();
    assert_eq!(
        err_conc,
        PlaneRejection {
            plane: AdmissionPlane::PreAuth,
            reason: RejectionReason::ConcurrencyLimit,
            retry_after_secs: 4,
        }
    );

    // Release both PreAuth permits; rate-limit bucket is now empty.
    drop((p1, p2));
    assert_eq!(iso.snapshot().preauth.inflight, 0);

    // Flood PreAuth when rate-limited: must fail closed and NOT leak concurrency slots.
    for _ in 0..5 {
        let err = iso.try_acquire_preauth().unwrap_err();
        assert_eq!(err.plane, AdmissionPlane::PreAuth);
        assert_eq!(err.reason, RejectionReason::RateLimit);
        assert!(err.retry_after_secs >= 1);
    }
    assert_eq!(iso.snapshot().preauth.inflight, 0);

    // Zero CP or DP slots or tokens were consumed by the PreAuth flood.
    let snap = iso.snapshot();
    assert_eq!(snap.control.admitted_total, 0);
    assert_eq!(snap.control.inflight, 0);
    assert_eq!(snap.data.admitted_total, 0);
    assert_eq!(snap.data.inflight, 0);

    // Advance deterministic clock so PreAuth refills and recovers.
    clock.advance_ms(1_000);
    let recovered = iso.try_acquire_preauth().expect("preauth refills after 1s");
    drop(recovered);
    assert_eq!(iso.snapshot().preauth.inflight, 0);
}

#[test]
fn handoff_releases_preauth_before_post_auth_zero_double_limiting() {
    let clock = ManualClock::arc(40_000);
    let iso = PlaneIsolation::with_clock(
        test_limits(
            PlaneBudgetLimits {
                max_concurrent: 1,
                rate_limit_rps: 0,
                burst: 0,
            },
            PlaneBudgetLimits {
                max_concurrent: 1,
                rate_limit_rps: 0,
                burst: 0,
            },
            PlaneBudgetLimits {
                max_concurrent: 1,
                rate_limit_rps: 0,
                burst: 0,
            },
            1,
        ),
        clock,
    )
    .expect("valid limits");

    // Acquire the ONLY preauth slot and hand off to Control.
    let pre1 = iso.try_acquire_preauth().expect("pre1");
    assert_eq!(iso.snapshot().preauth.inflight, 1);
    let ctrl1 = pre1.handoff(PlaneClass::Control).expect("handoff control");

    // PreAuth inflight MUST immediately drop to 0 while Control is active.
    let mid = iso.snapshot();
    assert_eq!(mid.preauth.inflight, 0);
    assert_eq!(mid.control.inflight, 1);

    // Because PreAuth was released on handoff, a second request can enter PreAuth
    // and hand off to Data while Control is still executing.
    let pre2 = iso.try_acquire_preauth().expect("pre2");
    let data1 = pre2.handoff(PlaneClass::Data).expect("handoff data");
    assert_eq!(iso.snapshot().preauth.inflight, 0);
    assert_eq!(iso.snapshot().control.inflight, 1);
    assert_eq!(iso.snapshot().data.inflight, 1);

    // Even when handoff fails (Control is full), PreAuth MUST already be released.
    let pre3 = iso.try_acquire_preauth().expect("pre3");
    let err = pre3.handoff(PlaneClass::Control).unwrap_err();
    assert_eq!(err.plane, AdmissionPlane::Control);
    assert_eq!(err.reason, RejectionReason::ConcurrencyLimit);
    assert_eq!(iso.snapshot().preauth.inflight, 0);

    drop((ctrl1, data1));
    let end = iso.snapshot();
    assert_eq!(end.preauth.inflight, 0);
    assert_eq!(end.control.inflight, 0);
    assert_eq!(end.data.inflight, 0);
}

#[tokio::test]
async fn cancelled_task_releases_permits_without_leak() {
    let iso = PlaneIsolation::new(PlaneIsolationLimits::default_for_max_active(8)).expect("valid");
    let pre_started = Arc::new(Notify::new());
    let data_started = Arc::new(Notify::new());

    let iso_a = Arc::clone(&iso);
    let n_a = Arc::clone(&pre_started);
    let task_pre = tokio::spawn(async move {
        let _permit = iso_a.try_acquire_preauth().expect("pre");
        n_a.notify_one();
        std::future::pending::<()>().await;
    });

    let iso_b = Arc::clone(&iso);
    let n_b = Arc::clone(&data_started);
    let task_data = tokio::spawn(async move {
        let pre = iso_b.try_acquire_preauth().expect("pre2");
        let _permit = pre.handoff(PlaneClass::Data).expect("data");
        n_b.notify_one();
        std::future::pending::<()>().await;
    });

    pre_started.notified().await;
    data_started.notified().await;
    assert_eq!(iso.snapshot().preauth.inflight, 1);
    assert_eq!(iso.snapshot().data.inflight, 1);

    task_pre.abort();
    task_data.abort();
    let _ = task_pre.await;
    let _ = task_data.await;

    let snap = iso.snapshot();
    assert_eq!(snap.preauth.inflight, 0);
    assert_eq!(snap.control.inflight, 0);
    assert_eq!(snap.data.inflight, 0);
}

#[tokio::test]
async fn drain_waits_for_active_permits_and_blocks_new_admissions() {
    let iso = PlaneIsolation::new(test_limits(
        PlaneBudgetLimits {
            max_concurrent: 2,
            rate_limit_rps: 0,
            burst: 0,
        },
        PlaneBudgetLimits {
            max_concurrent: 2,
            rate_limit_rps: 0,
            burst: 0,
        },
        PlaneBudgetLimits {
            max_concurrent: 2,
            rate_limit_rps: 0,
            burst: 0,
        },
        5,
    ))
    .expect("valid");

    let p_pre = iso.try_acquire_preauth().expect("pre");
    let p_ctrl = iso
        .try_acquire_post_auth(PlaneClass::Control)
        .expect("ctrl");
    let p_data = iso.try_acquire_post_auth(PlaneClass::Data).expect("data");

    let iso_drain = Arc::clone(&iso);
    let drain_task = tokio::spawn(async move {
        iso_drain.drain().await;
    });

    // Wait until draining flag flips; drain must NOT finish while permits are held.
    while !iso.is_draining() {
        tokio::task::yield_now().await;
    }
    assert!(!drain_task.is_finished());

    // New admissions fail closed immediately with configured retry-after.
    let err_pre = iso.try_acquire_preauth().unwrap_err();
    assert_eq!(err_pre.plane, AdmissionPlane::PreAuth);
    assert_eq!(err_pre.reason, RejectionReason::ConcurrencyLimit);
    assert_eq!(err_pre.retry_after_secs, 5);
    let err_ctrl = iso.try_acquire_post_auth(PlaneClass::Control).unwrap_err();
    assert_eq!(err_ctrl.plane, AdmissionPlane::Control);
    let err_data = iso.try_acquire_post_auth(PlaneClass::Data).unwrap_err();
    assert_eq!(err_data.plane, AdmissionPlane::Data);

    // Release active permits; drain must now complete cleanly.
    drop((p_pre, p_ctrl, p_data));
    tokio::time::timeout(Duration::from_secs(2), drain_task)
        .await
        .expect("drain completed")
        .expect("drain task did not panic");

    let snap = iso.snapshot();
    assert_eq!(snap.preauth.inflight, 0);
    assert_eq!(snap.control.inflight, 0);
    assert_eq!(snap.data.inflight, 0);

    // Subsequent drain() call is idempotent and returns immediately.
    tokio::time::timeout(Duration::from_secs(1), iso.drain())
        .await
        .expect("idempotent drain");
}

#[test]
fn drain_keeps_semaphore_sealed_against_delayed_acquire_after_guard() {
    let iso = PlaneIsolation::new(test_limits(
        PlaneBudgetLimits {
            max_concurrent: 2,
            rate_limit_rps: 0,
            burst: 0,
        },
        PlaneBudgetLimits {
            max_concurrent: 2,
            rate_limit_rps: 0,
            burst: 0,
        },
        PlaneBudgetLimits {
            max_concurrent: 2,
            rate_limit_rps: 0,
            burst: 0,
        },
        5,
    ))
    .expect("valid");

    // Hold one active in-flight permit so drain must wait for it before sealing.
    let in_flight = iso
        .try_acquire_post_auth(PlaneClass::Data)
        .expect("in-flight data permit");

    let passed_guard = Arc::new(Barrier::new(2));
    let before_close = Arc::new(Barrier::new(2));
    let attempt_done = Arc::new(Barrier::new(2));
    let after_drain = Arc::new(Barrier::new(2));

    // Thread simulating a request that passed `is_draining()` before drain
    // started, then paused right before calling `PlaneSlot::try_acquire`.
    let iso_req = Arc::clone(&iso);
    let passed_guard_req = Arc::clone(&passed_guard);
    let before_close_req = Arc::clone(&before_close);
    let attempt_done_req = Arc::clone(&attempt_done);
    let after_drain_req = Arc::clone(&after_drain);
    let delayed_request = std::thread::spawn(move || {
        let saw_not_draining = !iso_req.is_draining();
        passed_guard_req.wait();

        // Unblocked after `drain` acquires full capacity and right before `close()`.
        // Capture results without asserting before barrier completion so a regression
        // cannot panic early and leave `drain_thread` stuck at `attempt_done`.
        before_close_req.wait();
        let before_close_result = iso_req
            .data
            .try_acquire(iso_req.limits.concurrency_retry_after_secs)
            .map(drop);
        attempt_done_req.wait();

        // After `drain` closes the semaphore and drops its full-capacity permit,
        // the semaphore must remain permanently sealed.
        after_drain_req.wait();
        let after_drain_result = iso_req
            .data
            .try_acquire(iso_req.limits.concurrency_retry_after_secs)
            .map(drop);
        (saw_not_draining, before_close_result, after_drain_result)
    });

    // Wait until the delayed request has passed `is_draining()`.
    passed_guard.wait();

    let iso_drain = Arc::clone(&iso);
    let drain_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime");
        rt.block_on(async move {
            iso_drain.draining.store(true, Ordering::Release);
            iso_drain
                .data
                .drain_with_after_acquire_hook(|| {
                    before_close.wait();
                    attempt_done.wait();
                })
                .await;
        });
    });

    // Release the active permit so `drain` can acquire full capacity and seal.
    drop(in_flight);
    drain_thread.join().expect("drain thread finished cleanly");

    // Capture post-drain state, then release and join `delayed_request` before asserting
    // so every participant completes its barriers even on a regression.
    let closed_after_drain = iso.data.semaphore.is_closed();
    let snap_after_drain = iso.snapshot();

    // Let the delayed request verify the semaphore stays sealed after drain returns.
    after_drain.wait();
    let (saw_not_draining, before_close_result, after_drain_result) = delayed_request
        .join()
        .expect("delayed request thread finished cleanly");

    assert!(
        saw_not_draining,
        "request must observe draining == false before pausing"
    );

    let err_before_close = before_close_result
        .expect_err("delayed request must be rejected while drain holds full capacity");
    assert_eq!(err_before_close.plane, AdmissionPlane::Data);
    assert_eq!(err_before_close.reason, RejectionReason::ConcurrencyLimit);
    assert_eq!(err_before_close.retry_after_secs, 5);

    // Upon drain return, the semaphore is closed and no permit remains active.
    assert!(closed_after_drain);
    assert_eq!(snap_after_drain.data.inflight, 0);

    let err_after_drain =
        after_drain_result.expect_err("delayed request must stay rejected after drain completes");
    assert_eq!(err_after_drain.plane, AdmissionPlane::Data);
    assert_eq!(err_after_drain.reason, RejectionReason::ConcurrencyLimit);
    assert_eq!(err_after_drain.retry_after_secs, 5);

    let final_snap = iso.snapshot();
    assert_eq!(final_snap.data.inflight, 0);
    assert_eq!(final_snap.data.admitted_total, 1);
    assert_eq!(final_snap.data.rejected_concurrency_total, 2);
}

#[tokio::test]
async fn openmetrics_renders_exact_counts_and_serves_over_http_metrics() {
    let clock = ManualClock::arc(50_000);
    let iso = PlaneIsolation::with_clock(
        test_limits(
            PlaneBudgetLimits {
                max_concurrent: 3,
                rate_limit_rps: 10,
                burst: 10,
            },
            PlaneBudgetLimits {
                max_concurrent: 2,
                rate_limit_rps: 10,
                burst: 10,
            },
            PlaneBudgetLimits {
                max_concurrent: 1,
                rate_limit_rps: 1,
                burst: 1,
            },
            1,
        ),
        clock,
    )
    .expect("valid");

    let pre = iso.try_acquire_preauth().expect("pre");
    let data = pre.handoff(PlaneClass::Data).expect("data");
    // Data concurrency rejection.
    let _ = iso.try_acquire_post_auth(PlaneClass::Data).unwrap_err();
    // Hold one Control request inflight.
    let _ctrl = iso
        .try_acquire_post_auth(PlaneClass::Control)
        .expect("ctrl");

    let rendered = iso.render_openmetrics();
    for expected in [
        "gamja_gateway_plane_inflight{plane=\"preauth\"} 0\n",
        "gamja_gateway_plane_inflight{plane=\"control\"} 1\n",
        "gamja_gateway_plane_inflight{plane=\"data\"} 1\n",
        "gamja_gateway_plane_admitted_total{plane=\"preauth\"} 1\n",
        "gamja_gateway_plane_admitted_total{plane=\"control\"} 1\n",
        "gamja_gateway_plane_admitted_total{plane=\"data\"} 1\n",
        "gamja_gateway_plane_rejected_total{plane=\"data\",reason=\"concurrency\"} 1\n",
        "gamja_gateway_plane_rejected_total{plane=\"data\",reason=\"rate_limit\"} 0\n",
        "gamja_gateway_plane_capacity{plane=\"preauth\"} 3\n",
        "gamja_gateway_plane_capacity{plane=\"control\"} 2\n",
        "gamja_gateway_plane_capacity{plane=\"data\"} 1\n",
    ] {
        assert!(
            rendered.contains(expected),
            "missing metric line `{expected}` in:\n{rendered}"
        );
    }

    // Wire into `start_gateway_metrics_with_extra` and verify HTTP GET /metrics.
    let ready = Arc::new(AtomicBool::new(true));
    let pool = test_agent_pool();
    let iso_metrics = Arc::clone(&iso);
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let (handle, bound_addr) = start_gateway_metrics_with_extra(
        Some(bind),
        ready,
        pool,
        Some(Arc::new(move || iso_metrics.render_openmetrics())),
    )
    .expect("start metrics server");
    let handle = handle.expect("metrics handle");
    let addr = bound_addr.expect("bound addr");

    let mut stream = TcpStream::connect(addr).await.expect("connect /metrics");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write request");
    let mut body = String::new();
    stream.read_to_string(&mut body).await.expect("read body");

    assert!(
        body.starts_with("HTTP/1.1 200 OK"),
        "expected 200 OK, got:\n{body}"
    );
    assert!(
        body.contains("gamja_gateway_plane_inflight{plane=\"control\"} 1\n"),
        "HTTP /metrics missing control inflight metric:\n{body}"
    );
    assert!(
        body.contains(
            "gamja_gateway_plane_rejected_total{plane=\"data\",reason=\"concurrency\"} 1\n"
        ),
        "HTTP /metrics missing data rejected metric:\n{body}"
    );

    drop(data);
    tokio::task::spawn_blocking(move || handle.shutdown())
        .await
        .expect("shutdown join")
        .expect("metrics shutdown");
}

#[test]
fn config_limits_validation_and_deny_unknown_fields() {
    // Defaults are valid across extreme max_active_requests inputs.
    for active in [0, 1, 8, 64, 256, 100_000, usize::MAX] {
        let limits = PlaneIsolationLimits::default_for_max_active(active);
        limits.validate("err").expect("default limits valid");
    }
    PlaneIsolationLimits::default()
        .validate("err")
        .expect("Default::default valid");

    let base = PlaneIsolationLimits::default_for_max_active(64);

    // Zero concurrency rejected on every plane.
    let mut bad = base;
    bad.preauth.max_concurrent = 0;
    assert!(bad.validate("bad").is_err());
    assert!(PlaneIsolation::new(bad).is_err());

    let mut bad = base;
    bad.control.max_concurrent = 0;
    assert!(bad.validate("bad").is_err());

    let mut bad = base;
    bad.data.max_concurrent = 0;
    assert!(bad.validate("bad").is_err());

    // Over-cap concurrency rejected on every plane.
    let mut bad = base;
    bad.preauth.max_concurrent = MAX_PREAUTH_CONCURRENT + 1;
    assert!(bad.validate("bad").is_err());

    let mut bad = base;
    bad.control.max_concurrent = MAX_CONTROL_PLANE_CONCURRENT + 1;
    assert!(bad.validate("bad").is_err());

    let mut bad = base;
    bad.data.max_concurrent = MAX_DATA_PLANE_CONCURRENT + 1;
    assert!(bad.validate("bad").is_err());

    // Rate-limit bounds: burst == 0 rejected when rate_limit_rps > 0; over-cap rejected.
    let mut bad = base;
    bad.data.rate_limit_rps = 100;
    bad.data.burst = 0;
    assert!(bad.validate("bad").is_err());

    let mut bad = base;
    bad.data.rate_limit_rps = MAX_PLANE_RATE_LIMIT_RPS + 1;
    bad.data.burst = 10;
    assert!(bad.validate("bad").is_err());

    let mut bad = base;
    bad.data.rate_limit_rps = 10;
    bad.data.burst = MAX_PLANE_BURST + 1;
    assert!(bad.validate("bad").is_err());

    // Concurrency retry-after bounds (1..=60).
    let mut bad = base;
    bad.concurrency_retry_after_secs = 0;
    assert!(bad.validate("bad").is_err());

    let mut bad = base;
    bad.concurrency_retry_after_secs = MAX_PLANE_CONCURRENCY_RETRY_AFTER_SECS + 1;
    assert!(bad.validate("bad").is_err());

    // Wire partial override merges cleanly with defaults.
    let wire: PlaneIsolationLimitsWire = serde_json::from_str(
        r#"{"control":{"max_concurrent":12,"rate_limit_rps":50,"burst":25},"concurrency_retry_after_secs":7}"#,
    )
    .expect("valid wire json");
    let materialized = wire.into_limits(64);
    assert_eq!(materialized.control.max_concurrent, 12);
    assert_eq!(materialized.control.rate_limit_rps, 50);
    assert_eq!(materialized.control.burst, 25);
    assert_eq!(materialized.concurrency_retry_after_secs, 7);
    assert_eq!(materialized.data, base.data);
    materialized.validate("ok").expect("materialized valid");

    // deny_unknown_fields enforced on all config and wire structs.
    assert!(serde_json::from_str::<PlaneIsolationLimitsWire>(r#"{"unknown_field":1}"#).is_err());
    assert!(
        serde_json::from_str::<PlaneBudgetLimitsWire>(r#"{"max_concurrent":4,"extra":true}"#)
            .is_err()
    );
    assert!(
        serde_json::from_str::<PlaneBudgetLimits>(r#"{"max_concurrent":4,"extra":true}"#).is_err()
    );
    assert!(
        serde_json::from_str::<PlaneIsolationLimits>(
            r#"{"preauth":{"max_concurrent":1},"control":{"max_concurrent":1},"data":{"max_concurrent":1},"extra":1}"#
        )
        .is_err()
    );
}

#[tokio::test]
async fn multi_task_concurrency_stress_preserves_invariants() {
    let iso = PlaneIsolation::new(test_limits(
        PlaneBudgetLimits {
            max_concurrent: 4,
            rate_limit_rps: 0,
            burst: 0,
        },
        PlaneBudgetLimits {
            max_concurrent: 3,
            rate_limit_rps: 0,
            burst: 0,
        },
        PlaneBudgetLimits {
            max_concurrent: 5,
            rate_limit_rps: 0,
            burst: 0,
        },
        1,
    ))
    .expect("valid");

    let mut handles = Vec::with_capacity(32);
    for worker in 0..32usize {
        let iso = Arc::clone(&iso);
        handles.push(tokio::spawn(async move {
            for iter in 0..50usize {
                if let Ok(pre) = iso.try_acquire_preauth() {
                    let snap = iso.snapshot();
                    assert!(snap.preauth.inflight <= snap.preauth.capacity);
                    let class = if (worker + iter).is_multiple_of(3) {
                        PlaneClass::Control
                    } else {
                        PlaneClass::Data
                    };
                    if let Ok(_plane) = pre.handoff(class) {
                        let snap = iso.snapshot();
                        assert!(snap.control.inflight <= snap.control.capacity);
                        assert!(snap.data.inflight <= snap.data.capacity);
                        tokio::task::yield_now().await;
                    }
                } else {
                    tokio::task::yield_now().await;
                }
            }
        }));
    }

    for h in handles {
        h.await.expect("worker join");
    }

    let snap = iso.snapshot();
    assert_eq!(snap.preauth.inflight, 0);
    assert_eq!(snap.control.inflight, 0);
    assert_eq!(snap.data.inflight, 0);
    assert_eq!(
        snap.preauth.admitted_total + snap.preauth.rejected_concurrency_total,
        32 * 50
    );
    assert_eq!(
        snap.control.admitted_total
            + snap.control.rejected_concurrency_total
            + snap.data.admitted_total
            + snap.data.rejected_concurrency_total,
        snap.preauth.admitted_total
    );
}
