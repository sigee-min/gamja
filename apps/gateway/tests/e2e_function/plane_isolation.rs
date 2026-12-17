//! Deterministic integration tests for Phase 4 (`#799`) two-phase soft CP/DP plane isolation,
//! token-bucket rate exhaustion, Invoke path-variant classification, live CP revocation
//! (`VerificationFreshness::LiveControlPlane`), production `:9090 /metrics` export, and drain
//! in `gamja-gw-function`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::support::{FUNCTIONS, FixedClock, Fixture, PassRole, ROLE, assert_status};
use auth::{Authority, Config};
use contracts::table::PlatformTableClient;
use gamja_gateway::function::FunctionGatewayConfig;
use gateway_kit::{PlaneBudgetLimitsWire, PlaneClass, PlaneIsolationLimitsWire};
use http::{Method, StatusCode, header};
use serde_json::json;
use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

fn config_with_plane(wire: PlaneIsolationLimitsWire) -> FunctionGatewayConfig {
    let mut cfg = FunctionGatewayConfig::default();
    cfg.base.metrics_bind = None;
    cfg.base.plane_isolation = Some(wire);
    cfg
}

async fn revoke_fixture_key(fixture: &Fixture) {
    let tables = PlatformTableClient::from_unified(fixture.table().clone());
    let mut auth_cfg = Config::new("http://127.0.0.1:8087").unwrap();
    auth_cfg.network.allow_insecure_loopback = true;
    auth_cfg.providers.bootstrap_admin_password = Some("Lambda-E2E-admin-2026!".to_owned().into());
    let admin_auth = Authority::new(tables, auth_cfg).await.unwrap();
    let sess = admin_auth
        .local_login(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "admin",
            "Lambda-E2E-admin-2026!".to_owned().into(),
        )
        .await
        .unwrap();
    admin_auth
        .revoke_static_key(&sess.cookie, &sess.csrf_token, fixture.access_key())
        .await
        .unwrap();
}

#[tokio::test]
async fn cp_dp_preauth_isolation_metrics_and_drain() {
    let cfg = config_with_plane(PlaneIsolationLimitsWire {
        preauth: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(1_000),
            burst: Some(1_000),
        }),
        control: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(1_000),
            burst: Some(1_000),
        }),
        data: Some(PlaneBudgetLimitsWire {
            max_concurrent: Some(1),
            rate_limit_rps: Some(1_000),
            burst: Some(1_000),
        }),
        concurrency_retry_after_secs: Some(2),
    });

    let fixture = Fixture::start_with_config(cfg).await;
    let create = fixture
        .create(
            "echo",
            ROLE,
            3,
            &[("index.js", "exports.handler = () => ({ ok: true });")],
        )
        .await;
    assert_status(&create, StatusCode::CREATED);

    let plane = Arc::clone(fixture.app.plane());
    let invoke_variants = [
        format!("{FUNCTIONS}/echo/invocations"),
        format!("{FUNCTIONS}/echo/invocations/"),
        format!("{FUNCTIONS}/echo/%69nvocations"),
        format!("{FUNCTIONS}/echo/%69nvocations/"),
    ];

    // 1. Saturate DP (data.max_concurrent = 1) -> every accepted Invoke variant gets 429 + Retry-After,
    //    while CP ListFunctions still gets 200.
    let dp_permit = plane
        .try_acquire_preauth()
        .unwrap()
        .handoff(PlaneClass::Data)
        .unwrap();
    for invoke_path in &invoke_variants {
        let dp_overflow = fixture
            .request(Method::POST, invoke_path, Some(json!({})), &[])
            .await;
        assert_status(&dp_overflow, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(dp_overflow.headers[header::RETRY_AFTER], "2");
    }

    let cp_during_dp = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_during_dp, StatusCode::OK);
    drop(dp_permit);

    // 2. Saturate CP (control.max_concurrent = 1) -> CP ListFunctions gets 429 + Retry-After,
    //    while every accepted Invoke variant still gets 200 using Data capacity.
    let cp_permit = plane
        .try_acquire_preauth()
        .unwrap()
        .handoff(PlaneClass::Control)
        .unwrap();
    let cp_overflow = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_overflow, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(cp_overflow.headers[header::RETRY_AFTER], "2");

    for invoke_path in &invoke_variants {
        let dp_during_cp = fixture
            .request(Method::POST, invoke_path, Some(json!({})), &[])
            .await;
        assert_status(&dp_during_cp, StatusCode::OK);
    }
    drop(cp_permit);

    // 3. Unauthenticated pre-auth flood rejected by PreAuthGate (429 + Retry-After) while CP stays free.
    let preauth_permit = plane.try_acquire_preauth().unwrap();
    assert_eq!(plane.snapshot().preauth.inflight, 1);
    assert_eq!(plane.snapshot().control.inflight, 0);
    let unauth = fixture.prepare(Method::GET, FUNCTIONS, None);
    let flood_reject = fixture.send(unauth).await;
    assert_status(&flood_reject, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(flood_reject.headers[header::RETRY_AFTER], "2");
    drop(preauth_permit);

    // 4. Verify exact plane counters on the controller snapshot.
    let snap = plane.snapshot();
    assert_eq!(snap.control.admitted_total, 3);
    assert_eq!(snap.data.admitted_total, 5);
    assert_eq!(snap.preauth.rejected_concurrency_total, 1);
    assert_eq!(snap.control.rejected_concurrency_total, 1);
    assert_eq!(snap.data.rejected_concurrency_total, 4);

    // 5. Graceful drain seals all planes at zero inflight.
    plane.drain().await;
    assert!(plane.is_draining());
    let final_snap = plane.snapshot();
    assert_eq!(final_snap.preauth.inflight, 0);
    assert_eq!(final_snap.control.inflight, 0);
    assert_eq!(final_snap.data.inflight, 0);
}

#[tokio::test]
async fn cp_and_dp_rate_exhaustion_never_starve_opposite_plane() {
    // Case A: Exhaust DP rate bucket (burst = 1) with a frozen clock -> second DP gets
    // 429 rate_limit deterministically while CP still admits.
    let dp_fixture = Fixture::start_with_config_and_clock(
        config_with_plane(PlaneIsolationLimitsWire {
            preauth: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1_000),
                burst: Some(1_000),
            }),
            control: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1_000),
                burst: Some(1_000),
            }),
            data: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1),
                burst: Some(1),
            }),
            concurrency_retry_after_secs: Some(3),
        }),
        Arc::new(FixedClock(1_000)),
    )
    .await;
    assert_status(
        &dp_fixture
            .create(
                "rate-dp",
                ROLE,
                3,
                &[("index.js", "exports.handler = () => ({ ok: true });")],
            )
            .await,
        StatusCode::CREATED,
    );
    let dp_invoke = format!("{FUNCTIONS}/rate-dp/invocations");
    let dp_a = dp_fixture
        .request(Method::POST, &dp_invoke, Some(json!({})), &[])
        .await;
    assert_status(&dp_a, StatusCode::OK);
    let dp_b = dp_fixture
        .request(Method::POST, &dp_invoke, Some(json!({})), &[])
        .await;
    assert_status(&dp_b, StatusCode::TOO_MANY_REQUESTS);
    assert!(dp_b.headers.contains_key(header::RETRY_AFTER));
    assert_status(
        &dp_fixture.request(Method::GET, FUNCTIONS, None, &[]).await,
        StatusCode::OK,
    );
    assert_eq!(
        dp_fixture
            .app
            .plane()
            .snapshot()
            .data
            .rejected_rate_limit_total,
        1
    );

    // Case B: Exhaust CP rate bucket (burst = 2: create + 1 list) with a frozen clock -> next CP
    // gets 429 rate_limit deterministically while DP Invoke still admits.
    let cp_fixture = Fixture::start_with_config_and_clock(
        config_with_plane(PlaneIsolationLimitsWire {
            preauth: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1_000),
                burst: Some(1_000),
            }),
            control: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1),
                burst: Some(2),
            }),
            data: Some(PlaneBudgetLimitsWire {
                max_concurrent: Some(4),
                rate_limit_rps: Some(1_000),
                burst: Some(1_000),
            }),
            concurrency_retry_after_secs: Some(3),
        }),
        Arc::new(FixedClock(1_000)),
    )
    .await;
    assert_status(
        &cp_fixture
            .create(
                "rate-cp",
                ROLE,
                3,
                &[("index.js", "exports.handler = () => ({ ok: true });")],
            )
            .await,
        StatusCode::CREATED,
    );
    let cp_a = cp_fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_a, StatusCode::OK);
    let cp_b = cp_fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&cp_b, StatusCode::TOO_MANY_REQUESTS);
    assert!(cp_b.headers.contains_key(header::RETRY_AFTER));
    assert_status(
        &cp_fixture
            .request(
                Method::POST,
                &format!("{FUNCTIONS}/rate-cp/invocations"),
                Some(json!({})),
                &[],
            )
            .await,
        StatusCode::OK,
    );
    assert_eq!(
        cp_fixture
            .app
            .plane()
            .snapshot()
            .control
            .rejected_rate_limit_total,
        1
    );
}

#[tokio::test]
async fn live_cp_revocation_rejects_delete_while_invoke_variants_use_cached_verification() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let create = fixture
        .create(
            "doomed",
            ROLE,
            3,
            &[("index.js", "exports.handler = () => true;")],
        )
        .await;
    assert_status(&create, StatusCode::CREATED);

    // Warm gateway's cached session via ListFunctions (CachedDataPlane).
    let warm = fixture.request(Method::GET, FUNCTIONS, None, &[]).await;
    assert_status(&warm, StatusCode::OK);

    // Revoke the key through a separate Authority sharing the same backing MemTable,
    // without syncing the gateway's Authority cache.
    revoke_fixture_key(&fixture).await;

    // All accepted Invoke path variants must remain on CachedDataPlane (succeed before sync).
    for invoke_path in [
        format!("{FUNCTIONS}/doomed/invocations"),
        format!("{FUNCTIONS}/doomed/invocations/"),
        format!("{FUNCTIONS}/doomed/%69nvocations"),
        format!("{FUNCTIONS}/doomed/%69nvocations/"),
    ] {
        let inv = fixture
            .request(Method::POST, &invoke_path, Some(json!({})), &[])
            .await;
        assert_status(&inv, StatusCode::OK);
    }

    // At t = 0ms (no sync), DeleteFunction MUST fail immediately via LiveControlPlane!
    let del = fixture
        .request(Method::DELETE, &format!("{FUNCTIONS}/doomed"), None, &[])
        .await;
    assert_status(&del, StatusCode::FORBIDDEN);
}
