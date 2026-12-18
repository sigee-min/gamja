//! Function gateway live CP revocation, route plane classification, and real handoff wiring.
//! Full CP/DP/preauth plane isolation and rate-exhaustion matrices are covered
//! by `gateway-e2e::integration::resp::e2e_plane_isolation` and `sqs_gateway`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::support::{FUNCTIONS, Fixture, PassRole, ROLE, assert_status};
use auth::{Authority, Config};
use contracts::table::PlatformTableClient;
use http::{Method, StatusCode};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr};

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
async fn live_cp_revocation_rejects_delete_while_invoke_variants_use_cached_verification() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    assert_status(
        &fixture
            .create(
                "doomed",
                ROLE,
                3,
                &[("index.js", "exports.handler = () => true;")],
            )
            .await,
        StatusCode::CREATED,
    );
    assert_status(
        &fixture.request(Method::GET, FUNCTIONS, None, &[]).await,
        StatusCode::OK,
    );
    let cp_snap = fixture.app.plane().snapshot();
    assert_eq!(
        (
            cp_snap.preauth.admitted_total,
            cp_snap.control.admitted_total,
            cp_snap.data.admitted_total,
        ),
        (2, 2, 0),
        "CreateFunction and ListFunctions must classify and hand off to control plane"
    );

    revoke_fixture_key(&fixture).await;

    for invoke_path in [
        format!("{FUNCTIONS}/doomed/invocations"),
        format!("{FUNCTIONS}/doomed/invocations/"),
        format!("{FUNCTIONS}/doomed/%69nvocations"),
        format!("{FUNCTIONS}/doomed/%69nvocations/"),
    ] {
        assert_status(
            &fixture
                .request(Method::POST, &invoke_path, Some(json!({})), &[])
                .await,
            StatusCode::OK,
        );
    }
    let dp_snap = fixture.app.plane().snapshot();
    assert_eq!(
        (
            dp_snap.preauth.admitted_total,
            dp_snap.control.admitted_total,
            dp_snap.data.admitted_total,
        ),
        (6, 2, 4),
        "Invoke path variants must classify and hand off to data plane"
    );

    assert_status(
        &fixture
            .request(Method::DELETE, &format!("{FUNCTIONS}/doomed"), None, &[])
            .await,
        StatusCode::FORBIDDEN,
    );
}
