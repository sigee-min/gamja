//! Execution-role STS sessions are minted, refreshed and revoked only by id-vault.

use crate::support::{FUNCTIONS, Fixture, PassRole, ROLE, assert_status, json_body};
use function::{FunctionError, aws::wire::X_AMZN_ERROR_TYPE, runtime::RoleAssumer};
use gamja_gateway::function::gateway::IdVaultRoleAssumer;
use gateway_kit::http::{ID_VAULT_REQUEST_TIMEOUT, PeerRole, test_support::ClusterTestPki};
use http::{Method, StatusCode};
use std::{sync::atomic::Ordering, time::Instant};

const ACCESS_KEY_HANDLER: &str = "exports.handler = () => process.env.AWS_ACCESS_KEY_ID;";

async fn invoke_access_key(fixture: &Fixture, name: &str) -> String {
    let response = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/{name}/invocations"),
            None,
            &[],
        )
        .await;
    assert_status(&response, StatusCode::OK);
    json_body(&response).as_str().unwrap().to_owned()
}

async fn is_live(fixture: &Fixture, access_key_id: &str) -> bool {
    fixture
        .authority()
        .signing_session(access_key_id)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn cached_id_vault_session_is_reused_then_revoked_through_id_vault() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let created = fixture
        .create("cached", ROLE, 3, &[("index.js", ACCESS_KEY_HANDLER)])
        .await;
    assert_status(&created, StatusCode::CREATED);

    let first = invoke_access_key(&fixture, "cached").await;
    assert!(auth::sts::is_sts_access_key(&first));
    assert_eq!(invoke_access_key(&fixture, "cached").await, first);
    let log = &fixture.id_vault.log;
    assert_eq!(
        *log.minted.lock(),
        std::slice::from_ref(&first),
        "cache hit must not call id-vault"
    );
    assert!(is_live(&fixture, &first).await);

    let deleted = fixture
        .request(Method::DELETE, &format!("{FUNCTIONS}/cached"), None, &[])
        .await;
    assert_status(&deleted, StatusCode::NO_CONTENT);
    assert_eq!(*log.revoked.lock(), std::slice::from_ref(&first));
    assert!(!is_live(&fixture, &first).await);
    assert!(
        log.peer_roles
            .lock()
            .iter()
            .all(|role| *role == PeerRole::GatewayFunction)
    );
}

#[tokio::test]
async fn near_expiry_session_is_refreshed_and_replaced_session_revoked() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let log = &fixture.id_vault.log;
    log.near_expiry.store(true, Ordering::Release);
    let created = fixture
        .create("refresh", ROLE, 3, &[("index.js", ACCESS_KEY_HANDLER)])
        .await;
    assert_status(&created, StatusCode::CREATED);

    let first = invoke_access_key(&fixture, "refresh").await;
    let second = invoke_access_key(&fixture, "refresh").await;
    assert_ne!(first, second);
    assert_eq!(*log.minted.lock(), [first.clone(), second.clone()]);
    assert_eq!(*log.revoked.lock(), std::slice::from_ref(&first));
    assert!(!is_live(&fixture, &first).await);
    assert!(is_live(&fixture, &second).await);
}

#[tokio::test]
async fn unavailable_id_vault_fails_retriably_without_local_mint() {
    let unconfigured = IdVaultRoleAssumer::new(None, None).unwrap();
    assert!(matches!(
        unconfigured.assume_execution_role(ROLE, "function-x").await,
        Err(FunctionError::TooManyRequests(_))
    ));

    let pki = ClusterTestPki::new();
    let unreachable = IdVaultRoleAssumer::new(
        Some("https://localhost:1"),
        Some(pki.slot(PeerRole::GatewayFunction, "gw-function-0")),
    )
    .unwrap();
    assert!(matches!(
        unreachable.assume_execution_role(ROLE, "function-x").await,
        Err(FunctionError::TooManyRequests(_))
    ));
    assert!(IdVaultRoleAssumer::new(Some("https://localhost:1"), None).is_err());
}

#[tokio::test]
async fn stalled_id_vault_fails_the_invocation_retriably_within_its_deadline() {
    let fixture = Fixture::start(PassRole::Lambda).await;
    let log = &fixture.id_vault.log;
    log.stall_mint.store(true, Ordering::Release);
    let created = fixture
        .create("stalled", ROLE, 1, &[("index.js", ACCESS_KEY_HANDLER)])
        .await;
    assert_status(&created, StatusCode::CREATED);

    let started = Instant::now();
    let response = fixture
        .request(
            Method::POST,
            &format!("{FUNCTIONS}/stalled/invocations"),
            None,
            &[],
        )
        .await;
    // The 1 s function deadline, not the id-vault RPC timeout, ends credential acquisition, and
    // it surfaces as TooManyRequestsException rather than a completed, timed-out invocation.
    assert!(started.elapsed() < ID_VAULT_REQUEST_TIMEOUT);
    assert_status(&response, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response.headers[X_AMZN_ERROR_TYPE],
        "TooManyRequestsException"
    );
    assert!(
        response.headers.get("x-amz-function-error").is_none(),
        "the handler never ran"
    );
    assert!(log.minted.lock().is_empty());
}
