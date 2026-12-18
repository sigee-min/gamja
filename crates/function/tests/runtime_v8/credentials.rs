use super::support::{
    DENIED_ROLE, GOOD_ROLE, IdVaultSessions, authority, credentials, request, runtime_with_assumer,
    value,
};
use function::{
    FunctionError,
    ports::FunctionRuntime,
    runtime::ExecutionCredentialCache,
};
use model::time::now_secs;
use std::{
    collections::VecDeque,
    sync::Arc,
};

#[tokio::test]
async fn real_authority_caches_trusted_role_and_rejects_untrusted_role() {
    let authority = authority().await;
    let (runtime, _) = runtime_with_assumer(Arc::new(IdVaultSessions(authority.clone())));
    let req = request(
        r#"exports.handler = () => ({access: process.env.AWS_ACCESS_KEY_ID, token: !!process.env.AWS_SESSION_TOKEN, secret: !!process.env.AWS_SECRET_ACCESS_KEY});"#,
    );
    let first = value(&runtime.invoke(req.clone()).await.unwrap());
    let first_access = first["access"].as_str().unwrap();
    assert!(auth::sts::is_sts_access_key(first_access));
    assert!(
        authority
            .signing_session(first_access)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(first["secret"], true);
    assert_eq!(first["token"], true);
    assert_eq!(value(&runtime.invoke(req.clone()).await.unwrap()), first);
    runtime
        .invalidate_credentials(&req.namespace, &req.function_name)
        .await;
    assert!(
        authority
            .signing_session(first_access)
            .await
            .unwrap()
            .is_none()
    );
    let replaced = value(&runtime.invoke(req.clone()).await.unwrap());
    assert_ne!(replaced["access"], first["access"]);
    let mut denied = req;
    denied.role_arn = DENIED_ROLE.into();
    assert!(matches!(
        runtime.invoke(denied).await,
        Err(FunctionError::AccessDenied(_))
    ));
}

#[tokio::test]
async fn concurrent_cache_misses_single_flight_and_evict() {
    let authority = authority().await;
    let cache = ExecutionCredentialCache::new(Arc::new(IdVaultSessions(authority.clone())), 1);
    let (one, two) = tokio::join!(
        cache.get("root", "function-a", GOOD_ROLE, "lambda-a", 5),
        cache.get("root", "function-a", GOOD_ROLE, "lambda-a", 5)
    );
    let old = one.unwrap();
    assert!(Arc::ptr_eq(&old, &two.unwrap()));
    let idle_access = cache
        .get("root", "function-b", GOOD_ROLE, "lambda-b", 5)
        .await
        .unwrap()
        .access_key_id
        .clone();
    // The active invocation keeps its session even after the cache releases its reference.
    assert!(
        authority
            .signing_session(&old.access_key_id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        authority
            .signing_session(&idle_access)
            .await
            .unwrap()
            .is_some()
    );
    assert!(!Arc::ptr_eq(
        &old,
        &cache
            .get("root", "function-a", GOOD_ROLE, "lambda-a", 5)
            .await
            .unwrap()
    ));
    assert!(
        authority
            .signing_session(&idle_access)
            .await
            .unwrap()
            .is_none()
    );
}

struct SequenceAssumer(
    parking_lot::Mutex<VecDeque<function::FunctionResult<auth::TemporaryCredentials>>>,
);

#[async_trait::async_trait]
impl function::runtime::RoleAssumer for SequenceAssumer {
    async fn assume_execution_role(
        &self,
        _: &str,
        _: &str,
    ) -> function::FunctionResult<auth::sts::assume::AssumedRoleCredentials> {
        self.0.lock().pop_front().unwrap().map(|credentials| {
            auth::sts::assume::AssumedRoleCredentials {
                credentials,
                assumed_role_id: "sequence".into(),
                assumed_role_arn: GOOD_ROLE.into(),
            }
        })
    }
}

#[tokio::test]
async fn cache_refreshes_near_expiry_and_never_caches_denial() {
    let mut soon = credentials();
    soon.expiration = now_secs() + 60;
    let cache = ExecutionCredentialCache::new(
        Arc::new(SequenceAssumer(parking_lot::Mutex::new(
            [
                Ok(soon),
                Err(FunctionError::AccessDenied("role revoked".into())),
                Ok(credentials()),
            ]
            .into(),
        ))),
        4,
    );
    let short_lived = cache
        .get("root", "function-a", GOOD_ROLE, "lambda-a", 5)
        .await
        .unwrap();
    assert!(matches!(
        cache
            .get("root", "function-a", GOOD_ROLE, "lambda-a", 5)
            .await,
        Err(FunctionError::AccessDenied(_))
    ));
    let refreshed = cache
        .get("root", "function-a", GOOD_ROLE, "lambda-a", 5)
        .await
        .unwrap();
    assert!(refreshed.expiration > short_lived.expiration);
    assert!(Arc::ptr_eq(
        &refreshed,
        &cache
            .get("root", "function-a", GOOD_ROLE, "lambda-a", 5)
            .await
            .unwrap()
    ));
}
