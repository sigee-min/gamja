use super::support::{
    DENIED_ROLE, GOOD_ROLE, IdVaultSessions, authority, credentials, request, runtime_with_assumer,
    value,
};
use function::{
    FunctionError,
    ports::FunctionRuntime,
    runtime::{ExecutionCredentialCache, RoleAssumer},
};
use model::time::now_secs;
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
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

/// Issues a distinct key per call, valid for `ttl` seconds.
struct CountingAssumer {
    calls: AtomicU64,
    ttl: u64,
}

impl CountingAssumer {
    fn new(ttl: u64) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicU64::new(0),
            ttl,
        })
    }

    fn calls(&self) -> u64 {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl RoleAssumer for CountingAssumer {
    async fn assume_execution_role(
        &self,
        _: &str,
        _: &str,
    ) -> function::FunctionResult<auth::sts::assume::AssumedRoleCredentials> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut credentials = credentials();
        credentials.access_key_id = format!("ASIA{call:016}");
        credentials.expiration = now_secs() + self.ttl;
        Ok(auth::sts::assume::AssumedRoleCredentials {
            credentials,
            assumed_role_id: "counting".into(),
            assumed_role_arn: GOOD_ROLE.into(),
        })
    }
}

#[tokio::test]
async fn every_qualifier_of_a_function_shares_one_session() {
    let assumer = CountingAssumer::new(3600);
    let (runtime, _) = runtime_with_assumer(assumer.clone());
    let unqualified = "arn:aws:lambda:us-east-1:000000000000:function:my-function";
    for qualifier in ["", ":$LATEST", ":1", ":alias-a", ":alias-b"] {
        let mut req = request("exports.handler = () => process.env.AWS_ACCESS_KEY_ID;");
        req.function_arn = format!("{unqualified}{qualifier}");
        let outcome = runtime.invoke(req).await.unwrap();
        assert_eq!(value(&outcome), "ASIA0000000000000000", "{qualifier}");
    }
    assert_eq!(assumer.calls(), 1);

    // The namespace, name, and role still separate sessions.
    let base = request("exports.handler = () => process.env.AWS_ACCESS_KEY_ID;");
    let mut namespace = base.clone();
    namespace.namespace = "other".into();
    let mut name = base.clone();
    name.function_name = "other".into();
    let mut role = base;
    role.role_arn = DENIED_ROLE.into();
    for req in [namespace, name, role] {
        runtime.invoke(req).await.unwrap();
    }
    assert_eq!(assumer.calls(), 4);
}

#[tokio::test]
async fn namespace_cap_evicts_only_its_own_least_recently_used_entry() {
    let assumer = CountingAssumer::new(3600);
    let cache = ExecutionCredentialCache::new(assumer.clone(), 1024);
    let get = async |namespace: &str, name: &str| {
        cache
            .get(namespace, name, GOOD_ROLE, "lambda", 5)
            .await
            .unwrap()
    };
    get("quiet", "function").await;
    for index in 0..64 {
        get("busy", &format!("f{index}")).await;
    }
    assert_eq!(assumer.calls(), 65);
    get("busy", "f0").await;
    assert_eq!(assumer.calls(), 65);
    // The 65th entry displaces f1, because f0 was just used.
    get("busy", "f64").await;
    assert_eq!(assumer.calls(), 66);
    for (namespace, name) in [("busy", "f0"), ("busy", "f2"), ("quiet", "function")] {
        get(namespace, name).await;
    }
    assert_eq!(assumer.calls(), 66);
    get("busy", "f1").await;
    assert_eq!(assumer.calls(), 67);
}

#[tokio::test]
async fn refresh_margin_covers_the_whole_invocation() {
    // 640 s left: enough for a short function, but not for 598 s plus a minute of slack.
    let assumer = CountingAssumer::new(640);
    let cache = ExecutionCredentialCache::new(assumer.clone(), 4);
    for (timeout, calls) in [(5, 1), (5, 1), (598, 2)] {
        cache
            .get("root", "function", GOOD_ROLE, "lambda", timeout)
            .await
            .unwrap();
        assert_eq!(assumer.calls(), calls);
    }
    // A session that cannot outlive the invocation is refused rather than used.
    let cache = ExecutionCredentialCache::new(CountingAssumer::new(590), 4);
    assert!(matches!(
        cache
            .get("root", "function", GOOD_ROLE, "lambda", 598)
            .await,
        Err(FunctionError::Service(_))
    ));
}

#[tokio::test]
async fn idle_namespace_evictions_release_authority_quota() {
    // Allow one credential to be minted before its predecessor is evicted.
    let authority = super::support::authority_with_credential_limit(65).await;
    let cache = ExecutionCredentialCache::new(Arc::new(IdVaultSessions(authority.clone())), 1024);
    let mut issued = Vec::new();
    for index in 0..80 {
        let name = format!("function-{index}");
        let credentials = cache.get("root", &name, GOOD_ROLE, &name, 5).await.unwrap();
        let access = credentials.access_key_id.clone();
        assert!(authority.signing_session(&access).await.unwrap().is_some());
        issued.push(access);
        if index >= 64 {
            assert!(
                authority
                    .signing_session(&issued[index - 64])
                    .await
                    .unwrap()
                    .is_none()
            );
        }
    }
    let mut active = 0;
    for access in issued {
        active += usize::from(authority.signing_session(&access).await.unwrap().is_some());
    }
    assert_eq!(active, 64);
}
