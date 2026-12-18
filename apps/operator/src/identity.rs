//! Per-namespace Kubernetes TokenRequest + Gamja STS Web-Identity credentials.
//!
//! There is no operator-wide Gamja role. Each namespace's permissions are bounded by
//! the IAM role trust condition `gamja:sub = system:serviceaccount:<ns>:gamja-stack`.

use contracts::SecretString;
use http::StatusCode;
use k8s_openapi::api::{
    authentication::v1::{TokenRequest, TokenRequestSpec},
    core::v1::ServiceAccount,
};
use kube::{Api, Client, api::PostParams};
use model::time::{Clock, SystemClock};
use parking_lot::Mutex;
use std::{collections::BTreeMap, fmt, sync::Arc};
use transport::{
    http_client::HttpClient,
    public_client::{
        AwsErrorCode, PublicApiError,
        credentials::{
            CachingProvider, CredentialError, CredentialProvider, Credentials, TokenCallback,
            TokenSource, WebIdentityProvider,
        },
    },
};

/// ServiceAccount name minted per tenant namespace for `TokenRequest`.
pub const OPERATOR_SERVICE_ACCOUNT: &str = "gamja-stack";
/// Short-lived projected token expiry (15 minutes).
pub const TOKEN_EXPIRATION_SECONDS: i64 = 900;
/// Idle eviction threshold for cached per-`(namespace, role_arn)` providers (1 hour).
pub const IDLE_EVICTION_SECS: u64 = 3600;

const MAX_CACHED_PROVIDERS: usize = 1024;

/// Typed identity acquisition failures mapped to `Degraded` conditions by downstream reconcilers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    MissingServiceAccount {
        namespace: String,
        service_account: String,
    },
    NamespaceNotEnrolled {
        namespace: String,
    },
    TokenRequestFailed {
        namespace: String,
        message: String,
    },
    Denied {
        namespace: String,
        role_arn: String,
        detail: String,
    },
    StsError {
        namespace: String,
        role_arn: String,
        detail: String,
    },
    InvalidConfig(&'static str),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingServiceAccount {
                namespace,
                service_account,
            } => write!(
                f,
                "service account {service_account:?} not found in namespace {namespace:?}"
            ),
            Self::NamespaceNotEnrolled { namespace } => write!(
                f,
                "namespace {namespace:?} is not enrolled for gamja-operator TokenRequest RBAC"
            ),
            Self::TokenRequestFailed { namespace, message } => {
                write!(
                    f,
                    "TokenRequest failed in namespace {namespace:?}: {message}"
                )
            }
            Self::Denied {
                namespace,
                role_arn,
                detail,
            } => write!(
                f,
                "STS denied web-identity exchange for namespace {namespace:?} role {role_arn:?}: {detail}"
            ),
            Self::StsError {
                namespace,
                role_arn,
                detail,
            } => write!(
                f,
                "STS error for namespace {namespace:?} role {role_arn:?}: {detail}"
            ),
            Self::InvalidConfig(msg) => write!(f, "invalid identity configuration: {msg}"),
        }
    }
}

impl std::error::Error for IdentityError {}

struct CachedEntry {
    provider: Arc<CachingProvider>,
    touch: Touch,
}

// Break ties between accesses in the same second, including a touch at capacity.
type Touch = (u64, u64);

#[derive(Default)]
struct ProviderCache {
    namespaces: BTreeMap<Arc<str>, BTreeMap<Arc<str>, CachedEntry>>,
    idle: BTreeMap<Touch, (Arc<str>, Arc<str>)>,
    sequence: u64,
}

impl ProviderCache {
    fn touch(&mut self, now: u64) -> Touch {
        self.sequence = self.sequence.wrapping_add(1);
        (now, self.sequence)
    }

    fn get(&mut self, ns: &str, role: &str, now: u64) -> Option<Arc<CachingProvider>> {
        let touch = self.touch(now);
        let entry = self.namespaces.get_mut(ns)?.get_mut(role)?;
        let key = self.idle.remove(&entry.touch)?;
        self.idle.insert(touch, key);
        entry.touch = touch;
        Some(entry.provider.clone())
    }

    fn insert(&mut self, ns: &str, role: &str, now: u64, provider: Arc<CachingProvider>) {
        if self.idle.len() >= MAX_CACHED_PROVIDERS {
            self.remove_oldest();
        }
        let touch = self.touch(now);
        let key = (Arc::<str>::from(ns), Arc::<str>::from(role));
        self.namespaces
            .entry(key.0.clone())
            .or_default()
            .insert(key.1.clone(), CachedEntry { provider, touch });
        self.idle.insert(touch, key);
    }

    fn remove_oldest(&mut self) {
        if let Some((_, (ns, role))) = self.idle.pop_first()
            && let Some(roles) = self.namespaces.get_mut(&ns)
        {
            roles.remove(&role);
            if roles.is_empty() {
                self.namespaces.remove(&ns);
            }
        }
    }

    fn evict_idle(&mut self, now: u64) -> usize {
        let before = self.idle.len();
        while self
            .idle
            .first_key_value()
            .is_some_and(|(&(last, _), _)| now.saturating_sub(last) >= IDLE_EVICTION_SECS)
        {
            self.remove_oldest();
        }
        before - self.idle.len()
    }
}

/// Per-namespace credential factory and bounded 1-hour idle-evicting cache.
pub struct NamespaceCredentials {
    kube_client: Client,
    http_client: HttpClient,
    gamja_endpoint: String,
    sts_audience: String,
    clock: Arc<dyn Clock>,
    cache: Mutex<ProviderCache>,
}

impl NamespaceCredentials {
    pub fn new(
        kube_client: Client,
        http_client: HttpClient,
        gamja_endpoint: impl Into<String>,
        sts_audience: impl Into<String>,
    ) -> Self {
        Self::with_clock(
            kube_client,
            http_client,
            gamja_endpoint,
            sts_audience,
            Arc::new(SystemClock),
        )
    }

    pub fn with_clock(
        kube_client: Client,
        http_client: HttpClient,
        gamja_endpoint: impl Into<String>,
        sts_audience: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            kube_client,
            http_client,
            gamja_endpoint: gamja_endpoint.into(),
            sts_audience: sts_audience.into(),
            clock,
            cache: Mutex::default(),
        }
    }

    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    pub(crate) fn http_client(&self) -> HttpClient {
        self.http_client.clone()
    }

    /// Return (or build and cache) a [`CachingProvider`] scoped to `(ns, role_arn)`.
    pub fn for_namespace(
        &self,
        ns: &str,
        role_arn: &str,
    ) -> Result<Arc<CachingProvider>, IdentityError> {
        let ns = ns.trim();
        let role_arn = role_arn.trim();
        if ns.is_empty() {
            return Err(IdentityError::InvalidConfig("namespace must not be empty"));
        }
        if role_arn.is_empty() {
            return Err(IdentityError::InvalidConfig("role_arn must not be empty"));
        }

        let mut cache = self.cache.lock();
        let now = self.clock.now_secs();
        cache.evict_idle(now);
        if let Some(provider) = cache.get(ns, role_arn, now) {
            return Ok(provider);
        }

        let callback = build_token_callback(
            self.kube_client.clone(),
            ns.to_owned(),
            self.sts_audience.clone(),
        );
        let session_name = sanitize_session_name(ns);
        let web_identity = WebIdentityProvider::new(
            self.http_client.clone(),
            &self.gamja_endpoint,
            TokenSource::Callback(callback),
            role_arn,
            session_name,
        )
        .map_err(|err| match err {
            CredentialError::Configuration(msg) => IdentityError::InvalidConfig(msg),
            other => IdentityError::StsError {
                namespace: ns.to_owned(),
                role_arn: role_arn.to_owned(),
                detail: other.to_string(),
            },
        })?;
        let provider = Arc::new(CachingProvider::with_clock(
            Arc::new(web_identity),
            self.clock.clone(),
        ));

        cache.insert(ns, role_arn, now, provider.clone());
        Ok(provider)
    }

    /// Resolve session credentials for `(ns, role_arn)` with typed Kubernetes and STS errors.
    pub async fn credentials_for(
        &self,
        ns: &str,
        role_arn: &str,
    ) -> Result<Credentials, IdentityError> {
        let ns = ns.trim();
        let role_arn = role_arn.trim();
        self.for_namespace(ns, role_arn)?
            .credentials()
            .await
            .map_err(|err| classify_credential_error(ns, role_arn, err))
    }

    /// Evict cached providers that have been idle for at least [`IDLE_EVICTION_SECS`] (1 hour).
    pub fn evict_idle(&self) -> usize {
        self.cache.lock().evict_idle(self.clock.now_secs())
    }

    /// Current number of cached `(namespace, role_arn)` providers.
    pub fn cached_len(&self) -> usize {
        self.cache.lock().idle.len()
    }
}

fn build_token_callback(kube_client: Client, namespace: String, audience: String) -> TokenCallback {
    Arc::new(move || {
        let client = kube_client.clone();
        let ns = namespace.clone();
        let aud = audience.clone();
        Box::pin(async move { request_service_account_token(client, &ns, &aud).await })
    })
}

async fn request_service_account_token(
    client: Client,
    namespace: &str,
    audience: &str,
) -> Result<SecretString, CredentialError> {
    let sa_api: Api<ServiceAccount> = Api::namespaced(client, namespace);
    let token_req = TokenRequest {
        spec: TokenRequestSpec {
            audiences: vec![audience.to_owned()],
            expiration_seconds: Some(TOKEN_EXPIRATION_SECONDS),
            bound_object_ref: None,
        },
        ..TokenRequest::default()
    };
    let response: TokenRequest = sa_api
        .create_subresource(
            "token",
            OPERATOR_SERVICE_ACCOUNT,
            &PostParams::default(),
            &token_req,
        )
        .await
        .map_err(|err| CredentialError::TokenRequest {
            status: match &err {
                kube::Error::Api(response) => StatusCode::from_u16(response.code).ok(),
                _ => None,
            },
            detail: err.to_string(),
        })?;
    let token = response
        .status
        .map(|status| status.token)
        .filter(|tok| !tok.trim().is_empty())
        .ok_or_else(|| CredentialError::TokenRequest {
            status: None,
            detail: "Kubernetes TokenRequest response contained an empty token".to_owned(),
        })?;
    Ok(SecretString::new(token))
}

fn classify_credential_error(ns: &str, role_arn: &str, err: CredentialError) -> IdentityError {
    match err {
        CredentialError::TokenRequest {
            status: Some(StatusCode::NOT_FOUND),
            ..
        } => IdentityError::MissingServiceAccount {
            namespace: ns.to_owned(),
            service_account: OPERATOR_SERVICE_ACCOUNT.to_owned(),
        },
        CredentialError::TokenRequest {
            status: Some(StatusCode::FORBIDDEN),
            ..
        } => IdentityError::NamespaceNotEnrolled {
            namespace: ns.to_owned(),
        },
        CredentialError::TokenRequest { detail, .. } => IdentityError::TokenRequestFailed {
            namespace: ns.to_owned(),
            message: detail,
        },
        CredentialError::TokenUnavailable => IdentityError::TokenRequestFailed {
            namespace: ns.to_owned(),
            message: err.to_string(),
        },
        CredentialError::Configuration(msg) => IdentityError::InvalidConfig(msg),
        CredentialError::Sts(PublicApiError::Response { status, code })
            if status.as_u16() == 401
                || status.as_u16() == 403
                || matches!(
                    code,
                    AwsErrorCode::AccessDenied
                        | AwsErrorCode::InvalidIdentityToken
                        | AwsErrorCode::ExpiredToken
                ) =>
        {
            IdentityError::Denied {
                namespace: ns.to_owned(),
                role_arn: role_arn.to_owned(),
                detail: format!("HTTP {} ({code:?})", status.as_u16()),
            }
        }
        other => IdentityError::StsError {
            namespace: ns.to_owned(),
            role_arn: role_arn.to_owned(),
            detail: other.to_string(),
        },
    }
}

fn sanitize_session_name(ns: &str) -> String {
    let mut out = String::from("gamja-operator-");
    for ch in ns.chars().take(48) {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '=' | ',' | '.' | '@' | '-') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    out
}
