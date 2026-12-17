//! Explicit credential chain and single-flight refresh for the signed edge client.

use super::{
    PublicApiError,
    profile::{ContextsFile, contexts_file_path},
};
use crate::http_client::{HttpClient, HttpRequest};
use async_trait::async_trait;
use contracts::{SecretString, public_api::STS_PATH, validation::MAX_CONFIG_BYTES};
use model::{
    encoding::uri_encode,
    time::{Clock, SystemClock, parse_rfc3339_utc},
};
use std::{
    env, fmt,
    future::Future,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::Mutex;

const REFRESH_WINDOW_SECS: u64 = 5 * 60;

/// Caller credentials are deliberately not serializable. SecretString redacts
/// Debug and Display, and zeroizes its buffer when dropped.
#[derive(Clone, Debug)]
pub struct Credentials {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
    pub expires_at: Option<u64>,
}

impl Credentials {
    pub fn validate(&self, now: u64) -> Result<(), CredentialError> {
        if self.access_key_id.is_empty()
            || self.secret_access_key.is_empty()
            || self
                .session_token
                .as_ref()
                .is_some_and(SecretString::is_empty)
        {
            return Err(CredentialError::Configuration("incomplete credentials"));
        }
        if self.expires_at.is_some_and(|expiry| expiry <= now) {
            return Err(CredentialError::Expired);
        }
        Ok(())
    }

    fn fresh_at(&self, now: u64) -> bool {
        self.expires_at
            .is_none_or(|expiry| expiry > now.saturating_add(REFRESH_WINDOW_SECS))
    }
}

/// Error messages never include a projected token, credential, or STS body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialError {
    Configuration(&'static str),
    Profile(&'static str),
    TokenUnavailable,
    TokenRequest {
        status: Option<http::StatusCode>,
        detail: String,
    },
    Sts(PublicApiError),
    InvalidStsResponse,
    Expired,
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Configuration(message) => write!(f, "credential configuration: {message}"),
            Self::Profile(message) => write!(f, "credential profile: {message}"),
            Self::TokenUnavailable => f.write_str("web identity token unavailable"),
            Self::TokenRequest { .. } => f.write_str("web identity token request failed"),
            Self::Sts(error) => write!(f, "STS exchange failed: {error}"),
            Self::InvalidStsResponse => f.write_str("invalid STS credentials response"),
            Self::Expired => f.write_str("credentials have expired"),
        }
    }
}

impl std::error::Error for CredentialError {}

#[async_trait]
pub trait CredentialProvider: Send + Sync {
    async fn credentials(&self) -> Result<Credentials, CredentialError>;
}

#[derive(Clone, Debug)]
pub struct ProfileProvider {
    path: PathBuf,
    profile: Option<String>,
}

impl ProfileProvider {
    pub fn new(path: PathBuf, profile: Option<String>) -> Self {
        Self { path, profile }
    }

    pub fn default_context(profile: Option<String>) -> Self {
        Self::new(contexts_file_path(), profile)
    }
}

impl ProfileProvider {
    fn load_credentials(&self) -> Result<Credentials, CredentialError> {
        let file = ContextsFile::load(&self.path).map_err(|error| match error {
            model::Error::InvalidArgument(_) => {
                CredentialError::Profile("contexts.toml must be valid and have mode 0600")
            }
            _ => CredentialError::Profile("cannot read contexts.toml"),
        })?;
        let (_, profile) = file
            .resolve(self.profile.as_deref())
            .map_err(|_| CredentialError::Configuration("context profile not found"))?
            .ok_or(CredentialError::Configuration(
                "no context profile selected",
            ))?;
        let credentials =
            Credentials {
                access_key_id: profile.access_key_id.ok_or(CredentialError::Configuration(
                    "profile access_key_id is missing",
                ))?,
                secret_access_key: profile.secret_access_key.ok_or(
                    CredentialError::Configuration("profile secret_access_key is missing"),
                )?,
                session_token: profile.session_token,
                expires_at: None,
            };
        credentials.validate(0)?;
        Ok(credentials)
    }
}

#[async_trait]
impl CredentialProvider for ProfileProvider {
    async fn credentials(&self) -> Result<Credentials, CredentialError> {
        let provider = self.clone();
        tokio::task::spawn_blocking(move || provider.load_credentials())
            .await
            .map_err(|_| CredentialError::Profile("context read task failed"))?
    }
}

struct StaticProvider(Credentials);

#[async_trait]
impl CredentialProvider for StaticProvider {
    async fn credentials(&self) -> Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

pub type TokenFuture = Pin<Box<dyn Future<Output = Result<SecretString, CredentialError>> + Send>>;
pub type TokenCallback = Arc<dyn Fn() -> TokenFuture + Send + Sync>;

/// File tokens are reread on every exchange (Kubernetes rotates its projection).
/// The callback is the port for the operator's short-lived TokenRequest.
#[derive(Clone)]
pub enum TokenSource {
    File(PathBuf),
    Callback(TokenCallback),
}

impl fmt::Debug for TokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(_) => f.write_str("TokenSource::File"),
            Self::Callback(_) => f.write_str("TokenSource::Callback"),
        }
    }
}

impl TokenSource {
    async fn token(&self) -> Result<SecretString, CredentialError> {
        let token = match self {
            Self::File(path) => {
                let path = path.clone();
                tokio::task::spawn_blocking(move || {
                    let raw = zeroize::Zeroizing::new(
                        model::fs::read_text(&path, MAX_CONFIG_BYTES)
                            .map_err(|_| CredentialError::TokenUnavailable)?,
                    );
                    Ok(SecretString::new(raw.trim()))
                })
                .await
                .map_err(|_| CredentialError::TokenUnavailable)??
            }
            Self::Callback(callback) => callback().await?,
        };
        if token.is_empty() || token.len() > MAX_CONFIG_BYTES {
            return Err(CredentialError::TokenUnavailable);
        }
        Ok(token)
    }
}

pub struct WebIdentityProvider {
    client: HttpClient,
    sts_url: String,
    token_source: TokenSource,
    role_arn: String,
    session_name: String,
}

impl WebIdentityProvider {
    pub fn new(
        client: HttpClient,
        endpoint: &str,
        token_source: TokenSource,
        role_arn: impl Into<String>,
        session_name: impl Into<String>,
    ) -> Result<Self, CredentialError> {
        let origin = super::endpoint_origin(endpoint)
            .map_err(|_| CredentialError::Configuration("invalid STS endpoint"))?;
        let role_arn = role_arn.into();
        let session_name = session_name.into();
        if role_arn.trim().is_empty() || session_name.trim().is_empty() {
            return Err(CredentialError::Configuration(
                "role ARN and session name are required",
            ));
        }
        Ok(Self {
            client,
            sts_url: format!("{origin}{STS_PATH}"),
            token_source,
            role_arn,
            session_name,
        })
    }
}

impl fmt::Debug for WebIdentityProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebIdentityProvider")
            .field("token_source", &self.token_source)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl CredentialProvider for WebIdentityProvider {
    async fn credentials(&self) -> Result<Credentials, CredentialError> {
        let token = match self.token_source.token().await {
            Ok(token) => token,
            Err(error) => {
                model::log::warn(
                    "public-client",
                    "STS web identity exchange failed",
                    &[model::log::Field::display("error", &error)],
                );
                return Err(error);
            }
        };
        model::log::debug(
            "public-client",
            "exchanging web identity token via STS",
            &[
                model::log::Field::str("role_arn", &self.role_arn),
                model::log::Field::str("session_name", &self.session_name),
            ],
        );
        // STS WebIdentity is intentionally unsigned; only the configured edge
        // origin sees this token. No redirects or retry of the issuing POST.
        let mut body = zeroize::Zeroizing::new(String::from(
            "Action=AssumeRoleWithWebIdentity&Version=2011-06-15",
        ));
        for (key, value) in [
            ("RoleArn", self.role_arn.as_str()),
            ("RoleSessionName", self.session_name.as_str()),
            ("WebIdentityToken", token.expose_secret()),
        ] {
            body.push('&');
            body.push_str(key);
            body.push('=');
            body.push_str(&uri_encode(value.as_bytes()));
        }
        let mut request = HttpRequest::post(&self.sts_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .map_err(|_| CredentialError::Configuration("invalid STS request"))?
            .body(body.as_bytes().to_vec());
        request.max_response_bytes = Some(MAX_CONFIG_BYTES);
        let response = match self.client.send(request).await {
            Ok(response) => response,
            Err(error) => {
                let err = CredentialError::Sts(PublicApiError::from_transport(&error));
                model::log::warn(
                    "public-client",
                    "STS web identity exchange failed",
                    &[model::log::Field::display("error", &err)],
                );
                return Err(err);
            }
        };
        if !response.status.is_success() {
            let err = CredentialError::Sts(PublicApiError::from_response(
                contracts::public_api::ServiceId::Sts,
                &response,
            ));
            model::log::warn(
                "public-client",
                "STS web identity exchange failed",
                &[model::log::Field::display("error", &err)],
            );
            return Err(err);
        }
        decode_sts_credentials(&response.body).inspect_err(|err| {
            model::log::warn(
                "public-client",
                "STS web identity exchange failed",
                &[model::log::Field::display("error", err)],
            );
        })
    }
}

fn decode_sts_credentials(body: &[u8]) -> Result<Credentials, CredentialError> {
    let doc = xmltree::Element::parse(body).map_err(|_| CredentialError::InvalidStsResponse)?;
    if doc.name != "AssumeRoleWithWebIdentityResponse" {
        return Err(CredentialError::InvalidStsResponse);
    }
    let credentials = doc
        .get_child("AssumeRoleWithWebIdentityResult")
        .and_then(|result| result.get_child("Credentials"))
        .ok_or(CredentialError::InvalidStsResponse)?;
    let field = |name: &str| {
        credentials
            .get_child(name)
            .and_then(xmltree::Element::get_text)
            .filter(|text| !text.trim().is_empty())
            .map(|text| text.into_owned())
            .ok_or(CredentialError::InvalidStsResponse)
    };
    let expires_at = parse_rfc3339_utc(&field("Expiration")?)
        .map_err(|_| CredentialError::InvalidStsResponse)?;
    let credentials = Credentials {
        access_key_id: field("AccessKeyId")?,
        secret_access_key: SecretString::new(field("SecretAccessKey")?),
        session_token: Some(SecretString::new(field("SessionToken")?)),
        expires_at: Some(expires_at),
    };
    credentials.validate(model::time::now_secs())?;
    Ok(credentials)
}

/// Cache a successful credential until the five-minute refresh boundary.
/// All callers queued behind a refresh share that refresh's result, including
/// failures, rather than issuing parallel (or serial stampede) requests.
pub struct CachingProvider {
    provider: Arc<dyn CredentialProvider>,
    clock: Arc<dyn Clock>,
    generation: AtomicU64,
    state: Mutex<Option<Result<Credentials, CredentialError>>>,
}

impl CachingProvider {
    pub fn new(provider: Arc<dyn CredentialProvider>) -> Self {
        Self::with_clock(provider, Arc::new(SystemClock))
    }

    pub fn with_clock(provider: Arc<dyn CredentialProvider>, clock: Arc<dyn Clock>) -> Self {
        Self {
            provider,
            clock,
            generation: AtomicU64::new(0),
            state: Mutex::new(None),
        }
    }
}

#[async_trait]
impl CredentialProvider for CachingProvider {
    async fn credentials(&self) -> Result<Credentials, CredentialError> {
        let before = self.generation.load(Ordering::Acquire);
        let mut state = self.state.lock().await;
        let now = self.clock.now_secs();
        if let Some(result) = state.as_ref()
            && (result.as_ref().is_ok_and(|creds| creds.fresh_at(now))
                || self.generation.load(Ordering::Acquire) != before)
        {
            let credentials = result.clone()?;
            credentials.validate(now)?;
            return Ok(credentials);
        }
        let result = self.provider.credentials().await.and_then(|creds| {
            creds.validate(self.clock.now_secs())?;
            Ok(creds)
        });
        *state = Some(result.clone());
        self.generation.fetch_add(1, Ordering::Release);
        result
    }
}

/// Default AWS-style chain: complete explicit environment keys, then
/// web identity, then a selected CLI profile. A configured but incomplete
/// higher-priority source fails closed, rather than changing caller identity.
pub fn default_provider(
    client: HttpClient,
    endpoint: &str,
    profile: ProfileProvider,
) -> Result<CachingProvider, CredentialError> {
    default_provider_from(client, endpoint, profile, env_value)
}

fn default_provider_from(
    client: HttpClient,
    endpoint: &str,
    profile: ProfileProvider,
    value: impl Fn(&'static str) -> Result<Option<String>, CredentialError>,
) -> Result<CachingProvider, CredentialError> {
    let provider: Arc<dyn CredentialProvider> = if let Some(credentials) = env_credentials(&value)?
    {
        Arc::new(StaticProvider(credentials))
    } else {
        let role = value("AWS_ROLE_ARN")?;
        let token = value("AWS_WEB_IDENTITY_TOKEN_FILE")?;
        match (role, token) {
            (None, None) => Arc::new(profile),
            (Some(role), Some(token)) => Arc::new(WebIdentityProvider::new(
                client,
                endpoint,
                TokenSource::File(token.into()),
                role,
                value("AWS_ROLE_SESSION_NAME")?.unwrap_or_else(|| "gamja".to_owned()),
            )?),
            _ => {
                return Err(CredentialError::Configuration(
                    "incomplete web identity environment",
                ));
            }
        }
    };
    Ok(CachingProvider::new(provider))
}

fn env_value(name: &'static str) -> Result<Option<String>, CredentialError> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(value)),
        Ok(_) => Err(CredentialError::Configuration(name)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => Err(CredentialError::Configuration(name)),
    }
}

fn env_credentials(
    value: impl Fn(&'static str) -> Result<Option<String>, CredentialError>,
) -> Result<Option<Credentials>, CredentialError> {
    let access_key_id = value("AWS_ACCESS_KEY_ID")?;
    let secret_access_key = value("AWS_SECRET_ACCESS_KEY")?.map(SecretString::new);
    let session_token = value("AWS_SESSION_TOKEN")?.map(SecretString::new);
    match (access_key_id, secret_access_key, session_token) {
        (None, None, None) => Ok(None),
        (Some(access_key_id), Some(secret_access_key), session_token) => Ok(Some(Credentials {
            access_key_id,
            secret_access_key,
            session_token,
            expires_at: None,
        })),
        _ => Err(CredentialError::Configuration(
            "incomplete AWS keys environment",
        )),
    }
}

