use super::{
    Client, IssuerKeys, IssuerSpec, JwksSource, KeyLookup, OidcConfig, evict_oldest_if_full,
    issuer_slot, keys,
};
use arc_swap::ArcSwap;
use bytes::Bytes;
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, Result};
use parking_lot::Mutex as SyncMutex;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

#[derive(Clone, Deserialize)]
pub(crate) struct Discovery {
    pub(crate) issuer: String,
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    #[serde(default)]
    pub token_endpoint: Option<String>,
    pub(crate) jwks_uri: String,
    #[serde(default)]
    code_challenge_methods_supported: Option<Vec<String>>,
}

#[derive(Clone)]
pub(crate) struct InteractiveDiscovery {
    pub issuer: String,
    pub jwks_uri: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
}

#[derive(Clone)]
struct CachedDiscovery {
    value: Discovery,
    expires: Instant,
    seq: u64,
}

#[derive(Default)]
pub(super) struct DiscoveryCache {
    entries: ArcSwap<BTreeMap<String, Arc<CachedDiscovery>>>,
    epoch: AtomicU64,
    write: SyncMutex<u64>,
}

impl DiscoveryCache {
    pub(super) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(super) fn clear(&self) {
        let _guard = self.write.lock();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.entries.store(Arc::new(BTreeMap::new()));
    }

    fn get(&self, issuer: &str, now: Instant) -> Option<Discovery> {
        self.entries
            .load()
            .get(issuer)
            .filter(|cached| cached.expires > now)
            .map(|cached| cached.value.clone())
    }

    pub(super) fn insert_if_epoch(
        &self,
        expected_epoch: u64,
        issuer: String,
        value: Discovery,
        expires: Instant,
        now: Instant,
    ) {
        let mut next_seq = self.write.lock();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let mut map = (**self.entries.load()).clone();
        evict_oldest_if_full(&mut map, &issuer, now, |v| v.expires, |v| v.seq);
        *next_seq = next_seq.wrapping_add(1);
        map.insert(
            issuer,
            Arc::new(CachedDiscovery {
                value,
                expires,
                seq: *next_seq,
            }),
        );
        self.entries.store(Arc::new(map));
    }
}

enum DiscoveryFailure {
    Issuer,
    Transport(Error),
    Metadata(&'static str),
}

impl DiscoveryFailure {
    fn diagnostic(self) -> &'static str {
        match self {
            Self::Issuer => "invalid OIDC issuer URL",
            Self::Transport(_) => "OIDC discovery unavailable or oversized",
            Self::Metadata(reason) => reason,
        }
    }
}

impl From<DiscoveryFailure> for Error {
    fn from(failure: DiscoveryFailure) -> Self {
        match failure {
            DiscoveryFailure::Issuer => Error::Unauthorized,
            DiscoveryFailure::Transport(error) => error,
            DiscoveryFailure::Metadata(reason) => upstream(reason),
        }
    }
}

impl IssuerSpec<'_> {
    fn validate_discovery(
        &self,
        doc: &Discovery,
        allow_http: bool,
        require_pkce: bool,
    ) -> std::result::Result<(), DiscoveryFailure> {
        if doc.issuer != self.issuer {
            return Err(DiscoveryFailure::Metadata("OIDC discovery issuer mismatch"));
        }
        if doc
            .code_challenge_methods_supported
            .as_ref()
            .is_some_and(|methods| {
                methods.len() > 16
                    || (require_pkce && !methods.iter().any(|method| method == "S256"))
            })
        {
            return Err(DiscoveryFailure::Metadata(
                "invalid OIDC discovery PKCE methods",
            ));
        }
        for endpoint in [
            doc.authorization_endpoint.as_deref(),
            doc.token_endpoint.as_deref(),
            Some(doc.jwks_uri.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            self.endpoint(endpoint, allow_http, false)
                .map_err(|_| DiscoveryFailure::Metadata("unapproved OIDC discovery endpoint"))?;
        }
        Ok(())
    }
}

impl Discovery {
    fn interactive(self) -> std::result::Result<InteractiveDiscovery, DiscoveryFailure> {
        Ok(InteractiveDiscovery {
            issuer: self.issuer,
            jwks_uri: self.jwks_uri,
            authorization_endpoint: self.authorization_endpoint.ok_or(
                DiscoveryFailure::Metadata("OIDC discovery missing authorization_endpoint"),
            )?,
            token_endpoint: self.token_endpoint.ok_or(DiscoveryFailure::Metadata(
                "OIDC discovery missing token_endpoint",
            ))?,
        })
    }
}

impl Client {
    pub(crate) async fn fetch_bounded_text(
        &self,
        raw_url: &str,
        allow_http: bool,
        max_bytes: usize,
    ) -> Result<String> {
        let trimmed = raw_url.trim();
        contracts::ssrf::validate_external_url(trimmed, allow_http)
            .map_err(|_| Error::InvalidArgument("disallowed metadata URL".into()))?;
        let parsed = url::Url::parse(trimmed)
            .map_err(|_| Error::InvalidArgument("invalid metadata URL".into()))?;
        if parsed.fragment().is_some() {
            return Err(Error::InvalidArgument("disallowed metadata URL".into()));
        }
        let req =
            transport::http_client::HttpRequest::get(parsed.as_str()).max_response_bytes(max_bytes);
        let bytes =
            fetch_bounded_document(&self.http, req, "metadata transport unavailable").await?;
        std::str::from_utf8(&bytes)
            .map(str::to_owned)
            .map_err(|_| Error::InvalidArgument("metadata must be UTF-8".into()))
    }

    pub(crate) async fn probe_discovery(
        &self,
        issuer_url: &str,
        active: Option<&OidcConfig>,
        allow_http: bool,
    ) -> std::result::Result<InteractiveDiscovery, &'static str> {
        let spec = IssuerSpec::for_probe(issuer_url, active);
        let mut doc = self
            .fetch_fresh_discovery(&spec, allow_http, true)
            .await
            .and_then(Discovery::interactive)
            .map_err(DiscoveryFailure::diagnostic)?;
        // Endpoint queries may contain credentials. Only runtime needs them.
        for endpoint in [
            &mut doc.authorization_endpoint,
            &mut doc.token_endpoint,
            &mut doc.jwks_uri,
        ] {
            if let Some(query) = endpoint.find('?') {
                endpoint.truncate(query);
            }
        }
        Ok(doc)
    }

    async fn fetch_fresh_discovery(
        &self,
        spec: &IssuerSpec<'_>,
        allow_http: bool,
        require_pkce: bool,
    ) -> std::result::Result<Discovery, DiscoveryFailure> {
        super::validate_issuer_url(spec.issuer, allow_http, "invalid OIDC issuer")
            .map_err(|_| DiscoveryFailure::Issuer)?;
        contracts::ssrf::validate_external_url(spec.issuer, allow_http)
            .map_err(|_| DiscoveryFailure::Issuer)?;
        let url = format!(
            "{}/.well-known/openid-configuration",
            spec.issuer.trim_end_matches('/')
        );
        spec.endpoint(&url, allow_http, false)
            .map_err(|_| DiscoveryFailure::Issuer)?;
        let bytes = fetch_bounded_document(
            &self.http,
            transport::http_client::HttpRequest::get(url).max_response_bytes(32 * 1024),
            "OIDC discovery transport unavailable",
        )
        .await
        .map_err(DiscoveryFailure::Transport)?;
        let value: Discovery = serde_json::from_slice(&bytes)
            .map_err(|_| DiscoveryFailure::Metadata("invalid OIDC discovery document"))?;
        spec.validate_discovery(&value, allow_http, require_pkce)?;
        Ok(value)
    }

    pub(super) async fn fetch_discovery(
        &self,
        spec: &IssuerSpec<'_>,
        allow_http: bool,
        require_pkce: bool,
    ) -> Result<Discovery> {
        // The cache is shared with workload verification and keyed only by issuer.
        let cached = |now| -> Result<Option<Discovery>> {
            let value = self.discovery.get(spec.issuer, now);
            if let Some(doc) = &value {
                spec.validate_discovery(doc, allow_http, require_pkce)?;
            }
            Ok(value)
        };
        if let Some(value) = cached(Instant::now())? {
            return Ok(value);
        }
        let _refresh = self.discovery_refresh[issuer_slot(spec.issuer)]
            .lock()
            .await;
        let now = Instant::now();
        if let Some(value) = cached(now)? {
            return Ok(value);
        }
        let epoch = self.discovery.epoch();
        let value = self
            .fetch_fresh_discovery(spec, allow_http, require_pkce)
            .await?;
        self.discovery.insert_if_epoch(
            epoch,
            spec.issuer.to_owned(),
            value.clone(),
            Instant::now() + spec.cache_ttl,
            now,
        );
        Ok(value)
    }

    pub(crate) async fn metadata(
        &self,
        config: &OidcConfig,
        allow_http: bool,
    ) -> Result<InteractiveDiscovery> {
        let spec = IssuerSpec::from_oidc(config);
        Ok(self
            .fetch_discovery(&spec, allow_http, true)
            .await?
            .interactive()?)
    }

    pub(super) async fn key(
        &self,
        spec: &IssuerSpec<'_>,
        cache_algorithms: &[Algorithm],
        allow_http: bool,
        kid: &str,
        algorithm: Algorithm,
    ) -> Result<DecodingKey> {
        if let Some(key) = self.keys.get(spec, kid, algorithm, Instant::now()) {
            return Ok(key);
        }
        let _refresh = self.keys_refresh[issuer_slot(spec.issuer)].lock().await;
        let now = Instant::now();
        let epoch = match self
            .keys
            .check_under_refresh_lock(spec, kid, algorithm, now)?
        {
            KeyLookup::Hit(key) => return Ok(key),
            KeyLookup::Fetch { epoch } => epoch,
        };
        if let JwksSource::Pinned(raw_jwks) = spec.jwks_source {
            let entries =
                keys::parse_pinned(raw_jwks, cache_algorithms).map_err(|_| Error::Unauthorized)?;
            let result = entries
                .iter()
                .find(|key| key.matches(kid, algorithm))
                .map(|k| k.key.clone())
                .ok_or(Error::Unauthorized);
            self.keys.insert_success(
                epoch,
                spec.issuer,
                IssuerKeys {
                    source: spec.jwks_source.to_cached(),
                    entries,
                    expires: Instant::now() + spec.cache_ttl,
                    last_refresh: Some(now),
                    failed_at: None,
                    bytes: raw_jwks.len(),
                    seq: 0,
                },
                now,
            );
            return result;
        }
        let fetched = async {
            let jwks_url = match spec.jwks_source {
                JwksSource::UriOverride(override_uri) => spec
                    .endpoint(override_uri, allow_http, true)
                    .map_err(|_| upstream("unapproved OIDC JWKS override URL"))?,
                JwksSource::Discovery => {
                    let metadata = self.fetch_discovery(spec, allow_http, false).await?;
                    spec.endpoint(&metadata.jwks_uri, allow_http, false)
                        .map_err(|_| upstream("unapproved OIDC discovery endpoint"))?
                }
                JwksSource::Pinned(_) => unreachable!("handled above without network fetch"),
            };
            let jwks_uri_str = jwks_url.as_str().to_owned();
            let bytes = fetch_bounded_document(
                &self.http,
                transport::http_client::HttpRequest::get(&jwks_uri_str)
                    .max_response_bytes(64 * 1024),
                "OIDC JWKS transport unavailable",
            )
            .await?;
            let entries = keys::parse(&bytes, cache_algorithms)
                .map_err(|_| upstream("invalid OIDC JWKS document"))?;
            Ok::<_, Error>((entries, bytes.len()))
        }
        .await;
        match fetched {
            Ok((entries, length)) => {
                let result = entries
                    .iter()
                    .find(|key| key.matches(kid, algorithm))
                    .map(|k| k.key.clone())
                    .ok_or(Error::Unauthorized);
                self.keys.insert_success(
                    epoch,
                    spec.issuer,
                    IssuerKeys {
                        source: spec.jwks_source.to_cached(),
                        entries,
                        expires: Instant::now() + spec.cache_ttl,
                        last_refresh: Some(now),
                        failed_at: None,
                        bytes: length,
                        seq: 0,
                    },
                    now,
                );
                result
            }
            Err(error) => {
                let is_upstream = matches!(error, Error::Backend(_) | Error::Io(_));
                self.keys.record_failure(epoch, spec, is_upstream, now);
                Err(error)
            }
        }
    }

    pub(crate) async fn exchange(
        &self,
        config: &OidcConfig,
        allow_http: bool,
        redirect: &str,
        code: &str,
        verifier: &str,
    ) -> Result<String> {
        let metadata = self.metadata(config, allow_http).await?;
        let form_body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("client_id", &config.client_id)
                .append_pair("redirect_uri", redirect)
                .append_pair("code", code)
                .append_pair("code_verifier", verifier);
            if config.client_secret_post
                && let Some(secret) = &config.client_secret
            {
                form.append_pair("client_secret", secret);
            }
            form.finish()
        };
        let mut request = transport::http_client::HttpRequest::post(metadata.token_endpoint)
            .header("content-type", "application/x-www-form-urlencoded")
            .map_err(|_| Error::Unauthorized)?
            .body(Bytes::from(form_body))
            .max_response_bytes(64 * 1024);
        if !config.client_secret_post
            && let Some(secret) = &config.client_secret
        {
            request = request
                .basic_auth(&component(&config.client_id), Some(&component(secret)))
                .map_err(|_| Error::Unauthorized)?;
        }
        let resp = self
            .http
            .send(request)
            .await
            .map_err(|err| idp_transport_error(&err, "OIDC token endpoint unavailable"))?;
        let bytes = bounded(resp)?;
        #[derive(Deserialize)]
        struct Tokens {
            id_token: String,
        }
        let tokens: Tokens = serde_json::from_slice(&bytes).map_err(|_| Error::Unauthorized)?;
        if tokens.id_token.len() > 16 * 1024 {
            return Err(Error::Unauthorized);
        }
        Ok(tokens.id_token)
    }
}

fn component(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn upstream(message: &'static str) -> Error {
    Error::backend_message(message)
}

async fn fetch_bounded_document(
    http: &transport::http_client::HttpClient,
    req: transport::http_client::HttpRequest,
    transport_err: &'static str,
) -> Result<Bytes> {
    match http.send(req).await {
        Ok(resp) => bounded_document(resp),
        Err(err) => Err(idp_transport_error(&err, transport_err)),
    }
}

/// Single mapping of an identity-provider transport failure.
///
/// Every `HttpClientError` while talking to the IdP is an upstream
/// availability failure (`Backend`, counted by the key cache as upstream),
/// never a caller authentication failure: an outage must not surface as
/// `401`. The text is static so IdP addresses and TLS details never reach
/// the caller; every IdP request is retried by the caller from scratch, so
/// the delivery ambiguity of the failure does not change the decision.
fn idp_transport_error(
    err: &transport::http_client::HttpClientError,
    context: &'static str,
) -> Error {
    match err {
        transport::http_client::HttpClientError::BodyTooLarge(_) => {
            upstream("OIDC provider document unavailable or oversized")
        }
        _ => upstream(context),
    }
}

fn bounded_document(response: transport::http_client::HttpResponse) -> Result<Bytes> {
    bounded(response).map_err(|error| {
        if matches!(error, Error::Unauthorized) {
            upstream("OIDC provider document unavailable or oversized")
        } else {
            error
        }
    })
}

fn bounded(response: transport::http_client::HttpResponse) -> Result<Bytes> {
    if response.status.is_server_error()
        || response.status == transport::http_client::StatusCode::TOO_MANY_REQUESTS
    {
        return Err(upstream("OIDC provider unavailable"));
    }
    if !response.status.is_success() {
        return Err(Error::Unauthorized);
    }
    Ok(response.body)
}
