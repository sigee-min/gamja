use super::{
    Client, IssuerKeys, IssuerSpec, KeyLookup, OidcConfig, evict_oldest_if_full, issuer_slot, keys,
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

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.load().len()
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, issuer: &str) -> bool {
        self.entries.load().contains_key(issuer)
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
        let fetched = async {
            let (jwks_url, via_override) = if let Some(override_uri) = spec.jwks_uri_override {
                let parsed = spec
                    .endpoint(override_uri, allow_http, true)
                    .map_err(|_| upstream("unapproved OIDC JWKS override URL"))?;
                (parsed, true)
            } else {
                let metadata = self.fetch_discovery(spec, allow_http, false).await?;
                let parsed = spec
                    .endpoint(&metadata.jwks_uri, allow_http, false)
                    .map_err(|_| upstream("unapproved OIDC discovery endpoint"))?;
                (parsed, false)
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
            Ok::<_, Error>((entries, bytes.len(), jwks_uri_str, via_override))
        }
        .await;
        match fetched {
            Ok((entries, length, jwks_uri, via_override)) => {
                let result = entries
                    .iter()
                    .find(|key| key.matches(kid, algorithm))
                    .map(|k| k.key.clone())
                    .ok_or(Error::Unauthorized);
                self.keys.insert_success(
                    epoch,
                    spec.issuer,
                    IssuerKeys {
                        jwks_uri,
                        via_override,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oidc::{KeyCache, MAX_CACHED_ISSUERS};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    fn disc(issuer: &str, suffix: &str) -> Discovery {
        Discovery {
            issuer: issuer.into(),
            authorization_endpoint: None,
            token_endpoint: None,
            jwks_uri: format!("{issuer}/jwks{suffix}"),
            code_challenge_methods_supported: None,
        }
    }
    fn spec(issuer: &str) -> IssuerSpec<'_> {
        IssuerSpec {
            issuer,
            approved_endpoint_origins: &[],
            jwks_uri_override: None,
            cache_ttl: Duration::from_secs(60),
            refresh_cooldown: Duration::from_secs(30),
        }
    }
    fn ikeys(issuer: &str, key: Option<DecodingKey>, future: Instant, now: Instant) -> IssuerKeys {
        IssuerKeys {
            jwks_uri: format!("{issuer}/jwks"),
            via_override: false,
            entries: key
                .map(|k| pki::jwks::DecodedJwk {
                    kid: "kid-1".into(),
                    kind: pki::jwks::JwkKeyKind::Rsa,
                    pinned_alg: Some(Algorithm::RS256),
                    key: k,
                })
                .into_iter()
                .collect(),
            expires: future,
            last_refresh: Some(now),
            failed_at: None,
            bytes: 128,
            seq: 0,
        }
    }

    #[test]
    fn oidc_caches_eviction_epoch_guard_and_waitfree_concurrent_reads() {
        let now = Instant::now();
        let future = now + Duration::from_secs(300);
        let dcache = Arc::new(DiscoveryCache::default());
        let kcache = Arc::new(KeyCache::default());
        let key = DecodingKey::from_secret(b"not-used-as-rsa-only-for-cache-slot").unwrap();

        // Eviction beyond MAX_CACHED_ISSUERS (17) + clear epoch bump.
        let epoch = dcache.epoch();
        for i in 0..20 {
            let iss = format!("https://issuer-{i}.example.com");
            dcache.insert_if_epoch(epoch, iss.clone(), disc(&iss, ""), future, now);
            kcache.insert_success(0, &iss, ikeys(&iss, None, future, now), now);
        }
        assert_eq!(
            (dcache.len(), kcache.len()),
            (MAX_CACHED_ISSUERS, MAX_CACHED_ISSUERS)
        );
        assert!(
            !dcache.contains_key("https://issuer-0.example.com")
                && dcache.contains_key("https://issuer-19.example.com")
        );
        assert!(
            !kcache.contains_key("https://issuer-0.example.com")
                && kcache.contains_key("https://issuer-19.example.com")
        );
        dcache.clear();
        kcache.clear();
        assert!(dcache.len() == 0 && kcache.len() == 0 && dcache.epoch() != epoch);

        // Stale epoch inserts after clear() are dropped.
        let stale_d = dcache.epoch();
        let KeyLookup::Fetch { epoch: stale_k } = kcache
            .check_under_refresh_lock(
                &spec("https://stale.example.com"),
                "kid-1",
                Algorithm::RS256,
                now,
            )
            .unwrap()
        else {
            panic!("expected miss");
        };
        dcache.clear();
        kcache.clear();
        dcache.insert_if_epoch(
            stale_d,
            "https://stale.example.com".into(),
            disc("https://stale.example.com", ""),
            future,
            now,
        );
        kcache.insert_success(
            stale_k,
            "https://stale.example.com",
            ikeys("https://stale.example.com", Some(key.clone()), future, now),
            now,
        );
        assert_eq!((dcache.len(), kcache.len()), (0, 0));

        // Concurrent wait-free reads across all 17 slots during updates.
        let issuers: Vec<String> = (0..MAX_CACHED_ISSUERS)
            .map(|i| format!("https://workload-{i}.example.com"))
            .collect();
        let de = dcache.epoch();
        for iss in &issuers {
            dcache.insert_if_epoch(de, iss.clone(), disc(iss, ""), future, now);
            let KeyLookup::Fetch { epoch: ke } = kcache
                .check_under_refresh_lock(&spec(iss), "kid-1", Algorithm::RS256, now)
                .unwrap()
            else {
                panic!("unexpected hit");
            };
            kcache.insert_success(ke, iss, ikeys(iss, Some(key.clone()), future, now), now);
        }
        let (stop, started) = (AtomicBool::new(false), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    started.fetch_add(1, Ordering::AcqRel);
                    let mut reads = 0usize;
                    while reads < 32 || !stop.load(Ordering::Acquire) {
                        let iss = &issuers[reads % issuers.len()];
                        assert_eq!(dcache.get(iss, Instant::now()).unwrap().issuer, *iss);
                        assert!(
                            kcache
                                .get(&spec(iss), "kid-1", Algorithm::RS256, Instant::now())
                                .is_some()
                        );
                        assert_eq!(kcache.stats().0, MAX_CACHED_ISSUERS);
                        reads += 1;
                    }
                });
            }
            while started.load(Ordering::Acquire) < 4 {
                std::thread::yield_now();
            }
            for r in 0..8 {
                let iss = &issuers[r % issuers.len()];
                dcache.insert_if_epoch(
                    dcache.epoch(),
                    iss.clone(),
                    disc(iss, &format!("?v={r}")),
                    Instant::now() + Duration::from_secs(300),
                    Instant::now(),
                );
                assert!(dcache.len() <= MAX_CACHED_ISSUERS && kcache.len() <= MAX_CACHED_ISSUERS);
            }
            stop.store(true, Ordering::Release);
        });
        dcache.clear();
        kcache.clear();
        assert_eq!(kcache.stats(), (0, 0));
    }

    #[test]
    fn idp_transport_failures_are_upstream_not_caller_auth() {
        use transport::http_client::HttpClientError as E;
        for err in [
            E::Connect("refused".into()),
            E::Timeout,
            E::Transport("reset".into()),
            E::Untrusted("unknown CA".into()),
            E::Tls("handshake".into()),
        ] {
            let mapped = idp_transport_error(&err, "OIDC token endpoint unavailable");
            assert!(matches!(mapped, Error::Backend(_)), "{err:?} -> {mapped:?}");
            assert_eq!(mapped.to_string(), "OIDC token endpoint unavailable");
        }
        assert_eq!(
            idp_transport_error(&E::BodyTooLarge(1), "x").to_string(),
            "OIDC provider document unavailable or oversized"
        );
    }

    struct MockDns(Vec<std::net::SocketAddr>);

    impl transport::http_client::HostResolver for MockDns {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _is_https: bool,
        ) -> transport::http_client::ResolveFuture<'a> {
            let addrs = self.0.clone();
            Box::pin(async move { Ok(addrs) })
        }
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn oidc_client_blocks_ssrf_urls_and_dns_rebinding() {
        let client = Client::new(false).unwrap();
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/idp",
            "https://127.0.0.1/idp",
            "https://10.0.0.1/idp",
            "https://[::ffff:127.0.0.1]/idp",
            "https://0x7f000001/idp",
            "https://user:pass@example.com/idp",
        ] {
            assert!(
                client.probe_discovery(bad, None, false).await.is_err(),
                "probe_discovery must reject {bad}"
            );
            assert!(
                client.fetch_bounded_text(bad, false, 4096).await.is_err(),
                "fetch_bounded_text must reject {bad}"
            );
        }

        // DNS rebinding to loopback or IMDS fails closed before TCP connect.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lp_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let srv = tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });
        for target in [
            lp_addr,
            std::net::SocketAddr::new("169.254.169.254".parse().unwrap(), 443),
            std::net::SocketAddr::new("10.0.0.1".parse().unwrap(), 443),
            std::net::SocketAddr::new("::ffff:127.0.0.1".parse().unwrap(), lp_addr.port()),
        ] {
            let rebind_client =
                Client::with_resolver(false, Arc::new(MockDns(vec![target]))).unwrap();
            let url = format!(
                "https://idp.rebind.example.com:{}/metadata.xml",
                target.port()
            );
            assert!(
                rebind_client
                    .fetch_bounded_text(&url, false, 4096)
                    .await
                    .is_err(),
                "DNS rebind to {target} must fail closed"
            );
            assert!(
                rebind_client
                    .probe_discovery(
                        &format!("https://idp.rebind.example.com:{}", target.port()),
                        None,
                        false
                    )
                    .await
                    .is_err(),
                "OIDC discovery DNS rebind to {target} must fail closed"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "loopback socket must never be contacted on OIDC/SAML DNS rebinding"
        );
        srv.abort();
    }

    #[test]
    fn bounded_helpers_preserve_owned_bytes_and_error_classification() {
        use transport::http_client::{HeaderMap, HttpResponse, StatusCode};

        let body = Bytes::from(b"{\"issuer\":\"https://idp.example\"}".to_vec());
        let expected_ptr = body.as_ptr();
        let expected_len = body.len();

        let out = bounded(HttpResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: body.clone(),
        })
        .unwrap();
        assert_eq!(out.as_ptr(), expected_ptr);
        assert_eq!(out.len(), expected_len);

        let doc_out = bounded_document(HttpResponse {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body,
        })
        .unwrap();
        assert_eq!(doc_out.as_ptr(), expected_ptr);
        assert_eq!(doc_out.len(), expected_len);

        for status in [
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
        ] {
            for res in [
                bounded(HttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                }),
                bounded_document(HttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                }),
            ] {
                let err = res.unwrap_err();
                assert!(matches!(err, Error::Backend(_)), "{status}: {err:?}");
                assert_eq!(err.to_string(), "OIDC provider unavailable");
            }
        }

        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::NOT_FOUND,
        ] {
            assert!(matches!(
                bounded(HttpResponse {
                    status,
                    headers: HeaderMap::new(),
                    body: Bytes::new(),
                }),
                Err(Error::Unauthorized)
            ));
            let doc_err = bounded_document(HttpResponse {
                status,
                headers: HeaderMap::new(),
                body: Bytes::new(),
            })
            .unwrap_err();
            assert!(
                matches!(doc_err, Error::Backend(_)),
                "{status}: {doc_err:?}"
            );
            assert_eq!(
                doc_err.to_string(),
                "OIDC provider document unavailable or oversized"
            );
        }
    }

    #[allow(clippy::disallowed_methods)]
    async fn spawn_mock_http<F>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(&str) -> (u16, Vec<u8>) + Send + Sync + 'static,
    {
        use http_body_util::Full;
        use hyper::{Response, server::conn::http1, service::service_fn};
        use hyper_util::rt::TokioIo;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req| {
                                let (status, body) = handler(req.uri().path());
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });
        (format!("http://{addr}"), task)
    }

    #[tokio::test]
    async fn probe_and_interactive_runtime_share_discovery_policy() {
        let origin = Arc::new(std::sync::OnceLock::<String>::new());
        let server_origin = origin.clone();
        let (base, server) = spawn_mock_http(move |path| {
            let tenant = path
                .strip_suffix("/.well-known/openid-configuration")
                .unwrap();
            let issuer = format!("{}{tenant}", server_origin.get().unwrap());
            let mut doc = serde_json::json!({
                "issuer": issuer,
                "authorization_endpoint": format!("{issuer}/start?secret=private"),
                "token_endpoint": format!("{issuer}/exchange"),
                "jwks_uri": format!("{issuer}/keys"),
                "code_challenge_methods_supported": ["S256"]
            });
            match tenant {
                "/no-auth" => doc["authorization_endpoint"] = serde_json::Value::Null,
                "/no-token" => doc["token_endpoint"] = serde_json::Value::Null,
                "/blank" => doc["token_endpoint"] = " ".into(),
                "/issuer" => doc["issuer"] = "https://private.example.org".into(),
                "/slash" => doc["issuer"] = format!("{issuer}/").into(),
                "/plain" => doc["code_challenge_methods_supported"] = serde_json::json!(["plain"]),
                "/limit" => {
                    doc["code_challenge_methods_supported"] = serde_json::json!(vec!["S256"; 16])
                }
                "/overflow" => {
                    doc["code_challenge_methods_supported"] = serde_json::json!(vec!["S256"; 17])
                }
                "/cross" => doc["jwks_uri"] = "https://keys.example.org/public".into(),
                "/blocked" => doc["token_endpoint"] = "http://169.254.169.254/private".into(),
                "/bad-json" => return (200, b"private".to_vec()),
                "/down" => return (503, b"private".to_vec()),
                _ => {}
            }
            (200, doc.to_string().into_bytes())
        })
        .await;
        origin.set(base.clone()).unwrap();
        let client = Client::new(true).unwrap();
        for tenant in [
            "orchid-49",
            "limit",
            "no-auth",
            "no-token",
            "blank",
            "issuer",
            "slash",
            "plain",
            "overflow",
            "blocked",
            "bad-json",
            "down",
        ] {
            let issuer = format!("{base}/{tenant}");
            let config = OidcConfig::new(&issuer, "tenant-app");
            if tenant == "plain" {
                client
                    .fetch_discovery(&spec(&issuer), true, false)
                    .await
                    .unwrap();
            }
            let probe = client.probe_discovery(&issuer, None, true).await;
            let runtime = client.metadata(&config, true).await;
            assert_eq!(probe.is_ok(), runtime.is_ok(), "{tenant}");
            if matches!(tenant, "orchid-49" | "limit") {
                assert_eq!(
                    probe.unwrap().authorization_endpoint,
                    format!("{issuer}/start")
                );
                assert_eq!(
                    runtime.unwrap().authorization_endpoint,
                    format!("{issuer}/start?secret=private")
                );
            } else {
                let reason = probe.err().unwrap();
                assert!(!reason.contains("private") && !reason.contains(&base));
                if tenant == "down" {
                    assert_eq!(reason, "OIDC discovery unavailable or oversized");
                }
            }
        }
        let issuer = format!("{base}/cross");
        let mut config = OidcConfig::new(&issuer, "tenant-app");
        config
            .approved_endpoint_origins
            .push("https://keys.example.org".into());
        assert!(
            client
                .probe_discovery(&issuer, Some(&config), true)
                .await
                .is_ok()
        );
        assert!(!client.discovery.contains_key(&issuer));
        assert!(client.metadata(&config, true).await.is_ok());
        config.issuer = format!("{base}/other");
        assert!(
            client
                .probe_discovery(&issuer, Some(&config), true)
                .await
                .is_err()
        );
        assert!(
            client
                .metadata(&OidcConfig::new(&issuer, "tenant-app"), true)
                .await
                .is_err()
        );
        server.abort();
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods)]
    async fn bounded_discovery_jwks_token_exchange_and_text_fetch_enforce_caps_and_errors() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

        let signing = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let x = URL_SAFE_NO_PAD.encode(signing.verifying_key().as_bytes());
        let jwks_body = format!(
            "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"kid-1\",\"use\":\"sig\",\"alg\":\"EdDSA\",\"x\":\"{x}\"}}]}}"
        );
        let jwks_len = jwks_body.len();
        let (base, srv) = spawn_mock_http(move |path| match path {
            "/ok/.well-known/openid-configuration" => {
                // Returned dynamically below via second server; unused here.
                (404, Vec::new())
            }
            "/text-ok" => (200, b"<EntityDescriptor/>".to_vec()),
            "/text-invalid-utf8" => (200, vec![0xff, 0xfe, 0xfd]),
            "/text-oversized" => (200, vec![b'a'; 65]),
            "/text-404" => (404, b"not found".to_vec()),
            "/text-503" => (503, b"unavailable".to_vec()),
            "/jwks-ok" => (200, jwks_body.as_bytes().to_vec()),
            "/jwks-oversized" => (200, vec![b' '; 64 * 1024 + 1]),
            "/discovery-oversized/.well-known/openid-configuration" => {
                (200, vec![b' '; 32 * 1024 + 1])
            }
            _ => (404, Vec::new()),
        })
        .await;

        let client = Client::new(true).unwrap();

        // Text-fetch boundary: valid UTF-8, invalid UTF-8, cap exceeded, 404, 503.
        assert_eq!(
            client
                .fetch_bounded_text(&format!("{base}/text-ok"), true, 64)
                .await
                .unwrap(),
            "<EntityDescriptor/>"
        );
        let err = client
            .fetch_bounded_text(&format!("{base}/text-invalid-utf8"), true, 64)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidArgument(_)));
        assert_eq!(err.to_string(), "invalid argument: metadata must be UTF-8");

        let err = client
            .fetch_bounded_text(&format!("{base}/text-oversized"), true, 64)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Backend(_)));
        assert_eq!(
            err.to_string(),
            "OIDC provider document unavailable or oversized"
        );

        let err = client
            .fetch_bounded_text(&format!("{base}/text-404"), true, 64)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Backend(_)));
        assert_eq!(
            err.to_string(),
            "OIDC provider document unavailable or oversized"
        );

        let err = client
            .fetch_bounded_text(&format!("{base}/text-503"), true, 64)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Backend(_)));
        assert_eq!(err.to_string(), "OIDC provider unavailable");

        // Oversized discovery document (> 32 KiB) fails with Backend oversized error.
        let oversized_iss = format!("{base}/discovery-oversized");
        let err = client
            .fetch_discovery(&spec(&oversized_iss), true, false)
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::Backend(_)));
        assert_eq!(
            err.to_string(),
            "OIDC provider document unavailable or oversized"
        );

        // JWKS fetch parses borrowed bytes directly and records exact byte size.
        let jwks_override = format!("{base}/jwks-ok");
        let mut jwks_spec = spec(&base);
        jwks_spec.jwks_uri_override = Some(&jwks_override);
        client
            .key(
                &jwks_spec,
                &[Algorithm::EdDSA],
                true,
                "kid-1",
                Algorithm::EdDSA,
            )
            .await
            .unwrap();
        assert_eq!(client.keys.stats(), (1, jwks_len));

        // Oversized JWKS (> 64 KiB) fails closed with Backend oversized error.
        let oversized_jwks = format!("{base}/jwks-oversized");
        let oversized_jwks_iss = format!("{base}/oversized-jwks-issuer");
        let mut oversized_spec = spec(&oversized_jwks_iss);
        oversized_spec.jwks_uri_override = Some(&oversized_jwks);
        let err = client
            .key(
                &oversized_spec,
                &[Algorithm::EdDSA],
                true,
                "kid-1",
                Algorithm::EdDSA,
            )
            .await
            .err()
            .unwrap();
        assert!(matches!(err, Error::Backend(_)));
        assert_eq!(
            err.to_string(),
            "OIDC provider document unavailable or oversized"
        );

        srv.abort();

        // Interactive discovery + token exchange (200, 400 -> Unauthorized, 503 -> Backend, oversized -> Backend).
        let token_mode = Arc::new(AtomicUsize::new(0));
        let token_mode_bg = Arc::clone(&token_mode);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp_addr = listener.local_addr().unwrap();
        let idp_base = format!("http://{idp_addr}");
        let idp_base_bg = idp_base.clone();
        let idp_srv = tokio::spawn(async move {
            use http_body_util::Full;
            use hyper::{Response, server::conn::http1, service::service_fn};
            use hyper_util::rt::TokioIo;

            while let Ok((stream, _)) = listener.accept().await {
                let idp_base = idp_base_bg.clone();
                let mode = Arc::clone(&token_mode_bg);
                tokio::spawn(async move {
                    let _ = http1::Builder::new()
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req| {
                                let (status, body) = match req.uri().path() {
                                    "/.well-known/openid-configuration" => (
                                        200,
                                        format!(
                                            "{{\"issuer\":\"{idp_base}\",\"authorization_endpoint\":\"{idp_base}/authorize\",\"token_endpoint\":\"{idp_base}/token\",\"jwks_uri\":\"{idp_base}/jwks\",\"code_challenge_methods_supported\":[\"S256\"]}}"
                                        )
                                        .into_bytes(),
                                    ),
                                    "/token" => match mode.load(Ordering::Acquire) {
                                        0 => (200, b"{\"id_token\":\"tok.abc.def\"}".to_vec()),
                                        1 => (400, b"{\"error\":\"invalid_grant\"}".to_vec()),
                                        2 => (503, b"overloaded".to_vec()),
                                        _ => (200, vec![b' '; 64 * 1024 + 1]),
                                    },
                                    _ => (404, Vec::new()),
                                };
                                async move {
                                    Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(status)
                                            .body(Full::new(Bytes::from(body)))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let oidc_cfg = OidcConfig::new(&idp_base, "client-1");
        let probed = client.probe_discovery(&idp_base, None, true).await.unwrap();
        assert_eq!(probed.issuer, idp_base);
        assert_eq!(probed.jwks_uri, format!("{idp_base}/jwks"));

        assert_eq!(
            client
                .exchange(&oidc_cfg, true, "http://127.0.0.1/cb", "code-1", "ver-1")
                .await
                .unwrap(),
            "tok.abc.def"
        );

        token_mode.store(1, Ordering::Release);
        assert!(matches!(
            client
                .exchange(&oidc_cfg, true, "http://127.0.0.1/cb", "code-1", "ver-1")
                .await,
            Err(Error::Unauthorized)
        ));

        token_mode.store(2, Ordering::Release);
        let err = client
            .exchange(&oidc_cfg, true, "http://127.0.0.1/cb", "code-1", "ver-1")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Backend(_)));
        assert_eq!(err.to_string(), "OIDC provider unavailable");

        token_mode.store(3, Ordering::Release);
        let err = client
            .exchange(&oidc_cfg, true, "http://127.0.0.1/cb", "code-1", "ver-1")
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Backend(_)));
        assert_eq!(
            err.to_string(),
            "OIDC provider document unavailable or oversized"
        );

        idp_srv.abort();
    }
}
