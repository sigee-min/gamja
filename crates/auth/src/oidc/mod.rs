//! OIDC code/PKCE flow and public-key JWT verification with bounded discovery/JWKS.

mod claims;
mod discovery;
pub(crate) mod idp_store;
mod interactive;
mod verify;

use arc_swap::ArcSwap;
use contracts::ops::MAX_WORKLOAD_OIDC_ISSUERS;
use discovery::DiscoveryCache;
pub use idp_store::validate_workload_issuer_list;
pub(crate) use idp_store::{
    IdpOidcStore, WORKLOAD_OIDC_CACHE_TTL, WORKLOAD_OIDC_REFRESH_COOLDOWN, algorithm_name,
    parse_workload_algorithms,
};
pub use interactive::OidcConfig;
pub(crate) use interactive::parse_oidc_algorithm;
pub use jsonwebtoken::Algorithm as JwtAlgorithm;
use jsonwebtoken::{Algorithm, DecodingKey};
use model::{Error, Result};
use parking_lot::Mutex as SyncMutex;
pub(crate) use pki::jwks::DecodedJwk as CachedKey;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::Mutex;

/// Maximum number of issuers cached simultaneously (1 Primary OIDC + 16 Workload OIDC).
pub(crate) const MAX_CACHED_ISSUERS: usize = 1 + MAX_WORKLOAD_OIDC_ISSUERS;

/// Strictly parse an administrator-pinned public JWKS document, rejecting any
/// skipped, unsupported, or disallowed keys.
pub(super) fn parse_pinned_jwks(
    raw: &str,
    allowed_algorithms: &[Algorithm],
) -> Result<Vec<CachedKey>> {
    let parsed = pki::jwks::parse_jwks(raw.as_bytes(), allowed_algorithms)
        .map_err(|_| Error::InvalidArgument("invalid workload OIDC pinned_jwks".into()))?;
    #[derive(serde::Deserialize)]
    struct RawKeyCount {
        keys: Vec<serde::de::IgnoredAny>,
    }
    let raw_count = serde_json::from_str::<RawKeyCount>(raw)
        .map_err(|_| Error::InvalidArgument("invalid workload OIDC pinned_jwks".into()))?
        .keys
        .len();
    if parsed.len() != raw_count {
        return Err(Error::InvalidArgument(
            "workload OIDC pinned_jwks contains unsupported or disallowed keys".into(),
        ));
    }
    Ok(parsed)
}

pub(super) fn validate_issuer_url(raw: &str, allow_http: bool, label: &'static str) -> Result<()> {
    let parsed = url::Url::parse(raw).map_err(|_| Error::InvalidArgument(label.into()))?;
    if raw.len() > 2048
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
        || !crate::secure_url(&parsed, allow_http)
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.username() != ""
        || parsed.password().is_some()
    {
        return Err(Error::InvalidArgument(label.into()));
    }
    Ok(())
}

pub(super) fn validate_cache_and_origins(
    cache_ttl: Duration,
    refresh_cooldown: Duration,
    approved_endpoint_origins: &[String],
    allow_http: bool,
) -> Result<()> {
    if approved_endpoint_origins.len() > 8
        || cache_ttl.is_zero()
        || cache_ttl > Duration::from_secs(3600)
        || refresh_cooldown.is_zero()
        || refresh_cooldown > cache_ttl
    {
        return Err(Error::InvalidArgument(
            "invalid OIDC limits or algorithm allowlist".into(),
        ));
    }
    for origin in approved_endpoint_origins {
        let parsed = url::Url::parse(origin)
            .map_err(|_| Error::InvalidArgument("invalid OIDC endpoint origin".into()))?;
        if !crate::secure_url(&parsed, allow_http)
            || parsed.path() != "/"
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || parsed.username() != ""
            || parsed.password().is_some()
        {
            return Err(Error::InvalidArgument(
                "invalid approved OIDC origin".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_endpoint_url(
    issuer: &str,
    approved_endpoint_origins: &[String],
    value: &str,
    allow_http: bool,
    allow_explicit_override: bool,
) -> Result<url::Url> {
    let url = url::Url::parse(value).map_err(|_| Error::Unauthorized)?;
    let issuer = url::Url::parse(issuer).map_err(|_| Error::Unauthorized)?;
    let origin = url.origin().ascii_serialization();
    if value.len() > 2048
        || !crate::secure_url(&url, allow_http)
        || (!allow_explicit_override
            && contracts::ssrf::validate_external_url(value, allow_http).is_err())
        || url.username() != ""
        || url.password().is_some()
        || url.fragment().is_some()
        || (!allow_explicit_override
            && origin != issuer.origin().ascii_serialization()
            && !approved_endpoint_origins
                .iter()
                .any(|allowed| url::Url::parse(allowed).is_ok_and(|u| u.origin() == url.origin())))
    {
        return Err(Error::Unauthorized);
    }
    Ok(url)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum JwksSource<'a> {
    Discovery,
    UriOverride(&'a str),
    Pinned(&'a str),
}

impl JwksSource<'_> {
    pub(super) fn to_cached(self) -> CachedJwksSource {
        match self {
            Self::Discovery => CachedJwksSource::Discovery,
            Self::UriOverride(uri) => CachedJwksSource::UriOverride(uri.to_owned()),
            Self::Pinned(raw) => CachedJwksSource::Pinned(crate::digest(raw.as_bytes())),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum CachedJwksSource {
    Discovery,
    UriOverride(String),
    Pinned([u8; 32]),
}

pub(super) struct IssuerSpec<'a> {
    pub(super) issuer: &'a str,
    pub(super) approved_endpoint_origins: &'a [String],
    pub(super) jwks_source: JwksSource<'a>,
    pub(super) cache_ttl: Duration,
    pub(super) refresh_cooldown: Duration,
}

impl<'a> IssuerSpec<'a> {
    pub(super) fn from_oidc(config: &'a OidcConfig) -> Self {
        Self {
            issuer: &config.issuer,
            approved_endpoint_origins: &config.approved_endpoint_origins,
            jwks_source: JwksSource::Discovery,
            cache_ttl: config.cache_ttl,
            refresh_cooldown: config.refresh_cooldown,
        }
    }

    // A prospective issuer has no approved cross-origin endpoints. Never
    // borrow another provider's approvals or populate runtime caches from a probe.
    fn for_probe(issuer: &'a str, active: Option<&'a OidcConfig>) -> Self {
        Self {
            issuer,
            approved_endpoint_origins: active
                .filter(|cfg| cfg.issuer == issuer)
                .map_or(&[], |cfg| cfg.approved_endpoint_origins.as_slice()),
            jwks_source: JwksSource::Discovery,
            cache_ttl: Duration::ZERO,
            refresh_cooldown: Duration::ZERO,
        }
    }

    pub(super) fn from_workload(config: &'a contracts::ops::WorkloadOidcIssuerConfig) -> Self {
        let jwks_source = match (
            config.pinned_jwks.as_deref(),
            config.jwks_uri_override.as_deref(),
        ) {
            (Some(pinned), None) => JwksSource::Pinned(pinned),
            (None, Some(uri)) => JwksSource::UriOverride(uri),
            (None, None) => JwksSource::Discovery,
            // Defense-in-depth: validated configs reject both being set; fail closed without network.
            (Some(_), Some(_)) => JwksSource::Pinned(""),
        };
        Self {
            issuer: &config.issuer_url,
            approved_endpoint_origins: &[],
            jwks_source,
            cache_ttl: WORKLOAD_OIDC_CACHE_TTL,
            refresh_cooldown: WORKLOAD_OIDC_REFRESH_COOLDOWN,
        }
    }

    pub(super) fn endpoint(
        &self,
        value: &str,
        allow_http: bool,
        allow_explicit_override: bool,
    ) -> Result<url::Url> {
        validate_endpoint_url(
            self.issuer,
            self.approved_endpoint_origins,
            value,
            allow_http,
            allow_explicit_override,
        )
    }
}

#[derive(Clone)]
pub(super) struct IssuerKeys {
    pub(super) source: CachedJwksSource,
    pub(super) entries: Vec<CachedKey>,
    pub(super) expires: Instant,
    pub(super) last_refresh: Option<Instant>,
    pub(super) failed_at: Option<Instant>,
    pub(super) bytes: usize,
    pub(super) seq: u64,
}

impl IssuerKeys {
    pub(super) fn find(&self, kid: &str, algorithm: Algorithm) -> Option<DecodingKey> {
        self.entries
            .iter()
            .find(|k| k.matches(kid, algorithm))
            .map(|k| k.key.clone())
    }
}

pub(super) fn evict_oldest_if_full<V>(
    map: &mut BTreeMap<String, Arc<V>>,
    issuer: &str,
    now: Instant,
    expires: impl Fn(&V) -> Instant,
    seq: impl Fn(&V) -> u64,
) {
    if map.contains_key(issuer) || map.len() < MAX_CACHED_ISSUERS {
        return;
    }
    map.retain(|_, v| expires(v) > now);
    while map.len() >= MAX_CACHED_ISSUERS {
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, v)| seq(v))
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        map.remove(&oldest);
    }
}

pub(super) fn jwks_source_matches(cached: &IssuerKeys, spec: &IssuerSpec<'_>) -> bool {
    match (&cached.source, spec.jwks_source) {
        (CachedJwksSource::Discovery, JwksSource::Discovery) => true,
        (CachedJwksSource::UriOverride(a), JwksSource::UriOverride(b)) => a == b,
        (CachedJwksSource::Pinned(a), JwksSource::Pinned(b)) => *a == crate::digest(b.as_bytes()),
        _ => false,
    }
}

pub(super) enum KeyLookup {
    Hit(DecodingKey),
    Fetch { epoch: u64 },
}

#[derive(Default)]
pub(super) struct KeyCache {
    issuers: ArcSwap<BTreeMap<String, Arc<IssuerKeys>>>,
    epoch: AtomicU64,
    write: SyncMutex<u64>,
}

impl KeyCache {
    pub(super) fn clear(&self) {
        let _guard = self.write.lock();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.issuers.store(Arc::new(BTreeMap::new()));
    }

    pub(super) fn get(
        &self,
        spec: &IssuerSpec<'_>,
        kid: &str,
        algorithm: Algorithm,
        now: Instant,
    ) -> Option<DecodingKey> {
        let issuers = self.issuers.load();
        let cached = issuers.get(spec.issuer)?;
        if jwks_source_matches(cached, spec) && cached.expires > now {
            cached.find(kid, algorithm)
        } else {
            None
        }
    }

    pub(super) fn check_under_refresh_lock(
        &self,
        spec: &IssuerSpec<'_>,
        kid: &str,
        algorithm: Algorithm,
        now: Instant,
    ) -> Result<KeyLookup> {
        let issuers = self.issuers.load();
        if let Some(cached) = issuers.get(spec.issuer)
            && jwks_source_matches(cached, spec)
        {
            if cached.expires > now {
                if let Some(key) = cached.find(kid, algorithm) {
                    return Ok(KeyLookup::Hit(key));
                }
                if matches!(spec.jwks_source, JwksSource::Pinned(_)) {
                    return Err(Error::Unauthorized);
                }
            }
            if cached.failed_at.is_some_and(|time| {
                time.elapsed() < spec.refresh_cooldown.min(Duration::from_secs(1))
            }) {
                return Err(Error::backend_message("OIDC provider retry backoff"));
            }
            if cached
                .last_refresh
                .is_some_and(|time| time.elapsed() < spec.refresh_cooldown)
            {
                return Err(Error::Unauthorized);
            }
        }
        Ok(KeyLookup::Fetch {
            epoch: self.epoch.load(Ordering::Acquire),
        })
    }

    pub(super) fn insert_success(
        &self,
        expected_epoch: u64,
        issuer: &str,
        mut entry: IssuerKeys,
        now: Instant,
    ) {
        let mut next_seq = self.write.lock();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let mut map = (**self.issuers.load()).clone();
        evict_oldest_if_full(&mut map, issuer, now, |v| v.expires, |v| v.seq);
        *next_seq = next_seq.wrapping_add(1);
        entry.seq = *next_seq;
        map.insert(issuer.to_owned(), Arc::new(entry));
        self.issuers.store(Arc::new(map));
    }

    pub(super) fn record_failure(
        &self,
        expected_epoch: u64,
        spec: &IssuerSpec<'_>,
        is_upstream: bool,
        now: Instant,
    ) {
        let mut next_seq = self.write.lock();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let mut map = (**self.issuers.load()).clone();
        if let Some(existing) = map
            .get(spec.issuer)
            .filter(|c| jwks_source_matches(c, spec))
        {
            let mut updated = (**existing).clone();
            if is_upstream {
                updated.failed_at = Some(Instant::now());
            } else {
                updated.last_refresh = Some(now);
            }
            map.insert(spec.issuer.to_owned(), Arc::new(updated));
        } else {
            evict_oldest_if_full(&mut map, spec.issuer, now, |v| v.expires, |v| v.seq);
            *next_seq = next_seq.wrapping_add(1);
            map.insert(
                spec.issuer.to_owned(),
                Arc::new(IssuerKeys {
                    source: spec.jwks_source.to_cached(),
                    entries: Vec::new(),
                    expires: now,
                    last_refresh: (!is_upstream).then_some(now),
                    failed_at: is_upstream.then_some(Instant::now()),
                    bytes: 0,
                    seq: *next_seq,
                }),
            );
        }
        self.issuers.store(Arc::new(map));
    }

    pub(super) fn stats(&self) -> (usize, usize) {
        let issuers = self.issuers.load();
        let keys = issuers.values().map(|k| k.entries.len()).sum();
        let bytes = issuers.values().map(|k| k.bytes).sum();
        (keys, bytes)
    }
}

pub(super) fn issuer_slot(issuer: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in issuer.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) % MAX_CACHED_ISSUERS
}

pub(crate) struct Client {
    http: transport::http_client::HttpClient,
    discovery: DiscoveryCache,
    discovery_refresh: [Mutex<()>; MAX_CACHED_ISSUERS],
    keys: KeyCache,
    keys_refresh: [Mutex<()>; MAX_CACHED_ISSUERS],
}

impl Client {
    pub fn new(allow_loopback: bool) -> Result<Self> {
        let resolver = Arc::new(transport::http_client::SsrfSafeResolver::new(
            allow_loopback,
        ));
        Self::build(allow_loopback, resolver)
    }

    fn build(
        allow_loopback: bool,
        resolver: Arc<transport::http_client::SsrfSafeResolver>,
    ) -> Result<Self> {
        let http =
            transport::http_client::HttpClient::new(transport::http_client::HttpClientConfig {
                tls: transport::http_client::TlsMode::WebPki,
                https_only: !allow_loopback,
                connect_timeout: Duration::from_secs(2),
                request_timeout: Duration::from_secs(5),
                pool_idle_timeout: Duration::from_secs(30),
                pool_max_idle_per_host: 1,
                resolver: Some(resolver),
                ..transport::http_client::HttpClientConfig::default()
            })?;
        Ok(Self {
            http,
            discovery: DiscoveryCache::default(),
            discovery_refresh: std::array::from_fn(|_| Mutex::new(())),
            keys: KeyCache::default(),
            keys_refresh: std::array::from_fn(|_| Mutex::new(())),
        })
    }

    pub(crate) async fn clear_caches(&self) {
        self.discovery.clear();
        self.keys.clear();
    }
}
