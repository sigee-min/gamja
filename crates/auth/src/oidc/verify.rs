use super::{IssuerSpec, JwksSource, OidcConfig, parse_workload_algorithms};
use crate::{
    Authority,
    identity::{Identity, Registration, RegistrationDomain},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::ops::WorkloadOidcIssuerConfig;
use jsonwebtoken::{Algorithm, Validation};
use model::{Error, Result};
use pki::jwks::AudClaim;
use serde::Deserialize;
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_K8S_OBJECT_FIELDS: usize = 32;
const MAX_K8S_CLAIM_BYTES: usize = 256;

#[derive(Deserialize)]
pub(super) struct Claims {
    #[serde(flatten)]
    pub(super) extra: BTreeMap<String, Value>,
    pub(super) iss: String,
    pub(super) sub: String,
    pub(super) aud: AudClaim,
    exp: u64,
    iat: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    pub(super) groups: Vec<String>,
    #[serde(default)]
    pub(super) roles: Vec<String>,
}

enum ProviderMatch<'a> {
    Primary(&'a OidcConfig),
    Workload {
        cfg: &'a WorkloadOidcIssuerConfig,
        algorithms: Vec<Algorithm>,
    },
}

impl<'a> ProviderMatch<'a> {
    fn spec(&self) -> IssuerSpec<'a> {
        match self {
            Self::Primary(cfg) => IssuerSpec::from_oidc(cfg),
            Self::Workload { cfg, .. } => IssuerSpec::from_workload(cfg),
        }
    }

    fn domain(&self) -> RegistrationDomain {
        match self {
            Self::Primary(_) => RegistrationDomain::Interactive,
            Self::Workload { .. } => RegistrationDomain::Workload,
        }
    }

    fn issuer(&self) -> &'a str {
        match self {
            Self::Primary(cfg) => &cfg.issuer,
            Self::Workload { cfg, .. } => &cfg.issuer_url,
        }
    }

    fn allowed_algorithms(&self) -> &[Algorithm] {
        match self {
            Self::Primary(cfg) => &cfg.allowed_algorithms,
            Self::Workload { algorithms, .. } => algorithms,
        }
    }

    fn audiences(&self) -> &'a [String] {
        match self {
            Self::Primary(cfg) => std::slice::from_ref(&cfg.client_id),
            Self::Workload { cfg, .. } => &cfg.audiences,
        }
    }

    fn primary_client_id(&self) -> Option<&'a str> {
        match self {
            Self::Primary(cfg) => Some(&cfg.client_id),
            Self::Workload { .. } => None,
        }
    }

    fn jwks_source(&self) -> JwksSource<'a> {
        self.spec().jwks_source
    }
}

fn parse_unverified_issuer(token: &str) -> Result<String> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::Unauthorized);
    };
    if header.is_empty() || payload.is_empty() || sig.is_empty() {
        return Err(Error::Unauthorized);
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| Error::Unauthorized)?;
    #[derive(Deserialize)]
    struct UnverifiedIssuer {
        iss: String,
    }
    let parsed: UnverifiedIssuer =
        serde_json::from_slice(&payload_bytes).map_err(|_| Error::Unauthorized)?;
    if parsed.iss.is_empty() || parsed.iss.len() > 2048 || parsed.iss.chars().any(char::is_control)
    {
        return Err(Error::Unauthorized);
    }
    Ok(parsed.iss)
}

fn validate_k8s_claim_str(val: &Value) -> Result<String> {
    let Some(s) = val.as_str() else {
        return Err(Error::Unauthorized);
    };
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed != s
        || s.len() > MAX_K8S_CLAIM_BYTES
        || s.chars().any(char::is_control)
    {
        return Err(Error::Unauthorized);
    }
    Ok(s.to_owned())
}

fn extract_nested_name(
    parent: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<String>> {
    let Some(child) = parent.get(key) else {
        return Ok(None);
    };
    let Some(child_obj) = child.as_object() else {
        return Err(Error::Unauthorized);
    };
    if child_obj.len() > MAX_K8S_OBJECT_FIELDS {
        return Err(Error::Unauthorized);
    }
    child_obj
        .get("name")
        .map(validate_k8s_claim_str)
        .transpose()
}

fn extract_k8s_claims(extra: &BTreeMap<String, Value>) -> Result<Vec<(&'static str, String)>> {
    let mut out = Vec::with_capacity(3);
    let mut ns = None;
    let mut sa = None;
    let mut pod = None;

    let k8s_obj = if let Some(raw) = extra.get("kubernetes.io") {
        let Some(obj) = raw.as_object() else {
            return Err(Error::Unauthorized);
        };
        Some(obj)
    } else if let Some(raw_k8s) = extra.get("kubernetes") {
        if let Some(raw_io) = raw_k8s.get("io") {
            let Some(obj) = raw_io.as_object() else {
                return Err(Error::Unauthorized);
            };
            Some(obj)
        } else {
            None
        }
    } else {
        None
    };

    if let Some(obj) = k8s_obj {
        if obj.len() > MAX_K8S_OBJECT_FIELDS {
            return Err(Error::Unauthorized);
        }
        ns = obj
            .get("namespace")
            .map(validate_k8s_claim_str)
            .transpose()?;
        sa = extract_nested_name(obj, "serviceaccount")?;
        pod = extract_nested_name(obj, "pod")?;
    }

    if ns.is_none()
        && let Some(val) = extra.get("kubernetes.io.namespace")
    {
        ns = Some(validate_k8s_claim_str(val)?);
    }
    if sa.is_none()
        && let Some(val) = extra.get("kubernetes.io.serviceaccount.name")
    {
        sa = Some(validate_k8s_claim_str(val)?);
    }
    if pod.is_none()
        && let Some(val) = extra.get("kubernetes.io.pod.name")
    {
        pod = Some(validate_k8s_claim_str(val)?);
    }

    if let Some(v) = ns {
        out.push(("k8s_namespace", v));
    }
    if let Some(v) = sa {
        out.push(("k8s_service_account", v));
    }
    if let Some(v) = pod {
        out.push(("k8s_pod", v));
    }
    Ok(out)
}

impl Authority {
    pub(crate) async fn verify_external(
        &self,
        token: &str,
        nonce: Option<&str>,
    ) -> Result<(Identity, u64)> {
        let (identity, expires, _) = self.verify_with_origin(token, nonce).await?;
        Ok((identity, expires))
    }

    pub async fn verify_workload_for_issuance(
        &self,
        token: &str,
    ) -> Result<(Identity, u64, Option<crate::sts::WorkloadProof>)> {
        let _permit = self.enter()?;
        self.verify_with_origin(token, None).await
    }

    async fn verify_with_origin(
        &self,
        token: &str,
        nonce: Option<&str>,
    ) -> Result<(Identity, u64, Option<crate::sts::WorkloadProof>)> {
        let ext = self.active_external_auth();
        if token.is_empty() || token.len() > 16 * 1024 {
            return Err(Error::Unauthorized);
        }
        let unverified_iss = parse_unverified_issuer(token)?;
        let store = std::sync::Arc::clone(&self.idp_oidc);
        let registry = self
            .run_state_blocking("idp oidc loader worker failed", move || {
                store.cached_or_load()
            })
            .await?;
        // Keep a shared generation lease across discovery and key refresh.
        // A replacement drains old fetches before clearing their results.
        let revision = registry.revision.as_ref().map(|r| &r.id);
        let guard = self.jwks_revision.read().await;
        let _lease = if guard.as_ref() == revision {
            guard
        } else {
            drop(guard);
            let mut guard = self.jwks_revision.write().await;
            if guard.as_ref() != revision {
                self.check_registry_revision(&registry).await?;
                self.oidc_client.clear_caches().await;
                *guard = revision.cloned();
            }
            guard.downgrade()
        };
        let workload = if nonce.is_none() {
            registry.issuers.as_slice()
        } else {
            &[]
        };
        let candidates = collect_provider_candidates(&ext, workload, &unverified_iss, nonce)?;
        let (header, kid) = decode_and_validate_jwt_header(token)?;
        let (claims, domain) = self
            .verify_candidate_claims(token, &header, &kid, &candidates, nonce)
            .await?;
        self.check_registry_revision(&registry).await?;
        // A primary provider sharing this URL makes the provenance ambiguous
        // even if only the workload provider happened to accept the signature.
        let enrollment = match (candidates.as_slice(), registry.revision.as_ref()) {
            ([ProviderMatch::Workload { cfg, .. }], Some(rev))
                if !rev.pending && ext.matches_primary(&rev.trust) =>
            {
                let k8s = extract_k8s_claims(&claims.extra)?;
                cfg.operator_bindings
                    .iter()
                    .find(|b| {
                        b.subject() == claims.sub
                            && claims.aud.values() == std::slice::from_ref(&b.audience)
                            && k8s
                                .iter()
                                .any(|(k, v)| *k == "k8s_namespace" && v == &b.namespace)
                            && k8s.iter().any(|(k, v)| {
                                *k == "k8s_service_account" && v == &b.service_account
                            })
                    })
                    .map(|b| (rev.id.clone(), b.role_arn.clone()))
            }
            _ => None,
        };
        let (mut identity, expires) = self.build_oidc_identity(&ext, claims)?;
        identity.registration = Some(Registration::new(domain));
        let proof = if let Some((revision, role)) = enrollment {
            Some(crate::sts::WorkloadProof {
                revision,
                role,
                identity: crate::digest(&serde_json::to_vec(&identity).map_err(Error::backend)?),
                expires,
            })
        } else {
            None
        };
        Ok((identity, expires, proof))
    }

    async fn check_registry_revision(&self, registry: &super::idp_store::Snapshot) -> Result<()> {
        let store = std::sync::Arc::clone(&self.idp_oidc);
        let current = self
            .run_state_blocking("OIDC revision read failed", move || store.current())
            .await?;
        if current != registry.revision {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    async fn verify_candidate_claims(
        &self,
        token: &str,
        header: &jsonwebtoken::Header,
        kid: &str,
        candidates: &[ProviderMatch<'_>],
        nonce: Option<&str>,
    ) -> Result<(Claims, RegistrationDomain)> {
        for (idx, candidate) in candidates.iter().enumerate() {
            let has_more = idx + 1 < candidates.len();
            let allowed_algs = candidate.allowed_algorithms();
            let allowed_audiences = candidate.audiences();
            if !allowed_algs.contains(&header.alg) || allowed_audiences.is_empty() {
                if has_more {
                    continue;
                }
                return Err(Error::Unauthorized);
            }

            let cache_algorithms = collect_cache_algorithms(candidates, candidate);
            let key = match self
                .oidc_client
                .key(
                    &candidate.spec(),
                    &cache_algorithms,
                    self.config.network.allow_insecure_loopback,
                    kid,
                    header.alg,
                )
                .await
            {
                Ok(key) => key,
                Err(Error::Unauthorized) if has_more => continue,
                Err(err) => return Err(err),
            };

            let claims = match self
                .decode_claims_blocking(token, header.alg, candidate, allowed_audiences, key)
                .await
            {
                Ok(claims) => claims,
                Err(Error::Unauthorized) if has_more => continue,
                Err(err) => return Err(err),
            };

            let now = crate::now()?;
            if !validate_claims_window_and_audience(
                &claims,
                candidate,
                allowed_audiences,
                nonce,
                now,
            ) {
                if has_more {
                    continue;
                }
                return Err(Error::Unauthorized);
            }
            return Ok((claims, candidate.domain()));
        }
        Err(Error::Unauthorized)
    }

    async fn decode_claims_blocking(
        &self,
        token: &str,
        alg: Algorithm,
        candidate: &ProviderMatch<'_>,
        allowed_audiences: &[String],
        key: jsonwebtoken::DecodingKey,
    ) -> Result<Claims> {
        let mut validation = Validation::new(alg);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_issuer(&[candidate.issuer()]);
        validation.set_audience(allowed_audiences);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let token_owned = token.to_owned();
        let permit = self
            .jwt_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("JWT workers busy".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            jsonwebtoken::decode::<Claims>(&token_owned, &key, &validation)
                .map(|data| data.claims)
                .map_err(|_| Error::Unauthorized)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("JWT worker failed".into()))?
    }

    fn build_oidc_identity(
        &self,
        _ext: &crate::external::ExternalAuthState,
        claims: Claims,
    ) -> Result<(Identity, u64)> {
        let mut captured = BTreeMap::new();
        for (key, val) in extract_k8s_claims(&claims.extra)? {
            if !captured.contains_key(key) && captured.len() < 8 {
                captured.insert(key.to_owned(), vec![val]);
            }
        }
        super::claims::capture_configured_claims(
            &self.config.providers.claim_capture,
            &claims,
            &mut captured,
        );
        let (mut tags, transitive_tag_keys) = super::claims::extract_aws_oidc_tags(&claims.extra)?;
        super::claims::apply_claim_to_tag(&self.config.providers.claim_to_tag, &claims, &mut tags);
        let source_identity = super::claims::extract_source_identity(&claims.extra)?;
        let email = (claims.extra.get("email_verified") == Some(&Value::Bool(true)))
            .then(|| {
                claims
                    .extra
                    .get("email")
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            })
            .flatten();
        let display_name = claims
            .extra
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_owned);
        let identity = Identity {
            provider: crate::identity::IdentityProvider::Oidc,
            claims: captured,
            issuer: claims.iss,
            tenant: None,
            local_idp_kind: None,
            directory: None,
            registration: None,
            subject: claims.sub,
            email,
            display_name,
            groups: claims.groups,
            roles: claims.roles,
            aud: claims.aud.values().to_vec(),
            tags,
            transitive_tag_keys,
            source_identity,
        };
        identity.validate()?;
        Ok((identity, claims.exp))
    }

    pub async fn verify_identity(&self, token: &str) -> Result<Identity> {
        let _permit = self.enter()?;
        Ok(self.verify_external(token, None).await?.0)
    }

    pub async fn jwks_cache_stats(&self) -> (usize, usize) {
        self.oidc_client.keys.stats()
    }
}

fn collect_provider_candidates<'a>(
    ext: &'a crate::external::ExternalAuthState,
    workload_issuers: &'a [WorkloadOidcIssuerConfig],
    unverified_iss: &str,
    nonce: Option<&str>,
) -> Result<Vec<ProviderMatch<'a>>> {
    let mut candidates = Vec::with_capacity(2);
    if let Some(primary) = ext.oidc.as_ref()
        && primary.issuer == unverified_iss
    {
        candidates.push(ProviderMatch::Primary(primary));
    }
    if nonce.is_none() {
        for workload in workload_issuers {
            if workload.enabled && workload.issuer_url == unverified_iss {
                let algorithms = parse_workload_algorithms(&workload.allowed_algorithms)?;
                candidates.push(ProviderMatch::Workload {
                    cfg: workload,
                    algorithms,
                });
            }
        }
    }
    if candidates.is_empty() {
        return Err(Error::Unauthorized);
    }
    Ok(candidates)
}

fn decode_and_validate_jwt_header(token: &str) -> Result<(jsonwebtoken::Header, String)> {
    let header = jsonwebtoken::decode_header(token).map_err(|_| Error::Unauthorized)?;
    if header.crit.is_some()
        || header.typ.as_deref().is_some_and(|typ| {
            !typ.eq_ignore_ascii_case("jwt") && !typ.eq_ignore_ascii_case("application/jwt")
        })
    {
        return Err(Error::Unauthorized);
    }
    let kid = header
        .kid
        .as_deref()
        .filter(|kid| !kid.is_empty() && kid.len() <= 128)
        .ok_or(Error::Unauthorized)?
        .to_owned();
    Ok((header, kid))
}

fn collect_cache_algorithms(
    candidates: &[ProviderMatch<'_>],
    candidate: &ProviderMatch<'_>,
) -> Vec<Algorithm> {
    let mut cache_algorithms = candidate.allowed_algorithms().to_vec();
    for other in candidates {
        if other.jwks_source() == candidate.jwks_source() {
            for alg in other.allowed_algorithms() {
                if !cache_algorithms.contains(alg) {
                    cache_algorithms.push(*alg);
                }
            }
        }
    }
    cache_algorithms
}

fn validate_claims_window_and_audience(
    claims: &Claims,
    candidate: &ProviderMatch<'_>,
    allowed_audiences: &[String],
    nonce: Option<&str>,
    now: u64,
) -> bool {
    let audiences = claims.aud.values();
    let valid_basics = !claims.sub.trim().is_empty()
        && claims.sub.len() <= 256
        && !claims.sub.chars().any(char::is_control)
        && claims.exp > now
        && claims.iat <= now
        && claims.exp > claims.iat
        && claims.exp - claims.iat <= 86400
        && claims.nbf.is_none_or(|nbf| nbf <= now)
        && !audiences.is_empty()
        && audiences.len() <= 8
        && !audiences
            .iter()
            .any(|aud| aud.is_empty() || aud.len() > 256)
        && audiences.iter().any(|aud| allowed_audiences.contains(aud));
    let valid_primary = match candidate.primary_client_id() {
        Some(client_id) => {
            claims.azp.as_deref().is_none_or(|azp| azp == client_id)
                && (audiences.len() <= 1 || claims.azp.as_deref() == Some(client_id))
                && nonce.is_none_or(|expected| claims.nonce.as_deref() == Some(expected))
        }
        None => nonce.is_none(),
    };
    valid_basics && valid_primary
}
