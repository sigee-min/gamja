//! Canonical `_gamja.idp.oidc` platform-table store for federated Workload OIDC issuers.
//!
//! Single Source of Truth shared by Console `/console/api/admin/auth/config`,
//! `gamja-id` STS `AssumeRoleWithWebIdentity`, and `auth::Authority` JWT verification.

use super::validate_issuer_url;
use arc_swap::ArcSwap;
use contracts::{
    ops::auth::PrimaryTransition,
    ops::{
        MAX_WORKLOAD_OIDC_ALGORITHMS, MAX_WORKLOAD_OIDC_ISSUERS, WorkloadOidcAlgorithm,
        WorkloadOidcIssuerConfig, validate_workload_oidc_issuers,
    },
    table::{
        AttributeValue, ConditionExpr, EnsurePlatformTableSpec, GetItemReq, Item, KeyCondition,
        KeyScalar, MAX_PLATFORM_ITEM_BYTES, PlatformTableClient, QueryReq, TableId, TableKey,
        TransactWriteAction, TransactWriteReq, platform_specs::idp_oidc_spec,
    },
};
use jsonwebtoken::Algorithm;
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc, time::Duration};

pub(crate) const PK_WORKLOAD_OIDC: &str = "WORKLOAD_OIDC";
pub(crate) const WORKLOAD_OIDC_CACHE_TTL: Duration = Duration::from_secs(300);
pub(crate) const WORKLOAD_OIDC_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// Default asymmetric JWT signature algorithms accepted for workload OIDC tokens.
pub(crate) fn default_workload_algorithms() -> Vec<Algorithm> {
    vec![Algorithm::RS256, Algorithm::ES256, Algorithm::EdDSA]
}

fn workload_algorithm_to_jwt(alg: WorkloadOidcAlgorithm) -> Algorithm {
    match alg {
        WorkloadOidcAlgorithm::RS256 => Algorithm::RS256,
        WorkloadOidcAlgorithm::RS384 => Algorithm::RS384,
        WorkloadOidcAlgorithm::RS512 => Algorithm::RS512,
        WorkloadOidcAlgorithm::ES256 => Algorithm::ES256,
        WorkloadOidcAlgorithm::ES384 => Algorithm::ES384,
        WorkloadOidcAlgorithm::EdDSA => Algorithm::EdDSA,
    }
}

fn jwt_to_workload_algorithm(alg: Algorithm) -> Option<WorkloadOidcAlgorithm> {
    match alg {
        Algorithm::RS256 => Some(WorkloadOidcAlgorithm::RS256),
        Algorithm::RS384 => Some(WorkloadOidcAlgorithm::RS384),
        Algorithm::RS512 => Some(WorkloadOidcAlgorithm::RS512),
        Algorithm::ES256 => Some(WorkloadOidcAlgorithm::ES256),
        Algorithm::ES384 => Some(WorkloadOidcAlgorithm::ES384),
        Algorithm::EdDSA => Some(WorkloadOidcAlgorithm::EdDSA),
        _ => None,
    }
}

pub(crate) fn parse_workload_algorithm(raw: &str) -> Result<Algorithm> {
    Ok(workload_algorithm_to_jwt(WorkloadOidcAlgorithm::parse(
        raw,
    )?))
}

pub(crate) fn parse_workload_algorithms(raw: &[String]) -> Result<Vec<Algorithm>> {
    if raw.is_empty() {
        return Ok(default_workload_algorithms());
    }
    if raw.len() > MAX_WORKLOAD_OIDC_ALGORITHMS {
        return Err(Error::InvalidArgument(
            "invalid workload OIDC allowed_algorithms".into(),
        ));
    }
    let mut algs = Vec::with_capacity(raw.len());
    for name in raw {
        let alg = parse_workload_algorithm(name)?;
        if !algs.contains(&alg) {
            algs.push(alg);
        }
    }
    Ok(algs)
}

pub(crate) fn algorithm_name(alg: Algorithm) -> Option<&'static str> {
    jwt_to_workload_algorithm(alg).map(WorkloadOidcAlgorithm::as_str)
}

/// Validate and normalize a list of [`WorkloadOidcIssuerConfig`] entries against transport security rules.
pub fn validate_workload_issuer_list(
    issuers: &[WorkloadOidcIssuerConfig],
    allow_http: bool,
) -> Result<Vec<WorkloadOidcIssuerConfig>> {
    let normalized = validate_workload_oidc_issuers(issuers)?;
    for norm in &normalized {
        validate_issuer_url(&norm.issuer_url, allow_http, "invalid workload OIDC issuer")?;
        if let Some(uri) = &norm.jwks_uri_override {
            let parsed = url::Url::parse(uri).map_err(|_| {
                Error::InvalidArgument("invalid workload OIDC jwks_uri_override".into())
            })?;
            if !crate::secure_url(&parsed, allow_http)
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(Error::InvalidArgument(
                    "invalid workload OIDC jwks_uri_override".into(),
                ));
            }
        }
    }
    Ok(normalized)
}

// Keep revision metadata out of the issuer partition, including when empty.
use contracts::stack_rpc::mutation::WORKLOAD_CONTROL as CONTROL;

/// A unique write id distinguishes this writer from a competing commit even
/// when the transaction reply is lost. Pending survives process cancellation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Revision {
    pub(crate) id: String,
    pub(crate) pending: bool,
    #[serde(default, rename = "t", skip_serializing_if = "Option::is_none")]
    pub(crate) trust: Option<PrimarySnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    primary: Option<PrimaryTransition>,
}

// One fixed-width encoding keeps even u64::MAX within the 128-byte
// publication guard. Legacy rows retain their exact CAS representation.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct PrimarySnapshot {
    revision: std::num::NonZeroU64,
    pub(crate) digest: model::ChunkId,
}

impl PrimarySnapshot {
    fn capture(runtime: &contracts::ops::ExternalAuthRuntimeConfig) -> Result<Self> {
        Ok(Self {
            revision: std::num::NonZeroU64::new(runtime.config.revision).ok_or_else(changed)?,
            digest: runtime.primary_trust(),
        })
    }
}

impl From<PrimarySnapshot> for String {
    fn from(snapshot: PrimarySnapshot) -> Self {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let mut bytes = [0; 40];
        bytes[..8].copy_from_slice(&snapshot.revision.get().to_be_bytes());
        bytes[8..].copy_from_slice(&snapshot.digest.0);
        URL_SAFE_NO_PAD.encode(bytes)
    }
}

impl TryFrom<String> for PrimarySnapshot {
    type Error = &'static str;
    fn try_from(encoded: String) -> std::result::Result<Self, Self::Error> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let mut bytes = [0; 40];
        let invalid = "invalid primary snapshot";
        if URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes) != Ok(bytes.len()) {
            return Err(invalid);
        }
        Ok(Self {
            revision: std::num::NonZeroU64::new(u64::from_be_bytes(
                bytes[..8].try_into().map_err(|_| invalid)?,
            ))
            .ok_or(invalid)?,
            digest: model::ChunkId(bytes[8..].try_into().map_err(|_| invalid)?),
        })
    }
}

pub(crate) struct Snapshot {
    pub(crate) revision: Option<Revision>,
    pub(crate) issuers: Vec<WorkloadOidcIssuerConfig>,
}

pub(crate) struct IdpOidcStore {
    client: PlatformTableClient,
    spec: EnsurePlatformTableSpec,
    cache: ArcSwap<Option<Arc<Snapshot>>>,
    allow_http: bool,
}

fn key(pk: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}

fn item(pk: &str, sk: String, payload: String) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::S(sk)),
        ("payload".into(), AttributeValue::S(payload)),
    ])
}

fn issuer_key(index: usize, cfg: &WorkloadOidcIssuerConfig) -> String {
    format!("{index:02}#{}", cfg.name.to_lowercase())
}

fn payload(row: &Item) -> Result<&str> {
    match row.get("payload") {
        Some(AttributeValue::S(s)) => Ok(s),
        _ => Err(Error::corruption("missing OIDC registry payload")),
    }
}

fn changed() -> Error {
    Error::Conflict("workload OIDC registry changed".into())
}

impl IdpOidcStore {
    pub(crate) fn new(client: PlatformTableClient, allow_http: bool) -> Self {
        Self {
            client,
            spec: idp_oidc_spec(),
            cache: ArcSwap::from_pointee(None),
            allow_http,
        }
    }

    pub(crate) fn invalidate(&self) {
        self.cache.store(Arc::new(None));
    }

    fn revision(&self, table_id: TableId) -> Result<Option<Revision>> {
        let resp = self.client.tables().get_item(&GetItemReq {
            table_id,
            key: key(CONTROL, CONTROL),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        resp.item
            .map(|row| {
                let revision: Revision = serde_json::from_str(payload(&row)?)
                    .map_err(|_| Error::corruption("invalid OIDC revision"))?;
                if revision.id.is_empty()
                    || revision
                        .primary
                        .as_ref()
                        .is_some_and(|t| !revision.pending || t.id != revision.id)
                {
                    return Err(Error::corruption("empty OIDC revision"));
                }
                Ok(revision)
            })
            .transpose()
    }

    pub(crate) fn current(&self) -> Result<Option<Revision>> {
        let Some(id) = self.client.ensure_or_resolve(&self.spec)? else {
            return Err(Error::Unauthorized);
        };
        self.revision(id)
    }

    /// A writer can crash after committing a pending revision but before the
    /// epoch bump. Fence even cold loaders on every security sync.
    pub(crate) fn sync_cached_revision(&self) -> Result<()> {
        let cached = self.cache.load_full();
        let Some(snapshot) = cached.as_ref() else {
            // A loader may already have read the old revision. Replace the
            // generation even if it published between our load and this store.
            self.invalidate();
            return Ok(());
        };
        let current = self.current();
        if current.as_ref().ok() != Some(&snapshot.revision) {
            self.cache.compare_and_swap(&cached, Arc::new(None));
        }
        current.map(|_| ())
    }

    pub(crate) fn for_authorization(
        &self,
        freshness: crate::VerificationFreshness,
    ) -> Result<Arc<Snapshot>> {
        if freshness == crate::VerificationFreshness::CachedDataPlane
            && let Some(snapshot) = self.cache.load().as_ref()
        {
            return Ok(Arc::clone(snapshot));
        }
        self.cached_or_load()
    }

    pub(crate) fn cached_or_load(&self) -> Result<Arc<Snapshot>> {
        let cached = self.cache.load_full();
        let revision = self.current()?;
        // A primary transition fences operator evidence only. Workload rows
        // are unchanged, so ordinary sessions can still consult this snapshot.
        if revision
            .as_ref()
            .is_some_and(|r| r.pending && r.primary.is_none())
        {
            self.invalidate();
            return Err(changed());
        }
        if let Some(snapshot) = cached.as_ref()
            && snapshot.revision == revision
        {
            return Ok(Arc::clone(snapshot));
        }
        let snapshot = Arc::new(self.load(self.client.ensure_table(&self.spec)?, revision)?);
        // A late loader cannot overwrite a newer published snapshot. Live
        // reads fence even cache hits against the durable control row.
        let previous = self
            .cache
            .compare_and_swap(&cached, Arc::new(Some(Arc::clone(&snapshot))));
        if !Arc::ptr_eq(&previous, &cached) && self.current()? != snapshot.revision {
            return Err(changed());
        }
        Ok(snapshot)
    }

    pub(crate) fn load_from_table(&self) -> Result<Vec<WorkloadOidcIssuerConfig>> {
        let revision = self.current()?;
        if revision.as_ref().is_some_and(|r| r.pending) {
            self.invalidate();
            return Err(changed());
        }
        Ok(self
            .load(self.client.ensure_table(&self.spec)?, revision)?
            .issuers)
    }

    fn load(&self, table_id: TableId, revision: Option<Revision>) -> Result<Snapshot> {
        let mut issuers = Vec::new();
        let mut cursor = None;
        for _ in 0..=MAX_WORKLOAD_OIDC_ISSUERS {
            let page = self.client.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".into(),
                        AttributeValue::S(PK_WORKLOAD_OIDC.into()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: MAX_WORKLOAD_OIDC_ISSUERS,
                exclusive_start_key: cursor,
            })?;
            for row in page.items {
                let Some(AttributeValue::S(sk)) = row.get("sk") else {
                    return Err(Error::corruption("missing OIDC sort key"));
                };
                let cfg = serde_json::from_str(payload(&row)?)
                    .map_err(|_| Error::corruption("invalid workload issuer"))?;
                if issuers.len() >= MAX_WORKLOAD_OIDC_ISSUERS
                    || *sk != issuer_key(issuers.len(), &cfg)
                {
                    return Err(Error::corruption("invalid workload issuer order or count"));
                }
                issuers.push(cfg);
            }
            cursor = page.last_evaluated_key;
            if cursor.is_none() {
                if self.revision(table_id)? != revision {
                    return Err(changed());
                }
                return Ok(Snapshot {
                    revision,
                    issuers: validate_workload_issuer_list(&issuers, self.allow_http)?,
                });
            }
        }
        Err(Error::corruption("OIDC pagination did not terminate"))
    }

    /// Bootstrap only an unversioned, empty registry. An explicit empty
    /// replacement retains its revision and can never be seeded again.
    pub(crate) fn replace_all(
        &self,
        issuers: &[WorkloadOidcIssuerConfig],
        bootstrap: bool,
    ) -> Result<Option<Snapshot>> {
        self.replace_fenced(issuers, bootstrap, None)
    }

    pub(crate) fn replace_fenced(
        &self,
        issuers: &[WorkloadOidcIssuerConfig],
        bootstrap: bool,
        enrollment: Option<(Option<Revision>, contracts::ops::ExternalAuthRuntimeConfig)>,
    ) -> Result<Option<Snapshot>> {
        let normalized = validate_workload_issuer_list(issuers, self.allow_http)?;
        if enrollment.is_none()
            && normalized
                .iter()
                .any(|issuer| !issuer.operator_bindings.is_empty())
        {
            return Err(Error::Unauthorized);
        }
        let table_id = self.client.ensure_table(&self.spec)?;
        let observed = self.revision(table_id)?;
        if bootstrap && observed.is_some() {
            return Ok(None);
        }
        if observed.as_ref().is_some_and(|r| r.pending) {
            return Err(changed());
        }
        let trust = match enrollment {
            Some((before, runtime)) => {
                let primary = &runtime.config.oidc;
                let trust = PrimarySnapshot::capture(&runtime)?;
                if before != observed
                    || observed
                        .as_ref()
                        .and_then(|r| r.trust.as_ref())
                        .is_some_and(|prior| {
                            prior.revision > trust.revision || prior.digest != trust.digest
                        })
                    || (primary.enabled
                        && normalized.iter().any(|i| {
                            !i.operator_bindings.is_empty() && i.issuer_url == primary.issuer_url
                        }))
                {
                    return Err(changed());
                }
                Some(trust)
            }
            None => observed.as_ref().and_then(|r| r.trust.clone()),
        };
        let old = self.load(table_id, observed)?;
        if bootstrap && !old.issuers.is_empty() {
            return Ok(None);
        }
        let mut obsolete: BTreeMap<_, _> = old
            .issuers
            .iter()
            .enumerate()
            .map(|(i, cfg)| (issuer_key(i, cfg), cfg))
            .collect();
        let mut actions = Vec::new();
        for (i, cfg) in normalized.iter().enumerate() {
            let sk = issuer_key(i, cfg);
            if obsolete.remove(&sk) == Some(cfg) {
                continue;
            }
            actions.push(Arc::new(TransactWriteAction::Put {
                table_id,
                item: item(
                    PK_WORKLOAD_OIDC,
                    sk,
                    serde_json::to_string(cfg).map_err(Error::backend)?,
                ),
                condition: None,
            }));
        }
        for sk in obsolete.keys() {
            actions.push(Arc::new(TransactWriteAction::Delete {
                table_id,
                key: key(PK_WORKLOAD_OIDC, sk),
                condition: None,
            }));
        }
        let next = Revision {
            id: crate::random(24)?,
            pending: true,
            trust,
            primary: None,
        };
        match self.commit(table_id, old.revision.as_ref(), &next, actions) {
            // Another bootstrap or administrator established the first revision.
            Err(Error::Conflict(_)) if bootstrap && self.revision(table_id)?.is_some() => {
                return Ok(None);
            }
            result => result?,
        }
        Ok(Some(Snapshot {
            revision: Some(next),
            issuers: normalized,
        }))
    }

    pub(crate) fn acknowledge(&self, pending: &Revision) -> Result<()> {
        if !pending.pending || pending.primary.is_some() {
            return Err(changed());
        }
        let ready = Revision {
            pending: false,
            ..pending.clone()
        };
        self.commit(
            self.client.ensure_table(&self.spec)?,
            Some(pending),
            &ready,
            Vec::new(),
        )
    }

    fn commit(
        &self,
        table_id: TableId,
        previous: Option<&Revision>,
        next: &Revision,
        mut items: Vec<Arc<TransactWriteAction>>,
    ) -> Result<()> {
        let condition = match previous {
            None => ConditionExpr {
                expression: "attribute_not_exists(pk)".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            },
            Some(old) => ConditionExpr {
                expression: "payload = :old".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":old".into(),
                    AttributeValue::S(serde_json::to_string(old).map_err(Error::backend)?),
                )]),
            },
        };
        items.push(Arc::new(TransactWriteAction::Put {
            table_id,
            item: item(
                CONTROL,
                CONTROL.into(),
                serde_json::to_string(next).map_err(Error::backend)?,
            ),
            condition: Some(condition),
        }));
        let request = TransactWriteReq {
            client_request_token: None,
            items,
        };
        request.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        match self.client.tables().transact_write(&request) {
            Ok(_) => (),
            Err(err @ (Error::OutcomeUnknown(_) | Error::Conflict(_))) => {
                let observed = self
                    .revision(table_id)
                    .map_err(|_| Error::OutcomeUnknown("cannot confirm OIDC commit".into()))?;
                if !observed.is_some_and(|r| r.id == next.id && (next.pending || !r.pending)) {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
        self.invalidate();
        Ok(())
    }
}

impl crate::Authority {
    /// A primary change is witnessed by the registry CAS, not a caller flag.
    pub async fn begin_primary_transition(
        &self,
        expected_revision: u64,
        intended: String,
    ) -> Result<PrimaryTransition> {
        let _permit = self.enter()?;
        let store = Arc::clone(&self.idp_oidc);
        self.run_state_blocking("primary OIDC transition failed", move || {
            let table = store.client.ensure_table(&store.spec)?;
            let previous = store.revision(table)?;
            if previous.as_ref().is_some_and(|r| r.pending) {
                return Err(changed());
            }
            let transition = PrimaryTransition {
                id: crate::random(24)?,
                expected_revision,
                intended,
            };
            let pending = Revision {
                id: transition.id.clone(),
                pending: true,
                trust: None,
                primary: Some(transition.clone()),
            };
            store.commit(table, previous.as_ref(), &pending, Vec::new())?;
            Ok(transition)
        })
        .await
    }

    pub async fn pending_primary(&self) -> Result<Option<PrimaryTransition>> {
        let store = Arc::clone(&self.idp_oidc);
        self.run_state_blocking("primary OIDC read failed", move || {
            Ok(store.current()?.and_then(|r| r.primary))
        })
        .await
    }

    /// Only the Controller's exact persisted resolution may reopen this gate.
    pub async fn finish_primary(
        &self,
        runtime: &contracts::ops::ExternalAuthRuntimeConfig,
    ) -> Result<()> {
        let decision = runtime.primary_decision.as_ref().ok_or_else(changed)?;
        let resolved = decision.transition().clone();
        if runtime.config.revision <= resolved.expected_revision {
            return Err(changed());
        }
        let trust = Some(PrimarySnapshot::capture(runtime)?);
        let store = Arc::clone(&self.idp_oidc);
        self.run_state_blocking("primary OIDC resolution failed", move || {
            let table = store.client.ensure_table(&store.spec)?;
            let old = store.revision(table)?.ok_or_else(changed)?;
            if old.primary.as_ref() != Some(&resolved) {
                return Err(changed());
            }
            let ready = Revision {
                id: crate::random(24)?,
                pending: false,
                trust,
                primary: None,
            };
            store.commit(table, Some(&old), &ready, Vec::new())
        })
        .await
    }

    /// Only writable authorities discharge pending invalidations. An interrupted
    /// epoch bump can be repeated safely before the conditional acknowledgement.
    pub(crate) async fn recover_workload_registry(&self) -> Result<()> {
        let store = Arc::clone(&self.idp_oidc);
        let revision = self
            .run_state_blocking("OIDC revision read failed", move || {
                // A gateway may start before the workload registry exists.
                match store.client.ensure_or_resolve(&store.spec)? {
                    Some(id) => store.revision(id),
                    None => Ok(None),
                }
            })
            .await?;
        let Some(pending) = revision.filter(|r| r.pending && r.primary.is_none()) else {
            return Ok(());
        };
        let mut generation = self.jwks_revision.write().await;
        self.oidc_client.clear_caches().await;
        self.bump_revocation_epoch_async().await?;
        let store = Arc::clone(&self.idp_oidc);
        *generation = Some(pending.id.clone());
        self.run_state_blocking("OIDC acknowledgement failed", move || {
            store.acknowledge(&pending)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_issuer(name: &str, url: &str) -> WorkloadOidcIssuerConfig {
        WorkloadOidcIssuerConfig {
            operator_bindings: vec![],
            name: name.into(),
            issuer_url: url.into(),
            audiences: vec!["  sts.gamja.internal  ".into()],
            allowed_algorithms: vec!["RS256".into(), "EdDSA".into()],
            jwks_uri_override: Some("   ".into()),
            enabled: true,
        }
    }

    #[test]
    fn workload_oidc_validators_are_equivalent_and_enforce_canonical_algorithm_cap() {
        let input = vec![sample_issuer(
            "  github-actions  ",
            "  https://token.actions.githubusercontent.com  ",
        )];
        let from_contracts = validate_workload_oidc_issuers(&input).expect("contracts valid");
        let from_auth = validate_workload_issuer_list(&input, false).expect("auth valid");
        assert_eq!(from_contracts, from_auth);
        assert_eq!(from_auth[0].name, "github-actions");
        assert_eq!(
            from_auth[0].issuer_url,
            "https://token.actions.githubusercontent.com"
        );
        assert_eq!(from_auth[0].audiences, vec!["sts.gamja.internal"]);
        assert_eq!(from_auth[0].jwks_uri_override, None);

        // Exact canonical allowlist passes; every variant converts cleanly to a JWT algorithm and
        // round-trips back to its canonical wire name; 7 entries fail identically in both layers.
        let mut max_algs = sample_issuer("all-algs", "https://issuer.example.com");
        max_algs.allowed_algorithms = WorkloadOidcAlgorithm::ALL
            .iter()
            .map(|alg| alg.as_str().to_owned())
            .collect();
        assert_eq!(
            max_algs.allowed_algorithms.len(),
            MAX_WORKLOAD_OIDC_ALGORITHMS
        );
        assert!(validate_workload_oidc_issuers(std::slice::from_ref(&max_algs)).is_ok());
        assert!(validate_workload_issuer_list(std::slice::from_ref(&max_algs), false).is_ok());

        let parsed = parse_workload_algorithms(&max_algs.allowed_algorithms)
            .expect("all canonical workload OIDC algorithms must convert to JWT algorithms");
        assert_eq!(parsed.len(), WorkloadOidcAlgorithm::ALL.len());
        for (canonical, jwt_alg) in WorkloadOidcAlgorithm::ALL.iter().zip(parsed.iter()) {
            assert_eq!(
                parse_workload_algorithm(canonical.as_str()).unwrap(),
                *jwt_alg
            );
            assert_eq!(algorithm_name(*jwt_alg), Some(canonical.as_str()));
        }
        assert_eq!(algorithm_name(Algorithm::HS256), None);

        let mut too_many = max_algs;
        too_many.allowed_algorithms.push("RS256".into());
        assert!(validate_workload_oidc_issuers(std::slice::from_ref(&too_many)).is_err());
        assert!(validate_workload_issuer_list(std::slice::from_ref(&too_many), false).is_err());
        assert!(parse_workload_algorithms(&too_many.allowed_algorithms).is_err());

        // Duplicate issuer name (case-insensitive after trim) fails identically in both layers.
        let dup_names = vec![
            sample_issuer("Prod", "https://a.example.com"),
            sample_issuer("  prod ", "https://b.example.com"),
        ];
        assert!(validate_workload_oidc_issuers(&dup_names).is_err());
        assert!(validate_workload_issuer_list(&dup_names, false).is_err());
    }
}
