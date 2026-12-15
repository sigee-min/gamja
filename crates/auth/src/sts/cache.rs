//! Entry- and byte-bounded 16-shard short-TTL cache for verified signing sessions,
//! backed by [`model::cache::ShardedWeightedClockCache`].

use super::{DEFAULT_ACCOUNT_ID, assume};
use crate::identity::Identity;
use arc_swap::ArcSwap;
use contracts::authz::Principal;
use model::{
    cache::ShardedWeightedClockCache,
    time::{Clock, SystemClock},
};
use parking_lot::RwLock;
#[cfg(test)]
use std::time::Instant;
use std::{
    collections::{BTreeMap, HashMap},
    mem::size_of,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

/// Default TTL for cached verified STS signing sessions.
const STS_SESSION_CACHE_TTL: Duration = Duration::from_secs(5);
const MIN_STS_SESSION_CACHE_CAPACITY: usize = 64;
pub(super) const MAX_STS_SESSION_CACHE_CAPACITY: usize = 4096;
/// Maximum aggregate retained signing-session weight, including static keys.
const STS_SESSION_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;

pub(crate) struct CachedStaticKeyInput {
    pub(crate) access_key: String,
    pub(crate) secret_key: contracts::SecretString,
    pub(crate) expires_at: Option<u64>,
    pub(crate) principal: String,
    pub(crate) role_arn: String,
    pub(crate) identity: Identity,
    pub(crate) inline_policy_json: Option<String>,
    pub(crate) session_policy_json: Option<String>,
    pub(crate) authz_principal: Option<contracts::authz::Principal>,
    pub(crate) user_revocation_gen: Option<u64>,
}

/// Immutable non-secret session metadata and authorization payload shared via `Arc`
/// between cached entries and [`super::SigningSession`] views on warm cache hits.
pub(crate) struct SigningSessionPayload {
    pub(crate) operator_revision: Option<String>,
    pub(crate) inline_policy_json: Option<String>,
    pub(crate) session_policy_json: Option<String>,
    pub(crate) identity: Option<Identity>,
    pub(crate) authz_principal: Option<contracts::authz::Principal>,
    pub(crate) user_revocation_gen: Option<u64>,
    pub(crate) chain_depth: u8,
    pub(crate) role_arn: String,
    /// Presentation-only assumed-role ARN; never used as a role cache key.
    pub(crate) wire_caller_arn: Option<String>,
    pub(crate) account_id: String,
    pub(crate) user_id: String,
    pub(crate) session_name: Option<String>,
    pub(crate) email_verified: Option<bool>,
}

pub(crate) struct CachedSigningSession {
    pub(crate) secret_key: contracts::SecretString,
    pub(crate) session_token: Option<String>,
    pub(crate) expires_at: Option<u64>,
    pub(crate) principal: String,
    pub(crate) payload: Arc<SigningSessionPayload>,
    #[cfg(test)]
    pub(crate) cached_at: Instant,
}

impl CachedSigningSession {
    pub(crate) fn from_static_key(input: CachedStaticKeyInput) -> Self {
        let account_id = assume::parse_role_account_and_name(&input.role_arn)
            .0
            .unwrap_or_else(|| DEFAULT_ACCOUNT_ID.to_owned());
        let user_id = input.access_key;
        Self {
            secret_key: input.secret_key,
            session_token: None,
            expires_at: input.expires_at,
            principal: input.principal,
            payload: Arc::new(SigningSessionPayload {
                operator_revision: None,
                inline_policy_json: input.inline_policy_json,
                session_policy_json: input.session_policy_json,
                identity: Some(input.identity),
                authz_principal: input.authz_principal,
                user_revocation_gen: input.user_revocation_gen,
                chain_depth: 0,
                role_arn: input.role_arn,
                wire_caller_arn: None,
                account_id,
                user_id,
                session_name: None,
                email_verified: None,
            }),
            #[cfg(test)]
            cached_at: Instant::now(),
        }
    }

    /// Estimate resident payload bytes without serializing or cloning the session.
    /// Charge both owned copies of the cache key (CLOCK slot and hash index),
    /// inline structs, string allocations, and collection elements. Shared
    /// allocations are charged in full; allocator-specific metadata is excluded.
    fn retained_weight(&self, access: &str) -> usize {
        let payload = &self.payload;
        let strings = [
            self.session_token.as_ref(),
            Some(&self.principal),
            payload.operator_revision.as_ref(),
            payload.inline_policy_json.as_ref(),
            payload.session_policy_json.as_ref(),
            Some(&payload.role_arn),
            payload.wire_caller_arn.as_ref(),
            Some(&payload.account_id),
            Some(&payload.user_id),
            payload.session_name.as_ref(),
        ];
        let mut weight = size_of::<Self>()
            + size_of::<SigningSessionPayload>()
            + size_of::<CachedSessionEntry>()
            + 2 * (size_of::<String>() + access.len())
            + self.secret_key.len();
        for string in strings.into_iter().flatten() {
            weight = weight.saturating_add(string.capacity());
        }
        if let Some(identity) = &payload.identity {
            weight = weight.saturating_add(identity_weight(identity));
        }
        if let Some(principal) = &payload.authz_principal {
            weight = weight.saturating_add(principal_weight(principal));
        }
        weight
    }
}

fn string_list_weight(strings: &[String], slots: usize) -> usize {
    strings
        .iter()
        .fold(slots.saturating_mul(size_of::<String>()), |bytes, s| {
            bytes.saturating_add(s.capacity())
        })
}

fn tags_weight(tags: &BTreeMap<String, String>) -> usize {
    tags.iter().fold(0usize, |bytes, (key, value)| {
        bytes
            .saturating_add(size_of::<(String, String)>())
            .saturating_add(key.capacity())
            .saturating_add(value.capacity())
    })
}

fn claims_weight(claims: &BTreeMap<String, Vec<String>>) -> usize {
    claims.iter().fold(0usize, |bytes, (key, values)| {
        bytes
            .saturating_add(size_of::<(String, Vec<String>)>())
            .saturating_add(key.capacity())
            .saturating_add(string_list_weight(values, values.capacity()))
    })
}

fn identity_weight(identity: &Identity) -> usize {
    // Inline size is already included in SigningSessionPayload.
    let strings = [
        Some(&identity.issuer),
        Some(&identity.subject),
        identity.email.as_ref(),
        identity.display_name.as_ref(),
        identity.source_identity.as_ref(),
    ];
    let mut bytes = strings
        .into_iter()
        .flatten()
        .fold(0usize, |bytes, s| bytes.saturating_add(s.capacity()));
    for list in [
        &identity.groups,
        &identity.roles,
        &identity.aud,
        &identity.transitive_tag_keys,
    ] {
        bytes = bytes.saturating_add(string_list_weight(list, list.capacity()));
    }
    bytes
        .saturating_add(tags_weight(&identity.tags))
        .saturating_add(claims_weight(&identity.claims))
}

fn principal_weight(principal: &Principal) -> usize {
    // Principal exposes borrowed scalar strings and slices, so charge their
    // payload lengths and occupied slots. Its inline size is already included
    // in CachedSigningSession.
    let strings = [
        Some(principal.arn()),
        Some(principal.namespace()),
        Some(principal.userid()),
        principal.role_name(),
        principal.role_session_name(),
        principal.source_identity(),
        principal.issuer(),
        principal.sub(),
        principal.access_key_id(),
        principal.service_account_id(),
        principal.peer_node_id(),
    ];
    let bytes = strings
        .into_iter()
        .flatten()
        .fold(0usize, |bytes, s| bytes.saturating_add(s.len()));
    bytes
        .saturating_add(string_list_weight(principal.aud(), principal.aud().len()))
        .saturating_add(string_list_weight(
            principal.transitive_tag_keys(),
            principal.transitive_tag_keys().len(),
        ))
        .saturating_add(tags_weight(principal.tags()))
        .saturating_add(claims_weight(principal.claims()))
}

#[derive(Clone)]
struct CachedSessionEntry {
    session: Arc<CachedSigningSession>,
    role_gen: u64,
    expires_at_ms: u64,
}

/// Bounded 16-shard short-TTL cache of verified STS and static-key signing sessions.
pub(crate) struct StsSessionCache {
    cache: ShardedWeightedClockCache<String, CachedSessionEntry>,
    min_entry_weight: usize,
    ttl_ms: u64,
    clock: Arc<dyn Clock>,
    epoch: AtomicU64,
    /// Per-role invalidation generations read lock-free on the hot `get` path.
    role_epochs: ArcSwap<HashMap<String, u64>>,
    /// Coordinates concurrent `insert_if_epoch` (shared read) against invalidations (exclusive write)
    /// so stale loads cannot land after an invalidation completes. Warm hits do not take
    /// this gate; expired hits recheck under its exclusive write side before removal.
    invalidation_gate: RwLock<()>,
    #[cfg(test)]
    ttl_override_ms: AtomicU64,
}

impl StsSessionCache {
    pub(crate) fn new(max_credentials: u64) -> Self {
        Self::with_ttl_and_clock(
            max_credentials,
            STS_SESSION_CACHE_TTL,
            Arc::new(SystemClock),
        )
    }

    fn with_ttl_and_clock(max_credentials: u64, ttl: Duration, clock: Arc<dyn Clock>) -> Self {
        let total_capacity = max_credentials.clamp(
            MIN_STS_SESSION_CACHE_CAPACITY as u64,
            MAX_STS_SESSION_CACHE_CAPACITY as u64,
        ) as usize;
        // Every entry consumes at least this fraction of the byte budget.
        // Thus even small sessions cannot exceed the configured count bound,
        // while larger sessions compete on their actual retained weight.
        let min_entry_weight = STS_SESSION_CACHE_MAX_BYTES.div_ceil(total_capacity);
        Self {
            cache: ShardedWeightedClockCache::new(STS_SESSION_CACHE_MAX_BYTES),
            min_entry_weight,
            ttl_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
            clock,
            epoch: AtomicU64::new(0),
            role_epochs: ArcSwap::from_pointee(HashMap::new()),
            invalidation_gate: RwLock::new(()),
            #[cfg(test)]
            ttl_override_ms: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_ttl(&self, ttl: Duration) {
        self.ttl_override_ms
            .store(ttl.as_millis().max(1) as u64, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.cache.len()
    }

    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.cache.max_bytes() / self.min_entry_weight
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub(crate) fn get(&self, access: &str) -> Option<Arc<CachedSigningSession>> {
        let mut entry = self.cache.get(access)?;
        if self.clock.now_ms() >= entry.expires_at_ms {
            // Recheck under the existing insert/invalidation gate before
            // removing an expired entry; a concurrent refresh may have won.
            let _gate = self.invalidation_gate.write();
            entry = self.cache.get(access)?;
            if self.clock.now_ms() >= entry.expires_at_ms {
                self.cache.invalidate(access);
                return None;
            }
        }
        let role_epochs = self.role_epochs.load();
        if !role_epochs.is_empty()
            && role_epochs
                .get(&entry.session.payload.role_arn)
                .copied()
                .unwrap_or(0)
                != entry.role_gen
        {
            self.cache.invalidate(access);
            return None;
        }
        #[cfg(test)]
        {
            let override_ms = self.ttl_override_ms.load(Ordering::Acquire);
            if override_ms > 0
                && entry.session.cached_at.elapsed() >= Duration::from_millis(override_ms)
            {
                self.cache.invalidate(access);
                return None;
            }
        }
        Some(entry.session)
    }

    pub(crate) fn insert_if_epoch(
        &self,
        access: &str,
        session: Arc<CachedSigningSession>,
        expected_epoch: u64,
    ) {
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let weight = session.retained_weight(access).max(self.min_entry_weight);
        let _gate = self.invalidation_gate.read();
        if self.epoch.load(Ordering::Acquire) != expected_epoch {
            return;
        }
        let role_gen = self
            .role_epochs
            .load()
            .get(&session.payload.role_arn)
            .copied()
            .unwrap_or(0);
        let expires_at_ms = self.clock.now_ms().saturating_add(self.ttl_ms);
        self.cache.insert(
            access.to_owned(),
            CachedSessionEntry {
                session,
                role_gen,
                expires_at_ms,
            },
            weight,
        );
    }

    pub(crate) fn invalidate_access(&self, access: &str) {
        let _gate = self.invalidation_gate.write();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.cache.invalidate(access);
    }

    pub(crate) fn invalidate_role(&self, role_arn: &str) {
        let _gate = self.invalidation_gate.write();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        let current = self.role_epochs.load();
        if current.len() >= MAX_STS_SESSION_CACHE_CAPACITY && !current.contains_key(role_arn) {
            self.cache.clear();
            self.role_epochs.store(Arc::new(HashMap::new()));
            return;
        }
        let mut next = (**current).clone();
        let role_gen = next.entry(role_arn.to_owned()).or_insert(0);
        *role_gen = role_gen.wrapping_add(1);
        self.role_epochs.store(Arc::new(next));
    }

    pub(crate) fn invalidate_all(&self) {
        let _gate = self.invalidation_gate.write();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.cache.clear();
        self.role_epochs.store(Arc::new(HashMap::new()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, PrincipalKind};
    use model::cache::DEFAULT_SHARDS;

    struct AtomicClock(AtomicU64);

    impl AtomicClock {
        fn new(ms: u64) -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(ms)))
        }

        fn advance(&self, delta_ms: u64) {
            self.0.fetch_add(delta_ms, Ordering::AcqRel);
        }
    }

    impl Clock for AtomicClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::Acquire)
        }
    }

    fn session_with_payload(
        ak: &str,
        role: &str,
        configure: impl FnOnce(&mut SigningSessionPayload),
    ) -> CachedSigningSession {
        let mut payload = SigningSessionPayload {
            operator_revision: None,
            inline_policy_json: None,
            session_policy_json: None,
            identity: None,
            authz_principal: None,
            user_revocation_gen: None,
            chain_depth: 0,
            role_arn: role.into(),
            wire_caller_arn: None,
            account_id: DEFAULT_ACCOUNT_ID.into(),
            user_id: ak.into(),
            session_name: None,
            email_verified: None,
        };
        configure(&mut payload);
        CachedSigningSession {
            secret_key: contracts::SecretString::new(format!("s-{ak}")),
            session_token: Some(format!("t-{ak}")),
            expires_at: None,
            principal: format!("p:{ak}"),
            payload: Arc::new(payload),
            cached_at: Instant::now(),
        }
    }

    fn session(ak: &str, role: &str) -> CachedSigningSession {
        session_with_payload(ak, role, |_| {})
    }

    fn payload_identity(size: usize) -> Identity {
        Identity {
            issuer: "test-issuer".into(),
            subject: "test-subject".into(),
            claims: BTreeMap::from([("claim".into(), vec!["v".repeat(size); 8])]),
            tags: BTreeMap::from([("tag".into(), "value".into())]),
            aud: vec!["audience".into()],
            transitive_tag_keys: vec!["tag".into()],
            ..Identity::default()
        }
    }

    fn payload_principal(access: &str, identity: &Identity) -> Principal {
        Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:aws:sts::123456789012:assumed-role/a/test".into(),
            namespace: "root".into(),
            userid: access.into(),
            role_name: Some("a".into()),
            role_session_name: Some("test".into()),
            source_identity: identity.source_identity.clone(),
            issuer: Some(identity.issuer.clone()),
            sub: Some(identity.subject.clone()),
            aud: identity.aud.clone(),
            tags: identity.tags.clone(),
            transitive_tag_keys: identity.transitive_tag_keys.clone(),
            claims: identity.claims.clone(),
            auth_method: AuthMethod::SigV4,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: Some(access.into()),
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap()
    }

    #[test]
    fn signing_session_cache_weights_policy_identity_and_principal_payload() {
        let clock = AtomicClock::new(10_000);
        let cache = StsSessionCache::with_ttl_and_clock(
            MAX_STS_SESSION_CACHE_CAPACITY as u64,
            STS_SESSION_CACHE_TTL,
            clock,
        );
        let role = "arn:aws:iam::123456789012:role/a";
        let count = 1024;
        for i in 0..count {
            let access = format!("ASIA{i:016X}");
            let base = session(&access, role).retained_weight(&access);
            let inline = 12 * 1024 + i % 4 * 1024;
            let scoped = 4 * 1024 + i % 8 * 512;
            let with_policies_session = session_with_payload(&access, role, |p| {
                p.inline_policy_json = Some("p".repeat(inline));
                p.session_policy_json = Some("s".repeat(scoped));
            });
            let with_policies = with_policies_session.retained_weight(&access);
            assert!(with_policies >= base + inline + scoped);

            let claim_size = 512 + i % 8 * 64;
            let identity = payload_identity(claim_size);
            let with_principal_session = session_with_payload(&access, role, |p| {
                p.inline_policy_json = Some("p".repeat(inline));
                p.session_policy_json = Some("s".repeat(scoped));
                p.authz_principal = Some(payload_principal(&access, &identity));
            });
            let with_principal = with_principal_session.retained_weight(&access);
            assert!(with_principal >= with_policies + claim_size * 8);
            let session = session_with_payload(&access, role, |p| {
                p.inline_policy_json = Some("p".repeat(inline));
                p.session_policy_json = Some("s".repeat(scoped));
                p.authz_principal = Some(payload_principal(&access, &identity));
                p.identity = Some(identity);
            });
            assert!(session.retained_weight(&access) >= with_principal + claim_size * 8);

            cache.insert_if_epoch(&access, Arc::new(session), cache.epoch());
            assert!(cache.get(&access).is_some());
            assert!(cache.cache.used_bytes() <= STS_SESSION_CACHE_MAX_BYTES);
        }
        // The workload is below the entry limit but exceeds its byte budget.
        assert!(count < cache.capacity());
        assert!(cache.len() < count);
        let retained_weight: usize = (0..count)
            .filter_map(|i| {
                let access = format!("ASIA{i:016X}");
                let session = cache.get(&access)?;
                Some(session.retained_weight(&access).max(cache.min_entry_weight))
            })
            .sum();
        assert_eq!(cache.cache.used_bytes(), retained_weight);
        assert!(retained_weight <= STS_SESSION_CACHE_MAX_BYTES);
    }

    #[test]
    fn signing_session_cache_count_and_oversized_admission_boundaries() {
        let role = "arn:aws:iam::123456789012:role/a";
        let clock = AtomicClock::new(10_000);
        let cache = StsSessionCache::with_ttl_and_clock(1, STS_SESSION_CACHE_TTL, clock.clone());
        for i in 0..256 {
            let access = format!("AKIA{i:016X}");
            cache.insert_if_epoch(&access, Arc::new(session(&access, role)), cache.epoch());
            assert!(cache.len() <= MIN_STS_SESSION_CACHE_CAPACITY);
        }
        assert_eq!(cache.len(), MIN_STS_SESSION_CACHE_CAPACITY);
        assert_eq!(cache.cache.used_bytes(), STS_SESSION_CACHE_MAX_BYTES);

        let cache =
            StsSessionCache::with_ttl_and_clock(u64::MAX, STS_SESSION_CACHE_TTL, clock.clone());
        assert_eq!(cache.capacity(), MAX_STS_SESSION_CACHE_CAPACITY);
        let shard_budget = STS_SESSION_CACHE_MAX_BYTES / cache.cache.shard_count();
        let access = "AKIA_BOUNDARY";
        let policy_size = shard_budget - session(access, role).retained_weight(access);
        let exact = session_with_payload(access, role, |p| {
            p.inline_policy_json = Some("p".repeat(policy_size));
        });
        assert_eq!(exact.retained_weight(access), shard_budget);
        cache.insert_if_epoch(access, Arc::new(exact), cache.epoch());
        assert!(cache.get(access).is_some());
        assert_eq!(cache.cache.used_bytes(), shard_budget);

        // One byte over a shard's budget: do not disturb existing sessions.
        let other = "AKIA_OVERSIZED";
        let oversized_len = shard_budget - session(other, role).retained_weight(other) + 1;
        let oversized = session_with_payload(other, role, |p| {
            p.inline_policy_json = Some("p".repeat(oversized_len));
        });
        cache.insert_if_epoch(other, Arc::new(oversized), cache.epoch());
        assert!(cache.get(other).is_none() && cache.get(access).is_some());
        assert_eq!(cache.cache.used_bytes(), shard_budget);

        // Replacing an existing key with an oversized session removes the
        // stale cached credential and reclaims its previous weight.
        let oversized = session_with_payload(access, role, |p| {
            p.inline_policy_json = Some("p".repeat(policy_size + 1));
        });
        cache.insert_if_epoch(access, Arc::new(oversized), cache.epoch());
        assert!(cache.get(access).is_none());
        assert_eq!((cache.len(), cache.cache.used_bytes()), (0, 0));

        // Access/role invalidation and TTL expiry all reclaim weight.
        cache.insert_if_epoch(access, Arc::new(session(access, role)), cache.epoch());
        cache.invalidate_access(access);
        assert_eq!(cache.cache.used_bytes(), 0);
        cache.insert_if_epoch(access, Arc::new(session(access, role)), cache.epoch());
        cache.invalidate_role(role);
        assert!(cache.get(access).is_none());
        assert_eq!(cache.cache.used_bytes(), 0);
        cache.insert_if_epoch(access, Arc::new(session(access, role)), cache.epoch());
        clock.advance(STS_SESSION_CACHE_TTL.as_millis() as u64);
        assert!(cache.get(access).is_none());
        assert_eq!(cache.cache.used_bytes(), 0);
        cache.insert_if_epoch(access, Arc::new(session(access, role)), cache.epoch());
        cache.invalidate_all();
        assert_eq!(cache.cache.used_bytes(), 0);
    }

    #[test]
    fn sharded_sts_cache_concurrent_hits_invalidation_epoch_and_ttl() {
        let min = StsSessionCache::new(1);
        assert_eq!(min.capacity(), MIN_STS_SESSION_CACHE_CAPACITY);
        assert_eq!(min.cache.shard_count(), DEFAULT_SHARDS);

        let mk = |ak: &str, role: &str| Arc::new(session(ak, role));

        let cache = Arc::new(StsSessionCache::new(100));
        let (role_a, role_b) = (
            "arn:aws:iam::123456789012:role/a",
            "arn:aws:iam::123456789012:role/b",
        );
        let (mut ka, mut kb) = (Vec::new(), Vec::new());
        for i in 0..32u8 {
            let ak = format!("ASIA{i:016X}");
            let role = if i % 2 == 0 { role_a } else { role_b };
            cache.insert_if_epoch(&ak, mk(&ak, role), cache.epoch());
            if i % 2 == 0 {
                ka.push(ak);
            } else {
                kb.push(ak);
            }
        }
        let active_shards = (0..cache.cache.shard_count())
            .filter(|&idx| cache.cache.shard_len(idx).unwrap_or(0) > 0)
            .count();
        assert!(active_shards >= 8 && cache.len() == 32);

        std::thread::scope(|s| {
            for t in 0..4 {
                let (c, a, b) = (&cache, &ka, &kb);
                s.spawn(move || {
                    for iter in 0..64 {
                        let ak = if (t + iter) % 2 == 0 {
                            &a[iter % a.len()]
                        } else {
                            &b[iter % b.len()]
                        };
                        assert_eq!(c.get(ak).unwrap().payload.user_id, *ak);
                    }
                });
            }
        });

        let stale = cache.epoch();
        cache.invalidate_access(&ka[0]);
        cache.insert_if_epoch(&ka[0], mk(&ka[0], role_a), stale);
        assert!(cache.get(&ka[0]).is_none() && cache.len() == 31);

        cache.invalidate_role(role_a);
        assert!(
            ka.iter().all(|k| cache.get(k).is_none()) && kb.iter().all(|k| cache.get(k).is_some())
        );

        // Re-inserting under role_a after role invalidation succeeds with the new generation.
        cache.insert_if_epoch(&ka[0], mk(&ka[0], role_a), cache.epoch());
        assert!(cache.get(&ka[0]).is_some());

        for i in 0..250u16 {
            let ak = format!("AKIA{i:016X}");
            cache.insert_if_epoch(&ak, mk(&ak, role_b), cache.epoch());
        }
        assert!(cache.len() <= cache.capacity());

        // Deterministic TTL expiration backed by the injected clock.
        let clock = AtomicClock::new(10_000);
        let ttl_cache =
            StsSessionCache::with_ttl_and_clock(64, Duration::from_millis(500), clock.clone());
        let ak = "ASIA00000000000000FF";
        ttl_cache.insert_if_epoch(ak, mk(ak, role_a), ttl_cache.epoch());
        assert!(ttl_cache.get(ak).is_some());
        clock.advance(499);
        assert!(ttl_cache.get(ak).is_some());
        clock.advance(1);
        assert!(ttl_cache.get(ak).is_none());
    }
}
