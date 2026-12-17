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

