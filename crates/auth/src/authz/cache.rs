//! Bounded `ShardedWeightedClockCache` caches for compiled IAM policies and `EffectiveSet`s.

use contracts::authz::{CompiledPolicy, EffectiveSet, PolicyKind, compile_policy};
use model::{Result, cache::ShardedWeightedClockCache};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const MIN_SUBCACHE_BYTES: usize = 4096;
pub(super) const MIN_EFFECTIVE_CACHE_BYTES: usize = 2 * MIN_SUBCACHE_BYTES;
// Allow for fixed cache-slot, key and hash-table metadata in addition to the
// retained value allocations accounted for by their owning contracts.
const CACHE_ENTRY_OVERHEAD_BYTES: usize = 512;

/// Cache key for pre-indexed [`EffectiveSet`] instances.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EffectiveCacheKey {
    pub principal_or_role_id: String,
    pub policy_epoch: u64,
    pub resource_epoch: u64,
    pub session_doc_digest: [u8; 32],
    pub publication: Option<([u8; 16], u64)>,
    pub bucket_instance: Option<contracts::containers::BucketInstance>,
    pub resource_bucket: Option<String>,
}

/// Cached pre-indexed [`EffectiveSet`].
#[derive(Clone, Debug)]
pub struct CachedEffectiveSet {
    pub set: Arc<EffectiveSet>,
}

#[derive(Clone)]
pub(super) struct CachedAuthorization {
    pub set: Arc<EffectiveSet>,
    pub owner: Option<contracts::s3_events::S3EventOwner>,
}

/// Bounded byte-budgeted cache of compiled IAM policies and role [`EffectiveSet`]s.
pub struct EffectiveSetCache {
    effective: ShardedWeightedClockCache<EffectiveCacheKey, CachedAuthorization>,
    policies: ShardedWeightedClockCache<[u8; 32], Arc<CompiledPolicy>>,
}

impl EffectiveSetCache {
    pub fn new(max_bytes: usize) -> Self {
        // Validated configurations leave both caches at least MIN_SUBCACHE_BYTES;
        // even direct construction with smaller budgets must not inflate them.
        let policy_bytes = (max_bytes / 4).max(MIN_SUBCACHE_BYTES).min(max_bytes / 2);
        let eff_bytes = max_bytes - policy_bytes;
        Self {
            effective: ShardedWeightedClockCache::with_shards_and_min(
                eff_bytes,
                16,
                MIN_SUBCACHE_BYTES,
            ),
            policies: ShardedWeightedClockCache::with_shards_and_min(
                policy_bytes,
                16,
                MIN_SUBCACHE_BYTES,
            ),
        }
    }

    pub fn get_effective(&self, key: &EffectiveCacheKey) -> Option<CachedEffectiveSet> {
        self.authorization(key)
            .map(|entry| CachedEffectiveSet { set: entry.set })
    }

    pub fn insert_effective(&self, key: EffectiveCacheKey, set: Arc<EffectiveSet>) {
        self.insert_authorization(key, CachedAuthorization { set, owner: None });
    }

    pub(super) fn authorization(&self, key: &EffectiveCacheKey) -> Option<CachedAuthorization> {
        self.effective.get(key)
    }

    pub(super) fn insert_authorization(&self, key: EffectiveCacheKey, entry: CachedAuthorization) {
        let key_heap_bytes = key
            .principal_or_role_id
            .capacity()
            .saturating_add(key.resource_bucket.as_ref().map_or(0, String::capacity));
        // CLOCK owns a key in both its slot and lookup map.
        let owner_heap_bytes = match &entry.owner {
            Some(contracts::s3_events::S3EventOwner::Verified {
                namespace,
                bucket_generation,
            }) => namespace.capacity() + bucket_generation.capacity(),
            Some(contracts::s3_events::S3EventOwner::Unverified) | None => 0,
        };
        let weight = entry
            .set
            .estimated_retained_bytes()
            .saturating_add(key_heap_bytes.saturating_mul(2))
            .saturating_add(owner_heap_bytes)
            .saturating_add(CACHE_ENTRY_OVERHEAD_BYTES);
        let _ = self.effective.insert(key, entry, weight);
    }

    pub fn compile_cached(&self, json: &str, kind: PolicyKind) -> Result<Arc<CompiledPolicy>> {
        let key = policy_cache_digest(kind, json);
        if let Some(hit) = self.policies.get(&key) {
            return Ok(hit);
        }
        let compiled = Arc::new(compile_policy(json, kind)?);
        let weight = compiled
            .estimated_retained_bytes()
            .saturating_add(CACHE_ENTRY_OVERHEAD_BYTES);
        let _ = self.policies.insert(key, Arc::clone(&compiled), weight);
        Ok(compiled)
    }

    pub fn clear(&self) {
        self.effective.clear();
        self.policies.clear();
    }

    pub fn effective_len(&self) -> usize {
        self.effective.len()
    }
}

pub(crate) fn policy_cache_digest(kind: PolicyKind, json: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    let tag = match kind {
        PolicyKind::Managed => 1u8,
        PolicyKind::Inline => 2u8,
        PolicyKind::Boundary => 3u8,
        PolicyKind::Resource => 4u8,
        PolicyKind::Session => 5u8,
        PolicyKind::RoleTrust => 6u8,
    };
    h.update([tag]);
    h.update(json.as_bytes());
    h.finalize().into()
}

pub(crate) fn session_digest(
    inline_policy_json: Option<&str>,
    session_policy_json: Option<&str>,
    resource_policy_json: Option<&str>,
    resource_policy_namespace: Option<&str>,
) -> [u8; 32] {
    if inline_policy_json.is_none()
        && session_policy_json.is_none()
        && resource_policy_json.is_none()
        && resource_policy_namespace.is_none()
    {
        return [0u8; 32];
    }
    let mut h = Sha256::new();
    if let Some(inline) = inline_policy_json {
        h.update([PolicyKind::Inline as u8]);
        h.update((inline.len() as u64).to_be_bytes());
        h.update(inline.as_bytes());
    }
    if let Some(sess) = session_policy_json {
        h.update([0xff, PolicyKind::Session as u8]);
        h.update((sess.len() as u64).to_be_bytes());
        h.update(sess.as_bytes());
    }
    if let Some(res_pol) = resource_policy_json {
        h.update([0xfe, PolicyKind::Resource as u8]);
        let ns = resource_policy_namespace.unwrap_or("root");
        h.update((ns.len() as u64).to_be_bytes());
        h.update(ns.as_bytes());
        h.update((res_pol.len() as u64).to_be_bytes());
        h.update(res_pol.as_bytes());
    }
    h.finalize().into()
}

