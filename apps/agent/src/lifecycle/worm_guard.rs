#![forbid(unsafe_code)]
//! Active WORM-lock & S3 Object Lock protection predicates for background ILM sweeps.

use super::dataset::{ResolvedDataset, SCHEDULED_SNAPSHOT_SEALED_BY};
use contracts::{object_meta::ObjectMeta, security_shield::WormLockRecord};
use model::{ObjectInfo, Result, time::parse_rfc3339_utc};
use pool::{MicroStoreRouter, MicroStoreShard, WormRetentionFence};
use std::sync::Arc;

const OBJECT_LOCK_RETAIN_UNTIL_DATE_KEY: &str = "x-amz-object-lock-retain-until-date";
const OBJECT_LOCK_LEGAL_HOLD_KEY: &str = "x-amz-object-lock-legal-hold";
const GAMJA_WORM_RETAIN_UNTIL_MS_KEY: &str = "x-gamja-worm-retain-until-ms";

pub(super) fn resolve_object_created_at_ms(
    obj: &ObjectInfo,
    meta: Option<&ObjectMeta>,
) -> Option<u64> {
    if let Some(secs) = obj.modified_unix_seconds
        && secs > 0
    {
        return Some(secs.saturating_mul(1000));
    }
    if let Some(meta) = meta
        && meta.modified > 0
    {
        return Some(meta.modified.saturating_mul(1000));
    }
    None
}

/// Active WORM locks of every mounted shard, bound to the retention epoch they were read in.
///
/// A view read in one epoch never approves a delete in another: a seal, a write-authority change,
/// or a live shard attachment advances the epoch. [`Self::protects`] requires write authority on
/// every mounted shard under the caller's fence before reusing or re-reading the view.
pub(crate) struct RetentionView {
    epoch: u64,
    now_ms: u64,
    locks: Vec<WormLockRecord>,
}

impl RetentionView {
    /// Read the view at `now_ms` under a briefly held retention fence.
    pub(crate) fn read(router: &MicroStoreRouter, now_ms: u64) -> Result<Self> {
        let fence = WormRetentionFence::enter();
        Self::read_under(&fence, router, now_ms)
    }

    fn read_under(
        fence: &WormRetentionFence,
        router: &MicroStoreRouter,
        now_ms: u64,
    ) -> Result<Self> {
        Ok(Self {
            epoch: fence.epoch(),
            now_ms,
            locks: collect_active_worm_locks(&router.shards(), now_ms)?,
        })
    }

    /// Locks for planning only; a delete must be approved through [`Self::protects`].
    pub(crate) fn planning_locks(&self) -> &[WormLockRecord] {
        &self.locks
    }

    /// Whether a WORM lock current for the epoch `fence` holds protects `key`. A follower
    /// may project new locks without advancing the epoch, and their scopes can span shards.
    /// Require every mounted runtime to be writable before consulting even a current-epoch view:
    /// the fence excludes role changes and seals through delete approval, but not follower
    /// projection. A mixed-authority node (or any authority or lock read failure) fails closed.
    pub(crate) fn protects(
        &mut self,
        fence: &WormRetentionFence,
        router: &MicroStoreRouter,
        target: &ResolvedDataset,
        key: &str,
    ) -> Result<bool> {
        for shard in router.shards().iter() {
            shard.runtime().require_writable()?;
        }
        if self.epoch != fence.epoch() {
            *self = Self::read_under(fence, router, self.now_ms)?;
        }
        Ok(is_worm_protected(
            target,
            key,
            None,
            &self.locks,
            self.now_ms,
        ))
    }
}

/// Union of every active, non-scheduled WORM lock across `shards`.
///
/// Callers pass every mounted shard (`MicroStoreRouter::shards`), not only healthy ones: a fenced
/// or draining shard still holds durable locks, so its records are read like any other. Lock IDs
/// are only unique within one shard `Store`, so records are never collapsed by `lock_id`: two
/// shards holding the same ID for different targets each keep protecting their own target. Any
/// shard read failure aborts the caller (fail closed) instead of shrinking the protection set.
pub(crate) fn collect_active_worm_locks(
    shards: &[Arc<MicroStoreShard>],
    now_ms: u64,
) -> Result<Vec<WormLockRecord>> {
    let mut active = Vec::new();
    for shard in shards {
        active.extend(shard.list_worm_locks()?.into_iter().filter(|lock| {
            !lock.can_expire_at(now_ms) && lock.sealed_by != SCHEDULED_SNAPSHOT_SEALED_BY
        }));
    }
    Ok(active)
}

pub(crate) fn is_worm_protected(
    target: &ResolvedDataset,
    key: &str,
    meta: Option<&ObjectMeta>,
    active_worm_locks: &[WormLockRecord],
    now_ms: u64,
) -> bool {
    if active_worm_locks
        .iter()
        .any(|lock| worm_scope_matches(&lock.target.scope, target, key))
    {
        return true;
    }
    meta.is_some_and(|m| object_meta_has_active_worm_lock(m, now_ms))
}

fn worm_scope_matches(scope: &str, target: &ResolvedDataset, key: &str) -> bool {
    let scope = scope.trim();
    if scope == "*" || scope == target.name {
        return true;
    }
    let ds = target.dataset_id.0;
    let bucket_exact = format!("bucket:{}", target.name);
    let ds_dash = format!("dataset-{ds}");
    let ds_colon = format!("dataset:{ds}");
    if scope == bucket_exact || scope == ds_dash || scope == ds_colon || scope == ds.to_string() {
        return true;
    }
    for base in [
        format!("{bucket_exact}/"),
        format!("{}/", target.name),
        format!("{ds_dash}/"),
        format!("{ds_colon}/"),
    ] {
        if let Some(prefix) = scope.strip_prefix(&base)
            && key.starts_with(prefix)
        {
            return true;
        }
    }
    false
}

fn object_meta_has_active_worm_lock(meta: &ObjectMeta, now_ms: u64) -> bool {
    for (k, v) in &meta.metadata {
        if k.eq_ignore_ascii_case(OBJECT_LOCK_LEGAL_HOLD_KEY) && v.eq_ignore_ascii_case("on") {
            return true;
        }
        if k.eq_ignore_ascii_case(OBJECT_LOCK_RETAIN_UNTIL_DATE_KEY) {
            // Fail closed on malformed RFC 3339 retention dates.
            match parse_rfc3339_utc(v.trim()) {
                Ok(secs) => {
                    if now_ms < secs.saturating_mul(1000) {
                        return true;
                    }
                }
                Err(_) => return true,
            }
        }
        if k.eq_ignore_ascii_case(GAMJA_WORM_RETAIN_UNTIL_MS_KEY) {
            // Fail closed on malformed epoch-ms retention metadata.
            match v.trim().parse::<u64>() {
                Ok(retain_until_ms) => {
                    if now_ms < retain_until_ms {
                        return true;
                    }
                }
                Err(_) => return true,
            }
        }
    }
    false
}

