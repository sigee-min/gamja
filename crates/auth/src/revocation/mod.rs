//! Monotonic cross-gateway auth revocation epoch & single canonical credential-revocation owner.
//!
//! Every credential revocation/disable mutation (static key revoke/disable, STS session revoke,
//! function-runtime `revoke_service_sts_credential`, SCIM user deletion, and `id-vault` user
//! suspension) flows through this module so the row mutation and `AUTH_REVOCATION_EPOCH_KEY` CAS
//! bump either commit atomically in one `TransactWrite` or bump the epoch first (fail-closed).
//!
//! Remote stateless gateways periodically call [`Authority::sync_revocation_epoch`] to detect
//! epoch advances in O(1) and immediately invalidate their local
//! [`StsSessionCache`](crate::sts::StsSessionCache) and
//! [`ScimDirectoryCache`](crate::scim::ScimDirectoryCache).

mod credentials;
mod local_idp;
#[cfg(test)]
mod tests;

pub(crate) use local_idp::load_local_idp_issuers;

use crate::{
    Authority,
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    table_store::{AuthRecordMutation, AuthTable, RecordCondition},
};
use model::{ChunkId, Error, Result};
use std::sync::atomic::Ordering;

/// Canonical 8-byte big-endian `u64` revocation epoch key in the shared `identity` `StateStore`.
pub const AUTH_REVOCATION_EPOCH_KEY: &str = "auth/revocation_epoch";

/// Freshness contract for credential, revocation-epoch, quarantine, and IAM policy verification.
///
/// - [`Self::CachedDataPlane`]: steady-state Data-Plane hot path backed by local bounded caches
///   (`StsSessionCache`, `ScimDirectoryCache`, `QuarantineSet`, synced `local_authz_epoch`)
///   with zero extra live revocation/epoch RPCs per request.
/// - [`Self::LiveControlPlane`]: sensitive Control-Plane mutation path bypassing local caches
///   with `consistent_read: true` reads against `_gamja.auth.sessions`, `_gamja.shield.quarantine`,
///   and `AuthzStore::epoch()`, failing closed on any storage/RPC error.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VerificationFreshness {
    #[default]
    CachedDataPlane,
    LiveControlPlane,
}

pub(crate) fn decode_epoch(bytes: &[u8]) -> Result<u64> {
    let arr: [u8; 8] = bytes.try_into().map_err(|_| {
        Error::Corruption("auth revocation epoch record must be exactly 8 bytes".into())
    })?;
    Ok(u64::from_be_bytes(arr))
}

pub(crate) fn load_remote_epoch_raw(store: &AuthTable) -> Result<(u64, Option<Vec<u8>>)> {
    match store.load(AUTH_REVOCATION_EPOCH_KEY)? {
        Some(raw) => Ok((decode_epoch(&raw)?, Some(raw))),
        None => Ok((0, None)),
    }
}

pub(crate) fn load_remote_epoch(store: &AuthTable) -> Result<u64> {
    load_remote_epoch_raw(store).map(|(epoch, _)| epoch)
}

pub(super) fn build_epoch_bump_mutation(
    remote: u64,
    raw: Option<Vec<u8>>,
    local_epoch: u64,
) -> (AuthRecordMutation, u64) {
    let next = remote.max(local_epoch).saturating_add(1);
    let condition = match raw {
        Some(bytes) => RecordCondition::Revision(ChunkId::from_bytes(&bytes)),
        None => RecordCondition::Missing,
    };
    let mutation = AuthRecordMutation::put(
        AUTH_REVOCATION_EPOCH_KEY,
        condition,
        next.to_be_bytes().to_vec(),
    )
    .with_epoch(next);
    (mutation, next)
}

pub(super) fn append_epoch_bump(
    store: &AuthTable,
    local_epoch: u64,
    changes: &mut Vec<AuthRecordMutation>,
) -> Result<u64> {
    let (remote, raw) = load_remote_epoch_raw(store)?;
    let (mutation, next) = build_epoch_bump_mutation(remote, raw, local_epoch);
    changes.push(mutation);
    Ok(next)
}

fn bump_revocation_epoch_in_store(store: &AuthTable, local_epoch: u64) -> Result<u64> {
    cas_mutate(
        store,
        DEFAULT_CAS_RETRIES,
        "auth revocation epoch CAS contention",
        || {
            let mut changes = Vec::with_capacity(1);
            let next = append_epoch_bump(store, local_epoch, &mut changes)?;
            Ok(CasStep::Apply {
                changes,
                output: next,
            })
        },
    )
}

pub(super) enum LocalInvalidation<'a> {
    All,
    Access(&'a str),
}

impl Authority {
    pub(super) fn apply_local_invalidation(&self, scope: LocalInvalidation<'_>) {
        match scope {
            LocalInvalidation::All => {
                self.sts_cache.invalidate_all();
                self.invalidate_scim_cache();
                self.idp_oidc.invalidate();
                self.authorizer.invalidate_cache();
            }
            LocalInvalidation::Access(access) => self.sts_cache.invalidate_access(access),
        }
    }

    /// Load initial cluster revocation epoch and persisted local IdP issuers during boot.
    pub(crate) async fn hydrate_boot_revocation_state(&self) -> Result<()> {
        let store = self.records.clone();
        let (rev_epoch, local_issuers) = self
            .run_state_blocking("revocation epoch boot load failed", move || {
                Ok((load_remote_epoch(&store)?, load_local_idp_issuers(&store)?))
            })
            .await?;
        self.local_revocation_epoch
            .store(rev_epoch, Ordering::Release);
        if !local_issuers.is_empty() {
            self.trusted_local_issuers.write().extend(local_issuers);
        }
        self.applied_revocation_epoch
            .store(rev_epoch, Ordering::Release);
        Ok(())
    }

    /// Current locally observed revocation epoch.
    pub fn local_revocation_epoch(&self) -> u64 {
        self.local_revocation_epoch.load(Ordering::Acquire)
    }

    /// Monotonically advance [`AUTH_REVOCATION_EPOCH_KEY`] in the shared `identity` `StateStore`
    /// and immediately invalidate this instance's local STS session cache.
    pub fn bump_revocation_epoch(&self) -> Result<u64> {
        let local = self.local_revocation_epoch.load(Ordering::Acquire);
        let result = bump_revocation_epoch_in_store(&self.records, local);
        match result {
            Ok(next) => {
                self.local_revocation_epoch
                    .fetch_max(next, Ordering::AcqRel);
                self.apply_local_invalidation(LocalInvalidation::All);
                Ok(next)
            }
            Err(err) => {
                // Fail closed locally even if remote epoch propagation encounters a transient error.
                self.apply_local_invalidation(LocalInvalidation::All);
                Err(err)
            }
        }
    }

    async fn bump_revocation_epoch_with_invalidation(
        &self,
        scope: LocalInvalidation<'_>,
    ) -> Result<u64> {
        let Ok(permit) = self.state_slots.clone().try_acquire_owned() else {
            self.apply_local_invalidation(scope);
            return Err(Error::ResourceExhausted(
                "authority state workers busy".into(),
            ));
        };
        let store = self.records.clone();
        let local = self.local_revocation_epoch.load(Ordering::Acquire);
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            bump_revocation_epoch_in_store(&store, local)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))
        .and_then(|inner| inner);

        match result {
            Ok(next) => {
                self.local_revocation_epoch
                    .fetch_max(next, Ordering::AcqRel);
                self.apply_local_invalidation(scope);
                Ok(next)
            }
            Err(err) => {
                self.apply_local_invalidation(scope);
                Err(err)
            }
        }
    }

    /// Offload a full-cache revocation epoch bump onto Tokio's blocking pool under `state_slots`.
    pub(crate) async fn bump_revocation_epoch_async(&self) -> Result<u64> {
        self.bump_revocation_epoch_with_invalidation(LocalInvalidation::All)
            .await
    }

    /// Poll [`AUTH_REVOCATION_EPOCH_KEY`] and invalidate the local STS session cache if another
    /// instance has bumped the cluster revocation epoch.
    ///
    /// Returns `Ok(true)` when a generation was fully applied (including registry refresh
    /// and cache invalidation), or `Ok(false)` on the O(1) already-applied hot path.
    ///
    /// Note: does NOT advance `Authorizer::last_security_sync_ms`; composite security sync
    /// (`gateway_kit::security::sync_authority_security_state`) records sync freshness only when
    /// quarantine, revocation epoch, and authz epoch all succeed.
    pub fn sync_revocation_epoch(&self) -> Result<bool> {
        let (remote_epoch, _) = load_remote_epoch_raw(&self.records)?;
        if remote_epoch <= self.applied_revocation_epoch.load(Ordering::Acquire) {
            self.idp_oidc.sync_cached_revision()?;
            return Ok(false);
        }
        // Observation is monotonic, but the generation is not fully applied until every
        // fallible refresh and dependent cache invalidation has completed.
        self.local_revocation_epoch
            .fetch_max(remote_epoch, Ordering::AcqRel);
        self.refresh_local_idp_issuers_from_store()?;
        self.apply_local_invalidation(LocalInvalidation::All);
        self.applied_revocation_epoch
            .fetch_max(remote_epoch, Ordering::AcqRel);
        Ok(true)
    }
}
