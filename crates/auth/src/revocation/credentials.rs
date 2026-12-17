//! Single canonical owner for credential revocation/disable writes and atomic
//! `auth/revocation_epoch` CAS bumps.
//!
//! Every revocation path in the workspace (static IAM key update/revoke, gateway STS session
//! revoke, function-runtime `revoke_service_sts_credential`, SCIM user deletion, and `id-vault`
//! user suspension) executes through this module. No other module may mark a credential row
//! revoked/disabled or write `AUTH_REVOCATION_EPOCH_KEY`.

use super::{
    AUTH_REVOCATION_EPOCH_KEY, LocalInvalidation, append_epoch_bump, build_epoch_bump_mutation,
    decode_epoch,
};
use crate::{
    Authority,
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate, cas_mutate_authority},
    identity::IdentityProvider,
    records::{self, Kind},
    static_key::{StaticKeyRecord, StaticKeySummary},
    sts::{CREDENTIAL_PREFIX, Issued, key as sts_key},
    table_store::{AuthRecordMutation, RecordCondition},
};
use model::{ChunkId, Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::atomic::Ordering;

enum EpochStep<T, Out> {
    Done(Out),
    Put(T, Out),
}

impl Authority {
    async fn load_epoch_mutation(&self) -> Result<(AuthRecordMutation, u64)> {
        let local = self.local_revocation_epoch.load(Ordering::Acquire);
        let raw = self.load(AUTH_REVOCATION_EPOCH_KEY.to_owned(), 8).await?;
        let remote = match raw.as_deref() {
            Some(bytes) => decode_epoch(bytes)?,
            None => 0,
        };
        Ok(build_epoch_bump_mutation(remote, raw, local))
    }

    fn finish_epoch_bump(&self, bumped: Option<u64>, scope: LocalInvalidation<'_>) {
        if let Some(next) = bumped {
            self.local_revocation_epoch
                .fetch_max(next, Ordering::AcqRel);
        }
        self.apply_local_invalidation(scope);
    }

    async fn cas_mutate_with_epoch<T, Out>(
        &self,
        key: &str,
        contention: &'static str,
        plan: impl Fn(Option<T>) -> Result<EpochStep<T, Out>>,
    ) -> Result<(Out, Option<u64>)>
    where
        T: Serialize + DeserializeOwned,
    {
        let plan = &plan;
        cas_mutate_authority(self, DEFAULT_CAS_RETRIES, contention, || async {
            let (value, raw) = match self.json::<T>(key.to_owned()).await? {
                Some((value, raw)) => (Some(value), Some(raw)),
                None => (None, None),
            };
            match plan(value)? {
                EpochStep::Done(output) => Ok(CasStep::Done((output, None))),
                EpochStep::Put(record, output) => {
                    let raw = raw.ok_or(Error::NotFound)?;
                    let (epoch_mut, next) = self.load_epoch_mutation().await?;
                    Ok(CasStep::Apply {
                        changes: vec![
                            AuthRecordMutation::put(
                                key.to_owned(),
                                RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                                records::encode(&record)?,
                            ),
                            epoch_mut,
                        ],
                        output: (output, Some(next)),
                    })
                }
            }
        })
        .await
    }

    /// Atomically update a static IAM access key record (including `disabled` transitions) and
    /// CAS-bump `auth/revocation_epoch` in the same `TransactWrite`.
    pub(crate) async fn commit_static_key_update(
        &self,
        storage_key: &str,
        access_key: &str,
        disabled: Option<bool>,
        apply_edit: impl Fn(&mut StaticKeyRecord) -> Result<()>,
    ) -> Result<StaticKeySummary> {
        let (summary, bumped) = self
            .cas_mutate_with_epoch(
                storage_key,
                "static access key update contention",
                |existing: Option<StaticKeyRecord>| {
                    let mut record = existing.ok_or(Error::NotFound)?;
                    apply_edit(&mut record)?;
                    if let Some(d) = disabled {
                        record.disabled = d;
                    }
                    let summary = record.to_summary();
                    Ok(EpochStep::Put(record, summary))
                },
            )
            .await?;
        self.finish_epoch_bump(bumped, LocalInvalidation::Access(access_key));
        Ok(summary)
    }

    /// Atomically revoke a static IAM access key (`revoked = true`, `disabled = true`) and
    /// CAS-bump `auth/revocation_epoch` in the same `TransactWrite`.
    pub(crate) async fn commit_static_key_revocation(
        &self,
        storage_key: &str,
        access_key: &str,
        authorize: impl Fn(&StaticKeyRecord) -> Result<()>,
    ) -> Result<()> {
        let ((), bumped) = self
            .cas_mutate_with_epoch(
                storage_key,
                "static access key revocation contention",
                |existing: Option<StaticKeyRecord>| {
                    let mut record = existing.ok_or(Error::NotFound)?;
                    authorize(&record)?;
                    if record.revoked {
                        return Ok(EpochStep::Done(()));
                    }
                    record.revoked = true;
                    record.disabled = true;
                    Ok(EpochStep::Put(record, ()))
                },
            )
            .await?;
        self.finish_epoch_bump(bumped, LocalInvalidation::Access(access_key));
        Ok(())
    }

    /// Atomically revoke an STS session (`revoked = true`) and CAS-bump `auth/revocation_epoch`
    /// in the same `TransactWrite`.
    pub(crate) async fn commit_sts_session_revocation(&self, access: &str) -> Result<()> {
        let key = sts_key(access)?;
        let ((), bumped) = self
            .cas_mutate_with_epoch(
                &key,
                "sts session revocation contention",
                |existing: Option<Issued>| {
                    let mut issued = existing.ok_or(Error::NotFound)?;
                    if issued.revoked {
                        return Ok(EpochStep::Done(()));
                    }
                    issued.revoked = true;
                    Ok(EpochStep::Put(issued, ()))
                },
            )
            .await?;
        self.finish_epoch_bump(bumped, LocalInvalidation::Access(access));
        Ok(())
    }

    /// Atomically mark an STS session minted by [`Self::assume_role_as_service`] for
    /// `service_principal` as `revoked = true` alongside a CAS bump of `auth/revocation_epoch`
    /// in a single `TransactWrite`, then reclaim the row and release its authority quota.
    pub async fn revoke_service_sts_credential(
        &self,
        service_principal: &str,
        access_key_id: &str,
    ) -> Result<()> {
        let _request = self.enter()?;
        self.revoke_owned_sts_credential(access_key_id, |issued| {
            issued.identity.provider == IdentityProvider::Local
                && issued.identity.issuer == service_principal
        })
        .await
    }

    // The caller holds the authority request permit through counted deletion.
    pub(crate) async fn revoke_owned_sts_credential(
        &self,
        access_key_id: &str,
        owned: impl Fn(&Issued) -> bool,
    ) -> Result<()> {
        let key = sts_key(access_key_id)?;
        let (present, bumped) = self
            .cas_mutate_with_epoch(
                &key,
                "owned STS credential revocation CAS contention",
                |existing: Option<Issued>| {
                    let Some(mut issued) = existing else {
                        return Ok(EpochStep::Done(false));
                    };
                    if !owned(&issued) {
                        return Err(Error::Unauthorized);
                    }
                    if issued.revoked {
                        return Ok(EpochStep::Done(true));
                    }
                    issued.revoked = true;
                    Ok(EpochStep::Put(issued, true))
                },
            )
            .await?;

        self.finish_epoch_bump(bumped, LocalInvalidation::Access(access_key_id));
        if !present {
            return Ok(());
        }

        let result = self.delete_issued_credential(&key, owned).await;
        self.sts_cache.invalidate_access(access_key_id);
        result
    }

    async fn delete_issued_credential(
        &self,
        key: &str,
        owned: impl Fn(&Issued) -> bool,
    ) -> Result<()> {
        for _ in 0..DEFAULT_CAS_RETRIES {
            let Some((issued, raw)) = self.json::<Issued>(key.to_owned()).await? else {
                return Ok(());
            };
            if !owned(&issued) {
                return Err(Error::Unauthorized);
            }
            match self.delete_counted(Kind::Credential, key, &raw).await {
                Err(Error::Conflict(_)) => continue,
                result => return result,
            }
        }
        Err(Error::ResourceExhausted(
            "STS credential revocation CAS contention".into(),
        ))
    }

    /// Atomically mark a single `ASIA...` STS credential `revoked = true` alongside an
    /// `auth/revocation_epoch` CAS bump (used when post-persistence issuance linearization detects
    /// a concurrent user suspension or generation advance).
    pub(crate) async fn revoke_sts_access_key_internal(&self, access: &str) -> Result<()> {
        let key = sts_key(access)?;
        let ((), bumped) = self
            .cas_mutate_with_epoch(
                &key,
                "STS issuance rollback revocation CAS contention",
                |existing: Option<Issued>| {
                    let Some(mut issued) = existing else {
                        return Ok(EpochStep::Done(()));
                    };
                    if issued.revoked {
                        return Ok(EpochStep::Done(()));
                    }
                    issued.revoked = true;
                    Ok(EpochStep::Put(issued, ()))
                },
            )
            .await?;
        self.finish_epoch_bump(bumped, LocalInvalidation::Access(access));
        Ok(())
    }

    /// Synchronously revoke every active `ASIA...` STS session minted by `issuer` for
    /// `(tenant, user_id)` and bump `auth/revocation_epoch` via CAS (called on `id-vault` user
    /// suspension after `UserStatus::Suspended` has been durably committed in `_gamja.idp.directory`).
    pub fn revoke_sts_sessions_for_user(
        &self,
        issuer: &str,
        tenant: &str,
        user_id: &str,
    ) -> Result<usize> {
        self.revoke_sts_sessions_for_user_impl(issuer, tenant, user_id, None)
    }

    /// Synchronously revoke every active `ASIA...` STS session minted by `issuer` for
    /// `(tenant, user_id)` whose `user_revocation_gen` is strictly below `min_valid_gen`, and
    /// bump `auth/revocation_epoch` via CAS.
    pub fn revoke_stale_sts_sessions_for_user(
        &self,
        issuer: &str,
        tenant: &str,
        user_id: &str,
        min_valid_gen: u64,
    ) -> Result<usize> {
        self.revoke_sts_sessions_for_user_impl(issuer, tenant, user_id, Some(min_valid_gen))
    }

    fn revoke_sts_sessions_for_user_impl(
        &self,
        issuer: &str,
        tenant: &str,
        user_id: &str,
        min_valid_gen: Option<u64>,
    ) -> Result<usize> {
        let expected_issuer = issuer.trim_end_matches('/');
        if expected_issuer.is_empty() || tenant.is_empty() || user_id.is_empty() {
            return Err(Error::InvalidArgument(
                "issuer, tenant, and user_id are required for user STS revocation".into(),
            ));
        }

        // Establish the cross-instance invalidation boundary up front so any partial failure
        // during the multi-row scan still forces peers to reload against the durable user
        // record (status + `revocation_gen`) in `_gamja.idp.directory`.
        self.bump_revocation_epoch()?;

        let res = self.revoke_matching_sts_rows(
            "user suspension STS revocation CAS contention",
            |issued| {
                let id = &issued.identity;
                id.provider == IdentityProvider::Oidc
                    && id.issuer.trim_end_matches('/') == expected_issuer
                    && id.subject == user_id
                    && !id.is_local_idp_client()
                    && id.tenant.as_deref().is_none_or(|value| value == tenant)
                    && min_valid_gen.is_none_or(|min| issued.user_revocation_gen.unwrap_or(0) < min)
            },
        );
        self.apply_local_invalidation(LocalInvalidation::All);
        res
    }

    /// Re-evaluate the policy on each CAS attempt, including after replacement.
    pub(super) fn revoke_matching_sts_rows(
        &self,
        contention: &'static str,
        eligible: impl Fn(&Issued) -> bool,
    ) -> Result<usize> {
        let mut remaining = self.config.limits.max_credentials as usize;
        let mut cursor = None;
        let mut revoked_count = 0;
        while remaining > 0 {
            let page = self
                .records
                .list(CREDENTIAL_PREFIX, cursor.as_deref(), 128)?;
            for key in page.keys.into_iter().take(remaining) {
                remaining -= 1;
                let bumped = cas_mutate(&self.records, DEFAULT_CAS_RETRIES, contention, || {
                    let Some(raw) = self.records.load(&key)? else {
                        return Ok(CasStep::Done(None));
                    };
                    let mut issued: Issued = records::decode(&raw)?;
                    if issued.revoked || !eligible(&issued) {
                        return Ok(CasStep::Done(None));
                    }
                    issued.revoked = true;
                    let local = self.local_revocation_epoch.load(Ordering::Acquire);
                    let mut changes = vec![AuthRecordMutation::put(
                        key.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                        records::encode(&issued)?,
                    )];
                    let next = append_epoch_bump(&self.records, local, &mut changes)?;
                    Ok(CasStep::Apply {
                        changes,
                        output: Some(next),
                    })
                })?;
                if let Some(next) = bumped {
                    self.local_revocation_epoch
                        .fetch_max(next, Ordering::AcqRel);
                    revoked_count += 1;
                }
            }
            if page.next_cursor.is_none() {
                break;
            }
            cursor = page.next_cursor;
        }

        Ok(revoked_count)
    }

    #[cfg(any(feature = "scim-admin", test))]
    async fn revoke_scim_records<T: Serialize + DeserializeOwned>(
        &self,
        prefix: &str,
        max_items: usize,
        contention: &'static str,
        revoke_if_matching: impl Fn(&mut T) -> bool,
    ) -> Result<()> {
        let mut cursor = None;
        let mut remaining = max_items;
        while remaining > 0 {
            let page = self.list(prefix, cursor, 128).await?;
            for key in page.keys.into_iter().take(remaining) {
                remaining -= 1;
                match self
                    .cas_mutate_with_epoch(&key, contention, |existing: Option<T>| {
                        let Some(mut record) = existing else {
                            return Ok(EpochStep::Done(()));
                        };
                        if !revoke_if_matching(&mut record) {
                            return Ok(EpochStep::Done(()));
                        }
                        Ok(EpochStep::Put(record, ()))
                    })
                    .await
                {
                    Ok(((), Some(next))) => {
                        self.local_revocation_epoch
                            .fetch_max(next, Ordering::AcqRel);
                    }
                    Ok(((), None)) | Err(Error::ResourceExhausted(_)) => {}
                    Err(err) => return Err(err),
                }
            }
            if page.next_cursor.is_none() {
                break;
            }
            cursor = page.next_cursor;
        }
        self.apply_local_invalidation(LocalInvalidation::All);
        Ok(())
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) async fn revoke_sts_for_scim_user(
        &self,
        user: &crate::scim::ScimUserRecord,
    ) -> Result<()> {
        self.revoke_scim_records::<Issued>(
            CREDENTIAL_PREFIX,
            self.config.limits.max_credentials as usize,
            "sts scim revocation CAS contention",
            |issued| {
                if issued.revoked
                    || issued.identity.provider == IdentityProvider::Local
                    || !crate::scim::matches_scim_user(user, &issued.identity)
                {
                    return false;
                }
                issued.revoked = true;
                true
            },
        )
        .await
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) async fn revoke_static_keys_for_scim_user(
        &self,
        user: &crate::scim::ScimUserRecord,
    ) -> Result<()> {
        self.revoke_scim_records::<StaticKeyRecord>(
            crate::static_key::STATIC_KEY_PREFIX,
            self.config.limits.max_static_keys as usize,
            "static key scim revocation contention",
            |record| {
                if record.revoked
                    || record.owner_identity.provider == IdentityProvider::Local
                    || !crate::scim::matches_scim_user(user, &record.owner_identity)
                {
                    return false;
                }
                record.revoked = true;
                record.disabled = true;
                true
            },
        )
        .await
    }
}
