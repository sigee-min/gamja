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
#[cfg(feature = "scim-admin")]
use crate::{identity::Identity, session::Principal, static_key::STATIC_KEY_PREFIX};
use model::{ChunkId, Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::sync::atomic::Ordering;

enum EpochStep<T, Out> {
    Done(Out),
    Put(T, Out),
}

impl Authority {
    pub(crate) async fn load_epoch_mutation(&self) -> Result<(AuthRecordMutation, u64)> {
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
    /// `(tenant, user_id)` whose `user_revocation_gen` is strictly below `min_valid_gen`, and
    /// bump `auth/revocation_epoch` via CAS.
    pub fn revoke_stale_sts_sessions_for_user(
        &self,
        issuer: &str,
        tenant: &str,
        user_id: &str,
        min_valid_gen: u64,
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
                    && issued.user_revocation_gen.unwrap_or(0) < min_valid_gen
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
        let mut failed = None;
        while remaining > 0 {
            let page = self
                .records
                .list(CREDENTIAL_PREFIX, cursor.as_deref(), 128)?;
            for key in page.keys.into_iter().take(remaining) {
                remaining -= 1;
                let done = cas_mutate(&self.records, DEFAULT_CAS_RETRIES, contention, || {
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
                });
                let bumped = match done {
                    Ok(bumped) => bumped,
                    Err(error) => {
                        failed.get_or_insert(error);
                        continue;
                    }
                };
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

        failed.map_or(Ok(revoked_count), Err)
    }

    /// Revoke every credential proven to belong to the removed directory user `id`, in all four
    /// classes. A row that cannot be read or written never ends the work for the others, and while
    /// any is left the removal stays pending and can be repeated. A name or e-mail match deletes
    /// nothing; the owner resolver refuses it at use.
    #[cfg(feature = "scim-admin")]
    pub(crate) async fn revoke_for_removal(&self, id: &str) -> Result<()> {
        let classes = [
            (Kind::Credential, CREDENTIAL_PREFIX),
            (Kind::StaticKey, STATIC_KEY_PREFIX),
            (Kind::Session, "auth/v1/session/"),
            (Kind::DavCredential, "auth/v1/davcredential/"),
        ];
        let mut left = false;
        for (kind, prefix) in classes {
            let mut cursor = None;
            loop {
                let Ok(page) = self.list(prefix, cursor, 128).await else {
                    pending(kind, "listing");
                    left = true;
                    break;
                };
                for key in &page.keys {
                    if self.retire_row(kind, key, id).await.is_err() {
                        pending(kind, &opaque(key));
                        left = true;
                    }
                }
                cursor = page.next_cursor;
                if cursor.is_none() {
                    break;
                }
            }
        }
        self.apply_local_invalidation(LocalInvalidation::All);
        if left {
            return Err(Error::backend_message(
                "removal is not complete; repeat the request",
            ));
        }
        Ok(())
    }

    #[cfg(feature = "scim-admin")]
    async fn retire_row(&self, kind: Kind, key: &str, id: &str) -> Result<()> {
        let Some((header, raw)) = self.json::<OwnerHeader>(key.to_owned()).await? else {
            return Ok(());
        };
        let identity = match (header.identity.or(header.owner_identity), header.principal) {
            (Some(identity), _) => identity,
            (None, Some(Principal::External { identity, .. })) => *identity,
            (None, Some(Principal::LocalAdmin)) => return Ok(()),
            (None, None) => return Err(Error::corruption("credential row without an owner")),
        };
        if !identity.proven_owned_by(id) {
            return Ok(());
        }
        let bumped = match kind {
            Kind::Credential => {
                self.cas_mutate_with_epoch(key, "removal contention", |row: Option<Issued>| {
                    Ok(match row {
                        Some(mut row) if !row.revoked => {
                            row.revoked = true;
                            EpochStep::Put(row, ())
                        }
                        _ => EpochStep::Done(()),
                    })
                })
                .await?
                .1
            }
            Kind::StaticKey => {
                let plan = |row: Option<StaticKeyRecord>| {
                    Ok(match row {
                        Some(mut row) if !row.revoked => {
                            row.revoked = true;
                            row.disabled = true;
                            EpochStep::Put(row, ())
                        }
                        _ => EpochStep::Done(()),
                    })
                };
                self.cas_mutate_with_epoch(key, "removal contention", plan)
                    .await?
                    .1
            }
            _ => {
                self.delete_counted(kind, key, &raw).await?;
                None
            }
        };
        if let Some(next) = bumped {
            self.local_revocation_epoch
                .fetch_max(next, Ordering::AcqRel);
        }
        Ok(())
    }

    /// The only way out for a credential row that cannot be decoded. The caller must have checked
    /// that an administrator holds `iam:DeleteAccessKey`. Removes exactly the revision seen, with
    /// the epoch step, and returns `false` for a row that is absent or readable. A store error is
    /// returned and nothing is removed.
    pub(crate) async fn remove_undecodable<T: DeserializeOwned>(
        &self,
        kind: Kind,
        key: &str,
    ) -> Result<bool> {
        let Some(raw) = self.load(key.to_owned(), records::MAX_RECORD).await? else {
            return Ok(false);
        };
        if records::decode::<T>(&raw).is_ok() {
            return Ok(false);
        }
        let next = self.delete_counted_with(kind, key, &raw, true).await?;
        self.local_revocation_epoch
            .fetch_max(next, Ordering::AcqRel);
        self.apply_local_invalidation(LocalInvalidation::All);
        model::log::warn(
            "auth",
            &format!(
                "administrator removed an undecodable credential row: class={} ref={}",
                kind.stripe_tag(),
                opaque(key)
            ),
            &[],
        );
        Ok(true)
    }
}

/// The owner of a credential row alone, so a row that is otherwise unreadable can still be proven
/// somebody else's.
#[cfg(feature = "scim-admin")]
#[derive(serde::Deserialize)]
struct OwnerHeader {
    identity: Option<Identity>,
    owner_identity: Option<Identity>,
    principal: Option<Principal>,
}

fn opaque(key: &str) -> String {
    model::hex::encode(&ChunkId::from_bytes(key.as_bytes()).0[..8])
}

#[cfg(feature = "scim-admin")]
fn pending(kind: Kind, reference: &str) {
    let message = format!(
        "removal pending: class={} ref={reference}",
        kind.stripe_tag()
    );
    model::log::warn("auth", &message, &[]);
}
