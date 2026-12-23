//! Real-time `consistent_read: true` revocation & quarantine verification for sensitive
//! Control-Plane mutations (`VerificationFreshness::LiveControlPlane`).
//!
//! Bypasses `StsSessionCache`, `ScimDirectoryCache`, and local `QuarantineSet` so revoked keys,
//! revoked STS sessions, suspended users, and newly quarantined principals are rejected at
//! `t = 0ms` — failing closed on any storage or RPC error without falling back to stale caches.

use crate::{
    Authority,
    identity::IdentityProvider,
    revocation::{VerificationFreshness, load_remote_epoch},
    sigv4::SigV4Request,
    static_key::{is_static_access_key, static_storage_key, verify::load_static_key_bundle},
    sts::{SigV4SessionError, SigningSession, key as sts_key},
};
use contracts::{
    shield::quarantine_record_key,
    table::{
        AttributeValue, GetItemReq, PlatformTableClient, platform_specs::shield_quarantine_spec,
    },
};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Single canonical `consistent_read: true` quarantine check against `_gamja.shield.quarantine`
/// shared by [`Authority::check_quarantine_live`] and [`crate::authz::Authorizer`].
///
/// Fails closed on any storage/RPC error (never falls back to the local `QuarantineSet`).
pub(crate) fn check_quarantine_live_in_tables(
    tables: &PlatformTableClient,
    candidates: &[&str],
    now_secs: u64,
) -> Result<bool> {
    let mut unique = BTreeSet::new();
    for &candidate in candidates {
        if !candidate.is_empty() {
            unique.insert(candidate);
        }
    }
    if unique.is_empty() {
        return Ok(false);
    }
    let spec = shield_quarantine_spec();
    let Some(table_id) = tables.resolve_readonly(&spec.name)? else {
        return Ok(false);
    };
    for principal_id in unique {
        let resp = tables.tables().get_item(&GetItemReq {
            table_id,
            key: quarantine_record_key(principal_id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        let Some(item) = resp.item else {
            continue;
        };
        let expired = match item.get("ttl_secs") {
            None | Some(AttributeValue::Null) => false,
            Some(AttributeValue::N(ttl)) => {
                let exp = ttl.parse::<u64>().map_err(|_| {
                    Error::Corruption("invalid ttl_secs in shield quarantine row".into())
                })?;
                exp <= now_secs
            }
            Some(_) => {
                return Err(Error::Corruption(
                    "malformed ttl_secs attribute type in shield quarantine row".into(),
                ));
            }
        };
        if !expired {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Authority {
    /// Enforce read inspection policy when a principal is quarantined.
    pub fn check_read_allowed(&self, principal_id: &str, subject: Option<&str>) -> Result<()> {
        if self.quarantine.block_reads()
            && (self.quarantine.is_quarantined(principal_id)
                || subject.is_some_and(|s| self.quarantine.is_quarantined(s)))
        {
            return Err(contracts::QuarantineSet::denied_error());
        }
        Ok(())
    }

    /// Enforce wait-free quarantine on a SigV4-authenticated S3/service action.
    pub fn check_sigv4_allowed(&self, principal_id: &str, action: &str) -> Result<()> {
        if contracts::iam_actions::is_read_only_s3_action(action) {
            self.check_read_allowed(principal_id, None)
        } else {
            self.check_write_allowed(principal_id, None)
        }
    }

    /// Load a signing session honoring `freshness`:
    /// - [`VerificationFreshness::CachedDataPlane`]: serves from `StsSessionCache` / `ScimDirectoryCache`.
    /// - [`VerificationFreshness::LiveControlPlane`]: bypasses caches, performs `consistent_read: true`
    ///   reads against `_gamja.auth.sessions`, checks live `auth/revocation_epoch` and live SCIM status,
    ///   and fails closed on any storage/RPC error.
    pub async fn signing_session_with_freshness(
        &self,
        access: &str,
        freshness: VerificationFreshness,
    ) -> Result<Option<SigningSession>> {
        let _request = self.enter()?;
        self.signing_session_inner_with_freshness(access, freshness)
            .await
    }

    pub(crate) async fn signing_session_inner_with_freshness(
        &self,
        access: &str,
        freshness: VerificationFreshness,
    ) -> Result<Option<SigningSession>> {
        let session = match freshness {
            VerificationFreshness::CachedDataPlane => self.signing_session_inner(access).await,
            VerificationFreshness::LiveControlPlane => {
                self.signing_session_live_inner(access).await
            }
        }?;
        match session {
            Some(session) if is_static_access_key(access) => {
                self.admit_static_session(session, freshness)
            }
            session => Ok(session),
        }
    }

    async fn signing_session_live_inner(&self, access: &str) -> Result<Option<SigningSession>> {
        if access.is_empty() || access.len() > 128 {
            return Ok(None);
        }
        let live_epoch = self.load_live_revocation_epoch().await?;
        if is_static_access_key(access) {
            return self.static_key_signing_session_live(access).await;
        }
        let key = match sts_key(access) {
            Ok(key) => key,
            Err(Error::Unauthorized) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some((issued, authz_role)) = self.load_signing_session_record(key).await? else {
            return Ok(None);
        };
        if issued.revocation_epoch.is_some_and(|ep| ep < live_epoch) {
            return Ok(None);
        }
        if issued.identity.provider != IdentityProvider::Local {
            if self
                .is_ambiguous_local_idp_identity_live(&issued.identity)
                .await?
            {
                return Ok(None);
            }
            if self
                .scim_enrichment_live(&issued.identity)
                .await?
                .is_some_and(|s| !s.allows_sts_generation(issued.user_revocation_gen))
            {
                return Ok(None);
            }
        }
        let freshness = VerificationFreshness::LiveControlPlane;
        let cached =
            self.build_cached_sts_session(access, issued, authz_role.as_ref(), freshness)?;
        Ok(Some(self.signing_session_from_cached(&cached)))
    }

    async fn static_key_signing_session_live(
        &self,
        access: &str,
    ) -> Result<Option<SigningSession>> {
        let storage_key = static_storage_key(access)?;
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        let authz_store = self.authz_store.clone();
        let access_owned = access.to_owned();

        let Some(resolved) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            load_static_key_bundle(&store, &authz_store, &storage_key, &access_owned)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))??
        else {
            return Ok(None);
        };

        let mut user_revocation_gen = None;
        if resolved.record.owner_identity.provider != IdentityProvider::Local {
            if self
                .is_ambiguous_local_idp_identity_live(&resolved.record.owner_identity)
                .await?
            {
                return Ok(None);
            }
            let enrichment = self
                .scim_enrichment_live(&resolved.record.owner_identity)
                .await?;
            if enrichment.as_ref().is_some_and(|s| !s.active) {
                return Ok(None);
            }
            user_revocation_gen = Some(enrichment.map_or(0, |s| s.revocation_gen));
        }
        let cached = self.build_cached_static_key_session(resolved, user_revocation_gen);
        Ok(Some(self.signing_session_from_cached(&cached)))
    }

    async fn load_live_revocation_epoch(&self) -> Result<u64> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let store = self.records.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            load_remote_epoch(&store)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
    }

    /// Live `consistent_read: true` quarantine check against `_gamja.shield.quarantine` for
    /// every non-empty candidate identifier (`(scope = "active", principal_id)` / `access_key`).
    ///
    /// Fails closed on any storage/RPC error (never falls back to the local `QuarantineSet`).
    pub fn check_quarantine_live(&self, candidates: &[&str], now_secs: u64) -> Result<bool> {
        check_quarantine_live_in_tables(&self.tables, candidates, now_secs)
    }

    /// Live `consistent_read: true` quarantine check for a verified SigV4 session, inspecting
    /// `access_key`, `session.credential.principal`, and all structured `Principal::quarantine_keys`.
    pub async fn check_session_quarantine_live(
        &self,
        access_key: &str,
        session: &SigningSession,
        now_secs: u64,
    ) -> Result<bool> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        let tables = self.tables.clone();
        let ak = access_key.to_owned();
        let principal = session.credential.principal.clone();
        let authz_keys: Vec<String> = session
            .authz_principal()
            .map(|p| p.quarantine_keys())
            .unwrap_or_default();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut refs: Vec<&str> = Vec::with_capacity(2 + authz_keys.len());
            refs.push(ak.as_str());
            refs.push(principal.as_str());
            for k in &authz_keys {
                refs.push(k.as_str());
            }
            check_quarantine_live_in_tables(&tables, &refs, now_secs)
        })
        .await
        .map_err(|_| Error::ResourceExhausted("live quarantine check worker failed".into()))?
    }

    /// Verify SigV4 request signature, session token, expiry, and credential/directory freshness
    /// (`CachedDataPlane` vs `LiveControlPlane`).
    ///
    /// Credential-only helper for [`gateway_kit::sigv4::GatewaySigV4Authorizer`], which pairs this
    /// call with action-aware `QuarantineMode` enforcement. Direct callers requiring full live
    /// Control-Plane verification (including live quarantine enforcement) must use
    /// [`Self::verify_sigv4_session_live`] or [`Self::verify_sigv4_session_live_at`].
    pub async fn verify_sigv4_session_detailed_with_freshness(
        &self,
        request: SigV4Request<'_>,
        region: &str,
        allowed_services: &[&str],
        max_clock_skew_secs: u64,
        now_secs: u64,
        freshness: VerificationFreshness,
    ) -> std::result::Result<(String, SigningSession), SigV4SessionError> {
        let _permit = self.enter().map_err(SigV4SessionError::Backend)?;
        self.verify_sigv4_session_detailed_inner(
            request,
            region,
            allowed_services,
            max_clock_skew_secs,
            now_secs,
            freshness,
        )
        .await
    }

    /// Verify a SigV4 request on the live Control-Plane path (`VerificationFreshness::LiveControlPlane`),
    /// including live `consistent_read: true` quarantine enforcement.
    pub async fn verify_sigv4_session_live(
        &self,
        request: SigV4Request<'_>,
        region: &str,
        allowed_services: &[&str],
    ) -> Result<(String, SigningSession)> {
        let _permit = self.enter()?;
        let now_secs = self.authorizer.clock().now_secs();
        self.verify_sigv4_session_live_at(request, region, allowed_services, now_secs)
            .await
    }

    /// Verify a SigV4 request at `now_secs` on the live Control-Plane path
    /// (`VerificationFreshness::LiveControlPlane`), including live `consistent_read: true`
    /// quarantine enforcement.
    pub async fn verify_sigv4_session_live_at(
        &self,
        request: SigV4Request<'_>,
        region: &str,
        allowed_services: &[&str],
        now_secs: u64,
    ) -> Result<(String, SigningSession)> {
        let (access_key, session) = self
            .verify_sigv4_session_detailed_with_freshness(
                request,
                region,
                allowed_services,
                300,
                now_secs,
                VerificationFreshness::LiveControlPlane,
            )
            .await
            .map_err(Error::from)?;
        if self
            .check_session_quarantine_live(&access_key, &session, now_secs)
            .await?
        {
            return Err(contracts::QuarantineSet::denied_error());
        }
        Ok((access_key, session))
    }
}
