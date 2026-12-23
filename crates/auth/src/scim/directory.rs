#[cfg(feature = "scim-admin")]
use super::types::{ScimGroupRecord, ScimTokenIssued, ScimTokenRecord};
use super::{
    http::validate_scim_id,
    idp_store::TokenSlot,
    types::{ScimEnrichment, ScimUserRecord},
};
use crate::{
    Authority,
    identity::{DirectoryMark, Identity, IdentityProvider},
};
#[cfg(feature = "scim-admin")]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{Error, Result};
use std::sync::Arc;

/// Local identities and local IdP clients never come from the directory: their signed kind says so.
fn directory_resolvable(identity: &Identity) -> bool {
    !identity.is_local_idp_client() && identity.provider != IdentityProvider::Local
}

pub(super) fn matches_scim_user(user: &ScimUserRecord, identity: &Identity) -> bool {
    !identity.is_local_idp_client()
        && (user.external_id.as_deref() == Some(identity.subject.as_str())
            || user.user_name == identity.subject
            || (identity.email.is_some() && user.email == identity.email))
}

// ScimConfig caps active credentials at 64. Each slot holds one generation, including
// a pending revocation until its epoch is published. Never admit from a truncated view.
const TOKEN_SLOTS: usize = 64;
const TOKEN_WORKER: &str = "SCIM token worker failed";

impl Authority {
    #[cfg(feature = "scim-admin")]
    pub(crate) async fn verify_scim_bearer(&self, auth_header: Option<&str>) -> Result<()> {
        let scim = self.with_external_auth(|ext| ext.scim.clone());
        if !scim.enabled {
            return Err(Error::NotFound);
        }
        let header = auth_header.ok_or(Error::Unauthorized)?;
        let (scheme, token) = header.split_once(' ').ok_or(Error::Unauthorized)?;
        if !scheme.eq_ignore_ascii_case("bearer") || token.len() < 16 || token.len() > 256 {
            return Err(Error::Unauthorized);
        }
        if let Some(static_tok) = &scim.static_bearer_token {
            let a = self.signature("scim-static", token.as_bytes());
            let b = self.signature("scim-static", static_tok.as_bytes());
            if model::crypto::ct_eq(&a, &b) {
                return Ok(());
            }
        }
        let candidate = URL_SAFE_NO_PAD.encode(self.signature("scim-token", token.as_bytes()));
        let key = self
            .scim_token_key(&candidate)
            .await?
            .ok_or(Error::Unauthorized)?;
        let store = Arc::clone(&self.idp_directory);
        self.run_state_blocking(TOKEN_WORKER, move || {
            let record = store.get_token(&key)?.ok_or(Error::Unauthorized)?;
            if record.revoked || !model::crypto::ct_eq(record.hash.as_bytes(), candidate.as_bytes())
            {
                return Err(Error::Unauthorized);
            }
            Ok(())
        })
        .await
    }

    pub(super) async fn token_slots(&self) -> Result<Vec<TokenSlot>> {
        let store = Arc::clone(&self.idp_directory);
        self.run_state_blocking(TOKEN_WORKER, move || {
            let slots = store.list_tokens(TOKEN_SLOTS + 1)?;
            if slots.len() > TOKEN_SLOTS {
                return Err(Error::ResourceExhausted(
                    "SCIM token directory exceeds bound".into(),
                ));
            }
            Ok(slots)
        })
        .await
    }

    // A revoked row is itself durable pending work. Retry on the next admin mutation,
    // including after restart. One revision-guarded batch retires at most 64 rows.
    async fn publish_token_epoch(&self, slots: Vec<TokenSlot>) -> Result<()> {
        self.bump_revocation_epoch_async().await?;
        if slots.iter().any(|s| s.record.revoked) {
            let store = Arc::clone(&self.idp_directory);
            self.run_state_blocking(TOKEN_WORKER, move || store.retire_tokens(&slots))
                .await?;
        }
        Ok(())
    }

    #[cfg(feature = "scim-admin")]
    pub(crate) async fn load_all_scim_groups(&self) -> Result<Vec<ScimGroupRecord>> {
        self.with_idp_directory(|store| store.list_groups(512))
            .await
    }

    pub(crate) async fn scim_enrichment(
        &self,
        identity: &Identity,
    ) -> Result<Option<ScimEnrichment>> {
        if !directory_resolvable(identity) {
            return Ok(None);
        }
        if identity.tenant.is_some() {
            return self.scim_enrichment_live(identity).await;
        }
        let dir = self.scim_directory().await?;
        if let Some(known) = dir.owner(identity) {
            return Ok(known);
        }
        let owner = self.scim_enrichment_live(identity).await?;
        dir.remember(identity, owner.clone());
        Ok(owner)
    }

    /// Strongly consistent (`consistent_read: true`) authoritative directory status lookup
    /// bypassing `ScimDirectoryCache` (`VerificationFreshness::LiveControlPlane`).
    pub(crate) async fn scim_enrichment_live(
        &self,
        identity: &Identity,
    ) -> Result<Option<ScimEnrichment>> {
        self.resolve_directory_owner(identity, false).await
    }

    /// The one place a provenance mark is set, for a fresh sign-in only. It is resolved from
    /// directory and history, both of which must answer; a marked identity keeps its first binding
    /// and must still satisfy it. Blocked, removed and ambiguous owners are refused.
    pub(crate) async fn bind_directory_owner(
        &self,
        identity: &mut Identity,
    ) -> Result<Option<ScimEnrichment>> {
        if !directory_resolvable(identity) {
            return Ok(None);
        }
        let owner = self.resolve_directory_owner(identity, true).await?;
        if owner.as_ref().is_some_and(|s| !s.active) {
            return Err(Error::Unauthorized);
        }
        if identity.directory.is_none() {
            identity.directory = Some(match &owner {
                Some(owner) => DirectoryMark::Managed {
                    id: owner.user_id.clone(),
                    generation: owner.revocation_gen,
                },
                None => DirectoryMark::Independent,
            });
        }
        Ok(owner)
    }

    /// The owner of a stored credential that another is derived, renewed or chained from. It is
    /// judged as stored and keeps its mark or the lack of one: only a fresh sign-in sets a mark.
    /// Only issuance asks, so the registration has to stand now, directory entry or not.
    pub(crate) async fn stored_directory_owner(
        &self,
        identity: &Identity,
    ) -> Result<Option<ScimEnrichment>> {
        self.require_live_registration(identity)?;
        let owner = self.scim_enrichment_live(identity).await?;
        if owner.as_ref().is_some_and(|s| !s.active) {
            return Err(Error::Unauthorized);
        }
        Ok(owner)
    }

    async fn resolve_directory_owner(
        &self,
        identity: &Identity,
        sign_in: bool,
    ) -> Result<Option<ScimEnrichment>> {
        if !directory_resolvable(identity) {
            return Ok(None);
        }
        let identity = identity.clone();
        let history = super::idp_store::HistoryKey::of(self);
        let origin = self.external_issuer_matches(&identity);
        self.with_idp_directory(move |store| {
            store.lookup_user_live(&history, &identity, sign_in, origin)
        })
        .await
    }

    #[cfg(feature = "scim-admin")]
    pub(crate) async fn issue_or_rotate_scim_token(
        &self,
        cookie: &str,
        csrf: &str,
        name: &str,
        replace_id: Option<&str>,
    ) -> Result<ScimTokenIssued> {
        let _permit = self.enter()?;
        self.authorize_privileged_action(cookie, Some(csrf), "cluster:ExternalAuthPut", "*")
            .await?;
        let name = name.trim();
        if name.is_empty() || name.len() > 64 || name.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("invalid SCIM token name".into()));
        }
        let id = format!("tok_{}", &crate::random(12)?[..12]);
        let secret = format!("scim_{}", crate::random(32)?);
        let prefix = secret.chars().take(12).collect::<String>();
        let hash = URL_SAFE_NO_PAD.encode(self.signature("scim-token", secret.as_bytes()));
        let created_at = crate::now()?;
        let record = ScimTokenRecord {
            id: id.clone(),
            name: name.to_owned(),
            prefix: prefix.clone(),
            hash,
            created_at,
            revoked: false,
        };
        let slots = self.token_slots().await?;
        let active = || slots.iter().filter(|s| !s.record.revoked);
        let (key, expected) = if let Some(old_id) = replace_id {
            validate_scim_id(old_id)?;
            let old = active()
                .find(|s| s.record.id == old_id)
                .ok_or(Error::NotFound)?;
            (old.key.clone(), Some(old.rev.clone()))
        } else {
            // All issuers compete for the first free key. Existing random keys count
            // against capacity and can only disappear or rotate in place.
            let max = self.with_external_auth(|ext| ext.scim.max_tokens);
            if active().count() as u64 >= max {
                return Err(Error::ResourceExhausted(
                    "authority record quota reached".into(),
                ));
            }
            let key = (0..max)
                .map(|i| format!("slot_{i}"))
                .find(|key| !active().any(|s| s.key == *key))
                .ok_or_else(|| Error::ResourceExhausted("no free SCIM token slot".into()))?;
            (key, None)
        };
        // Publish before the irreversible swap. A failed epoch or CAS must never
        // consume a slot or strand a replacement secret that the caller didn't receive.
        self.publish_token_epoch(slots).await?;
        let store = Arc::clone(&self.idp_directory);
        self.run_state_blocking(TOKEN_WORKER, move || {
            store.put_token(&key, &record, expected.as_deref())
        })
        .await?;
        self.invalidate_scim_cache();
        Ok(ScimTokenIssued {
            id,
            name: name.to_owned(),
            prefix,
            token: secret,
            created_at,
        })
    }

    pub async fn revoke_scim_token(&self, cookie: &str, csrf: &str, id: &str) -> Result<()> {
        let _permit = self.enter()?;
        self.authorize_privileged_action(cookie, Some(csrf), "cluster:ExternalAuthPut", "*")
            .await?;
        validate_scim_id(id)?;
        let mut slots = self.token_slots().await?;
        if let Some(slot) = slots
            .iter_mut()
            .find(|s| s.record.id == id && !s.record.revoked)
        {
            slot.record.revoked = true;
            let store = Arc::clone(&self.idp_directory);
            let key = slot.key.clone();
            let record = slot.record.clone();
            let rev = slot.rev.clone();
            self.run_state_blocking(TOKEN_WORKER, move || {
                store.put_token(&key, &record, Some(&rev))
            })
            .await?;
            self.invalidate_scim_cache();
            slots = self.token_slots().await?;
        }
        if slots.iter().any(|s| s.record.revoked) {
            self.publish_token_epoch(slots).await?;
        }
        Ok(())
    }

    pub async fn set_scim_user_active(
        &self,
        cookie: &str,
        csrf: &str,
        id: &str,
        active: bool,
    ) -> Result<()> {
        let _permit = self.enter()?;
        self.authorize_privileged_action(cookie, Some(csrf), "cluster:ExternalAuthPut", "*")
            .await?;
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let updated_at = crate::now()?;
        let history = super::idp_store::HistoryKey::of(self);
        let max_users = self.with_external_auth(|ext| ext.scim.max_users);
        self.with_idp_directory(move |store| {
            let (mut record, rev) = store.get_user(&id_owned)?.ok_or(Error::NotFound)?;
            record.active = active;
            record.updated_at = updated_at;
            store.update_user(&history, &record, &rev, max_users)
        })
        .await?;
        self.finish_scim_mutation().await?;
        Ok(())
    }
}
