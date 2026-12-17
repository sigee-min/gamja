//! Server-issued single-use WebAuthn challenges and RP ID / origin derivation.

use crate::{idp::oauth::OidcIdp, tables::set_ttl};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::ConditionExpr;
use model::{Error, Result, time::now_secs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PK_WEBAUTHN_CHALLENGE_PREFIX: &str = "WEBAUTHN#CHALLENGE#";
const SK_META: &str = "META";
const WEBAUTHN_CHALLENGE_TTL_SECS: u64 = 120;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredWebAuthnChallenge {
    pub tenant: String,
    pub user_id: String,
    pub challenge: String,
    pub rp_id: String,
    pub origin: String,
    pub expires_at_sec: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebAuthnChallengeResp {
    pub challenge: String,
    pub rp_id: String,
    pub origin: String,
    pub expires_in: u64,
}

/// Derive canonical WebAuthn `(rp_id, origin)` strictly from the server-configured `issuer` URL.
pub fn derive_rp_id_and_origin(issuer: &str) -> Result<(String, String)> {
    let issuer = issuer.trim();
    let authority = issuer
        .strip_prefix("https://")
        .or_else(|| issuer.strip_prefix("http://"))
        .ok_or_else(|| Error::InvalidArgument("issuer scheme must be http or https".into()))?;
    // Reject missing authorities before the URL parser can repair extra slashes.
    if authority.is_empty()
        || authority.starts_with('/')
        || issuer.contains(['\\', '\r', '\n', '\t'])
    {
        return Err(Error::InvalidArgument("invalid issuer authority".into()));
    }
    let url =
        url::Url::parse(issuer).map_err(|_| Error::InvalidArgument("invalid issuer URL".into()))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::InvalidArgument(
            "issuer must not contain credentials".into(),
        ));
    }
    let host = url
        .host()
        .ok_or_else(|| Error::InvalidArgument("issuer missing host".into()))?;
    let rp_id = match host {
        url::Host::Ipv6(addr) => addr.to_string(),
        host => host.to_string(),
    };
    Ok((rp_id, url.origin().ascii_serialization()))
}

impl OidcIdp {
    /// Return the server-configured WebAuthn `(rp_id, origin)` derived from `self.issuer`.
    pub fn webauthn_rp_id_and_origin(&self) -> Result<(String, String)> {
        self.webauthn_rp
            .clone()
            .ok_or_else(|| Error::InvalidArgument("invalid WebAuthn issuer configuration".into()))
    }

    /// Issue and persist a single-use server-generated WebAuthn challenge bound to `(tenant, user_id)`.
    pub fn issue_webauthn_challenge(
        &self,
        tenant: &str,
        user_id: &str,
    ) -> Result<WebAuthnChallengeResp> {
        let user = self
            .dir
            .get_user(tenant, user_id)?
            .ok_or(Error::Unauthorized)?;
        if user.status != crate::idp::types::UserStatus::Active {
            return Err(Error::Unauthorized);
        }
        let (rp_id, origin) = self.webauthn_rp_id_and_origin()?;
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
        let challenge = URL_SAFE_NO_PAD.encode(raw);
        let exp = now_secs().saturating_add(WEBAUTHN_CHALLENGE_TTL_SECS);
        let rec = StoredWebAuthnChallenge {
            tenant: tenant.to_owned(),
            user_id: user_id.to_owned(),
            challenge: challenge.clone(),
            rp_id: rp_id.clone(),
            origin: origin.clone(),
            expires_at_sec: exp,
        };
        let pk = format!("{PK_WEBAUTHN_CHALLENGE_PREFIX}{challenge}");
        self.store
            .put_json_if_absent(self.store.ids.idp_tokens, &pk, SK_META, &rec, |item| {
                set_ttl(item, Some(exp))
            })?;
        Ok(WebAuthnChallengeResp {
            challenge,
            rp_id,
            origin,
            expires_in: WEBAUTHN_CHALLENGE_TTL_SECS,
        })
    }

    /// Atomically consume a server-issued WebAuthn challenge so it can never be replayed.
    pub fn consume_webauthn_challenge(
        &self,
        challenge: &str,
        tenant: &str,
        user_id: &str,
    ) -> Result<StoredWebAuthnChallenge> {
        if challenge.is_empty() {
            return Err(Error::Unauthorized);
        }
        let pk = format!("{PK_WEBAUTHN_CHALLENGE_PREFIX}{challenge}");
        let cond = ConditionExpr {
            expression: "attribute_exists(pk)".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        let rec = self
            .store
            .delete_item_if_returning_old::<StoredWebAuthnChallenge>(
                self.store.ids.idp_tokens,
                &pk,
                SK_META,
                cond,
            )
            .map_err(|e| match e {
                Error::Conflict(_) => Error::Unauthorized,
                other => other,
            })?
            .ok_or(Error::Unauthorized)?;
        if rec.expires_at_sec <= now_secs() || rec.tenant != tenant || rec.user_id != user_id {
            return Err(Error::Unauthorized);
        }
        Ok(rec)
    }
}

