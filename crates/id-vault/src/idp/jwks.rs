//! ES256 JWKS key storage, rotation, JWT signing, and verification for OIDC IdP.

use crate::{
    crypto::{KeyHierarchy, open_aead, seal_aead},
    tables::{VaultStore, decode_payload, encode_json_item},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::table::{AttributeValue, Item, TransactWriteAction, TransactWriteReq};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use model::{
    Error, Result,
    time::{now_ms, now_secs},
};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

pub(crate) const PK_JWKS_PREFIX: &str = "OIDC#JWKS";
use crate::{idp::directory::DirectoryService, tables::SYSTEM_TENANT};
pub(crate) const DEFAULT_TOKEN_TTL_SECS: u64 = 3600;
pub const VAULT_BEARER_AUDIENCE: &str = "gamja-id-vault";
pub const TOKEN_USE_ACCESS: &str = "access";
pub const TOKEN_USE_ID: &str = "id";
pub const TOKEN_USE_VAULT: &str = "vault";
pub const TOKEN_PURPOSE_INTERACTIVE: &str = "interactive";
pub const TOKEN_PURPOSE_EXCHANGED: &str = "exchanged";
pub const TOKEN_PURPOSE_CLIENT: &str = "client_credentials";
pub const TOKEN_PURPOSE_VAULT: &str = "vault";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AwsTagsClaim {
    pub principal_tags: BTreeMap<String, Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transitive_tag_keys: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    pub tenant: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_use: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_aud: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_role: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub session_tags: BTreeMap<String, String>,
    #[serde(
        rename = "https://aws.amazon.com/tags",
        skip_serializing_if = "Option::is_none"
    )]
    pub aws_tags: Option<AwsTagsClaim>,
}

pub(crate) struct ClaimsInput<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) tenant: &'a str,
    pub(crate) sub: &'a str,
    pub(crate) aud: &'a str,
    pub(crate) token_use: &'a str,
    pub(crate) token_purpose: &'a str,
    pub(crate) auth_time: Option<u64>,
    pub(crate) source_aud: Option<String>,
    pub(crate) vault_role: Option<String>,
    pub(crate) email: Option<String>,
    pub(crate) email_verified: Option<bool>,
    pub(crate) groups: Vec<String>,
    pub(crate) scope: Option<String>,
    pub(crate) nonce: Option<String>,
    pub(crate) tags: &'a BTreeMap<String, String>,
    pub(crate) session_tags: &'a BTreeMap<String, String>,
    pub(crate) transitive_tag_keys: &'a [String],
}

pub(crate) fn build_claims_struct(input: &ClaimsInput<'_>) -> Result<OidcClaims> {
    let now = now_secs();
    let mut jti_raw = [0u8; 16];
    getrandom::fill(&mut jti_raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    let aws_tags = (!input.tags.is_empty()).then(|| AwsTagsClaim {
        principal_tags: input
            .tags
            .iter()
            .map(|(k, v)| (k.clone(), vec![v.clone()]))
            .collect(),
        transitive_tag_keys: input.transitive_tag_keys.to_vec(),
    });
    Ok(OidcClaims {
        iss: input.issuer.to_owned(),
        sub: input.sub.to_owned(),
        aud: input.aud.to_owned(),
        exp: now.saturating_add(DEFAULT_TOKEN_TTL_SECS),
        iat: now,
        jti: model::hex::encode(&jti_raw),
        tenant: input.tenant.to_owned(),
        email: input.email.clone(),
        email_verified: input.email_verified,
        groups: input.groups.clone(),
        scope: input.scope.clone(),
        nonce: input.nonce.clone(),
        token_use: Some(input.token_use.to_owned()),
        token_purpose: Some(input.token_purpose.to_owned()),
        auth_time: input.auth_time,
        source_aud: input.source_aud.clone(),
        vault_role: input.vault_role.clone(),
        session_tags: input.session_tags.clone(),
        aws_tags,
    })
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredJwkKey {
    pub(crate) kid: String,
    retired_at_ms: Option<u64>,
    // Older writers stamped retired_at_ms before the pointer transaction.
    // Only this post-commit observation bounds the last possible issuance.
    #[serde(skip_serializing_if = "Option::is_none")]
    retirement_confirmed_at_ms: Option<u64>,
    pub(crate) pkcs8_sealed_b64: String,
    pub(crate) x_b64: String,
    pub(crate) y_b64: String,
    pub(crate) created_at_ms: u64,
}

const ACTIVE: &str = "ACTIVE";
type Signer = (String, Zeroizing<Vec<u8>>);

#[derive(Serialize, Deserialize)]
struct Pointer {
    kid: String,
    generation: u64,
}

struct Snapshot {
    pointer: Option<(Pointer, String)>,
    key: Option<(StoredJwkKey, String)>,
}

fn pointer(store: &VaultStore) -> Result<Option<(Pointer, String)>> {
    store.get_json_with_raw(store.ids.idp_tokens, PK_JWKS_PREFIX, ACTIVE)
}

fn pointed_key(
    store: &VaultStore,
    current: &mut (Pointer, String),
) -> Result<(StoredJwkKey, String)> {
    const MAX_GENERATION_CHANGES: usize = 2;
    for changes in 0..=MAX_GENERATION_CHANGES {
        let ptr = &current.0;
        let (key, raw) = store
            .get_json_with_raw::<StoredJwkKey>(store.ids.idp_tokens, PK_JWKS_PREFIX, &ptr.kid)?
            .ok_or_else(|| Error::corruption("missing JWKS signing key"))?;
        if key.kid != ptr.kid || ptr.generation == 0 {
            return Err(Error::corruption("invalid JWKS pointer"));
        }
        if key.retired_at_ms.is_none() && key.retirement_confirmed_at_ms.is_none() {
            return Ok((key, raw));
        }
        // Rotation can commit between the ACTIVE and key reads. Advance the
        // raw CAS expectation with the pointer only on a newer generation.
        let next = pointer(store)?
            .filter(|(next, _)| next.generation > ptr.generation && next.kid != ptr.kid)
            .ok_or_else(|| Error::corruption("invalid JWKS pointer"))?;
        if changes == MAX_GENERATION_CHANGES {
            break;
        }
        *current = next;
    }
    Err(Error::conflict(
        "JWKS rotated repeatedly during signer selection",
    ))
}

fn visit_keys(
    store: &VaultStore,
    mut visit: impl FnMut(&Item, StoredJwkKey) -> Result<()>,
) -> Result<()> {
    store.visit_pk_after(store.ids.idp_tokens, PK_JWKS_PREFIX, None, None, |item| {
        let Some(AttributeValue::S(sk)) = item.get("sk") else {
            return Err(Error::corruption("missing JWKS sort key"));
        };
        if sk == ACTIVE {
            return Ok(());
        }
        let key: StoredJwkKey = decode_payload(item)?;
        if key.kid != *sk {
            return Err(Error::corruption("JWKS kid mismatch"));
        }
        visit(item, key)
    })
}

fn snapshot(store: &VaultStore) -> Result<Snapshot> {
    let mut current = pointer(store)?;
    let mut key = None;
    if current.is_none() {
        // Legacy flags are input to the first CAS only. A concurrent publisher
        // may have changed the partition between pages, so recheck the pointer.
        #[derive(Deserialize)]
        struct Legacy {
            active: bool,
        }
        let scan = visit_keys(store, |item, candidate| {
            if !decode_payload::<Legacy>(item)?.active {
                return Ok(());
            }
            let Some(AttributeValue::S(raw)) = item.get("payload") else {
                return Err(Error::corruption("missing JWK payload"));
            };
            if key.replace((candidate, raw.clone())).is_some() {
                return Err(Error::corruption("ambiguous legacy JWKS signers"));
            }
            Ok(())
        });
        current = pointer(store)?;
        if current.is_none() {
            scan?;
        }
    }
    if let Some(ptr) = &mut current {
        key = Some(pointed_key(store, ptr)?);
    }
    Ok(Snapshot {
        pointer: current,
        key,
    })
}

fn unseal(keys: &KeyHierarchy, key: StoredJwkKey) -> Result<Signer> {
    let dek = keys.tenant_dek(SYSTEM_TENANT)?;
    let env = STANDARD
        .decode(&key.pkcs8_sealed_b64)
        .map_err(|_| Error::corruption("corrupt JWK sealed base64"))?;
    let der = open_aead(&dek, format!("oidc-jwk\0{}", key.kid).as_bytes(), &env)?;
    Ok((key.kid, der))
}

pub fn ensure_signing_key(store: &VaultStore, keys: &KeyHierarchy) -> Result<Signer> {
    let state = snapshot(store)?;
    if state.pointer.is_some()
        && let Some((key, _)) = state.key
    {
        return unseal(keys, key);
    }
    publish(store, keys, state, false)
}

pub fn rotate_signing_key(store: &VaultStore, keys: &KeyHierarchy) -> Result<Signer> {
    publish(store, keys, snapshot(store)?, true)
}

fn generate(keys: &KeyHierarchy) -> Result<(StoredJwkKey, Zeroizing<Vec<u8>>)> {
    let dek = keys.tenant_dek(SYSTEM_TENANT)?;
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
        .map_err(|_| Error::backend_message("ES256 keygen failed"))?;
    let der = Zeroizing::new(pkcs8.as_ref().to_vec());
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng)
        .map_err(|_| Error::backend_message("ES256 key parse failed"))?;
    let pub_sec1 = kp.public_key().as_ref();
    if pub_sec1.len() != 65 || pub_sec1[0] != 0x04 {
        return Err(Error::backend_message("unexpected P-256 public key"));
    }
    let mut kid_raw = [0u8; 8];
    getrandom::fill(&mut kid_raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    let kid = format!("es256-{}", model::hex::encode(&kid_raw));
    let sealed = seal_aead(&dek, format!("oidc-jwk\0{kid}").as_bytes(), &der, 1)?;
    let rec = StoredJwkKey {
        kid,
        retired_at_ms: None,
        retirement_confirmed_at_ms: None,
        pkcs8_sealed_b64: STANDARD.encode(&sealed),
        x_b64: URL_SAFE_NO_PAD.encode(&pub_sec1[1..33]),
        y_b64: URL_SAFE_NO_PAD.encode(&pub_sec1[33..65]),
        created_at_ms: now_ms(),
    };

    Ok((rec, der))
}

fn put(
    store: &VaultStore,
    sk: &str,
    value: &impl Serialize,
    previous: Option<&str>,
) -> Result<TransactWriteAction> {
    Ok(TransactWriteAction::Put {
        table_id: store.ids.idp_tokens,
        item: encode_json_item(PK_JWKS_PREFIX, sk, value, |_| {})?,
        condition: Some(auth::scim::user_row_condition(previous)),
    })
}

fn publish(
    store: &VaultStore,
    keys: &KeyHierarchy,
    state: Snapshot,
    rotate: bool,
) -> Result<Signer> {
    let (generation, expected) = match &state.pointer {
        Some((ptr, raw)) => (
            ptr.generation
                .checked_add(1)
                .ok_or_else(|| Error::corruption("JWKS generation overflow"))?,
            Some(raw.as_str()),
        ),
        None => (1, None),
    };

    let mut items = Vec::with_capacity(3);
    let mut retired = None;
    let signer = match state.key {
        Some((old, raw)) if !rotate => {
            items.push(put(store, &old.kid, &old, Some(&raw))?);
            unseal(keys, old)?
        }
        outgoing => {
            let (key, der) = generate(keys)?;
            if let Some((mut old, raw)) = outgoing {
                old.retired_at_ms = Some(now_ms());
                old.retirement_confirmed_at_ms = None;
                items.push(put(store, &old.kid, &old, Some(&raw))?);
                retired = Some(old);
            }
            items.push(put(store, &key.kid, &key, None)?);
            (key.kid, der)
        }
    };
    let ptr = Pointer {
        kid: signer.0.clone(),
        generation,
    };
    items.insert(0, put(store, ACTIVE, &ptr, expected)?);
    match store.table.transact_write(&TransactWriteReq {
        client_request_token: None,
        items,
    }) {
        Ok(_) => {
            // The rotation can wait in the table while the old key still signs.
            // Only a post-commit observation bounds the last possible issuance.
            // A lost acknowledgment must retain the key and never retry rotation.
            if let Some(old) = retired
                && confirm_retirement(store, old).is_err()
            {
                eprintln!("JWKS rotation committed, retaining key with unconfirmed retirement");
            }
            Ok(signer)
        }
        Err(e @ Error::Conflict(_)) => {
            let Some(mut winner) = pointer(store)? else {
                return Err(e);
            };
            // Adopting the legacy signer advances the pointer without rotating it.
            if Some(winner.1.as_str()) == expected
                || retired.as_ref().is_some_and(|old| old.kid == winner.0.kid)
            {
                return Err(e);
            }
            unseal(keys, pointed_key(store, &mut winner)?.0)
        }
        Err(e) => Err(e),
    }
}

fn confirm_retirement(store: &VaultStore, mut old: StoredJwkKey) -> Result<()> {
    let previous = serde_json::to_string(&old).map_err(Error::backend)?;
    old.retirement_confirmed_at_ms = Some(now_ms().max(old.retired_at_ms.unwrap_or_default()));
    store.put_json_if(
        store.ids.idp_tokens,
        PK_JWKS_PREFIX,
        &old.kid,
        &old,
        auth::scim::user_row_condition(Some(&previous)),
        |_| {},
    )
}

pub fn jwks_document(store: &VaultStore, keys: &KeyHierarchy) -> Result<serde_json::Value> {
    let (active, _) = ensure_signing_key(store, keys)?;
    verification_keys(store, &active, now_secs())
}

fn verification_keys(store: &VaultStore, active: &str, now: u64) -> Result<serde_json::Value> {
    let mut jwks = Vec::new();
    let mut found = false;
    let leeway = Validation::new(Algorithm::ES256).leeway;
    visit_keys(store, |_, k| {
        // Unknown retirement (including legacy keys) has no safe expiry.
        // JWT validation accepts equality at exp + leeway.
        if let Some(ms) = k.retirement_confirmed_at_ms
            && now
                > (ms / 1000)
                    .saturating_add(DEFAULT_TOKEN_TTL_SECS)
                    .saturating_add(leeway)
        {
            return Ok(());
        }
        found |= k.kid == active;
        jwks.push(serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "alg": "ES256",
            "use": "sig",
            "kid": k.kid,
            "x": k.x_b64,
            "y": k.y_b64,
        }));
        Ok(())
    })?;
    if !found || pointer(store)?.is_none_or(|(ptr, _)| ptr.kid != active) {
        return Err(Error::Conflict("JWKS changed during discovery".into()));
    }
    Ok(serde_json::json!({ "keys": jwks }))
}

pub fn sign_jwt(store: &VaultStore, keys: &KeyHierarchy, claims: &OidcClaims) -> Result<String> {
    jwt_signer(store, keys)?(claims)
}

/// Resolve one key generation for all credentials in a single response.
pub(super) fn jwt_signer(
    store: &VaultStore,
    keys: &KeyHierarchy,
) -> Result<impl Fn(&OidcClaims) -> Result<String>> {
    // A suspended issuer must not mint a token that outlives publication.
    let max_exp = now_secs().saturating_add(DEFAULT_TOKEN_TTL_SECS);
    let (kid, der) = ensure_signing_key(store, keys)?;
    let mut hdr = Header::new(Algorithm::ES256);
    hdr.kid = Some(kid);
    let key = EncodingKey::from_ec_der(&der);
    Ok(move |claims: &OidcClaims| {
        if claims.exp > max_exp {
            return Err(Error::InvalidArgument("JWT exceeds signing horizon".into()));
        }
        encode(&hdr, claims, &key).map_err(|_| Error::backend_message("JWT signing failed"))
    })
}

/// Verify an ES256 JWT against a strict list of expected audiences (fail-closed `aud` validation).
pub fn verify_token_with_audience(
    store: &VaultStore,
    issuer: &str,
    token: &str,
    expected_aud: &[&str],
) -> Result<OidcClaims> {
    if expected_aud.is_empty() || expected_aud.iter().any(|a| a.is_empty()) {
        return Err(Error::Unauthorized);
    }
    let hdr = jsonwebtoken::decode_header(token).map_err(|_| Error::Unauthorized)?;
    let kid = hdr.kid.ok_or(Error::Unauthorized)?;
    if hdr.alg != Algorithm::ES256 || kid == ACTIVE {
        return Err(Error::Unauthorized);
    }
    let item = store
        .get_item(store.ids.idp_tokens, PK_JWKS_PREFIX, &kid)?
        .ok_or(Error::Unauthorized)?;
    let jwk: StoredJwkKey = decode_payload(&item)?;
    let key =
        DecodingKey::from_ec_components(&jwk.x_b64, &jwk.y_b64).map_err(|_| Error::Unauthorized)?;
    let mut val = Validation::new(Algorithm::ES256);
    val.set_issuer(&[issuer]);
    val.set_audience(expected_aud);
    let data = decode::<OidcClaims>(token, &key, &val).map_err(|_| Error::Unauthorized)?;
    Ok(data.claims)
}

/// Verify an ID assertion against the relying party's original authorization request.
pub fn verify_id_token(
    store: &VaultStore,
    issuer: &str,
    token: &str,
    tenant: &str,
    client_id: &str,
    nonce: Option<&str>,
) -> Result<OidcClaims> {
    let claims = verify_token_with_audience(store, issuer, token, &[client_id])?;
    if claims.token_use.as_deref() != Some(TOKEN_USE_ID)
        || claims.tenant != tenant
        || claims.nonce.as_deref() != nonce
        || claims.auth_time.is_none()
    {
        return Err(Error::Unauthorized);
    }
    Ok(claims)
}

/// Verify a Vault-scoped bearer token (`aud == VAULT_BEARER_AUDIENCE`, `token_use == "vault"`).
pub fn verify_vault_bearer_token(
    store: &VaultStore,
    issuer: &str,
    token: &str,
) -> Result<OidcClaims> {
    let claims = verify_token_with_audience(store, issuer, token, &[VAULT_BEARER_AUDIENCE])?;
    if claims.token_use.as_deref() != Some(TOKEN_USE_VAULT) {
        return Err(Error::Unauthorized);
    }
    if claims.vault_role.as_deref().is_none_or(str::is_empty) {
        return Err(Error::Unauthorized);
    }
    if claims
        .source_aud
        .as_deref()
        .is_none_or(|a| a.is_empty() || a == VAULT_BEARER_AUDIENCE)
    {
        return Err(Error::Unauthorized);
    }
    Ok(claims)
}

/// Verify an OIDC access token whose `aud` must match an enabled registered OAuth client in the
/// token's tenant (never disabling `aud` validation).
pub fn verify_access_token(
    store: &VaultStore,
    dir: &DirectoryService,
    issuer: &str,
    token: &str,
) -> Result<OidcClaims> {
    let (tenant, aud) = peek_unverified_tenant_and_aud(token)?;
    if aud.is_empty() || aud == VAULT_BEARER_AUDIENCE {
        return Err(Error::Unauthorized);
    }
    let client = dir
        .get_client(&tenant, &aud)?
        .filter(|c| c.enabled)
        .ok_or(Error::Unauthorized)?;
    let claims = verify_token_with_audience(store, issuer, token, &[&client.client_id])?;
    if claims.tenant != tenant || claims.token_use.as_deref() != Some(TOKEN_USE_ACCESS) {
        return Err(Error::Unauthorized);
    }
    Ok(claims)
}

fn peek_unverified_tenant_and_aud(token: &str) -> Result<(String, String)> {
    let mut parts = token.split('.');
    let _hdr = parts.next().ok_or(Error::Unauthorized)?;
    let payload_b64 = parts.next().ok_or(Error::Unauthorized)?;
    let _sig = parts.next().ok_or(Error::Unauthorized)?;
    if parts.next().is_some() {
        return Err(Error::Unauthorized);
    }
    let raw = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| Error::Unauthorized)?;
    let v: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| Error::Unauthorized)?;
    let tenant = v
        .get("tenant")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(Error::Unauthorized)?;
    let aud = v
        .get("aud")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(Error::Unauthorized)?;
    Ok((tenant.to_owned(), aud.to_owned()))
}

#[cfg(test)]
mod tests;
