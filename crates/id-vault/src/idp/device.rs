//! RFC 8628 Device Authorization Grant helpers backed by `_gamja.idp.tokens`.

use crate::{
    idp::{directory::DirectoryService, types::DeviceAuthReply},
    tables::{VaultStore, set_ttl},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::table::{AttributeValue, ConditionExpr};
use model::{Error, Result, crypto::ct_eq, time::now_secs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const PK_DEVICE_PREFIX: &str = "OIDC#DEVICE#";
const SK_META: &str = "META";
pub(crate) const VERIFY_PATH: &str = "/oauth2/device";
const LIFETIME: u64 = 600;
const MAX_ATTEMPTS: usize = 8;

fn new_user_code() -> Result<String> {
    let mut raw = [0; 4];
    getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    let n = u32::from_be_bytes(raw) % 100_000_000;
    Ok(format!("{:04}-{:04}", n / 10_000, n % 10_000))
}

fn device_key(code: &str) -> Result<String> {
    if code.len() != 9
        || !code.bytes().enumerate().all(|(i, b)| {
            if i == 4 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
    {
        return Err(Error::InvalidArgument("invalid user code".into()));
    }
    Ok(format!("{PK_DEVICE_PREFIX}{code}"))
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct StoredDeviceCode {
    pub poll_hash: [u8; 32],
    pub confirmation_key: [u8; 32],
    pub tenant: String,
    pub client_id: String,
    pub user_code: String,
    pub scope: String,
    pub authorized_user_id: Option<String>,
    pub denied: bool,
    pub expires_at_sec: u64,
}

#[derive(Serialize, Deserialize)]
struct DeviceDecision {
    #[serde(flatten)]
    code: StoredDeviceCode,
    auth_time: Option<u64>,
}

pub(crate) fn start_device_authorization(
    store: &VaultStore,
    dir: &DirectoryService,
    issuer: &str,
    tenant: &str,
    client_id: &str,
    scope: Option<&str>,
) -> Result<DeviceAuthReply> {
    let client = dir
        .get_client(tenant, client_id)?
        .filter(|c| c.enabled)
        .ok_or(Error::Unauthorized)?;
    let mut raw = [0u8; 52];
    getrandom::fill(&mut raw).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    let secret = URL_SAFE_NO_PAD.encode(&raw[..20]);
    let mut confirmation_key = [0; 32];
    confirmation_key.copy_from_slice(&raw[20..]);
    let user_code = new_user_code()?;
    let exp = now_secs().saturating_add(LIFETIME);
    let mut rec = StoredDeviceCode {
        confirmation_key,
        poll_hash: *blake3::hash(secret.as_bytes()).as_bytes(),
        tenant: tenant.to_owned(),
        client_id: client_id.to_owned(),
        user_code: user_code.clone(),
        scope: client.granted_scope(
            scope,
            super::OAuthClientRecord::INTERACTIVE_DEFAULT,
            None,
            None,
        )?,
        authorized_user_id: None,
        denied: false,
        expires_at_sec: exp,
    };
    reserve(store, &mut rec, new_user_code)?;
    let user_code = rec.user_code;
    let verification_uri = format!("{issuer}{VERIFY_PATH}");
    Ok(DeviceAuthReply {
        device_code: format!("{user_code}.{secret}"),
        verification_uri_complete: format!("{verification_uri}?user_code={user_code}"),
        verification_uri,
        user_code,
        expires_in: LIFETIME,
        interval: 5,
    })
}

// One row reserves the public code and stores the grant. A collision never
// overwrites another request, even while TTL reclamation is outstanding.
pub(crate) fn reserve(
    store: &VaultStore,
    rec: &mut StoredDeviceCode,
    mut retry: impl FnMut() -> Result<String>,
) -> Result<()> {
    for attempt in 0..MAX_ATTEMPTS {
        if attempt != 0 {
            rec.user_code = retry()?;
        }
        let pk = device_key(&rec.user_code)?;
        match store.put_json_if_absent(store.ids.idp_tokens, &pk, SK_META, rec, |item| {
            set_ttl(item, Some(rec.expires_at_sec));
        }) {
            Err(Error::Conflict(_)) => continue,
            result => return result,
        }
    }
    Err(Error::ResourceExhausted(
        "device code reservation exhausted".into(),
    ))
}

fn pending(store: &VaultStore, code: &str, tenant: &str) -> Result<(StoredDeviceCode, String)> {
    let (rec, raw) = store
        .get_json_with_raw::<StoredDeviceCode>(store.ids.idp_tokens, &device_key(code)?, SK_META)?
        .ok_or(Error::Unauthorized)?;
    if rec.expires_at_sec <= now_secs()
        || rec.tenant != tenant
        || rec.denied
        || rec.authorized_user_id.is_some()
    {
        return Err(Error::Unauthorized);
    }
    Ok((rec, raw))
}

impl StoredDeviceCode {
    fn confirmation(&self, user_id: &str) -> String {
        let proof = blake3::keyed_hash(&self.confirmation_key, user_id.as_bytes());
        format!(
            "{}.{}",
            self.user_code,
            URL_SAFE_NO_PAD.encode(proof.as_bytes())
        )
    }
}

pub(crate) struct Confirmation {
    pub client_id: String,
    pub scope: String,
    pub confirmation: String,
}

pub(crate) fn preview(
    store: &VaultStore,
    code: &str,
    tenant: &str,
    user_id: &str,
) -> Result<Confirmation> {
    let (rec, _) = pending(store, code, tenant)?;
    Ok(Confirmation {
        confirmation: rec.confirmation(user_id),
        client_id: rec.client_id,
        scope: rec.scope,
    })
}

// Compare the exact generation as well as its state. A stale decision or
// redemption cannot affect a new grant that reuses a short user code.
fn unchanged(raw: String) -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_exists(pk) AND payload = :prev".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":prev".into(), AttributeValue::S(raw))]),
    }
}

fn reject_race(err: Error) -> Error {
    match err {
        Error::Conflict(_) => Error::Unauthorized,
        other => other,
    }
}

pub(crate) fn approve_device_code(
    store: &VaultStore,
    confirmation: &str,
    tenant: &str,
    user_id: &str,
    approve: bool,
    auth_time: u64,
) -> Result<()> {
    let (code, _) = confirmation.split_once('.').ok_or(Error::Unauthorized)?;
    let (mut rec, raw) = pending(store, code, tenant)?;
    if !ct_eq(
        confirmation.as_bytes(),
        rec.confirmation(user_id).as_bytes(),
    ) {
        return Err(Error::Unauthorized);
    }
    rec.authorized_user_id = approve.then(|| user_id.to_owned());
    rec.denied = !approve;
    let decision = DeviceDecision {
        code: rec,
        auth_time: approve.then_some(auth_time),
    };
    store
        .put_json_if(
            store.ids.idp_tokens,
            &device_key(code)?,
            SK_META,
            &decision,
            unchanged(raw),
            |item| {
                set_ttl(item, Some(decision.code.expires_at_sec));
            },
        )
        .map_err(reject_race)
}

pub(super) struct DeviceGrant {
    pub tenant: String,
    pub user_id: String,
    pub scope: String,
    pub auth_time: u64,
}

pub(super) fn consume_device_code(
    store: &VaultStore,
    device_code: &str,
    client_id: &str,
) -> Result<DeviceGrant> {
    let (code, secret) = device_code.split_once('.').ok_or(Error::Unauthorized)?;
    let pk = device_key(code)?;
    let (decision, raw) = store
        .get_json_with_raw::<DeviceDecision>(store.ids.idp_tokens, &pk, SK_META)?
        .ok_or(Error::Unauthorized)?;
    let rec = decision.code;
    if rec.expires_at_sec <= now_secs()
        || rec.client_id != client_id
        || rec.denied
        || !ct_eq(blake3::hash(secret.as_bytes()).as_bytes(), &rec.poll_hash)
    {
        return Err(Error::Unauthorized);
    }
    let user_id = rec
        .authorized_user_id
        .ok_or_else(|| Error::Conflict("authorization_pending".into()))?;
    let auth_time = decision.auth_time.ok_or(Error::Unauthorized)?;
    store
        .delete_item_if_returning_old::<StoredDeviceCode>(
            store.ids.idp_tokens,
            &pk,
            SK_META,
            unchanged(raw),
        )
        .map_err(reject_race)?
        .ok_or(Error::Unauthorized)?;
    if rec.expires_at_sec <= now_secs() {
        return Err(Error::Unauthorized);
    }
    Ok(DeviceGrant {
        tenant: rec.tenant,
        user_id,
        scope: rec.scope,
        auth_time,
    })
}
