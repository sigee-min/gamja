//! Public lease v1 is a coordinated cutover. Drain outstanding leases, upgrade
//! Agent, gateways, ID Vault and drivers together, then acquire anew. Legacy
//! registry ciphertext and unbound evaluations cannot authorize publication.
use super::{Lease, StackTarget};
use model::{Error, Result, hex};
use serde::{Deserialize, Serialize};

const VERSION: &str = "v1";

/// Only the verifying service supplies this field on the private RPC.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningSession([u8; 32]);

impl SigningSession {
    pub fn verified(access: &str) -> Result<Self> {
        if access.is_empty() {
            return Err(Error::Unauthorized);
        }
        Ok(Self(blake3::derive_key(
            "gamja stack signing access key v1",
            access.as_bytes(),
        )))
    }
}

pub struct Publication<'a> {
    pub session: SigningSession,
    pub account: &'a str,
    pub arn: &'a str,
    pub userid: &'a str,
    pub region: &'a str,
    pub target: &'a StackTarget,
    pub destroy: bool,
}

pub fn new_secret() -> Result<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Backend("lease entropy unavailable".into()))?;
    Ok(hex::encode(&bytes))
}

fn secret(token: &str) -> Result<[u8; 32]> {
    hex::decode_array_lower(token, "invalid lease").map_err(|_| Error::Unauthorized)
}

fn acquisition(key: &[u8; 32]) -> String {
    hex::encode(&blake3::derive_key("gamja stack acquisition id v1", key))
}

impl Lease {
    /// Private and in-memory registries already keep a stable token. Public
    /// callers need only the non-secret acquisition ID, never the ciphertext.
    pub fn acquisition_id(&self) -> &str {
        self.token
            .strip_prefix("v1.")
            .and_then(|rest| rest.split_once('.'))
            .map_or(&self.token, |(id, _)| id)
    }

    /// ID Vault must authenticate the entire envelope after opening this part.
    pub fn sealed_token(&self) -> Result<&str> {
        let mut parts = self.token.split('.');
        match (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            (Some(VERSION), Some(id), Some(sealed), Some(mac), None)
                if id.len() == 64 && !sealed.is_empty() && mac.len() == 64 =>
            {
                Ok(sealed)
            }
            _ => Err(Error::Unauthorized),
        }
    }
}

impl Publication<'_> {
    fn tag(&self, key: &[u8; 32], lease: &Lease, sealed: &str, id: &str) -> Result<blake3::Hash> {
        let bytes = serde_json::to_vec(&(
            VERSION,
            "stack-publication",
            id,
            sealed,
            self.session,
            self.account,
            self.arn,
            self.userid,
            self.region,
            self.target,
            &lease.holder,
            self.destroy,
            lease.expires_at_ms,
        ))
        .map_err(Error::backend)?;
        Ok(blake3::keyed_hash(
            &blake3::derive_key("gamja stack publication MAC v1", key),
            &bytes,
        ))
    }

    pub fn issue(&self, private: &Lease, sealed: &str) -> Result<String> {
        let key = secret(&private.token)?;
        let id = acquisition(&key);
        let tag = self.tag(&key, private, sealed, &id)?;
        Ok(format!("{VERSION}.{id}.{sealed}.{}", tag.to_hex()))
    }

    pub fn verify(&self, public: &Lease, private_token: &str) -> Result<()> {
        let sealed = public.sealed_token()?;
        let key = secret(private_token)?;
        let id = acquisition(&key);
        let (_, mac) = public.token.rsplit_once('.').ok_or(Error::Unauthorized)?;
        // blake3::Hash equality compares the entire tag in constant time.
        if public.acquisition_id() != id
            || self.tag(&key, public, sealed, &id)? != blake3::Hash::from_bytes(secret(mac)?)
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
