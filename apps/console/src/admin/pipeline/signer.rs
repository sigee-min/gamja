//! 2-step HMAC-SHA256 confirmation token signer/verifier for guarded admin operations.

use super::super::ops::CONFIRMATION_TTL_SECS;
use crate::shared::now_secs;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use model::{Error, Result};
use sha2::Sha256;
use zeroize::Zeroizing;

pub(in crate::admin) struct ConfirmationSigner {
    hmac_key: Zeroizing<[u8; 32]>,
    // The signing key and the set of spent confirmations share one process lifetime.
    promotions: parking_lot::Mutex<std::collections::BTreeMap<Vec<u8>, u64>>,
}

impl ConfirmationSigner {
    pub(in crate::admin) fn generate() -> Result<Self> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(Error::backend)?;
        Ok(Self {
            hmac_key: Zeroizing::new(key),
            promotions: Default::default(),
        })
    }

    fn build_mac(
        &self,
        session_id: &str,
        actor: &str,
        cmd_hash: &str,
        cluster: &str,
        expires_at: u64,
    ) -> Result<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.hmac_key.as_ref())
            .map_err(|_| Error::InvalidArgument("invalid admin confirmation HMAC key".into()))?;
        mac.update(b"gamja-admin-confirm-v1\0");
        mac.update(session_id.as_bytes());
        mac.update(b"\0");
        mac.update(actor.as_bytes());
        mac.update(b"\0");
        mac.update(cmd_hash.as_bytes());
        mac.update(b"\0");
        mac.update(cluster.as_bytes());
        mac.update(b"\0");
        mac.update(&expires_at.to_be_bytes());
        Ok(mac)
    }

    pub(super) fn sign(
        &self,
        session_id: &str,
        actor: &str,
        cmd_hash: &str,
        cluster: &str,
        expires_at: u64,
    ) -> Result<String> {
        let mac = self.build_mac(session_id, actor, cmd_hash, cluster, expires_at)?;
        let tag = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        Ok(format!("v1.{expires_at}.{cmd_hash}.{cluster}.{tag}"))
    }

    /// Verify everything the token proves by itself and return the cluster it was signed for,
    /// which the caller compares with the current one.
    pub(super) fn verify<'t>(
        &self,
        session_id: &str,
        actor: &str,
        cmd_hash: &str,
        token: &'t str,
    ) -> Result<(&'t str, Vec<u8>, u64)> {
        if token.len() > 256 {
            return Err(Error::Unauthorized);
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 5 || parts[0] != "v1" || parts[2] != cmd_hash {
            return Err(Error::Unauthorized);
        }
        let expires_at = parts[1].parse::<u64>().map_err(|_| Error::Unauthorized)?;
        let now = now_secs();
        if expires_at < now || expires_at.saturating_sub(now) > CONFIRMATION_TTL_SECS {
            return Err(Error::Unauthorized);
        }
        let tag = URL_SAFE_NO_PAD
            .decode(parts[4])
            .map_err(|_| Error::Unauthorized)?;
        let mac = self.build_mac(session_id, actor, cmd_hash, parts[3], expires_at)?;
        mac.verify_slice(&tag).map_err(|_| Error::Unauthorized)?;
        Ok((parts[3], tag, expires_at))
    }

    pub(super) fn consume_promotion(&self, tag: Vec<u8>, expires_at: u64) -> Result<()> {
        let mut used = self.promotions.lock();
        let now = now_secs();
        used.retain(|_, expiry| *expiry >= now);
        if expires_at < now || used.insert(tag, expires_at).is_some() {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
