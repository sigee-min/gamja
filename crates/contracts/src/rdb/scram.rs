//! Canonical RFC 5802 / RFC 7677 / PostgreSQL `SCRAM-SHA-256` verifier & server handshake SSOT.

use super::{RdbError, RdbErrorCode, RdbResult};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use model::crypto::{ct_eq, hmac_sha256, pbkdf2_hmac_sha256, sha256};

/// Default PBKDF2-HMAC-SHA256 iteration count matching PostgreSQL 16+.
pub const SCRAM_ITERATIONS: u32 = 4096;

/// Parsed PostgreSQL `SCRAM-SHA-256$<iters>:<salt_b64>$<StoredKey_b64>:<ServerKey_b64>` verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScramVerifier {
    pub iterations: u32,
    pub salt_b64: String,
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

/// Active SCRAM-SHA-256 server state after processing `client-first-message`.
#[derive(Clone, Debug)]
pub struct ScramServerFirst {
    pub gs2_header: String,
    pub client_first_bare: String,
    pub server_first_message: String,
    pub combined_nonce: String,
    pub verifier: ScramVerifier,
}

impl ScramVerifier {
    /// Generate a fresh random-salted SCRAM-SHA-256 verifier using [`SCRAM_ITERATIONS`].
    pub fn generate(password: &str) -> RdbResult<Self> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt)
            .map_err(|_| RdbError::internal("failed to generate SCRAM salt"))?;
        Ok(Self::from_password_with_salt(
            password,
            &salt,
            SCRAM_ITERATIONS,
        ))
    }

    /// Deterministically derive a SCRAM-SHA-256 verifier from `password`, `salt`, and `iterations`.
    pub fn from_password_with_salt(password: &str, salt: &[u8], iterations: u32) -> Self {
        let iterations = iterations.max(1);
        let salted = pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations);
        let client_key = hmac_sha256(&salted, b"Client Key");
        let stored_key = sha256(&client_key);
        let server_key = hmac_sha256(&salted, b"Server Key");
        Self {
            iterations,
            salt_b64: B64.encode(salt),
            stored_key,
            server_key,
        }
    }

    /// Format as PostgreSQL `SCRAM-SHA-256$<iters>:<salt_b64>$<StoredKey_b64>:<ServerKey_b64>`.
    pub fn format(&self) -> String {
        format!(
            "SCRAM-SHA-256${}:{}${}:{}",
            self.iterations,
            self.salt_b64,
            B64.encode(self.stored_key),
            B64.encode(self.server_key)
        )
    }

    /// Parse a PostgreSQL `SCRAM-SHA-256$...` verifier string from `_gamja.rdb.roles`.
    pub fn parse(raw: &str) -> RdbResult<Self> {
        let rest = raw
            .strip_prefix("SCRAM-SHA-256$")
            .ok_or_else(|| RdbError::new(RdbErrorCode::InvalidPassword, "unsupported verifier"))?;
        let (iter_salt, keys) = rest
            .split_once('$')
            .ok_or_else(|| RdbError::new(RdbErrorCode::InvalidPassword, "malformed SCRAM"))?;
        let (iter_str, salt_b64) = iter_salt
            .split_once(':')
            .ok_or_else(|| RdbError::new(RdbErrorCode::InvalidPassword, "malformed SCRAM salt"))?;
        let iterations: u32 = iter_str
            .parse()
            .map_err(|_| RdbError::new(RdbErrorCode::InvalidPassword, "invalid SCRAM iters"))?;
        if iterations == 0 || salt_b64.is_empty() {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "invalid SCRAM parameters",
            ));
        }
        let (stored_b64, server_b64) = keys
            .split_once(':')
            .ok_or_else(|| RdbError::new(RdbErrorCode::InvalidPassword, "malformed SCRAM keys"))?;
        let stored_key = decode_key_32(stored_b64)?;
        let server_key = decode_key_32(server_b64)?;
        Ok(Self {
            iterations,
            salt_b64: salt_b64.to_owned(),
            stored_key,
            server_key,
        })
    }

    /// Verify a plaintext password against this SCRAM verifier (used only when cleartext
    /// password auth was negotiated for a dual-mode `rds_iam` role or RDS Data API secret).
    pub fn verify_cleartext(&self, password: &str) -> bool {
        let Ok(salt) = B64.decode(&self.salt_b64) else {
            return false;
        };
        let salted = pbkdf2_hmac_sha256(password.as_bytes(), &salt, self.iterations);
        let client_key = hmac_sha256(&salted, b"Client Key");
        let computed_stored = sha256(&client_key);
        ct_eq(&computed_stored, &self.stored_key)
    }

    /// Process `client-first-message` and build `server-first-message`.
    pub fn begin_handshake(&self, client_first: &str) -> RdbResult<ScramServerFirst> {
        let (gs2_header, bare) = split_gs2_header(client_first)?;
        let mut client_nonce: Option<&str> = None;
        for part in bare.split(',') {
            if let Some(nonce) = part.strip_prefix("r=") {
                client_nonce = Some(nonce);
            }
        }
        let client_nonce = client_nonce
            .filter(|n| !n.is_empty() && n.bytes().all(|b| b > 0x20 && b < 0x7f && b != b','))
            .ok_or_else(|| {
                RdbError::new(
                    RdbErrorCode::InvalidPassword,
                    "invalid SCRAM client-first nonce",
                )
            })?;

        let mut server_nonce_raw = [0u8; 18];
        getrandom::fill(&mut server_nonce_raw)
            .map_err(|_| RdbError::internal("failed to generate SCRAM server nonce"))?;
        let server_nonce = B64.encode(server_nonce_raw);
        let combined_nonce = format!("{client_nonce}{server_nonce}");
        let server_first_message = format!(
            "r={combined_nonce},s={},i={}",
            self.salt_b64, self.iterations
        );
        Ok(ScramServerFirst {
            gs2_header: gs2_header.to_owned(),
            client_first_bare: bare.to_owned(),
            server_first_message,
            combined_nonce,
            verifier: self.clone(),
        })
    }
}

impl ScramServerFirst {
    /// Validate `client-final-message` and return `server-final-message` (`v=<ServerSignature>`).
    pub fn finish_handshake(&self, client_final: &str) -> RdbResult<String> {
        let (without_proof, proof_b64) = client_final.rsplit_once(",p=").ok_or_else(|| {
            RdbError::new(
                RdbErrorCode::InvalidPassword,
                "malformed SCRAM client-final message",
            )
        })?;
        let mut c_val: Option<&str> = None;
        let mut r_val: Option<&str> = None;
        for part in without_proof.split(',') {
            if let Some(v) = part.strip_prefix("c=") {
                c_val = Some(v);
            } else if let Some(v) = part.strip_prefix("r=") {
                r_val = Some(v);
            }
        }
        let expected_c = B64.encode(self.gs2_header.as_bytes());
        if c_val != Some(expected_c.as_str()) || r_val != Some(self.combined_nonce.as_str()) {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "SCRAM channel binding or nonce mismatch",
            ));
        }

        let client_proof = decode_key_32(proof_b64)?;
        let auth_message = format!(
            "{},{},{}",
            self.client_first_bare, self.server_first_message, without_proof
        );
        let client_sig = hmac_sha256(&self.verifier.stored_key, auth_message.as_bytes());
        let mut client_key = [0u8; 32];
        for i in 0..32 {
            client_key[i] = client_proof[i] ^ client_sig[i];
        }
        let computed_stored = sha256(&client_key);
        if !ct_eq(&computed_stored, &self.verifier.stored_key) {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "password authentication failed",
            ));
        }

        let server_sig = hmac_sha256(&self.verifier.server_key, auth_message.as_bytes());
        Ok(format!("v={}", B64.encode(server_sig)))
    }
}

/// Generate a PostgreSQL-compatible `SCRAM-SHA-256$<iters>:<salt_b64>$<StoredKey_b64>:<ServerKey_b64>` verifier.
pub fn hash_scram_sha256(password: &str) -> RdbResult<String> {
    Ok(ScramVerifier::generate(password)?.format())
}

/// Deterministic SCRAM-SHA-256 verifier derivation given explicit salt & iteration count.
pub fn hash_scram_sha256_with_salt(password: &str, salt: &[u8], iterations: u32) -> String {
    ScramVerifier::from_password_with_salt(password, salt, iterations).format()
}

fn split_gs2_header(msg: &str) -> RdbResult<(&str, &str)> {
    let mut commas = msg.match_indices(',');
    let (first_idx, _) = commas.next().ok_or_else(|| {
        RdbError::new(RdbErrorCode::InvalidPassword, "malformed SCRAM GS2 header")
    })?;
    let (second_idx, _) = commas.next().ok_or_else(|| {
        RdbError::new(RdbErrorCode::InvalidPassword, "malformed SCRAM GS2 header")
    })?;
    let flag = &msg[..first_idx];
    if flag != "n" && flag != "y" {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "SCRAM channel binding not supported",
        ));
    }
    let header_end = second_idx + 1;
    Ok((&msg[..header_end], &msg[header_end..]))
}

fn decode_key_32(b64: &str) -> RdbResult<[u8; 32]> {
    let raw = B64
        .decode(b64)
        .map_err(|_| RdbError::new(RdbErrorCode::InvalidPassword, "invalid SCRAM base64"))?;
    raw.try_into()
        .map_err(|_| RdbError::new(RdbErrorCode::InvalidPassword, "invalid SCRAM key length"))
}

