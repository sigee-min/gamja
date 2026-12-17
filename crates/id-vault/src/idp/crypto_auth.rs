//! Argon2id password hashing, RFC 6238 TOTP MFA, and WebAuthn/Passkey assertion verification.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use model::{Error, Result, crypto::ct_eq, time::now_secs};
use ring::signature::{ECDSA_P256_SHA256_ASN1, ED25519, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// Pure-Rust RFC 3174 SHA-1 + RFC 2104 HMAC-SHA1 solely for RFC 6238 TOTP.
mod sha1_compat {
    pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
        let mut state: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
        let bit_len = (data.len() as u64).wrapping_mul(8);
        let mut buf = Vec::with_capacity(data.len() + 72);
        buf.extend_from_slice(data);
        buf.push(0x80);
        while (buf.len() % 64) != 56 {
            buf.push(0);
        }
        buf.extend_from_slice(&bit_len.to_be_bytes());
        for block in buf.as_chunks::<64>().0 {
            compress(&mut state, block);
        }
        let mut out = [0u8; 20];
        for (chunk, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(state) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
        let mut k_block = [0u8; 64];
        if key.len() > 64 {
            let h = sha1_digest(key);
            k_block[..20].copy_from_slice(&h);
        } else {
            k_block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = Vec::with_capacity(64 + data.len());
        let mut opad = Vec::with_capacity(64 + 20);
        for b in k_block {
            ipad.push(b ^ 0x36);
            opad.push(b ^ 0x5c);
        }
        ipad.extend_from_slice(data);
        let inner = sha1_digest(&ipad);
        opad.extend_from_slice(&inner);
        sha1_digest(&opad)
    }

    fn compress(state: &mut [u32; 5], block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = *state;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
    }
}

/// Hash a password with Argon2id and a CSPRNG salt.
pub fn hash_password(password: &str) -> Result<String> {
    if password.len() < 8 || password.len() > 256 {
        return Err(Error::InvalidArgument(
            "password must be 8..=256 bytes".into(),
        ));
    }
    let hash = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|_| Error::backend_message("Argon2id hash failed"))?;
    Ok(hash.to_string())
}

/// Maximum allowed Argon2id verification parameters (DoS bound for stored PHC strings).
const MAX_ARGON2_M_COST_KIB: u32 = 65_536;
const MAX_ARGON2_T_COST: u32 = 10;
const MAX_ARGON2_P_COST: u32 = 4;

/// Verify a candidate password against a stored PHC Argon2id hash with strict algorithm and cost bounds.
pub fn verify_password(phc_hash: &str, candidate: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    if parsed.algorithm.as_str() != "argon2id" || parsed.version != Some(19) {
        return false;
    }
    let m_ok = parsed
        .params
        .get("m")
        .and_then(|v| v.decimal().ok())
        .is_some_and(|m| (8..=MAX_ARGON2_M_COST_KIB).contains(&m));
    let t_ok = parsed
        .params
        .get("t")
        .and_then(|v| v.decimal().ok())
        .is_some_and(|t| (1..=MAX_ARGON2_T_COST).contains(&t));
    let p_ok = parsed
        .params
        .get("p")
        .and_then(|v| v.decimal().ok())
        .is_some_and(|p| (1..=MAX_ARGON2_P_COST).contains(&p));
    if !m_ok || !t_ok || !p_ok {
        return false;
    }
    Argon2::default()
        .verify_password(candidate.as_bytes(), &parsed)
        .is_ok()
}

/// Compute a 6-digit RFC 6238 TOTP code for `secret` at UNIX seconds `ts_secs`.
pub fn totp_code_at(secret: &[u8], ts_secs: u64) -> Result<String> {
    if secret.is_empty() {
        return Err(Error::InvalidArgument("empty TOTP secret".into()));
    }
    let step = ts_secs / 30;
    let digest = sha1_compat::hmac_sha1(secret, &step.to_be_bytes());
    let offset = (digest[19] & 0x0f) as usize;
    let bin_code = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    Ok(format!("{:06}", bin_code % 1_000_000))
}

/// Verify a 6-digit RFC 6238 TOTP code allowing `±1` 30-second window skew.
pub fn verify_totp_code(secret: &[u8], candidate: &str) -> bool {
    verify_totp_code_at(secret, candidate, now_secs())
}

pub fn verify_totp_code_at(secret: &[u8], candidate: &str, ts_secs: u64) -> bool {
    let trimmed = candidate.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    for delta in [-30i64, 0, 30] {
        let probe = ts_secs.saturating_add_signed(delta);
        if let Ok(expected) = totp_code_at(secret, probe)
            && ct_eq(expected.as_bytes(), trimmed.as_bytes())
        {
            return true;
        }
    }
    false
}

/// Generate a fresh 20-byte CSPRNG TOTP secret.
pub fn generate_totp_secret() -> Result<Zeroizing<[u8; 20]>> {
    let mut out = Zeroizing::new([0u8; 20]);
    getrandom::fill(out.as_mut()).map_err(|_| Error::backend_message("CSPRNG failure"))?;
    Ok(out)
}

/// Keep the signed bytes inseparable from the fields used for challenge lookup and verification.
pub struct ClientData {
    raw: Vec<u8>,
    challenge: String,
    origin: Option<String>,
    is_assertion: bool,
}

impl ClientData {
    pub fn parse(encoded: &str) -> Result<Self> {
        let encoded = encoded.trim();
        let engine = if encoded.contains(['+', '/', '=']) {
            STANDARD
        } else {
            URL_SAFE_NO_PAD
        };
        let raw = engine
            .decode(encoded)
            .map_err(|_| Error::InvalidArgument("invalid clientDataJSON base64".into()))?;
        let mut json: serde_json::Value = serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid clientDataJSON".into()))?;
        let mut take_string = |key: &str| match json.get_mut(key)?.take() {
            serde_json::Value::String(value) => Some(value),
            _ => None,
        };
        let challenge = take_string("challenge")
            .filter(|s| !s.is_empty())
            .ok_or(Error::Unauthorized)?;
        // Type and origin are checked after consuming the single-use challenge.
        let origin = take_string("origin");
        let is_assertion = take_string("type").as_deref() == Some("webauthn.get");
        Ok(Self {
            raw,
            challenge,
            origin,
            is_assertion,
        })
    }

    pub fn challenge(&self) -> &str {
        &self.challenge
    }
}

/// Parameters for [`verify_passkey_assertion`].
pub struct PasskeyAssertion<'a> {
    pub alg: &'a str,
    pub pubkey_b64: &'a str,
    pub rp_id: &'a str,
    pub expected_origin: &'a str,
    pub expected_challenge: &'a str,
    pub client_data: &'a ClientData,
    pub authenticator_data_b64: &'a str,
    pub signature_b64: &'a str,
    pub prev_sign_count: u32,
}

/// Verify a WebAuthn / Passkey assertion (`authenticatorData || SHA256(clientDataJSON)`).
pub fn verify_passkey_assertion(input: &PasskeyAssertion<'_>) -> Result<u32> {
    let client = input.client_data;
    if !client.is_assertion
        || !ct_eq(
            client.challenge().as_bytes(),
            input.expected_challenge.as_bytes(),
        )
    {
        return Err(Error::Unauthorized);
    }
    let origin = client.origin.as_deref().ok_or(Error::Unauthorized)?;
    if !ct_eq(origin.as_bytes(), input.expected_origin.as_bytes()) {
        return Err(Error::Unauthorized);
    }
    let auth_data = URL_SAFE_NO_PAD
        .decode(input.authenticator_data_b64.trim())
        .or_else(|_| STANDARD.decode(input.authenticator_data_b64.trim()))
        .map_err(|_| Error::InvalidArgument("invalid authenticatorData base64".into()))?;
    if auth_data.len() < 37 {
        return Err(Error::InvalidArgument("authenticatorData too short".into()));
    }
    let expected_rp_hash = Sha256::digest(input.rp_id.as_bytes());
    if !ct_eq(&auth_data[..32], expected_rp_hash.as_slice()) {
        return Err(Error::Unauthorized);
    }
    // User Present (UP) flag bit 0 must be set.
    if (auth_data[32] & 0x01) == 0 {
        return Err(Error::Unauthorized);
    }
    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (sign_count > 0 || input.prev_sign_count > 0) && sign_count <= input.prev_sign_count {
        return Err(Error::Unauthorized);
    }
    let client_hash = Sha256::digest(&client.raw);
    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(client_hash.as_slice());

    let pubkey = STANDARD
        .decode(input.pubkey_b64.trim())
        .or_else(|_| URL_SAFE_NO_PAD.decode(input.pubkey_b64.trim()))
        .map_err(|_| Error::InvalidArgument("invalid passkey pubkey base64".into()))?;
    let sig = URL_SAFE_NO_PAD
        .decode(input.signature_b64.trim())
        .or_else(|_| STANDARD.decode(input.signature_b64.trim()))
        .map_err(|_| Error::InvalidArgument("invalid passkey signature base64".into()))?;
    let verifier = match input.alg {
        "ES256" => UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &pubkey),
        "EdDSA" => UnparsedPublicKey::new(&ED25519, &pubkey),
        _ => {
            return Err(Error::InvalidArgument(
                "unsupported passkey signature algorithm".into(),
            ));
        }
    };
    verifier
        .verify(&signed_msg, &sig)
        .map_err(|_| Error::Unauthorized)?;
    Ok(sign_count)
}

