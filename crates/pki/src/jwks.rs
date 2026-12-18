//! Canonical JWKS / JWK (RSA, EC P-256/P-384, Ed25519) decoder and JWT audience claim SSOT.
//!
//! Used by `auth` (OIDC / workload JWT verification), `gamja-controller` (Kubernetes SA
//! auto-enrollment), and `id-vault` (via `auth::Authority`).

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use model::{Error, Result};
use serde::{Deserialize, de::DeserializeOwned};
use std::collections::HashSet;

/// Maximum number of JWK entries accepted in a single JWKS document.
pub const MAX_JWKS_KEYS: usize = 16;

/// Maximum serialized JWKS document size in bytes (64 KiB).
pub const MAX_JWKS_BYTES: usize = 64 * 1024;

/// All asymmetric JWT signature algorithms supported by [`parse_jwks`].
pub const SUPPORTED_JWKS_ALGORITHMS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Flexible JWT `aud` claim accepting either a single string, an array of strings, or absent/null.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum AudClaim {
    One(String),
    Many(Vec<String>),
    #[default]
    None,
}

impl AudClaim {
    /// Return all audience strings present in the claim.
    pub fn values(&self) -> &[String] {
        match self {
            Self::One(s) => std::slice::from_ref(s),
            Self::Many(v) => v,
            Self::None => &[],
        }
    }

    /// Return `true` when `target` is contained in this audience claim.
    pub fn contains(&self, target: &str) -> bool {
        self.values().iter().any(|s| s == target)
    }
}

/// Raw JSON Web Key entry (RFC 7517) supporting RSA, EC (`P-256`, `P-384`), and OKP (`Ed25519`).
#[derive(Clone, Debug, Deserialize)]
struct JwkEntry {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    #[serde(rename = "use", default)]
    usage: Option<String>,
    #[serde(default)]
    key_ops: Option<Vec<String>>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
    // RFC 7517/7518 private and symmetric parameters (always rejected in public JWKS).
    #[serde(default)]
    d: Option<serde_json::Value>,
    #[serde(default)]
    p: Option<serde_json::Value>,
    #[serde(default)]
    q: Option<serde_json::Value>,
    #[serde(default)]
    dp: Option<serde_json::Value>,
    #[serde(default)]
    dq: Option<serde_json::Value>,
    #[serde(default)]
    qi: Option<serde_json::Value>,
    #[serde(default)]
    oth: Option<serde_json::Value>,
    #[serde(default)]
    k: Option<serde_json::Value>,
}

impl JwkEntry {
    fn has_private_or_symmetric_material(&self) -> bool {
        self.kty == "oct"
            || self.d.is_some()
            || self.p.is_some()
            || self.q.is_some()
            || self.dp.is_some()
            || self.dq.is_some()
            || self.qi.is_some()
            || self.oth.is_some()
            || self.k.is_some()
    }
}

fn deserialize_bounded_keys<'de, D>(deserializer: D) -> std::result::Result<Vec<JwkEntry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct BoundedKeysVisitor;

    impl<'de> serde::de::Visitor<'de> for BoundedKeysVisitor {
        type Value = Vec<JwkEntry>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                formatter,
                "a JWKS keys array with at most {MAX_JWKS_KEYS} entries"
            )
        }

        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let capacity = seq.size_hint().unwrap_or(0).min(MAX_JWKS_KEYS);
            let mut keys = Vec::with_capacity(capacity);
            while keys.len() < MAX_JWKS_KEYS {
                match seq.next_element::<JwkEntry>()? {
                    Some(entry) => keys.push(entry),
                    None => return Ok(keys),
                }
            }
            if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                return Err(serde::de::Error::custom(
                    "JWKS exceeds maximum allowed key count",
                ));
            }
            Ok(keys)
        }
    }

    deserializer.deserialize_seq(BoundedKeysVisitor)
}

/// Raw JSON Web Key Set document (RFC 7517 Section 5).
#[derive(Clone, Debug, Deserialize)]
struct JwksDoc {
    #[serde(deserialize_with = "deserialize_bounded_keys")]
    keys: Vec<JwkEntry>,
}

/// Validated cryptographic key family decoded from a JWK.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwkKeyKind {
    Rsa,
    EcP256,
    EcP384,
    Ed25519,
}

impl JwkKeyKind {
    /// Return `true` if this key kind is compatible with `algorithm`.
    pub fn supports(self, algorithm: Algorithm) -> bool {
        match self {
            Self::Rsa => matches!(
                algorithm,
                Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512
            ),
            Self::EcP256 => algorithm == Algorithm::ES256,
            Self::EcP384 => algorithm == Algorithm::ES384,
            Self::Ed25519 => algorithm == Algorithm::EdDSA,
        }
    }
}

/// Validated public decoding key extracted from a JWKS document.
#[derive(Clone)]
pub struct DecodedJwk {
    pub kid: String,
    pub kind: JwkKeyKind,
    pub pinned_alg: Option<Algorithm>,
    pub key: DecodingKey,
}

impl DecodedJwk {
    /// Return `true` when this key matches `kid` and permits `algorithm`.
    pub fn matches(&self, kid: &str, algorithm: Algorithm) -> bool {
        self.kid == kid
            && self.kind.supports(algorithm)
            && self.pinned_alg.is_none_or(|pinned| pinned == algorithm)
    }
}

fn validate_rsa_components(n: &str, e: &str) -> Result<DecodingKey> {
    let modulus = URL_SAFE_NO_PAD.decode(n).map_err(|_| Error::Unauthorized)?;
    let exponent = URL_SAFE_NO_PAD.decode(e).map_err(|_| Error::Unauthorized)?;
    if modulus.len() < 256
        || modulus.len() > 512
        || modulus.first().is_none_or(|b| *b == 0)
        || exponent.is_empty()
        || exponent.len() > 4
    {
        return Err(Error::Unauthorized);
    }
    let bits = (modulus.len() - 1) * 8 + (8 - modulus[0].leading_zeros() as usize);
    if !(2048..=4096).contains(&bits) {
        return Err(Error::Unauthorized);
    }
    DecodingKey::from_rsa_components(n, e).map_err(|_| Error::Unauthorized)
}

fn validate_ec_components(x: &str, y: &str, coord_len: usize) -> Result<DecodingKey> {
    let x_raw = URL_SAFE_NO_PAD.decode(x).map_err(|_| Error::Unauthorized)?;
    let y_raw = URL_SAFE_NO_PAD.decode(y).map_err(|_| Error::Unauthorized)?;
    if x_raw.len() != coord_len || y_raw.len() != coord_len {
        return Err(Error::Unauthorized);
    }
    DecodingKey::from_ec_components(x, y).map_err(|_| Error::Unauthorized)
}

fn validate_ed25519_component(x: &str) -> Result<DecodingKey> {
    let raw = URL_SAFE_NO_PAD.decode(x).map_err(|_| Error::Unauthorized)?;
    let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| Error::Unauthorized)?;
    let public =
        ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Unauthorized)?;
    if public.is_weak() {
        return Err(Error::Unauthorized);
    }
    DecodingKey::from_ed_components(x).map_err(|_| Error::Unauthorized)
}

/// Parse and strictly validate a JWKS JSON document against `allowed_algorithms`.
///
/// Enforces [`MAX_JWKS_BYTES`], [`MAX_JWKS_KEYS`] during JSON deserialization, non-empty bounded
/// `kid` values with duplicate rejection, key-type/algorithm binding, RSA 2048–4096-bit modulus
/// bounds, EC curve/coordinate lengths, and non-weak Ed25519 keys.
pub fn parse_jwks(bytes: &[u8], allowed_algorithms: &[Algorithm]) -> Result<Vec<DecodedJwk>> {
    if bytes.len() > MAX_JWKS_BYTES {
        return Err(Error::Unauthorized);
    }
    let doc: JwksDoc = serde_json::from_slice(bytes).map_err(|_| Error::Unauthorized)?;
    if doc.keys.is_empty() || doc.keys.len() > MAX_JWKS_KEYS {
        return Err(Error::Unauthorized);
    }
    let mut seen_kids = HashSet::with_capacity(doc.keys.len());
    let mut result = Vec::with_capacity(doc.keys.len());
    for key in doc.keys {
        if key.has_private_or_symmetric_material() {
            return Err(Error::Unauthorized);
        }
        let kid = key
            .kid
            .as_deref()
            .filter(|kid| !kid.is_empty() && kid.len() <= 128)
            .ok_or(Error::Unauthorized)?
            .to_owned();
        if !seen_kids.insert(kid.clone()) {
            return Err(Error::Unauthorized);
        }
        if key.usage.as_deref().is_some_and(|usage| usage != "sig")
            || key
                .key_ops
                .as_ref()
                .is_some_and(|ops| ops.len() > 8 || !ops.iter().any(|op| op == "verify"))
        {
            continue;
        }
        let (kind, pinned_alg, decoding) = match key.kty.as_str() {
            "RSA" => {
                let n = key.n.as_deref().ok_or(Error::Unauthorized)?;
                let e = key.e.as_deref().ok_or(Error::Unauthorized)?;
                let decoding = validate_rsa_components(n, e)?;
                let pinned = match key.alg.as_deref() {
                    None => None,
                    Some("RS256") => Some(Algorithm::RS256),
                    Some("RS384") => Some(Algorithm::RS384),
                    Some("RS512") => Some(Algorithm::RS512),
                    Some(_) => continue,
                };
                let allowed = match pinned {
                    Some(alg) => allowed_algorithms.contains(&alg),
                    None => allowed_algorithms.iter().any(|a| {
                        matches!(a, Algorithm::RS256 | Algorithm::RS384 | Algorithm::RS512)
                    }),
                };
                if !allowed {
                    continue;
                }
                (JwkKeyKind::Rsa, pinned, decoding)
            }
            "EC" => {
                let (kind, alg, alg_str, coord_len) = match key.crv.as_deref() {
                    Some("P-256") => (JwkKeyKind::EcP256, Algorithm::ES256, "ES256", 32),
                    Some("P-384") => (JwkKeyKind::EcP384, Algorithm::ES384, "ES384", 48),
                    _ => continue,
                };
                let x = key.x.as_deref().ok_or(Error::Unauthorized)?;
                let y = key.y.as_deref().ok_or(Error::Unauthorized)?;
                let decoding = validate_ec_components(x, y, coord_len)?;
                if !allowed_algorithms.contains(&alg)
                    || key.alg.as_deref().is_some_and(|raw| raw != alg_str)
                {
                    continue;
                }
                (kind, Some(alg), decoding)
            }
            "OKP" => {
                if key.crv.as_deref() != Some("Ed25519") {
                    continue;
                }
                let x = key.x.as_deref().ok_or(Error::Unauthorized)?;
                let decoding = validate_ed25519_component(x)?;
                if !allowed_algorithms.contains(&Algorithm::EdDSA)
                    || key.alg.as_deref().is_some_and(|alg| alg != "EdDSA")
                {
                    continue;
                }
                (JwkKeyKind::Ed25519, Some(Algorithm::EdDSA), decoding)
            }
            _ => continue,
        };
        result.push(DecodedJwk {
            kid,
            kind,
            pinned_alg,
            key: decoding,
        });
    }
    if result.is_empty() {
        return Err(Error::Unauthorized);
    }
    Ok(result)
}

/// Decode and verify a JWT using validated [`DecodedJwk`] keys produced by [`parse_jwks`].
pub fn verify_jwt_with_jwks<T: DeserializeOwned>(
    token: &str,
    jwks: &[DecodedJwk],
    configure: impl FnOnce(&mut Validation),
) -> Result<T> {
    if jwks.is_empty() || jwks.len() > MAX_JWKS_KEYS {
        return Err(Error::Unauthorized);
    }
    let hdr = decode_header(token).map_err(|_| Error::Unauthorized)?;
    let kid = hdr.kid.ok_or(Error::Unauthorized)?;
    let jwk = jwks
        .iter()
        .find(|k| k.matches(&kid, hdr.alg))
        .ok_or(Error::Unauthorized)?;
    let mut val = Validation::new(hdr.alg);
    configure(&mut val);
    let data = decode::<T>(token, &jwk.key, &val).map_err(|_| Error::Unauthorized)?;
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_jwks_rejects_short_rsa_and_weak_ed25519() {
        let short_rsa = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "kid": "r1",
                "alg": "RS256",
                "use": "sig",
                "n": URL_SAFE_NO_PAD.encode([0x80u8; 128]),
                "e": URL_SAFE_NO_PAD.encode([0x01, 0x00, 0x01]),
            }]
        })
        .to_string();
        assert!(matches!(
            parse_jwks(short_rsa.as_bytes(), SUPPORTED_JWKS_ALGORITHMS),
            Err(Error::Unauthorized)
        ));

        // All-zero Ed25519 public key is a weak low-order point.
        let weak_ed = serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "kid": "e1",
                "alg": "EdDSA",
                "use": "sig",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode([0u8; 32]),
            }]
        })
        .to_string();
        assert!(matches!(
            parse_jwks(weak_ed.as_bytes(), SUPPORTED_JWKS_ALGORITHMS),
            Err(Error::Unauthorized)
        ));
    }
}
