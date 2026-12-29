//! Low-level KMS cryptographic primitives: self-identifying `KmsCiphertext`
//! (`GJIVK01`), P-256 / Ed25519 keygen, SPKI encoding, Sign, and Verify.

use crate::crypto::{
    KmsCiphertext, SealedEnvelope, csprng_bytes, encode_kms_ciphertext, open_payload, seal_payload,
};
use ed25519_dalek::{Signature as EdSig, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use model::{Error, Result};
use ring::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
        UnparsedPublicKey,
    },
};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const SPKI_ED25519_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const SPKI_P256_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

pub fn build_enc_context_aad(
    key_id: &str,
    key_ver: u32,
    ctx: &BTreeMap<String, String>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(b"gamja-kms-v1\0");
    aad.extend_from_slice(key_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&key_ver.to_be_bytes());
    for (k, v) in ctx {
        aad.extend_from_slice(&(k.len() as u32).to_be_bytes());
        aad.extend_from_slice(k.as_bytes());
        aad.extend_from_slice(&(v.len() as u32).to_be_bytes());
        aad.extend_from_slice(v.as_bytes());
    }
    aad
}

pub fn kms_encrypt(
    key_id: &str,
    key_ver: u32,
    key_material: &[u8; 32],
    plaintext: &[u8],
    enc_ctx: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let aad = build_enc_context_aad(key_id, key_ver, enc_ctx);
    let (nonce, ciphertext) = seal_payload(
        key_material,
        &aad,
        plaintext,
        "KMS AEAD key",
        "KMS AEAD seal failed",
    )?;
    encode_kms_ciphertext(&KmsCiphertext {
        key_id: key_id.to_owned(),
        envelope: SealedEnvelope {
            key_version: key_ver,
            nonce,
            ciphertext,
        },
    })
}

pub fn kms_decrypt(
    parsed: KmsCiphertext,
    key_material: &[u8; 32],
    enc_ctx: &BTreeMap<String, String>,
) -> Result<Zeroizing<Vec<u8>>> {
    let aad = build_enc_context_aad(&parsed.key_id, parsed.envelope.key_version, enc_ctx);
    open_payload(
        key_material,
        &aad,
        parsed.envelope.nonce,
        parsed.envelope.ciphertext,
        "KMS AEAD key",
    )
}

pub fn generate_key_material(key_spec: &str) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    match key_spec {
        "SYMMETRIC_DEFAULT" => {
            let raw = csprng_bytes::<32>()?;
            Ok((Zeroizing::new(raw.to_vec()), Vec::new()))
        }
        "ECC_NIST_P256" => {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                .map_err(|_| Error::backend_message("P-256 keygen failed"))?;
            let der = Zeroizing::new(pkcs8.as_ref().to_vec());
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng)
                .map_err(|_| Error::backend_message("P-256 parse failed"))?;
            let mut spki = Vec::with_capacity(SPKI_P256_PREFIX.len() + 65);
            spki.extend_from_slice(SPKI_P256_PREFIX);
            spki.extend_from_slice(kp.public_key().as_ref());
            Ok((der, spki))
        }
        "ED25519" => {
            let seed = csprng_bytes::<32>()?;
            let sk = SigningKey::from_bytes(&seed);
            let vk = sk.verifying_key();
            let mut spki = Vec::with_capacity(SPKI_ED25519_PREFIX.len() + 32);
            spki.extend_from_slice(SPKI_ED25519_PREFIX);
            spki.extend_from_slice(vk.as_bytes());
            Ok((Zeroizing::new(seed.to_vec()), spki))
        }
        _ => Err(Error::InvalidArgument(
            format!("unsupported KeySpec: {key_spec}").into(),
        )),
    }
}

pub fn sign_with_key(
    key_spec: &str,
    priv_bytes: &[u8],
    message: &[u8],
    message_type: &str,
    signing_alg: &str,
) -> Result<Vec<u8>> {
    match key_spec {
        "ECC_NIST_P256" => {
            if signing_alg != "ECDSA_SHA_256" {
                return Err(Error::InvalidArgument("expected ECDSA_SHA_256".into()));
            }
            if message_type == "DIGEST" {
                return Err(Error::InvalidArgument(
                    "ECC_NIST_P256 ring signer requires RAW message".into(),
                ));
            }
            let rng = SystemRandom::new();
            let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, priv_bytes, &rng)
                .map_err(|_| Error::corruption("corrupt P-256 private key"))?;
            let sig = kp
                .sign(&rng, message)
                .map_err(|_| Error::backend_message("ECDSA sign failed"))?;
            Ok(sig.as_ref().to_vec())
        }
        "ED25519" => {
            if signing_alg != "EDDSA" {
                return Err(Error::InvalidArgument("expected EDDSA".into()));
            }
            let _ = message_type;
            let arr: [u8; 32] = priv_bytes
                .try_into()
                .map_err(|_| Error::corruption("corrupt Ed25519 private key"))?;
            let sk = SigningKey::from_bytes(&arr);
            Ok(sk.sign(message).to_bytes().to_vec())
        }
        _ => Err(Error::InvalidArgument("key does not support Sign".into())),
    }
}

pub fn verify_with_key(
    key_spec: &str,
    spki_der: &[u8],
    message: &[u8],
    signature: &[u8],
    signing_alg: &str,
) -> Result<bool> {
    match key_spec {
        "ECC_NIST_P256" => {
            if signing_alg != "ECDSA_SHA_256" {
                return Err(Error::InvalidArgument("expected ECDSA_SHA_256".into()));
            }
            let raw_pub = spki_der
                .strip_prefix(SPKI_P256_PREFIX)
                .ok_or_else(|| Error::corruption("corrupt P-256 SPKI"))?;
            let pk = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, raw_pub);
            Ok(pk.verify(message, signature).is_ok())
        }
        "ED25519" => {
            if signing_alg != "EDDSA" {
                return Err(Error::InvalidArgument("expected EDDSA".into()));
            }
            let raw_pub: [u8; 32] = spki_der
                .strip_prefix(SPKI_ED25519_PREFIX)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| Error::corruption("corrupt Ed25519 SPKI"))?;
            let vk = VerifyingKey::from_bytes(&raw_pub)
                .map_err(|_| Error::corruption("invalid Ed25519 public key"))?;
            let Ok(sig) = EdSig::from_slice(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(message, &sig).is_ok())
        }
        _ => Err(Error::InvalidArgument("key does not support Verify".into())),
    }
}
