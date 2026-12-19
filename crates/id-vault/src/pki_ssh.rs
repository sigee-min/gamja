//! Dynamic X.509 PKI CA (`POST /v1/pki/issue/{role}`) & OpenSSH Ed25519 CA (`POST /v1/ssh/sign/{role}`).

use crate::{
    audit::AuditLog,
    authz_bridge::{IamBridge, VerifiedCaller},
    crypto::{KeyHierarchy, csprng_bytes, open_aead, seal_aead},
    tables::VaultStore,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::iam_actions::{pki as pki_act, ssh as ssh_act};
use ed25519_dalek::{Signer as _, SigningKey};
use model::{
    Error, Result,
    time::{now_ms, now_secs},
};
use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

const PK_PKI_CA: &str = "PKI#CA#";
const PK_SSH_CA: &str = "SSH#CA#";
const SK_META: &str = "META";
use crate::tables::SYSTEM_TENANT;
const DEFAULT_PKI_TTL_SECS: u64 = 24 * 3600;
const DEFAULT_SSH_TTL_SECS: u64 = 8 * 3600;

#[derive(Clone, Serialize, Deserialize)]
struct StoredPkiCa {
    cert_pem: String,
    key_pkcs8_sealed_b64: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct StoredSshCa {
    signing_seed_sealed_b64: String,
    public_key_blob_b64: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct IssueCertRequest {
    pub common_name: String,
    #[serde(default)]
    pub san_dns: Vec<String>,
    #[serde(default)]
    pub san_uris: Vec<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct IssueCertResponse {
    pub certificate_pem: String,
    pub ca_chain_pem: String,
    pub private_key_pem: String,
    pub serial_number: String,
    pub expires_at_secs: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct SignSshRequest {
    pub public_key: String,
    pub valid_principals: Vec<String>,
    #[serde(default = "default_key_id")]
    pub key_id: String,
    #[serde(default = "default_cert_type")]
    pub cert_type: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

fn default_key_id() -> String {
    "gamja-ssh-cert".to_owned()
}

fn default_cert_type() -> String {
    "user".to_owned()
}

#[derive(Clone, Debug, Serialize)]
pub struct SignSshResponse {
    pub signed_key: String,
    pub serial: u64,
    pub valid_after: u64,
    pub valid_before: u64,
    pub ca_public_key: String,
}

#[derive(Clone)]
pub struct PkiSshService {
    pub store: VaultStore,
    pub keys: Arc<KeyHierarchy>,
    pub authz: Arc<IamBridge>,
    pub audit: Arc<AuditLog>,
    pub region: String,
}

impl PkiSshService {
    pub fn new(
        store: VaultStore,
        keys: Arc<KeyHierarchy>,
        authz: Arc<IamBridge>,
        audit: Arc<AuditLog>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            store,
            keys,
            authz,
            audit,
            region: region.into(),
        }
    }

    pub fn issue_certificate(
        &self,
        role: &str,
        req: &IssueCertRequest,
        caller: &VerifiedCaller,
    ) -> Result<IssueCertResponse> {
        let tenant = caller.principal.namespace();
        let role_arn = format!(
            "arn:gamja:pki:{}:{}:role/{role}",
            self.region, caller.account_id
        );
        self.authz.authorize_caller(
            caller,
            pki_act::ISSUE_CERTIFICATE,
            &role_arn,
            &BTreeMap::new(),
        )?;
        let ca = self.load_or_init_pki_ca(tenant)?;
        let ttl = req
            .ttl_secs
            .unwrap_or(DEFAULT_PKI_TTL_SECS)
            .clamp(60, 30 * 86_400);
        let now = now_secs();
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let serial = now_ms().max(1);
        let node_id = sanitize_node_id(&req.common_name);
        let leaf = ca.sign_leaf(&LeafCertSpec {
            serial,
            role: PeerRole::CliAdmin,
            node_id: &node_id,
            dns_names: &req.san_dns,
            ip_addrs: &[],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: ttl,
            now_unix_secs: now,
        })?;
        self.audit.ok(
            tenant,
            caller.principal.arn(),
            pki_act::ISSUE_CERTIFICATE,
            &role_arn,
        )?;
        Ok(IssueCertResponse {
            certificate_pem: leaf.cert_pem,
            ca_chain_pem: ca.cert_pem().to_owned(),
            private_key_pem: kp.key_pem.to_string(),
            serial_number: format!("{serial:016x}"),
            expires_at_secs: now.saturating_add(ttl),
        })
    }

    pub fn sign_ssh_key(
        &self,
        role: &str,
        req: &SignSshRequest,
        caller: &VerifiedCaller,
    ) -> Result<SignSshResponse> {
        let tenant = caller.principal.namespace();
        let role_arn = format!(
            "arn:gamja:ssh:{}:{}:role/{role}",
            self.region, caller.account_id
        );
        self.authz
            .authorize_caller(caller, ssh_act::SIGN_KEY, &role_arn, &BTreeMap::new())?;
        if req.valid_principals.is_empty() {
            return Err(Error::InvalidArgument("valid_principals required".into()));
        }
        let user_pub = parse_ssh_ed25519_pubkey(&req.public_key)?;
        let (ca_sk, ca_pub_blob) = self.load_or_init_ssh_ca(tenant)?;
        let mut nonce = [0u8; 32];
        getrandom::fill(&mut nonce).map_err(|_| Error::backend_message("CSPRNG failure"))?;
        let serial = now_ms();
        let now = now_secs();
        let ttl = req
            .ttl_secs
            .unwrap_or(DEFAULT_SSH_TTL_SECS)
            .clamp(60, 7 * 86_400);
        let valid_after = now.saturating_sub(60);
        let valid_before = now.saturating_add(ttl);
        let cert_type: u32 = if req.cert_type == "host" { 2 } else { 1 };

        let mut buf = Vec::with_capacity(512);
        write_ssh_str(&mut buf, b"ssh-ed25519-cert-v01@openssh.com");
        write_ssh_str(&mut buf, &nonce);
        write_ssh_str(&mut buf, &user_pub);
        buf.extend_from_slice(&serial.to_be_bytes());
        buf.extend_from_slice(&cert_type.to_be_bytes());
        write_ssh_str(&mut buf, req.key_id.as_bytes());
        let mut principals = Vec::new();
        for p in &req.valid_principals {
            write_ssh_str(&mut principals, p.as_bytes());
        }
        write_ssh_str(&mut buf, &principals);
        buf.extend_from_slice(&valid_after.to_be_bytes());
        buf.extend_from_slice(&valid_before.to_be_bytes());
        write_ssh_str(&mut buf, b""); // critical options
        write_ssh_str(&mut buf, b""); // extensions
        write_ssh_str(&mut buf, b""); // reserved
        write_ssh_str(&mut buf, &ca_pub_blob);

        let sig = ca_sk.sign(&buf);
        let mut sig_blob = Vec::with_capacity(80);
        write_ssh_str(&mut sig_blob, b"ssh-ed25519");
        write_ssh_str(&mut sig_blob, &sig.to_bytes());
        write_ssh_str(&mut buf, &sig_blob);

        self.audit
            .ok(tenant, caller.principal.arn(), ssh_act::SIGN_KEY, &role_arn)?;
        Ok(SignSshResponse {
            signed_key: format!("ssh-ed25519-cert-v01@openssh.com {}", STANDARD.encode(&buf)),
            serial,
            valid_after,
            valid_before,
            ca_public_key: format!("ssh-ed25519 {}", STANDARD.encode(&ca_pub_blob)),
        })
    }

    fn load_or_init_pki_ca(&self, tenant: &str) -> Result<CaAuthority> {
        let pk = format!("{PK_PKI_CA}{tenant}");
        let dek = self.keys.tenant_dek(SYSTEM_TENANT)?;
        let aad = format!("pki-ca\0{tenant}");
        let cluster_id = sanitize_cluster_id(tenant);
        if let Some(rec) =
            self.store
                .get_json::<StoredPkiCa>(self.store.ids.vault_secrets, &pk, SK_META)?
        {
            let env = STANDARD
                .decode(&rec.key_pkcs8_sealed_b64)
                .map_err(|_| Error::corruption("corrupt PKI CA key base64"))?;
            let key_der = open_aead(&dek, aad.as_bytes(), &env)?;
            return CaAuthority::from_parts(cluster_id, &rec.cert_pem, &key_der);
        }
        let (material, ca) = CaAuthority::generate(&cluster_id, now_secs())?;
        let sealed = seal_aead(&dek, aad.as_bytes(), &material.key_pkcs8_der, 1)?;
        let rec = StoredPkiCa {
            cert_pem: material.cert_pem,
            key_pkcs8_sealed_b64: STANDARD.encode(&sealed),
        };
        self.store
            .put_json(self.store.ids.vault_secrets, &pk, SK_META, &rec, |_| {})?;
        Ok(ca)
    }

    fn load_or_init_ssh_ca(&self, tenant: &str) -> Result<(SigningKey, Vec<u8>)> {
        let pk = format!("{PK_SSH_CA}{tenant}");
        let dek = self.keys.tenant_dek(SYSTEM_TENANT)?;
        let aad = format!("ssh-ca\0{tenant}");
        if let Some(rec) =
            self.store
                .get_json::<StoredSshCa>(self.store.ids.vault_secrets, &pk, SK_META)?
        {
            let env = STANDARD
                .decode(&rec.signing_seed_sealed_b64)
                .map_err(|_| Error::corruption("corrupt SSH CA seed base64"))?;
            let seed = open_aead(&dek, aad.as_bytes(), &env)?;
            let arr: [u8; 32] = seed
                .as_slice()
                .try_into()
                .map_err(|_| Error::corruption("corrupt SSH CA seed length"))?;
            let blob = STANDARD
                .decode(&rec.public_key_blob_b64)
                .map_err(|_| Error::corruption("corrupt SSH CA pub base64"))?;
            return Ok((SigningKey::from_bytes(&arr), blob));
        }
        let seed: Zeroizing<[u8; 32]> = csprng_bytes::<32>()?;
        let sk = SigningKey::from_bytes(&seed);
        let mut blob = Vec::with_capacity(64);
        write_ssh_str(&mut blob, b"ssh-ed25519");
        write_ssh_str(&mut blob, sk.verifying_key().as_bytes());
        let sealed = seal_aead(&dek, aad.as_bytes(), seed.as_ref(), 1)?;
        let rec = StoredSshCa {
            signing_seed_sealed_b64: STANDARD.encode(&sealed),
            public_key_blob_b64: STANDARD.encode(&blob),
        };
        self.store
            .put_json(self.store.ids.vault_secrets, &pk, SK_META, &rec, |_| {})?;
        Ok((sk, blob))
    }
}

fn parse_ssh_ed25519_pubkey(raw: &str) -> Result<[u8; 32]> {
    let mut parts = raw.split_whitespace();
    let kind = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument("empty SSH key".into()))?;
    let b64 = parts
        .next()
        .ok_or_else(|| Error::InvalidArgument("missing SSH key body".into()))?;
    if kind != "ssh-ed25519" {
        return Err(Error::InvalidArgument(
            "only ssh-ed25519 keys supported".into(),
        ));
    }
    let blob = STANDARD
        .decode(b64)
        .map_err(|_| Error::InvalidArgument("invalid SSH pubkey base64".into()))?;
    if blob.len() < 4 + 11 + 4 + 32 {
        return Err(Error::InvalidArgument("truncated SSH pubkey blob".into()));
    }
    let alg_len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let key_off = 4 + alg_len;
    if blob.get(4..key_off) != Some(b"ssh-ed25519") || blob.len() < key_off + 4 {
        return Err(Error::InvalidArgument("malformed ssh-ed25519 blob".into()));
    }
    let pk_len = u32::from_be_bytes([
        blob[key_off],
        blob[key_off + 1],
        blob[key_off + 2],
        blob[key_off + 3],
    ]) as usize;
    let pk_start = key_off + 4;
    if pk_len != 32 || blob.len() != pk_start + 32 {
        return Err(Error::InvalidArgument(
            "invalid Ed25519 pubkey length".into(),
        ));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&blob[pk_start..pk_start + 32]);
    Ok(arr)
}

fn write_ssh_str(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn sanitize_cluster_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "gamja-vault".to_owned()
    } else {
        trimmed.chars().take(48).collect()
    }
}

fn sanitize_node_id(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(['-', '.']);
    if trimmed.is_empty() {
        "leaf".to_owned()
    } else {
        trimmed.chars().take(63).collect()
    }
}
