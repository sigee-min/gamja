//! Direct-mode static mTLS certificate tree validation, ownership tracking, and crash-safe
//! single-CA reconciliation.

use super::{
    bootstrap::{PkiVerification, verify_pki_identity},
    spec::ServiceSpec,
    state::{
        ENV_FILE_MODE, EnvFile, SECRETS_DIR_NAME, StackState, StagedWritePhase,
        discard_staged_file, ensure_private_dir, replace_staged_file,
    },
};
use contracts::{
    controller::PeerRole,
    validation::{MAX_CONFIG_BYTES, MAX_PEM_BYTES},
};
use model::{Error, Result, crypto::ct_eq_32};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, cert_pem_sha256_pin, generate_keypair_and_pop,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) const DIRECT_TLS_DIR_NAME: &str = "direct-tls";
pub(crate) const DIRECT_CA_SEED_FILE_NAME: &str = "direct-ca-seed.json";
/// Mode `0444` so non-root containers (`10001:10001`) can read bind-mounted direct-tls certs.
const DIRECT_TLS_FILE_MODE: u32 = 0o444;

/// Persisted CA signing material for `--profile direct` stored outside `secrets/direct-tls/`
/// (`0600`) so newly enabled `--with` services can be issued under the exact same CA without
/// exposing the CA key to bind-mounted workload containers.
#[derive(Serialize, Deserialize)]
struct DirectCaSeed {
    cluster_id: String,
    cert_pem: String,
    key_pkcs8_hex: String,
    next_serial: u64,
}

impl DirectCaSeed {
    fn load(path: &Path) -> Result<Option<Self>> {
        let raw = match model::fs::read_text(path, MAX_CONFIG_BYTES) {
            Ok(raw) => Zeroizing::new(raw),
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| Error::invalid_input("invalid direct-ca-seed.json", e))?;
        Ok(Some(parsed))
    }

    fn save(&self, path: &Path) -> Result<()> {
        let encoded = Zeroizing::new(serde_json::to_string_pretty(self).map_err(Error::backend)?);
        model::fs::atomic_write(path, encoded.as_bytes(), Some(ENV_FILE_MODE))
    }

    fn authority(&self) -> Result<CaAuthority> {
        let key_der = Zeroizing::new(
            model::hex::decode_vec(&self.key_pkcs8_hex)
                .map_err(|_| Error::InvalidArgument("corrupt direct CA key hex".into()))?,
        );
        // Verify the persisted CA private key cryptographically matches `cert_pem` before
        // signing any leaf certificate.
        pki::tls::verify_cert_matches_pkcs8_key(self.cert_pem.as_bytes(), &key_der).map_err(
            |_| {
                Error::Conflict(
                    "direct-ca-seed.json CA private key does not match its certificate; refusing to issue invalid leaves"
                        .into(),
                )
            },
        )?;
        CaAuthority::from_parts(self.cluster_id.clone(), &self.cert_pem, &key_der)
    }
}

pub(crate) fn reconcile_direct_tls_material(
    state_dir: &Path,
    stack: &mut StackState,
    env_file: &EnvFile,
    workloads: &[ServiceSpec],
    effective_node_ids: &BTreeMap<String, String>,
) -> Result<PathBuf> {
    reconcile_direct_tls_with_hook(
        state_dir,
        stack,
        env_file,
        workloads,
        effective_node_ids,
        &mut |_| Ok(()),
    )
}

pub(crate) fn reconcile_direct_tls_with_hook(
    state_dir: &Path,
    stack: &mut StackState,
    env_file: &EnvFile,
    workloads: &[ServiceSpec],
    effective_node_ids: &BTreeMap<String, String>,
    after_service_leaf: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<PathBuf> {
    reconcile_direct_tls_with_hooks(
        state_dir,
        stack,
        env_file,
        workloads,
        effective_node_ids,
        after_service_leaf,
        &mut |_, _, _| Ok(()),
    )
}

pub(crate) fn reconcile_direct_tls_with_hooks(
    state_dir: &Path,
    stack: &mut StackState,
    env_file: &EnvFile,
    workloads: &[ServiceSpec],
    effective_node_ids: &BTreeMap<String, String>,
    after_service_leaf: &mut dyn FnMut(&str) -> Result<()>,
    leaf_write_hook: &mut dyn FnMut(StagedWritePhase, &Path, &Path) -> Result<()>,
) -> Result<PathBuf> {
    let secrets_dir = state_dir.join(SECRETS_DIR_NAME);
    let managed_root = secrets_dir.join(DIRECT_TLS_DIR_NAME);
    let agent_node_id = effective_node_ids
        .get("gamja-agent")
        .map(String::as_str)
        .unwrap_or("gamja-agent-1");

    // If the user configured a custom external `GAMJA_DIRECT_TLS_DIR`, validate its complete
    // certificate tree read-only under a single CA without mutating or claiming ownership of any
    // user-managed files.
    if let Some(configured) = env_file
        .get("GAMJA_DIRECT_TLS_DIR")
        .filter(|v| !v.is_empty() && v != "./secrets/direct-tls")
    {
        let configured_path = {
            let p = PathBuf::from(&configured);
            if p.is_absolute() {
                p
            } else {
                stack.compose_dir.join(p)
            }
        };
        let norm_configured = configured_path
            .canonicalize()
            .unwrap_or_else(|_| configured_path.clone());
        let norm_managed = managed_root
            .canonicalize()
            .unwrap_or_else(|_| managed_root.clone());
        if norm_configured != norm_managed {
            validate_external_direct_tls_tree(
                &configured_path,
                workloads,
                agent_node_id,
                effective_node_ids,
            )?;
            return Ok(configured_path);
        }
    }

    let ca_seed_path = secrets_dir.join(DIRECT_CA_SEED_FILE_NAME);
    let seed_relative = format!("{SECRETS_DIR_NAME}/{DIRECT_CA_SEED_FILE_NAME}");
    let root_absent = path_absent(&managed_root)?;
    let seed_absent = path_absent(&ca_seed_path)?;
    let fresh = root_absent && seed_absent;

    let root_ca_pin = if fresh || incomplete_pending_leaf(&managed_root, None, stack)? {
        None
    } else {
        Some(validate_direct_leaf_dir(
            &managed_root,
            "direct-tls root (gamja-agent)",
            None,
            PeerRole::Agent,
            agent_node_id,
        )?)
    };

    let mut to_issue = Vec::new();
    if root_ca_pin.is_none() {
        to_issue.push((None, agent_node_id));
    }
    for svc in workloads.iter().filter(|svc| !svc.direct_uses_root_tls) {
        let node_id = effective_node_ids
            .get(svc.service)
            .map(String::as_str)
            .unwrap_or(svc.node_id);
        let leaf_dir = managed_root.join(svc.service);
        if path_absent(&leaf_dir)? || incomplete_pending_leaf(&leaf_dir, Some(svc.service), stack)?
        {
            to_issue.push((Some(svc), node_id));
        } else {
            let pin = root_ca_pin.as_ref().ok_or_else(|| {
                Error::Conflict(
                    "direct TLS service exists before its managed root is complete".into(),
                )
            })?;
            validate_direct_leaf_dir(&leaf_dir, svc.service, Some(pin), svc.role, node_id)?;
        }
    }

    if to_issue.is_empty() {
        finish_leaf_publication(state_dir, stack)?;
        return Ok(managed_root);
    }
    reject_symlink_path(&secrets_dir, "secrets directory")?;
    reject_symlink_path(&managed_root, "direct-tls directory")?;
    reject_symlink_path(&ca_seed_path, "direct CA seed")?;

    let now = model::time::now_secs();
    let (mut seed, ca_auth) = if fresh {
        let (ca_mat, ca_auth) = CaAuthority::generate("gamja-direct-local", now)?;
        let seed = DirectCaSeed {
            cluster_id: ca_mat.cluster_id,
            cert_pem: ca_mat.cert_pem,
            key_pkcs8_hex: model::hex::encode(&ca_mat.key_pkcs8_der),
            next_serial: 2,
        };
        (seed, ca_auth)
    } else {
        let seed = DirectCaSeed::load(&ca_seed_path)?.ok_or_else(|| {
            Error::InvalidArgument(
                format!(
                    "direct-mode TLS directory `{}` has missing certificates and no `{DIRECT_CA_SEED_FILE_NAME}` to sign them under the existing CA",
                    managed_root.display(),
                )
                .into(),
            )
        })?;
        let seed_pin = cert_pem_sha256_pin(seed.cert_pem.as_bytes()).map_err(|_| {
            Error::InvalidArgument("direct-ca-seed.json contains invalid CA certificate PEM".into())
        })?;
        if root_ca_pin.is_some_and(|pin| !ct_eq_32(&seed_pin, &pin)) {
            return Err(Error::Conflict(
                "direct-ca-seed.json CA does not match secrets/direct-tls/ca.crt; refusing to issue mismatched certificates"
                    .into(),
            ));
        }
        let ca_auth = seed.authority()?;
        (seed, ca_auth)
    };

    let start_serial = seed.next_serial;
    seed.next_serial = start_serial
        .checked_add(to_issue.len() as u64)
        .ok_or_else(|| {
            Error::ResourceExhausted("direct CA certificate serial space exhausted".into())
        })?;

    // Reserve ownership and serials durably before publishing any credential
    // file. A retry validates complete leaves and can replace an incomplete triplet only if it was
    // reserved here.
    if fresh {
        stack.owned_files.insert(seed_relative);
    }
    for (service, _) in &to_issue {
        stack
            .pending_direct_tls_files
            .extend(leaf_paths(service.map(|svc| svc.service)));
    }
    stack.save(state_dir)?;
    ensure_private_dir(&secrets_dir)?;
    seed.save(&ca_seed_path)?;
    fs::create_dir_all(&managed_root)?;

    let mut publication = DirectLeafPublication {
        tls_root: &managed_root,
        state_dir,
        stack,
        ca: &ca_auth,
        ca_pem: &seed.cert_pem,
        now,
    };
    for (idx, (service, node_id)) in to_issue.into_iter().enumerate() {
        let serial = start_serial + idx as u64;
        if let Some(svc) = service {
            write_direct_service_leaf(&mut publication, serial, svc, node_id, leaf_write_hook)?;
            after_service_leaf(svc.service)?;
        } else {
            write_direct_agent_root_leaf(&mut publication, serial, node_id, leaf_write_hook)?;
        }
    }
    finish_leaf_publication(state_dir, stack)?;
    Ok(managed_root)
}

fn finish_leaf_publication(state_dir: &Path, stack: &mut StackState) -> Result<()> {
    if stack.staging.is_some() || !stack.pending_direct_tls_files.is_empty() {
        discard_staged_file(state_dir, stack)?;
        stack
            .owned_files
            .append(&mut stack.pending_direct_tls_files);
        stack.save(state_dir)?;
    }
    Ok(())
}

fn path_absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(err) => Err(err.into()),
    }
}

const LEAF_FILES: [&str; 3] = ["ca.crt", "tls.crt", "tls.key"];

fn leaf_paths(service: Option<&str>) -> impl Iterator<Item = String> {
    let root = format!("{SECRETS_DIR_NAME}/{DIRECT_TLS_DIR_NAME}");
    let dir = service.map_or(root.clone(), |svc| format!("{root}/{svc}"));
    LEAF_FILES
        .into_iter()
        .map(move |file| format!("{dir}/{file}"))
}

fn incomplete_pending_leaf(dir: &Path, service: Option<&str>, stack: &StackState) -> Result<bool> {
    if !leaf_paths(service).all(|path| stack.pending_direct_tls_files.contains(&path)) {
        return Ok(false);
    }
    reject_symlink_path(dir, "direct TLS leaf directory")?;
    let mut missing = false;
    for name in LEAF_FILES {
        let path = dir.join(name);
        reject_symlink_path(&path, "direct TLS leaf file")?;
        missing |= path_absent(&path)?;
    }
    Ok(missing)
}

fn reject_symlink_path(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(Error::Conflict(
            format!(
                "refusing to write bootstrap TLS material through symlinked {label} `{}`",
                path.display()
            )
            .into(),
        ));
    }
    Ok(())
}

fn validate_external_direct_tls_tree(
    tls_root: &Path,
    workloads: &[ServiceSpec],
    agent_node_id: &str,
    effective_node_ids: &BTreeMap<String, String>,
) -> Result<()> {
    let root_ca_pin = validate_direct_leaf_dir(
        tls_root,
        "direct-tls root (gamja-agent)",
        None,
        PeerRole::Agent,
        agent_node_id,
    )?;
    for svc in workloads {
        if svc.direct_uses_root_tls {
            continue;
        }
        let node_id = effective_node_ids
            .get(svc.service)
            .map(String::as_str)
            .unwrap_or(svc.node_id);
        validate_direct_leaf_dir(
            &tls_root.join(svc.service),
            svc.service,
            Some(&root_ca_pin),
            svc.role,
            node_id,
        )?;
    }
    Ok(())
}

fn validate_direct_leaf_dir(
    dir: &Path,
    label: &str,
    expected_ca_pin: Option<&[u8; 32]>,
    expected_role: PeerRole,
    expected_node_id: &str,
) -> Result<[u8; 32]> {
    let ca_path = dir.join("ca.crt");
    let cert_path = dir.join("tls.crt");
    let key_path = dir.join("tls.key");
    for path in [&ca_path, &cert_path, &key_path] {
        if !path.is_file() {
            return Err(Error::InvalidArgument(
                format!(
                    "incomplete direct-mode TLS tree for `{label}`: missing `{}`",
                    path.display()
                )
                .into(),
            ));
        }
    }
    let ca_pem = model::fs::read_bounded(&ca_path, MAX_PEM_BYTES)?;
    let cert_pem = model::fs::read_bounded(&cert_path, MAX_PEM_BYTES)?;
    let key_pem = Zeroizing::new(model::fs::read_bounded(&key_path, MAX_PEM_BYTES)?);
    let ca_pin = cert_pem_sha256_pin(&ca_pem).map_err(|_| {
        Error::InvalidArgument(
            format!(
                "invalid CA certificate PEM for direct-mode `{label}` at `{}`",
                ca_path.display()
            )
            .into(),
        )
    })?;
    let target_pin = expected_ca_pin.unwrap_or(&ca_pin);
    match verify_pki_identity(
        &ca_pem,
        &cert_pem,
        &key_pem,
        target_pin,
        expected_role,
        expected_node_id,
    ) {
        PkiVerification::Valid => Ok(ca_pin),
        PkiVerification::Unusable(reason) | PkiVerification::Mismatched(reason) => {
            Err(Error::InvalidArgument(
                format!(
                    "invalid direct-mode TLS material for `{label}` in `{}`: {reason}",
                    dir.display()
                )
                .into(),
            ))
        }
    }
}

struct DirectLeafPublication<'a> {
    tls_root: &'a Path,
    state_dir: &'a Path,
    stack: &'a mut StackState,
    ca: &'a CaAuthority,
    ca_pem: &'a str,
    now: u64,
}

fn write_direct_agent_root_leaf(
    publication: &mut DirectLeafPublication<'_>,
    serial: u64,
    agent_node_id: &str,
    leaf_write_hook: &mut dyn FnMut(StagedWritePhase, &Path, &Path) -> Result<()>,
) -> Result<()> {
    let agent_ips = vec![
        IpAddr::V4(Ipv4Addr::new(172, 30, 95, 10)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    let mut agent_dns = vec!["gamja-agent".to_owned(), "localhost".to_owned()];
    if !agent_dns.iter().any(|d| d == agent_node_id) {
        agent_dns.push(agent_node_id.to_owned());
    }
    if !agent_dns.iter().any(|d| d == "gamja-agent-1") {
        agent_dns.push("gamja-agent-1".to_owned());
    }
    write_direct_leaf(
        publication,
        publication.tls_root,
        &DirectLeafParams {
            serial,
            role: PeerRole::Agent,
            node_id: agent_node_id,
            dns_names: &agent_dns,
            ip_addrs: &agent_ips,
        },
        leaf_write_hook,
    )
}

fn write_direct_service_leaf(
    publication: &mut DirectLeafPublication<'_>,
    serial: u64,
    svc: &ServiceSpec,
    node_id: &str,
    leaf_write_hook: &mut dyn FnMut(StagedWritePhase, &Path, &Path) -> Result<()>,
) -> Result<()> {
    let svc_dir = publication.tls_root.join(svc.service);
    fs::create_dir_all(&svc_dir)?;
    let dns = vec![svc.service.to_owned(), "localhost".to_owned()];
    write_direct_leaf(
        publication,
        &svc_dir,
        &DirectLeafParams {
            serial,
            role: svc.role,
            node_id,
            dns_names: &dns,
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        },
        leaf_write_hook,
    )
}

struct DirectLeafParams<'a> {
    serial: u64,
    role: PeerRole,
    node_id: &'a str,
    dns_names: &'a [String],
    ip_addrs: &'a [IpAddr],
}

fn write_direct_leaf(
    publication: &mut DirectLeafPublication<'_>,
    dir: &Path,
    params: &DirectLeafParams<'_>,
    leaf_write_hook: &mut dyn FnMut(StagedWritePhase, &Path, &Path) -> Result<()>,
) -> Result<()> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let leaf = publication.ca.sign_leaf(&LeafCertSpec {
        serial: params.serial,
        role: params.role,
        node_id: params.node_id,
        dns_names: params.dns_names,
        ip_addrs: params.ip_addrs,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: publication.now,
    })?;
    for (name, bytes) in [
        ("ca.crt", publication.ca_pem.as_bytes()),
        ("tls.crt", leaf.cert_pem.as_bytes()),
        ("tls.key", kp.key_pem.as_bytes()),
    ] {
        let target = dir.join(name);
        replace_staged_file(
            publication.state_dir,
            publication.stack,
            &target,
            bytes,
            DIRECT_TLS_FILE_MODE,
            leaf_write_hook,
        )?;
    }
    Ok(())
}
