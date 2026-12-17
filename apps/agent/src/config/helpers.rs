use contracts::{replication::ReplicaId, validation::MAX_PEM_BYTES};
use model::{ChunkId, Error, Result};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) const MIN_CATCHUP_BYTES: u64 = 64 * 1024;
pub(super) const MAX_CATCHUP_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub(super) const MIN_RPC_TIMEOUT_MS: u64 = 100;
pub(super) const MAX_RPC_TIMEOUT_MS: u64 = 120_000;
pub(super) const DEFAULT_RPC_TIMEOUT_MS: u64 = 5_000;
pub(super) const DEFAULT_PEER_CAPACITY_BYTES: u64 = 100 * 1024 * 1024 * 1024;
const MAX_BACKING_DEVICES: usize = 64;

pub fn parse_hex16(raw: &str) -> Result<[u8; 16]> {
    let out = model::hex::decode_array_exact::<16>(
        raw,
        "16-byte identity must be 32 hexadecimal characters",
    )?;
    if out == [0u8; 16] {
        return Err(Error::InvalidArgument(
            "16-byte identity must be nonzero".into(),
        ));
    }
    Ok(out)
}

pub use model::hex::encode as encode_hex;

pub fn derive_replica_id(pool_id: [u8; 16], node_id: &str) -> ReplicaId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/agent/replica-id/v1");
    hasher.update(&pool_id);
    hasher.update(node_id.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if out == [0u8; 16] {
        out[15] = 1;
    }
    ReplicaId(out)
}

pub(super) fn synthetic_peer_pool_id(replica: ReplicaId) -> String {
    let mut input = [0u8; 39];
    input[..23].copy_from_slice(b"gamja/repl/peer-pool/v1");
    input[23..].copy_from_slice(&replica.0);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&ChunkId::from_bytes(&input).0[..16]);
    if bytes == [0u8; 16] {
        bytes[15] = 1;
    }
    encode_hex(&bytes)
}

pub(super) fn read_pem_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(model::fs::read_bounded(path, MAX_PEM_BYTES).map_err(
        |err| match err {
            Error::ResourceExhausted(_) => {
                Error::InvalidArgument("invalid TLS PEM credential size".into())
            }
            other => other,
        },
    )?);
    if raw.is_empty() {
        return Err(Error::InvalidArgument(
            "invalid TLS PEM credential size".into(),
        ));
    }
    Ok(raw)
}

pub(super) fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

pub(super) fn normalize_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

pub(super) fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

pub(super) fn valid_path(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.as_os_str().len() <= 4096
}

pub(super) fn valid_domain_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(super) fn validate_backing_devices(devices: &[String]) -> Result<()> {
    if devices.len() > MAX_BACKING_DEVICES {
        return Err(Error::InvalidArgument(
            "replication backing_devices exceeds bound".into(),
        ));
    }
    let mut seen = BTreeSet::new();
    for dev in devices {
        if !valid_domain_id(dev) || !seen.insert(dev.as_str()) {
            return Err(Error::InvalidArgument(
                "invalid or duplicate backing device identifier".into(),
            ));
        }
    }
    Ok(())
}

