//! Crash-safe generational persistence for enrolled/renewed mTLS PKI material.
//!
//! On-disk layout inside `pki_dir` (single canonical format):
//!
//! ```text
//! gen-<20-digit generation>/{ca.crt, tls.crt, tls.key}   complete, fsynced triplet
//! current -> gen-<generation>                            the one atomic commit point
//! {ca.crt, tls.crt, tls.key} -> current/<name>           stable path aliases for readers
//! ```
//!
//! A triplet is written and synced into a fresh generation directory first and the root aliases
//! are linked through `current`; the `current` symlink is then replaced with one `rename(2)`, so
//! a crash at any point leaves either the previous or the new triplet committed for both
//! `load_committed_pki` and root-path readers — never a CA/cert/key set mixed across generations.
//! Loading resolves `current` once, reads the triplet from that single generation, and verifies
//! that the certificate and private key form a usable mTLS identity. An absent, uncommitted, or
//! unusable generation is reported as "no persisted PKI" so bootstrap re-enrolls instead of
//! wedging on mismatched material.

use crate::control::read_file;
use contracts::validation::MAX_PEM_BYTES;
use model::{
    Error, Result,
    fs::{atomic_rename, atomic_write, ensure_dir, sync_dir},
};
use pki::{cert_not_after_unix_secs, parse_cert_chain};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

const CURRENT: &str = "current";
const CURRENT_NEXT: &str = "current.next";
const GENERATION_PREFIX: &str = "gen-";
const GENERATION_DIGITS: usize = 20;
const CA_FILE: &str = "ca.crt";
const CERT_FILE: &str = "tls.crt";
const KEY_FILE: &str = "tls.key";
const ALIASES: [&str; 3] = [CA_FILE, CERT_FILE, KEY_FILE];

/// Loaded or enrolled mTLS PKI material held in memory and persisted on disk.
#[derive(Clone)]
pub struct PkiMaterial {
    pub pki_dir: PathBuf,
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
    pub expires_at_secs: u64,
}

impl std::fmt::Debug for PkiMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkiMaterial")
            .field("pki_dir", &self.pki_dir)
            .field("expires_at_secs", &self.expires_at_secs)
            .finish_non_exhaustive()
    }
}

/// Durable persistence boundaries of one PKI generation commit, in execution order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PersistStep {
    CaWritten,
    CertWritten,
    KeyWritten,
    GenerationSynced,
    AliasesLinked,
    Switched,
}

/// Persist `ca.crt`, `tls.crt`, and `tls.key` (`0600` on Unix) into `pki_dir` as one complete,
/// fsynced generation, then atomically switch the active generation to it.
pub fn write_pki_files_atomic(
    pki_dir: &Path,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<()> {
    persist_generation(pki_dir, ca_pem, cert_pem, key_pem, &mut |_| Ok(()))
}

/// [`write_pki_files_atomic`] with a hook invoked after each durable boundary; a hook error
/// aborts the commit at that boundary exactly like a process crash would.
pub(super) fn persist_generation(
    pki_dir: &Path,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
    at: &mut dyn FnMut(PersistStep) -> Result<()>,
) -> Result<()> {
    ensure_dir(pki_dir, "pki directory path is not a directory")?;
    let previous = active_generation(pki_dir)?;
    sweep_uncommitted(pki_dir, previous)?;
    let next = previous
        .map_or(Some(1), |g| g.checked_add(1))
        .ok_or(Error::InvalidArgument(
            "pki generation counter exhausted".into(),
        ))?;
    let gen_name = generation_name(next);
    let gen_dir = pki_dir.join(&gen_name);
    ensure_dir(&gen_dir, "pki generation path is not a directory")?;
    atomic_write(&gen_dir.join(CA_FILE), ca_pem, Some(0o644))?;
    at(PersistStep::CaWritten)?;
    atomic_write(&gen_dir.join(CERT_FILE), cert_pem, Some(0o644))?;
    at(PersistStep::CertWritten)?;
    atomic_write(&gen_dir.join(KEY_FILE), key_pem, Some(0o600))?;
    at(PersistStep::KeyWritten)?;
    sync_dir(&gen_dir)?;
    at(PersistStep::GenerationSynced)?;
    // Root aliases resolve through `current`, so they are linked (replacing any pre-generational
    // flat files) before the commit point: the single `current` rename then switches the
    // generation for `load_committed_pki` and root-path readers at once.
    for alias in ALIASES {
        let target = Path::new(CURRENT).join(alias);
        if std::fs::read_link(pki_dir.join(alias)).ok().as_deref() != Some(target.as_path()) {
            replace_symlink(pki_dir, alias, &format!("{alias}.next"), &target)?;
        }
    }
    at(PersistStep::AliasesLinked)?;
    replace_symlink(pki_dir, CURRENT, CURRENT_NEXT, Path::new(&gen_name))?;
    at(PersistStep::Switched)?;
    sweep_uncommitted(pki_dir, Some(next))
}

/// Load the committed PKI generation, or `None` when nothing usable is committed: no `current`
/// pointer, a dangling/foreign pointer, a missing triplet member, or a cert/key pair that cannot
/// form an mTLS identity. Read errors other than absence fail closed.
pub fn load_committed_pki(pki_dir: &Path) -> Result<Option<PkiMaterial>> {
    let Some(generation) = active_generation(pki_dir)? else {
        return Ok(None);
    };
    let gen_dir = pki_dir.join(generation_name(generation));
    let paths = ALIASES.map(|name| gen_dir.join(name));
    if !paths.iter().all(|p| p.is_file()) {
        return Ok(None);
    }
    let [ca_path, cert_path, key_path] = paths;
    let ca_pem = read_file(&ca_path, MAX_PEM_BYTES)?.to_vec();
    let cert_pem = read_file(&cert_path, MAX_PEM_BYTES)?.to_vec();
    let key_pem = read_file(&key_path, MAX_PEM_BYTES)?;
    let Ok(certs) = parse_cert_chain(&cert_pem) else {
        return Ok(None);
    };
    let Some(leaf) = certs.first() else {
        return Ok(None);
    };
    let Ok(expires_at_secs) = cert_not_after_unix_secs(leaf.as_ref()) else {
        return Ok(None);
    };
    if pki::tls::client(&ca_pem, &cert_pem, &key_pem).is_err() {
        return Ok(None);
    }
    Ok(Some(PkiMaterial {
        pki_dir: pki_dir.to_path_buf(),
        ca_pem,
        cert_pem,
        key_pem,
        expires_at_secs,
    }))
}

/// Path of the committed generation's CA certificate, when a generation is committed.
pub(super) fn committed_ca_path(pki_dir: &Path) -> Result<Option<PathBuf>> {
    Ok(active_generation(pki_dir)?
        .map(|g| pki_dir.join(generation_name(g)).join(CA_FILE))
        .filter(|p| p.is_file()))
}

fn generation_name(generation: u64) -> String {
    format!("{GENERATION_PREFIX}{generation:0GENERATION_DIGITS$}")
}

fn parse_generation_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix(GENERATION_PREFIX)?;
    if digits.len() != GENERATION_DIGITS || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|g| *g != 0)
}

/// Resolve the `current` commit pointer. Anything other than a symlink to a well-formed
/// generation directory name is not a committed generation.
fn active_generation(pki_dir: &Path) -> Result<Option<u64>> {
    match std::fs::read_link(pki_dir.join(CURRENT)) {
        Ok(target) => Ok(target.to_str().and_then(parse_generation_name)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::InvalidInput) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Remove every generation directory except `keep`, plus stale `*.next` staging links left by
/// an interrupted commit, so at most one generation survives a completed commit.
fn sweep_uncommitted(pki_dir: &Path, keep: Option<u64>) -> Result<()> {
    let mut removed = false;
    for entry in std::fs::read_dir(pki_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(generation) = parse_generation_name(name) {
            if Some(generation) != keep {
                std::fs::remove_dir_all(entry.path())?;
                removed = true;
            }
        } else if name.ends_with(".next") && entry.file_type()?.is_symlink() {
            std::fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        sync_dir(pki_dir)?;
    }
    Ok(())
}

/// Atomically point `pki_dir/link` at `target` by staging `pki_dir/staging` and renaming it.
fn replace_symlink(pki_dir: &Path, link: &str, staging: &str, target: &Path) -> Result<()> {
    let staging = pki_dir.join(staging);
    match std::fs::remove_file(&staging) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    create_symlink(target, &staging)?;
    atomic_rename(&staging, &pki_dir.join(link))
}

#[cfg(unix)]
fn create_symlink(target: &Path, link: &Path) -> Result<()> {
    Ok(std::os::unix::fs::symlink(target, link)?)
}

#[cfg(not(unix))]
fn create_symlink(_target: &Path, _link: &Path) -> Result<()> {
    Err(Error::InvalidArgument(
        "generational PKI persistence requires a Unix filesystem".into(),
    ))
}

#[cfg(test)]
#[path = "pki_files_tests.rs"]
mod tests;
