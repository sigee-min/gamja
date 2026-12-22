//! State directory, `.env` (`0600`), bootstrap credentials, ownership tracking, `.gitignore`,
//! Compose-compatible dotenv resolution, and secret redaction for `gamja up` / `down` / `status`.

mod dotenv;
mod owned_files;

pub use dotenv::EnvFile;
pub(crate) use owned_files::{
    OWNER_OVERRIDE_FILE_NAME, StagedWritePhase, discard_staged_file, owned_override_path,
    publish_owner_override, replace_staged_file, validate_owner_override_path,
};
pub use owned_files::{StagingJournal, purge_state_dir};

use super::{
    direct_tls::reconcile_direct_tls_material,
    spec::{OptionalService, ServiceSpec, StackProfile},
};
use contracts::validation::MAX_CONFIG_BYTES;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    fs::{self, File, OpenOptions, TryLockError},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) const ENV_FILE_NAME: &str = ".env";
pub(crate) const STATE_FILE_NAME: &str = "state.json";
pub(crate) const SECRETS_DIR_NAME: &str = "secrets";
const ADMIN_PASSWORD_FILE_NAME: &str = "admin-password";
const GITIGNORE_FILE_NAME: &str = ".gitignore";

pub(crate) const ENV_FILE_MODE: u32 = 0o600;
const ADMIN_PASSWORD_MODE: u32 = 0o444;
const GITIGNORE_MODE: u32 = 0o644;

/// Non-secret metadata persisted at `<state-dir>/state.json` (`0600`) so subsequent
/// `gamja up`, `gamja status`, and `gamja down` runs target and verify ownership of the exact
/// same Compose stack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackState {
    pub owner_id: String,
    pub profile: StackProfile,
    pub with: Vec<OptionalService>,
    pub compose_dir: PathBuf,
    pub project: String,
    /// Relative paths inside `<state-dir>` generated and owned by bootstrap (eligible for `--purge`).
    pub owned_files: BTreeSet<String>,
    /// Reserved leaf files whose initial publication may have been interrupted.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub pending_direct_tls_files: BTreeSet<String>,
    /// Recorded effective `GAMJA_NODE_ID` per Compose workload service so later invocations
    /// carry forward enrolled identities even when original interpolation inputs change.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub node_ids: BTreeMap<String, String>,
    /// SHA-256 hex digest of the first `compose.owner.yaml` reserved for create-only publication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_owner_override_sha256: Option<String>,
    /// Exclusive per-run staging directory and ownership nonce for in-flight bootstrap writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staging: Option<StagingJournal>,
}

impl StackState {
    pub fn load(state_dir: &Path) -> Result<Option<Self>> {
        let path = state_dir.join(STATE_FILE_NAME);
        let raw = match model::fs::read_text(&path, MAX_CONFIG_BYTES) {
            Ok(raw) => raw,
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| Error::invalid_input("invalid local stack state.json", e))?;
        if parsed.owner_id.trim().is_empty() {
            return Err(Error::InvalidArgument(
                "invalid local stack state.json: missing owner_id".into(),
            ));
        }
        for (svc, node_id) in &parsed.node_ids {
            if svc.trim().is_empty() || pki::validate_node_id(node_id).is_err() {
                return Err(Error::InvalidArgument(
                    format!("invalid local stack state.json: invalid recorded node_id for `{svc}`")
                        .into(),
                ));
            }
        }
        Ok(Some(parsed))
    }

    pub fn save(&self, state_dir: &Path) -> Result<()> {
        ensure_private_dir(state_dir)?;
        let encoded = serde_json::to_string_pretty(self).map_err(Error::backend)?;
        model::fs::atomic_write(
            &state_dir.join(STATE_FILE_NAME),
            encoded.as_bytes(),
            Some(ENV_FILE_MODE),
        )
    }
}

/// Generate a fresh 128-bit lowercase hex bootstrap ownership ID.
pub(crate) fn generate_owner_id() -> Result<String> {
    let raw = generate_secret_hex_32()?;
    Ok(raw[..32].to_owned())
}

/// Resolve the default state directory when `--dir` is not supplied.
pub fn default_state_dir() -> PathBuf {
    if let Ok(explicit) = env::var("GAMJA_UP_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(xdg) = env::var("XDG_STATE_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("gamja/up");
        }
    }
    if let Ok(home) = env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".local/state/gamja/up");
        }
    }
    PathBuf::from(".gamja/up")
}

/// Return true if `<state-dir>` already holds a local stack `.env` or `state.json`.
pub fn has_local_state_dir(state_dir: &Path) -> bool {
    state_dir.join(STATE_FILE_NAME).is_file() || state_dir.join(ENV_FILE_NAME).is_file()
}

/// Prepared state-directory materials returned by [`prepare_state_env`].
pub struct PreparedStateEnv {
    pub env_file: EnvFile,
    pub env_path: PathBuf,
    pub admin_pw_path: PathBuf,
}

/// Ensure `<state-dir>`, `secrets/admin-password`, `.env` (`0600`), direct TLS (when
/// `--profile direct`), and `.gitignore` (when inside a git work tree) are initialized.
///
/// Validates `.env` syntax, effective `GAMJA_NODE_ID` values, and any existing direct-mode
/// certificate tree before mutating `.env` or creating credentials on disk. Reuses existing
/// `.env` and `secrets/admin-password` verbatim on later runs, and tracks strictly which files
/// were generated by bootstrap.
pub fn prepare_state_env(
    state_dir: &Path,
    stack: &mut StackState,
    workloads: &[ServiceSpec],
    effective_node_ids: &BTreeMap<String, String>,
) -> Result<PreparedStateEnv> {
    let env_path = state_dir.join(ENV_FILE_NAME);

    let (mut env_file, mut dirty, env_created_by_bootstrap) = match EnvFile::load(&env_path)? {
        Some(existing) => (existing, false, false),
        None => {
            let example_path = stack.compose_dir.join(".env.example");
            let template = match model::fs::read_text(&example_path, MAX_CONFIG_BYTES) {
                Ok(raw) => EnvFile::parse(&raw),
                Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                    EnvFile::default()
                }
                Err(err) => return Err(err),
            };
            (template, true, true)
        }
    };

    env_file.resolve_all()?;
    discard_staged_file(state_dir, stack)?;
    let managed_direct_tls = if stack.profile == StackProfile::Direct {
        Some(reconcile_direct_tls_material(
            state_dir,
            stack,
            &env_file,
            workloads,
            effective_node_ids,
        )?)
    } else {
        None
    };

    ensure_private_dir(state_dir)?;
    let (admin_pw_path, pw_created_by_bootstrap) = ensure_admin_password(state_dir)?;
    if pw_created_by_bootstrap {
        stack
            .owned_files
            .insert(format!("{SECRETS_DIR_NAME}/{ADMIN_PASSWORD_FILE_NAME}"));
    }

    if env_file
        .get("GAMJA_BOOTSTRAP_PASSWORD_FILE")
        .as_deref()
        .is_none_or(|v| v.is_empty() || v == "./secrets/admin-password")
    {
        dirty |= env_file.set(
            "GAMJA_BOOTSTRAP_PASSWORD_FILE",
            &admin_pw_path.to_string_lossy(),
        );
    }

    if stack.with.contains(&OptionalService::IdVault)
        && env_file
            .get("GAMJA_ID_VAULT_UNSEAL_KEY")
            .as_deref()
            .is_none_or(str::is_empty)
    {
        let key = generate_secret_hex_32()?;
        dirty |= env_file.set("GAMJA_ID_VAULT_UNSEAL_KEY", &key);
    }

    if let Some(tls_dir) = managed_direct_tls
        && env_file
            .get("GAMJA_DIRECT_TLS_DIR")
            .as_deref()
            .is_none_or(|v| v.is_empty() || v == "./secrets/direct-tls")
    {
        let abs_tls_dir = absolutize_path(&tls_dir);
        dirty |= env_file.set("GAMJA_DIRECT_TLS_DIR", &abs_tls_dir.to_string_lossy());
    }

    if dirty || !env_path.is_file() {
        env_file.write_atomic(&env_path)?;
        if env_created_by_bootstrap {
            stack.owned_files.insert(ENV_FILE_NAME.to_owned());
        }
    } else {
        enforce_mode(&env_path, ENV_FILE_MODE)?;
    }

    ensure_gitignore_if_in_git_repo(state_dir)?;

    let resolved_pw_path =
        resolve_admin_password_path(&env_file, &stack.compose_dir, &admin_pw_path);

    Ok(PreparedStateEnv {
        env_file,
        env_path,
        admin_pw_path: resolved_pw_path,
    })
}

/// Acquire an exclusive non-blocking lock for `state_dir` so concurrent `up`/`down`/`status`
/// invocations targeting the same state directory (including different `--project` names racing
/// to claim an empty directory) serialize cleanly.
///
/// Canonical lock order: `lock_state_dir` MUST be acquired before `ComposeRunner::lock_project`.
pub(crate) fn lock_state_dir(state_dir: &Path) -> Result<File> {
    let canonical = canonicalize_best_effort(state_dir);
    let key = model::hex::encode(&model::crypto::sha256(
        canonical.to_string_lossy().as_bytes(),
    ));
    #[cfg(unix)]
    let lock_root = PathBuf::from("/tmp");
    #[cfg(not(unix))]
    let lock_root = env::temp_dir();
    let path = lock_root.join(format!("gamja-state-{key}.lock"));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(Error::Conflict(
            format!(
                "another Gamja lifecycle operation is in progress for state directory `{}`",
                canonical.display()
            )
            .into(),
        )),
        Err(TryLockError::Error(err)) => Err(err.into()),
    }
}

pub(crate) fn compose_env_path(state_dir: &Path, compose_dir: &Path) -> Result<PathBuf> {
    let env = state_dir.join(ENV_FILE_NAME);
    if env.try_exists()? {
        return Ok(env);
    }
    let template = compose_dir.join(".env.example");
    if template.try_exists()? {
        return Ok(template);
    }
    Ok(empty_env_file_path())
}

fn empty_env_file_path() -> PathBuf {
    #[cfg(unix)]
    return PathBuf::from("/dev/null");
    #[cfg(not(unix))]
    return PathBuf::from(r"\\.\NUL");
}

/// Resolve `GAMJA_BOOTSTRAP_PASSWORD_FILE` consistently with Docker Compose (relative paths are
/// resolved against `compose_dir`).
pub fn resolve_admin_password_path(
    env_file: &EnvFile,
    compose_dir: &Path,
    default_pw_path: &Path,
) -> PathBuf {
    match env_file
        .get("GAMJA_BOOTSTRAP_PASSWORD_FILE")
        .filter(|v| !v.is_empty())
    {
        Some(raw) => {
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                p
            } else {
                compose_dir.join(p)
            }
        }
        None => default_pw_path.to_path_buf(),
    }
}

/// Redact any `gjt1.<...>` join tokens and any PEM private key blocks so secrets never leak to
/// stdout, stderr, or surfaced error messages.
pub fn redact_sensitive_output(input: &str) -> String {
    let without_tokens = redact_join_tokens(input);
    redact_pem_private_keys(&without_tokens)
}

/// Redact any `gjt1.<...>` join token occurrences so secrets never leak to stdout/stderr/logs.
pub fn redact_join_tokens(input: &str) -> String {
    const PREFIX: &str = "gjt1.";
    if !input.contains(PREFIX) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(PREFIX) {
        out.push_str(&rest[..idx]);
        out.push_str("<redacted-join-token>");
        let after = &rest[idx + PREFIX.len()..];
        let token_len = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            .count();
        rest = &after[token_len..];
    }
    out.push_str(rest);
    out
}

fn redact_pem_private_keys(input: &str) -> String {
    const BEGIN_MARKER: &str = "-----BEGIN ";
    const KEY_SUFFIX: &str = "PRIVATE KEY-----";
    if !input.contains(KEY_SUFFIX) {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(begin_idx) = rest.find(BEGIN_MARKER) {
        let after_begin = &rest[begin_idx..];
        let Some(header_end_rel) = after_begin.find('\n').or(Some(after_begin.len())) else {
            break;
        };
        let header_line = &after_begin[..header_end_rel];
        if !header_line.contains(KEY_SUFFIX) {
            let advance = begin_idx + BEGIN_MARKER.len();
            out.push_str(&rest[..advance]);
            rest = &rest[advance..];
            continue;
        }
        out.push_str(&rest[..begin_idx]);
        out.push_str("<redacted-private-key>");
        let search_after = &after_begin[header_end_rel..];
        if let Some(end_idx) = search_after.find("-----END ")
            && let Some(end_suffix_rel) = search_after[end_idx..].find(KEY_SUFFIX)
        {
            rest = &search_after[end_idx + end_suffix_rel + KEY_SUFFIX.len()..];
        } else {
            // Unterminated private key block: redact the entire remainder fail-closed.
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Return true if `dir` sits inside a Git work tree (an ancestor contains a `.git` entry).
pub fn is_inside_git_work_tree(dir: &Path) -> bool {
    let start = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    start.ancestors().any(|anc| anc.join(".git").exists())
}

fn ensure_gitignore_if_in_git_repo(state_dir: &Path) -> Result<()> {
    if !is_inside_git_work_tree(state_dir) {
        return Ok(());
    }
    let path = state_dir.join(GITIGNORE_FILE_NAME);
    let existing = match model::fs::read_text(&path, MAX_CONFIG_BYTES) {
        Ok(raw) => raw,
        Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };
    let present: BTreeSet<&str> = existing.lines().map(str::trim).collect();
    let required = [".env", "secrets/"];
    let missing: Vec<&str> = required
        .into_iter()
        .filter(|entry| {
            !present.contains(*entry) && !present.contains(format!("/{entry}").as_str())
        })
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut updated = existing;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    for entry in missing {
        updated.push_str(entry);
        updated.push('\n');
    }
    model::fs::atomic_write(&path, updated.as_bytes(), Some(GITIGNORE_MODE))
}

fn ensure_admin_password(state_dir: &Path) -> Result<(PathBuf, bool)> {
    let secrets_dir = state_dir.join(SECRETS_DIR_NAME);
    ensure_private_dir(&secrets_dir)?;
    let pw_path = secrets_dir.join(ADMIN_PASSWORD_FILE_NAME);
    let existed = fs::symlink_metadata(&pw_path).is_ok();
    if !existed {
        let password = generate_secret_hex_32()?;
        model::fs::atomic_write(&pw_path, password.as_bytes(), Some(ADMIN_PASSWORD_MODE))?;
        return Ok((pw_path, true));
    }
    Ok((pw_path, false))
}

/// Generate 32 bytes (256 bits) of OS CSPRNG entropy encoded as 64 lowercase hex characters.
fn generate_secret_hex_32() -> Result<Zeroizing<String>> {
    let token = pki::JoinToken::generate([1u8; 32])?;
    let mut raw = Zeroizing::new([0u8; 32]);
    raw[..16].copy_from_slice(&token.token_id);
    raw[16..].copy_from_slice(&token.secret);
    Ok(Zeroizing::new(model::hex::encode(&*raw)))
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    enforce_mode(dir, 0o700)
}

fn enforce_mode(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}

pub(crate) fn absolutize_path(path: &Path) -> PathBuf {
    if let Ok(canon) = path.canonicalize() {
        return canon;
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

/// Canonicalize `path` by resolving the longest existing ancestor and appending normalized
/// remaining components so two equivalent paths to a not-yet-created state directory produce the
/// same lock key.
pub(crate) fn canonicalize_best_effort(path: &Path) -> PathBuf {
    let abs = absolutize_path(path);
    if let Ok(canon) = abs.canonicalize() {
        return canon;
    }
    let mut tail = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        let Some(parent) = cur.parent() else {
            break;
        };
        if parent == cur {
            break;
        }
        cur = parent;
    }
    let mut resolved = cur.canonicalize().unwrap_or_else(|_| cur.to_path_buf());
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    resolved
}

/// Public endpoints and credential file location printed after `gamja up` / `gamja status`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StackEndpoints {
    pub user_console_url: String,
    pub admin_console_url: String,
    pub s3_endpoint: String,
    pub admin_login_user: String,
    pub admin_password_file: PathBuf,
}

/// Derive the printed User Console URL, Admin Console URL, S3 endpoint, and admin password path
/// from `.env` (never reading or exposing the secret password content).
pub fn derive_endpoints(env_file: &EnvFile, admin_password_file: &Path) -> StackEndpoints {
    let resolved = env_file.resolve_all().unwrap_or_default();
    let get = |k: &str| {
        resolved
            .get(k)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    };
    let https_port = get("GAMJA_HTTPS_PORT").unwrap_or("443");
    let s3_endpoint = match get("GAMJA_PUBLIC_ORIGIN") {
        Some(origin) if https_port == "443" || origin_has_explicit_port(origin) => {
            origin.trim_end_matches('/').to_owned()
        }
        _ => format_https_origin(get("GAMJA_PUBLIC_HOST").unwrap_or("localhost"), https_port),
    };
    let admin_origin = match get("GAMJA_ADMIN_ORIGIN") {
        Some(origin) => origin.trim_end_matches('/').to_owned(),
        None => format_https_origin(
            get("GAMJA_ADMIN_HOST").unwrap_or("admin.localhost"),
            get(model::env::EDGE_CONTROL_HTTPS_PORT).unwrap_or("8445"),
        ),
    };
    StackEndpoints {
        user_console_url: format!("{s3_endpoint}/console/"),
        admin_console_url: format!("{admin_origin}/console/"),
        s3_endpoint,
        admin_login_user: "admin".to_owned(),
        admin_password_file: admin_password_file.to_path_buf(),
    }
}

fn format_https_origin(host: &str, port: &str) -> String {
    if port == "443" {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    }
}

fn origin_has_explicit_port(origin: &str) -> bool {
    origin
        .parse::<http::Uri>()
        .is_ok_and(|uri| uri.port_u16().is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dotenv_and_endpoints_contract() {
        let mut ef = EnvFile::parse("# c\nA=1\nexport A : \"${A:-x}:${M-y}\" # q\nB='z#1'\n");
        let r = ef.resolve_all().unwrap();
        assert_eq!((r["A"].as_str(), r["B"].as_str()), ("1:y", "z#1"));
        assert!(ef.set("A", "2") && !ef.set("A", "2") && ef.set("C", "3"));
        assert_eq!(ef.render(), "# c\nA=1\nA=2\nB='z#1'\nC=3\n");
        let err = |s| EnvFile::parse(s).resolve_all().unwrap_err().to_string();
        assert!(err("A=1\n =x").ends_with("line 2: empty variable name"));
        for bad in ["A='u", "A=\"u", "A='x' y", "A=\"x\\", "A=$(x)", "A=`x`"] {
            assert!(err(bad).contains("line 1:"));
        }
        let d = ("https://localhost", "https://admin.localhost:8445");
        let a = "GAMJA_PUBLIC_HOST=[::1]\nGAMJA_HTTPS_PORT=8443\nGAMJA_PUBLIC_ORIGIN=https://o/\nGAMJA_ADMIN_ORIGIN=https://a///";
        let b = "GAMJA_HTTPS_PORT=8443\nGAMJA_PUBLIC_ORIGIN=https://o:9/\nGAMJA_ADMIN_HOST=[::1]\nGAMJA_EDGE_CONTROL_HTTPS_PORT=443";
        for (raw, s3, adm) in [
            ("BAD='u", d.0, d.1),
            ("GAMJA_PUBLIC_HOST=\nGAMJA_ADMIN_ORIGIN=", d.0, d.1),
            (a, "https://[::1]:8443", "https://a"),
            (b, "https://o:9", "https://[::1]"),
            (
                "GAMJA_PUBLIC_HOST=[::1]\nGAMJA_HTTPS_PORT=8443\nGAMJA_PUBLIC_ORIGIN=https://[::1]/",
                "https://[::1]:8443",
                d.1,
            ),
            (
                "GAMJA_PUBLIC_HOST=[::1]\nGAMJA_HTTPS_PORT=8443\nGAMJA_PUBLIC_ORIGIN=https://[::1]:443/",
                "https://[::1]:443",
                d.1,
            ),
            (
                "GAMJA_PUBLIC_HOST=[::1]\nGAMJA_HTTPS_PORT=8443\nGAMJA_PUBLIC_ORIGIN=https://[::1]:9/",
                "https://[::1]:9",
                d.1,
            ),
            (
                "GAMJA_PUBLIC_HOST=[::1]\nGAMJA_PUBLIC_ORIGIN=https://[::1]/",
                "https://[::1]",
                d.1,
            ),
            (
                "GAMJA_PUBLIC_HOST=127.0.0.1\nGAMJA_HTTPS_PORT=8443\nGAMJA_PUBLIC_ORIGIN=https://127.0.0.1/",
                "https://127.0.0.1:8443",
                d.1,
            ),
            (
                "GAMJA_PUBLIC_HOST=127.0.0.1\nGAMJA_HTTPS_PORT=8443\nGAMJA_PUBLIC_ORIGIN=https://127.0.0.1:443/",
                "https://127.0.0.1:443",
                d.1,
            ),
            ("GAMJA_PUBLIC_ORIGIN=https://o/", "https://o", d.1),
        ] {
            let ep = derive_endpoints(&EnvFile::parse(raw), Path::new("/p"));
            assert_eq!(ep.s3_endpoint, s3);
            assert_eq!(ep.user_console_url, format!("{s3}/console/"));
            assert_eq!(ep.admin_console_url, format!("{adm}/console/"));
        }
    }
}
