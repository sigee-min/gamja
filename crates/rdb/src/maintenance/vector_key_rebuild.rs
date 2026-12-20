//! Offline signed-zero vector key inventory, staged rebuild, and isolated verification (#3642).
//!
//! This module implements the five-step maintenance contract as an explicit operator action:
//! 1. Read-only inventory requiring a quiescent, pinned, recoverable source generation & catalog.
//! 2. Raw-bit inspection of vector components (`0x8000_0000`) including composite keys and nested
//!    arrays, bounded old-to-new PK mapping, collision checks, and mixed/ambiguous state rejection.
//! 3. Staged copy into a separate empty destination image, re-encoding PKs/indexes/vector records
//!    from hydrated tuples while preserving payload bits, TOAST ownership, branches, history,
//!    tombstones, rowids, and sequences.
//! 4. Isolated reopen verification under the target encoder (`ordered_vector_f32`) with bijection,
//!    bidirectional index correspondence, uniqueness, FK, vector-index, branch/`AS OF`, and
//!    checksum proofs, emitting a durable integrity-sealed report.
//! 5. Atomic publication of the verified staging image; never modifies the source store in place.

mod catalog_pin;
mod inspect;
mod rebuild;
mod verify;

pub use catalog_pin::CatalogPin;
use inspect::inspect_snapshot_with_mode;
pub use inspect::{
    DEFAULT_MAX_RAW_BYTES, ObjectCounts, ScopeKind, SourceIdentity, value_has_vector_neg_zero,
};
pub use rebuild::{CrashPoint, RebuildConfig, RebuildResult, rebuild_store, rebuild_to_port};
pub use verify::{PublicationStatus, VerifyReport, verify_store};

use contracts::slab::SlabPort;
use model::fs::{read_bounded, sync_dir};
use std::{
    fmt,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};
use volume::{Limits, Store, device::Group};

/// Tool revision embedded in every inventory/verification report.
pub const TOOL_REVISION: &str = concat!("rdb-vector-key-rebuild/", env!("CARGO_PKG_VERSION"));
/// Default upper bound on old-to-new PK mappings buffered per logical relation/version.
pub const DEFAULT_MAX_MAPPINGS_PER_SCOPE: usize = 262_144;
/// Maximum report file size accepted by readers (`4 MiB`).
const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;

/// Deterministic exit codes returned by the offline maintenance API and CLI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Ok = 0,
    MissingInput = 2,
    InvalidInput = 3,
    DuplicateDestination = 4,
    SourceUnsafe = 5,
    StaleInventory = 6,
    CollisionOrAmbiguous = 7,
    MixedState = 8,
    ToastError = 9,
    VerificationFailed = 10,
    DiskExhausted = 11,
    InjectedCrash = 12,
    IoError = 13,
    Internal = 14,
}

impl ExitCode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::MissingInput => "missing_input",
            Self::InvalidInput => "invalid_input",
            Self::DuplicateDestination => "duplicate_destination",
            Self::SourceUnsafe => "source_unsafe",
            Self::StaleInventory => "stale_inventory",
            Self::CollisionOrAmbiguous => "collision_or_ambiguous",
            Self::MixedState => "mixed_state",
            Self::ToastError => "toast_error",
            Self::VerificationFailed => "verification_failed",
            Self::DiskExhausted => "disk_exhausted",
            Self::InjectedCrash => "injected_crash",
            Self::IoError => "io_error",
            Self::Internal => "internal",
        }
    }
}

/// Structured fail-closed error carrying an [`ExitCode`] and diagnostic reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MaintenanceError {
    pub code: ExitCode,
    pub message: String,
}

impl MaintenanceError {
    pub fn new(code: ExitCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for MaintenanceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code.label(), self.message)
    }
}

impl std::error::Error for MaintenanceError {}

/// Encoder expectation when inspecting a store snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InspectionMode {
    /// Legacy source store (default for inventory before rebuild).
    /// Expects zero target-only entries; flags mixed state if legacy and target coexist.
    SourceLegacy,
    /// Certified target store (used after rebuild and during recheck).
    /// Requires zero pending rewrites and zero legacy-only entries.
    CertifiedTarget,
}

/// Pinned source identity captured by read-only inventory and required before rebuild.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourcePin {
    pub source_id: String,
    pub store_id_hex: String,
    pub store_generation: u64,
    pub commit_seq: u64,
    pub main_last_gen: u64,
    pub catalog_epoch: u64,
    pub catalog_fingerprint: String,
    pub source_fingerprint: String,
    pub tool_revision: String,
}

/// Read-only inventory report emitted before any rebuild may proceed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryReport {
    pub pin: SourcePin,
    pub mode: InspectionMode,
    pub counts: ObjectCounts,
    pub branches: Vec<String>,
    pub snapshots: Vec<String>,
    pub replay_boundary_seq: u64,
    pub pending_row_rewrites: u64,
    pub pending_index_rewrites: u64,
    pub pending_vector_rebuilds: u64,
    pub estimated_peak_scratch_bytes: u64,
    pub elapsed_ms: u64,
    pub source_checksum: String,
}

impl InventoryReport {
    /// Returns `true` when the inspected store has zero pending signed-zero rewrites.
    pub fn is_clean_target(&self) -> bool {
        self.pending_row_rewrites == 0
            && self.pending_index_rewrites == 0
            && self.pending_vector_rebuilds == 0
    }

    /// Serialize to a deterministic, human-inspectable key=value report with BLAKE3 seal.
    pub fn format_sealed(&self) -> String {
        let mode = match self.mode {
            InspectionMode::SourceLegacy => "source_legacy",
            InspectionMode::CertifiedTarget => "certified_target",
        };
        let body = format!(
            "kind=inventory\n\
             tool_revision={}\n\
             mode={mode}\n\
             source_id={}\n\
             store_id={}\n\
             store_generation={}\n\
             commit_seq={}\n\
             main_last_gen={}\n\
             catalog_epoch={}\n\
             catalog_fingerprint={}\n\
             source_fingerprint={}\n\
             replay_boundary_seq={}\n\
             branches={}\n\
             snapshots={}\n\
             rows_scanned={}\n\
             rows_to_rewrite={}\n\
             rows_already_target={}\n\
             rows_unchanged={}\n\
             tombstones={}\n\
             history_entries={}\n\
             index_entries_scanned={}\n\
             index_entries_to_rewrite={}\n\
             vector_indexes={}\n\
             vector_records={}\n\
             sequences={}\n\
             toast_rows={}\n\
             pending_row_rewrites={}\n\
             pending_index_rewrites={}\n\
             pending_vector_rebuilds={}\n\
             estimated_peak_scratch_bytes={}\n\
             elapsed_ms={}\n\
             source_checksum={}\n",
            self.pin.tool_revision,
            self.pin.source_id,
            self.pin.store_id_hex,
            self.pin.store_generation,
            self.pin.commit_seq,
            self.pin.main_last_gen,
            self.pin.catalog_epoch,
            self.pin.catalog_fingerprint,
            self.pin.source_fingerprint,
            self.replay_boundary_seq,
            self.branches.join(","),
            self.snapshots.join(","),
            self.counts.rows_scanned,
            self.counts.rows_to_rewrite,
            self.counts.rows_already_target,
            self.counts.rows_unchanged,
            self.counts.tombstones,
            self.counts.history_entries,
            self.counts.index_entries_scanned,
            self.counts.index_entries_to_rewrite,
            self.counts.vector_indexes,
            self.counts.vector_records,
            self.counts.sequences,
            self.counts.toast_rows,
            self.pending_row_rewrites,
            self.pending_index_rewrites,
            self.pending_vector_rebuilds,
            self.estimated_peak_scratch_bytes,
            self.elapsed_ms,
            self.source_checksum,
        );
        seal_report(&body)
    }

    /// Write this inventory report exclusively and durably (never overwrites existing files).
    pub fn write_to_file(&self, path: &Path) -> Result<(), MaintenanceError> {
        write_exclusive_durable(path, self.format_sealed().as_bytes())
    }

    /// Write this inventory report after verifying `path` does not alias any protected input.
    pub fn write_to_file_checked(
        &self,
        path: &Path,
        protected: &[&Path],
    ) -> Result<(), MaintenanceError> {
        ensure_distinct_output(path, protected, "inventory report")?;
        self.write_to_file(path)
    }

    /// Load and verify the BLAKE3 seal of a persisted inventory report, returning its [`SourcePin`].
    pub fn read_source_pin(path: &Path) -> Result<SourcePin, MaintenanceError> {
        let raw = read_verified_report(path)?;
        let get = |key: &str| -> Result<String, MaintenanceError> {
            raw.lines()
                .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
                .map(str::to_owned)
                .ok_or_else(|| {
                    MaintenanceError::new(
                        ExitCode::InvalidInput,
                        format!("inventory report missing field {key}"),
                    )
                })
        };
        let parse_u64 = |key: &str| -> Result<u64, MaintenanceError> {
            get(key)?.parse::<u64>().map_err(|_| {
                MaintenanceError::new(
                    ExitCode::InvalidInput,
                    format!("inventory report invalid u64 for {key}"),
                )
            })
        };
        if get("kind")? != "inventory" {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                "expected inventory report",
            ));
        }
        Ok(SourcePin {
            source_id: get("source_id")?,
            store_id_hex: get("store_id")?,
            store_generation: parse_u64("store_generation")?,
            commit_seq: parse_u64("commit_seq")?,
            main_last_gen: parse_u64("main_last_gen")?,
            catalog_epoch: parse_u64("catalog_epoch")?,
            catalog_fingerprint: get("catalog_fingerprint")?,
            source_fingerprint: get("source_fingerprint")?,
            tool_revision: get("tool_revision")?,
        })
    }
}

pub(super) fn seal_report(body: &str) -> String {
    let digest = blake3::hash(body.as_bytes()).to_hex();
    format!("{body}report_blake3={digest}\n")
}

pub(super) fn read_verified_report(path: &Path) -> Result<String, MaintenanceError> {
    if !path.exists() {
        return Err(MaintenanceError::new(
            ExitCode::MissingInput,
            format!("report file not found: {}", path.display()),
        ));
    }
    let bytes = read_bounded(path, MAX_REPORT_BYTES)
        .map_err(|e| MaintenanceError::new(ExitCode::IoError, format!("read report: {e}")))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| MaintenanceError::new(ExitCode::InvalidInput, "report is not valid UTF-8"))?;
    let marker = "\nreport_blake3=";
    let (body, tail) = text.rsplit_once(marker).ok_or_else(|| {
        MaintenanceError::new(ExitCode::InvalidInput, "report missing blake3 seal")
    })?;
    let body_with_nl = format!("{body}\n");
    let expected = blake3::hash(body_with_nl.as_bytes()).to_hex();
    if tail.trim() != expected.as_str() {
        return Err(MaintenanceError::new(
            ExitCode::InvalidInput,
            "report blake3 seal mismatch",
        ));
    }
    Ok(body_with_nl)
}

pub(super) fn open_store_readonly(path: &Path) -> Result<Store, MaintenanceError> {
    if !path.exists() {
        return Err(MaintenanceError::new(
            ExitCode::MissingInput,
            format!("source store image not found: {}", path.display()),
        ));
    }
    let paths: Vec<PathBuf> = vec![path.to_path_buf()];
    let group = Group::open_without_repair(&paths).map_err(|e| {
        MaintenanceError::new(
            ExitCode::SourceUnsafe,
            format!("open source store read-only ({}): {e}", path.display()),
        )
    })?;
    Store::new(group, Limits::default())
        .map_err(|e| MaintenanceError::new(ExitCode::SourceUnsafe, format!("open store: {e}")))
}

/// Default read-only inventory entry point (Step 1 & Step 2).
/// Never writes to `source_store`.
pub fn inventory_store(
    source_id: &str,
    source_store: &Store,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    mode: InspectionMode,
    max_mappings_per_scope: usize,
) -> Result<InventoryReport, MaintenanceError> {
    let started = Instant::now();
    let snap = source_store.snapshot().map_err(|e| {
        MaintenanceError::new(ExitCode::SourceUnsafe, format!("source snapshot: {e}"))
    })?;
    let plan = inspect_snapshot_with_mode(
        source_id,
        source_store.id(),
        &snap,
        catalog_pin,
        slab,
        mode,
        max_mappings_per_scope,
    )?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(plan_to_inventory_report(plan, mode, elapsed_ms))
}

fn plan_to_inventory_report(
    plan: inspect::InspectionPlan,
    mode: InspectionMode,
    elapsed_ms: u64,
) -> InventoryReport {
    let estimated_peak_scratch_bytes = plan.estimated_peak_scratch_bytes();
    InventoryReport {
        pin: plan.pin,
        mode,
        counts: plan.counts,
        branches: plan.branches,
        snapshots: plan.snapshots,
        replay_boundary_seq: plan.replay_boundary_seq,
        pending_row_rewrites: plan.pending_row_rewrites,
        pending_index_rewrites: plan.pending_index_rewrites,
        pending_vector_rebuilds: plan.pending_vector_rebuilds,
        estimated_peak_scratch_bytes,
        elapsed_ms,
        source_checksum: plan.source_checksum,
    }
}

/// Open a standalone store image read-only and run [`inventory_store`].
pub fn inventory_image(
    source_path: &Path,
    catalog_pin: &CatalogPin,
    slab: &dyn SlabPort,
    mode: InspectionMode,
) -> Result<InventoryReport, MaintenanceError> {
    let store = open_store_readonly(source_path)?;
    let source_id = source_path.display().to_string();
    inventory_store(
        &source_id,
        &store,
        catalog_pin,
        slab,
        mode,
        DEFAULT_MAX_MAPPINGS_PER_SCOPE,
    )
}

/// Resolve a target path through parent canonicalization (handles `..`, relative paths, and
/// parent symlinks) even when the final file does not yet exist.
pub(super) fn resolve_output_path(path: &Path, label: &str) -> Result<PathBuf, MaintenanceError> {
    if (path.exists() || fs::symlink_metadata(path).is_ok())
        && let Ok(canon) = fs::canonicalize(path)
    {
        return Ok(canon);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        return Err(MaintenanceError::new(
            ExitCode::MissingInput,
            format!(
                "{label} parent directory does not exist: {}",
                parent.display()
            ),
        ));
    }
    let name = path.file_name().ok_or_else(|| {
        MaintenanceError::new(
            ExitCode::InvalidInput,
            format!("{label} path has no file name"),
        )
    })?;
    let parent_canon = fs::canonicalize(parent).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!("canonicalize {label} parent: {e}"),
        )
    })?;
    Ok(parent_canon.join(name))
}

/// Ensure an output path neither exists (including dangling symlinks) nor aliases any protected
/// path (source, catalog pin, inventory, staging, or destination).
pub(super) fn ensure_distinct_output(
    output: &Path,
    protected: &[&Path],
    label: &str,
) -> Result<PathBuf, MaintenanceError> {
    let out_canon = resolve_output_path(output, label)?;
    for p in protected {
        let p_canon = if p.exists() || fs::symlink_metadata(p).is_ok() {
            fs::canonicalize(p).ok()
        } else {
            resolve_output_path(p, "protected path").ok()
        };
        if p_canon.as_deref() == Some(out_canon.as_path()) {
            return Err(MaintenanceError::new(
                ExitCode::DuplicateDestination,
                format!("{label} path aliases protected path {}", p.display()),
            ));
        }
    }
    if output.exists() || fs::symlink_metadata(output).is_ok() {
        return Err(MaintenanceError::new(
            ExitCode::DuplicateDestination,
            format!(
                "{label} already exists (exclusive fresh output required): {}",
                output.display()
            ),
        ));
    }
    Ok(out_canon)
}

/// Create a fresh file exclusively (`O_CREAT | O_EXCL`), write all bytes, `fsync` the file, and
/// `fsync` its parent directory. Propagates every durability error; never replaces existing files.
pub(super) fn write_exclusive_durable(path: &Path, bytes: &[u8]) -> Result<(), MaintenanceError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.exists() {
        return Err(MaintenanceError::new(
            ExitCode::MissingInput,
            format!(
                "output parent directory does not exist: {}",
                parent.display()
            ),
        ));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| {
            let code = if e.kind() == std::io::ErrorKind::AlreadyExists {
                ExitCode::DuplicateDestination
            } else {
                ExitCode::IoError
            };
            MaintenanceError::new(code, format!("create output {}: {e}", path.display()))
        })?;
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(path);
        let code = if e.raw_os_error() == Some(28) || e.kind() == std::io::ErrorKind::StorageFull {
            ExitCode::DiskExhausted
        } else {
            ExitCode::IoError
        };
        return Err(MaintenanceError::new(
            code,
            format!("write/sync output {}: {e}", path.display()),
        ));
    }
    drop(file);
    sync_dir(parent).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!("sync output parent dir {}: {e}", parent.display()),
        )
    })
}

/// Atomically publish `staging` to `dest` without replacing any existing destination (`hard_link`
/// fails with `AlreadyExists` if `dest` appeared after preflight), fsyncing the staging file
/// before linking and propagating parent directory `fsync` errors on both sides of unlink.
pub(super) fn publish_no_replace(
    staging: &Path,
    dest: &Path,
    on_after_link_before_sync: impl FnOnce() -> Result<(), MaintenanceError>,
) -> Result<(), MaintenanceError> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::File::open(staging)
        .and_then(|f| f.sync_all())
        .map_err(|e| {
            MaintenanceError::new(
                ExitCode::IoError,
                format!("sync staging file {}: {e}", staging.display()),
            )
        })?;
    fs::hard_link(staging, dest).map_err(|e| {
        let code = if e.kind() == std::io::ErrorKind::AlreadyExists {
            ExitCode::DuplicateDestination
        } else {
            ExitCode::IoError
        };
        MaintenanceError::new(
            code,
            format!(
                "no-replace publish {} -> {}: {e}",
                staging.display(),
                dest.display()
            ),
        )
    })?;
    on_after_link_before_sync()?;
    sync_dir(parent).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!("sync dest parent dir after link {}: {e}", parent.display()),
        )
    })?;
    fs::remove_file(staging).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!("remove staging link {}: {e}", staging.display()),
        )
    })?;
    sync_dir(parent).map_err(|e| {
        MaintenanceError::new(
            ExitCode::IoError,
            format!(
                "sync dest parent dir after unlink {}: {e}",
                parent.display()
            ),
        )
    })
}

pub(super) fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_replace_publish_and_exclusive_write_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let stg = dir.path().join("out.img.staging");
        let dst = dir.path().join("out.img");
        write_exclusive_durable(&stg, b"new-verified").unwrap();
        assert_eq!(
            write_exclusive_durable(&stg, b"overwrite")
                .unwrap_err()
                .code,
            ExitCode::DuplicateDestination
        );
        // Simulate destination appearing after preflight: hard_link must refuse replacement.
        write_exclusive_durable(&dst, b"interloper").unwrap();
        assert_eq!(
            publish_no_replace(&stg, &dst, || Ok(())).unwrap_err().code,
            ExitCode::DuplicateDestination
        );
        assert_eq!(read_bounded(&dst, 64).unwrap(), b"interloper");
        assert_eq!(read_bounded(&stg, 64).unwrap(), b"new-verified");
    }
}
