//! Phase 13B Snapshot schedule evaluator and BLAKE3-verified incremental backup / PITR engine.
#![forbid(unsafe_code)]

mod schedule;
mod verify;
pub mod worm;

#[cfg(test)]
mod tests;

pub use schedule::{
    ScheduleEvaluation, SnapshotRecord, SnapshotScheduleEvaluator, SnapshotSchedulePolicy,
};
pub use verify::RestoredObjectStream;
pub use worm::{
    DEFAULT_WORM_FALLBACK_CAPTURE_BYTES, RestoredWormSnapshot, SealWormSnapshotReq,
    WORM_PIN_PREFIX, WORM_RCPT_PREFIX, WormCaptureBudget, WormLockStore, WormObjectInput,
    WormRetentionFence, is_branch_worm_locked, max_worm_pin_generation, visit_worm_live_receipts,
    worm_pin_count,
};

use model::{
    Error, Result,
    crypto::ct_eq,
    fs::{atomic_write_with, ensure_dir},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

pub const DEFAULT_BACKUP_BLOCK_SIZE: usize = 64 * 1024;
const MIN_BACKUP_BLOCK_SIZE: usize = 512;
const MAX_BACKUP_BLOCK_SIZE: usize = 4 * 1024 * 1024;
const MAX_BACKUP_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const BUNDLE_MAGIC: &[u8; 8] = &model::binary::Magic::PoolBackupBundle.as_8();
const CHUNK_RECORD_HEADER_BYTES: usize = 32 + 4; // blake3[32] + len[u32 le]
const MAX_ID_BYTES: usize = 128;
/// Unpublished snapshots are staged under `<root>/staging/<id>`, outside the published
/// `<root>/snapshots/` namespace, so staging cleanup can never alias a published backup.
const STAGING_DIR: &str = "staging";

/// Streaming input object/blob passed to [`IncrementalBackupEngine::create_backup`].
#[derive(Debug)]
pub struct BackupObjectInput<R = std::io::Cursor<Vec<u8>>> {
    pub dataset_id: u64,
    pub key: String,
    pub generation: u64,
    pub payload: R,
}

impl BackupObjectInput<std::io::Cursor<Vec<u8>>> {
    /// Construct an in-memory streaming backup input from owned bytes.
    pub fn from_bytes(
        dataset_id: u64,
        key: impl Into<String>,
        generation: u64,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            dataset_id,
            key: key.into(),
            generation,
            payload: std::io::Cursor::new(payload),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockExtent {
    pub offset: u64,
    pub len: u32,
    pub blake3_hex: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupObjectEntry {
    pub dataset_id: u64,
    pub key: String,
    pub generation: u64,
    pub total_bytes: u64,
    pub content_blake3_hex: String,
    pub extents: Vec<BlockExtent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupChunkMeta {
    pub blake3_hex: String,
    pub len: u32,
    pub bundle_offset: u64,
}

/// Self-contained verifiable manifest for a full or incremental backup snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub version: u32,
    pub snapshot_id: String,
    pub base_snapshot_id: Option<String>,
    pub created_at_ms: u64,
    pub block_size: usize,
    pub objects: Vec<BackupObjectEntry>,
    pub bundled_chunks: Vec<BackupChunkMeta>,
    pub inherited_chunk_count: u64,
    pub copied_chunk_count: u64,
    pub copied_bytes: u64,
    pub bundle_blake3_hex: String,
    pub manifest_checksum_hex: String,
}

impl BackupManifest {
    fn compute_checksum(&mut self) -> Result<String> {
        // The v1 checksum covers compact JSON with an empty checksum field.
        let checksum = std::mem::take(&mut self.manifest_checksum_hex);
        let mut hasher = blake3::Hasher::new();
        let result = serde_json::to_writer(&mut hasher, &*self);
        self.manifest_checksum_hex = checksum;
        result.map_err(|_| Error::InvalidArgument("failed to encode backup manifest".into()))?;
        Ok(model::hex::encode(hasher.finalize().as_bytes()))
    }

    fn seal(&mut self) -> Result<()> {
        self.manifest_checksum_hex = self.compute_checksum()?;
        Ok(())
    }

    fn verify_checksum(&mut self) -> Result<()> {
        if self.version != 1 {
            return Err(Error::Corruption(
                "unsupported backup manifest version".into(),
            ));
        }
        let expected = self.compute_checksum()?;
        if !ct_eq(self.manifest_checksum_hex.as_bytes(), expected.as_bytes()) {
            return Err(Error::Corruption(
                "backup manifest checksum mismatch".into(),
            ));
        }
        Ok(())
    }

    fn write_to(&self, path: &Path) -> Result<()> {
        atomic_write_with(path, None, |file| {
            let mut output = ManifestWriter {
                writer: BufWriter::new(file),
                remaining: MAX_BACKUP_MANIFEST_BYTES,
                limit_exceeded: false,
            };
            serde_json::to_writer_pretty(&mut output, self).map_err(|err| {
                if output.limit_exceeded {
                    Error::ResourceExhausted(
                        format!("backup manifest exceeds {MAX_BACKUP_MANIFEST_BYTES}-byte limit")
                            .into(),
                    )
                } else if err.is_io() {
                    Error::Io(err.into())
                } else {
                    Error::InvalidArgument("failed to encode backup manifest".into())
                }
            })?;
            output.flush()?;
            Ok(())
        })
    }
}

struct ManifestWriter<W> {
    writer: W,
    remaining: usize,
    limit_exceeded: bool,
}

impl<W: Write> Write for ManifestWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.remaining {
            self.limit_exceeded = true;
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let written = self.writer.write(bytes)?;
        self.remaining -= written;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PitrTarget {
    SnapshotId(String),
    TimestampMs(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupVerifyReport {
    pub snapshot_id: String,
    pub verified_snapshots: usize,
    pub verified_chunks: usize,
    pub verified_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredObject {
    pub dataset_id: u64,
    pub key: String,
    pub generation: u64,
    pub payload: Vec<u8>,
    pub application_metadata: Vec<u8>,
}

/// Metadata for a single object yielded during [`IncrementalBackupEngine::restore_pitr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoredObjectMeta<'a> {
    pub dataset_id: u64,
    pub key: &'a str,
    pub generation: u64,
    pub total_bytes: u64,
    pub content_blake3_hex: &'a str,
}

/// Summary returned by [`IncrementalBackupEngine::restore_pitr`] after all objects are
/// cryptographically verified and streamed to the caller's sink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredSnapshot {
    pub snapshot_id: String,
    pub created_at_ms: u64,
    pub restored_objects: usize,
    pub restored_bytes: u64,
}

struct BundleWriter {
    writer: BufWriter<File>,
    hasher: blake3::Hasher,
}

impl BundleWriter {
    fn create(path: &Path) -> Result<Self> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(path)?;
        Ok(Self {
            writer: BufWriter::new(file),
            hasher: blake3::Hasher::new(),
        })
    }

    fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        self.writer.write_all(bytes)?;
        self.hasher.update(bytes);
        Ok(())
    }

    fn finish(self) -> Result<String> {
        let file = self
            .writer
            .into_inner()
            .map_err(|err| Error::from(err.into_error()))?;
        file.sync_data()?;
        Ok(model::hex::encode(self.hasher.finalize().as_bytes()))
    }
}

/// Content-addressed BLAKE3-chunked incremental backup & PITR restore engine.
pub struct IncrementalBackupEngine {
    root_dir: PathBuf,
    block_size: usize,
}

impl IncrementalBackupEngine {
    pub fn open(root_dir: impl AsRef<Path>, block_size: usize) -> Result<Self> {
        if !(MIN_BACKUP_BLOCK_SIZE..=MAX_BACKUP_BLOCK_SIZE).contains(&block_size) {
            return Err(Error::InvalidArgument(
                "backup block_size must be between 512 B and 4 MiB".into(),
            ));
        }
        let root_dir = root_dir.as_ref().to_path_buf();
        ensure_dir(
            &root_dir.join("snapshots"),
            "backup root must be a directory",
        )?;
        Ok(Self {
            root_dir,
            block_size,
        })
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub const fn block_size(&self) -> usize {
        self.block_size
    }

    pub fn snapshot_dir(&self, snapshot_id: &str) -> PathBuf {
        self.root_dir.join("snapshots").join(snapshot_id)
    }

    /// Create a full (`base_snapshot_id = None`) or incremental delta backup by streaming
    /// pre-sorted `(dataset_id, key)` objects through a single bounded `block_size` buffer.
    ///
    /// Inputs must be yielded in strictly ascending `(dataset_id, key)` order; out-of-order or
    /// duplicate keys fail closed with [`Error::InvalidArgument`].
    /// When `base_snapshot_id` is provided, blocks already verified in the base snapshot chain
    /// are referenced by BLAKE3 extent without copying their bytes into the new chunk bundle.
    /// Manifests that exceed the verification read limit fail with
    /// [`Error::ResourceExhausted`] before the snapshot is published.
    pub fn create_backup<I, R>(
        &self,
        snapshot_id: &str,
        base_snapshot_id: Option<&str>,
        created_at_ms: u64,
        objects: I,
    ) -> Result<BackupManifest>
    where
        I: IntoIterator<Item = Result<BackupObjectInput<R>>>,
        R: Read,
    {
        validate_snapshot_id(snapshot_id)?;
        let snap_dir = self.snapshot_dir(snapshot_id);
        if snap_dir.exists() {
            return Err(Error::Conflict(
                format!("backup snapshot '{snapshot_id}' already exists").into(),
            ));
        }

        let mut known_base_chunks = HashSet::<[u8; 32]>::new();
        if let Some(base_id) = base_snapshot_id {
            validate_snapshot_id(base_id)?;
            if base_id == snapshot_id {
                return Err(Error::InvalidArgument(
                    "base_snapshot_id cannot equal snapshot_id".into(),
                ));
            }
            let chain = self.load_verified_manifest_chain(base_id)?;
            for manifest in chain {
                for chunk in manifest.bundled_chunks {
                    known_base_chunks.insert(decode_hash_hex(&chunk.blake3_hex, "backup chunk")?);
                }
            }
        }

        let staging_root = self.root_dir.join(STAGING_DIR);
        ensure_dir(&staging_root, "backup staging root must be a directory")?;
        let tmp_dir = staging_root.join(snapshot_id);
        if tmp_dir.exists() {
            fs::remove_dir_all(&tmp_dir)?;
        }
        ensure_dir(&tmp_dir, "backup staging path must be a directory")?;

        let result = self.write_backup_dir(
            &tmp_dir,
            snapshot_id,
            base_snapshot_id,
            created_at_ms,
            objects,
            &known_base_chunks,
        );
        match result {
            Ok(manifest) => {
                model::fs::atomic_rename(&tmp_dir, &snap_dir)?;
                model::fs::sync_dir(&staging_root)?;
                Ok(manifest)
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&tmp_dir);
                Err(err)
            }
        }
    }

    fn write_backup_dir<I, R>(
        &self,
        dir: &Path,
        snapshot_id: &str,
        base_snapshot_id: Option<&str>,
        created_at_ms: u64,
        objects: I,
        known_base_chunks: &HashSet<[u8; 32]>,
    ) -> Result<BackupManifest>
    where
        I: IntoIterator<Item = Result<BackupObjectInput<R>>>,
        R: Read,
    {
        let bundle_path = dir.join("chunks.bundle");
        let mut bundle = BundleWriter::create(&bundle_path)?;
        bundle.write_all(BUNDLE_MAGIC)?;
        let mut bundle_offset = BUNDLE_MAGIC.len() as u64;

        let mut new_chunks_seen = HashSet::<[u8; 32]>::new();
        let mut bundled_chunks = Vec::new();
        let mut object_entries = Vec::new();
        let mut inherited_chunk_count = 0u64;
        let mut copied_chunk_count = 0u64;
        let mut copied_bytes = 0u64;
        let mut chunk_buf = vec![0u8; self.block_size];
        let mut prev_id: Option<(u64, String)> = None;

        for obj_res in objects {
            let mut obj = obj_res?;
            if let Some((prev_ds, prev_key)) = &prev_id {
                match (obj.dataset_id, obj.key.as_str()).cmp(&(*prev_ds, prev_key.as_str())) {
                    std::cmp::Ordering::Equal => {
                        return Err(Error::InvalidArgument(
                            "duplicate (dataset_id, key) in backup snapshot input".into(),
                        ));
                    }
                    std::cmp::Ordering::Less => {
                        return Err(Error::InvalidArgument(
                            "backup snapshot input must be strictly sorted by (dataset_id, key)"
                                .into(),
                        ));
                    }
                    std::cmp::Ordering::Greater => {}
                }
            }

            let mut content_hasher = blake3::Hasher::new();
            let mut extents = Vec::new();
            let mut offset = 0u64;
            loop {
                let filled = read_full_chunk(&mut obj.payload, &mut chunk_buf)?;
                if filled == 0 {
                    break;
                }
                let block = &chunk_buf[..filled];
                content_hasher.update(block);
                let hash = blake3::hash(block);
                let hash_bytes = *hash.as_bytes();
                let hash_hex = model::hex::encode(&hash_bytes);
                let len = model::binary::checked_u32_len(block.len(), "backup chunk")?;
                extents.push(BlockExtent {
                    offset,
                    len,
                    blake3_hex: hash_hex.clone(),
                });
                offset = offset
                    .checked_add(u64::from(len))
                    .ok_or_else(|| Error::InvalidArgument("backup object size overflow".into()))?;

                if known_base_chunks.contains(&hash_bytes) {
                    inherited_chunk_count += 1;
                } else if new_chunks_seen.insert(hash_bytes) {
                    bundle.write_all(&hash_bytes)?;
                    bundle.write_all(&len.to_le_bytes())?;
                    bundle.write_all(block)?;
                    bundled_chunks.push(BackupChunkMeta {
                        blake3_hex: hash_hex,
                        len,
                        bundle_offset,
                    });
                    bundle_offset += CHUNK_RECORD_HEADER_BYTES as u64 + u64::from(len);
                    copied_chunk_count += 1;
                    copied_bytes += u64::from(len);
                }
            }
            prev_id = Some((obj.dataset_id, obj.key.clone()));
            object_entries.push(BackupObjectEntry {
                dataset_id: obj.dataset_id,
                key: obj.key,
                generation: obj.generation,
                total_bytes: offset,
                content_blake3_hex: model::hex::encode(content_hasher.finalize().as_bytes()),
                extents,
            });
        }
        let bundle_blake3_hex = bundle.finish()?;

        let mut manifest = BackupManifest {
            version: 1,
            snapshot_id: snapshot_id.to_owned(),
            base_snapshot_id: base_snapshot_id.map(str::to_owned),
            created_at_ms,
            block_size: self.block_size,
            objects: object_entries,
            bundled_chunks,
            inherited_chunk_count,
            copied_chunk_count,
            copied_bytes,
            bundle_blake3_hex,
            manifest_checksum_hex: String::new(),
        };
        manifest.seal()?;
        manifest.write_to(&dir.join("manifest.json"))?;
        Ok(manifest)
    }

    /// Point-in-time streaming restore (`SnapshotId` or latest snapshot `<= TimestampMs`).
    ///
    /// Verifies every manifest, bundle, chunk BLAKE3, and whole-object digest using a single
    /// bounded chunk buffer and delivers each object sequentially to `on_object` before reading
    /// the next object; fails closed on any corruption.
    pub fn restore_pitr<F>(&self, target: PitrTarget, mut on_object: F) -> Result<RestoredSnapshot>
    where
        F: FnMut(RestoredObjectMeta<'_>, &mut RestoredObjectStream<'_>) -> Result<()>,
    {
        let target_id = match target {
            PitrTarget::SnapshotId(id) => {
                validate_snapshot_id(&id)?;
                if !self.snapshot_dir(&id).exists() {
                    return Err(Error::NotFound);
                }
                id
            }
            PitrTarget::TimestampMs(ts) => self.resolve_snapshot_at_or_before(ts)?,
        };

        let chain = self.load_verified_manifest_chain(&target_id)?;
        let target_manifest = chain.last().ok_or(Error::NotFound)?;

        let mut bundle_files = Vec::with_capacity(chain.len());
        let mut chunk_locations = HashMap::<[u8; 32], (usize, u32, u64)>::new();
        for (snap_idx, manifest) in chain.iter().enumerate() {
            let bundle_path = self
                .snapshot_dir(&manifest.snapshot_id)
                .join("chunks.bundle");
            let file = verify::open_verified_bundle(&bundle_path, manifest)?;
            bundle_files.push(file);
            for meta in &manifest.bundled_chunks {
                let hash = decode_hash_hex(&meta.blake3_hex, "backup chunk")?;
                chunk_locations.insert(hash, (snap_idx, meta.len, meta.bundle_offset));
            }
        }

        let mut chunk_buf = Vec::new();
        // Preflight-verify every object's extents, chunks, byte length, and whole-object BLAKE3
        // using the single bounded `chunk_buf` before invoking `on_object` for any object so a
        // later object's corruption can never leave earlier restored outputs published.
        for obj in &target_manifest.objects {
            let mut preflight =
                RestoredObjectStream::new(obj, &bundle_files, &chunk_locations, &mut chunk_buf);
            preflight.write_to(&mut std::io::sink())?;
        }

        let mut restored_bytes = 0u64;
        for obj in &target_manifest.objects {
            let meta = RestoredObjectMeta {
                dataset_id: obj.dataset_id,
                key: &obj.key,
                generation: obj.generation,
                total_bytes: obj.total_bytes,
                content_blake3_hex: &obj.content_blake3_hex,
            };
            let mut stream =
                RestoredObjectStream::new(obj, &bundle_files, &chunk_locations, &mut chunk_buf);
            on_object(meta, &mut stream)?;
            if !stream.is_verified() {
                stream.write_to(&mut std::io::sink())?;
            }
            restored_bytes = restored_bytes.saturating_add(obj.total_bytes);
        }

        Ok(RestoredSnapshot {
            snapshot_id: target_manifest.snapshot_id.clone(),
            created_at_ms: target_manifest.created_at_ms,
            restored_objects: target_manifest.objects.len(),
            restored_bytes,
        })
    }
}

fn read_full_chunk(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        }
    }
    Ok(filled)
}

pub(super) fn decode_hash_hex(hex_str: &str, label: &'static str) -> Result<[u8; 32]> {
    model::hex::decode_array_lower::<32>(hex_str, label)
        .map_err(|_| Error::Corruption(format!("invalid {label} blake3 hex").into()))
}

pub(super) fn hash_file_blake3(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

pub(super) fn validate_snapshot_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > MAX_ID_BYTES
        || id == "."
        || id == ".."
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(Error::InvalidArgument("invalid snapshot_id".into()));
    }
    Ok(())
}
