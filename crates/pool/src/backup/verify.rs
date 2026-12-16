use super::{
    BUNDLE_MAGIC, BackupManifest, BackupObjectEntry, CHUNK_RECORD_HEADER_BYTES,
    IncrementalBackupEngine, MAX_BACKUP_BLOCK_SIZE, MAX_BACKUP_MANIFEST_BYTES, decode_hash_hex,
    hash_file_blake3, validate_snapshot_id,
};
use model::{Error, Result, binary::read_u32_le, crypto::ct_eq};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

/// Bounded-buffer verified chunk stream for a single restored object.
///
/// Reuses a single `block_size` scratch buffer from [`IncrementalBackupEngine::restore_pitr`],
/// verifying every chunk's BLAKE3 digest as it is read and verifying the whole-object
/// `content_blake3_hex` digest before returning `Ok` from [`Self::write_to`].
pub struct RestoredObjectStream<'a> {
    obj: &'a BackupObjectEntry,
    bundle_files: &'a [File],
    chunk_locations: &'a HashMap<[u8; 32], (usize, u32, u64)>,
    chunk_buf: &'a mut Vec<u8>,
    verified: bool,
}

impl<'a> RestoredObjectStream<'a> {
    pub(super) fn new(
        obj: &'a BackupObjectEntry,
        bundle_files: &'a [File],
        chunk_locations: &'a HashMap<[u8; 32], (usize, u32, u64)>,
        chunk_buf: &'a mut Vec<u8>,
    ) -> Self {
        Self {
            obj,
            bundle_files,
            chunk_locations,
            chunk_buf,
            verified: false,
        }
    }

    pub(super) const fn is_verified(&self) -> bool {
        self.verified
    }

    /// Stream all verified chunks of this object into `writer` using a single bounded chunk
    /// buffer, then verify exact byte length and whole-object BLAKE3 digest.
    pub fn write_to<W: Write>(&mut self, writer: &mut W) -> Result<u64> {
        if self.verified {
            return Err(Error::InvalidArgument(
                "restored object stream was already consumed".into(),
            ));
        }
        let mut content_hasher = blake3::Hasher::new();
        let mut expected_offset = 0u64;
        for ext in &self.obj.extents {
            if ext.offset != expected_offset {
                return Err(Error::Corruption(
                    format!("non-contiguous extent offset in '{}'", self.obj.key).into(),
                ));
            }
            let ext_hash = decode_hash_hex(&ext.blake3_hex, "backup extent")?;
            let &(snap_idx, meta_len, bundle_offset) =
                self.chunk_locations.get(&ext_hash).ok_or_else(|| {
                    Error::Corruption(
                        format!(
                            "missing verified chunk {} for '{}'",
                            ext.blake3_hex, self.obj.key
                        )
                        .into(),
                    )
                })?;
            if meta_len != ext.len {
                return Err(Error::Corruption(
                    format!("chunk length mismatch for '{}'", self.obj.key).into(),
                ));
            }
            if ext.len as usize > MAX_BACKUP_BLOCK_SIZE {
                return Err(Error::Corruption(
                    format!("chunk length exceeds block bound for '{}'", self.obj.key).into(),
                ));
            }
            self.chunk_buf.resize(ext.len as usize, 0);
            read_and_verify_chunk_at(
                &self.bundle_files[snap_idx],
                &ext_hash,
                ext.len,
                bundle_offset,
                self.chunk_buf,
            )?;
            content_hasher.update(self.chunk_buf);
            writer.write_all(self.chunk_buf)?;
            expected_offset = expected_offset
                .checked_add(u64::from(ext.len))
                .ok_or_else(|| Error::Corruption("restored object byte offset overflow".into()))?;
        }
        if expected_offset != self.obj.total_bytes {
            return Err(Error::Corruption(
                format!("restored object '{}' byte length mismatch", self.obj.key).into(),
            ));
        }
        let expected_content = decode_hash_hex(&self.obj.content_blake3_hex, "object content")?;
        if !ct_eq(content_hasher.finalize().as_bytes(), &expected_content) {
            return Err(Error::Corruption(
                format!("restored object '{}' content BLAKE3 mismatch", self.obj.key).into(),
            ));
        }
        self.verified = true;
        Ok(expected_offset)
    }
}

impl IncrementalBackupEngine {
    /// Verify `snapshot_id`'s manifest checksum, chunk bundle digest, every chunk BLAKE3 digest,
    /// and its full `base_snapshot_id` ancestor chain. Fails closed on any corruption.
    pub fn verify_backup(&self, snapshot_id: &str) -> Result<super::BackupVerifyReport> {
        validate_snapshot_id(snapshot_id)?;
        let chain = self.load_verified_manifest_chain(snapshot_id)?;
        let mut chunk_set = HashMap::<[u8; 32], u32>::new();
        let mut verified_chunks = 0usize;
        let mut verified_bytes = 0u64;
        let mut scratch = Vec::new();
        for manifest in &chain {
            let bundle_path = self
                .snapshot_dir(&manifest.snapshot_id)
                .join("chunks.bundle");
            let file = open_verified_bundle(&bundle_path, manifest)?;
            for meta in &manifest.bundled_chunks {
                let expected_hash = decode_hash_hex(&meta.blake3_hex, "backup chunk")?;
                if meta.len as usize > MAX_BACKUP_BLOCK_SIZE {
                    return Err(Error::Corruption("chunk length exceeds block bound".into()));
                }
                scratch.resize(meta.len as usize, 0);
                read_and_verify_chunk_at(
                    &file,
                    &expected_hash,
                    meta.len,
                    meta.bundle_offset,
                    &mut scratch,
                )?;
                chunk_set.insert(expected_hash, meta.len);
                verified_chunks += 1;
                verified_bytes += u64::from(meta.len);
            }
            // Verify every extent in the manifest is backed by a verified chunk with matching size.
            for obj in &manifest.objects {
                for ext in &obj.extents {
                    let ext_hash = decode_hash_hex(&ext.blake3_hex, "backup extent")?;
                    let Some(&len) = chunk_set.get(&ext_hash) else {
                        return Err(Error::Corruption(
                            format!(
                                "snapshot '{}' object '{}' missing chunk {}",
                                manifest.snapshot_id, obj.key, ext.blake3_hex
                            )
                            .into(),
                        ));
                    };
                    if len != ext.len {
                        return Err(Error::Corruption(
                            format!(
                                "snapshot '{}' chunk {} length mismatch",
                                manifest.snapshot_id, ext.blake3_hex
                            )
                            .into(),
                        ));
                    }
                }
            }
        }
        Ok(super::BackupVerifyReport {
            snapshot_id: snapshot_id.to_owned(),
            verified_snapshots: chain.len(),
            verified_chunks,
            verified_bytes,
        })
    }

    pub(super) fn resolve_snapshot_at_or_before(&self, ts_ms: u64) -> Result<String> {
        let snaps_dir = self.root_dir.join("snapshots");
        let mut best: Option<(u64, String)> = None;
        for entry in fs::read_dir(&snaps_dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let id = name
                .to_str()
                .ok_or_else(|| Error::Corruption("invalid snapshot directory name".into()))?;
            let manifest = self.read_and_verify_manifest(id)?;
            if manifest.created_at_ms <= ts_ms {
                let candidate = (manifest.created_at_ms, manifest.snapshot_id);
                if best.as_ref().is_none_or(|b| candidate > *b) {
                    best = Some(candidate);
                }
            }
        }
        best.map(|(_, id)| id).ok_or(Error::NotFound)
    }

    /// Load and verify the manifest chain from root ancestor down to `snapshot_id` (`0` bundle RAM).
    pub(super) fn load_verified_manifest_chain(
        &self,
        snapshot_id: &str,
    ) -> Result<Vec<BackupManifest>> {
        let mut visited = HashSet::new();
        let mut reverse_chain = Vec::new();
        let mut cursor = Some(snapshot_id.to_owned());

        while let Some(id) = cursor {
            if !visited.insert(id.clone()) {
                return Err(Error::Corruption(
                    "backup base_snapshot_id cycle detected".into(),
                ));
            }
            let manifest = self.read_and_verify_manifest(&id)?;
            cursor = manifest.base_snapshot_id.clone();
            reverse_chain.push(manifest);
        }

        reverse_chain.reverse();
        Ok(reverse_chain)
    }

    fn read_and_verify_manifest(&self, id: &str) -> Result<BackupManifest> {
        let path = self.snapshot_dir(id).join("manifest.json");
        let bytes = match model::fs::read_bounded(&path, MAX_BACKUP_MANIFEST_BYTES) {
            Ok(b) => b,
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::NotFound);
            }
            Err(err) => return Err(err),
        };
        let mut manifest: BackupManifest = serde_json::from_slice(&bytes)
            .map_err(|_| Error::Corruption("corrupt backup manifest JSON".into()))?;
        manifest.verify_checksum()?;
        if manifest.snapshot_id != id {
            return Err(Error::Corruption(
                "backup manifest snapshot_id mismatch".into(),
            ));
        }
        Ok(manifest)
    }
}

pub(super) fn open_verified_bundle(path: &Path, manifest: &BackupManifest) -> Result<File> {
    let expected_bundle_hash = decode_hash_hex(&manifest.bundle_blake3_hex, "backup bundle")?;
    let actual_bundle_hash = hash_file_blake3(path).map_err(|err| match err {
        Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
            Error::Corruption("missing backup chunks.bundle".into())
        }
        other => other,
    })?;
    if !ct_eq(&actual_bundle_hash, &expected_bundle_hash) {
        return Err(Error::Corruption(
            "backup chunks.bundle BLAKE3 mismatch".into(),
        ));
    }

    let mut file = File::open(path)?;
    let mut magic = [0u8; 8];
    file.read_exact(&mut magic)
        .map_err(|_| Error::Corruption("truncated backup chunks.bundle header".into()))?;
    if &magic != BUNDLE_MAGIC {
        return Err(Error::Corruption(
            "invalid backup chunks.bundle magic".into(),
        ));
    }
    Ok(file)
}

pub(super) fn read_and_verify_chunk_at(
    file: &File,
    expected_hash: &[u8; 32],
    expected_len: u32,
    bundle_offset: u64,
    dst: &mut [u8],
) -> Result<()> {
    let mut hdr = [0u8; CHUNK_RECORD_HEADER_BYTES];
    read_exact_at(file, &mut hdr, bundle_offset)
        .map_err(|_| Error::Corruption("truncated chunk record header".into()))?;
    let stored_len = read_u32_le(&hdr[32..36])?;
    if stored_len != expected_len
        || stored_len as usize > MAX_BACKUP_BLOCK_SIZE
        || dst.len() != stored_len as usize
    {
        return Err(Error::Corruption("chunk length mismatch in bundle".into()));
    }
    let payload_offset = bundle_offset
        .checked_add(CHUNK_RECORD_HEADER_BYTES as u64)
        .ok_or_else(|| Error::Corruption("chunk payload offset overflow".into()))?;
    read_exact_at(file, dst, payload_offset)
        .map_err(|_| Error::Corruption("truncated chunk payload in bundle".into()))?;
    let actual = blake3::hash(dst);
    if !ct_eq(actual.as_bytes(), &hdr[0..32]) || !ct_eq(actual.as_bytes(), expected_hash) {
        return Err(Error::Corruption("corrupted chunk BLAKE3 mismatch".into()));
    }
    Ok(())
}

#[cfg(unix)]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    file.read_exact_at(buf, offset)
}

#[cfg(not(unix))]
fn read_exact_at(file: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    use std::io::Seek;
    let mut f = file.try_clone()?;
    f.seek(std::io::SeekFrom::Start(offset))?;
    f.read_exact(buf)
}
