//! Gateway-facing objects. Opaque versions are identity tokens, not content checksums.

use std::fmt;

use crate::{ChunkId, CommittedObject, DatasetId, Error, ObjectCommit, PreparedReceipt, Result};

/// Maximum UTF-8 byte length of an object key.
pub const MAX_OBJECT_KEY_BYTES: usize = 4096;

/// Whether an object key's byte length is in the supported range.
pub fn is_valid_object_key_len(byte_len: usize) -> bool {
    (1..=MAX_OBJECT_KEY_BYTES).contains(&byte_len)
}

/// Validate the byte length of an object key without imposing any path or character rules.
pub fn validate_object_key_len(key: &str) -> Result<()> {
    if !is_valid_object_key_len(key.len()) {
        return Err(Error::InvalidArgument(
            format!("key must contain 1..={MAX_OBJECT_KEY_BYTES} UTF-8 bytes").into(),
        ));
    }
    Ok(())
}

pub const MAX_META_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectVersion(pub [u8; 32]);

impl fmt::Display for ObjectVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&crate::hex::encode(&self.0))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectCondition {
    Any,
    Missing,
    Version(ObjectVersion),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReference {
    pub export_id: [u8; 16],
    pub inode: u64,
    pub generation: u64,
    pub change: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectReference {
    Blob(PreparedReceipt),
    File(FileReference),
}

/// Namespace effect of one object write, reported by the publication owner that committed it.
///
/// Request conditions cannot tell these apart: `ObjectCondition::Any` may create a fresh key,
/// and an idempotent publication replay commits nothing at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectMutation {
    /// The key had no live object; no prior version was displaced.
    Created,
    /// A live prior version of the key was displaced.
    Replaced,
    /// An already-committed result was returned; nothing was mutated by this call.
    Replayed,
}

#[derive(Debug, Clone)]
pub struct ObjectInfo {
    pub dataset_id: DatasetId,
    pub key: String,
    /// Native revision counter. CAS must use `version`, since inode replacement can reset this.
    pub generation: u64,
    pub size: u64,
    pub version: ObjectVersion,
    pub content_hash: Option<ChunkId>,
    pub reference: ObjectReference,
    /// Bounded application attributes atomically associated with this exact object version.
    pub application_metadata: Vec<u8>,
    pub modified_unix_seconds: Option<u64>,
    /// Outcome of the write call that returned this object, stamped only by the owner that
    /// committed (or replayed) it. `None` for reads, listings, and decoded results.
    /// Per-call outcome, not object identity: it is excluded from equality.
    pub mutation: Option<ObjectMutation>,
}

impl PartialEq for ObjectInfo {
    fn eq(&self, other: &Self) -> bool {
        let Self {
            dataset_id,
            key,
            generation,
            size,
            version,
            content_hash,
            reference,
            application_metadata,
            modified_unix_seconds,
            mutation: _,
        } = self;
        *dataset_id == other.dataset_id
            && *key == other.key
            && *generation == other.generation
            && *size == other.size
            && *version == other.version
            && *content_hash == other.content_hash
            && *reference == other.reference
            && *application_metadata == other.application_metadata
            && *modified_unix_seconds == other.modified_unix_seconds
    }
}

impl Eq for ObjectInfo {}

/// Result of an object PUT. Only a local publication has a stored-byte total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PutOutcome {
    Committed { info: ObjectInfo, stored_bytes: u64 },
    Replayed { info: ObjectInfo },
    Forwarded { info: ObjectInfo },
}

impl PutOutcome {
    pub fn info(&self) -> &ObjectInfo {
        match self {
            Self::Committed { info, .. } | Self::Replayed { info } | Self::Forwarded { info } => {
                info
            }
        }
    }

    pub fn into_info(self) -> ObjectInfo {
        match self {
            Self::Committed { info, .. } | Self::Replayed { info } | Self::Forwarded { info } => {
                info
            }
        }
    }

    /// Translate a descriptor without losing the publication provenance or byte total.
    pub fn map_info(self, map: impl FnOnce(ObjectInfo) -> Result<ObjectInfo>) -> Result<Self> {
        Ok(match self {
            Self::Committed { info, stored_bytes } => Self::Committed {
                info: map(info)?,
                stored_bytes,
            },
            Self::Replayed { info } => Self::Replayed { info: map(info)? },
            Self::Forwarded { info } => Self::Forwarded { info: map(info)? },
        })
    }
}

impl AsRef<ObjectInfo> for PutOutcome {
    fn as_ref(&self) -> &ObjectInfo {
        self.info()
    }
}

impl AsRef<ObjectInfo> for ObjectInfo {
    fn as_ref(&self) -> &ObjectInfo {
        self
    }
}

impl ObjectInfo {
    /// Describe the object of one namespace commit call, stamping that call's outcome.
    pub fn committed(commit: ObjectCommit, application_metadata: Vec<u8>) -> Result<Self> {
        let ObjectCommit { object, mutation } = commit;
        Ok(Self::from_blob(object, application_metadata)?.with_mutation(mutation))
    }

    /// Mark this already-committed result as returned by an idempotent replay.
    pub fn replayed(self) -> Self {
        self.with_mutation(ObjectMutation::Replayed)
    }

    /// Stamp the outcome reported by the publication owner that committed this object.
    pub fn with_mutation(mut self, mutation: ObjectMutation) -> Self {
        self.mutation = Some(mutation);
        self
    }

    pub fn from_blob(object: CommittedObject, application_metadata: Vec<u8>) -> Result<Self> {
        validate_meta(&application_metadata)?;
        if object.dataset_id != object.receipt.dataset_id
            || !is_valid_object_key_len(object.key.len())
            || object.generation == 0
        {
            return Err(Error::Corruption(
                "invalid committed object identity".into(),
            ));
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja/object-version/blob/v1\0");
        hash.update(&object.dataset_id.0.to_be_bytes());
        hash.update(&object.receipt.operation_id.0.to_be_bytes());
        hash.update(&object.generation.to_be_bytes());
        hash.update(&object.receipt.content_hash.0);
        hash.update(&object.receipt.logical_bytes.to_be_bytes());
        Ok(Self {
            dataset_id: object.dataset_id,
            key: object.key,
            generation: object.generation,
            size: object.receipt.logical_bytes,
            version: ObjectVersion(*hash.finalize().as_bytes()),
            content_hash: Some(object.receipt.content_hash),
            reference: ObjectReference::Blob(object.receipt),
            application_metadata,
            modified_unix_seconds: None,
            mutation: None,
        })
    }

    pub fn from_file(
        dataset_id: DatasetId,
        key: String,
        reference: FileReference,
        size: u64,
        content_hash: Option<ChunkId>,
        application_metadata: Vec<u8>,
        modified_unix_seconds: Option<u64>,
    ) -> Result<Self> {
        validate_meta(&application_metadata)?;
        if !is_valid_object_key_len(key.len()) {
            return Err(Error::InvalidArgument(
                format!("object key must contain 1..={MAX_OBJECT_KEY_BYTES} UTF-8 bytes").into(),
            ));
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja/object-version/file/v1\0");
        hash.update(&dataset_id.0.to_be_bytes());
        hash.update(&reference.export_id);
        hash.update(&reference.inode.to_be_bytes());
        hash.update(&reference.generation.to_be_bytes());
        hash.update(&reference.change.to_be_bytes());
        hash.update(&size.to_be_bytes());
        Ok(Self {
            dataset_id,
            key,
            generation: reference.change,
            size,
            version: ObjectVersion(*hash.finalize().as_bytes()),
            content_hash,
            reference: ObjectReference::File(reference),
            application_metadata,
            modified_unix_seconds,
            mutation: None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPage {
    pub objects: Vec<ObjectInfo>,
    pub next_cursor: Option<String>,
}

pub fn validate_meta(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_META_BYTES {
        return Err(Error::InvalidArgument(
            "object application metadata exceeds 16 KiB".into(),
        ));
    }
    Ok(())
}

