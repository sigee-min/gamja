//! Shared `GAMJA_S3_META\0` object application-metadata wire codec.

use model::{ChunkId, Error, ObjectInfo, Result, time::now_secs, validate_meta};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, collections::BTreeMap, sync::Arc};

/// Inputs supplied to an active metadata finalizer immediately before atomic namespace publish.
pub struct FinalizeMetadataInput<'a> {
    pub caller_metadata: &'a [u8],
    pub logical_bytes: u64,
    pub content_hash: ChunkId,
}

/// Callback that derives final server-side effective metadata from actual committed storage state.
pub type MetadataFinalizer =
    dyn Fn(&FinalizeMetadataInput<'_>) -> Result<Vec<u8>> + Send + Sync + 'static;

thread_local! {
    static ACTIVE_METADATA_FINALIZER: RefCell<Option<Arc<MetadataFinalizer>>> =
        const { RefCell::new(None) };
}

struct ResetMetadataFinalizer(Option<Arc<MetadataFinalizer>>);

impl Drop for ResetMetadataFinalizer {
    fn drop(&mut self) {
        ACTIVE_METADATA_FINALIZER.with(|slot| {
            *slot.borrow_mut() = self.0.take();
        });
    }
}

/// Execute `f` with `finalizer` installed on the current thread so atomic namespace commits
/// finalize server-derived storage metadata without mutating immutable caller request inputs.
pub fn with_metadata_finalizer<R>(finalizer: Arc<MetadataFinalizer>, f: impl FnOnce() -> R) -> R {
    let prev = ACTIVE_METADATA_FINALIZER.with(|slot| slot.borrow_mut().replace(finalizer));
    let _reset = ResetMetadataFinalizer(prev);
    f()
}

/// True when a server-side metadata finalizer scope is active on the current thread.
pub fn active_metadata_finalizer() -> bool {
    ACTIVE_METADATA_FINALIZER.with(|slot| slot.borrow().is_some())
}

/// Finalize `caller_metadata` using the active thread-local finalizer, if any.
/// Returns `caller_metadata` unchanged when no finalizer is active.
pub fn finalize_metadata(
    caller_metadata: &[u8],
    logical_bytes: u64,
    content_hash: ChunkId,
) -> Result<Vec<u8>> {
    let finalizer = ACTIVE_METADATA_FINALIZER.with(|slot| slot.borrow().clone());
    let Some(finalizer) = finalizer else {
        return Ok(caller_metadata.to_vec());
    };
    let finalized = finalizer(&FinalizeMetadataInput {
        caller_metadata,
        logical_bytes,
        content_hash,
    })?;
    validate_application_metadata(&finalized)?;
    Ok(finalized)
}

/// Compute the flat BLAKE3 digest of `len` zero bytes with zero heap allocation.
pub fn blake3_of_zeros(mut len: u64) -> ChunkId {
    static ZEROS: [u8; 64 * 1024] = [0u8; 64 * 1024];
    let mut hasher = blake3::Hasher::new();
    while len > 0 {
        let take = len.min(ZEROS.len() as u64) as usize;
        hasher.update(&ZEROS[..take]);
        len -= take as u64;
    }
    ChunkId(*hasher.finalize().as_bytes())
}

/// True when `object` and `sp` carry a consistent placement record without invented slabs or
/// targets for empty/zero-only payloads.
pub fn has_consistent_storage_placement(object: &ObjectInfo, sp: &EffectiveObjectStorage) -> bool {
    if !sp.slab_ids.is_empty() {
        return true;
    }
    if !sp.disk_ids.is_empty() || !sp.shard_nodes.is_empty() || !sp.shard_replicas.is_empty() {
        return false;
    }
    if object.size == 0 {
        return true;
    }
    let zero_hash = blake3_of_zeros(object.size);
    let zero_hex = model::hex::encode(&zero_hash.0);
    object.content_hash == Some(zero_hash) && sp.verified_checksum.as_deref() == Some(&zero_hex)
}

/// Wire prefix identifying JSON-encoded S3/WebDAV object application metadata.
pub const S3_METADATA_MAGIC: &[u8] = model::binary::Magic::S3Metadata.as_bytes();

/// Supported version tag inside [`ObjectMeta`].
pub const S3_METADATA_VERSION: u8 = 1;

/// Maximum encoded byte length of a wrapped data encryption key stored in [`SseKmsMetadata`].
pub const MAX_SSE_KMS_EDEK_BYTES: usize = 4096;

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&model::hex::encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let raw = String::deserialize(deserializer)?;
        model::hex::decode_vec(&raw).map_err(de::Error::custom)
    }
}

mod hex_nonce {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub(super) fn serialize<S: Serializer>(
        bytes: &[u8; 12],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&model::hex::encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 12], D::Error> {
        let raw = String::deserialize(deserializer)?;
        model::hex::decode_array_exact::<12>(&raw, "invalid 12-byte hex nonce")
            .map_err(de::Error::custom)
    }
}

/// Canonical server-side encryption (`SSE-KMS`) metadata stored as a first-class field on
/// [`ObjectMeta`], eliminating internal key smuggling inside user `x-amz-meta-*` maps.
///
/// Fields are declared in lexicographical order and maps use [`BTreeMap`] so canonical JSON
/// serialization preserves stable key ordering and fingerprints across process restarts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseKmsMetadata {
    pub algorithm: String,
    #[serde(with = "hex_bytes")]
    pub encrypted_data_key: Vec<u8>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub encryption_context: BTreeMap<String, String>,
    pub key_id: String,
    #[serde(with = "hex_nonce")]
    pub nonce: [u8; 12],
    pub plaintext_len: u64,
}

impl SseKmsMetadata {
    /// Validates algorithm, key identifier, and wrapped data encryption key bounds.
    pub fn validate(&self) -> Result<()> {
        if self.algorithm.is_empty() || self.algorithm.len() > 64 {
            return Err(Error::InvalidArgument(
                "invalid SSE-KMS algorithm in object metadata".into(),
            ));
        }
        if self.key_id.is_empty() || self.key_id.len() > 512 {
            return Err(Error::InvalidArgument(
                "invalid SSE-KMS key_id in object metadata".into(),
            ));
        }
        if self.encrypted_data_key.is_empty()
            || self.encrypted_data_key.len() > MAX_SSE_KMS_EDEK_BYTES
        {
            return Err(Error::InvalidArgument(
                "invalid SSE-KMS encrypted_data_key length in object metadata".into(),
            ));
        }
        Ok(())
    }
}

/// Resolved effective storage profile and physical layout persisted per admitted object version.
///
/// Fields are declared in lexicographical order so canonical JSON serialization stays stable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveObjectStorage {
    pub coding: String,
    pub disk_class: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disk_ids: Vec<String>,
    pub profile_id: String,
    pub profile_revision: u64,
    #[serde(default)]
    pub rf1_risk_ack: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shard_nodes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shard_replicas: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slab_ids: Vec<crate::slab::SlabRef>,
    pub tier_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transitioned_from_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_checksum: Option<String>,
    pub write_quorum: u8,
}

impl EffectiveObjectStorage {
    pub fn validate(&self) -> Result<()> {
        if self.profile_id.is_empty()
            || self.profile_id.len() > 128
            || self.profile_revision == 0
            || self.disk_class.is_empty()
            || self.disk_class.len() > 64
            || self.tier_role.is_empty()
            || self.coding.is_empty()
        {
            return Err(Error::InvalidArgument(
                "invalid effective storage profile metadata".into(),
            ));
        }
        Ok(())
    }
}

/// Canonical object metadata payload stored in `application_metadata` after [`S3_METADATA_MAGIC`].
///
/// Fields are declared in lexicographical order and maps use [`BTreeMap`] so canonical JSON
/// serialization preserves stable key ordering and fingerprints across process restarts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub checksums: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    pub content_type: String,
    pub etag: String,
    pub metadata: BTreeMap<String, String>,
    pub modified: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sse_kms: Option<SseKmsMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_profile: Option<EffectiveObjectStorage>,
    pub version: u8,
}

/// Reserved prefix forbidden on object user-metadata keys to prevent runtime key smuggling
/// (e.g., `__gamja_sse_*`, `__cu_*`).
pub const RESERVED_USER_METADATA_PREFIX: &str = "__";

/// Reject `"__*"` reserved-prefix keys inside an object user-metadata map.
pub fn validate_user_metadata_keys(metadata: &BTreeMap<String, String>) -> Result<()> {
    for key in metadata.keys() {
        if key.starts_with(RESERVED_USER_METADATA_PREFIX) {
            return Err(Error::InvalidArgument(
                "object user-metadata key must not start with reserved '__' prefix".into(),
            ));
        }
    }
    Ok(())
}

/// Validate `application_metadata` size bounds and, when framed with [`S3_METADATA_MAGIC`],
/// verify canonical decoding and reject any `"__*"` reserved-prefix user-metadata keys fail-closed.
pub fn validate_application_metadata(bytes: &[u8]) -> Result<()> {
    if let Some(meta) = decode(bytes)? {
        validate_user_metadata_keys(&meta.metadata)?;
    }
    Ok(())
}

/// Encode `metadata` into its canonical `GAMJA_S3_META\0` wire representation.
pub fn encode(metadata: &ObjectMeta) -> Result<Vec<u8>> {
    if metadata.version != S3_METADATA_VERSION {
        return Err(Error::InvalidArgument(
            "unsupported object metadata version".into(),
        ));
    }
    validate_user_metadata_keys(&metadata.metadata)?;
    if let Some(sse) = &metadata.sse_kms {
        sse.validate()?;
    }
    if let Some(sp) = &metadata.storage_profile {
        sp.validate()?;
    }
    let mut bytes = S3_METADATA_MAGIC.to_vec();
    // Serialize through Value so key order stays canonical across process restarts.
    let value = serde_json::to_value(metadata).map_err(Error::backend)?;
    serde_json::to_writer(&mut bytes, &value).map_err(Error::backend)?;
    validate_meta(&bytes)?;
    Ok(bytes)
}

/// Decode a `GAMJA_S3_META\0` payload, returning `Ok(None)` when `bytes` lacks the magic prefix.
pub fn decode(bytes: &[u8]) -> Result<Option<ObjectMeta>> {
    validate_meta(bytes)?;
    let Some(payload) = bytes.strip_prefix(S3_METADATA_MAGIC) else {
        return Ok(None);
    };
    let meta: ObjectMeta =
        serde_json::from_slice(payload).map_err(|_| Error::corruption("corrupt S3 metadata"))?;
    if meta.version != S3_METADATA_VERSION {
        return Err(Error::InvalidArgument(
            "unsupported object metadata version".into(),
        ));
    }
    if let Some(sse) = &meta.sse_kms {
        sse.validate()
            .map_err(|_| Error::corruption("corrupt SSE-KMS metadata"))?;
    }
    if let Some(sp) = &meta.storage_profile {
        sp.validate()
            .map_err(|_| Error::corruption("corrupt storage_profile metadata"))?;
    }
    Ok(Some(meta))
}

/// Decode [`ObjectInfo::application_metadata`] or synthesize default metadata for untagged objects.
pub fn decode_object(object: &ObjectInfo) -> Result<ObjectMeta> {
    if let Some(mut meta) = decode(&object.application_metadata)? {
        if let Some(modified) = object.modified_unix_seconds {
            meta.modified = modified;
        }
        return Ok(meta);
    }
    Ok(ObjectMeta {
        checksums: BTreeMap::new(),
        content_encoding: None,
        content_type: "application/octet-stream".to_owned(),
        etag: format!("v1-{}", object.version),
        metadata: BTreeMap::new(),
        modified: object.modified_unix_seconds.unwrap_or(0),
        sse_kms: None,
        storage_profile: None,
        version: S3_METADATA_VERSION,
    })
}

/// Encode canonical `GAMJA_S3_META\0` upload metadata with an opaque generated ETag.
pub fn encode_upload_metadata(content_type: &str) -> Result<Vec<u8>> {
    if content_type.is_empty()
        || content_type.len() > 1024
        || !content_type.is_ascii()
        || !content_type.contains('/')
        || content_type.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument("invalid content type".into()));
    }
    let mut tag = [0u8; 16];
    getrandom::fill(&mut tag).map_err(Error::backend)?;
    let hex = model::hex::encode(&tag);
    let modified = now_secs();
    let meta = ObjectMeta {
        checksums: BTreeMap::new(),
        content_encoding: None,
        content_type: content_type.to_owned(),
        etag: format!("v1-web-{hex}"),
        metadata: BTreeMap::new(),
        modified,
        sse_kms: None,
        storage_profile: None,
        version: S3_METADATA_VERSION,
    };
    encode(&meta)
}
