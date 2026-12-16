//! Shared `GAMJA_S3_META\0` object application-metadata wire codec.

use model::{Error, ObjectInfo, Result, time::now_secs, validate_meta};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
/// reject any `"__*"` reserved-prefix user-metadata keys fail-closed.
pub fn validate_application_metadata(bytes: &[u8]) -> Result<()> {
    validate_meta(bytes)?;
    let Some(payload) = bytes.strip_prefix(S3_METADATA_MAGIC) else {
        return Ok(());
    };
    let meta: ObjectMeta =
        serde_json::from_slice(payload).map_err(|_| Error::corruption("corrupt S3 metadata"))?;
    validate_user_metadata_keys(&meta.metadata)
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
        version: S3_METADATA_VERSION,
    };
    encode(&meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{DatasetId, FileReference, MAX_META_BYTES};

    fn mk_obj(id: u64, key: &str, meta: Vec<u8>, mtime: Option<u64>) -> ObjectInfo {
        ObjectInfo::from_file(
            DatasetId(id),
            key.to_owned(),
            FileReference {
                export_id: [id as u8; 16],
                inode: id,
                generation: 1,
                change: 1,
            },
            128,
            None,
            meta,
            mtime,
        )
        .unwrap()
    }

    #[test]
    fn s3_and_webdav_metadata_roundtrip_and_invalid_bounds() {
        let meta = ObjectMeta {
            checksums: BTreeMap::from([
                ("sha256".into(), "deadbeef".into()),
                ("crc32".into(), "cafebabe".into()),
            ]),
            content_encoding: Some("gzip".into()),
            content_type: "text/plain".into(),
            etag: "etag-123".into(),
            metadata: BTreeMap::from([
                ("z-key".into(), "z-val".into()),
                ("a-key".into(), "a-val".into()),
            ]),
            modified: 1_700_000_000,
            sse_kms: None,
            version: S3_METADATA_VERSION,
        };
        let enc = encode(&meta).unwrap();
        assert_eq!(
            std::str::from_utf8(enc.strip_prefix(S3_METADATA_MAGIC).unwrap()).unwrap(),
            r#"{"checksums":{"crc32":"cafebabe","sha256":"deadbeef"},"content_encoding":"gzip","content_type":"text/plain","etag":"etag-123","metadata":{"a-key":"a-val","z-key":"z-val"},"modified":1700000000,"version":1}"#
        );
        assert_eq!(decode(&enc).unwrap().unwrap(), meta);

        let mut incomplete = serde_json::to_value(&meta).unwrap();
        incomplete.as_object_mut().unwrap().remove("checksums");
        let mut bytes = S3_METADATA_MAGIC.to_vec();
        serde_json::to_writer(&mut bytes, &incomplete).unwrap();
        assert!(decode(&bytes).is_err());
        assert!(validate_application_metadata(&bytes).is_err());

        let mut obj = mk_obj(1, "sample.txt", enc, Some(1_700_000_999));
        let from_obj = decode_object(&obj).unwrap();
        assert_eq!(
            (
                from_obj.modified,
                from_obj.etag.as_str(),
                from_obj.content_encoding.as_deref()
            ),
            (1_700_000_999, "etag-123", Some("gzip"))
        );
        obj.modified_unix_seconds = None;
        assert_eq!(decode_object(&obj).unwrap(), meta);

        let up = encode_upload_metadata("application/pdf").unwrap();
        assert!(
            !std::str::from_utf8(up.strip_prefix(S3_METADATA_MAGIC).unwrap())
                .unwrap()
                .contains("content_encoding")
        );
        let dec = decode(&up).unwrap().unwrap();
        assert!(
            dec.content_type == "application/pdf"
                && dec.etag.starts_with("v1-web-")
                && dec.etag.len() == 39
                && encode(&dec).unwrap() == up
        );
        assert_eq!(
            decode_object(&mk_obj(2, "doc.pdf", up, Some(1_750_000_000)))
                .unwrap()
                .etag,
            dec.etag
        );

        assert_eq!(decode(b"raw-non-s3-meta").unwrap(), None);
        let untagged = mk_obj(3, "plain.bin", b"legacy".to_vec(), Some(1234));
        let fb = decode_object(&untagged).unwrap();
        assert_eq!(
            (fb.version, fb.etag, fb.content_type.as_str(), fb.modified),
            (
                S3_METADATA_VERSION,
                format!("v1-{}", untagged.version),
                "application/octet-stream",
                1234
            )
        );

        for bad_ct in ["", "plain", "text/plain\n", "text/\x7fplain"] {
            assert!(encode_upload_metadata(bad_ct).is_err());
        }
        let mut bad = ObjectMeta {
            checksums: BTreeMap::new(),
            content_encoding: None,
            content_type: "application/octet-stream".into(),
            etag: "e".into(),
            metadata: BTreeMap::new(),
            modified: 0,
            sse_kms: None,
            version: S3_METADATA_VERSION + 1,
        };
        assert!(encode(&bad).is_err());
        bad.version = S3_METADATA_VERSION;
        bad.etag = "x".repeat(MAX_META_BYTES);
        assert!(encode(&bad).is_err());
        let mut over = S3_METADATA_MAGIC.to_vec();
        over.extend(std::iter::repeat_n(b'a', MAX_META_BYTES));
        assert!(decode(&over).is_err());
    }

    #[test]
    fn sse_kms_metadata_codec_roundtrip_backward_compat_and_contract() {
        let sample = ObjectMeta {
            checksums: BTreeMap::from([("sha256".into(), "abcd".into())]),
            content_encoding: None,
            content_type: "application/octet-stream".into(),
            etag: "etag-kms-1".into(),
            metadata: BTreeMap::from([("owner".into(), "alice".into())]),
            modified: 1_700_000_123,
            sse_kms: Some(SseKmsMetadata {
                algorithm: "aws:kms".into(),
                encrypted_data_key: vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02],
                encryption_context: BTreeMap::from([
                    ("env".into(), "prod".into()),
                    ("tenant".into(), "acme".into()),
                ]),
                key_id: "alias/s3-prod".into(),
                nonce: [0x11; 12],
                plaintext_len: 4096,
            }),
            version: S3_METADATA_VERSION,
        };

        let encoded = encode(&sample).unwrap();
        let json_str =
            std::str::from_utf8(encoded.strip_prefix(S3_METADATA_MAGIC).unwrap()).unwrap();
        assert!(json_str.contains(r#""sse_kms":{"algorithm":"aws:kms""#));
        let decoded = decode(&encoded).unwrap().unwrap();
        assert_eq!(decoded, sample);
        assert_eq!(decoded.metadata.len(), 1);

        // Strict magic-required codec contract proof (roundtrip, prefix truncation, magic corruption, trailing bytes).
        model::binary::assert_unchecksummed_codec_contract(
            &sample,
            model::binary::Magic::S3Metadata,
            encode,
            |bytes| {
                decode(bytes)?
                    .ok_or_else(|| Error::corruption("missing GAMJA_S3_META magic prefix"))
            },
        );

        // Backward compatibility: legacy encoded ObjectMeta without `sse_kms` decodes cleanly with `sse_kms: None`.
        let mut legacy = S3_METADATA_MAGIC.to_vec();
        legacy.extend_from_slice(
            br#"{"checksums":{},"content_type":"text/plain","etag":"old","metadata":{"k":"v"},"modified":1700000000,"version":1}"#,
        );
        let decoded_legacy = decode(&legacy).unwrap().unwrap();
        assert_eq!(decoded_legacy.sse_kms, None);
        assert_eq!(
            decoded_legacy.metadata.get("k").map(String::as_str),
            Some("v")
        );

        // Invalid SSE-KMS fields fail closed on both encode and decode.
        let mut invalid = sample.clone();
        invalid.sse_kms.as_mut().unwrap().encrypted_data_key.clear();
        assert!(encode(&invalid).is_err());

        let mut bad_nonce = S3_METADATA_MAGIC.to_vec();
        bad_nonce.extend_from_slice(
            br#"{"checksums":{},"content_type":"text/plain","etag":"e","metadata":{},"modified":1,"sse_kms":{"algorithm":"aws:kms","encrypted_data_key":"deadbeef","key_id":"k1","nonce":"1122","plaintext_len":5},"version":1}"#,
        );
        assert!(matches!(decode(&bad_nonce), Err(Error::Corruption(_))));
    }
}
