use crate::server::StagedBody;
use base64::Engine;
use contracts::headers::amz;
use s3s::S3Result;
use std::collections::BTreeMap;
pub(crate) fn reject_unsupported_headers(headers: &http::HeaderMap) -> S3Result<()> {
    for (name, value) in headers {
        let name = name.as_str();
        if matches!(
            name,
            "cache-control" | "content-disposition" | "content-language" | "expires"
        ) || name.contains("expected-bucket-owner")
        {
            return Err(s3s::s3_error!(
                NotImplemented,
                "Requested object metadata feature is not supported"
            ));
        }
        if matches!(name, amz::CHECKSUM_ALGORITHM | amz::SDK_CHECKSUM_ALGORITHM)
            && !matches!(
                value.to_str().ok(),
                Some("CRC32" | "CRC32C" | "CRC64NVME" | "MD5" | "SHA256")
            )
        {
            return Err(s3s::s3_error!(NotImplemented));
        }
        if name == amz::CHECKSUM_TYPE && value != "FULL_OBJECT" {
            return Err(s3s::s3_error!(NotImplemented));
        }
        if (name.starts_with("x-amz-server-side-encryption")
            && !crate::kms::is_allowed_sse_header(name, value))
            || name.starts_with("x-amz-object-lock")
            || name.starts_with("x-amz-grant-")
            || name == "x-amz-tagging"
            || name == "x-amz-website-redirect-location"
            || name == "x-amz-acl" && value != "private"
            || name == "x-amz-storage-class" && value != "STANDARD"
            || name.starts_with("x-amz-checksum-")
                && !matches!(
                    name,
                    amz::CHECKSUM_CRC32
                        | amz::CHECKSUM_CRC32C
                        | amz::CHECKSUM_CRC64NVME
                        | amz::CHECKSUM_MD5
                        | amz::CHECKSUM_SHA256
                        | amz::CHECKSUM_ALGORITHM
                        | amz::CHECKSUM_TYPE
                        | amz::CHECKSUM_MODE
                )
        {
            return Err(s3s::s3_error!(
                NotImplemented,
                "Requested object feature is not supported"
            ));
        }
    }
    Ok(())
}

/// Algorithms enabled for selective full-object checksum computation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ChecksumSelection {
    pub(crate) crc32: bool,
    pub(crate) crc32c: bool,
    pub(crate) crc64nvme: bool,
    pub(crate) md5: bool,
    pub(crate) sha256: bool,
}

impl ChecksumSelection {
    /// Returns `true` when no checksum algorithm is requested.
    pub(crate) fn is_empty(self) -> bool {
        !(self.crc32 || self.crc32c || self.crc64nvme || self.md5 || self.sha256)
    }

    /// Enables the named S3 checksum algorithm (`CRC32`, `CRC32C`, `CRC64NVME`, `MD5`, `SHA256`).
    pub(crate) fn include_algorithm(&mut self, algorithm: &str) {
        if algorithm.eq_ignore_ascii_case("CRC32") {
            self.crc32 = true;
        } else if algorithm.eq_ignore_ascii_case("CRC32C") {
            self.crc32c = true;
        } else if algorithm.eq_ignore_ascii_case("CRC64NVME") {
            self.crc64nvme = true;
        } else if algorithm.eq_ignore_ascii_case("MD5") {
            self.md5 = true;
        } else if algorithm.eq_ignore_ascii_case("SHA256") {
            self.sha256 = true;
        }
    }
}

/// Streams `input` once and computes only the checksum algorithms enabled in `selection`.
///
/// Returns immediately without reading any bytes when `selection.is_empty()`.
pub(crate) fn full_checksums_for(
    input: &mut dyn std::io::Read,
    selection: ChecksumSelection,
) -> S3Result<BTreeMap<String, String>> {
    if selection.is_empty() {
        return Ok(BTreeMap::new());
    }
    use s3s::crypto::Checksum as _;
    let mut hasher = s3s::checksum::ChecksumHasher {
        crc32: selection.crc32.then(s3s::crypto::Crc32::new),
        crc32c: selection.crc32c.then(s3s::crypto::Crc32c::new),
        crc64nvme: selection.crc64nvme.then(s3s::crypto::Crc64Nvme::new),
        md5: selection.md5.then(s3s::crypto::Md5::new),
        sha256: selection.sha256.then(s3s::crypto::Sha256::new),
        ..Default::default()
    };
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let size = input
            .read(&mut buffer)
            .map_err(|_| s3s::s3_error!(InvalidPart))?;
        if size == 0 {
            break;
        }
        hasher.update(&buffer[..size]);
    }
    let result = hasher.finalize();
    Ok([
        ("crc32", result.checksum_crc32),
        ("crc32c", result.checksum_crc32c),
        ("crc64nvme", result.checksum_crc64nvme),
        ("md5", result.checksum_md5),
        ("sha256", result.checksum_sha256),
    ]
    .into_iter()
    .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value)))
    .collect())
}

pub(crate) fn validate_metadata(metadata: &BTreeMap<String, String>) -> S3Result<()> {
    contracts::object_meta::validate_user_metadata_keys(metadata)
        .map_err(|err| s3s::s3_error!(InvalidArgument, "{err}"))?;
    let size = metadata
        .iter()
        .try_fold(0usize, |size, (key, value)| {
            size.checked_add(key.len())?.checked_add(value.len())
        })
        .ok_or_else(|| s3s::s3_error!(MetadataTooLarge))?;
    if size > 2048 || metadata.len() > 64 {
        return Err(s3s::s3_error!(MetadataTooLarge));
    }
    Ok(())
}

pub(crate) fn validate_body(
    staged: &StagedBody,
    headers: &http::HeaderMap,
    trailers: Option<s3s::TrailingHeaders>,
) -> S3Result<()> {
    fn verify(staged: &StagedBody, headers: &http::HeaderMap) -> S3Result<()> {
        for (header, expected) in [
            (
                "content-md5",
                base64::engine::general_purpose::STANDARD.encode(staged.md5),
            ),
            (
                amz::CHECKSUM_MD5,
                base64::engine::general_purpose::STANDARD.encode(staged.md5),
            ),
            (
                amz::CHECKSUM_SHA256,
                base64::engine::general_purpose::STANDARD.encode(staged.sha256),
            ),
            (
                amz::CHECKSUM_CRC32,
                base64::engine::general_purpose::STANDARD.encode(staged.crc32.to_be_bytes()),
            ),
        ] {
            if let Some(value) = headers.get(header)
                && value.as_bytes() != expected.as_bytes()
            {
                return Err(s3s::s3_error!(BadDigest));
            }
        }
        for (header, expected) in [
            (amz::CHECKSUM_CRC32C, staged.crc32c.as_deref()),
            (amz::CHECKSUM_CRC64NVME, staged.crc64nvme.as_deref()),
        ] {
            if let Some(value) = headers.get(header)
                && expected.is_none_or(|expected| value.as_bytes() != expected.as_bytes())
            {
                return Err(s3s::s3_error!(BadDigest));
            }
        }
        if let Some(hash) = headers
            .get(amz::CONTENT_SHA256)
            .and_then(|value| value.to_str().ok())
            && hash.len() == 64
            && !hash.eq_ignore_ascii_case(&model::hex::encode(&staged.sha256))
        {
            return Err(s3s::s3_error!(BadDigest));
        }
        Ok(())
    }
    verify(staged, headers)?;
    if let Some(trailers) = trailers.and_then(|trailers| trailers.take()) {
        reject_unsupported_headers(&trailers)?;
        verify(staged, &trailers)?;
    }
    Ok(())
}

/// Reject `x-amz-copy-source` bucket/key components containing `\x1e` (branch envelope
/// separator), NUL, or ASCII control characters before routing or authorization.
fn validate_copy_source(bucket: &str, key: &str) -> S3Result<()> {
    let has_forbidden = |s: &str| {
        s.bytes()
            .any(|b| b == b'\x1e' || b == 0 || b.is_ascii_control())
    };
    if bucket.is_empty() || key.is_empty() || has_forbidden(bucket) || has_forbidden(key) {
        return Err(s3s::s3_error!(
            InvalidArgument,
            "copy source must not contain control separator"
        ));
    }
    Ok(())
}

/// Extract and validate the `(bucket, key)` pair from an `x-amz-copy-source` header,
/// rejecting non-bucket sources and non-`"null"` version IDs.
pub(crate) fn parse_copy_source_bucket(
    source: &s3s::dto::CopySource,
) -> S3Result<(Box<str>, Box<str>)> {
    let s3s::dto::CopySource::Bucket {
        bucket,
        key,
        version_id,
    } = source
    else {
        return Err(s3s::s3_error!(NotImplemented));
    };
    validate_copy_source(bucket, key)?;
    if version_id.as_deref().is_some_and(|value| value != "null") {
        return Err(s3s::s3_error!(NotImplemented));
    }
    Ok((bucket.clone(), key.clone()))
}
