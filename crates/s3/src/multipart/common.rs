//! Shared multipart validation, checksums, composite ETag assembly, and S3 DTO builders.

use std::collections::BTreeMap;

use base64::Engine;
use contracts::object_meta::ObjectMeta;
use md5::{Digest as _, Md5};
use s3s::{S3Request, S3Response, S3Result, dto::*};
use sha2::Sha256;

use super::{Session, StoredPart};
use crate::{
    object::{
        ChecksumSelection, reject_unsupported_headers, timestamp, validate_body, validate_metadata,
    },
    server::{StagedBody, safe_id},
};

pub(super) const MAX_PARTS: usize = 10_000;
pub(super) const MAX_PART_NUMBER: i32 = 10_000;
pub(super) const MIN_NON_FINAL_PART_BYTES: u64 = 5 * 1024 * 1024;
pub(super) const MAX_LIST_LIMIT: i32 = 1_000;
pub(super) const MAX_LIST_PAGE: i32 = 128;
pub(super) const MAX_OBJECT_KEY_BYTES: usize = 4_096;

pub(super) struct NewSessionParams {
    pub(super) bucket: String,
    pub(super) key: String,
    pub(super) owner: String,
    pub(super) created: u64,
    pub(super) content_type: Option<String>,
    pub(super) content_encoding: Option<String>,
    pub(super) metadata: BTreeMap<String, String>,
    pub(super) checksum_algorithm: Option<ChecksumAlgorithm>,
    pub(super) branch: Option<contracts::branch::BranchSelector>,
}

pub(super) fn validate_create_request(
    headers: &http::HeaderMap,
    key: &str,
    content_encoding: Option<&str>,
    metadata: &BTreeMap<String, String>,
) -> S3Result<Option<String>> {
    reject_unsupported_headers(headers)?;
    if crate::kms::parse_sse_kms_headers(headers)?.is_some() {
        return Err(s3s::s3_error!(
            NotImplemented,
            "SSE-KMS multipart uploads are not supported"
        ));
    }
    let content_encoding = crate::object::encoding::request(content_encoding, headers, false)?;
    if key.is_empty() || key.len() > MAX_OBJECT_KEY_BYTES {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    validate_metadata(metadata)?;
    Ok(content_encoding)
}

pub(super) fn new_session(params: NewSessionParams) -> Session {
    Session {
        version: 1,
        bucket: params.bucket,
        key: params.key,
        owner: params.owner,
        created: params.created,
        touched: params.created,
        metadata: ObjectMeta {
            version: contracts::object_meta::S3_METADATA_VERSION,
            etag: String::new(),
            content_type: params
                .content_type
                .unwrap_or_else(|| "application/octet-stream".to_owned()),
            content_encoding: params.content_encoding,
            metadata: params.metadata,
            modified: params.created,
            sse_kms: None,
            storage_profile: None,
            checksums: Default::default(),
        },
        completed: None,
        checksum_algorithm: params
            .checksum_algorithm
            .map(|algorithm| algorithm.as_str().to_owned()),
        branch: params.branch,
    }
}

pub(super) fn create_output(
    bucket: String,
    key: String,
    upload_id: String,
) -> S3Response<CreateMultipartUploadOutput> {
    S3Response::new(CreateMultipartUploadOutput {
        bucket: Some(bucket),
        key: Some(key),
        upload_id: Some(upload_id),
        ..Default::default()
    })
}

pub(super) fn validate_upload_part_request(req: &S3Request<UploadPartInput>) -> S3Result<()> {
    reject_unsupported_headers(&req.headers)?;
    crate::object::encoding::part(&req.headers, req.trailing_headers.is_some())?;
    if !(1..=MAX_PART_NUMBER).contains(&req.input.part_number) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    safe_id(&req.input.upload_id)
}

pub(super) fn staged_checksums(staged: &StagedBody) -> BTreeMap<String, String> {
    let mut checksums = BTreeMap::from([
        (
            "crc32".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(staged.crc32.to_be_bytes()),
        ),
        (
            "md5".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(staged.md5),
        ),
        (
            "sha256".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(staged.sha256),
        ),
    ]);
    if let Some(value) = &staged.crc32c {
        checksums.insert("crc32c".to_owned(), value.clone());
    }
    if let Some(value) = &staged.crc64nvme {
        checksums.insert("crc64nvme".to_owned(), value.clone());
    }
    checksums
}

pub(super) fn validate_staged_part(
    staged: &StagedBody,
    content_length: Option<i64>,
    headers: &http::HeaderMap,
    trailing_headers: Option<s3s::TrailingHeaders>,
) -> S3Result<(String, BTreeMap<String, String>)> {
    if content_length.is_some_and(|length| length < 0 || length as u64 != staged.bytes) {
        return Err(s3s::s3_error!(IncompleteBody));
    }
    validate_body(staged, headers, trailing_headers)?;
    Ok((model::hex::encode(&staged.md5), staged_checksums(staged)))
}

pub(super) fn upload_part_output(
    etag: String,
    checksums: &BTreeMap<String, String>,
) -> S3Response<UploadPartOutput> {
    S3Response::new(UploadPartOutput {
        e_tag: Some(ETag::Strong(etag)),
        checksum_crc32: checksums.get("crc32").cloned(),
        checksum_crc32c: checksums.get("crc32c").cloned(),
        checksum_crc64nvme: checksums.get("crc64nvme").cloned(),
        checksum_md5: checksums.get("md5").cloned(),
        checksum_sha256: checksums.get("sha256").cloned(),
        ..Default::default()
    })
}

pub(super) struct RequestChecksums {
    pub(super) crc32: Option<String>,
    pub(super) crc32c: Option<String>,
    pub(super) crc64nvme: Option<String>,
    pub(super) md5: Option<String>,
    pub(super) sha256: Option<String>,
}

impl RequestChecksums {
    pub(super) fn take_from_complete(input: &mut CompleteMultipartUploadInput) -> Self {
        Self {
            crc32: input.checksum_crc32.take(),
            crc32c: input.checksum_crc32c.take(),
            crc64nvme: input.checksum_crc64nvme.take(),
            md5: input.checksum_md5.take(),
            sha256: input.checksum_sha256.take(),
        }
    }

    fn named(&self) -> [(&'static str, Option<&String>); 5] {
        [
            ("crc32", self.crc32.as_ref()),
            ("crc32c", self.crc32c.as_ref()),
            ("crc64nvme", self.crc64nvme.as_ref()),
            ("md5", self.md5.as_ref()),
            ("sha256", self.sha256.as_ref()),
        ]
    }

    pub(super) fn verify_full(&self, actual: &BTreeMap<String, String>) -> S3Result<()> {
        for (name, expected) in self.named() {
            if let Some(expected) = expected
                && actual.get(name) != Some(expected)
            {
                return Err(s3s::s3_error!(BadDigest));
            }
        }
        Ok(())
    }
}

pub(super) fn extract_completed_parts(
    upload: Option<CompletedMultipartUpload>,
) -> S3Result<Vec<CompletedPart>> {
    let parts = upload
        .and_then(|upload| upload.parts)
        .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
    if parts.is_empty() || parts.len() > MAX_PARTS {
        return Err(s3s::s3_error!(InvalidPart));
    }
    Ok(parts)
}

fn feed_completion_signature(
    parts: &[CompletedPart],
    request_checksums: &RequestChecksums,
    mut update: impl FnMut(&[u8]),
) -> S3Result<()> {
    let mut previous = 0;
    for part in parts {
        let number = part
            .part_number
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        if number <= previous || number > MAX_PART_NUMBER {
            return Err(s3s::s3_error!(InvalidPartOrder));
        }
        previous = number;
        let etag = part
            .e_tag
            .as_ref()
            .and_then(ETag::as_strong)
            .ok_or_else(|| s3s::s3_error!(InvalidPart))?;
        update(&number.to_be_bytes());
        update(etag.as_bytes());
        for value in [
            &part.checksum_crc32,
            &part.checksum_crc32c,
            &part.checksum_crc64nvme,
            &part.checksum_md5,
            &part.checksum_sha256,
        ] {
            update(value.as_deref().unwrap_or("").as_bytes());
            update(&[0]);
        }
    }
    for (_, value) in request_checksums.named() {
        update(value.map(String::as_str).unwrap_or("").as_bytes());
        update(&[0]);
    }
    Ok(())
}

/// Completion idempotency signature (SHA-256, preserved for durable publication records).
pub(super) fn completion_signature(
    parts: &[CompletedPart],
    request_checksums: &RequestChecksums,
) -> S3Result<String> {
    let mut digest = Sha256::new();
    feed_completion_signature(parts, request_checksums, |bytes| digest.update(bytes))?;
    Ok(model::hex::encode(&digest.finalize()))
}

pub(super) struct CompositeEtag {
    digest: Md5,
    total_bytes: u64,
    max_object_bytes: u64,
    count: usize,
}

impl CompositeEtag {
    pub(super) fn new(max_object_bytes: u64) -> Self {
        Self {
            digest: Md5::new(),
            total_bytes: 0,
            max_object_bytes,
            count: 0,
        }
    }

    pub(super) fn validate_and_push(
        &mut self,
        selected: &CompletedPart,
        stored: &StoredPart,
        expected_number: i32,
        is_last: bool,
    ) -> S3Result<()> {
        if stored.number != expected_number
            || selected.e_tag.as_ref().and_then(ETag::as_strong) != Some(stored.etag.as_str())
        {
            return Err(s3s::s3_error!(InvalidPart));
        }
        for (name, expected) in [
            ("crc32", selected.checksum_crc32.as_ref()),
            ("crc32c", selected.checksum_crc32c.as_ref()),
            ("crc64nvme", selected.checksum_crc64nvme.as_ref()),
            ("md5", selected.checksum_md5.as_ref()),
            ("sha256", selected.checksum_sha256.as_ref()),
        ] {
            if let Some(expected) = expected
                && stored.checksums.get(name) != Some(expected)
            {
                return Err(s3s::s3_error!(InvalidPart));
            }
        }
        if selected.checksum_sha1.is_some()
            || selected.checksum_sha512.is_some()
            || selected.checksum_xxhash64.is_some()
            || selected.checksum_xxhash3.is_some()
            || selected.checksum_xxhash128.is_some()
        {
            return Err(s3s::s3_error!(NotImplemented));
        }
        if !is_last && stored.bytes < MIN_NON_FINAL_PART_BYTES {
            return Err(s3s::s3_error!(EntityTooSmall));
        }
        self.total_bytes = self
            .total_bytes
            .checked_add(stored.bytes)
            .filter(|total| *total <= self.max_object_bytes)
            .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
        let md5 = model::hex::decode_array_exact::<16>(&stored.etag, "invalid part etag hex")
            .map_err(|_| s3s::s3_error!(InternalError))?;
        self.digest.update(md5);
        self.count += 1;
        Ok(())
    }

    pub(super) fn finish(self, expected_object_size: Option<i64>) -> S3Result<String> {
        if expected_object_size.is_some_and(|size| size < 0 || size as u64 != self.total_bytes) {
            return Err(s3s::s3_error!(InvalidRequest));
        }
        Ok(format!(
            "{}-{}",
            model::hex::encode(&self.digest.finalize()),
            self.count
        ))
    }
}

/// Builds the minimal checksum selection required for multipart completion.
pub(super) fn checksum_selection(
    session_algorithm: Option<&str>,
    request_checksums: &RequestChecksums,
) -> ChecksumSelection {
    let mut selection = ChecksumSelection {
        crc32: request_checksums.crc32.is_some(),
        crc32c: request_checksums.crc32c.is_some(),
        crc64nvme: request_checksums.crc64nvme.is_some(),
        md5: request_checksums.md5.is_some(),
        sha256: request_checksums.sha256.is_some(),
    };
    if let Some(algorithm) = session_algorithm {
        selection.include_algorithm(algorithm);
    }
    selection
}

pub(super) fn complete_output(
    bucket: String,
    key: String,
    etag: String,
    checksums: &BTreeMap<String, String>,
) -> S3Response<CompleteMultipartUploadOutput> {
    S3Response::new(CompleteMultipartUploadOutput {
        bucket: Some(bucket),
        key: Some(key),
        e_tag: Some(ETag::Strong(etag)),
        checksum_crc32: checksums.get("crc32").cloned(),
        checksum_crc32c: checksums.get("crc32c").cloned(),
        checksum_crc64nvme: checksums.get("crc64nvme").cloned(),
        checksum_md5: checksums.get("md5").cloned(),
        checksum_sha256: checksums.get("sha256").cloned(),
        checksum_type: (!checksums.is_empty())
            .then(|| ChecksumType::from("FULL_OBJECT".to_owned())),
        ..Default::default()
    })
}

pub(super) fn validate_list_parts_bounds(
    marker: Option<i32>,
    max_parts: Option<i32>,
) -> S3Result<(i32, i32)> {
    let marker = marker.unwrap_or(0);
    let max = max_parts.unwrap_or(MAX_LIST_LIMIT);
    if !(0..=MAX_PART_NUMBER).contains(&marker) || !(0..=MAX_LIST_LIMIT).contains(&max) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    Ok((marker, max.min(MAX_LIST_PAGE)))
}

pub(super) fn part_dto(part: StoredPart) -> Part {
    Part {
        part_number: Some(part.number),
        e_tag: Some(ETag::Strong(part.etag)),
        size: Some(part.bytes as i64),
        last_modified: Some(timestamp(part.modified)),
        checksum_crc32: part.checksums.get("crc32").cloned(),
        checksum_crc32c: part.checksums.get("crc32c").cloned(),
        checksum_crc64nvme: part.checksums.get("crc64nvme").cloned(),
        checksum_md5: part.checksums.get("md5").cloned(),
        checksum_sha256: part.checksums.get("sha256").cloned(),
        ..Default::default()
    }
}

pub(super) struct ListPartsPage {
    pub(super) bucket: String,
    pub(super) key: String,
    pub(super) upload_id: String,
    pub(super) marker: i32,
    pub(super) max_parts: i32,
    pub(super) parts: Vec<Part>,
    pub(super) is_truncated: bool,
    pub(super) next_marker: Option<i32>,
}

pub(super) fn list_parts_output(page: ListPartsPage) -> S3Response<ListPartsOutput> {
    S3Response::new(ListPartsOutput {
        bucket: Some(page.bucket),
        key: Some(page.key),
        upload_id: Some(page.upload_id),
        parts: Some(page.parts),
        part_number_marker: Some(page.marker),
        max_parts: Some(page.max_parts),
        is_truncated: Some(page.is_truncated),
        next_part_number_marker: if page.is_truncated {
            page.next_marker
        } else {
            None
        },
        ..Default::default()
    })
}

pub(super) fn validate_list_uploads_request(
    req: &S3Request<ListMultipartUploadsInput>,
) -> S3Result<i32> {
    if req.input.delimiter.is_some() || req.input.encoding_type.is_some() {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let max = req.input.max_uploads.unwrap_or(MAX_LIST_LIMIT);
    if !(0..=MAX_LIST_LIMIT).contains(&max) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    Ok(max.min(MAX_LIST_PAGE))
}

pub(super) fn upload_dto(key: String, upload_id: String, created: u64) -> MultipartUpload {
    MultipartUpload {
        key: Some(key),
        upload_id: Some(upload_id),
        initiated: Some(timestamp(created)),
        ..Default::default()
    }
}

pub(super) struct ListUploadsPage {
    pub(super) bucket: String,
    pub(super) prefix: String,
    pub(super) max_uploads: i32,
    pub(super) uploads: Vec<MultipartUpload>,
    pub(super) next: Option<(String, String)>,
    pub(super) key_marker: Option<String>,
    pub(super) upload_id_marker: Option<String>,
}

pub(super) fn list_uploads_output(page: ListUploadsPage) -> S3Response<ListMultipartUploadsOutput> {
    S3Response::new(ListMultipartUploadsOutput {
        bucket: Some(page.bucket),
        prefix: Some(page.prefix),
        max_uploads: Some(page.max_uploads),
        uploads: Some(page.uploads),
        is_truncated: Some(page.next.is_some()),
        next_key_marker: page.next.as_ref().map(|(key, _)| key.clone()),
        next_upload_id_marker: page.next.map(|(_, id)| id),
        key_marker: page.key_marker,
        upload_id_marker: page.upload_id_marker,
        ..Default::default()
    })
}
