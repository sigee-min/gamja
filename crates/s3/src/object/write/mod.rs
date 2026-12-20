mod batch;

use super::{now, reject_unsupported_headers, storage_error, validate_body, validate_metadata};
use crate::{Gateway, authentication::authorize};
use base64::Engine;
pub(crate) use batch::delete_objects_with_outcomes;
use contracts::object_meta::ObjectMeta;
use s3s::{S3Request, S3Response, S3Result, dto::*};
use std::collections::BTreeMap;
pub(crate) async fn put(
    gateway: &Gateway,
    req: S3Request<PutObjectInput>,
) -> S3Result<S3Response<PutObjectOutput>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let content_encoding = super::encoding::request(
        req.input.content_encoding.as_deref(),
        &req.headers,
        req.trailing_headers.is_some(),
    )?;
    if req.input.write_offset_bytes.is_some() {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let wire_digest = signed_body_digest(gateway, &req);
    let metadata: BTreeMap<String, String> =
        req.input.metadata.unwrap_or_default().into_iter().collect();
    validate_metadata(&metadata)?;
    let sse_spec = crate::kms::parse_sse_kms_headers(&req.headers)?;
    if sse_spec.is_some() && gateway.state.config.security.sse_kms.is_none() {
        return Err(s3s::s3_error!(NotImplemented, "SSE-KMS is not configured"));
    }
    let write_cond =
        super::ObjectCondition::from_etags(req.input.if_match, req.input.if_none_match);
    let expected = gateway
        .check_write_condition(dataset, &req.input.key, &write_cond)
        .await?;
    let trace = crate::server::request_trace();
    let mut staged = if sse_spec.is_some() {
        gateway
            .receive_put_in_memory(
                req.input.body,
                &req.headers,
                req.input.content_length,
                wire_digest,
            )
            .await?
    } else {
        gateway
            .receive_put(
                req.input.body,
                &req.headers,
                req.input.content_length,
                (dataset, &req.input.key),
                wire_digest,
            )
            .await?
    };
    if req
        .input
        .content_length
        .is_some_and(|length| length < 0 || length as u64 != staged.bytes)
    {
        return Err(s3s::s3_error!(IncompleteBody));
    }
    validate_body(&staged, &req.headers, req.trailing_headers)?;
    if let Some(trace) = &trace {
        trace.mark(model::io::trace::Stage::BodyReady);
    }
    let etag = model::hex::encode(&staged.md5);
    let checksum_crc32 =
        base64::engine::general_purpose::STANDARD.encode(staged.crc32.to_be_bytes());
    let checksum_md5 = base64::engine::general_purpose::STANDARD.encode(staged.md5);
    let checksum_sha256 = base64::engine::general_purpose::STANDARD.encode(staged.sha256);
    let checksum_crc32c = staged.crc32c.clone();
    let checksum_crc64nvme = staged.crc64nvme.clone();
    let mut checksums = BTreeMap::new();
    checksums.insert("crc32".to_owned(), checksum_crc32.clone());
    checksums.insert("md5".to_owned(), checksum_md5.clone());
    checksums.insert("sha256".to_owned(), checksum_sha256.clone());
    if let Some(value) = &checksum_crc32c {
        checksums.insert("crc32c".to_owned(), value.clone());
    }
    if let Some(value) = &checksum_crc64nvme {
        checksums.insert("crc64nvme".to_owned(), value.clone());
    }
    let mut sse_alg_out = None;
    let mut sse_kid_out = None;
    let mut sse_kms_meta = None;
    if let Some(spec) = &sse_spec {
        let kms = gateway
            .state
            .config
            .security
            .sse_kms
            .as_ref()
            .ok_or_else(|| s3s::s3_error!(NotImplemented, "SSE-KMS is not configured"))?;
        let quota = staged.quota();
        let plaintext = staged.take_in_memory().unwrap_or_default();
        drop(staged);
        let (ciphertext, sse_meta) = crate::kms::encrypt_sse_kms_payload(
            kms.as_ref(),
            &req.input.bucket,
            &req.input.key,
            spec,
            plaintext,
        )
        .await?;
        staged = crate::server::StagedBody::from_in_memory(quota, ciphertext)?;
        sse_alg_out = Some(ServerSideEncryption::from_static(
            crate::kms::SSE_ALGORITHM_KMS,
        ));
        sse_kid_out = Some(sse_meta.key_id.clone());
        sse_kms_meta = Some(sse_meta);
    }
    gateway
        .put_staged(
            dataset,
            req.input.key,
            staged,
            ObjectMeta {
                version: contracts::object_meta::S3_METADATA_VERSION,
                etag: etag.clone(),
                content_type: req
                    .input
                    .content_type
                    .unwrap_or_else(|| "application/octet-stream".to_owned()),
                content_encoding,
                metadata,
                modified: now(),
                sse_kms: sse_kms_meta,
                storage_profile: None,
                checksums,
            },
            expected,
        )
        .await?;
    Ok(S3Response::new(PutObjectOutput {
        e_tag: Some(ETag::Strong(etag)),
        checksum_crc32: Some(checksum_crc32),
        checksum_crc32c,
        checksum_crc64nvme,
        checksum_md5: Some(checksum_md5),
        checksum_sha256: Some(checksum_sha256),
        server_side_encryption: sse_alg_out,
        ssekms_key_id: sse_kid_out,
        ..Default::default()
    }))
}
// s3s 0.17.0 wraps authenticated SigV4 header PUTs carrying a single-chunk
// digest in an UploadStream. Only its successful EOF permits using the digest.
fn signed_body_digest(gateway: &Gateway, req: &S3Request<PutObjectInput>) -> Option<[u8; 32]> {
    if gateway.state.internal
        || req.input.body.is_none()
        || req.input.content_length.is_none_or(|length| length <= 0)
        || req.credentials.is_none()
        || req.region.is_none()
        || req.service.as_deref() != Some("s3")
        || req.trailing_headers.is_some()
        || !req
            .headers
            .get(http::header::AUTHORIZATION)?
            .as_bytes()
            .starts_with(b"AWS4-HMAC-SHA256 ")
    {
        return None;
    }
    let mut values = req
        .headers
        .get_all(contracts::headers::amz::CONTENT_SHA256)
        .iter();
    let value = values.next()?.as_bytes();
    if value.len() != 64 || values.next().is_some() {
        return None;
    }
    let value = std::str::from_utf8(value).ok()?;
    model::hex::decode_array_exact::<32>(value, "invalid sha256 hex").ok()
}

pub(crate) async fn delete(
    gateway: &Gateway,
    req: S3Request<DeleteObjectInput>,
) -> S3Result<S3Response<DeleteObjectOutput>> {
    let dataset = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    if req
        .input
        .version_id
        .as_deref()
        .is_some_and(|value| value != "null")
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let state = gateway.state.clone();
    let key = req.input.key;
    gateway
        .blocking(move || {
            match state
                .storage
                .delete_object(dataset, &key, model::ObjectCondition::Any)
            {
                Ok(()) | Err(model::Error::NotFound) => {}
                Err(error) => return Err(storage_error(error)),
            }
            Ok(())
        })
        .await?;
    Ok(S3Response::new(DeleteObjectOutput::default()))
}
