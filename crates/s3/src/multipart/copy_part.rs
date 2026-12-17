//! S3 `UploadPartCopy` (`PUT /{bucket}/{key}?partNumber=N&uploadId=ID` + `x-amz-copy-source`).

use std::collections::BTreeMap;

use base64::Engine;
use contracts::object_meta::ObjectMeta;
use s3s::{S3Request, S3Response, S3Result, dto::*};

use super::common::{MAX_PART_NUMBER, staged_checksums};
use super::part::{
    PartCommit, PartCommitMeta, commit_staged_part, finalize_part_commit, recover_before_stage,
    reserve_part_intent,
};
use super::{
    Phase, data_key, quota,
    records::{load_part, load_upload, with_upload_branch},
};
use crate::{
    Gateway,
    authentication::authorize,
    object::{ObjectCondition, now, reject_unsupported_headers, timestamp, validate_copy_source},
    server::{random_id, safe_id},
};

struct ValidatedCopyRequest {
    principal: String,
    source_bucket: String,
    source_key: String,
    source_condition: ObjectCondition,
    byte_range: Option<(u64, u64)>,
}

enum FastCloneOutcome {
    Committed,
    Fallback,
}

fn whole_object_identity(meta: &ObjectMeta) -> Option<(String, BTreeMap<String, String>)> {
    let etag = if meta.etag.len() == 32 && meta.etag.bytes().all(|b| b.is_ascii_hexdigit()) {
        meta.etag.to_ascii_lowercase()
    } else {
        let md5_b64 = meta.checksums.get("md5")?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(md5_b64)
            .ok()?;
        let arr: [u8; 16] = raw.try_into().ok()?;
        model::hex::encode(&arr)
    };
    let mut checksums = meta.checksums.clone();
    if !checksums.contains_key("md5") {
        let arr = model::hex::decode_array_exact::<16>(&etag, "etag").ok()?;
        checksums.insert(
            "md5".to_owned(),
            base64::engine::general_purpose::STANDARD.encode(arr),
        );
    }
    Some((etag, checksums))
}

fn can_clone_whole_part(
    gateway: &Gateway,
    object: &model::ObjectInfo,
    upload_dataset: model::DatasetId,
    start: u64,
    length: u64,
) -> bool {
    if start != 0
        || length == 0
        || length != object.size
        || object.dataset_id != upload_dataset
        || !matches!(object.reference, model::ObjectReference::Blob(_))
    {
        return false;
    }
    let parts_svc = &gateway.state.config.multipart.persistent_state.parts;
    let (Some(src_clone), Some(parts_clone)) =
        (gateway.state.storage.cloning(), parts_svc.cloning())
    else {
        return false;
    };
    let domain = src_clone.domain_id();
    domain != [0; 16] && domain == parts_clone.domain_id() && length <= parts_clone.max_bytes()
}

struct ClonePartCtx {
    meta: PartCommitMeta,
    source_object: model::ObjectInfo,
}

async fn try_clone_whole_part(gateway: &Gateway, ctx: ClonePartCtx) -> S3Result<FastCloneOutcome> {
    let lock = gateway.state.lock_upload(&ctx.meta.id).await;
    let state = gateway.state.clone();
    gateway
        .blocking(move || {
            let _lock = lock;
            let mut upload = load_upload(
                &state,
                &ctx.meta.id,
                &ctx.meta.bucket,
                &ctx.meta.key,
                &ctx.meta.principal,
            )?;
            if !matches!(upload.value.phase, Phase::Open) || upload.value.inflight.is_some() {
                return Err(s3s::s3_error!(OperationAborted));
            }
            let branch = upload.value.session.branch.clone();
            with_upload_branch(branch.as_ref(), || {
                let previous = load_part(&state, &upload.value, ctx.meta.part_number)?;
                if previous.as_ref().is_some_and(|old| {
                    old.value.part.bytes == ctx.meta.bytes
                        && old.value.part.etag == ctx.meta.etag
                        && old.value.part.checksums.get("sha256")
                            == ctx.meta.checksums.get("sha256")
                }) {
                    return Ok(FastCloneOutcome::Committed);
                }
                let parts_svc = &state.config.multipart.persistent_state.parts;
                let Some(parts_clone) = parts_svc.cloning() else {
                    return Ok(FastCloneOutcome::Fallback);
                };
                let domain = parts_clone.domain_id();
                if domain == [0; 16] || ctx.meta.bytes > parts_clone.max_bytes() {
                    return Ok(FastCloneOutcome::Fallback);
                }
                let dataset = upload.value.dataset;
                let intent_id = reserve_part_intent(
                    &state,
                    &mut upload,
                    ctx.meta.part_number,
                    ctx.meta.bytes,
                    0,
                    &previous,
                    &ctx.meta.data,
                )?;
                let target_key = data_key(&ctx.meta.id, &ctx.meta.data);
                let cloned = match parts_clone.compose_objects(
                    domain,
                    std::slice::from_ref(&ctx.source_object),
                    &target_key,
                    model::ObjectCondition::Missing,
                    &[],
                ) {
                    Ok(info) => Ok(info),
                    Err(model::Error::InvalidArgument(_)) => parts_clone.clone_object(
                        domain,
                        &ctx.source_object,
                        &target_key,
                        model::ObjectCondition::Missing,
                        &[],
                    ),
                    Err(err) => Err(err),
                };
                let info = match cloned {
                    Ok(info) => info,
                    Err(model::Error::InvalidArgument(_)) => {
                        let _ = quota::recover_intent(
                            &state,
                            &super::records::intent_sk(&ctx.meta.id, &intent_id),
                        );
                        return Ok(FastCloneOutcome::Fallback);
                    }
                    Err(err) => return Err(super::records::error(err)),
                };
                if info.size != ctx.meta.bytes {
                    return Err(s3s::s3_error!(InternalError, "Cloned part length mismatch"));
                }
                finalize_part_commit(&state, dataset, &intent_id, &previous, ctx.meta)?;
                Ok(FastCloneOutcome::Committed)
            })
        })
        .await
}

pub(crate) async fn copy_part(
    gateway: &Gateway,
    req: S3Request<UploadPartCopyInput>,
) -> S3Result<S3Response<UploadPartCopyOutput>> {
    let validated = validate_copy_request(gateway, &req)?;
    let (binding, _source_guard) =
        crate::authentication::copy_source(&gateway.state, &req, &validated.source_bucket).await?;
    let source = binding.dataset;
    if !crate::authentication::allowed(
        &gateway.state,
        &req,
        contracts::iam_actions::s3::GET_OBJECT,
        Some(&validated.source_bucket),
        binding,
        Some(&validated.source_key),
    )
    .await?
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    let (object, meta) = gateway.head_with_meta(source, validated.source_key).await?;
    if meta.sse_kms.is_some() {
        return Err(s3s::s3_error!(
            NotImplemented,
            "UploadPartCopy from SSE-KMS object is not supported"
        ));
    }
    validated.source_condition.evaluate_source(&meta.etag)?;
    let (start, length) = resolve_copy_range(
        validated.byte_range,
        object.size,
        gateway.state.config.limits.max_object_bytes,
    )?;
    let upload_dataset = recover_before_stage(
        gateway,
        &req.input.upload_id,
        &req.input.bucket,
        &req.input.key,
        &validated.principal,
    )
    .await?;

    if can_clone_whole_part(gateway, &object, upload_dataset, start, length)
        && let Some((etag, checksums)) = whole_object_identity(&meta)
    {
        let data = random_id()?;
        let response_etag = etag.clone();
        let response_checksums = checksums.clone();
        let ctx = ClonePartCtx {
            meta: PartCommitMeta {
                id: req.input.upload_id.clone(),
                bucket: req.input.bucket.clone(),
                key: req.input.key.clone(),
                principal: validated.principal.clone(),
                part_number: req.input.part_number,
                data,
                bytes: length,
                etag,
                checksums,
            },
            source_object: object.clone(),
        };
        if matches!(
            try_clone_whole_part(gateway, ctx).await?,
            FastCloneOutcome::Committed
        ) {
            return Ok(copy_part_output(response_etag, now(), &response_checksums));
        }
    }

    let data = random_id()?;
    let staging_key = data_key(&req.input.upload_id, &data);
    let staged = gateway
        .stage_range_for_part(object, start, length, upload_dataset, staging_key)
        .await?;
    let etag = model::hex::encode(&staged.md5);
    let checksums = staged_checksums(&staged);
    let response_etag = etag.clone();
    let response_checksums = checksums.clone();
    let commit = PartCommit {
        meta: PartCommitMeta {
            id: req.input.upload_id,
            bucket: req.input.bucket,
            key: req.input.key,
            principal: validated.principal,
            part_number: req.input.part_number,
            data,
            bytes: staged.bytes,
            etag,
            checksums,
        },
        staged,
    };
    commit_staged_part(gateway, commit).await?;
    Ok(copy_part_output(response_etag, now(), &response_checksums))
}

fn validate_copy_request(
    gateway: &Gateway,
    req: &S3Request<UploadPartCopyInput>,
) -> S3Result<ValidatedCopyRequest> {
    let principal = crate::authentication::owner(&gateway.state, req)?;
    authorize(&gateway.state, req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    if !(1..=MAX_PART_NUMBER).contains(&req.input.part_number) {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    safe_id(&req.input.upload_id)?;
    let CopySource::Bucket {
        bucket,
        key,
        version_id,
    } = req.input.copy_source.clone()
    else {
        return Err(s3s::s3_error!(NotImplemented));
    };
    validate_copy_source(&bucket, &key)?;
    if version_id.as_deref().is_some_and(|value| value != "null")
        || req.input.copy_source_sse_customer_algorithm.is_some()
        || req.input.copy_source_sse_customer_key.is_some()
        || req.input.copy_source_sse_customer_key_md5.is_some()
        || req.input.sse_customer_algorithm.is_some()
        || req.input.sse_customer_key.is_some()
        || req.input.sse_customer_key_md5.is_some()
        || req.input.expected_bucket_owner.is_some()
        || req.input.expected_source_bucket_owner.is_some()
        || req.input.request_payer.is_some()
    {
        return Err(s3s::s3_error!(NotImplemented));
    }
    let source_condition = ObjectCondition::parse(
        req.input.copy_source_if_match.clone(),
        req.input.copy_source_if_none_match.clone(),
        req.input.copy_source_if_modified_since.clone(),
        req.input.copy_source_if_unmodified_since.clone(),
    )?;
    let byte_range = req
        .input
        .copy_source_range
        .as_deref()
        .map(parse_copy_source_range)
        .transpose()?;
    Ok(ValidatedCopyRequest {
        principal,
        source_bucket: bucket.into(),
        source_key: key.into(),
        source_condition,
        byte_range,
    })
}

/// Parses an S3 `x-amz-copy-source-range` header of the exact form `bytes=first-last`.
fn parse_copy_source_range(raw: &str) -> S3Result<(u64, u64)> {
    let spec = raw
        .strip_prefix("bytes=")
        .ok_or_else(|| s3s::s3_error!(InvalidArgument))?;
    let (first_str, last_str) = spec
        .split_once('-')
        .ok_or_else(|| s3s::s3_error!(InvalidArgument))?;
    if first_str.is_empty()
        || last_str.is_empty()
        || !first_str.bytes().all(|b| b.is_ascii_digit())
        || !last_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    let first = first_str
        .parse::<u64>()
        .map_err(|_| s3s::s3_error!(InvalidArgument))?;
    let last = last_str
        .parse::<u64>()
        .map_err(|_| s3s::s3_error!(InvalidArgument))?;
    if first > last {
        return Err(s3s::s3_error!(InvalidArgument));
    }
    Ok((first, last))
}

fn resolve_copy_range(
    requested: Option<(u64, u64)>,
    object_size: u64,
    max_object_bytes: u64,
) -> S3Result<(u64, u64)> {
    let (start, length) = match requested {
        None => (0, object_size),
        Some((first, last)) => {
            if last >= object_size {
                return Err(s3s::s3_error!(InvalidArgument));
            }
            let length = last
                .checked_sub(first)
                .and_then(|diff| diff.checked_add(1))
                .ok_or_else(|| s3s::s3_error!(InvalidArgument))?;
            (first, length)
        }
    };
    if length > max_object_bytes {
        return Err(s3s::s3_error!(EntityTooLarge));
    }
    Ok((start, length))
}

fn copy_part_output(
    etag: String,
    modified: u64,
    checksums: &BTreeMap<String, String>,
) -> S3Response<UploadPartCopyOutput> {
    S3Response::new(UploadPartCopyOutput {
        copy_part_result: Some(CopyPartResult {
            e_tag: Some(ETag::Strong(etag)),
            last_modified: Some(timestamp(modified)),
            checksum_crc32: checksums.get("crc32").cloned(),
            checksum_crc32c: checksums.get("crc32c").cloned(),
            checksum_crc64nvme: checksums.get("crc64nvme").cloned(),
            checksum_md5: checksums.get("md5").cloned(),
            checksum_sha256: checksums.get("sha256").cloned(),
            ..Default::default()
        }),
        ..Default::default()
    })
}

