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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use base64::Engine;
    use contracts::ObjectService;
    use md5::{Digest as _, Md5};
    use sha2::Sha256;

    use super::*;
    use crate::server::Config;

    #[test]
    fn parse_and_resolve_copy_source_range_edge_cases() {
        assert_eq!(parse_copy_source_range("bytes=0-0").unwrap(), (0, 0));
        assert_eq!(
            parse_copy_source_range("bytes=10-5242879").unwrap(),
            (10, 5_242_879)
        );
        for malformed in [
            "",
            "0-10",
            "BYTES=0-10",
            "bytes=",
            "bytes=-10",
            "bytes=10-",
            "bytes=10-9",
            "bytes=+0-10",
            "bytes=0-+10",
            "bytes=0-1,2-3",
            "bytes= 0-1",
            "bytes=0-1 ",
            "bytes=abc-10",
            "bytes=0-999999999999999999999999999999",
        ] {
            let err = parse_copy_source_range(malformed).unwrap_err();
            assert_eq!(
                err.code(),
                &s3s::S3ErrorCode::InvalidArgument,
                "expected InvalidArgument for {malformed:?}"
            );
        }

        // Full object when no range is specified (including empty object).
        assert_eq!(resolve_copy_range(None, 0, 1024).unwrap(), (0, 0));
        assert_eq!(resolve_copy_range(None, 100, 1024).unwrap(), (0, 100));
        assert_eq!(
            resolve_copy_range(None, 2048, 1024).unwrap_err().code(),
            &s3s::S3ErrorCode::EntityTooLarge
        );

        // Bounded slices and out-of-bounds rejections.
        assert_eq!(resolve_copy_range(Some((0, 9)), 10, 1024).unwrap(), (0, 10));
        assert_eq!(resolve_copy_range(Some((5, 5)), 10, 1024).unwrap(), (5, 1));
        assert_eq!(
            resolve_copy_range(Some((0, 0)), 0, 1024)
                .unwrap_err()
                .code(),
            &s3s::S3ErrorCode::InvalidArgument
        );
        assert_eq!(
            resolve_copy_range(Some((0, 10)), 10, 1024)
                .unwrap_err()
                .code(),
            &s3s::S3ErrorCode::InvalidArgument
        );
        assert_eq!(
            resolve_copy_range(Some((0, 1024)), 2048, 1024)
                .unwrap_err()
                .code(),
            &s3s::S3ErrorCode::EntityTooLarge
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stage_range_for_part_hashes_inline_across_empty_buffered_and_streaming_backings() {
        let persistent = crate::test_support::in_memory_persistent_state();
        let storage = persistent.parts.clone();
        let mut cfg = Config::new(
            persistent,
            crate::test_support::StaticBucketDirectory::new([("bucket", model::DatasetId(1))]),
        );
        cfg.security.credential_provider = Some(crate::test_support::AllowAllTestProvider::arc(
            "key", "secret",
        ));
        cfg.admission.memory_reserve = Some(Arc::new(|_| Ok(Box::new(()))));
        let gw_buffered = Gateway::build(storage.clone(), cfg, false).unwrap();

        let empty_obj = storage
            .put_object(
                model::DatasetId(1),
                "empty",
                &mut std::io::Cursor::new(b""),
                model::ObjectCondition::Any,
                &[],
            )
            .unwrap();
        let empty = gw_buffered
            .stage_range_for_part(
                empty_obj.into_info(),
                0,
                0,
                model::DatasetId(1),
                "data/u1/empty".into(),
            )
            .await
            .unwrap();
        assert_eq!(
            model::hex::encode(&empty.md5),
            model::hex::encode(&Md5::digest(b""))
        );
        let empty_checksums = staged_checksums(&empty);
        assert_eq!(
            empty_checksums.get("sha256").map(String::as_str),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(Sha256::digest(b""))
                    .as_str()
            )
        );
        assert_eq!(
            empty_checksums.get("crc32").map(String::as_str),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(0u32.to_be_bytes())
                    .as_str()
            )
        );

        let payload = b"gamja-upload-part-copy-buffered-and-stream-check";
        let payload_obj = storage
            .put_object(
                model::DatasetId(1),
                "payload",
                &mut std::io::Cursor::new(payload),
                model::ObjectCondition::Any,
                &[],
            )
            .unwrap();
        let mut buffered = gw_buffered
            .stage_range_for_part(
                payload_obj.info().clone(),
                0,
                payload.len() as u64,
                model::DatasetId(1),
                "data/u1/buf".into(),
            )
            .await
            .unwrap();
        let buf_checksums = staged_checksums(&buffered);
        assert_eq!(
            model::hex::encode(&buffered.md5),
            model::hex::encode(&Md5::digest(payload))
        );
        assert_eq!(
            buf_checksums.get("sha256").map(String::as_str),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(Sha256::digest(payload))
                    .as_str()
            )
        );
        let restored = buffered.take_buffered().expect("buffer present");
        assert_eq!(restored.as_slice(), payload);

        // Force streaming fallback when buffered memory reservation is rejected (0 temp files).
        let stream_payload: Vec<u8> = (0..(16 * 1024))
            .map(|i| ((i * 17 + 3) % 251) as u8)
            .collect();
        let stream_obj = storage
            .put_object(
                model::DatasetId(1),
                "src/stream-part",
                &mut std::io::Cursor::new(&stream_payload),
                model::ObjectCondition::Any,
                &[],
            )
            .unwrap();
        let stream_persistent = crate::test_support::in_memory_persistent_state();
        let stream_parts = stream_persistent.parts.clone();
        let mut stream_cfg = Config::new(
            stream_persistent,
            crate::test_support::StaticBucketDirectory::new([("bucket", model::DatasetId(1))]),
        );
        stream_cfg.security.credential_provider = Some(
            crate::test_support::AllowAllTestProvider::arc("key", "secret"),
        );
        stream_cfg.limits.stream_buffer_bytes = 4096;
        stream_cfg.limits.stream_buffer_count = 1;
        stream_cfg.admission.memory_reserve = Some(Arc::new(|bytes| {
            if bytes > 10_000 {
                Err(model::Error::ResourceExhausted("force stream".into()))
            } else {
                Ok(Box::new(()))
            }
        }));
        let gw_stream = Gateway::build(storage, stream_cfg, false).unwrap();
        let mut streamed = gw_stream
            .stage_range_for_part(
                stream_obj.into_info(),
                0,
                stream_payload.len() as u64,
                model::DatasetId(1),
                "data/u1/stream".into(),
            )
            .await
            .unwrap();
        assert!(streamed.is_uploaded_part());
        assert_eq!(streamed.md5, Md5::digest(&stream_payload).as_slice());
        let stream_checksums = staged_checksums(&streamed);
        assert_eq!(
            stream_checksums.get("sha256").map(String::as_str),
            Some(
                base64::engine::general_purpose::STANDARD
                    .encode(Sha256::digest(&stream_payload))
                    .as_str()
            )
        );
        let stored_obj = stream_parts
            .head_object(model::DatasetId(1), "data/u1/stream")
            .unwrap();
        assert_eq!(stored_obj.size, stream_payload.len() as u64);
        assert!(streamed.take_buffered().is_none());
    }

    #[tokio::test]
    async fn upload_part_copy_rejects_control_separator_in_copy_source() {
        let persistent = crate::test_support::in_memory_persistent_state();
        let storage = persistent.parts.clone();
        let mut cfg = Config::new(
            persistent,
            crate::test_support::StaticBucketDirectory::new([("bucket", model::DatasetId(1))]),
        );
        cfg.security.credential_provider = Some(crate::test_support::AllowAllTestProvider::arc(
            "key", "secret",
        ));
        let gw = Gateway::build(storage, cfg, false).unwrap();

        for (src_bucket, src_key) in [("bucket", "evil\x1ekey"), ("bad\x1ebucket", "ok")] {
            let input = UploadPartCopyInput::builder()
                .bucket("bucket".into())
                .key("dst".into())
                .part_number(1)
                .upload_id("0123456789abcdef0123456789abcdef".into())
                .copy_source(CopySource::Bucket {
                    bucket: src_bucket.into(),
                    key: src_key.into(),
                    version_id: None,
                })
                .build()
                .unwrap();
            let mut req = S3Request {
                input,
                method: http::Method::PUT,
                uri: http::Uri::from_static(
                    "/bucket/dst?partNumber=1&uploadId=0123456789abcdef0123456789abcdef",
                ),
                headers: http::HeaderMap::new(),
                extensions: http::Extensions::new(),
                credentials: Some(s3s::auth::Credentials {
                    access_key: "key".into(),
                    secret_key: "secret".into(),
                }),
                region: None,
                service: None,
                trailing_headers: None,
            };
            crate::authentication::insert_test_identity(&mut req, "key", "user:key");
            let err = copy_part(&gw, req).await.unwrap_err();
            assert_eq!(err.code(), &s3s::S3ErrorCode::InvalidArgument);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn whole_object_upload_part_copy_uses_zero_copy_clone_without_reading_payload() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingUserObjects {
            inner: Arc<dyn contracts::ObjectService>,
            get_range_calls: AtomicUsize,
        }
        impl contracts::ObjectService for CountingUserObjects {
            fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
                self.inner.cloning()
            }
            fn publication(&self) -> Option<&dyn contracts::ObjectPublication> {
                self.inner.publication()
            }
            fn head_object(
                &self,
                dataset: model::DatasetId,
                key: &str,
            ) -> model::Result<model::ObjectInfo> {
                self.inner.head_object(dataset, key)
            }
            fn put_object(
                &self,
                dataset: model::DatasetId,
                key: &str,
                input: &mut dyn std::io::Read,
                condition: model::ObjectCondition,
                metadata: &[u8],
            ) -> model::Result<model::PutOutcome> {
                self.inner
                    .put_object(dataset, key, input, condition, metadata)
            }
            fn put_object_bytes(
                &self,
                dataset: model::DatasetId,
                key: &str,
                bytes: &[u8],
                condition: model::ObjectCondition,
                metadata: &[u8],
            ) -> model::Result<model::PutOutcome> {
                self.inner
                    .put_object_bytes(dataset, key, bytes, condition, metadata)
            }
            fn get_range(
                &self,
                object: &model::ObjectInfo,
                offset: u64,
                length: u64,
                output: &mut dyn std::io::Write,
            ) -> model::Result<()> {
                self.get_range_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.get_range(object, offset, length, output)
            }
            fn delete_object(
                &self,
                dataset: model::DatasetId,
                key: &str,
                condition: model::ObjectCondition,
            ) -> model::Result<()> {
                self.inner.delete_object(dataset, key, condition)
            }
            fn list_objects(
                &self,
                dataset: model::DatasetId,
                prefix: &str,
                after: Option<&str>,
                limit: usize,
            ) -> model::Result<model::ObjectPage> {
                self.inner.list_objects(dataset, prefix, after, limit)
            }
            fn rename_object(
                &self,
                dataset: model::DatasetId,
                source: &str,
                target: &str,
            ) -> model::Result<()> {
                self.inner.rename_object(dataset, source, target)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("copy-part.img");
        let pool = pool::Pool::create_image(&img, 32 << 20, volume::Limits::default()).unwrap();
        let persistent = crate::server::PersistentState {
            tables: crate::test_support::mem_tables(),
            parts: pool.tenant_protocol_objects("s3-parts").unwrap(),
        };
        let storage = Arc::new(CountingUserObjects {
            inner: pool.offline_user_objects(),
            get_range_calls: AtomicUsize::new(0),
        });
        let mut cfg = Config::new(
            persistent,
            crate::test_support::StaticBucketDirectory::new([("bucket", model::DatasetId(1))]),
        );
        cfg.security.credential_provider = Some(crate::test_support::AllowAllTestProvider::arc(
            "key", "secret",
        ));
        let gw = Gateway::build(storage.clone(), cfg, false).unwrap();

        let payload: Vec<u8> = (0..(256 * 1024))
            .map(|i| ((i * 31 + 7) % 251) as u8)
            .collect();
        let put_meta = crate::object::encode_meta(&contracts::object_meta::ObjectMeta {
            version: contracts::object_meta::S3_METADATA_VERSION,
            etag: model::hex::encode(&Md5::digest(&payload)),
            modified: 123,
            content_type: "application/octet-stream".into(),
            content_encoding: None,
            metadata: Default::default(),
            sse_kms: None,
            checksums: BTreeMap::from([(
                "sha256".into(),
                base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&payload)),
            )]),
        })
        .unwrap();
        storage
            .put_object_bytes(
                model::DatasetId(1),
                "source.bin",
                &payload,
                model::ObjectCondition::Any,
                &put_meta,
            )
            .unwrap();

        let mut create_req = S3Request {
            input: CreateMultipartUploadInput::builder()
                .bucket("bucket".into())
                .key("copied.bin".into())
                .build()
                .unwrap(),
            method: http::Method::POST,
            uri: http::Uri::from_static("/bucket/copied.bin?uploads"),
            headers: http::HeaderMap::new(),
            extensions: http::Extensions::new(),
            credentials: Some(s3s::auth::Credentials {
                access_key: "key".into(),
                secret_key: "secret".into(),
            }),
            region: None,
            service: None,
            trailing_headers: None,
        };
        crate::authentication::insert_test_identity(&mut create_req, "key", "user:key");
        let upload_id = crate::multipart::create(&gw, create_req)
            .await
            .unwrap()
            .output
            .upload_id
            .unwrap();

        let mut copy_req = S3Request {
            input: UploadPartCopyInput::builder()
                .bucket("bucket".into())
                .key("copied.bin".into())
                .part_number(1)
                .upload_id(upload_id.clone())
                .copy_source(CopySource::Bucket {
                    bucket: "bucket".into(),
                    key: "source.bin".into(),
                    version_id: None,
                })
                .build()
                .unwrap(),
            method: http::Method::PUT,
            uri: http::Uri::from_static("/bucket/copied.bin"),
            headers: http::HeaderMap::new(),
            extensions: http::Extensions::new(),
            credentials: Some(s3s::auth::Credentials {
                access_key: "key".into(),
                secret_key: "secret".into(),
            }),
            region: None,
            service: None,
            trailing_headers: None,
        };
        // Reserve unrelated live in-flight staging bytes from another request before
        // running the zero-copy part clone to verify copy_part never consumes them.
        let unrelated_live_staging = 200_000u64;
        gw.state.quota.reserve(unrelated_live_staging).unwrap();
        assert_eq!(gw.state.quota.inflight(), unrelated_live_staging);
        assert_eq!(gw.state.quota.durable(), crate::multipart::SESSION_CHARGE);

        crate::authentication::insert_test_identity(&mut copy_req, "key", "user:key");
        let copy_out = copy_part(&gw, copy_req).await.unwrap().output;
        let part_result = copy_out.copy_part_result.expect("copy_part_result");
        assert_eq!(
            storage.get_range_calls.load(Ordering::Relaxed),
            0,
            "whole-object UploadPartCopy must clone without reading source payload"
        );
        let expected_durable =
            crate::multipart::SESSION_CHARGE + crate::multipart::PART_CHARGE + payload.len() as u64;
        assert_eq!(
            gw.state.quota.inflight(),
            unrelated_live_staging,
            "zero-copy UploadPartCopy must not consume unrelated live staging quota"
        );
        assert_eq!(gw.state.quota.durable(), expected_durable);
        assert_eq!(
            gw.state.quota.used(),
            expected_durable + unrelated_live_staging
        );
        assert!(crate::multipart::session::reconcile_durable_quota(
            &gw.state
        ));
        assert_eq!(gw.state.quota.inflight(), unrelated_live_staging);
        assert_eq!(gw.state.quota.durable(), expected_durable);
        gw.state.quota.release(unrelated_live_staging);
        assert_eq!(gw.state.quota.inflight(), 0);
        assert_eq!(gw.state.quota.used(), expected_durable);

        let mut complete_req = S3Request {
            input: CompleteMultipartUploadInput::builder()
                .bucket("bucket".into())
                .key("copied.bin".into())
                .upload_id(upload_id)
                .multipart_upload(Some(CompletedMultipartUpload {
                    parts: Some(vec![CompletedPart {
                        part_number: Some(1),
                        e_tag: part_result.e_tag,
                        ..Default::default()
                    }]),
                }))
                .build()
                .unwrap(),
            method: http::Method::POST,
            uri: http::Uri::from_static("/bucket/copied.bin"),
            headers: http::HeaderMap::new(),
            extensions: http::Extensions::new(),
            credentials: Some(s3s::auth::Credentials {
                access_key: "key".into(),
                secret_key: "secret".into(),
            }),
            region: None,
            service: None,
            trailing_headers: None,
        };
        crate::authentication::insert_test_identity(&mut complete_req, "key", "user:key");
        crate::multipart::complete(&gw, complete_req).await.unwrap();
        assert_eq!(storage.get_range_calls.load(Ordering::Relaxed), 0);

        let copied_obj = storage
            .head_object(model::DatasetId(1), "copied.bin")
            .unwrap();
        let mut round_trip = Vec::new();
        storage
            .get_range(&copied_obj, 0, copied_obj.size, &mut round_trip)
            .unwrap();
        assert_eq!(round_trip, payload);
    }
}
