use super::{
    ObjectCondition as S3Condition, encode_meta, now, publish_object, reject_unsupported_headers,
    storage_error, timestamp, validate_copy_source, validate_metadata,
};
use crate::{Gateway, authentication::authorize};
use contracts::object_meta::ObjectMeta;
use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectReference};
use s3s::{S3Request, S3Response, S3Result, dto::*};

struct CloneCandidate {
    source_object: ObjectInfo,
    target_key: String,
    expected: ObjectCondition,
    meta: ObjectMeta,
}

enum CloneOutcome {
    Cloned { modified: u64 },
    Fallback(Box<CloneCandidate>),
}

async fn try_clone_object(
    gateway: &Gateway,
    mut candidate: CloneCandidate,
) -> S3Result<CloneOutcome> {
    let state = gateway.state.clone();
    gateway
        .blocking(move || {
            let Some(cloner) = state.storage.cloning() else {
                return Ok(CloneOutcome::Fallback(Box::new(candidate)));
            };
            if candidate.source_object.size > cloner.max_bytes() {
                return Ok(CloneOutcome::Fallback(Box::new(candidate)));
            }
            let domain = cloner.domain_id();
            candidate.meta.modified = now();
            let modified = candidate.meta.modified;
            let encoded = encode_meta(&candidate.meta)?;
            cloner
                .clone_object(
                    domain,
                    &candidate.source_object,
                    &candidate.target_key,
                    candidate.expected,
                    &encoded,
                )
                .map_err(storage_error)?;
            Ok(CloneOutcome::Cloned { modified })
        })
        .await
}

async fn copy_via_staging(
    gateway: &Gateway,
    destination: DatasetId,
    candidate: CloneCandidate,
) -> S3Result<u64> {
    gateway
        .copy_object_streaming(
            candidate.source_object,
            destination,
            candidate.target_key,
            candidate.meta,
            candidate.expected,
        )
        .await
}

struct SseCopyRequest<'a> {
    source_dataset: DatasetId,
    source_bucket: &'a str,
    source_key: &'a str,
    destination: DatasetId,
    dest_bucket: &'a str,
    target_key: String,
    expected: ObjectCondition,
    meta: ObjectMeta,
    dest_spec: Option<crate::kms::SseKmsRequestSpec>,
}

async fn copy_with_sse_kms(
    gateway: &Gateway,
    req: SseCopyRequest<'_>,
) -> S3Result<(u64, Option<ServerSideEncryption>, Option<String>)> {
    let SseCopyRequest {
        source_dataset,
        source_bucket,
        source_key,
        destination,
        dest_bucket,
        target_key,
        expected,
        mut meta,
        dest_spec,
    } = req;
    let kms = gateway
        .state
        .config
        .security
        .sse_kms
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(NotImplemented, "SSE-KMS is not configured"))?;
    let state = gateway.state.clone();
    let max_bytes = gateway.state.config.limits.max_object_bytes;
    let src_key_owned = source_key.to_owned();
    let source_read = gateway
        .blocking(move || {
            contracts::shard::read(
                &state.storage,
                contracts::shard::ReadRequest {
                    dataset: source_dataset,
                    key: &src_key_owned,
                    expected_version: None,
                },
            )
            .map_err(storage_error)
        })
        .await?;
    let source_sse = meta.sse_kms.take();
    let (src_cipher, plaintext_len) = match &source_sse {
        Some(sse) => {
            crate::kms::validate_stored_sse_kms(sse)?;
            let expected_cipher = crate::kms::expected_ciphertext_len(sse.plaintext_len)?;
            if source_read.object.size != expected_cipher {
                return Err(s3s::s3_error!(
                    InternalError,
                    "SSE-KMS ciphertext length mismatch"
                ));
            }
            if sse.plaintext_len > max_bytes {
                return Err(s3s::s3_error!(EntityTooLarge));
            }
            let cipher = crate::kms::SseKmsChunkCipher::open_decrypt(
                kms.as_ref(),
                source_bucket,
                source_key,
                sse,
            )
            .await?;
            (Some(cipher), sse.plaintext_len)
        }
        None => {
            if source_read.object.size > max_bytes {
                return Err(s3s::s3_error!(EntityTooLarge));
            }
            (None, source_read.object.size)
        }
    };
    let target_spec = match dest_spec {
        Some(spec) => spec,
        None => {
            let prev = source_sse
                .ok_or_else(|| s3s::s3_error!(InternalError, "missing SSE-KMS copy spec"))?;
            crate::kms::SseKmsRequestSpec {
                key_id: Some(prev.key_id),
                context: prev.encryption_context,
            }
        }
    };
    let (dest_cipher, new_sse) = crate::kms::SseKmsChunkCipher::open_encrypt(
        kms.as_ref(),
        dest_bucket,
        &target_key,
        &target_spec,
        plaintext_len,
    )
    .await?;
    let kid = new_sse.key_id.clone();
    let dest_cipher_len = crate::kms::expected_ciphertext_len(plaintext_len)?;
    meta.sse_kms = Some(new_sse);
    let (mut writer, receiver) = streaming::channel(
        streaming::Config {
            buffer_bytes: gateway.state.config.limits.stream_buffer_bytes,
            buffer_count: gateway.state.config.limits.stream_buffer_count,
        },
        dest_cipher_len,
        gateway.state.config.admission.memory_reserve.as_ref(),
    )
    .map_err(storage_error)?;
    let read_permit = gateway.acquire_worker(true).await?;
    let write_permit = gateway.acquire_worker(false).await?;
    let src_size = source_read.object.size;
    let src_body = source_read.body;

    let producer = crate::server::storage_task(move || {
        let _permit = read_permit;
        let result =
            stream_reencrypt_to_writer(src_body, src_size, src_cipher, dest_cipher, &mut writer);
        let ok = result.is_ok();
        writer.finish(result.map_err(|e| std::io::Error::other(e.to_string())));
        if !ok {
            return Err(s3s::s3_error!(
                InternalError,
                "SSE-KMS streaming copy re-encryption failed"
            ));
        }
        Ok(())
    });

    let state = gateway.state.clone();
    let consumer = crate::server::storage_task(move || {
        let _permit = write_permit;
        let mut reader = receiver.into_reader();
        publish_object(
            &state,
            destination,
            &target_key,
            &mut reader,
            &mut meta,
            expected,
        )?;
        Ok::<u64, s3s::S3Error>(meta.modified)
    });

    let (prod_res, cons_res) = tokio::join!(producer, consumer);
    prod_res.map_err(|_| s3s::s3_error!(InternalError, "SSE-KMS copy producer failed"))??;
    let modified =
        cons_res.map_err(|_| s3s::s3_error!(InternalError, "SSE-KMS copy consumer failed"))??;
    Ok((
        modified,
        Some(ServerSideEncryption::from_static(
            crate::kms::SSE_ALGORITHM_KMS,
        )),
        Some(kid),
    ))
}

fn stream_reencrypt_to_writer<W: std::io::Write>(
    source: Box<dyn contracts::shard::ReadBody>,
    src_size: u64,
    src_cipher: Option<crate::kms::SseKmsChunkCipher>,
    dest_cipher: crate::kms::SseKmsChunkCipher,
    out: &mut W,
) -> std::io::Result<()> {
    if dest_cipher.plaintext_len() == 0 && src_cipher.is_none() {
        let mut empty = Vec::with_capacity(crate::kms::SSE_KMS_TAG_BYTES);
        dest_cipher
            .seal_chunk_in_place(0, true, &mut empty)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        return out.write_all(&empty);
    }
    let mut rw = ChunkReencryptingWriter {
        src_cipher,
        dest_cipher,
        out,
        chunk_idx: 0,
        scratch: zeroize::Zeroizing::new(Vec::with_capacity(
            crate::kms::SSE_KMS_CIPHER_CHUNK_BYTES,
        )),
    };
    source
        .copy(0, src_size, &mut rw)
        .map_err(|e| std::io::Error::other(format!("SSE-KMS source read failed: {e}")))?;
    rw.finish()
}

struct ChunkReencryptingWriter<'a, W: std::io::Write> {
    src_cipher: Option<crate::kms::SseKmsChunkCipher>,
    dest_cipher: crate::kms::SseKmsChunkCipher,
    out: &'a mut W,
    chunk_idx: u64,
    scratch: zeroize::Zeroizing<Vec<u8>>,
}

impl<W: std::io::Write> ChunkReencryptingWriter<'_, W> {
    fn expected_in_len(&self, idx: u64) -> usize {
        match &self.src_cipher {
            Some(src) => src.expected_cipher_chunk_len(idx),
            None => self.dest_cipher.expected_plaintext_chunk_len(idx),
        }
    }

    fn flush_chunk(&mut self) -> std::io::Result<()> {
        let idx = self.chunk_idx;
        let is_final = idx + 1 == self.dest_cipher.total_chunks();
        if let Some(ref src) = self.src_cipher {
            src.open_chunk_in_place(idx, is_final, &mut self.scratch)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        }
        self.dest_cipher
            .seal_chunk_in_place(idx, is_final, &mut self.scratch)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        self.out.write_all(&self.scratch)?;
        self.scratch.clear();
        self.chunk_idx += 1;
        Ok(())
    }

    fn finish(self) -> std::io::Result<()> {
        if !self.scratch.is_empty() || self.chunk_idx != self.dest_cipher.total_chunks() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated SSE-KMS source object",
            ));
        }
        Ok(())
    }
}

impl<W: std::io::Write> std::io::Write for ChunkReencryptingWriter<'_, W> {
    fn write(&mut self, mut bytes: &[u8]) -> std::io::Result<usize> {
        let total = bytes.len();
        while !bytes.is_empty() {
            if self.chunk_idx >= self.dest_cipher.total_chunks() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unexpected trailing bytes during SSE-KMS copy",
                ));
            }
            let expected = self.expected_in_len(self.chunk_idx);
            let need = expected - self.scratch.len();
            let take = bytes.len().min(need);
            self.scratch.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.scratch.len() == expected {
                self.flush_chunk()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(crate) async fn copy(
    gateway: &Gateway,
    req: S3Request<CopyObjectInput>,
) -> S3Result<S3Response<CopyObjectOutput>> {
    let destination = authorize(&gateway.state, &req, &req.input.bucket, true)?;
    reject_unsupported_headers(&req.headers)?;
    let dest_sse_spec = crate::kms::parse_sse_kms_headers(&req.headers)?;
    if dest_sse_spec.is_some() && gateway.state.config.security.sse_kms.is_none() {
        return Err(s3s::s3_error!(NotImplemented, "SSE-KMS is not configured"));
    }
    let content_encoding =
        super::encoding::request(req.input.content_encoding.as_deref(), &req.headers, false)?;
    let CopySource::Bucket {
        bucket,
        key,
        version_id,
    } = req.input.copy_source.clone()
    else {
        return Err(s3s::s3_error!(NotImplemented));
    };
    if version_id.as_deref().is_some_and(|value| value != "null") {
        return Err(s3s::s3_error!(NotImplemented));
    }
    validate_copy_source(&bucket, &key)?;
    let source_condition = S3Condition::parse(
        req.input.copy_source_if_match.clone(),
        req.input.copy_source_if_none_match.clone(),
        req.input.copy_source_if_modified_since.clone(),
        req.input.copy_source_if_unmodified_since.clone(),
    )?;
    let dest_condition =
        S3Condition::from_etags(req.input.if_match.clone(), req.input.if_none_match.clone());
    let (binding, _source_guard) =
        crate::authentication::copy_source(&gateway.state, &req, &bucket).await?;
    let source = binding.dataset;
    if !crate::authentication::allowed(
        &gateway.state,
        &req,
        contracts::iam_actions::s3::GET_OBJECT,
        Some(&bucket),
        binding,
        Some(&key),
    )
    .await?
    {
        return Err(s3s::s3_error!(AccessDenied));
    }
    let (object, mut meta) = gateway.head_with_meta(source, key.to_string()).await?;
    source_condition.evaluate_source(&meta.etag)?;
    let expected = gateway
        .check_write_condition(destination, &req.input.key, &dest_condition)
        .await?;
    if req
        .input
        .metadata_directive
        .as_ref()
        .is_some_and(|directive| directive.as_str() == "REPLACE")
    {
        meta.metadata = req.input.metadata.unwrap_or_default().into_iter().collect();
        validate_metadata(&meta.metadata)?;
        meta.content_encoding = content_encoding;
        meta.content_type = req
            .input
            .content_type
            .unwrap_or_else(|| "application/octet-stream".to_owned());
    }
    let etag = meta.etag.clone();
    let target_key = req.input.key;
    let same_location =
        source == destination && bucket.as_ref() == req.input.bucket && key.as_ref() == target_key;
    let (modified, sse_alg_out, sse_kid_out) =
        if dest_sse_spec.is_some() || (meta.sse_kms.is_some() && !same_location) {
            copy_with_sse_kms(
                gateway,
                SseCopyRequest {
                    source_dataset: source,
                    source_bucket: &bucket,
                    source_key: &key,
                    destination,
                    dest_bucket: &req.input.bucket,
                    target_key,
                    expected,
                    meta,
                    dest_spec: dest_sse_spec,
                },
            )
            .await?
        } else {
            let sse_alg = meta
                .sse_kms
                .as_ref()
                .map(|_| ServerSideEncryption::from_static(crate::kms::SSE_ALGORITHM_KMS));
            let sse_kid = meta.sse_kms.as_ref().map(|s| s.key_id.clone());
            let clone_eligible = source == destination
                && object.dataset_id == destination
                && object.key != target_key
                && matches!(object.reference, ObjectReference::Blob(_));
            let candidate = CloneCandidate {
                source_object: object,
                target_key,
                expected,
                meta,
            };
            let modified = if clone_eligible {
                match try_clone_object(gateway, candidate).await? {
                    CloneOutcome::Cloned { modified } => modified,
                    CloneOutcome::Fallback(candidate) => {
                        copy_via_staging(gateway, destination, *candidate).await?
                    }
                }
            } else {
                copy_via_staging(gateway, destination, candidate).await?
            };
            (modified, sse_alg, sse_kid)
        };
    Ok(S3Response::new(CopyObjectOutput {
        copy_object_result: Some(CopyObjectResult {
            e_tag: Some(ETag::Strong(etag)),
            last_modified: Some(timestamp(modified)),
            ..Default::default()
        }),
        server_side_encryption: sse_alg_out,
        ssekms_key_id: sse_kid_out,
        ..Default::default()
    }))
}

#[cfg(test)]
mod tests;
