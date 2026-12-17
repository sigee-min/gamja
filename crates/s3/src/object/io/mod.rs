use super::{
    ObjectCondition as S3Condition, encode_meta, now, publish_object, read_meta, storage_error,
};
use crate::{Gateway, server::StagedBody};
use contracts::object_meta::ObjectMeta;
use model::io::trace::read_failure;
use model::{DatasetId, ObjectCondition, ObjectInfo};
use s3s::{S3Result, dto::StreamingBlob};
use std::io::Write;
struct InlineBytesStream {
    bytes: Option<bytes::Bytes>,
    _charge: parking_lot::Mutex<Box<dyn Send>>,
}

impl futures_util::Stream for InlineBytesStream {
    type Item = std::io::Result<bytes::Bytes>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        std::task::Poll::Ready(self.bytes.take().map(Ok))
    }
}

pub(crate) struct OpenedRead {
    pub(crate) read: contracts::shard::ReadReply,
    permit: tokio::sync::OwnedSemaphorePermit,
}

pub(crate) struct GetReadRequest {
    pub(crate) dataset: DatasetId,
    pub(crate) key: String,
    pub(crate) range: Option<s3s::dto::Range>,
    pub(crate) condition: S3Condition,
}

pub(crate) enum GetReadBody {
    Inline {
        bytes: bytes::Bytes,
        charge: Option<Box<dyn Send>>,
    },
    Stream(Box<OpenedRead>),
}

pub(crate) struct PreparedGet {
    pub(crate) meta: ObjectMeta,
    pub(crate) full_size: u64,
    pub(crate) range: std::ops::Range<u64>,
    pub(crate) body: GetReadBody,
}

impl Gateway {
    /// Opens a `GetObject` read and, for bounded bodies (`<= stream_buffer_bytes` or empty),
    /// completes the payload copy inside the same blocking worker hop to eliminate a second
    /// `spawn_blocking` dispatch and `frame_channel` allocation.
    pub(crate) async fn open_get(&self, req: GetReadRequest) -> S3Result<PreparedGet> {
        let permit = self.acquire_worker(true).await?;
        let storage = self.state.storage.clone();
        let inline_limit = self.state.config.limits.stream_buffer_bytes as u64;
        let memory_reserve = self.state.config.admission.memory_reserve.clone();
        crate::server::storage_task(move || {
            let request = contracts::shard::ReadRequest {
                dataset: req.dataset,
                key: &req.key,
                expected_version: None,
            };
            let read = contracts::shard::read(&storage, request)
                .inspect_err(|error| read_failure("s3_read_select", 0, 0, error))
                .map_err(storage_error)?;
            let meta = read_meta(&read.object)?;
            req.condition.evaluate_read(&meta.etag)?;
            let is_sse_kms = meta.sse_kms.is_some();
            let (full_size, range) = if let Some(ref sse) = meta.sse_kms {
                crate::kms::validate_stored_sse_kms(sse)?;
                let expected_cipher = crate::kms::expected_ciphertext_len(sse.plaintext_len)?;
                if read.object.size != expected_cipher {
                    return Err(s3s::s3_error!(
                        InternalError,
                        "SSE-KMS ciphertext length mismatch"
                    ));
                }
                let range = match req.range {
                    Some(range) => range
                        .check(sse.plaintext_len)
                        .map_err(|_| s3s::s3_error!(InvalidRange))?,
                    None => 0..sse.plaintext_len,
                };
                (sse.plaintext_len, range)
            } else {
                let full_size = read.object.size;
                let range = match req.range {
                    Some(range) => range
                        .check(full_size)
                        .map_err(|_| s3s::s3_error!(InvalidRange))?,
                    None => 0..full_size,
                };
                (full_size, range)
            };
            let length = range.end - range.start;
            if is_sse_kms {
                return Ok(PreparedGet {
                    meta,
                    full_size,
                    range,
                    body: GetReadBody::Stream(Box::new(OpenedRead { read, permit })),
                });
            }
            if length == 0 {
                return Ok(PreparedGet {
                    meta,
                    full_size,
                    range,
                    body: GetReadBody::Inline {
                        bytes: bytes::Bytes::new(),
                        charge: None,
                    },
                });
            }
            if length <= inline_limit
                && let Ok(len_usize) = usize::try_from(length)
            {
                let charge = match memory_reserve.as_ref() {
                    Some(reserve) => Some(
                        reserve(len_usize)
                            .inspect_err(|error| {
                                read_failure("s3_output_reservation", length, 0, error);
                            })
                            .map_err(storage_error)?,
                    ),
                    None => None,
                };
                let mut buf = Vec::with_capacity(len_usize);
                let mut writer = LimitedWriter {
                    inner: &mut buf,
                    remaining: length,
                };
                if let Err(error) = read.body.copy(range.start, length, &mut writer) {
                    read_failure(
                        "s3_read_body",
                        length,
                        length.saturating_sub(writer.remaining),
                        &error,
                    );
                    return Err(storage_error(error));
                }
                if writer.remaining != 0 {
                    return Err(s3s::s3_error!(
                        InternalError,
                        "Storage returned truncated data"
                    ));
                }
                drop(permit);
                return Ok(PreparedGet {
                    meta,
                    full_size,
                    range,
                    body: GetReadBody::Inline {
                        bytes: bytes::Bytes::from(buf),
                        charge,
                    },
                });
            }
            Ok(PreparedGet {
                meta,
                full_size,
                range,
                body: GetReadBody::Stream(Box::new(OpenedRead { read, permit })),
            })
        })
        .await
        .map_err(|_| s3s::s3_error!(InternalError))?
    }

    pub(crate) fn finish_get_body(
        &self,
        body: GetReadBody,
        offset: u64,
        length: u64,
    ) -> S3Result<StreamingBlob> {
        match body {
            GetReadBody::Inline {
                bytes,
                charge: None,
            } => Ok(StreamingBlob::from(bytes)),
            GetReadBody::Inline {
                bytes,
                charge: Some(charge),
            } => Ok(StreamingBlob::wrap(InlineBytesStream {
                bytes: Some(bytes),
                _charge: parking_lot::Mutex::new(charge),
            })),
            GetReadBody::Stream(opened) => self.stream_read_body(*opened, offset, length),
        }
    }

    pub(crate) fn stream_read_body(
        &self,
        opened: OpenedRead,
        offset: u64,
        length: u64,
    ) -> S3Result<StreamingBlob> {
        let frames = opened.read.body.supports_frames();
        let (mut writer, receiver) = streaming::frame_channel(
            streaming::Config {
                buffer_bytes: self.state.config.limits.stream_buffer_bytes,
                buffer_count: self.state.config.limits.stream_buffer_count,
            },
            length,
            self.state.config.admission.memory_reserve.as_ref(),
        )
        .inspect_err(|error| read_failure("s3_output_reservation", length, 0, error))
        .map_err(storage_error)?;
        let OpenedRead { read, permit } = opened;
        let body = read.body;
        let producer = writer
            .hold_until_last_frame(Box::new(permit))
            .map_err(storage_error)?;
        crate::server::storage_task(move || {
            let _producer = producer;
            let mut writer = writer;
            let result = if frames {
                body.frames(offset, length, &mut writer)
            } else {
                body.copy(
                    offset,
                    length,
                    &mut contracts::frames::CopyWriter(&mut writer),
                )
            };
            if let Err(error) = &result {
                read_failure(
                    "s3_read_body",
                    length,
                    length.saturating_sub(writer.remaining_bytes()),
                    error,
                );
            }
            writer.finish(result.map_err(|_| std::io::Error::other("owned Storage read failed")));
        });
        let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });
        Ok(StreamingBlob::wrap(stream))
    }

    /// Stream-decrypt a chunked SSE-KMS object over `plain_range` using a single reusable
    /// 64 KiB + tag buffer, never buffering the full object in memory.
    pub(crate) fn stream_sse_kms_read_body(
        &self,
        opened: OpenedRead,
        plain_range: std::ops::Range<u64>,
        cipher: crate::kms::SseKmsChunkCipher,
    ) -> S3Result<StreamingBlob> {
        let length = plain_range.end - plain_range.start;
        let (mut writer, receiver) = streaming::frame_channel(
            streaming::Config {
                buffer_bytes: self.state.config.limits.stream_buffer_bytes,
                buffer_count: self.state.config.limits.stream_buffer_count,
            },
            length,
            self.state.config.admission.memory_reserve.as_ref(),
        )
        .inspect_err(|error| read_failure("s3_output_reservation", length, 0, error))
        .map_err(storage_error)?;
        let OpenedRead { read, permit } = opened;
        let body = read.body;
        let producer = writer
            .hold_until_last_frame(Box::new(permit))
            .map_err(storage_error)?;
        crate::server::storage_task(move || {
            let _producer = producer;
            let mut writer = writer;
            let result = stream_decrypt_chunks(body, &cipher, &plain_range, &mut writer);
            writer.finish(result);
        });
        let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
            receiver.recv().await.map(|item| (item, receiver))
        });
        Ok(StreamingBlob::wrap(stream))
    }
    pub(crate) async fn head_with_meta(
        &self,
        dataset: DatasetId,
        key: String,
    ) -> S3Result<(ObjectInfo, ObjectMeta)> {
        let state = self.state.clone();
        self.blocking(move || {
            let object = state
                .storage
                .head_object(dataset, &key)
                .map_err(storage_error)?;
            let meta = read_meta(&object)?;
            Ok((object, meta))
        })
        .await
    }

    pub(crate) async fn put_staged(
        &self,
        dataset: DatasetId,
        key: String,
        mut staged: StagedBody,
        mut metadata: ObjectMeta,
        expected: ObjectCondition,
    ) -> S3Result<ObjectInfo> {
        if let Some(session) = staged.take_prepared() {
            metadata.modified = now();
            let input = contracts::puts::VerifiedPut {
                condition: expected,
                metadata: encode_meta(&metadata)?,
                hold: Box::new((staged, crate::server::hold_request())),
            };
            return session
                .publish(input, self)
                .await
                .map(model::PutOutcome::into_info)
                .map_err(storage_error);
        }
        let state = self.state.clone();
        self.blocking(move || {
            if let Some(bytes) = staged.take_buffered() {
                metadata.modified = now();
                return bytes
                    .publish(
                        state.storage.as_ref(),
                        dataset,
                        &key,
                        expected,
                        &encode_meta(&metadata)?,
                    )
                    .map_err(storage_error);
            }
            let mut reader = staged.reader()?;
            publish_object(&state, dataset, &key, &mut reader, &mut metadata, expected)
        })
        .await
    }

    pub(crate) async fn check_write_condition(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: &S3Condition,
    ) -> S3Result<ObjectCondition> {
        if condition.is_empty() {
            return Ok(ObjectCondition::Any);
        }
        match self.head_with_meta(dataset, key.to_owned()).await {
            Ok((object, meta)) => condition.resolve_write(Some((&object, &meta))),
            Err(error) if error.code() == &s3s::S3ErrorCode::NoSuchKey => {
                condition.resolve_write(None)
            }
            Err(error) => Err(error),
        }
    }
}

fn stream_decrypt_chunks(
    body: Box<dyn contracts::shard::ReadBody>,
    cipher: &crate::kms::SseKmsChunkCipher,
    plain_range: &std::ops::Range<u64>,
    writer: &mut streaming::FrameWriter,
) -> std::io::Result<()> {
    let (cipher_start, cipher_len, first_chunk, last_chunk) = if cipher.plaintext_len() == 0 {
        (0u64, cipher.expected_cipher_chunk_len(0) as u64, 0u64, 0u64)
    } else if let Some((first, last)) =
        crate::kms::SseKmsChunkCipher::range_chunk_bounds(plain_range)
    {
        let start = crate::kms::SseKmsChunkCipher::cipher_chunk_offset(first);
        let end = crate::kms::SseKmsChunkCipher::cipher_chunk_offset(last)
            + cipher.expected_cipher_chunk_len(last) as u64;
        (start, end - start, first, last)
    } else {
        return Ok(());
    };

    let mut dec = ChunkDecryptingWriter {
        cipher,
        plain_range,
        out: contracts::frames::CopyWriter(writer),
        chunk_idx: first_chunk,
        last_chunk,
        scratch: zeroize::Zeroizing::new(Vec::with_capacity(
            crate::kms::SSE_KMS_CIPHER_CHUNK_BYTES,
        )),
    };
    body.copy(cipher_start, cipher_len, &mut dec)
        .map_err(|e| std::io::Error::other(format!("SSE-KMS read failed: {e}")))?;
    dec.finish()
}

struct ChunkDecryptingWriter<'a> {
    cipher: &'a crate::kms::SseKmsChunkCipher,
    plain_range: &'a std::ops::Range<u64>,
    out: contracts::frames::CopyWriter<'a>,
    chunk_idx: u64,
    last_chunk: u64,
    scratch: zeroize::Zeroizing<Vec<u8>>,
}

impl ChunkDecryptingWriter<'_> {
    fn flush_chunk(&mut self) -> std::io::Result<()> {
        let idx = self.chunk_idx;
        let is_final = idx + 1 == self.cipher.total_chunks();
        let plain_len = self
            .cipher
            .open_chunk_in_place(idx, is_final, &mut self.scratch)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        if self.cipher.plaintext_len() > 0 {
            let chunk_plain_start = idx * crate::kms::SSE_KMS_CHUNK_BYTES as u64;
            let slice_start = self.plain_range.start.saturating_sub(chunk_plain_start) as usize;
            let slice_end = self
                .plain_range
                .end
                .saturating_sub(chunk_plain_start)
                .min(plain_len as u64) as usize;
            if slice_start < slice_end {
                self.out.write_all(&self.scratch[slice_start..slice_end])?;
            }
        }
        self.scratch.clear();
        self.chunk_idx += 1;
        Ok(())
    }

    fn finish(self) -> std::io::Result<()> {
        if !self.scratch.is_empty() || self.chunk_idx <= self.last_chunk {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated SSE-KMS ciphertext chunk",
            ));
        }
        Ok(())
    }
}

impl Write for ChunkDecryptingWriter<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> std::io::Result<usize> {
        let total = bytes.len();
        while !bytes.is_empty() {
            if self.chunk_idx > self.last_chunk {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "unexpected trailing SSE-KMS ciphertext bytes",
                ));
            }
            let expected = self.cipher.expected_cipher_chunk_len(self.chunk_idx);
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

struct LimitedWriter<'a, W: Write> {
    inner: &'a mut W,
    remaining: u64,
}

impl<W: Write> Write for LimitedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other("storage exceeded requested range"));
        }
        let count = self.inner.write(bytes)?;
        self.remaining -= count as u64;
        Ok(count)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

