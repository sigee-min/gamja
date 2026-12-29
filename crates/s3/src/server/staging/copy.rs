//! Zero-local-disk streaming copy helpers for `UploadPartCopy` and `CopyObject` fallback.

use std::{io::Write, sync::Arc};

use contracts::{ObjectService, object_meta::ObjectMeta};
use md5::{Digest as _, Md5};
use model::{DatasetId, ObjectCondition, ObjectInfo};
use s3s::S3Result;
use sha2::Sha256;

use super::{StagedBacking, StagedBody, TargetPlan, plan_target};
use crate::{
    Gateway,
    object::{encode_meta, now, storage_error},
    server::{internal, request::upload_error},
};

struct HashingLimitedWriter<'a, W: Write> {
    inner: &'a mut W,
    remaining: u64,
    md5: Md5,
    sha256: Sha256,
    crc32: crc32fast::Hasher,
}

impl<'a, W: Write> HashingLimitedWriter<'a, W> {
    fn new(inner: &'a mut W, remaining: u64) -> Self {
        Self {
            inner,
            remaining,
            md5: Md5::new(),
            sha256: Sha256::new(),
            crc32: crc32fast::Hasher::new(),
        }
    }

    fn finish_hashes(self) -> ([u8; 16], [u8; 32], u32) {
        (
            self.md5.finalize().into(),
            self.sha256.finalize().into(),
            self.crc32.finalize(),
        )
    }
}

impl<W: Write> Write for HashingLimitedWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other("storage exceeded requested range"));
        }
        let count = self.inner.write(bytes)?;
        let written = &bytes[..count];
        self.md5.update(written);
        self.sha256.update(written);
        self.crc32.update(written);
        self.remaining -= count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

struct IngestWriter<'a> {
    put: &'a mut dyn contracts::puts::PreparingPut,
    remaining: u64,
    control: contracts::upload::UploadControl,
}

impl Write for IngestWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(std::io::Error::other("storage exceeded requested range"));
        }
        // get_range invokes this writer on a blocking storage worker, never
        // on the async reactor. Its request control also cancels detached copies.
        tokio::runtime::Handle::current()
            .block_on(self.control.run(self.put.ingest(bytes, &self.control)))?
            .map_err(|err| match err {
                model::Error::Io(err) => err,
                other => std::io::Error::other(other.to_string()),
            })?;
        self.remaining -= bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn read_range_hashed<W: Write>(
    storage: &dyn ObjectService,
    object: &ObjectInfo,
    offset: u64,
    length: u64,
    target: &mut W,
    map_err: fn(model::Error) -> s3s::S3Error,
) -> S3Result<([u8; 16], [u8; 32], u32)> {
    let mut writer = HashingLimitedWriter::new(target, length);
    storage
        .get_range(object, offset, length, &mut writer)
        .map_err(map_err)?;
    if writer.remaining != 0 {
        return Err(s3s::s3_error!(
            InternalError,
            "Storage returned truncated data"
        ));
    }
    Ok(writer.finish_hashes())
}

impl Gateway {
    /// Stream a source object range directly into `PreparingPut`, bounded `PutBuffer`, or
    /// streaming `parts.put_object` while computing MD5, SHA-256, and CRC32 inline.
    pub(crate) async fn stage_range_for_part(
        &self,
        object: ObjectInfo,
        offset: u64,
        length: u64,
        dataset: DatasetId,
        part_key: String,
    ) -> S3Result<StagedBody> {
        let mut staged = StagedBody::empty(self.state.quota.clone());
        staged.reserve_output(length)?;
        if length == 0 {
            let state = self.state.clone();
            self.blocking(move || {
                state
                    .storage
                    .get_range(&object, offset, 0, &mut std::io::sink())
                    .map_err(storage_error)
            })
            .await?;
            staged.md5 = Md5::digest([]).into();
            staged.sha256 = Sha256::digest([]).into();
            return Ok(staged);
        }

        let parts = &self.state.config.multipart.persistent_state.parts;
        match plan_target(&self.state.config, parts, dataset, &part_key, length)? {
            TargetPlan::Prepared { mut put, .. } => {
                let state = self.state.clone();
                let (put, hashes) = self
                    .blocking(move || {
                        let mut ingest = IngestWriter {
                            put: put.as_mut(),
                            remaining: length,
                            control: contracts::upload::UploadControl::current(),
                        };
                        let hashes = read_range_hashed(
                            state.storage.as_ref(),
                            &object,
                            offset,
                            length,
                            &mut ingest,
                            upload_error,
                        )?;
                        Ok((put, hashes))
                    })
                    .await?;
                (staged.md5, staged.sha256, staged.crc32) = hashes;
                staged.backing = StagedBacking::Prepared(put);
                Ok(staged)
            }
            TargetPlan::Buffered(mut buffer) => {
                let state = self.state.clone();
                let (buffer, hashes) = self
                    .blocking(move || {
                        let hashes = read_range_hashed(
                            state.storage.as_ref(),
                            &object,
                            offset,
                            length,
                            &mut buffer.data,
                            storage_error,
                        )?;
                        Ok((buffer, hashes))
                    })
                    .await?;
                (staged.md5, staged.sha256, staged.crc32) = hashes;
                staged.set_buffered(buffer);
                Ok(staged)
            }
            TargetPlan::Stream => {
                let hashes = self
                    .stream_range_to_service(StreamRangeCopyReq {
                        source: object,
                        offset,
                        length,
                        dest_service: parts.clone(),
                        dest_dataset: dataset,
                        dest_key: part_key.clone(),
                        condition: ObjectCondition::Missing,
                        metadata: Vec::new(),
                    })
                    .await?;
                (staged.md5, staged.sha256, staged.crc32) = hashes;
                staged.backing = StagedBacking::UploadedPart {
                    dataset,
                    key: part_key,
                };
                Ok(staged)
            }
        }
    }

    /// Stream a full source object directly into destination storage without local disk spill.
    pub(crate) async fn copy_object_streaming(
        &self,
        source: ObjectInfo,
        destination: DatasetId,
        target_key: String,
        mut metadata: ObjectMeta,
        expected: ObjectCondition,
    ) -> S3Result<u64> {
        let length = source.size;
        metadata.modified = now();
        let modified = metadata.modified;
        let encoded_meta = encode_meta(&metadata)?;

        if length == 0 {
            let state = self.state.clone();
            self.blocking(move || {
                state
                    .storage
                    .get_range(&source, 0, 0, &mut std::io::sink())
                    .map_err(storage_error)?;
                state
                    .storage
                    .put_object_bytes(destination, &target_key, &[], expected, &encoded_meta)
                    .map_err(storage_error)?;
                Ok(modified)
            })
            .await?;
            return Ok(modified);
        }

        match plan_target(
            &self.state.config,
            &self.state.storage,
            destination,
            &target_key,
            length,
        )? {
            TargetPlan::Prepared { mut put, .. } => {
                let state = self.state.clone();
                let put = self
                    .blocking(move || {
                        let mut writer = IngestWriter {
                            put: put.as_mut(),
                            remaining: length,
                            control: contracts::upload::UploadControl::current(),
                        };
                        state
                            .storage
                            .get_range(&source, 0, length, &mut writer)
                            .map_err(upload_error)?;
                        if writer.remaining != 0 {
                            return Err(s3s::s3_error!(
                                InternalError,
                                "Storage returned truncated data"
                            ));
                        }
                        Ok(put)
                    })
                    .await?;
                let verified = contracts::puts::VerifiedPut {
                    condition: expected,
                    metadata: encoded_meta,
                    hold: Box::new(crate::server::request_trace()),
                };
                put.publish(verified, self).await.map_err(storage_error)?;
                Ok(modified)
            }
            TargetPlan::Buffered(mut buffer) => {
                let state = self.state.clone();
                self.blocking(move || {
                    let _ = read_range_hashed(
                        state.storage.as_ref(),
                        &source,
                        0,
                        length,
                        &mut buffer.data,
                        storage_error,
                    )?;
                    buffer
                        .publish(
                            state.storage.as_ref(),
                            destination,
                            &target_key,
                            expected,
                            &encoded_meta,
                        )
                        .map_err(storage_error)?;
                    Ok(modified)
                })
                .await
            }
            TargetPlan::Stream => {
                let _ = self
                    .stream_range_to_service(StreamRangeCopyReq {
                        source,
                        offset: 0,
                        length,
                        dest_service: self.state.storage.clone(),
                        dest_dataset: destination,
                        dest_key: target_key,
                        condition: expected,
                        metadata: encoded_meta,
                    })
                    .await?;
                Ok(modified)
            }
        }
    }

    async fn stream_range_to_service(
        &self,
        req: StreamRangeCopyReq,
    ) -> S3Result<([u8; 16], [u8; 32], u32)> {
        let StreamRangeCopyReq {
            source,
            offset,
            length,
            dest_service,
            dest_dataset,
            dest_key,
            condition,
            metadata,
        } = req;
        let (mut writer, receiver) = streaming::channel(
            streaming::Config {
                buffer_bytes: self.state.config.limits.stream_buffer_bytes,
                buffer_count: self.state.config.limits.stream_buffer_count,
            },
            length,
            self.state.config.admission.memory_reserve.as_ref(),
        )
        .map_err(storage_error)?;

        let read_permit = self.acquire_worker(true).await?;
        let write_permit = self.acquire_worker(false).await?;
        let src_storage = self.state.storage.clone();

        let producer = crate::server::storage_task(move || {
            let _permit = read_permit;
            let mut hasher = HashingLimitedWriter::new(&mut writer, length);
            let res = src_storage.get_range(&source, offset, length, &mut hasher);
            let remaining = hasher.remaining;
            let hashes = hasher.finish_hashes();
            let finish_res = match res {
                Ok(()) if remaining == 0 => Ok(()),
                Ok(()) => Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "storage returned truncated data",
                )),
                Err(ref err) => Err(std::io::Error::other(err.to_string())),
            };
            let ok = finish_res.is_ok();
            writer.finish(finish_res);
            res.map_err(storage_error)?;
            if !ok {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Storage returned truncated data"
                ));
            }
            Ok(hashes)
        });

        let control =
            crate::server::request::upload_control(self.state.config.limits.request_timeout);
        let cancel = control.cancel_on_drop();
        let consumer = crate::server::storage_task(move || {
            let _permit = write_permit;
            let mut reader = receiver.into_reader();
            let info = control
                .with_sync(|| {
                    dest_service.put_object(
                        dest_dataset,
                        &dest_key,
                        &mut reader,
                        condition,
                        &metadata,
                    )
                })
                .map_err(storage_error)?
                .into_info();
            if info.size != length {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Copied object length mismatch"
                ));
            }
            Ok(())
        });

        let (prod_res, cons_res) = tokio::join!(producer, consumer);
        cancel.disarm();
        let hashes = prod_res.map_err(|_| internal("copy producer task failed"))??;
        cons_res.map_err(|_| internal("copy consumer task failed"))??;
        Ok(hashes)
    }
}

struct StreamRangeCopyReq {
    source: ObjectInfo,
    offset: u64,
    length: u64,
    dest_service: Arc<dyn ObjectService>,
    dest_dataset: DatasetId,
    dest_key: String,
    condition: ObjectCondition,
    metadata: Vec<u8>,
}
