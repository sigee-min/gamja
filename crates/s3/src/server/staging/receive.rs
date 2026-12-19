//! Zero-local-disk streaming HTTP body reception into `PreparingPut`, reserved `PutBuffer`,
//! streaming part object ingress, or bounded in-memory buffering.

use std::io;

use bytes::Bytes;
use contracts::{
    ObjectService,
    puts::PutPreparation,
    upload::{UploadCancelGuard, UploadControl},
};
use futures_util::StreamExt;
use gateway_kit::streaming::{ChannelReader, StreamChunk, StreamObserver};
use model::{DatasetId, ObjectCondition};
use s3s::{S3Result, dto::StreamingBlob, stream::ByteStream};
use tokio::{sync::mpsc, task::JoinHandle};

use super::{
    PutBuffer, PutMemory, StagedBacking, StagedBody, hashes::BodyHashes, preparation,
    reserve_buffered,
};
use crate::{
    Gateway,
    object::storage_error,
    server::{internal, md5_batch, request::upload_error},
};

enum PlannedBacking {
    InMemory,
    Buffered(PutBuffer),
    Prepared {
        expected: u64,
        put: Box<dyn contracts::puts::PreparingPut>,
    },
    PartStream {
        dataset: DatasetId,
        key: String,
    },
}

enum ReceiveSink {
    Empty,
    Buffered(PutBuffer),
    InMemory(Vec<u8>),
    Prepared {
        expected: u64,
        input: preparation::Preparation,
    },
    PartStream(PartStreamTask),
}

struct ControlObserver(UploadControl);

impl StreamObserver for ControlObserver {
    fn check(&mut self) -> io::Result<()> {
        self.0.check()
    }

    fn on_bytes(&mut self, _bytes: &[u8]) -> io::Result<()> {
        self.0.progress()
    }
}

struct PartStreamTask {
    tx: Option<mpsc::Sender<StreamChunk>>,
    handle: JoinHandle<S3Result<model::ObjectInfo>>,
    dataset: DatasetId,
    key: String,
    chunk_size: usize,
    control: UploadControl,
    cancel: UploadCancelGuard,
}

impl PartStreamTask {
    async fn start(gateway: &Gateway, dataset: DatasetId, key: String) -> S3Result<Self> {
        let permit = gateway.acquire_worker(false).await?;
        let slot = crate::server::request::storage_slot().await?;
        let parts = gateway
            .state
            .config
            .multipart
            .persistent_state
            .parts
            .clone();
        let buffer_count = gateway.state.config.limits.stream_buffer_count.max(1);
        let chunk_size = gateway.state.config.limits.stream_buffer_bytes.max(1);
        let (tx, rx) = mpsc::channel(buffer_count);
        let key_put = key.clone();
        let control =
            crate::server::request::upload_control(gateway.state.config.limits.request_timeout);
        let cancel = control.cancel_on_drop();
        let worker_control = control.clone();
        let handle = crate::server::storage_task(move || {
            let _permit = permit;
            let _slot = slot;
            let mut reader = ChannelReader::new(
                rx,
                "multipart stream aborted",
                ControlObserver(worker_control.clone()),
            );
            worker_control.with_sync(|| {
                parts
                    .put_object(
                        dataset,
                        &key_put,
                        &mut reader,
                        ObjectCondition::Missing,
                        &[],
                    )
                    .map(model::PutOutcome::into_info)
                    .map_err(upload_error)
            })
        });
        Ok(Self {
            tx: Some(tx),
            handle,
            dataset,
            key,
            chunk_size,
            control,
            cancel,
        })
    }

    async fn send_chunk(&self, mut data: Bytes) -> S3Result<()> {
        let Some(tx) = self.tx.as_ref() else {
            return Err(s3s::s3_error!(InternalError, "Part stream closed"));
        };
        while !data.is_empty() {
            let take = data.len().min(self.chunk_size);
            let piece = data.split_to(take);
            if self
                .control
                .run(tx.send(StreamChunk::Data(piece)))
                .await
                .map_err(|err| upload_error(err.into()))?
                .is_err()
            {
                return Err(s3s::s3_error!(
                    InternalError,
                    "Part storage writer exited early"
                ));
            }
        }
        Ok(())
    }

    async fn abort(mut self, err: io::Error) {
        self.control.fail(err.kind());
        drop(self.tx.take());
        let _ = self.handle.await;
    }

    async fn finish(mut self, expected_bytes: u64) -> S3Result<(DatasetId, String)> {
        if let Some(tx) = self.tx.take() {
            let _ = self
                .control
                .run(tx.send(StreamChunk::Eof))
                .await
                .map_err(|err| upload_error(err.into()))?;
            drop(tx);
        }
        let info = self
            .handle
            .await
            .map_err(|_| internal("part stream worker failed"))??;
        if info.size != expected_bytes {
            return Err(s3s::s3_error!(
                InternalError,
                "Uploaded part length mismatch"
            ));
        }
        self.cancel.disarm();
        Ok((self.dataset, self.key))
    }
}

impl Gateway {
    /// Stage a multipart upload part via `prepare_put` (`PreparingPut` / `PutBuffer`),
    /// reserved `PutBuffer`, or zero-local-disk streaming into `parts.put_object`.
    pub(crate) async fn receive_part(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        declared: Option<i64>,
        part: (DatasetId, &str),
    ) -> S3Result<StagedBody> {
        let (dataset, key) = part;
        let expected_len = resolve_expected_len(declared, body.as_ref());
        let planned = self.plan_part_backing(expected_len, dataset, key)?;
        self.receive_body(body, headers, planned, expected_len, None)
            .await
    }

    /// Stage a single-PUT body under the owner/gateway memory budget when possible.
    /// Choose the backing before polling the request so a fallback never replays input.
    pub(crate) async fn receive_put(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        declared: Option<i64>,
        object: (DatasetId, &str),
        wire_digest: Option<[u8; 32]>,
    ) -> S3Result<StagedBody> {
        let (dataset, key) = object;
        let expected_len = resolve_expected_len(declared, body.as_ref());
        let planned = self.plan_put_backing(expected_len, dataset, key)?;
        self.receive_body(body, headers, planned, expected_len, wire_digest)
            .await
    }

    /// Stage an encrypted-at-gateway PUT payload purely in memory before SSE-KMS sealing.
    pub(crate) async fn receive_put_in_memory(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        declared: Option<i64>,
        wire_digest: Option<[u8; 32]>,
    ) -> S3Result<StagedBody> {
        let expected_len = resolve_expected_len(declared, body.as_ref());
        self.receive_body(
            body,
            headers,
            PlannedBacking::InMemory,
            expected_len,
            wire_digest,
        )
        .await
    }

    fn plan_from_service(
        &self,
        service: &std::sync::Arc<dyn ObjectService>,
        expected_len: Option<i64>,
        dataset: DatasetId,
        key: &str,
        allow_native: bool,
    ) -> S3Result<Option<PlannedBacking>> {
        let bounded = expected_len
            .and_then(|length| usize::try_from(length).ok())
            .filter(|&length| {
                length != 0 && length as u64 <= self.state.config.limits.max_object_bytes
            });
        let Some(length) = bounded else {
            return Ok(None);
        };
        if let Some(prep) = service
            .clone()
            .prepare_put(dataset, key, length)
            .map_err(storage_error)?
        {
            match prep {
                PutPreparation::Ingest(put) => {
                    return Ok(Some(PlannedBacking::Prepared {
                        expected: length as u64,
                        put,
                    }));
                }
                PutPreparation::Buffered(plan) if length <= contracts::MAX_BUFFERED_PUT_BYTES => {
                    if !plan.matches(dataset, key, length) {
                        return Err(storage_error(model::Error::Corruption(
                            "prepared PUT belongs to another request".into(),
                        )));
                    }
                    if let Some(buf) = PutBuffer::with_capacity(length, PutMemory::Owner(plan)) {
                        return Ok(Some(PlannedBacking::Buffered(buf)));
                    }
                }
                PutPreparation::Buffered(_) => {}
            }
        }
        if length <= contracts::MAX_BUFFERED_PUT_BYTES
            && let Some(buf) = reserve_buffered(&self.state.config, length, allow_native)
        {
            return Ok(Some(PlannedBacking::Buffered(buf)));
        }
        Ok(None)
    }

    fn plan_part_backing(
        &self,
        expected_len: Option<i64>,
        dataset: DatasetId,
        key: &str,
    ) -> S3Result<PlannedBacking> {
        let parts = &self.state.config.multipart.persistent_state.parts;
        if let Some(planned) = self.plan_from_service(parts, expected_len, dataset, key, false)? {
            return Ok(planned);
        }
        Ok(PlannedBacking::PartStream {
            dataset,
            key: key.to_owned(),
        })
    }

    fn plan_put_backing(
        &self,
        expected_len: Option<i64>,
        dataset: DatasetId,
        key: &str,
    ) -> S3Result<PlannedBacking> {
        if let Some(planned) =
            self.plan_from_service(&self.state.storage, expected_len, dataset, key, true)?
        {
            return Ok(planned);
        }
        Ok(PlannedBacking::InMemory)
    }

    async fn open_receive_sink(
        &self,
        planned: PlannedBacking,
        known_empty: bool,
    ) -> S3Result<(StagedBody, ReceiveSink)> {
        let multithread = tokio::runtime::Handle::try_current().is_ok_and(|runtime| {
            runtime.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread
        });
        Ok(match planned {
            PlannedBacking::Buffered(buf) => (
                StagedBody::empty(self.state.quota.clone()),
                ReceiveSink::Buffered(buf),
            ),
            PlannedBacking::Prepared { expected, put } => {
                let charge = (multithread && expected >= (2 * preparation::QUEUE_BYTES) as u64)
                    .then(|| {
                        self.state.config.admission.memory_reserve.as_ref()?(
                            preparation::QUEUE_BYTES,
                        )
                        .ok()
                    })
                    .flatten();
                (
                    StagedBody::empty(self.state.quota.clone()),
                    ReceiveSink::Prepared {
                        expected,
                        input: preparation::Preparation::new(
                            put,
                            charge,
                            crate::server::request::upload_control(
                                self.state.config.limits.request_timeout,
                            ),
                        ),
                    },
                )
            }
            PlannedBacking::PartStream { .. } | PlannedBacking::InMemory if known_empty => (
                StagedBody::empty(self.state.quota.clone()),
                ReceiveSink::Empty,
            ),
            PlannedBacking::PartStream { dataset, key } => {
                let stream = PartStreamTask::start(self, dataset, key).await?;
                (
                    StagedBody::empty(self.state.quota.clone()),
                    ReceiveSink::PartStream(stream),
                )
            }
            PlannedBacking::InMemory => (
                StagedBody::empty(self.state.quota.clone()),
                ReceiveSink::InMemory(Vec::new()),
            ),
        })
    }

    async fn receive_body(
        &self,
        body: Option<StreamingBlob>,
        headers: &http::HeaderMap,
        planned: PlannedBacking,
        expected_len: Option<i64>,
        wire_digest: Option<[u8; 32]>,
    ) -> S3Result<StagedBody> {
        let request_trace = crate::server::request_trace();
        let (_digest_activity, mut hashes, _md5_batched) =
            self.begin_body_hashes(&planned, headers, wire_digest);
        let known_empty = expected_len == Some(0)
            || body
                .as_ref()
                .is_none_or(|body| body.remaining_length().exact() == Some(0));
        let (mut staged, mut sink) = self.open_receive_sink(planned, known_empty).await?;
        if let Err(err) = self
            .stream_body_chunks(
                body,
                &mut sink,
                &mut staged,
                &mut hashes,
                known_empty,
                request_trace.as_ref(),
            )
            .await
        {
            if let ReceiveSink::PartStream(stream) = sink {
                stream.abort(io::Error::other("upload aborted")).await;
            }
            return Err(err);
        }
        hashes.finish(&mut staged)?;
        finalize_receive_sink(sink, &mut staged).await?;
        Ok(staged)
    }

    fn begin_body_hashes(
        &self,
        planned: &PlannedBacking,
        headers: &http::HeaderMap,
        wire_digest: Option<[u8; 32]>,
    ) -> (Option<md5_batch::BodyActivity<'_>>, BodyHashes, bool) {
        let digest_activity = match planned {
            PlannedBacking::Prepared { expected, .. } if *expected >= md5_batch::WINDOW as u64 => {
                Some(self.state.md5_queue.begin_body())
            }
            _ => None,
        };
        let batch_charge = digest_activity
            .as_ref()
            .filter(|activity| activity.has_peer())
            .and_then(|_| {
                self.state.config.admission.memory_reserve.as_ref()?(md5_batch::WINDOW).ok()
            });
        let md5_batched = batch_charge.is_some();
        let hashes = BodyHashes::new(headers, wire_digest, batch_charge);
        (digest_activity, hashes, md5_batched)
    }

    async fn stream_body_chunks(
        &self,
        body: Option<StreamingBlob>,
        sink: &mut ReceiveSink,
        staged: &mut StagedBody,
        hashes: &mut BodyHashes,
        known_empty: bool,
        request_trace: Option<&std::sync::Arc<model::io::trace::Trace>>,
    ) -> S3Result<()> {
        let mut ingress = super::super::request::body_ingress();
        if let Some(mut body) = body {
            loop {
                let receiving =
                    request_trace.map(|trace| trace.span(model::io::trace::Stage::Receive));
                let next = if let Some(ingress) = &mut ingress {
                    std::future::poll_fn(|cx| ingress.poll(cx, |cx| body.poll_next_unpin(cx)))
                        .await?
                } else {
                    body.next().await
                };
                drop(receiving);
                let Some(chunk) = next else { break };
                let chunk =
                    chunk.map_err(|_| s3s::s3_error!(InvalidRequest, "Invalid request body"))?;
                if chunk.is_empty() {
                    continue;
                }
                self.process_body_chunk(&chunk, sink, staged, hashes, known_empty)
                    .await?;
            }
        }
        Ok(())
    }

    async fn process_body_chunk(
        &self,
        chunk: &bytes::Bytes,
        sink: &mut ReceiveSink,
        staged: &mut StagedBody,
        hashes: &mut BodyHashes,
        known_empty: bool,
    ) -> S3Result<()> {
        if known_empty {
            return Err(s3s::s3_error!(IncompleteBody));
        }
        let length = chunk.len() as u64;
        let next = staged
            .bytes
            .checked_add(length)
            .filter(|next| *next <= self.state.config.limits.max_object_bytes)
            .ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
        let expected_limit = match sink {
            ReceiveSink::Buffered(buf) => Some(buf.expected),
            ReceiveSink::Prepared { expected, .. } => Some(*expected),
            ReceiveSink::Empty | ReceiveSink::InMemory(_) | ReceiveSink::PartStream(_) => None,
        };
        if expected_limit.is_some_and(|expected| next > expected) {
            return Err(s3s::s3_error!(IncompleteBody));
        }
        self.state.quota.reserve(length)?;
        staged.bytes = next;
        if let ReceiveSink::Prepared { input, .. } = sink {
            input.handle_size(chunk.len()).await?;
        }
        hashes
            .update(chunk, &self.state.md5_queue, async {
                if let ReceiveSink::Prepared { input, .. } = sink {
                    input.feed(chunk).await?;
                }
                Ok(())
            })
            .await?;
        match sink {
            ReceiveSink::Buffered(buf) => buf.data.extend_from_slice(chunk),
            ReceiveSink::InMemory(buf) => buf.extend_from_slice(chunk),
            ReceiveSink::PartStream(stream) => stream.send_chunk(chunk.clone()).await?,
            ReceiveSink::Prepared { .. } | ReceiveSink::Empty => {}
        }
        Ok(())
    }
}

async fn finalize_receive_sink(sink: ReceiveSink, staged: &mut StagedBody) -> S3Result<()> {
    match sink {
        ReceiveSink::Empty => {}
        ReceiveSink::InMemory(buf) => {
            if staged.bytes > 0 {
                staged.backing = StagedBacking::InMemory(buf);
            }
        }
        ReceiveSink::Buffered(buf) => {
            if staged.bytes != buf.expected {
                return Err(s3s::s3_error!(IncompleteBody));
            }
            staged.backing = StagedBacking::Buffered(buf);
        }
        ReceiveSink::Prepared { expected, input } => {
            if staged.bytes != expected {
                return Err(s3s::s3_error!(IncompleteBody));
            }
            let put = input.finish().await?;
            staged.backing = StagedBacking::Prepared(put);
        }
        ReceiveSink::PartStream(stream) => {
            let (dataset, key) = stream.finish(staged.bytes).await?;
            staged.backing = StagedBacking::UploadedPart { dataset, key };
        }
    }
    Ok(())
}

fn resolve_expected_len(declared: Option<i64>, body: Option<&StreamingBlob>) -> Option<i64> {
    declared.or_else(|| {
        body.and_then(|stream| stream.remaining_length().exact())
            .and_then(|length| i64::try_from(length).ok())
    })
}
