//! Stateless upload body staging over bounded memory buffers and `ObjectService` streaming.
//!
//! Small upload bodies (up to `stream_buffer_bytes * stream_buffer_count`) stay strictly within
//! the configured per-stream memory budget until commit; larger bodies spill directly into
//! `ObjectService` under a durable `StateStore` staging intent without touching local disk.

use super::*;
use bytes::Bytes;
use model::ObjectCondition;
use std::io;
use tokio::{sync::mpsc, task::JoinHandle};

pub(crate) struct StagedObject {
    pub object_key: String,
    pub intent_key: String,
    pub intent: crate::upload::Intent,
    pub intent_rev: model::ChunkId,
    pub sha256: String,
    pub object_version: String,
    pub cumulative_sha256: Option<(u64, crate::upload::Sha256Checkpoint)>,
}

struct PendingStage {
    object_key: String,
    intent_key: String,
    intent: crate::upload::Intent,
    intent_rev: model::ChunkId,
}

pub(crate) enum StagedPayload {
    Empty,
    Inline(Vec<u8>),
    Object(Box<StagedObject>),
    Committed,
}

pub(crate) struct StagedBody {
    pub bytes: u64,
    payload: StagedPayload,
    state: Arc<State>,
    inflight_charged: u64,
}

impl StagedBody {
    pub async fn receive(
        gateway: &Gateway,
        upload: &crate::upload::Upload,
        mut body: Incoming,
        limit: u64,
        durable_bytes: u64,
    ) -> Result<Self> {
        let state = gateway.state.clone();
        let chunk_size = state.config.stream_buffer_bytes;
        let inline_limit = state
            .config
            .stream_buffer_bytes
            .saturating_mul(state.config.stream_buffer_count);
        let max_local_inflight = state.config.max_spool_bytes.saturating_sub(durable_bytes);

        let mut charge = InflightCharge {
            state: state.clone(),
            charged: 0,
        };
        let mut bytes = 0u64;
        let mut inline = Vec::new();
        let mut active: Option<ActiveStream> = None;

        while let Some(frame) = body.frame().await {
            let frame = match frame {
                Ok(frame) => frame,
                Err(_) => {
                    if let Some(stream) = active.take() {
                        stream
                            .abort(
                                gateway,
                                io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "incomplete upload body",
                                ),
                            )
                            .await;
                    }
                    return Err(Error::new(400, "SIZE_INVALID", "incomplete upload body"));
                }
            };
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let size = data.len() as u64;
            if size == 0 {
                continue;
            }
            if bytes.checked_add(size).is_none_or(|next| next > limit) {
                if let Some(stream) = active.take() {
                    stream
                        .abort(
                            gateway,
                            io::Error::other("upload request exceeds configured limit"),
                        )
                        .await;
                }
                return Err(Error::new(
                    413,
                    "SIZE_INVALID",
                    "upload request exceeds configured limit",
                ));
            }
            if let Err(err) = charge.reserve(size, max_local_inflight) {
                if let Some(stream) = active.take() {
                    stream
                        .abort(gateway, io::Error::other("registry staging quota exceeded"))
                        .await;
                }
                return Err(err);
            }
            bytes += size;

            if active.is_none() && inline.len().saturating_add(data.len()) <= inline_limit {
                inline.extend_from_slice(&data);
                continue;
            }

            if active.is_none() {
                let stream = ActiveStream::start(gateway, upload).await?;
                let buffered = Bytes::from(std::mem::take(&mut inline));
                if !buffered.is_empty() && !stream.send_chunked(buffered, chunk_size).await {
                    return Err(stream.fail_after_early_exit(gateway).await);
                }
                active = Some(stream);
            }

            let failed = match active.as_ref() {
                Some(stream) => !stream.send_chunked(data, chunk_size).await,
                None => false,
            };
            if failed && let Some(stream) = active.take() {
                return Err(stream.fail_after_early_exit(gateway).await);
            }
        }

        let payload = if let Some(stream) = active.take() {
            StagedPayload::Object(Box::new(stream.finish(gateway, bytes).await?))
        } else if bytes == 0 {
            StagedPayload::Empty
        } else {
            StagedPayload::Inline(inline)
        };

        Ok(Self {
            bytes,
            payload,
            state,
            inflight_charged: charge.take(),
        })
    }

    pub fn take_payload(&mut self) -> StagedPayload {
        std::mem::replace(&mut self.payload, StagedPayload::Committed)
    }

    pub fn restore_object(&mut self, object: Box<StagedObject>) {
        self.payload = StagedPayload::Object(object);
    }

    pub fn cleanup_uncommitted(&mut self, state: &State) {
        if let StagedPayload::Object(obj) =
            std::mem::replace(&mut self.payload, StagedPayload::Committed)
        {
            let _ =
                crate::upload::cleanup_intent(state, &obj.intent_key, &obj.intent, obj.intent_rev);
        }
    }
}

impl Drop for StagedBody {
    fn drop(&mut self) {
        self.state.release_inflight(self.inflight_charged);
    }
}

struct InflightCharge {
    state: Arc<State>,
    charged: u64,
}

impl InflightCharge {
    fn reserve(&mut self, size: u64, limit: u64) -> Result<()> {
        self.state.try_reserve_inflight(size, limit)?;
        self.charged += size;
        Ok(())
    }

    fn take(mut self) -> u64 {
        let charged = self.charged;
        self.charged = 0;
        charged
    }
}

impl Drop for InflightCharge {
    fn drop(&mut self) {
        self.state.release_inflight(self.charged);
    }
}

enum StreamMsg {
    Data(Bytes),
    Eof,
    Abort(io::Error),
}

struct StreamReader {
    rx: mpsc::Receiver<StreamMsg>,
    current: Bytes,
    done: bool,
    hash: sha2::Sha256,
    cumulative_start: Option<u64>,
    cumulative_hash: Option<sha2::Sha256>,
    bytes_read: u64,
}

impl StreamReader {
    fn new(
        rx: mpsc::Receiver<StreamMsg>,
        checkpoint: Option<crate::upload::Sha256Checkpoint>,
    ) -> Self {
        use sha2::Digest;
        let (cumulative_start, cumulative_hash) = match checkpoint {
            Some(cp) => match cp.to_hasher() {
                Some(h) => (Some(cp.total_bytes), Some(h)),
                None => (None, None),
            },
            None => (None, None),
        };
        Self {
            rx,
            current: Bytes::new(),
            done: false,
            hash: sha2::Sha256::new(),
            cumulative_start,
            cumulative_hash,
            bytes_read: 0,
        }
    }

    fn finish_hash(self) -> (String, u64, Option<(u64, crate::upload::Sha256Checkpoint)>) {
        use sha2::Digest;
        let cumulative = match (self.cumulative_start, self.cumulative_hash) {
            (Some(start), Some(hash)) => start.checked_add(self.bytes_read).map(|total| {
                (
                    start,
                    crate::upload::Sha256Checkpoint::from_hasher(total, &hash),
                )
            }),
            _ => None,
        };
        (
            format!("sha256:{}", model::hex::encode(&self.hash.finalize())),
            self.bytes_read,
            cumulative,
        )
    }
}

impl io::Read for StreamReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.done {
            return Ok(0);
        }
        while self.current.is_empty() {
            self.current = Bytes::new();
            match self.rx.blocking_recv() {
                Some(StreamMsg::Data(chunk)) if !chunk.is_empty() => {
                    self.current = chunk;
                }
                Some(StreamMsg::Data(_)) => continue,
                Some(StreamMsg::Eof) => {
                    self.done = true;
                    return Ok(0);
                }
                Some(StreamMsg::Abort(err)) => {
                    self.done = true;
                    return Err(err);
                }
                None => {
                    self.done = true;
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "registry upload stream aborted",
                    ));
                }
            }
        }
        let take = out.len().min(self.current.len());
        out[..take].copy_from_slice(&self.current[..take]);
        use sha2::Digest;
        let slice = &out[..take];
        self.hash.update(slice);
        if let Some(cum) = &mut self.cumulative_hash {
            cum.update(slice);
        }
        self.bytes_read = self.bytes_read.saturating_add(take as u64);
        let _ = self.current.split_to(take);
        Ok(take)
    }
}

struct StagedPutResult {
    info: model::ObjectInfo,
    sha256: String,
    bytes_read: u64,
    cumulative_sha256: Option<(u64, crate::upload::Sha256Checkpoint)>,
}

struct ActiveStream {
    tx: Option<mpsc::Sender<StreamMsg>>,
    handle: JoinHandle<DomainResult<StagedPutResult>>,
    pending: PendingStage,
}

impl ActiveStream {
    async fn start(gateway: &Gateway, upload: &crate::upload::Upload) -> Result<Self> {
        let state = gateway.state.clone();
        let id = &upload.binding.id;
        let expires = upload.expires;
        let sha256_state = upload.sha256_state.clone();
        let nonce = wire::id()?;
        let object_key = format!("upload-data/{id}/{nonce}");
        let intent_key = format!("intent/{expires:020}/{id}/{nonce}");
        let intent = crate::upload::Intent {
            claimed: false,
            key: object_key.clone(),
            bytes: 0,
            binding: upload.binding.clone(),
        };
        let ikey = intent_key.clone();
        let intent_c = intent.clone();
        let intent_rev = gateway
            .work(move |state| storage::put_intent(&state, &ikey, &intent_c, expires))
            .await?;

        let metadata = intent.put_metadata(&intent_key, intent_rev)?;
        let pending = PendingStage {
            object_key: object_key.clone(),
            intent_key,
            intent,
            intent_rev,
        };

        if state.is_closed() {
            cleanup_pending_intent(gateway, pending).await;
            return Err(Error::busy());
        }
        let Ok(permit) = state.workers.clone().acquire_owned().await else {
            cleanup_pending_intent(gateway, pending).await;
            return Err(Error::busy());
        };
        if state.is_closed() {
            drop(permit);
            cleanup_pending_intent(gateway, pending).await;
            return Err(Error::busy());
        }

        let memory = match &state.config.memory_reserve {
            Some(reserve) => {
                let charge = streaming::Config {
                    buffer_bytes: state.config.stream_buffer_bytes,
                    buffer_count: state.config.stream_buffer_count,
                }
                .reservation_bytes_for(u64::MAX)?;
                match reserve(charge) {
                    Ok(mem) => Some(mem),
                    Err(err) => {
                        drop(permit);
                        cleanup_pending_intent(gateway, pending).await;
                        return Err(err.into());
                    }
                }
            }
            None => None,
        };

        let (tx, rx) = mpsc::channel(state.config.stream_buffer_count.max(1));
        let objects = state.objects.clone();
        let dataset = state.config.dataset;
        let handle = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _memory = memory;
            let mut reader = StreamReader::new(rx, sha256_state);
            let info = objects.put_object(
                dataset,
                &object_key,
                &mut reader,
                ObjectCondition::Missing,
                &metadata,
            )?;
            let (sha256, bytes_read, cumulative_sha256) = reader.finish_hash();
            Ok(StagedPutResult {
                info: info.into_info(),
                sha256,
                bytes_read,
                cumulative_sha256,
            })
        });

        Ok(Self {
            tx: Some(tx),
            handle,
            pending,
        })
    }

    async fn send_chunked(&self, mut data: Bytes, chunk_size: usize) -> bool {
        let Some(tx) = self.tx.as_ref() else {
            return false;
        };
        while !data.is_empty() {
            let take = data.len().min(chunk_size);
            let piece = data.split_to(take);
            if tx.send(StreamMsg::Data(piece)).await.is_err() {
                return false;
            }
        }
        true
    }

    async fn abort(mut self, gateway: &Gateway, err: io::Error) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.try_send(StreamMsg::Abort(err));
            drop(tx);
        }
        let put_res = self.handle.await;
        if !matches!(put_res, Err(_) | Ok(Err(model::Error::OutcomeUnknown(_)))) {
            cleanup_pending_intent(gateway, self.pending).await;
        }
    }

    async fn fail_after_early_exit(mut self, gateway: &Gateway) -> Error {
        drop(self.tx.take());
        let put_res = self.handle.await;
        match put_res {
            Ok(Err(error)) => {
                if !matches!(error, model::Error::OutcomeUnknown(_)) {
                    cleanup_pending_intent(gateway, self.pending).await;
                }
                error.into()
            }
            Ok(Ok(_)) => {
                cleanup_pending_intent(gateway, self.pending).await;
                Error::new(500, "UNKNOWN", "staged upload terminated unexpectedly")
            }
            Err(_) => Error::new(500, "UNKNOWN", "staged upload worker failed"),
        }
    }

    async fn finish(mut self, gateway: &Gateway, expected_bytes: u64) -> Result<StagedObject> {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(StreamMsg::Eof).await;
            drop(tx);
        }
        let put_res = self.handle.await;
        match put_res {
            Ok(Ok(result))
                if result.info.size == expected_bytes && result.bytes_read == expected_bytes =>
            {
                Ok(StagedObject {
                    object_key: self.pending.object_key,
                    intent_key: self.pending.intent_key,
                    intent: self.pending.intent,
                    intent_rev: self.pending.intent_rev,
                    sha256: result.sha256,
                    object_version: model::hex::encode(&result.info.version.0),
                    cumulative_sha256: result.cumulative_sha256,
                })
            }
            Ok(Ok(_)) => {
                cleanup_pending_intent(gateway, self.pending).await;
                Err(Error::new(500, "UNKNOWN", "staged upload size mismatch"))
            }
            Ok(Err(error)) => {
                if !matches!(error, model::Error::OutcomeUnknown(_)) {
                    cleanup_pending_intent(gateway, self.pending).await;
                }
                Err(error.into())
            }
            Err(_) => Err(Error::new(500, "UNKNOWN", "staged upload worker failed")),
        }
    }
}

async fn cleanup_pending_intent(gateway: &Gateway, pending: PendingStage) {
    let _ = gateway
        .work(move |state| {
            crate::upload::cleanup_intent(
                &state,
                &pending.intent_key,
                &pending.intent,
                pending.intent_rev,
            )
        })
        .await;
}
