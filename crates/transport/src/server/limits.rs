use bytes::Bytes;
use contracts::upload::UploadControl;
use http_body_util::BodyExt;
use hyper::body::{Body, Incoming};
use model::{Error, Result};
use std::time::Duration;
use streaming::http::BodyReadError;
use tokio::sync::{mpsc, watch};

pub(crate) const HEADER_BYTES: usize = 16 * 1024;
pub(crate) const HEADER_COUNT: usize = 16;

pub(crate) enum InboundBody {
    Hyper(Incoming),
    Inline(Option<Bytes>),
    Mux {
        declared_len: Option<u64>,
        rx: mpsc::Receiver<Result<Bytes>>,
        eof: bool,
        upload: watch::Sender<Option<UploadControl>>,
    },
}

impl InboundBody {
    /// The mux reader observes the upload lifetime as soon as streaming work is admitted.
    /// Buffered requests never install a streaming lifetime.
    pub(crate) fn mux(
        declared_len: Option<u64>,
        rx: mpsc::Receiver<Result<Bytes>>,
        eof: bool,
    ) -> (Self, watch::Receiver<Option<UploadControl>>) {
        let (upload, ingress) = watch::channel(None);
        (
            Self::Mux {
                declared_len,
                rx,
                eof,
                upload,
            },
            ingress,
        )
    }

    pub(crate) fn upload_control(&self, timeout: Duration) -> UploadControl {
        let control = UploadControl::new(timeout, None);
        if let Self::Mux { upload, .. } = self {
            upload.send_replace(Some(control.clone()));
        }
        control
    }

    pub(crate) fn is_end_stream(&self) -> bool {
        match self {
            Self::Hyper(body) => body.is_end_stream(),
            Self::Inline(bytes) => bytes.as_ref().is_none_or(Bytes::is_empty),
            Self::Mux {
                declared_len, eof, ..
            } => *eof && declared_len.is_none_or(|n| n == 0),
        }
    }

    pub(crate) fn size_hint_upper(&self) -> Option<u64> {
        match self {
            Self::Hyper(body) => body.size_hint().upper(),
            Self::Inline(bytes) => Some(bytes.as_ref().map_or(0, |b| b.len() as u64)),
            Self::Mux { declared_len, .. } => *declared_len,
        }
    }

    pub(crate) async fn next_chunk(&mut self) -> Option<Result<Bytes>> {
        match self {
            Self::Hyper(body) => match body.frame().await {
                None => None,
                Some(Err(_)) => Some(Err(BodyReadError::StreamFailed.into())),
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => Some(Ok(data)),
                    Err(_) => Some(Err(Error::InvalidArgument(
                        "RPC trailers are unsupported".into(),
                    ))),
                },
            },
            Self::Inline(slot) => slot.take().filter(|data| !data.is_empty()).map(Ok),
            Self::Mux { rx, eof, .. } => {
                if *eof {
                    return None;
                }
                match rx.recv().await {
                    Some(item) => Some(item),
                    None => {
                        *eof = true;
                        None
                    }
                }
            }
        }
    }
}

/// Why an RPC request body could not be collected. The handler never ran in
/// either case, so every variant is a definite non-execution.
#[derive(Debug)]
pub(crate) enum BodyError {
    /// The body itself was refused: oversized, broken stream or deadline. The
    /// shared [`BodyReadError`] authority owns its status and domain kind.
    Read(BodyReadError),
    /// The transport delivered a typed failure for the body (a multiplexed
    /// upload error) or the buffer could not be allocated.
    Rejected(Error),
}

impl BodyError {
    /// HTTP status for an endpoint that answers a body failure directly.
    pub(crate) fn request_status(&self) -> u16 {
        match self {
            Self::Read(error) => error.request_status(),
            Self::Rejected(error) => error.kind().rpc_status(),
        }
    }
}

impl From<BodyReadError> for BodyError {
    fn from(error: BodyReadError) -> Self {
        Self::Read(error)
    }
}

impl From<BodyError> for Error {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::Read(error) => error.into(),
            BodyError::Rejected(error) => error,
        }
    }
}

/// Collect an [`InboundBody`] of at most `limit` bytes before `timeout`.
///
/// The single RPC request-body reader: a body that arrives in one frame is
/// returned without copying.
pub(crate) async fn read(
    mut body: InboundBody,
    limit: usize,
    timeout: Duration,
) -> std::result::Result<Bytes, BodyError> {
    if let InboundBody::Inline(slot) = &mut body {
        let bytes = slot.take().unwrap_or_default();
        if bytes.len() > limit {
            return Err(BodyReadError::TooLarge.into());
        }
        return Ok(bytes);
    }
    let deadline = tokio::time::Instant::now() + timeout;
    let declared = body.size_hint_upper().and_then(|n| usize::try_from(n).ok());
    if declared.is_some_and(|bytes| bytes > limit) {
        return Err(BodyReadError::TooLarge.into());
    }
    let limit = declared.unwrap_or(limit);
    let mut first: Option<Bytes> = None;
    let mut acc: Option<Vec<u8>> = None;
    while let Some(chunk) = tokio::time::timeout_at(deadline, body.next_chunk())
        .await
        .map_err(|_| BodyReadError::TimedOut)?
    {
        let data = chunk.map_err(BodyError::Rejected)?;
        if data.is_empty() {
            continue;
        }
        if let Some(vec) = &mut acc {
            append_bounded_chunk(vec, &data, limit)?;
        } else if let Some(prev) = first.take() {
            let total = prev
                .len()
                .checked_add(data.len())
                .filter(|total| *total <= limit)
                .ok_or(BodyReadError::TooLarge)?;
            let mut vec = Vec::new();
            vec.try_reserve_exact(declared.unwrap_or(limit.min(4096)).max(total))
                .map_err(|_| allocation_failed())?;
            vec.extend_from_slice(&prev);
            vec.extend_from_slice(&data);
            acc = Some(vec);
        } else if data.len() > limit {
            return Err(BodyReadError::TooLarge.into());
        } else {
            first = Some(data);
        }
    }
    Ok(match acc {
        Some(vec) => Bytes::from(vec),
        None => first.unwrap_or_default(),
    })
}

/// [`read`] as an owned buffer, failing with the domain error.
pub(crate) async fn body(body: InboundBody, limit: usize, timeout: Duration) -> Result<Vec<u8>> {
    Ok(Vec::from(read(body, limit, timeout).await?))
}

/// [`read`] failing with the domain error.
pub(crate) async fn bytes(body: InboundBody, limit: usize, timeout: Duration) -> Result<Bytes> {
    Ok(read(body, limit, timeout).await?)
}

fn allocation_failed() -> BodyError {
    BodyError::Rejected(Error::ResourceExhausted(
        "RPC body allocation failed".into(),
    ))
}

fn append_bounded_chunk(
    vec: &mut Vec<u8>,
    data: &[u8],
    limit: usize,
) -> std::result::Result<(), BodyError> {
    if data.len() > limit.saturating_sub(vec.len()) {
        return Err(BodyReadError::TooLarge.into());
    }
    let total = vec.len() + data.len();
    if total > vec.capacity() {
        let capacity = vec.capacity().saturating_mul(2).clamp(total, limit);
        vec.try_reserve_exact(capacity - vec.len())
            .map_err(|_| allocation_failed())?;
    }
    vec.extend_from_slice(data);
    Ok(())
}

pub(crate) enum Input {
    Data(Bytes),
    End,
}

pub(crate) struct InputReader {
    receiver: mpsc::Receiver<Input>,
    current: Bytes,
    position: usize,
    ended: bool,
    control: UploadControl,
}

impl InputReader {
    pub fn new(receiver: mpsc::Receiver<Input>, control: UploadControl) -> Self {
        Self {
            receiver,
            current: Bytes::new(),
            position: 0,
            ended: false,
            control,
        }
    }
}

impl std::io::Read for InputReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        self.control.check()?;
        if buffer.is_empty() {
            return Ok(0);
        }
        while self.position == self.current.len() && !self.ended {
            let input = self.receiver.blocking_recv();
            self.control.check()?;
            match input {
                Some(Input::Data(bytes)) => {
                    self.current = bytes;
                    self.position = 0
                }
                Some(Input::End) => self.ended = true,
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "RPC upload ended without EOF frame",
                    ));
                }
            }
        }
        let count = buffer.len().min(self.current.len() - self.position);
        buffer[..count].copy_from_slice(&self.current[self.position..self.position + count]);
        self.position += count;
        if count != 0 {
            self.control.progress()?;
        }
        Ok(count)
    }
}

/// Charge only time spent awaiting ingress against the body-read budget. Queue
/// backpressure is governed by the same progress deadline used by the paced
/// consumer. A failed or dropped pump signals the reader out of band.
pub(crate) async fn pump(
    mut body: InboundBody,
    sender: mpsc::Sender<Input>,
    limit: u64,
    timeout: Duration,
    control: &UploadControl,
) {
    use std::io::ErrorKind;
    let inline = matches!(body, InboundBody::Inline(_));
    let mut body_budget = timeout;
    let mut received = 0u64;
    loop {
        // Don't start charging network time until the downstream queue has room.
        let reservation = match control.run(sender.reserve()).await {
            Ok(Ok(reservation)) => reservation,
            Ok(Err(_)) => return,
            Err(err) => {
                control.fail(err.kind());
                return;
            }
        };
        let started = tokio::time::Instant::now();
        let chunk = control
            .run(tokio::time::timeout(body_budget, body.next_chunk()))
            .await;
        body_budget = body_budget.saturating_sub(started.elapsed());
        let bytes = match chunk {
            Err(err) => {
                control.fail(err.kind());
                return;
            }
            Ok(Err(_)) => {
                control.fail(ErrorKind::TimedOut);
                return;
            }
            Ok(Ok(None)) => {
                reservation.send(Input::End);
                return;
            }
            Ok(Ok(Some(Err(err)))) => {
                let kind = match err {
                    Error::ResourceExhausted(_) => ErrorKind::FileTooLarge,
                    Error::OutcomeUnknown(_) => ErrorKind::TimedOut,
                    _ => ErrorKind::UnexpectedEof,
                };
                control.fail(kind);
                return;
            }
            Ok(Ok(Some(Ok(bytes)))) => bytes,
        };
        received = match received.checked_add(bytes.len() as u64) {
            Some(n) if n <= limit => n,
            _ => {
                control.fail(ErrorKind::FileTooLarge);
                return;
            }
        };
        if let Err(err) = control.progress() {
            control.fail(err.kind());
            return;
        }
        let mut offset = 0;
        if !bytes.is_empty() {
            offset = bytes.len().min(crate::wire::FRAME_BYTES);
            let frame = if inline {
                bytes.slice(..offset)
            } else {
                Bytes::copy_from_slice(&bytes[..offset])
            };
            reservation.send(Input::Data(frame));
        } else {
            drop(reservation);
        }
        while offset < bytes.len() {
            let end = (offset + crate::wire::FRAME_BYTES).min(bytes.len());
            let frame = if inline {
                bytes.slice(offset..end)
            } else {
                Bytes::copy_from_slice(&bytes[offset..end])
            };
            match control.run(sender.send(Input::Data(frame))).await {
                Ok(Ok(())) => offset = end,
                Ok(Err(_)) => return,
                Err(err) => {
                    control.fail(err.kind());
                    return;
                }
            }
        }
    }
}
