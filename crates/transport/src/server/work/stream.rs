//! Streaming RPC upload pumps and framed response downloads.

use super::{Work, admit_class, finish, trace_header};
use crate::{
    server::{
        ResponseBody, ServerState,
        limits::{self, InboundBody},
    },
    wire,
};
use bytes::Bytes;
use http_body_util::{BodyExt, StreamBody};
use hyper::Response;
use model::{
    Error, Result,
    io::{
        Class,
        trace::{self, Stage},
    },
};
use std::{
    io::{self, Read, Write},
    sync::Arc,
};
use tokio::sync::mpsc;
use tokio_stream::{Stream, StreamExt, wrappers::ReceiverStream};

const STREAM_FRAMES: usize = 2;

pub(crate) async fn upload_class(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    prefix_limit: usize,
    dispatch: impl FnOnce(&mut dyn Read) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let permit = crate::server::or_reply!(
        admit_class(state, class, prefix_limit + 4 * wire::FRAME_BYTES).await
    );
    let control = body.upload_control(state.config.request_timeout);
    let _cancel = control.cancel_on_drop();
    let worker_control = control.clone();
    let (sender, receiver) = mpsc::channel(2);
    let task = tokio::task::spawn_blocking(move || {
        let _hold = &permit;
        model::io::with_class(permit.class, || {
            worker_control.with_sync(|| {
                dispatch(&mut limits::InputReader::new(
                    receiver,
                    worker_control.clone(),
                ))
            })
        })
        .map_err(upload_error)
    });
    let (_, result) = tokio::join!(
        limits::pump(
            body,
            sender,
            state.config.max_stream_bytes + prefix_limit as u64,
            state.config.request_timeout,
            &control,
        ),
        task
    );
    finish(result)
}

pub(crate) fn stream(
    permit: Work,
    length: u64,
    read: impl FnOnce(&mut dyn Write) -> Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let (sender, receiver) = mpsc::channel(STREAM_FRAMES);
    let permit = spawn_stream(permit, move |_| {
        copy_stream(sender, length, true, |output| read(output))
    });
    stream_response(permit, ReceiverStream::new(receiver))
}

/// Stream up to `max_length` bytes (`0..=max_length`) framed in `GJRPCSTM`.
#[cfg(feature = "files")]
pub(crate) fn stream_bounded(
    permit: Work,
    max_length: u64,
    read: impl FnOnce(&mut dyn Write) -> Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let (sender, receiver) = mpsc::channel(STREAM_FRAMES);
    let permit = spawn_stream(permit, move |_| {
        copy_stream(sender, max_length, false, |output| read(output))
    });
    stream_response(permit, ReceiverStream::new(receiver))
}

#[cfg(feature = "block")]
struct RetainedFrame {
    bytes: Vec<u8>,
    _permit: Arc<Work>,
}

#[cfg(feature = "block")]
impl AsRef<[u8]> for RetainedFrame {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(feature = "block")]
pub(in crate::server) fn single_frame_stream(
    permit: Work,
    length: usize,
    read: impl FnOnce(&mut [u8]) -> Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let (sender, receiver) = mpsc::channel(STREAM_FRAMES);
    let permit = spawn_stream(permit, move |work| {
        copy_stream(sender, length as u64, true, |output| {
            let bytes = wire::stream::fill_frame(length, read)?;
            // Hyper may retain the frame past the lifetime of the response body.
            output.send_frame(Bytes::from_owner(RetainedFrame {
                bytes,
                _permit: work.clone(),
            }))?;
            output.remaining = 0;
            Ok(())
        })
    });
    stream_response(permit, ReceiverStream::new(receiver))
}

fn spawn_stream(
    permit: Work,
    read: impl FnOnce(&Arc<Work>) -> Option<(mpsc::Sender<Bytes>, Result<()>)> + Send + 'static,
) -> Arc<Work> {
    let permit = Arc::new(permit);
    let executing = permit.clone();
    let queued = permit
        .trace
        .as_ref()
        .map(|trace| trace.span(Stage::StorageQueue));
    if let Some(trace) = &permit.trace {
        trace.blocking_submitted();
    }
    tokio::task::spawn_blocking(move || {
        let _hold = &executing;
        drop(queued);
        if let Some(trace) = &executing.trace {
            trace.blocking_started();
            trace.mark(Stage::WorkerStart);
        }
        let result = trace::with_trace(executing.trace.clone(), || {
            let _storage = executing
                .trace
                .as_ref()
                .map(|trace| trace.span(Stage::Storage));
            model::io::with_class(executing.class, || read(&executing))
        });
        if let Some(trace) = &executing.trace {
            let ok = result.as_ref().is_some_and(|(_, result)| result.is_ok());
            trace.set_status(if ok { 200 } else { 500 });
            trace.mark(Stage::WorkerDone);
            trace.mark(Stage::ReplyReady);
        }
        if let Some((sender, result)) = result {
            let _ = sender.blocking_send(wire::stream::terminal(result));
        }
    });
    permit
}

fn copy_stream(
    sender: mpsc::Sender<Bytes>,
    length: u64,
    exact: bool,
    read: impl FnOnce(&mut Output<'_>) -> Result<()>,
) -> Option<(mpsc::Sender<Bytes>, Result<()>)> {
    if sender.blocking_send(wire::stream::prefix()).is_err() {
        return None;
    }
    let mut output = Output {
        sender: &sender,
        remaining: length,
    };
    let result = read(&mut output).and_then(|()| {
        if !exact || output.remaining == 0 {
            Ok(())
        } else {
            Err(Error::Corruption(
                "backend range returned wrong length".into(),
            ))
        }
    });
    Some((sender, result))
}

fn stream_response(
    permit: Arc<Work>,
    stream: impl Stream<Item = Bytes> + Send + 'static,
) -> Response<ResponseBody> {
    let trace = permit.trace.clone();
    let stream = stream.map(move |bytes| {
        let _hold = &permit;
        Ok::<_, std::convert::Infallible>(hyper::body::Frame::data(bytes))
    });
    let mut response = Response::new(StreamBody::new(stream).boxed_unsync());
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("application/x-gamja-stream"),
    );
    trace_header(&mut response, trace.as_deref());
    response
}

fn upload_error(error: Error) -> Error {
    match error {
        Error::Io(error) if error.kind() == io::ErrorKind::FileTooLarge => {
            Error::ResourceExhausted("upload exceeds RPC server stream limit".into())
        }
        Error::Io(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            Error::OutcomeUnknown("upload stream interrupted; query operation decision".into())
        }
        Error::Io(error) if error.kind() == io::ErrorKind::TimedOut => Error::OutcomeUnknown(
            "upload stream deadline exceeded; query operation decision".into(),
        ),
        Error::Io(error) if error.kind() == io::ErrorKind::ConnectionAborted => {
            Error::OutcomeUnknown("upload stream canceled; query operation decision".into())
        }
        error => error,
    }
}

struct Output<'a> {
    sender: &'a mpsc::Sender<Bytes>,
    remaining: u64,
}

impl Output<'_> {
    fn send_frame(&self, frame: Bytes) -> io::Result<()> {
        self.sender
            .blocking_send(frame)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "RPC receiver disconnected"))
    }
}

impl Write for Output<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            return Err(io::Error::other("backend range exceeds requested length"));
        }
        for chunk in bytes.chunks(wire::FRAME_BYTES) {
            self.send_frame(wire::stream::data(chunk))?;
        }
        self.remaining -= bytes.len() as u64;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
