//! The bounded blocking handoff used by the owner protocols.

mod admit;
mod stream;

#[cfg(any(feature = "table", feature = "block"))]
pub(super) use admit::prepare_message_bounded;
#[cfg(feature = "block")]
pub(super) use admit::prepare_message_class;
pub(super) use admit::{PreparedMessage, prepare_message_bytes};
pub(crate) use admit::{Work, admit_class};
#[cfg(feature = "block")]
pub(super) use stream::single_frame_stream;
#[cfg(feature = "files")]
pub(crate) use stream::stream_bounded;
pub(crate) use stream::{stream, upload_class};

use super::{ResponseBody, ServerState, limits::InboundBody, reply_error, response};
use crate::wire;
use hyper::Response;
use model::{
    Error, Result,
    io::{
        Class,
        trace::{self, Stage, Trace},
    },
};
use std::sync::Arc;

pub(crate) async fn message_class(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    dispatch: impl FnOnce(&[u8]) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let (prepared, bytes) =
        super::or_reply!(prepare_message_bytes(body, state, class, wire::MAX_MESSAGE).await);
    run_message(prepared, move || dispatch(&bytes)).await
}

pub(super) async fn run_message(
    prepared: PreparedMessage,
    dispatch: impl FnOnce() -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    run_message_then(prepared, dispatch, |result| result).await
}

pub(super) async fn run_message_then<T: Send + 'static>(
    mut prepared: PreparedMessage,
    dispatch: impl FnOnce() -> Result<T> + Send + 'static,
    finished: impl FnOnce(Result<T>) -> Result<Vec<u8>> + Send + 'static,
) -> Response<ResponseBody> {
    let trace = prepared.trace().cloned();
    let result = tokio::task::spawn_blocking(move || {
        let result = prepared.execute(dispatch);
        drop(prepared);
        finished(result)
    })
    .await;
    observed_reply(finish(result), trace.as_ref())
}

pub(super) fn observed_reply(
    mut response: Response<ResponseBody>,
    trace: Option<&Arc<Trace>>,
) -> Response<ResponseBody> {
    if let Some(trace) = trace {
        trace.set_status(u32::from(response.status().as_u16()));
        trace.mark(Stage::ReplyReady);
    }
    trace_header(&mut response, trace.map(Arc::as_ref));
    response
}

pub(super) fn trace_header(response: &mut Response<ResponseBody>, trace: Option<&Trace>) {
    if let Some(trace) = trace {
        response.headers_mut().insert(
            trace::RESPONSE_ID_HEADER,
            hyper::header::HeaderValue::from(trace.id()),
        );
    }
}

pub(super) fn finish(
    result: std::result::Result<Result<Vec<u8>>, tokio::task::JoinError>,
) -> Response<ResponseBody> {
    match result {
        Ok(Ok(bytes)) => response(200, bytes),
        Ok(Err(e)) => reply_error(e),
        Err(_) => reply_error(Error::backend_message("RPC worker failed")),
    }
}
