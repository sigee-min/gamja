//! RPC request admission, credit/memory reservation, and bounded inbound body preparation.

use crate::server::{
    ServerState,
    limits::{self, InboundBody},
};
#[cfg(feature = "block")]
use crate::wire;
use bytes::Bytes;
use model::{
    Error, Result,
    io::{
        Class,
        trace::{self, Operation, Stage, Trace},
    },
};
use std::sync::Arc;
use tokio::sync::OwnedSemaphorePermit;

pub(crate) struct Work {
    _worker: OwnedSemaphorePermit,
    credit: Option<contracts::admission::Credit>,
    memory: Vec<Box<dyn Send + Sync>>,
    bytes: usize,
    pub(super) class: Class,
    pub(in crate::server) trace: Option<Arc<Trace>>,
}

impl Work {
    pub(crate) fn extend(&mut self, state: &ServerState, bytes: usize) -> Result<()> {
        let delta = bytes.saturating_sub(self.bytes);
        if delta == 0 {
            return Ok(());
        }
        if let Some(credit) = &mut self.credit {
            credit.extend_bytes(bytes)?;
        }
        if let Some(reserve) = &state.config.memory_reserve {
            self.memory
                .push(model::io::with_class(self.class, || reserve(delta))?);
        }
        self.bytes = bytes;
        Ok(())
    }
}

pub(crate) async fn admit_class(state: &ServerState, class: Class, bytes: usize) -> Result<Work> {
    let trace = Trace::begin(class, Operation::Other);
    let deadline = tokio::time::Instant::now() + state.config.request_timeout;
    let credit = match &state.config.node_credits {
        Some(credits) => Some(
            credits
                .acquire_async(class, bytes, deadline)
                .await?
                .observe(trace.as_ref()),
        ),
        None => None,
    };
    if let Some(trace) = &trace {
        trace.mark(Stage::BytesAdmitted);
        trace.mark(Stage::Admitted);
    }
    let worker = state
        .workers
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::ResourceExhausted("RPC workers are busy".into()))?;
    let memory = state
        .config
        .memory_reserve
        .as_ref()
        .map(|reserve| model::io::with_class(class, || reserve(bytes)))
        .transpose()?;
    Ok(Work {
        _worker: worker,
        credit,
        memory: memory.into_iter().collect(),
        bytes,
        class,
        trace,
    })
}

pub(in crate::server) struct PreparedMessage {
    permit: Work,
    queued: Option<trace::Span>,
}

impl PreparedMessage {
    pub(in crate::server) fn new(permit: Work) -> Self {
        let queued = permit
            .trace
            .as_ref()
            .map(|trace| trace.span(Stage::StorageQueue));
        Self { permit, queued }
    }

    pub(in crate::server) fn trace(&self) -> Option<&Arc<Trace>> {
        self.permit.trace.as_ref()
    }

    pub(in crate::server) fn observe_worker_start(&mut self) {
        let first = self.queued.take().is_some();
        if let Some(trace) = self.trace()
            && first
        {
            trace.mark(Stage::WorkerStart);
        }
    }

    pub(in crate::server) fn observe_worker_done(&self) {
        if let Some(trace) = self.trace() {
            trace.mark(Stage::WorkerDone);
        }
    }

    pub(in crate::server) fn execute<T>(&mut self, dispatch: impl FnOnce() -> T) -> T {
        self.observe_worker_start();
        let result = trace::with_trace(self.permit.trace.clone(), || {
            let _storage = self.trace().map(|trace| trace.span(Stage::Storage));
            model::io::with_class(self.permit.class, dispatch)
        });
        self.observe_worker_done();
        result
    }
}

pub(in crate::server) async fn prepare_message_bytes(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    max_bytes: usize,
) -> Result<(PreparedMessage, Bytes)> {
    let charged = body
        .size_hint_upper()
        .unwrap_or(max_bytes as u64)
        .min(max_bytes as u64) as usize;
    let permit = admit_class(state, class, charged).await?;
    let bytes = limits::bytes(body, max_bytes, state.config.request_timeout).await?;
    if let Some(trace) = &permit.trace {
        trace.mark(Stage::BodyReady);
    }
    Ok((PreparedMessage::new(permit), bytes))
}

#[cfg(feature = "block")]
pub(in crate::server) async fn prepare_message_class(
    body: InboundBody,
    state: &ServerState,
    class: Class,
) -> Result<(PreparedMessage, Vec<u8>)> {
    prepare_message_bounded(body, state, class, wire::MAX_MESSAGE).await
}

#[cfg(any(feature = "table", feature = "block"))]
pub(in crate::server) async fn prepare_message_bounded(
    body: InboundBody,
    state: &ServerState,
    class: Class,
    max_bytes: usize,
) -> Result<(PreparedMessage, Vec<u8>)> {
    let charged = body
        .size_hint_upper()
        .unwrap_or(max_bytes as u64)
        .min(max_bytes as u64) as usize;
    let permit = admit_class(state, class, charged).await?;
    let bytes = limits::body(body, max_bytes, state.config.request_timeout).await?;
    if let Some(trace) = &permit.trace {
        trace.mark(Stage::BodyReady);
    }
    Ok((PreparedMessage::new(permit), bytes))
}
